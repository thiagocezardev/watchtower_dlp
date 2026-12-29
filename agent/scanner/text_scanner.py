"""Inspeção de texto com Presidio Analyzer + Anonymizer.

Garantias de privacidade deste módulo:
- Nenhum log contém texto de entrada, valores detectados ou texto sanitizado.
- ``ScanResult.audit_dict()`` (usado para eventos) não inclui conteúdo.
- O texto sanitizado só é devolvido ao chamador local (extensão) quando a
  decisão é SANITIZE.
- Não existe tabela de correspondência token -> valor original.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import unicodedata
import uuid
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

import regex

from . import validators
from .policy_engine import Decision, Detection, Policy, PolicyEngine, Reason, Severity
from .recognizers import LANG, build_recognizers
from .secret_heuristics import is_suspicious_token

_STRIP_CHARS = "\"'`“”‘’()[]{}<>,;.:!?"

SCANNER_VERSION = "0.1.6"
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = REPO_ROOT / "policies" / "default.json"
DEFAULT_RECOGNIZERS = REPO_ROOT / "policies" / "recognizers.json"
DEFAULT_SPACY_MODEL = "pt_core_news_sm"

_TOKEN_RE = regex.compile(r"\[[A-Z][A-Z0-9_]*_\d{3,}\]")
_NUMERIC_TYPES = {"CPF", "CNPJ", "BR_PHONE", "CREDIT_CARD", "BR_CEP"}

_NER_TYPES = {"PERSON", "LOCATION"}

log = logging.getLogger("ai_dlp.scanner.text")


def _silence_third_party_loggers() -> None:
    """O Presidio registra em DEBUG/INFO trechos do texto analisado (ex.:
    palavras de contexto). Esses loggers ficam travados em WARNING."""
    for name in ("presidio-analyzer", "presidio-anonymizer", "presidio_analyzer", "presidio_anonymizer"):
        logging.getLogger(name).setLevel(logging.WARNING)


_silence_third_party_loggers()

# --- tempo-limite de regex -------------------------------------------------
# O Presidio espera até 60 s por uma regex e, se esgotar, PULA a regra em
# silêncio (registra um aviso e segue). Isso deixaria passar o que a regra
# deveria pegar. Aqui: limite de 2 s e, se acontecer, a inspeção falha
# (BLOCK pela política de erro) em vez de liberar.
REGEX_TIMEOUT_SECONDS = 2
_regex_state = threading.local()


class RegexTimeout(RuntimeError):
    pass


class _RegexTimeoutDetector(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if "timed out" in str(record.msg):
            _regex_state.timed_out = True
        return True


logging.getLogger("presidio-analyzer").addFilter(_RegexTimeoutDetector())


@dataclass
class EntitySummary:
    type: str
    count: int
    confidence: float

    def as_dict(self) -> dict:
        return {"type": self.type, "count": self.count, "confidence": round(self.confidence, 2)}


@dataclass
class ScanResult:
    scan_id: str
    content_type: str
    decision: Decision
    reason: Reason
    severity: Severity
    entities: List[EntitySummary]
    policy_id: str
    policy_version: str
    duration_ms: float
    sanitized_text: Optional[str] = None
    scanner_version: str = SCANNER_VERSION
    result: str = "SUCCESS"  # SUCCESS | ERROR

    @property
    def sensitive(self) -> bool:
        return bool(self.entities) and self.decision != Decision.ALLOW

    def audit_dict(self) -> dict:
        """Metadados para auditoria/eventos. Nunca inclui conteúdo."""
        return {
            "scan_id": self.scan_id,
            "content_type": self.content_type,
            "sensitive": self.sensitive,
            "detected_entities": [{"type": e.type, "count": e.count} for e in self.entities],
            "decision": self.decision.value,
            "reason": self.reason.value,
            "severity": self.severity.value,
            "result": self.result,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "scanner_version": self.scanner_version,
            "duration_ms": round(self.duration_ms, 1),
        }

    def response_dict(self) -> dict:
        """Resposta para a extensão local (inclui texto sanitizado se houver)."""
        out = {
            "scan_id": self.scan_id,
            "content_type": self.content_type,
            "sensitive": self.sensitive,
            "entities": [e.as_dict() for e in self.entities],
            "decision": self.decision.value,
            "reason": self.reason.value,
            "severity": self.severity.value,
        }
        if self.decision == Decision.SANITIZE and self.sanitized_text is not None:
            out["sanitized_text"] = self.sanitized_text
        return out


@dataclass
class _Engines:
    analyzer: object
    anonymizer: object
    nlp_engine: object = None


class TextScanner:
    """Scanner de texto. Thread-safe; modelos carregados uma vez, sob demanda."""

    def __init__(
        self,
        policy: Policy | None = None,
        recognizers_config: Path | str | None = DEFAULT_RECOGNIZERS,
        spacy_model: str = DEFAULT_SPACY_MODEL,
        preload: bool = False,
    ) -> None:
        self.policy = policy or Policy.load(DEFAULT_POLICY)
        self.engine = PolicyEngine(self.policy)
        self._recognizers_config = recognizers_config
        self._spacy_model = spacy_model
        self._engines: Optional[_Engines] = None
        self._lock = threading.Lock()
        self._allow = {self._norm_text(x) for x in self.policy.allow_list}
        if preload:
            self._ensure_loaded()

    # ------------------------------------------------------------------ setup
    @property
    def loaded(self) -> bool:
        return self._engines is not None

    def set_policy(self, policy: Policy) -> None:
        """Troca a política sem recarregar modelos (atribuições atômicas)."""
        engine = PolicyEngine(policy)
        allow = {self._norm_text(x) for x in policy.allow_list}
        self.policy, self.engine, self._allow = policy, engine, allow

    @staticmethod
    def _build_analyzer(nlp_engine, recognizers_config):
        from presidio_analyzer import AnalyzerEngine, RecognizerRegistry

        registry = RecognizerRegistry(supported_languages=[LANG])
        for rec in build_recognizers(recognizers_config):
            registry.add_recognizer(rec)
        return AnalyzerEngine(registry=registry, nlp_engine=nlp_engine, supported_languages=[LANG])

    def _recognizers_config_dict(self) -> dict:
        """Regras configuráveis atuais como dict (para empacotar)."""
        cfg = self._recognizers_config
        if isinstance(cfg, dict):
            return cfg
        if cfg:
            return json.loads(Path(cfg).read_text(encoding="utf-8"))
        return {"custom_recognizers": []}

    def set_recognizers(self, recognizers_config) -> None:
        """Troca as regras de detecção configuráveis (dict no formato de
        recognizers.json) sem recarregar o modelo de linguagem. Valida tudo
        antes da troca; em erro, mantém as regras atuais."""
        build_recognizers(recognizers_config)  # valida (levanta em erro)
        with self._lock:
            self._recognizers_config = recognizers_config
            if self._engines is not None:
                analyzer = self._build_analyzer(self._engines.nlp_engine, recognizers_config)
                self._engines = _Engines(analyzer, self._engines.anonymizer, self._engines.nlp_engine)

    def unload(self) -> bool:
        """Libera os modelos da memória; a próxima inspeção recarrega."""
        with self._lock:
            if self._engines is None:
                return False
            self._engines = None
        import gc

        gc.collect()
        log.info("text scanner unloaded")
        return True

    def _ensure_loaded(self) -> _Engines:
        if self._engines is not None:
            return self._engines
        with self._lock:
            if self._engines is None:
                t0 = time.perf_counter()
                import presidio_analyzer.pattern_recognizer as _pr
                from presidio_analyzer.nlp_engine import NlpEngineProvider

                _pr.REGEX_TIMEOUT_SECONDS = REGEX_TIMEOUT_SECONDS
                from presidio_anonymizer import AnonymizerEngine

                nlp_conf = {
                    "nlp_engine_name": "spacy",
                    "models": [{"lang_code": LANG, "model_name": self._spacy_model}],
                    "ner_model_configuration": {
                        "model_to_presidio_entity_mapping": {"PER": "PERSON", "LOC": "LOCATION"},
                        "labels_to_ignore": ["ORG", "MISC"],
                        "low_score_entity_names": [],
                    },
                }
                nlp_engine = NlpEngineProvider(nlp_configuration=nlp_conf).create_engine()
                analyzer = self._build_analyzer(nlp_engine, self._recognizers_config)
                self._engines = _Engines(analyzer=analyzer, anonymizer=AnonymizerEngine(), nlp_engine=nlp_engine)
                log.info("text scanner loaded in %.0f ms", (time.perf_counter() - t0) * 1000)
        return self._engines

    # ------------------------------------------------------------------- scan
    def scan(self, text: str, content_type: str = "text") -> ScanResult:
        t0 = time.perf_counter()
        scan_id = str(uuid.uuid4())
        p = self.policy  # snapshot: set_policy() pode trocar durante a inspeção

        def _result(decision, reason, severity, entities=None, sanitized=None, status="SUCCESS"):
            return ScanResult(
                scan_id=scan_id,
                content_type=content_type,
                decision=decision,
                reason=reason,
                severity=severity,
                entities=entities or [],
                policy_id=p.policy_id,
                policy_version=p.version,
                duration_ms=(time.perf_counter() - t0) * 1000,
                sanitized_text=sanitized,
                result=status,
            )

        if not isinstance(text, str):
            return _result(p.error_decision(), Reason.SCANNER_ERROR, Severity.MEDIUM, status="ERROR")
        if not text.strip():
            return _result(Decision.ALLOW, Reason.EMPTY_CONTENT, Severity.INFO)
        if len(text) > p.limits.max_text_chars:
            return _result(Decision.REVIEW, Reason.CONTENT_TOO_LARGE, Severity.LOW)

        try:
            detections = self._detect(text)
            outcome = self.engine.evaluate(detections, content_type)
            entities = self._summarize(detections, content_type)
            if outcome.decision != Decision.SANITIZE:
                return _result(outcome.decision, outcome.reason, outcome.severity, entities)

            sanitized = self._sanitize(text, [d for d in detections if d.entity_type in outcome.sanitize_types])
            if p.verify_sanitized_output and not self._verify(sanitized, content_type):
                return _result(Decision.BLOCK, Reason.SANITIZATION_UNVERIFIED, max(outcome.severity, Severity.MEDIUM, key=lambda s: s.rank), entities)
            return _result(outcome.decision, outcome.reason, outcome.severity, entities, sanitized)
        except Exception as exc:  # falha segura; não loga conteúdo
            log.error("text scan failed: %s", type(exc).__name__)
            return _result(p.error_decision(), Reason.SCANNER_ERROR, Severity.MEDIUM, status="ERROR")

    # ------------------------------------------------------ uso por documentos
    def detect(self, text: str) -> List[Detection]:
        """Detecções já filtradas (limiar, allow-list, NER) e sem sobreposição.
        Levanta RegexTimeout se uma regra estourar o tempo."""
        return self._detect(text)

    def detect_many(self, texts: List[str], mode: str = "document") -> List[List[Detection]]:
        """Vários blocos de uma vez, com o spaCy em lote.

        mode="document": sem o analisador sintático (só dá o início das frases,
        usado na heurística de nomes soltos, que documentos já descartam): ~25%
        mais rápido. mode="light": só tokenização, sem NER nem lemas (usado
        para conferir cópias sanitizadas; as regras de formato e validação
        continuam valendo).

        Usa ``SpacyNlpEngine._doc_to_nlp_artifact`` (interno do Presidio 2.2.366,
        versão fixada; coberto pelos testes de documentos).
        """
        engines = self._ensure_loaded()
        ne = engines.analyzer.nlp_engine
        nlp = ne.nlp[LANG]
        disable = list(nlp.pipe_names) if mode == "light" else [p for p in ("parser",) if p in nlp.pipe_names]
        out = []
        for doc in nlp.pipe(texts, batch_size=8, disable=disable):
            out.append(self._detect(doc.text, ne._doc_to_nlp_artifact(doc, LANG)))
        return out

    def token_label(self, entity_type: str) -> str:
        rule = self.policy.rule_for(entity_type)
        return rule.label if rule else entity_type

    def norm_key(self, entity_type: str, value: str) -> str:
        return self._norm_key(entity_type, value)

    def summarize(self, dets: List[Detection], content_type: str) -> List[EntitySummary]:
        return self._summarize(dets, content_type)

    # -------------------------------------------------------------- internals
    def _detect(self, text: str, artifacts=None) -> List[Detection]:
        engines = self._ensure_loaded()
        if artifacts is None:
            artifacts = engines.analyzer.nlp_engine.process_text(text, LANG)
        _regex_state.timed_out = False
        raw = engines.analyzer.analyze(text=text, language=LANG, nlp_artifacts=artifacts)
        if getattr(_regex_state, "timed_out", False):
            raise RegexTimeout("regex timeout")  # vira SCANNER_ERROR -> BLOCK
        doc = getattr(artifacts, "tokens", None)
        candidates: List[Detection] = []
        for r in raw:
            if not self.engine.passes_threshold(r.entity_type, r.score):
                continue
            if r.entity_type in _NER_TYPES and doc is not None and self._ner_false_positive(doc, r.start, r.end):
                continue
            if self._allow and self._norm_text(text[r.start:r.end]) in self._allow:
                continue
            start, end = r.start, r.end
            if r.entity_type in _NER_TYPES and "\n" in text[start:end]:
                # o NER às vezes emenda o nome com o rótulo da linha seguinte ("Maria\nCPF")
                end = start + text[start:end].index("\n")
                while end > start and text[end - 1] in " \t\r:;,":
                    end -= 1
                if end <= start:
                    continue
            candidates.append(Detection(r.entity_type, start, end, float(r.score)))
        if self.policy.mixed_content_strict:
            candidates += self._mixed_content_sweep(text, candidates)
        return self._resolve_overlaps(candidates)

    def _mixed_content_sweep(self, text: str, found: List[Detection]) -> List[Detection]:
        """Mensagem com dado pessoal: procura sequências com cara de chave que o
        critério normal (20+ caracteres) deixaria passar junto com o texto sanitizado."""
        if not any(self.engine.category_for(d.entity_type) == "PERSONAL" for d in found):
            return []
        covered = [(d.start, d.end) for d in found]
        extra = []
        for m in regex.finditer(r"\S+", text):
            s, e = m.span()
            while s < e and text[s] in _STRIP_CHARS:
                s += 1
            while e > s and text[e - 1] in _STRIP_CHARS:
                e -= 1
            if s >= e or any(a < e and s < b for a, b in covered):
                continue
            tok = text[s:e]
            if self._allow and self._norm_text(tok) in self._allow:
                continue
            if is_suspicious_token(tok) and self.engine.passes_threshold("HIGH_ENTROPY_STRING", 0.6):
                extra.append(Detection("HIGH_ENTROPY_STRING", s, e, 0.6))
        return extra

    @staticmethod
    def _ner_false_positive(doc, start: int, end: int) -> bool:
        """Heurística para ruído do NER pt-BR (modelos spaCy pequenos):
        - descarta siglas em caixa alta (CPF, CNPJ, TI);
        - descarta entidade de uma única palavra no início da frase
          ("Pedido", "Envie", "Fornecedor"), que o modelo confunde com nome.
        Custo: perde nomes isolados no início da frase ("Joana, me ligue").
        """
        span = doc.char_span(start, end, alignment_mode="expand")
        if span is None:
            return False
        words = [t for t in span if t.is_alpha and not (t.is_upper and len(t) <= 6)]
        if not words:
            return True
        if len(words) == 1 and (words[0].is_sent_start or words[0].i == 0):
            return True
        return False

    def _resolve_overlaps(self, dets: List[Detection]) -> List[Detection]:
        """Mantém um conjunto sem sobreposição; prioriza ação mais restritiva,
        depois maior score, depois o trecho mais longo."""
        ordered = sorted(
            dets,
            key=lambda d: (-self.engine.action_for(d.entity_type).rank, -d.score, -(d.end - d.start), d.start),
        )
        kept: List[Detection] = []
        for d in ordered:
            if all(d.end <= k.start or d.start >= k.end for k in kept):
                kept.append(d)
        return sorted(kept, key=lambda d: d.start)

    def _summarize(self, dets: List[Detection], content_type: str) -> List[EntitySummary]:
        counts: Dict[str, int] = defaultdict(int)
        best: Dict[str, float] = defaultdict(float)
        for d in dets:
            if self.engine.action_for(d.entity_type, content_type) == Decision.ALLOW:
                continue
            counts[d.entity_type] += 1
            best[d.entity_type] = max(best[d.entity_type], d.score)
        return [EntitySummary(t, counts[t], best[t]) for t in counts]

    @staticmethod
    def _norm_text(value: str) -> str:
        value = unicodedata.normalize("NFKC", value)
        return " ".join(value.casefold().split())

    def _norm_key(self, entity_type: str, value: str) -> str:
        if entity_type in _NUMERIC_TYPES:
            digits = validators.only_digits(value)
            if entity_type == "BR_PHONE" and digits.startswith("55") and len(digits) >= 12:
                digits = digits[2:]
            return digits
        if entity_type == "CNPJ":
            return regex.sub(r"[^0-9A-Za-z]", "", value).upper()
        return self._norm_text(value)

    def _sanitize(self, text: str, dets: List[Detection]) -> str:
        from presidio_anonymizer.entities import OperatorConfig, RecognizerResult

        engines = self._ensure_loaded()
        # Tokens numerados na ordem de aparição; mesmo valor => mesmo token.
        mapping: Dict[str, Dict[str, str]] = defaultdict(dict)
        counters: Dict[str, int] = defaultdict(int)
        for d in dets:
            rule = self.policy.rule_for(d.entity_type)
            label = rule.label if rule else d.entity_type
            key = self._norm_key(d.entity_type, text[d.start:d.end])
            if key not in mapping[d.entity_type]:
                counters[label] += 1
                mapping[d.entity_type][key] = f"[{label}_{counters[label]:03d}]"

        def _make_op(entity_type: str):
            table = mapping[entity_type]
            return lambda value: table[self._norm_key(entity_type, value)]

        operators = {et: OperatorConfig("custom", {"lambda": _make_op(et)}) for et in mapping}
        analyzer_results = [RecognizerResult(d.entity_type, d.start, d.end, d.score) for d in dets]
        result = engines.anonymizer.anonymize(text=text, analyzer_results=analyzer_results, operators=operators)
        return result.text

    def _verify(self, sanitized: str, content_type: str) -> bool:
        """Re-analisa o texto sanitizado. Falha se restar algo acionável fora
        dos tokens inseridos."""
        token_spans = [m.span() for m in _TOKEN_RE.finditer(sanitized)]
        for d in self._detect(sanitized):
            # O NER é probabilístico: a remoção de nomes muda o contexto e gera
            # novas marcações espúrias. A verificação cobre só reconhecedores
            # determinísticos (regex/validador), que é onde um valor detectado
            # poderia ter sobrevivido à substituição.
            if d.entity_type in _NER_TYPES:
                continue
            if any(s <= d.start and d.end <= e for s, e in token_spans):
                continue
            if self.engine.action_for(d.entity_type, content_type) != Decision.ALLOW:
                return False
        return True
