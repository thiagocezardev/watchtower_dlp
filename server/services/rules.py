"""Validação e teste de regras próprias antes da publicação.

As regras são dados (regex, termos, scores), nunca código. Cada regex é:
  - compilada com o módulo `regex` e as mesmas flags do agente
    (IGNORECASE|MULTILINE|DOTALL, como o Presidio aplica);
  - submetida a entradas adversariais com tempo limite, para recusar
    padrões que possam travar a inspeção ("backtracking catastrófico");
  - testada contra exemplos e contra o conjunto de frases que não podem ser
    bloqueadas (falso positivo).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable, List, Optional

import regex

FLAGS = regex.IGNORECASE | regex.MULTILINE | regex.DOTALL
ENTITY_RE = regex.compile(r"^[A-Z][A-Z0-9_]{2,31}$")
ACTIONS = ("BLOCK", "REVIEW", "SANITIZE", "ALLOW")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
CATEGORIES = ("SECRET", "CORPORATE_CRITICAL", "PERSONAL", "OTHER")
MAX_PATTERNS = 20
MAX_REGEX_LEN = 500
MAX_TERMS = 200
REDOS_TIMEOUT = 0.25
# Padrões catastróficos travam quando o texto quase casa e falha no fim
# (ex.: "aaaa...!"): cada entrada termina num caractere que costuma não casar.
_ADVERSARIAL = [
    "a" * 5000 + "!", "A" * 5000 + "!", "1" * 5000 + "!", "a1" * 2500 + "!",
    "abc " * 1500 + "!", "a " * 2500 + "!", " " * 5000 + "!", "-" * 5000 + "!",
    "a," * 2500 + "!", "a." * 2500 + "!", "x@" * 2500 + "!", "a\n" * 2500 + "!",
    "a" * 20000,
]


@dataclass
class RuleInput:
    entity: str
    name: str
    description: str = ""
    patterns: List[dict] = field(default_factory=list)
    deny_list: List[str] = field(default_factory=list)
    context: List[str] = field(default_factory=list)
    action: str = "BLOCK"
    severity: str = "MEDIUM"
    category: str = "CORPORATE_CRITICAL"
    min_score: float = 0.5
    enabled: bool = True


def _compile(rx: str):
    return regex.compile(rx, FLAGS)


def check_redos(rx: str) -> Optional[str]:
    pat = _compile(rx)
    for s in _ADVERSARIAL:
        try:
            pat.search(s, timeout=REDOS_TIMEOUT)
        except TimeoutError:
            return "A expressão demora demais em textos longos e poderia travar a inspeção. Simplifique repetições aninhadas, como (a+)+ ou (\\w+\\s?)*."
    return None


def validate(rule: RuleInput, builtin_entities: Iterable[str], existing_entities: Iterable[str] = ()) -> List[str]:
    """Lista de problemas em português (vazia = válida)."""
    errs: List[str] = []
    if not ENTITY_RE.match(rule.entity or ""):
        errs.append("Identificador: use de 3 a 32 caracteres em MAIÚSCULAS, números e _ (ex.: CONTRATO_INTERNO).")
    elif rule.entity in set(builtin_entities):
        errs.append("Identificador já usado por uma regra nativa. Escolha outro nome.")
    elif rule.entity in set(existing_entities):
        errs.append("Já existe uma regra com esse identificador.")
    if not (1 <= len((rule.name or "").strip()) <= 80):
        errs.append("Nome: obrigatório, até 80 caracteres.")
    if rule.action not in ACTIONS:
        errs.append("Ação inválida.")
    if rule.severity not in SEVERITIES:
        errs.append("Severidade inválida.")
    if rule.category not in CATEGORIES:
        errs.append("Categoria inválida.")
    if not (0.0 < float(rule.min_score) <= 1.0):
        errs.append("Confiança mínima deve estar entre 0 e 1.")
    if not rule.patterns and not rule.deny_list:
        errs.append("Inclua ao menos uma expressão regular ou um termo exato.")
    if len(rule.patterns) > MAX_PATTERNS:
        errs.append(f"No máximo {MAX_PATTERNS} expressões por regra.")
    for i, p in enumerate(rule.patterns, 1):
        rx = (p or {}).get("regex", "")
        if not rx or len(rx) > MAX_REGEX_LEN:
            errs.append(f"Expressão {i}: vazia ou maior que {MAX_REGEX_LEN} caracteres.")
            continue
        try:
            _compile(rx)
        except regex.error as exc:
            errs.append(f"Expressão {i}: inválida ({exc}).")
            continue
        try:
            score = float(p.get("score", 0.8))
        except (TypeError, ValueError):
            score = -1
        if not (0.1 <= score <= 1.0):
            errs.append(f"Expressão {i}: confiança deve estar entre 0,1 e 1.")
        if _compile(rx).search(""):
            errs.append(f"Expressão {i}: casa com texto vazio (bloquearia tudo).")
            continue
        problem = check_redos(rx)
        if problem:
            errs.append(f"Expressão {i}: {problem}")
    if len(rule.deny_list) > MAX_TERMS:
        errs.append(f"No máximo {MAX_TERMS} termos exatos.")
    for t in rule.deny_list:
        if not (2 <= len(t.strip()) <= 200):
            errs.append("Termos exatos: entre 2 e 200 caracteres cada.")
            break
    return errs


@dataclass
class Match:
    source: str   # "regex 1" | "termo"
    text: str
    start: int
    end: int


def find_matches(rule: RuleInput, text: str) -> List[Match]:
    out: List[Match] = []
    for i, p in enumerate(rule.patterns, 1):
        try:
            for m in _compile(p["regex"]).finditer(text, timeout=REDOS_TIMEOUT):
                if m.end() > m.start():
                    out.append(Match(f"expressão {i}", m.group(0), m.start(), m.end()))
        except (regex.error, KeyError, TimeoutError):
            continue
    for term in rule.deny_list:
        # Presidio: termos exatos com fronteira de palavra, sem diferenciar maiúsculas
        for m in regex.finditer(rf"(?<!\w){regex.escape(term)}(?!\w)", text, FLAGS):
            out.append(Match("termo exato", m.group(0), m.start(), m.end()))
    return sorted(out, key=lambda m: m.start)


@lru_cache(maxsize=4)
def load_fp_corpus(path: str) -> tuple:
    return tuple(json.loads(Path(path).read_text(encoding="utf-8"))["phrases"])


def false_positives(rule: RuleInput, corpus: Iterable[str]) -> List[dict]:
    hits = []
    for phrase in corpus:
        ms = find_matches(rule, phrase)
        if ms:
            hits.append({"phrase": phrase, "matches": [m.text for m in ms]})
    return hits


def from_form(data: dict) -> RuleInput:
    """Converte o JSON do editor do painel em RuleInput (tolerante a tipos)."""
    def lines(v):
        if isinstance(v, list):
            return [str(x).strip() for x in v if str(x).strip()]
        return [x.strip() for x in str(v or "").splitlines() if x.strip()]

    patterns = []
    for p in data.get("patterns") or []:
        if isinstance(p, dict) and str(p.get("regex", "")).strip():
            try:
                score = float(p.get("score", 0.8))
            except (TypeError, ValueError):
                score = -1
            patterns.append({"name": str(p.get("name") or "").strip()[:40], "regex": str(p["regex"]), "score": score})
    try:
        min_score = float(data.get("min_score", 0.5))
    except (TypeError, ValueError):
        min_score = -1
    return RuleInput(
        entity=str(data.get("entity", "")).strip().upper(),
        name=str(data.get("name", "")).strip(),
        description=str(data.get("description", "")).strip()[:1000],
        patterns=patterns,
        deny_list=lines(data.get("deny_list")),
        context=lines(data.get("context"))[:30],
        action=str(data.get("action", "BLOCK")),
        severity=str(data.get("severity", "MEDIUM")),
        category=str(data.get("category", "CORPORATE_CRITICAL")),
        min_score=min_score,
        enabled=bool(data.get("enabled", True)),
    )
