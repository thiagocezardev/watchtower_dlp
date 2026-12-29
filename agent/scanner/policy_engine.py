"""Motor de políticas: transforma detecções em decisão, severidade e motivo.

Políticas são dados estruturados (JSON) validados por pydantic; nunca código.
Prioridade: SECRET > CORPORATE_CRITICAL > PERSONAL > sem detecção.
Uma regra de bloqueio sempre prevalece sobre sanitização.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Decision(str, Enum):
    ALLOW = "ALLOW"
    SANITIZE = "SANITIZE"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"

    @property
    def rank(self) -> int:
        return _DECISION_RANK[self]


_DECISION_RANK = {Decision.ALLOW: 0, Decision.SANITIZE: 1, Decision.REVIEW: 2, Decision.BLOCK: 3}


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Category(str, Enum):
    SECRET = "SECRET"
    CORPORATE_CRITICAL = "CORPORATE_CRITICAL"
    PERSONAL = "PERSONAL"
    OTHER = "OTHER"


_CATEGORY_PRIORITY = {Category.SECRET: 0, Category.CORPORATE_CRITICAL: 1, Category.PERSONAL: 2, Category.OTHER: 3}


class Reason(str, Enum):
    NO_SENSITIVE_DATA = "NO_SENSITIVE_DATA"
    EMPTY_CONTENT = "EMPTY_CONTENT"
    PERSONAL_DATA_SANITIZED = "PERSONAL_DATA_SANITIZED"
    SENSITIVE_INFORMATION_DETECTED = "SENSITIVE_INFORMATION_DETECTED"
    SECRET_DETECTED = "SECRET_DETECTED"
    POSSIBLE_SECRET = "POSSIBLE_SECRET"
    CORPORATE_DATA_DETECTED = "CORPORATE_DATA_DETECTED"
    UNKNOWN_ENTITY = "UNKNOWN_ENTITY"
    SCANNER_ERROR = "SCANNER_ERROR"
    CONTENT_TOO_LARGE = "CONTENT_TOO_LARGE"
    SANITIZATION_UNVERIFIED = "SANITIZATION_UNVERIFIED"
    # imagens (Fase 2)
    IMAGE_NO_TEXT = "IMAGE_NO_TEXT"
    OCR_FAILED = "OCR_FAILED"
    OCR_TIMEOUT = "OCR_TIMEOUT"
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    IMAGE_TOO_LARGE = "IMAGE_TOO_LARGE"
    IMAGE_UNREADABLE = "IMAGE_UNREADABLE"
    # arquivos e documentos
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    FILE_UNREADABLE = "FILE_UNREADABLE"
    FILE_ENCRYPTED = "FILE_ENCRYPTED"
    FILE_SCAN_TIMEOUT = "FILE_SCAN_TIMEOUT"
    FILE_CONTENT_UNVERIFIED = "FILE_CONTENT_UNVERIFIED"   # macro, objeto incorporado, mídia sem leitura
    SANITIZATION_UNSUPPORTED = "SANITIZATION_UNSUPPORTED"


class EntityRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Decision
    category: Category = Category.OTHER
    severity: Severity = Severity.LOW
    min_score: float = Field(0.5, ge=0.0, le=1.0)
    label: str = Field(..., pattern=r"^[A-Z][A-Z0-9_]{0,31}$")


class Limits(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_text_chars: int = Field(50_000, gt=0)


class SeverityRules(BaseModel):
    model_config = ConfigDict(extra="forbid")
    medium_personal_entity_count: int = Field(5, ge=2)


class ImageRules(BaseModel):
    """Decisões para imagens quando o OCR não permite concluir (Fase 2).

    Campo opcional da política: pacotes antigos sem ele usam estes padrões.
    """
    model_config = ConfigDict(extra="forbid")
    no_text_action: Decision = Decision.REVIEW       # OCR não achou texto: não prova que é segura
    ocr_failure_action: Decision = Decision.REVIEW   # OCR falhou ou estourou o tempo
    unsupported_action: Decision = Decision.BLOCK    # formato não suportado, corrompida ou grande demais
    max_megapixels: float = Field(40.0, gt=0, le=200)


class DocumentRules(BaseModel):
    """Arquivos com texto (txt, csv, docx, xlsx, pptx, pdf, odt...).

    Campo opcional da política: pacotes antigos sem ele usam estes padrões.
    """
    model_config = ConfigDict(extra="forbid")
    sanitize: bool = True                              # cópia sanitizada no mesmo formato (PDF: tarjado)
    max_text_chars: int = Field(2_000_000, gt=0, le=20_000_000)
    max_pdf_pages: int = Field(500, ge=1, le=5000)
    max_ocr_pages: int = Field(20, ge=0, le=500)        # páginas de PDF com imagem lidas por OCR
    max_redact_pages: int = Field(200, ge=1, le=2000)  # PDF tarjado: páginas convertidas em imagem
    redact_dpi: int = Field(150, ge=72, le=300)
    max_embedded_images: int = Field(30, ge=0, le=500)
    embedded_image_no_text_action: Decision = Decision.ALLOW  # foto/logotipo sem texto dentro do documento
    ocr_failure_action: Decision = Decision.REVIEW
    unverifiable_action: Decision = Decision.REVIEW    # macros, objetos OLE, áudio/vídeo
    unsupported_action: Decision = Decision.BLOCK      # formato não suportado (.doc antigo, .zip...)
    encrypted_action: Decision = Decision.BLOCK
    timeout_action: Decision = Decision.REVIEW


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_id: str = Field(..., min_length=1, max_length=64)
    version: str = Field(..., min_length=1, max_length=64)
    description: str = ""
    unknown_entity_action: Decision = Decision.REVIEW
    sanitize_personal_data: bool = True
    block_on_scanner_error: bool = True
    verify_sanitized_output: bool = True
    limits: Limits = Limits()
    severity_rules: SeverityRules = SeverityRules()
    content_type_overrides: Dict[str, Dict[Decision, Decision]] = Field(default_factory=dict)
    images: ImageRules = ImageRules()
    documents: DocumentRules = DocumentRules()
    # Mensagem com dado pessoal: também retém sequências suspeitas mais curtas
    # (16+ caracteres) que sozinhas passariam. Evita "CPF sanitizado + chave vazando".
    mixed_content_strict: bool = True
    allow_list: List[str] = Field(default_factory=list)
    entities: Dict[str, EntityRule]

    @field_validator("entities")
    @classmethod
    def _non_empty(cls, v: Dict[str, EntityRule]) -> Dict[str, EntityRule]:
        if not v:
            raise ValueError("a política precisa definir ao menos uma entidade")
        return v

    @classmethod
    def load(cls, path: Path | str) -> "Policy":
        return cls.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))

    def rule_for(self, entity_type: str) -> Optional[EntityRule]:
        return self.entities.get(entity_type)

    def error_decision(self) -> Decision:
        return Decision.BLOCK if self.block_on_scanner_error else Decision.REVIEW


@dataclass(frozen=True)
class Detection:
    """Uma detecção já filtrada. Não carrega o valor original."""

    entity_type: str
    start: int
    end: int
    score: float


@dataclass(frozen=True)
class PolicyOutcome:
    decision: Decision
    severity: Severity
    reason: Reason
    # Entidades cuja ação efetiva é SANITIZE (substituir no texto).
    sanitize_types: frozenset[str]


class PolicyEngine:
    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def action_for(self, entity_type: str, content_type: str = "text") -> Decision:
        rule = self.policy.rule_for(entity_type)
        action = rule.action if rule else self.policy.unknown_entity_action
        if action == Decision.SANITIZE and not self.policy.sanitize_personal_data:
            action = Decision.BLOCK
        override = self.policy.content_type_overrides.get(content_type, {})
        return override.get(action, action)

    def category_for(self, entity_type: str) -> str:
        rule = self.policy.rule_for(entity_type)
        return rule.category.value if rule else "OTHER"

    def passes_threshold(self, entity_type: str, score: float) -> bool:
        rule = self.policy.rule_for(entity_type)
        threshold = rule.min_score if rule else 0.5
        return score >= threshold

    def evaluate(self, detections: Iterable[Detection], content_type: str = "text") -> PolicyOutcome:
        detections = list(detections)
        decision = Decision.ALLOW
        severity = Severity.INFO
        sanitize_types: set[str] = set()
        top_category: Optional[Category] = None
        unknown_hit = False
        personal_count = 0

        for det in detections:
            rule = self.policy.rule_for(det.entity_type)
            action = self.action_for(det.entity_type, content_type)
            if action == Decision.ALLOW:
                continue
            if rule is None:
                unknown_hit = True
                category, sev = Category.OTHER, Severity.MEDIUM
            else:
                category, sev = rule.category, rule.severity
            if category == Category.PERSONAL:
                personal_count += 1
            if action == Decision.SANITIZE:
                sanitize_types.add(det.entity_type)
            if action.rank > decision.rank:
                decision = action
            if sev.rank > severity.rank:
                severity = sev
            if top_category is None or _CATEGORY_PRIORITY[category] < _CATEGORY_PRIORITY[top_category]:
                top_category = category

        if decision == Decision.ALLOW:
            return PolicyOutcome(Decision.ALLOW, Severity.INFO, Reason.NO_SENSITIVE_DATA, frozenset())

        if personal_count >= self.policy.severity_rules.medium_personal_entity_count and severity.rank < Severity.MEDIUM.rank:
            severity = Severity.MEDIUM

        if top_category == Category.SECRET:
            reason = Reason.SECRET_DETECTED if decision == Decision.BLOCK else Reason.POSSIBLE_SECRET
        elif top_category == Category.CORPORATE_CRITICAL and decision != Decision.SANITIZE:
            reason = Reason.CORPORATE_DATA_DETECTED
        elif unknown_hit and decision == Decision.REVIEW:
            reason = Reason.UNKNOWN_ENTITY
        elif decision == Decision.SANITIZE:
            reason = Reason.PERSONAL_DATA_SANITIZED
        else:
            reason = Reason.SENSITIVE_INFORMATION_DETECTED

        # Se o resultado final não é SANITIZE, nada é substituído/liberado.
        if decision != Decision.SANITIZE:
            sanitize_types = set()
        return PolicyOutcome(decision, severity, reason, frozenset(sanitize_types))
