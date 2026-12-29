"""Modelos do banco. Nenhuma tabela guarda conteúdo inspecionado."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AdminUser(Base):
    __tablename__ = "admin_users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # admin | viewer
    # local = senha no painel (contas de emergência); ad = Active Directory (LDAPS), papel vem dos grupos
    auth_source: Mapped[str] = mapped_column(String(8), default="local", server_default="local")
    display_name: Mapped[Optional[str]] = mapped_column(String(128))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AdminSession(Base):
    __tablename__ = "admin_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("admin_users.id", ondelete="CASCADE"))
    csrf: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    max_uses: Mapped[int] = mapped_column(Integer)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(253))
    secret_hash: Mapped[str] = mapped_column(String(64))
    enrollment_token_id: Mapped[Optional[int]] = mapped_column(ForeignKey("enrollment_tokens.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    agent_version: Mapped[Optional[str]] = mapped_column(String(32))
    policy_sequence: Mapped[Optional[int]] = mapped_column(Integer)
    policy_version: Mapped[Optional[str]] = mapped_column(String(64))
    policy_source: Mapped[Optional[str]] = mapped_column(String(16))
    queue_size: Mapped[Optional[int]] = mapped_column(Integer)
    events_dropped: Mapped[Optional[int]] = mapped_column(Integer)
    models_loaded: Mapped[Optional[bool]] = mapped_column(Boolean)
    stats: Mapped[Optional[dict]] = mapped_column(JSON)
    ai_tools: Mapped[Optional[list]] = mapped_column(JSON)   # inventário (Fases 7/8), sem nomes de usuário
    integrity: Mapped[Optional[str]] = mapped_column(String(12))        # ok | modified | unknown (Fase 6)
    clipboard_guards: Mapped[Optional[int]] = mapped_column(Integer)    # sessões com a guarda ativa
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(String(36), unique=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    agent_id: Mapped[str] = mapped_column(String(36), index=True)
    timestamp: Mapped[str] = mapped_column(String(32))
    event_type: Mapped[str] = mapped_column(String(24), index=True)
    user_id: Mapped[str] = mapped_column(String(256), index=True)
    hostname: Mapped[str] = mapped_column(String(253), index=True)
    application: Mapped[str] = mapped_column(String(32), index=True)
    destination: Mapped[str] = mapped_column(String(253))
    channel: Mapped[str] = mapped_column(String(16))
    content_type: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    decision: Mapped[str] = mapped_column(String(16), index=True)
    reason: Mapped[str] = mapped_column(String(64))
    result: Mapped[str] = mapped_column(String(16))
    policy_id: Mapped[Optional[str]] = mapped_column(String(64))
    policy_version: Mapped[Optional[str]] = mapped_column(String(64))
    scanner_version: Mapped[str] = mapped_column(String(32))
    entities: Mapped[list] = mapped_column(JSON)
    duration_ms: Mapped[Optional[float]] = mapped_column(Float)


class EventEntity(Base):
    """Tipos detectados por evento (indexado para gráficos e filtro por categoria)."""

    __tablename__ = "event_entities"
    __table_args__ = (Index("ix_event_entities_type_event", "entity_type", "event_pk"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    event_pk: Mapped[int] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), index=True)
    entity_type: Mapped[str] = mapped_column(String(64), index=True)
    count: Mapped[int] = mapped_column(Integer)


class ApiToken(Base):
    """Token pessoal para a API de consulta (scripts, SIEM). Só o hash é guardado."""

    __tablename__ = "api_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("admin_users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class Rule(Base):
    """Regra de detecção própria da empresa (vira um reconhecedor no agente)."""

    __tablename__ = "rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    entity: Mapped[str] = mapped_column(String(40), unique=True)   # ex.: CONTRATO_INTERNO
    name: Mapped[str] = mapped_column(String(80))
    description: Mapped[str] = mapped_column(Text, default="")
    patterns: Mapped[list] = mapped_column(JSON, default=list)     # [{name, regex, score}]
    deny_list: Mapped[list] = mapped_column(JSON, default=list)    # termos exatos
    context: Mapped[list] = mapped_column(JSON, default=list)
    action: Mapped[str] = mapped_column(String(16))                # BLOCK | SANITIZE | REVIEW | ALLOW
    severity: Mapped[str] = mapped_column(String(16))
    category: Mapped[str] = mapped_column(String(24))
    min_score: Mapped[float] = mapped_column(Float, default=0.5)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RuleTestCase(Base):
    """Caso de teste das regras (sempre com dados fictícios): o que deve ser
    detectado e o que não pode ser. Usado no treinamento por IA (.md)."""

    __tablename__ = "rule_test_cases"
    id: Mapped[int] = mapped_column(primary_key=True)
    text: Mapped[str] = mapped_column(Text)
    expect: Mapped[str] = mapped_column(String(8))                  # DETECT | IGNORE
    entity: Mapped[Optional[str]] = mapped_column(String(40))       # tipo esperado (opcional)
    note: Mapped[str] = mapped_column(String(300), default="")
    source: Mapped[str] = mapped_column(String(16), default="painel")  # painel | importacao
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RuleImport(Base):
    """Importação de .md aguardando revisão (conteúdo já interpretado, nunca executado)."""

    __tablename__ = "rule_imports"
    id: Mapped[int] = mapped_column(primary_key=True)
    content: Mapped[dict] = mapped_column(JSON)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    applied_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class Destination(Base):
    """Destino de IA (site, API, CLI, IDE, app) e como a empresa o trata (Fase 8)."""

    __tablename__ = "destinations"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(32), unique=True)          # ex.: kimi-web
    name: Mapped[str] = mapped_column(String(80))
    vendor: Mapped[str] = mapped_column(String(80), default="")
    kind: Mapped[str] = mapped_column(String(12))                       # web | api | cli | ide | desktop
    domains: Mapped[list] = mapped_column(JSON, default=list)           # interface (sites)
    api_hosts: Mapped[list] = mapped_column(JSON, default=list)
    paths: Mapped[list] = mapped_column(JSON, default=list)             # inventário: {home}/..., {pf}/...
    treatment: Mapped[str] = mapped_column(String(12))                  # protect | hook | gateway | block | monitor
    status: Mapped[str] = mapped_column(String(12), default="proposed")  # proposed | approved | rejected
    data_policy: Mapped[str] = mapped_column(Text, default="")          # país, retenção, uso para treino
    notes: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(16), default="painel")   # sugestao | painel | importacao
    updated_by: Mapped[str] = mapped_column(String(64), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DomainObservation(Base):
    """Domínio visto nos logs do firewall/proxy (agregado, sem usuário)."""

    __tablename__ = "domain_observations"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), index=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String(64), default="")
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ActionOverride(Base):
    """Ajuste de ação/severidade de uma regra nativa (ex.: PASSWORD_CANDIDATE -> BLOCK)."""

    __tablename__ = "action_overrides"
    entity: Mapped[str] = mapped_column(String(40), primary_key=True)
    action: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    updated_by: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PolicyVersion(Base):
    """Versão publicada (imutável). Republicar uma antiga cria uma nova sequência."""

    __tablename__ = "policy_versions"
    sequence: Mapped[int] = mapped_column(primary_key=True)
    version: Mapped[str] = mapped_column(String(64))
    bundle: Mapped[str] = mapped_column(Text)        # JSON assinado, exatamente como enviado
    sha256: Mapped[str] = mapped_column(String(64))
    comment: Mapped[str] = mapped_column(String(500), default="")
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(48))
    target: Mapped[str] = mapped_column(String(200), default="")
    detail: Mapped[Optional[dict]] = mapped_column(JSON)
