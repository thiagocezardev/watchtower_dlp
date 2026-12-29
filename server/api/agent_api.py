"""API usada pelos agentes (contrato em docs/API.md).

Autenticação individual: Authorization: Bearer <segredo> + X-Agent-Id.
O servidor guarda só o hash do segredo. Agente revogado recebe 403.
Eventos com campos desconhecidos são rejeitados: o servidor não aceita
conteúdo inspecionado nem por engano.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ..models import Agent, EnrollmentToken, Event, EventEntity, utcnow
from ..security import new_secret, same, sha256_hex
from ..services import bundle as bundle_svc

router = APIRouter(prefix="/api/v1")


def get_db(request: Request):
    db = request.app.state.Session()
    try:
        yield db
    finally:
        db.close()


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


# ------------------------------------------------------------------ schemas
class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterIn(_Strict):
    enrollment_token: str = Field(..., min_length=16, max_length=128)
    hostname: str = Field(..., min_length=1, max_length=253)
    agent_version: str = Field(..., max_length=32)


class AiToolIn(_Strict):
    key: str = Field(..., pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    name: str = Field("", max_length=64)
    profiles: int = Field(0, ge=0, le=10000)
    protected: Optional[bool] = None
    protection: str = Field("none", max_length=16)


class HeartbeatIn(_Strict):
    agent_id: str
    hostname: str = Field(..., max_length=253)
    agent_version: str = Field(..., max_length=32)
    scanner_version: str = Field(..., max_length=32)
    policy_id: Optional[str] = Field(None, max_length=64)
    policy_version: Optional[str] = Field(None, max_length=64)
    policy_sequence: Optional[int] = None
    policy_source: Optional[str] = Field(None, max_length=16)
    models_loaded: bool
    queue_size: int = Field(..., ge=0)
    events_dropped: int = Field(0, ge=0)
    uptime_seconds: int = Field(..., ge=0)
    stats: Dict[str, int] = Field(default_factory=dict)
    ai_tools: List[AiToolIn] = Field(default_factory=list, max_length=200)
    # Fase 6 (agente 0.1.6+); opcionais para aceitar agentes anteriores
    integrity: Optional[Literal["ok", "modified", "unknown"]] = None
    clipboard_guards: Optional[int] = Field(None, ge=0, le=10000)


class EntityCount(_Strict):
    type: str = Field(..., pattern=r"^[A-Z][A-Z0-9_]{0,63}$")
    count: int = Field(..., ge=1, le=100000)


class EventIn(_Strict):
    event_id: uuid.UUID
    timestamp: str = Field(..., max_length=32)
    event_type: Literal["INSPECTION", "SANITIZATION", "BLOCK", "REVIEW", "FAILURE", "POSSIBLE_BYPASS"]
    agent_id: str = Field(..., max_length=36)
    agent_version: str = Field(..., max_length=32)
    hostname: str = Field(..., max_length=253)
    user_id: str = Field(..., max_length=256)
    application: str = Field(..., pattern=r"^[a-z0-9_-]{1,32}$")
    destination: str = Field(..., max_length=253)
    channel: str = Field(..., pattern=r"^[a-z]{1,16}$")
    scan_id: Optional[uuid.UUID] = None
    content_type: str = Field(..., pattern=r"^[a-z]{1,16}$")
    detected_entities: List[EntityCount] = Field(default_factory=list, max_length=64)
    severity: Literal["info", "low", "medium", "high", "critical"]
    decision: Literal["ALLOW", "SANITIZE", "BLOCK", "REVIEW"]
    reason: str = Field(..., pattern=r"^[A-Z_]{2,64}$")
    result: Literal["SUCCESS", "ERROR"]
    policy_id: Optional[str] = Field(None, max_length=64)
    policy_version: Optional[str] = Field(None, max_length=64)
    scanner_version: str = Field(..., max_length=32)
    duration_ms: Optional[float] = None


class EventsIn(_Strict):
    events: List[dict] = Field(..., max_length=1000)


# ------------------------------------------------------------ limite de uso
def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def limit(request: Request, key: str, per_min: int) -> None:
    wait = request.app.state.limiter.hit(key, per_min)
    if wait:
        raise HTTPException(429, "Muitas requisições.", headers={"Retry-After": str(int(wait) + 1)})


# ------------------------------------------------------------- autenticação
def current_agent(
    request: Request,
    authorization: str = Header(""),
    x_agent_id: str = Header(""),
    db=Depends(get_db),
) -> Agent:
    if not authorization.startswith("Bearer ") or not x_agent_id:
        raise HTTPException(401)
    agent = db.get(Agent, x_agent_id[:36])
    if agent is None or not same(agent.secret_hash, sha256_hex(authorization[7:].strip())):
        limit(request, "agent-auth-fail:" + client_ip(request), 30)
        raise HTTPException(401)
    if agent.revoked:
        raise HTTPException(403)
    limit(request, "agent:" + agent.id, request.app.state.settings.rate_agent_per_min)
    return agent


# ----------------------------------------------------------------- rotas
@router.get("/health")
def health():
    return {"status": "ok"}


@router.post("/agents/register", status_code=201)
def register(body: RegisterIn, request: Request, db=Depends(get_db)):
    limit(request, "register:" + client_ip(request), request.app.state.settings.rate_register_per_min)
    tok = db.scalars(select(EnrollmentToken).where(EnrollmentToken.token_hash == sha256_hex(body.enrollment_token))).first()
    now = utcnow()
    if tok is None or tok.revoked or _aware(tok.expires_at) < now or tok.uses >= tok.max_uses:
        raise HTTPException(401)
    secret = new_secret()
    agent = Agent(id=str(uuid.uuid4()), hostname=body.hostname, secret_hash=sha256_hex(secret),
                  enrollment_token_id=tok.id, agent_version=body.agent_version, last_seen=now)
    tok.uses += 1
    db.add(agent)
    request_audit(db, "agent", "agent.register", agent.id, {"hostname": body.hostname, "token": tok.name})
    db.commit()
    return {"agent_id": agent.id, "agent_secret": secret}


@router.post("/agents/heartbeat", status_code=204)
def heartbeat(body: HeartbeatIn, agent: Agent = Depends(current_agent), db=Depends(get_db)):
    if body.agent_id != agent.id:
        raise HTTPException(400)
    a = db.merge(agent)
    a.last_seen = utcnow()
    a.hostname = body.hostname
    a.agent_version = body.agent_version
    a.policy_sequence = body.policy_sequence
    a.policy_version = body.policy_version
    a.policy_source = body.policy_source
    a.queue_size = body.queue_size
    a.events_dropped = body.events_dropped
    a.models_loaded = body.models_loaded
    a.stats = body.stats
    a.ai_tools = [t.model_dump() for t in body.ai_tools]
    if body.integrity is not None:
        if body.integrity == "modified" and a.integrity != "modified":
            request_audit(db, f"agent:{a.id}", "agent.integrity_modified", a.hostname)
        a.integrity = body.integrity
    a.clipboard_guards = body.clipboard_guards
    db.commit()
    return Response(status_code=204)


@router.post("/events")
def events(body: EventsIn, agent: Agent = Depends(current_agent), db=Depends(get_db)):
    accepted, duplicates, rejected = [], [], []
    for raw in body.events:
        eid = str(raw.get("event_id", ""))[:36] if isinstance(raw, dict) else ""
        try:
            ev = EventIn.model_validate(raw)
        except ValidationError:
            rejected.append({"event_id": eid, "error": "INVALID_EVENT"})
            continue
        if ev.agent_id != agent.id:
            rejected.append({"event_id": eid, "error": "AGENT_MISMATCH"})
            continue
        row = Event(
            event_id=str(ev.event_id), agent_id=agent.id, timestamp=ev.timestamp, event_type=ev.event_type,
            user_id=ev.user_id, hostname=ev.hostname, application=ev.application, destination=ev.destination,
            channel=ev.channel, content_type=ev.content_type, severity=ev.severity, decision=ev.decision,
            reason=ev.reason, result=ev.result, policy_id=ev.policy_id, policy_version=ev.policy_version,
            scanner_version=ev.scanner_version, entities=[e.model_dump() for e in ev.detected_entities],
            duration_ms=ev.duration_ms,
        )
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
                for e in ev.detected_entities:
                    db.add(EventEntity(event_pk=row.id, entity_type=e.type, count=e.count))
            accepted.append(str(ev.event_id))
        except IntegrityError:
            duplicates.append(str(ev.event_id))
    a = db.merge(agent)
    a.last_seen = utcnow()
    db.commit()
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected}


@router.get("/policies/current")
def policy_current(request: Request, agent: Agent = Depends(current_agent), db=Depends(get_db)):
    cur = bundle_svc.latest(db)
    if cur is None:
        raise HTTPException(503)
    etag = f'"{cur.sequence}"'
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers={"ETag": etag})
    return Response(content='{"bundle":' + cur.bundle + "}", media_type="application/json", headers={"ETag": etag})


def request_audit(db, actor: str, action: str, target: str = "", detail: Optional[dict] = None) -> None:
    from ..models import AuditLog

    db.add(AuditLog(actor=actor, action=action, target=target[:200], detail=detail))
