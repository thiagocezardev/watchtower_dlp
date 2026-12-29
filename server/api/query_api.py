"""API de consulta (somente leitura) para scripts, relatórios e SIEM.

Autenticação: token pessoal criado em "Minha conta" no painel
(Authorization: Bearer aidlp_...) ou a sessão do painel (cookie).
Ambos herdam o papel do usuário; qualquer papel pode consultar.
Somente metadados: nenhum endpoint devolve conteúdo inspecionado.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select

from ..models import AdminSession, AdminUser, Agent, ApiToken, Event, utcnow
from ..security import sha256_hex
from ..services import bundle as bundle_svc
from ..services import events as events_svc
from .agent_api import _aware, client_ip, get_db, limit

router = APIRouter(prefix="/api/v1")
TOKEN_PREFIX = "aidlp_"


def query_user(request: Request, db=Depends(get_db)) -> AdminUser:
    auth = request.headers.get("authorization", "")
    user = None
    if auth.startswith("Bearer " + TOKEN_PREFIX):
        tok = db.scalars(select(ApiToken).where(ApiToken.token_hash == sha256_hex(auth[7:].strip()))).first()
        if tok and not tok.revoked:
            user = db.get(AdminUser, tok.user_id)
            tok.last_used = utcnow()
            db.commit()
    else:
        cookie = request.cookies.get("aidlp_session")
        s = db.get(AdminSession, sha256_hex(cookie)) if cookie else None
        if s and _aware(s.expires_at) > utcnow():
            user = db.get(AdminUser, s.user_id)
    if user is None or not user.active:
        limit(request, "query-auth-fail:" + client_ip(request), 30)
        raise HTTPException(401)
    limit(request, f"query:{user.id}", request.app.state.settings.rate_query_per_min)
    return user


@router.get("/events")
def list_events(
    request: Request,
    user: AdminUser = Depends(query_user),
    db=Depends(get_db),
    period: str = "", start: str = "", end: str = "",
    user_id: str = Query("", alias="user"), hostname: str = "", application: str = "", entity: str = "",
    severity: str = "", decision: str = "", event_type: str = "", agent_id: str = "",
    limit_: int = Query(100, alias="limit", ge=1, le=500),
    cursor: Optional[int] = Query(None, ge=1),
):
    """Eventos do mais recente para o mais antigo. Paginação: passe next_cursor em cursor."""
    f = events_svc.EventFilter.from_params(period=period, start=start, end=end, user=user_id, hostname=hostname,
                                           application=application, entity=entity, severity=severity,
                                           decision=decision, event_type=event_type, agent_id=agent_id)
    rows, total = events_svc.search(db, f, limit=limit_ + 1, before_id=cursor, by_id=True)
    more = len(rows) > limit_
    rows = rows[:limit_]
    out = {"events": [events_svc.to_dict(e) for e in rows], "next_cursor": rows[-1].id if more and rows else None}
    if total is not None:
        out["total"] = total
    return out


@router.get("/events/{event_id}")
def get_event(event_id: str, user: AdminUser = Depends(query_user), db=Depends(get_db)):
    e = db.scalars(select(Event).where(Event.event_id == event_id[:36])).first()
    if e is None:
        raise HTTPException(404)
    return events_svc.to_dict(e)


@router.get("/agents")
def list_agents(request: Request, user: AdminUser = Depends(query_user), db=Depends(get_db)):
    latest = bundle_svc.latest(db)
    now = utcnow()
    out = []
    for a in db.scalars(select(Agent).order_by(Agent.hostname)):
        seen = _aware(a.last_seen)
        out.append({
            "agent_id": a.id, "hostname": a.hostname, "agent_version": a.agent_version, "revoked": a.revoked,
            "created_at": _aware(a.created_at).isoformat(), "last_seen": seen.isoformat() if seen else None,
            "online": bool(seen and (now - seen).total_seconds() <= 600),
            "policy_sequence": a.policy_sequence, "policy_current": bool(latest and a.policy_sequence == latest.sequence),
            "policy_source": a.policy_source, "queue_size": a.queue_size, "events_dropped": a.events_dropped,
            "models_loaded": a.models_loaded,
        })
    return {"agents": out, "latest_policy_sequence": latest.sequence if latest else None}
