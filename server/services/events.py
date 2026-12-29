"""Consulta, agregação e retenção de eventos (painel e API de consulta).

Somente metadados: nenhum campo de evento contém conteúdo inspecionado.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, func, select

from ..models import Agent, Event, EventEntity, utcnow

PERIODS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30), "90d": timedelta(days=90)}
DECISIONS = ["BLOCK", "REVIEW", "SANITIZE", "ALLOW"]
SEVERITIES = ["critical", "high", "medium", "low", "info"]
LOCAL_TZ = timezone(timedelta(hours=-3))  # horário de Brasília (sem horário de verão desde 2019)
MAX_TEXT = 256
FILE_CHANNELS = ("file", "image")  # anexos (extensão) e arquivos lidos (hooks)


def _aware(dt):
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


@dataclass
class EventFilter:
    since: Optional[datetime] = None
    until: Optional[datetime] = None
    user: str = ""
    hostname: str = ""
    application: str = ""
    entity: str = ""
    severity: str = ""
    decision: str = ""
    event_type: str = ""
    agent_id: str = ""
    content: str = ""   # "mensagens", "arquivos" ou o formato do arquivo (pdf, docx, xlsx...)

    @classmethod
    def from_params(cls, *, period: str = "", start: str = "", end: str = "", **kw) -> "EventFilter":
        """period (24h/7d/30d/90d) ou start/end (AAAA-MM-DD, dias em horário local)."""
        f = cls(**{k: (v or "").strip()[:MAX_TEXT] for k, v in kw.items() if k in cls.__dataclass_fields__})
        if f.severity and f.severity not in SEVERITIES:
            f.severity = ""
        if f.decision and f.decision not in DECISIONS:
            f.decision = ""
        s, e = parse_day(start), parse_day(end)
        if s or e:
            f.since = datetime.combine(s, datetime.min.time(), LOCAL_TZ) if s else None
            f.until = datetime.combine(e + timedelta(days=1), datetime.min.time(), LOCAL_TZ) if e else None
        elif period in PERIODS:
            f.since = utcnow() - PERIODS[period]
        return f

    def apply(self, q):
        if self.since:
            q = q.where(Event.received_at >= self.since)
        if self.until:
            q = q.where(Event.received_at < self.until)
        for col, val in ((Event.user_id, self.user), (Event.hostname, self.hostname)):
            if val:  # busca parcial, sem diferenciar maiúsculas
                q = q.where(func.lower(col).contains(val.lower(), autoescape=True))
        for col, val in ((Event.application, self.application), (Event.severity, self.severity),
                         (Event.decision, self.decision), (Event.event_type, self.event_type),
                         (Event.agent_id, self.agent_id)):
            if val:
                q = q.where(col == val)
        if self.content == "mensagens":
            q = q.where(Event.channel.not_in(FILE_CHANNELS))
        elif self.content == "arquivos":
            q = q.where(Event.channel.in_(FILE_CHANNELS))
        elif self.content:
            q = q.where(Event.channel.in_(FILE_CHANNELS), Event.content_type == self.content)
        if self.entity:
            q = q.where(Event.id.in_(select(EventEntity.event_pk).where(EventEntity.entity_type == self.entity)))
        return q


def parse_day(s: str) -> Optional[date]:
    try:
        return date.fromisoformat((s or "").strip()) if s else None
    except ValueError:
        return None


def search(db, f: EventFilter, *, limit: int = 50, offset: int = 0, before_id: Optional[int] = None,
           by_id: bool = False):
    """Painel: por data de recebimento. API (cursor): por ordem de chegada (id), estável para paginar."""
    q = f.apply(select(Event))
    if before_id:
        q = q.where(Event.id < before_id)
    total = db.scalar(f.apply(select(func.count(Event.id)))) if before_id is None else None
    order = (Event.id.desc(),) if by_id else (Event.received_at.desc(), Event.id.desc())
    rows = db.scalars(q.order_by(*order).offset(offset).limit(limit)).all()
    return rows, total


def options(db) -> dict:
    """Valores existentes para os filtros (listas curtas)."""
    apps = [a for (a,) in db.execute(select(Event.application).distinct().order_by(Event.application))]
    ents = [e for (e,) in db.execute(select(EventEntity.entity_type).distinct().order_by(EventEntity.entity_type))]
    kinds = [k for (k,) in db.execute(select(Event.content_type).where(Event.channel.in_(FILE_CHANNELS))
                                       .distinct().order_by(Event.content_type))]
    return {"applications": apps, "entities": ents, "severities": SEVERITIES, "decisions": DECISIONS,
            "file_kinds": kinds}


# ----------------------------------------------------------------- visão geral
@dataclass
class Overview:
    period: str
    since: datetime
    total: int = 0
    by_decision: dict = field(default_factory=dict)
    daily: list = field(default_factory=list)          # [{day, label, total, BLOCK, REVIEW, SANITIZE, ALLOW}]
    by_entity: list = field(default_factory=list)      # [(tipo, eventos)]
    by_application: list = field(default_factory=list)
    by_file_kind: list = field(default_factory=list)   # [(formato, eventos)] só de arquivos
    by_severity: list = field(default_factory=list)
    top_users: list = field(default_factory=list)
    top_hosts: list = field(default_factory=list)
    bypass: int = 0
    failures: int = 0


def overview(db, period: str) -> Overview:
    period = period if period in PERIODS else "7d"
    now = utcnow()
    since = now - PERIODS[period]
    ov = Overview(period=period, since=since)
    base = Event.received_at >= since

    for d, n in db.execute(select(Event.decision, func.count()).where(base).group_by(Event.decision)):
        ov.by_decision[d] = n
    ov.total = sum(ov.by_decision.values())

    # série diária em horário local (agregada em Python: portável entre SQLite e PostgreSQL)
    days = 1 if period == "24h" else PERIODS[period].days
    if period == "24h":
        buckets = [(now - timedelta(hours=23 - i)).astimezone(LOCAL_TZ).replace(minute=0, second=0, microsecond=0)
                   for i in range(24)]
        key = lambda dt: dt.astimezone(LOCAL_TZ).replace(minute=0, second=0, microsecond=0)  # noqa: E731
        label = lambda b: b.strftime("%H h")  # noqa: E731
    else:
        today = now.astimezone(LOCAL_TZ).date()
        buckets = [today - timedelta(days=days - 1 - i) for i in range(days)]
        key = lambda dt: dt.astimezone(LOCAL_TZ).date()  # noqa: E731
        label = lambda b: b.strftime("%d/%m")  # noqa: E731
    series = {b: {"label": label(b), "total": 0, **{d: 0 for d in DECISIONS}} for b in buckets}
    for at, dec in db.execute(select(Event.received_at, Event.decision).where(base)):
        k = key(_aware(at))
        if k in series:
            series[k]["total"] += 1
            series[k][dec] = series[k].get(dec, 0) + 1
    ov.daily = list(series.values())

    def top(col, n=8):
        return [(v, c) for v, c in db.execute(
            select(col, func.count()).where(base).group_by(col).order_by(func.count().desc(), col).limit(n))]

    ov.by_entity = [(t, c) for t, c in db.execute(
        select(EventEntity.entity_type, func.count(func.distinct(EventEntity.event_pk)))
        .join(Event, Event.id == EventEntity.event_pk).where(base)
        .group_by(EventEntity.entity_type).order_by(func.count(func.distinct(EventEntity.event_pk)).desc(),
                                                    EventEntity.entity_type).limit(10))]
    ov.by_application = top(Event.application)
    ov.by_file_kind = [(v, c) for v, c in db.execute(
        select(Event.content_type, func.count()).where(base, Event.channel.in_(FILE_CHANNELS))
        .group_by(Event.content_type).order_by(func.count().desc(), Event.content_type).limit(10))]
    sev = dict(top(Event.severity, 10))
    ov.by_severity = [(s, sev[s]) for s in SEVERITIES if sev.get(s)]
    ov.top_users = top(Event.user_id, 5)
    ov.top_hosts = top(Event.hostname, 5)
    ov.bypass = db.scalar(select(func.count()).where(base, Event.event_type == "POSSIBLE_BYPASS")) or 0
    ov.failures = db.scalar(select(func.count()).where(base, Event.event_type == "FAILURE")) or 0
    return ov


# --------------------------------------------------------------- saúde agentes
STALE_HOURS = 24


def agent_health(db, latest_sequence: Optional[int], online_minutes: int = 10) -> dict:
    now = utcnow()
    agents = db.scalars(select(Agent).where(Agent.revoked.is_(False))).all()
    online = [a for a in agents if a.last_seen and _aware(a.last_seen) >= now - timedelta(minutes=online_minutes)]
    stale = sorted([a for a in agents if not a.last_seen or _aware(a.last_seen) < now - timedelta(hours=STALE_HOURS)],
                   key=lambda a: _aware(a.last_seen) or datetime.min.replace(tzinfo=timezone.utc))
    dropped = [a for a in agents if (a.events_dropped or 0) > 0]
    outdated = [a for a in agents if latest_sequence and a.policy_sequence is not None
                and a.policy_sequence < latest_sequence and a in online]
    backlog = [a for a in agents if (a.queue_size or 0) >= 500]
    tampered = [a for a in agents if a.integrity == "modified"]
    return {"total": len(agents), "online": len(online), "stale": stale, "dropped": dropped,
            "outdated": outdated, "backlog": backlog, "tampered": tampered}


# ------------------------------------------------------------------- retenção
def purge(db, retention_days: int) -> int:
    """Apaga eventos mais antigos que a retenção. Devolve quantos apagou."""
    if retention_days <= 0:
        return 0
    cut = utcnow() - timedelta(days=retention_days)
    old = select(Event.id).where(Event.received_at < cut)
    db.execute(delete(EventEntity).where(EventEntity.event_pk.in_(old)))
    n = db.execute(delete(Event).where(Event.received_at < cut)).rowcount or 0
    db.commit()
    return n


def to_dict(e: Event) -> dict:
    return {
        "event_id": e.event_id, "received_at": _aware(e.received_at).isoformat(), "timestamp": e.timestamp,
        "agent_id": e.agent_id, "hostname": e.hostname, "user_id": e.user_id, "event_type": e.event_type,
        "application": e.application, "destination": e.destination, "channel": e.channel,
        "content_type": e.content_type, "detected_entities": e.entities, "severity": e.severity,
        "decision": e.decision, "reason": e.reason, "result": e.result, "policy_id": e.policy_id,
        "policy_version": e.policy_version, "scanner_version": e.scanner_version, "duration_ms": e.duration_ms,
    }
