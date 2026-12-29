"""Migrações do banco (Alembic), aplicadas na inicialização do servidor.

- Banco novo: cria o esquema pela revisão inicial.
- Banco criado antes das migrações (versões com create_all): completa as
  tabelas que faltam, marca a revisão atual e preenche os tipos detectados
  dos eventos antigos.
- PostgreSQL: trava consultiva impede duas instâncias migrando ao mesmo tempo.
"""
from __future__ import annotations

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select, text

from .db import Base

log = logging.getLogger("ai_dlp.server")
HERE = Path(__file__).resolve().parent
LOCK_ID = 0x41494450  # "AIDP"


def alembic_config(connection=None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(HERE / "migrations"))
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def upgrade(engine) -> None:
    with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": LOCK_ID})
        tables = set(inspect(conn).get_table_names())
        cfg = alembic_config(conn)
        if "alembic_version" not in tables and "events" in tables:
            log.info("banco anterior às migrações: completando esquema e marcando revisão")
            Base.metadata.create_all(conn)
            _add_missing_columns(conn)
            command.stamp(cfg, "head")
            _backfill_entities(conn)
        else:
            command.upgrade(cfg, "head")


def _add_missing_columns(conn) -> None:
    """Colunas acrescentadas depois da primeira versão (create_all não altera tabelas existentes)."""
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import Boolean, Column, false

    op = Operations(MigrationContext.configure(conn))
    insp = inspect(conn)
    for table in Base.metadata.sorted_tables:
        have = {c["name"] for c in insp.get_columns(table.name)}
        for col in table.columns:
            if col.name in have:
                continue
            extra = {"server_default": false()} if isinstance(col.type, Boolean) else {}
            op.add_column(table.name, Column(col.name, col.type, nullable=True, **extra))
            log.info("coluna acrescentada: %s.%s", table.name, col.name)


def _backfill_entities(conn) -> None:
    from .models import Event, EventEntity

    done = {r[0] for r in conn.execute(select(EventEntity.event_pk).distinct())}
    rows = []
    for pk, ents in conn.execute(select(Event.id, Event.entities)):
        if pk in done:
            continue
        for e in ents or []:
            if isinstance(e, dict) and isinstance(e.get("type"), str):
                rows.append({"event_pk": pk, "entity_type": e["type"][:64], "count": int(e.get("count") or 1)})
    if rows:
        conn.execute(EventEntity.__table__.insert(), rows)
    log.info("tipos detectados preenchidos para %d registros", len(rows))
