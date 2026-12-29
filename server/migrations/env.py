"""Ambiente do Alembic.

Uso normal: o servidor aplica as migrações sozinho na inicialização
(server/migrate.py). Para criar uma nova revisão depois de mudar models.py:

    AIDLP_DATABASE_URL=sqlite:///tmp/x.db alembic -c server/alembic.ini upgrade head
    AIDLP_DATABASE_URL=sqlite:///tmp/x.db alembic -c server/alembic.ini revision --autogenerate -m "descrição"
"""
from __future__ import annotations

from alembic import context
from sqlalchemy import pool

from server import models  # noqa: F401  (registra as tabelas)
from server.db import Base, make_engine
from server.settings import Settings

config = context.config
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(url=Settings.from_env().database_url, target_metadata=target_metadata,
                      literal_binds=True, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    conn = config.attributes.get("connection")
    if conn is not None:  # chamado por server/migrate.py
        _run(conn)
        return
    engine = make_engine(Settings.from_env().database_url)
    with engine.connect() as connection:
        _run(connection)
    engine.dispose()


def _run(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata,
                      render_as_batch=connection.dialect.name == "sqlite", compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
