"""Servidor interno AI-DLP (FastAPI).

    uvicorn server.main:app --host 0.0.0.0 --port 8443 \\
        --ssl-keyfile tls.key --ssl-certfile tls.crt

Variáveis: AIDLP_DATA_DIR, AIDLP_DATABASE_URL, AIDLP_SIGNING_KEY_FILE,
AIDLP_COOKIE_SECURE, AIDLP_SESSION_HOURS (ver server/settings.py).
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from pathlib import Path

from fastapi import FastAPI, Request
from starlette.concurrency import run_in_threadpool
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select
from starlette.exceptions import HTTPException as StarletteHTTPException

from .api.agent_api import router as agent_router
from .api.ext_api import router as ext_router
from .api.query_api import router as query_router
from .dashboard.routes import router as dashboard_router
from .dashboard.routes import templates
from . import migrate
from .db import make_engine, make_sessionmaker
from .models import AuditLog, PolicyVersion, Rule
from .security import load_or_create_signing_key, public_key_b64
from .services import bundle as bundle_svc
from .services import destinations as destinations_svc
from .services import events as events_svc
from .services.ratelimit import RateLimiter
from .settings import SERVER_VERSION, Settings

log = logging.getLogger("ai_dlp.server")
HERE = Path(__file__).resolve().parent

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


def _seed(app: FastAPI) -> None:
    """Primeira execução: importa as regras de exemplo do repositório e
    publica a versão 1 assinada (agentes precisam de uma política vigente)."""
    st = app.state
    with st.Session() as db:
        if destinations_svc.seed(db):  # catálogo inicial (Fase 8), independente da 1ª publicação
            db.commit()
        if db.scalar(select(func.count(PolicyVersion.sequence))):
            return
        if not db.scalar(select(func.count(Rule.id))):
            base_rec = json.loads(st.settings.base_recognizers.read_text(encoding="utf-8"))
            for item in base_rec.get("custom_recognizers", []):
                ent = item["entity"]
                pol = st.base_policy["entities"].get(ent, {})
                db.add(Rule(
                    entity=ent, name=item.get("name", ent), description="Importada de policies/recognizers.json (exemplo).",
                    patterns=item.get("patterns", []), deny_list=item.get("deny_list", []), context=item.get("context", []),
                    action=pol.get("action", "BLOCK"), severity=pol.get("severity", "MEDIUM"),
                    category=pol.get("category", "CORPORATE_CRITICAL"), min_score=pol.get("min_score", 0.5),
                    enabled=item.get("enabled", True), created_by="system", updated_by="system",
                ))
            db.flush()
        # as regras importadas saem da política base (passam a ser gerenciadas no painel)
        for r in db.scalars(select(Rule)):
            st.base_policy["entities"].pop(r.entity, None)
        content = bundle_svc.build_content(db, st.base_policy)
        pv = bundle_svc.publish(db, content, st.signing_key, "system", "Versão inicial")
        db.add(AuditLog(actor="system", action="policy.publish", target=str(pv.sequence), detail={"initial": True}))
        db.commit()


PURGE_INTERVAL_S = 6 * 3600


def run_purge(app: FastAPI) -> int:
    with app.state.Session() as db:
        n = events_svc.purge(db, app.state.settings.event_retention_days)
        if n:
            from .api.agent_api import request_audit
            request_audit(db, "system", "events.purge", str(n), {"retention_days": app.state.settings.event_retention_days})
            db.commit()
            log.info("retenção: %d eventos apagados", n)
        return n


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    async def loop():
        while True:
            try:
                await run_in_threadpool(run_purge, app)
            except Exception:  # noqa: BLE001 - nunca derruba o servidor
                log.exception("falha na limpeza de eventos")
            await asyncio.sleep(PURGE_INTERVAL_S)

    task = asyncio.create_task(loop())
    try:
        yield
    finally:
        task.cancel()


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    app = FastAPI(title="AI-DLP Server", version=SERVER_VERSION, docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    st = app.state
    st.limiter = RateLimiter()
    st.settings = settings
    st.engine = make_engine(settings.database_url)
    migrate.upgrade(st.engine)
    st.Session = make_sessionmaker(st.engine)
    st.signing_key = load_or_create_signing_key(settings.signing_key_file)
    st.catalog = json.loads(settings.catalog.read_text(encoding="utf-8"))
    st.base_policy = json.loads(settings.base_policy.read_text(encoding="utf-8"))
    with st.Session() as db:
        for r in db.scalars(select(Rule)):  # regras do painel não vêm da base
            st.base_policy["entities"].pop(r.entity, None)
    _seed(app)
    log.info("policy signing public key: %s", public_key_b64(st.signing_key))

    app.include_router(query_router)  # antes: GET /api/v1/events não colide com o POST dos agentes
    app.include_router(agent_router)
    app.include_router(dashboard_router)
    app.include_router(ext_router)
    app.mount("/static", StaticFiles(directory=str(HERE / "dashboard" / "static")), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        if settings.cookie_secure:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return resp

    @app.exception_handler(StarletteHTTPException)
    async def http_errors(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 303:
            from fastapi.responses import RedirectResponse
            return RedirectResponse(exc.headers["Location"], status_code=303)
        if request.url.path.startswith("/api/") or request.url.path.startswith("/admin/api/"):
            from fastapi.responses import JSONResponse
            return JSONResponse({"detail": exc.detail if isinstance(exc.detail, str) else None}, status_code=exc.status_code,
                                headers=getattr(exc, "headers", None))
        msg = exc.detail if isinstance(exc.detail, str) and exc.status_code < 500 else "Não foi possível concluir a ação."
        if exc.status_code == 404:
            msg = "Página não encontrada."
        return templates.TemplateResponse(request, "message.html", {"ctx": None, "csrf": "", "message": msg},
                                          status_code=exc.status_code)

    return app





def get_app() -> FastAPI:  # usado por: uvicorn --factory server.main:get_app
    return create_app()
