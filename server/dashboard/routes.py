"""Painel administrativo (HTML no servidor + JS mínimo, sem scripts inline).

Segurança: sessão em cookie HttpOnly/SameSite=Strict (Secure em produção),
token CSRF em todo POST, papéis admin (altera) e viewer (só lê), bloqueio
após 5 tentativas de login e auditoria de toda ação administrativa.
"""
from __future__ import annotations

import json
import re
from datetime import timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select

from ..api.agent_api import client_ip, get_db, limit, request_audit
from ..api.query_api import TOKEN_PREFIX
from ..models import (ActionOverride, AdminSession, AdminUser, Agent, ApiToken, AuditLog, EnrollmentToken, Event,
                      PolicyVersion, Rule, RuleImport, RuleTestCase, utcnow)
from ..models import Destination, DomainObservation
from ..security import hash_password, new_secret, public_key_b64, sha256_hex, verify_password
from ..services import bundle as bundle_svc
from ..services import events as events_svc
from ..services import rules as rules_svc
from ..services import training as training_svc
from ..services import destinations as dest_svc
from . import charts
from .. import ldap_auth

HERE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(HERE / "templates"))
router = APIRouter()
COOKIE = "aidlp_session"
MAX_FAILED = 5
LOCK_MINUTES = 15
ONLINE_MINUTES = 10


def _aware(dt):
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def fmt_dt(dt) -> str:
    if not dt:
        return "—"
    dt = _aware(dt).astimezone(timezone(timedelta(hours=-3)))
    return dt.strftime("%d/%m/%Y %H:%M")


templates.env.filters["dt"] = fmt_dt
templates.env.filters["n"] = charts.fmt

# Rótulos em português para o painel (os códigos continuam visíveis nos detalhes).
ENTITY_LABELS = {
    "CPF": "CPF", "CNPJ": "CNPJ", "EMAIL_ADDRESS": "E-mail", "BR_PHONE": "Telefone", "PERSON": "Nome de pessoa",
    "LOCATION": "Local", "BR_ADDRESS": "Endereço", "BR_CEP": "CEP", "CREDIT_CARD": "Cartão de crédito",
    "BR_BANK_ACCOUNT": "Dados bancários", "SECRET": "Senha/credencial", "API_KEY": "Chave de API",
    "ACCESS_TOKEN": "Token de acesso", "PRIVATE_KEY": "Chave privada", "CONNECTION_STRING": "String de conexão",
    "PASSWORD_CANDIDATE": "Possível senha", "HIGH_ENTROPY_STRING": "Possível chave/token",
}
APP_LABELS = {"chatgpt": "ChatGPT", "claude": "Claude", "gemini": "Gemini", "agent": "Agente",
              "claude-code": "Claude Code"}
# formato do conteúdo inspecionado (content_type dos eventos)
CONTENT_LABELS = {"text": "Texto", "csv": "CSV", "rtf": "RTF", "docx": "Word", "xlsx": "Excel", "pptx": "PowerPoint",
                  "pdf": "PDF", "odf": "OpenDocument", "image": "Imagem", "zip": "Compactado",
                  "ole": "Office antigo ou protegido", "binary": "Binário", "file": "Arquivo"}
CHANNEL_LABELS = {"message": "Mensagem", "paste": "Texto colado", "prompt": "Prompt", "output": "Saída de ferramenta",
                  "action": "Ação de ferramenta", "file": "Arquivo", "image": "Imagem colada"}
DECISION_LABELS = {"BLOCK": "Bloqueado", "REVIEW": "Retido", "SANITIZE": "Sanitizado", "ALLOW": "Permitido"}
SEVERITY_LABELS = {"critical": "Crítica", "high": "Alta", "medium": "Média", "low": "Baixa", "info": "Informativa"}
EVENT_TYPE_LABELS = {"INSPECTION": "Inspeção", "SANITIZATION": "Sanitização", "BLOCK": "Bloqueio", "REVIEW": "Revisão",
                     "FAILURE": "Falha", "POSSIBLE_BYPASS": "Possível contorno"}
templates.env.globals.update(ENTITY_LABELS=ENTITY_LABELS, APP_LABELS=APP_LABELS, DECISION_LABELS=DECISION_LABELS,
                             SEVERITY_LABELS=SEVERITY_LABELS, EVENT_TYPE_LABELS=EVENT_TYPE_LABELS,
                             CONTENT_LABELS=CONTENT_LABELS, CHANNEL_LABELS=CHANNEL_LABELS,
                             FILE_CHANNELS=events_svc.FILE_CHANNELS)
MIN_PASSWORD = 12


# ------------------------------------------------------------------- sessão
class Ctx:
    def __init__(self, user: AdminUser, session: AdminSession):
        self.user, self.session = user, session

    @property
    def is_admin(self) -> bool:
        return self.user.role == "admin"


def current(request: Request, db=Depends(get_db)) -> Optional[Ctx]:
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    s = db.get(AdminSession, sha256_hex(token))
    if s is None or _aware(s.expires_at) < utcnow():
        return None
    user = db.get(AdminUser, s.user_id)
    if user is None or not user.active:
        return None
    return Ctx(user, s)


def need_login(request: Request, ctx: Optional[Ctx] = Depends(current)) -> Ctx:
    if ctx is None:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    # senha provisória: só a tela de troca (e sair) até definir uma nova
    if ctx.user.must_change_password and request.url.path not in ("/admin/conta", "/admin/conta/senha", "/logout"):
        raise HTTPException(status_code=303, headers={"Location": "/admin/conta"})
    return ctx


def need_admin(ctx: Ctx = Depends(need_login)) -> Ctx:
    if not ctx.is_admin:
        raise HTTPException(403, "Somente administradores podem fazer esta alteração.")
    return ctx


def check_csrf(request: Request, ctx: Ctx, form_token: Optional[str] = None) -> None:
    token = form_token or request.headers.get("x-csrf-token", "")
    if not token or token != ctx.session.csrf:
        raise HTTPException(403, "Sessão expirada. Recarregue a página.")


def render(request: Request, name: str, ctx: Optional[Ctx], **kw) -> HTMLResponse:
    kw.setdefault("active", "")
    return templates.TemplateResponse(request, name, {"ctx": ctx, "csrf": ctx.session.csrf if ctx else "", **kw},
                                      headers={"Cache-Control": "no-store"})


def audit(db, ctx: Ctx, action: str, target: str = "", detail: Optional[dict] = None) -> None:
    request_audit(db, ctx.user.username, action, target, detail)


# ------------------------------------------------------------------- login
@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db=Depends(get_db)):
    no_admins = db.scalar(select(func.count(AdminUser.id))) == 0
    return render(request, "login.html", None, error=None, no_admins=no_admins,
                  ad=request.app.state.settings.ldap is not None)


def _start_session(request: Request, db, user: AdminUser, now) -> RedirectResponse:
    st = request.app.state.settings
    user.failed_logins = 0
    user.locked_until = None
    user.last_login = now
    token = new_secret()
    db.add(AdminSession(token_hash=sha256_hex(token), user_id=user.id, csrf=new_secret(24),
                        expires_at=now + timedelta(hours=st.session_hours)))
    request_audit(db, user.username, "admin.login", "", {"source": user.auth_source})
    db.commit()
    resp = RedirectResponse("/admin/conta" if user.must_change_password else "/admin", status_code=303)
    resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=st.cookie_secure,
                    max_age=st.session_hours * 3600)
    return resp


def _failed(db, user: Optional[AdminUser], name: str, now) -> None:
    if user is not None:
        user.failed_logins += 1
        if user.failed_logins >= MAX_FAILED:
            user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
            user.failed_logins = 0
    request_audit(db, name[:64], "admin.login_failed")
    db.commit()


def _login_error(request: Request, error: str, status: int = 401):
    return templates.TemplateResponse(request, "login.html", {"ctx": None, "csrf": "", "error": error, "no_admins": False,
                                                              "ad": request.app.state.settings.ldap is not None},
                                      status_code=status)


@router.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), db=Depends(get_db)):
    """Conta local (emergência) primeiro; senão, Active Directory (se configurado)."""
    st = request.app.state.settings
    limit(request, "login:" + client_ip(request), st.rate_login_per_min)
    name = username.strip()
    now = utcnow()
    bad = "Usuário ou senha incorretos."
    locked = f"Acesso bloqueado temporariamente após {MAX_FAILED} tentativas. Tente em alguns minutos."

    user = db.scalars(select(AdminUser).where(AdminUser.username == name, AdminUser.auth_source == "local")).first()
    if user is None and st.ldap is not None:
        upn = ldap_auth.normalize(st.ldap, name)
        rec = db.scalars(select(AdminUser).where(func.lower(AdminUser.username) == upn)).first() if upn else None
        if rec is not None and rec.auth_source == "local":
            user = rec
        else:
            return _login_ad(request, db, rec, name, password, now)
    if user is None:
        _failed(db, None, name, now)
        return _login_error(request, bad)
    if user.locked_until and _aware(user.locked_until) > now:
        return _login_error(request, locked)
    if user.active and verify_password(password, user.password_hash):
        return _start_session(request, db, user, now)
    _failed(db, user, name, now)
    return _login_error(request, bad)


def _login_ad(request: Request, db, rec: Optional[AdminUser], name: str, password: str, now):
    st = request.app.state.settings
    if rec is not None and rec.locked_until and _aware(rec.locked_until) > now:
        return _login_error(request, f"Acesso bloqueado temporariamente após {MAX_FAILED} tentativas. "
                                     "Tente em alguns minutos.")
    r = ldap_auth.authenticate(st.ldap, name, password)
    if r.status == "unavailable":
        request_audit(db, (r.upn or name)[:64], "admin.login_ad_unavailable")
        db.commit()
        return _login_error(request, "Não foi possível validar a conta no Active Directory agora. "
                                     "Tente de novo em instantes ou use uma conta local de emergência.", 503)
    if r.status == "invalid":
        _failed(db, rec, r.upn or name, now)
        return _login_error(request, "Usuário ou senha incorretos.")
    if r.status == "forbidden":
        if rec is not None:  # saiu dos grupos: encerra sessões abertas
            db.execute(AdminSession.__table__.delete().where(AdminSession.user_id == rec.id))
        request_audit(db, r.upn[:64], "admin.login_denied", "", {"reason": "not_in_groups"})
        db.commit()
        return _login_error(request, "Sua conta do Active Directory não está nos grupos de acesso ao painel. "
                                     "Peça a inclusão à equipe de Segurança da Informação.", 403)
    if rec is None:
        rec = AdminUser(username=r.upn, password_hash="!ad", role=r.role, auth_source="ad",
                        display_name=r.display_name or None, failed_logins=0)
        db.add(rec)
        db.flush()
        request_audit(db, "ad", "user.create", r.upn, {"role": r.role, "source": "ad"})
    elif not rec.active:
        request_audit(db, r.upn[:64], "admin.login_denied", "", {"reason": "disabled_in_panel"})
        db.commit()
        return _login_error(request, "Esta conta foi desativada no painel. Fale com um administrador.", 403)
    else:
        if rec.role != r.role:
            request_audit(db, "ad", "user.role", rec.username, {"role": r.role, "source": "ad_groups"})
        rec.role = r.role
        rec.display_name = r.display_name or rec.display_name
    return _start_session(request, db, rec, now)


@router.post("/logout")
def logout(request: Request, csrf: str = Form(""), ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    db.delete(db.merge(ctx.session))
    db.commit()
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


@router.get("/")
def root():
    return RedirectResponse("/admin", status_code=303)


# --------------------------------------------------------------- visão geral
@router.get("/admin", response_class=HTMLResponse)
def overview_page(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db), period: str = "7d"):
    ov = events_svc.overview(db, period)
    latest = bundle_svc.latest(db)
    health = events_svc.agent_health(db, latest.sequence if latest else None, ONLINE_MINUTES)
    treat = {d.key: d.treatment for d in db.scalars(select(Destination).where(Destination.status == "approved"))}
    inv = dest_svc.inventory_summary(db)
    health["tools_unprotected"] = [e for e in inv if e["key"] in dest_svc.HOOK_TOOLS and e["machines"] > e["protected"]]
    health["tools_blocked"] = [e for e in inv if treat.get(e["key"]) == "block"]
    q = f"period={ov.period}"
    daily_pts = [(d["label"], d["total"]) for d in ov.daily]
    dmax = max([max(d["BLOCK"], d["REVIEW"], d["SANITIZE"]) for d in ov.daily] + [0])
    small = {dec: charts.columns([(d["label"], d[dec]) for d in ov.daily], title=f"{DECISION_LABELS[dec]} por período",
                                 height=110, width=340, ymax=dmax, compact=True)
             for dec in ("BLOCK", "REVIEW", "SANITIZE")}
    g = {
        "daily": charts.columns(daily_pts, title="Eventos por período"),
        "entity": charts.ranked(ov.by_entity, title="Eventos por tipo de dado", labels=ENTITY_LABELS,
                                link=f"/admin/eventos?{q}&entity={{key}}"),
        "app": charts.ranked(ov.by_application, title="Eventos por aplicação", labels=APP_LABELS,
                             link=f"/admin/eventos?{q}&application={{key}}"),
        "files": charts.ranked(ov.by_file_kind, title="Arquivos por formato", labels=CONTENT_LABELS,
                               link=f"/admin/eventos?{q}&content={{key}}"),
        "severity": charts.ranked(ov.by_severity, title="Eventos por severidade", labels=SEVERITY_LABELS,
                                  link=f"/admin/eventos?{q}&severity={{key}}"),
        "users": charts.ranked(ov.top_users, title="Usuários com mais eventos", link=f"/admin/eventos?{q}&user={{key}}"),
        "hosts": charts.ranked(ov.top_hosts, title="Máquinas com mais eventos", link=f"/admin/eventos?{q}&hostname={{key}}"),
    }
    return render(request, "overview.html", ctx, active="visao", ov=ov, g=g, small=small, health=health,
                  periods=list(events_svc.PERIODS), latest=latest)


# ------------------------------------------------------------------- regras
def _builtin(request: Request, db) -> list:
    st = request.app.state
    overrides = {o.entity: o for o in db.scalars(select(ActionOverride))}
    out = []
    for e in st.catalog["entities"]:
        default = e.get("default") or {}
        ov = overrides.get(e["entity"])
        out.append({**e, "action": ov.action if ov else default.get("action", "—"),
                    "severity": ov.severity if ov else default.get("severity", "—"),
                    "default_action": default.get("action"), "overridden": bool(ov)})
    return out


def _pending(request: Request, db) -> bool:
    return bundle_svc.has_unpublished_changes(db, request.app.state.base_policy)


@router.get("/admin/regras", response_class=HTMLResponse)
def rules_page(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    custom = db.scalars(select(Rule).order_by(Rule.entity)).all()
    return render(request, "rules.html", ctx, active="regras", builtin=_builtin(request, db), custom=custom,
                  pending=_pending(request, db), actions=rules_svc.ACTIONS, severities=rules_svc.SEVERITIES)


@router.post("/admin/regras/nativas/{entity}")
def builtin_override(entity: str, request: Request, action: str = Form(...), severity: str = Form(...),
                     csrf: str = Form(""), ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    known = {e["entity"]: e for e in request.app.state.catalog["entities"]}
    if entity not in known or action not in rules_svc.ACTIONS or severity not in rules_svc.SEVERITIES:
        raise HTTPException(400)
    if entity in ("API_KEY", "ACCESS_TOKEN", "PRIVATE_KEY", "CONNECTION_STRING", "SECRET") and action != "BLOCK":
        raise HTTPException(400, "Credenciais e segredos não podem deixar de ser bloqueados.")
    default = known[entity].get("default") or {}
    ov = db.get(ActionOverride, entity)
    if action == default.get("action") and severity == default.get("severity"):
        if ov:
            db.delete(ov)
    else:
        if ov is None:
            ov = ActionOverride(entity=entity, action=action, severity=severity, updated_by=ctx.user.username)
            db.add(ov)
        ov.action, ov.severity, ov.updated_by, ov.updated_at = action, severity, ctx.user.username, utcnow()
    audit(db, ctx, "rule.builtin_override", entity, {"action": action, "severity": severity})
    db.commit()
    return RedirectResponse("/admin/regras", status_code=303)


@router.get("/admin/regras/nova", response_class=HTMLResponse)
def rule_new(request: Request, ctx: Ctx = Depends(need_admin)):
    return render(request, "rule_edit.html", ctx, active="regras", rule=None, rule_json="null",
                  actions=rules_svc.ACTIONS, severities=rules_svc.SEVERITIES, categories=rules_svc.CATEGORIES)


@router.get("/admin/regras/{rule_id}", response_class=HTMLResponse)
def rule_edit(rule_id: int, request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    r = db.get(Rule, rule_id)
    if r is None:
        raise HTTPException(404)
    data = {k: getattr(r, k) for k in ("id", "entity", "name", "description", "patterns", "deny_list", "context",
                                       "action", "severity", "category", "min_score", "enabled")}
    return render(request, "rule_edit.html", ctx, active="regras", rule=r, rule_json=json.dumps(data, ensure_ascii=False),
                  actions=rules_svc.ACTIONS, severities=rules_svc.SEVERITIES, categories=rules_svc.CATEGORIES)


def _builtin_names(request: Request) -> list:
    return [e["entity"] for e in request.app.state.catalog["entities"]] + list(request.app.state.base_policy["entities"])


@router.post("/admin/api/regras/testar")
async def rule_test(request: Request, ctx: Ctx = Depends(need_login)):
    check_csrf(request, ctx)
    data = await request.json()
    rule = rules_svc.from_form(data.get("rule") or {})
    sample = str(data.get("sample", ""))[:20000]
    errors = rules_svc.validate(rule, _builtin_names(request))
    errors = [e for e in errors if not e.startswith(("Identificador", "Nome", "Já existe"))]  # irrelevantes no teste
    if errors:
        return {"errors": errors, "matches": [], "false_positives": [], "corpus_size": 0}
    corpus = rules_svc.load_fp_corpus(str(request.app.state.settings.fp_corpus))
    return {
        "errors": [],
        "matches": [m.__dict__ for m in rules_svc.find_matches(rule, sample)],
        "false_positives": rules_svc.false_positives(rule, corpus),
        "corpus_size": len(corpus),
    }


@router.post("/admin/api/regras")
async def rule_create(request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx)
    rule = rules_svc.from_form(await request.json())
    existing = [r.entity for r in db.scalars(select(Rule))]
    errors = rules_svc.validate(rule, _builtin_names(request), existing)
    if errors:
        return JSONResponse({"errors": errors}, status_code=422)
    r = Rule(**rule.__dict__, created_by=ctx.user.username, updated_by=ctx.user.username)
    db.add(r)
    db.flush()
    audit(db, ctx, "rule.create", rule.entity, {"action": rule.action, "patterns": len(rule.patterns), "terms": len(rule.deny_list)})
    db.commit()
    return {"id": r.id}


@router.put("/admin/api/regras/{rule_id}")
async def rule_update(rule_id: int, request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx)
    r = db.get(Rule, rule_id)
    if r is None:
        raise HTTPException(404)
    rule = rules_svc.from_form(await request.json())
    rule.entity = r.entity  # identificador não muda (eventos antigos o referenciam)
    existing = [x.entity for x in db.scalars(select(Rule)) if x.id != r.id]
    errors = rules_svc.validate(rule, _builtin_names(request), existing)
    if errors:
        return JSONResponse({"errors": errors}, status_code=422)
    for k, v in rule.__dict__.items():
        setattr(r, k, v)
    r.updated_by, r.updated_at = ctx.user.username, utcnow()
    audit(db, ctx, "rule.update", r.entity, {"action": rule.action, "enabled": rule.enabled})
    db.commit()
    return {"id": r.id}


@router.post("/admin/regras/{rule_id}/excluir")
def rule_delete(rule_id: int, request: Request, csrf: str = Form(""), ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    r = db.get(Rule, rule_id)
    if r:
        audit(db, ctx, "rule.delete", r.entity)
        db.delete(r)
        db.commit()
    return RedirectResponse("/admin/regras", status_code=303)


# --------------------------------------------------------------- publicação
def _diff(request: Request, db) -> dict:
    draft = bundle_svc.build_content(db, request.app.state.base_policy)
    cur = bundle_svc.latest(db)
    old = json.loads(cur.bundle) if cur else {"policy": {"entities": {}}, "recognizers": {"custom_recognizers": []}}
    rec_new = {r["entity"]: r for r in draft["recognizers"]["custom_recognizers"]}
    rec_old = {r["entity"]: r for r in old["recognizers"]["custom_recognizers"]}
    ent_new, ent_old = draft["policy"]["entities"], old["policy"]["entities"]
    added = sorted(set(rec_new) - set(rec_old))
    removed = sorted(set(rec_old) - set(rec_new))
    changed = sorted(e for e in set(rec_new) & set(rec_old) if rec_new[e] != rec_old[e] or ent_new.get(e) != ent_old.get(e))
    actions = sorted(e for e in ent_new if e not in rec_new and e in ent_old and ent_new[e] != ent_old[e])
    cat_new = draft.get("catalog") or {}
    cat_old = old.get("catalog") or {}
    dn, do = set(cat_new.get("destinations", [])), set(cat_old.get("destinations", []))
    tn = {t["key"]: t for t in cat_new.get("tools", [])}
    to = {t["key"]: t for t in cat_old.get("tools", [])}
    catalog = {"dest_added": sorted(dn - do), "dest_removed": sorted(do - dn),
               "tools_changed": sorted(k for k in set(tn) | set(to) if tn.get(k) != to.get(k))}
    return {"added": added, "removed": removed, "changed": changed, "actions": actions, "catalog": catalog,
            "current": cur, "draft": draft}


@router.get("/admin/publicar", response_class=HTMLResponse)
def publish_page(request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    return render(request, "publish.html", ctx, active="versoes", diff=_diff(request, db), pending=_pending(request, db))


@router.post("/admin/publicar")
def publish(request: Request, comment: str = Form(""), csrf: str = Form(""), ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    if not comment.strip():
        raise HTTPException(400, "Descreva a mudança (ex.: 'nova regra de contratos').")
    d = _diff(request, db)
    pv = bundle_svc.publish(db, d["draft"], request.app.state.signing_key, ctx.user.username, comment.strip())
    audit(db, ctx, "policy.publish", str(pv.sequence),
          {"version": pv.version, "added": d["added"], "removed": d["removed"], "changed": d["changed"], "actions": d["actions"]})
    db.commit()
    return RedirectResponse("/admin/versoes", status_code=303)


@router.get("/admin/versoes", response_class=HTMLResponse)
def versions_page(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    versions = db.scalars(select(PolicyVersion).order_by(PolicyVersion.sequence.desc()).limit(50)).all()
    latest = versions[0].sequence if versions else None
    agents = db.scalars(select(Agent).where(Agent.revoked.is_(False))).all()
    online_cut = utcnow() - timedelta(minutes=ONLINE_MINUTES)
    rollout = {"total": len(agents), "latest": sum(1 for a in agents if a.policy_sequence == latest),
               "online": sum(1 for a in agents if a.last_seen and _aware(a.last_seen) >= online_cut)}
    return render(request, "versions.html", ctx, active="versoes", versions=versions, latest=latest, rollout=rollout,
                  pending=_pending(request, db))


@router.post("/admin/versoes/{seq}/republicar")
def republish(seq: int, request: Request, csrf: str = Form(""), ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    old = db.get(PolicyVersion, seq)
    if old is None:
        raise HTTPException(404)
    b = json.loads(old.bundle)
    pv = bundle_svc.publish(db, {"policy": b["policy"], "recognizers": b["recognizers"]}, request.app.state.signing_key,
                            ctx.user.username, f"Retorno ao conteúdo da versão {old.version}")
    audit(db, ctx, "policy.rollback", str(pv.sequence), {"from_sequence": seq})
    db.commit()
    return RedirectResponse("/admin/versoes", status_code=303)


# ----------------------------------------------------------------- agentes
@router.get("/admin/agentes", response_class=HTMLResponse)
def agents_page(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    agents = db.scalars(select(Agent).order_by(Agent.last_seen.desc())).all()
    latest = bundle_svc.latest(db)
    online_cut = utcnow() - timedelta(minutes=ONLINE_MINUTES)
    rows = [{"a": a, "online": bool(a.last_seen and _aware(a.last_seen) >= online_cut)} for a in agents]
    return render(request, "agents.html", ctx, active="agentes", rows=rows, latest=latest.sequence if latest else None)


@router.post("/admin/agentes/{agent_id}/revogar")
def agent_revoke(agent_id: str, request: Request, csrf: str = Form(""), ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    a = db.get(Agent, agent_id)
    if a:
        a.revoked = True
        audit(db, ctx, "agent.revoke", agent_id, {"hostname": a.hostname})
        db.commit()
    return RedirectResponse("/admin/agentes", status_code=303)


# --------------------------------------------------------------- inscrição
@router.get("/admin/inscricao", response_class=HTMLResponse)
def enrollment_page(request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    tokens = db.scalars(select(EnrollmentToken).order_by(EnrollmentToken.created_at.desc())).all()
    return render(request, "enrollment.html", ctx, active="inscricao", tokens=tokens, new_token=None, now=utcnow())


@router.post("/admin/inscricao", response_class=HTMLResponse)
def enrollment_create(request: Request, name: str = Form(...), days: int = Form(30), max_uses: int = Form(500),
                      csrf: str = Form(""), ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    if not (1 <= days <= 365) or not (1 <= max_uses <= 100000) or not name.strip():
        raise HTTPException(400, "Validade de 1 a 365 dias e de 1 a 100.000 usos.")
    token = new_secret(32)
    t = EnrollmentToken(name=name.strip()[:80], token_hash=sha256_hex(token), created_by=ctx.user.username,
                        expires_at=utcnow() + timedelta(days=days), max_uses=max_uses)
    db.add(t)
    audit(db, ctx, "enrollment.create", name.strip()[:80], {"days": days, "max_uses": max_uses})
    db.commit()
    tokens = db.scalars(select(EnrollmentToken).order_by(EnrollmentToken.created_at.desc())).all()
    return render(request, "enrollment.html", ctx, active="inscricao", tokens=tokens, new_token=token, now=utcnow())


@router.post("/admin/inscricao/{tid}/revogar")
def enrollment_revoke(tid: int, request: Request, csrf: str = Form(""), ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    t = db.get(EnrollmentToken, tid)
    if t:
        t.revoked = True
        audit(db, ctx, "enrollment.revoke", t.name)
        db.commit()
    return RedirectResponse("/admin/inscricao", status_code=303)


# --------------------------------------------------------------------- GPO
@router.get("/admin/gpo", response_class=HTMLResponse)
def gpo_page(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    latest = bundle_svc.latest(db)
    from ..api.ext_api import published
    return render(request, "gpo.html", ctx, active="gpo", latest=latest,
                  public_key=public_key_b64(request.app.state.signing_key),
                  server_url=str(request.base_url).rstrip("/"),
                  extension=published(request.app.state.settings.data_dir))


@router.get("/admin/gpo/policy_bundle.json")
def gpo_bundle(ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    latest = bundle_svc.latest(db)
    if latest is None:
        raise HTTPException(404)
    return Response(latest.bundle, media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="policy_bundle.json"'})


@router.get("/admin/gpo/{name}")
def gpo_files(name: str, request: Request, ctx: Ctx = Depends(need_login)):
    files = {"ai-dlp.admx": "ai-dlp.admx", "ai-dlp.adml": "pt-BR/ai-dlp.adml"}
    if name not in files:
        raise HTTPException(404)
    path = request.app.state.settings.admx_dir / files[name]
    return FileResponse(path, media_type="application/xml", filename=name)


# ---------------------------------------------------------------- eventos
@router.get("/admin/eventos", response_class=HTMLResponse)
def events_page(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db),
                period: str = "", start: str = "", end: str = "", user: str = "", hostname: str = "",
                application: str = "", entity: str = "", severity: str = "", decision: str = "",
                event_type: str = "", content: str = "", page: int = 1):
    if not (period or start or end):
        period = "7d"
    f = events_svc.EventFilter.from_params(period=period, start=start, end=end, user=user, hostname=hostname,
                                           application=application, entity=entity, severity=severity,
                                           decision=decision, event_type=event_type, content=content)
    per_page = 50
    page = max(1, min(page, 10000))
    rows, total = events_svc.search(db, f, limit=per_page, offset=(page - 1) * per_page)
    params = {"period": period, "start": start, "end": end, "user": user, "hostname": hostname,
              "application": application, "entity": entity, "severity": severity, "decision": decision,
              "event_type": event_type, "content": content}
    from urllib.parse import urlencode
    qs = urlencode({k: v for k, v in params.items() if v})
    pages = max(1, -(-total // per_page))
    return render(request, "events.html", ctx, active="eventos", events=rows, total=total, page=page, pages=pages,
                  f=params, qs=qs, opts=events_svc.options(db), periods=list(events_svc.PERIODS))


@router.get("/admin/eventos/{event_id}", response_class=HTMLResponse)
def event_detail(event_id: str, request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    e = db.scalars(select(Event).where(Event.event_id == event_id[:36])).first()
    if e is None:
        raise HTTPException(404, "Evento não encontrado.")
    agent = db.get(Agent, e.agent_id)
    return render(request, "event_detail.html", ctx, active="eventos", e=e, agent=agent)


@router.get("/admin/auditoria", response_class=HTMLResponse)
def audit_page(request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.at.desc()).limit(300)).all()
    return render(request, "audit.html", ctx, active="auditoria", rows=rows)


# ------------------------------------------------------------------ usuários
def _password_problem(pw: str, username: str = "") -> Optional[str]:
    if len(pw) < MIN_PASSWORD:
        return f"A senha precisa de pelo menos {MIN_PASSWORD} caracteres."
    if username and username.lower() in pw.lower():
        return "A senha não pode conter o nome de usuário."
    return None


def _active_admins(db) -> int:
    return db.scalar(select(func.count(AdminUser.id)).where(AdminUser.role == "admin", AdminUser.active.is_(True))) or 0


@router.get("/admin/usuarios", response_class=HTMLResponse)
def users_page(request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    users = db.scalars(select(AdminUser).order_by(AdminUser.username)).all()
    return render(request, "users.html", ctx, active="usuarios", users=users, error=None, created=None)


@router.post("/admin/usuarios", response_class=HTMLResponse)
def user_create(request: Request, csrf: str = Form(""), username: str = Form(""), role: str = Form("viewer"),
                ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    import re
    username = username.strip()
    error = None
    if not re.fullmatch(r"[A-Za-z0-9._@-]{3,64}", username):
        error = "Use de 3 a 64 caracteres: letras, números, ponto, hífen, sublinhado ou @."
    elif role not in ("admin", "viewer"):
        error = "Papel inválido."
    elif db.scalars(select(AdminUser).where(func.lower(AdminUser.username) == username.lower())).first():
        error = "Já existe um usuário com esse nome."
    created = None
    if not error:
        temp = new_secret(12)  # senha provisória, trocada no primeiro acesso
        db.add(AdminUser(username=username, password_hash=hash_password(temp), role=role, must_change_password=True))
        audit(db, ctx, "user.create", username, {"role": role})
        db.commit()
        created = {"username": username, "password": temp}
    users = db.scalars(select(AdminUser).order_by(AdminUser.username)).all()
    return render(request, "users.html", ctx, active="usuarios", users=users, error=error, created=created)


@router.post("/admin/usuarios/{uid}", response_class=HTMLResponse)
def user_update(uid: int, request: Request, csrf: str = Form(""), op: str = Form(""), role: str = Form(""),
                ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    u = db.get(AdminUser, uid)
    if u is None:
        raise HTTPException(404, "Usuário não encontrado.")
    error, created = None, None
    removing_admin = u.role == "admin" and u.active and (op == "deactivate" or (op == "role" and role != "admin"))
    if u.id == ctx.user.id and op in ("deactivate", "role"):
        error = "Você não pode alterar o próprio papel nem desativar a própria conta."
    elif removing_admin and _active_admins(db) <= 1:
        error = "É preciso manter pelo menos um administrador ativo."
    elif u.auth_source == "ad" and op == "role":
        error = "O papel de contas do AD vem dos grupos do AD; altere a pertença ao grupo."
    elif u.auth_source == "ad" and op == "reset":
        error = "Contas do AD trocam a senha no Windows, não no painel."
    elif op == "role" and role in ("admin", "viewer"):
        u.role = role
        audit(db, ctx, "user.role", u.username, {"role": role})
    elif op == "deactivate":
        u.active = False
        db.execute(AdminSession.__table__.delete().where(AdminSession.user_id == u.id))
        db.execute(ApiToken.__table__.update().where(ApiToken.user_id == u.id).values(revoked=True))
        audit(db, ctx, "user.deactivate", u.username)
    elif op == "activate":
        u.active = True
        audit(db, ctx, "user.activate", u.username)
    elif op == "reset":
        temp = new_secret(12)
        u.password_hash = hash_password(temp)
        u.must_change_password = True
        u.failed_logins, u.locked_until = 0, None
        db.execute(AdminSession.__table__.delete().where(AdminSession.user_id == u.id))
        audit(db, ctx, "user.reset_password", u.username)
        created = {"username": u.username, "password": temp}
    else:
        error = "Ação inválida."
    db.commit()
    users = db.scalars(select(AdminUser).order_by(AdminUser.username)).all()
    return render(request, "users.html", ctx, active="usuarios", users=users, error=error, created=created)


# --------------------------------------------------------------- minha conta
def _account(request, ctx, db, **kw):
    tokens = db.scalars(select(ApiToken).where(ApiToken.user_id == ctx.user.id).order_by(ApiToken.created_at.desc())).all()
    kw.setdefault("error", None)
    kw.setdefault("ok", None)
    kw.setdefault("new_token", None)
    return render(request, "account.html", ctx, active="conta", tokens=tokens, **kw)


@router.get("/admin/conta", response_class=HTMLResponse)
def account_page(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    return _account(request, ctx, db)


@router.post("/admin/conta/senha", response_class=HTMLResponse)
def account_password(request: Request, csrf: str = Form(""), current_password: str = Form(""),
                     new_password: str = Form(""), confirm: str = Form(""),
                     ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    limit(request, f"pwchange:{ctx.user.id}", 10)
    u = db.get(AdminUser, ctx.user.id)
    if u.auth_source != "local":
        return _account(request, ctx, db, error="Contas do AD trocam a senha no Windows (Ctrl+Alt+Del).")
    if not verify_password(current_password, u.password_hash):
        return _account(request, ctx, db, error="Senha atual incorreta.")
    if new_password != confirm:
        return _account(request, ctx, db, error="A confirmação não confere com a nova senha.")
    if new_password == current_password:
        return _account(request, ctx, db, error="A nova senha precisa ser diferente da atual.")
    problem = _password_problem(new_password, u.username)
    if problem:
        return _account(request, ctx, db, error=problem)
    u.password_hash = hash_password(new_password)
    u.must_change_password = False
    # encerra as outras sessões do usuário
    db.execute(AdminSession.__table__.delete().where(AdminSession.user_id == u.id,
                                                     AdminSession.token_hash != ctx.session.token_hash))
    audit(db, ctx, "user.change_password", u.username)
    db.commit()
    ctx.user.must_change_password = False
    return _account(request, ctx, db, ok="Senha alterada.")


@router.post("/admin/conta/tokens", response_class=HTMLResponse)
def token_create(request: Request, csrf: str = Form(""), name: str = Form(""),
                 ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    name = name.strip()[:80]
    if not name:
        return _account(request, ctx, db, error="Dê um nome ao token (ex.: integração SIEM).")
    active = db.scalar(select(func.count(ApiToken.id)).where(ApiToken.user_id == ctx.user.id, ApiToken.revoked.is_(False)))
    if active >= 10:
        return _account(request, ctx, db, error="Limite de 10 tokens ativos. Revogue um antes de criar outro.")
    token = TOKEN_PREFIX + new_secret()
    db.add(ApiToken(user_id=ctx.user.id, name=name, token_hash=sha256_hex(token)))
    audit(db, ctx, "api_token.create", name)
    db.commit()
    return _account(request, ctx, db, new_token=token)


@router.post("/admin/conta/tokens/{tid}/revogar", response_class=HTMLResponse)
def token_revoke(tid: int, request: Request, csrf: str = Form(""), ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    t = db.get(ApiToken, tid)
    if t is None or t.user_id != ctx.user.id:
        raise HTTPException(404, "Token não encontrado.")
    t.revoked = True
    audit(db, ctx, "api_token.revoke", t.name)
    db.commit()
    return _account(request, ctx, db, ok="Token revogado.")


# ---------------------------------------------------------- treinamento (IA)
def _training_page(request, ctx, db, **kw):
    cov = training_svc.coverage(db)
    imports = db.scalars(select(RuleImport).order_by(RuleImport.id.desc()).limit(10)).all()
    kw.setdefault("error", None)
    kw.setdefault("ok", None)
    stats = {"total": len(cov), "ok": sum(1 for c in cov if c["ok"]),
             "missing": sum(1 for c in cov if c["status"] == "sem regra própria"),
             "fp": sum(1 for c in cov if c["status"] == "falso positivo")}
    return render(request, "training.html", ctx, active="treinamento", coverage=cov, stats=stats, imports=imports, **kw)


@router.get("/admin/treinamento", response_class=HTMLResponse)
def training_page(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db), aplicado: str = ""):
    ok = None
    m = re.fullmatch(r"(\d+)-(\d+)-(\d+)", aplicado or "")
    if m:
        ok = (f"Importação aplicada: {m.group(1)} regra(s) nova(s), {m.group(2)} atualizada(s), {m.group(3)} caso(s). "
              "Revise e publique para chegar às máquinas.")
    return _training_page(request, ctx, db, ok=ok)


@router.get("/admin/treinamento/exportar.md")
def training_export(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    st = request.app.state
    corpus = rules_svc.load_fp_corpus(str(st.settings.fp_corpus))
    md = training_svc.export_md(db, st.catalog, corpus, user=ctx.user.username)
    audit(db, ctx, "training.export", "", {"bytes": len(md)})
    db.commit()
    name = f"aidlp-treinamento-{utcnow().strftime('%Y%m%d-%H%M')}.md"
    return Response(md, media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.post("/admin/treinamento/casos", response_class=HTMLResponse)
def training_case_add(request: Request, csrf: str = Form(""), text: str = Form(""), expect: str = Form("DETECT"),
                      entity: str = Form(""), note: str = Form(""), ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    c = training_svc._clean_case({"text": text, "expect": expect, "entity": entity, "note": note})
    if isinstance(c, str):
        return _training_page(request, ctx, db, error="Caso não incluído: " + c)
    if db.scalars(select(RuleTestCase).where(RuleTestCase.text == c["text"])).first():
        return _training_page(request, ctx, db, error="Esse caso já existe.")
    db.add(RuleTestCase(**c, source="painel", created_by=ctx.user.username))
    audit(db, ctx, "training.case_add", c["expect"], {"entity": c["entity"], "chars": len(c["text"])})
    db.commit()
    return _training_page(request, ctx, db, ok="Caso incluído.")


@router.post("/admin/treinamento/casos/{cid}/excluir", response_class=HTMLResponse)
def training_case_delete(cid: int, request: Request, csrf: str = Form(""), ctx: Ctx = Depends(need_admin),
                         db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    c = db.get(RuleTestCase, cid)
    if c:
        audit(db, ctx, "training.case_delete", c.expect, {"id": cid})
        db.delete(c)
        db.commit()
    return RedirectResponse("/admin/treinamento", status_code=303)


@router.post("/admin/treinamento/importar", response_class=HTMLResponse)
async def training_import(request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    form = await request.form()
    check_csrf(request, ctx, str(form.get("csrf", "")))
    text = str(form.get("md", "") or "")
    up = form.get("file")
    if hasattr(up, "read") and getattr(up, "filename", ""):
        raw = await up.read(training_svc.MAX_MD_BYTES + 1)
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return _training_page(request, ctx, db, error="O arquivo precisa estar em UTF-8.")
    if not text.strip():
        return _training_page(request, ctx, db, error="Envie um arquivo .md ou cole o conteúdo.")
    rules, cases, errors = training_svc.parse_md(text)
    if not rules and not cases:
        return _training_page(request, ctx, db, error=" ".join(errors))
    imp = RuleImport(content={"rules": rules, "cases": cases, "errors": errors}, created_by=ctx.user.username)
    db.add(imp)
    db.flush()
    audit(db, ctx, "training.import", str(imp.id), {"rules": len(rules), "cases": len(cases), "errors": len(errors)})
    db.commit()
    return RedirectResponse(f"/admin/treinamento/importacoes/{imp.id}", status_code=303)


def _import_report(request, db, imp: RuleImport) -> dict:
    import copy
    st = request.app.state
    c = copy.deepcopy(imp.content)
    corpus = rules_svc.load_fp_corpus(str(st.settings.fp_corpus))
    rep = training_svc.evaluate(db, c["rules"], c["cases"], _builtin_names(request), corpus)
    rep["parse_errors"] = c.get("errors", [])
    return rep


@router.get("/admin/treinamento/importacoes/{iid}", response_class=HTMLResponse)
def training_import_view(iid: int, request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    imp = db.get(RuleImport, iid)
    if imp is None:
        raise HTTPException(404, "Importação não encontrada.")
    return render(request, "training_import.html", ctx, active="treinamento", imp=imp, rep=_import_report(request, db, imp))


@router.post("/admin/treinamento/importacoes/{iid}/aplicar")
async def training_import_apply(iid: int, request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    form = await request.form()
    check_csrf(request, ctx, str(form.get("csrf", "")))
    imp = db.get(RuleImport, iid)
    if imp is None:
        raise HTTPException(404, "Importação não encontrada.")
    if imp.applied_at:
        return RedirectResponse(f"/admin/treinamento/importacoes/{iid}", status_code=303)
    rep = _import_report(request, db, imp)  # reavaliado agora: o estado pode ter mudado
    accepted = [str(x) for x in form.getlist("accept")]
    counts = training_svc.apply(db, rep, accepted, form.get("cases") == "1", ctx.user.username)
    for r in db.scalars(select(Rule)):  # regras do painel não vêm da base
        request.app.state.base_policy["entities"].pop(r.entity, None)
    imp.applied_at = utcnow()
    audit(db, ctx, "training.apply", str(iid), {**counts, "accepted": accepted[:50]})
    db.commit()
    return RedirectResponse("/admin/treinamento?aplicado=" + f"{counts['created']}-{counts['updated']}-{counts['cases']}",
                            status_code=303)



# ------------------------------------------------- destinos de IA (Fase 8)
templates.env.globals.update(DEST_LABELS=dest_svc.LABELS, dest_coverage=dest_svc.coverage)


def _dest_page(request, ctx, db, **kw):
    rows = db.scalars(select(Destination).order_by(Destination.status, Destination.kind, Destination.name)).all()
    kw.setdefault("error", None)
    kw.setdefault("ok", None)
    obs = db.scalar(select(func.count(DomainObservation.id))) or 0
    return render(request, "destinations.html", ctx, active="destinos", rows=rows, inventory=dest_svc.inventory_summary(db),
                  unclassified=dest_svc.unclassified(db, 30), observations=obs, blocked=dest_svc.blocked_hosts(db),
                  pending=_pending(request, db), **kw)


@router.get("/admin/destinos", response_class=HTMLResponse)
def destinations_page(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db), aplicado: str = ""):
    ok = None
    m = re.fullmatch(r"(\d+)-(\d+)", aplicado or "")
    if m:
        ok = f"Importação aplicada: {m.group(1)} destino(s) novo(s) como propostos, {m.group(2)} atualizado(s). Revise e aprove."
    return _dest_page(request, ctx, db, ok=ok)


def _dest_form(request, ctx, d: Optional[Destination], data=None, errors=None, warnings=None):
    data = data or ({k: getattr(d, k) for k in dest_svc.FIELDS} | {"status": d.status} if d else
                    {"key": "", "name": "", "vendor": "", "kind": "web", "domains": [], "api_hosts": [], "paths": [],
                     "treatment": "monitor", "data_policy": "", "notes": "", "status": "proposed"})
    return render(request, "destination_edit.html", ctx, active="destinos", d=d, data=data, errors=errors or [],
                  warnings=warnings or [], kinds=dest_svc.KINDS, treatments=dest_svc.TREATMENTS,
                  statuses=dest_svc.STATUSES)


@router.get("/admin/destinos/novo", response_class=HTMLResponse)
def destination_new(request: Request, ctx: Ctx = Depends(need_admin)):
    return _dest_form(request, ctx, None)


@router.get("/admin/destinos/{did}", response_class=HTMLResponse)
def destination_view(did: int, request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    d = db.get(Destination, did)
    if d is None:
        raise HTTPException(404, "Destino não encontrado.")
    return _dest_form(request, ctx, d)


@router.post("/admin/destinos/salvar", response_class=HTMLResponse)
async def destination_save(request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    form = await request.form()
    check_csrf(request, ctx, str(form.get("csrf", "")))
    did = int(form.get("id") or 0)
    d = db.get(Destination, did) if did else None
    data, errors, warnings = dest_svc.clean({k: form.get(k, "") for k in dest_svc.FIELDS})
    status = str(form.get("status", "proposed"))
    data["status"] = status if status in dest_svc.STATUSES else "proposed"
    other = db.scalars(select(Destination).where(Destination.key == data["key"])).first()
    if other and (d is None or other.id != d.id):
        errors.append("Já existe um destino com esse identificador.")
    if d is not None and data["key"] != d.key:
        errors.append("O identificador não pode mudar.")
    if errors:
        return _dest_form(request, ctx, d, data, errors, warnings)
    if d is None:
        d = Destination(source="painel")
        db.add(d)
    for k in dest_svc.FIELDS:
        setattr(d, k, data[k])
    d.status, d.updated_by, d.updated_at = data["status"], ctx.user.username, utcnow()
    audit(db, ctx, "destination.save", data["key"], {"status": data["status"], "treatment": data["treatment"]})
    db.commit()
    return _dest_page(request, ctx, db, ok=f"Destino '{d.name}' salvo." + (" Avisos: " + " ".join(warnings) if warnings else ""))


@router.post("/admin/destinos/{did}/situacao")
def destination_status(did: int, request: Request, csrf: str = Form(""), status: str = Form(""),
                       ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    d = db.get(Destination, did)
    if d is None or status not in dest_svc.STATUSES:
        raise HTTPException(404)
    d.status, d.updated_by, d.updated_at = status, ctx.user.username, utcnow()
    audit(db, ctx, "destination.status", d.key, {"status": status})
    db.commit()
    return RedirectResponse("/admin/destinos", status_code=303)


@router.post("/admin/destinos/{did}/excluir")
def destination_delete(did: int, request: Request, csrf: str = Form(""), ctx: Ctx = Depends(need_admin),
                       db=Depends(get_db)):
    check_csrf(request, ctx, csrf)
    d = db.get(Destination, did)
    if d:
        audit(db, ctx, "destination.delete", d.key)
        db.delete(d)
        db.commit()
    return RedirectResponse("/admin/destinos", status_code=303)


def _download(text: str, name: str, media: str, ctx, db, what: str):
    audit(db, ctx, "destination.export", what)
    db.commit()
    return Response(text, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/admin/destinos/exportar/catalogo.md")
def destinations_md(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    return _download(dest_svc.export_md(db, ctx.user.username), f"aidlp-destinos-{utcnow():%Y%m%d-%H%M}.md",
                     "text/markdown; charset=utf-8", ctx, db, "md")


@router.get("/admin/destinos/exportar/bloqueio.txt")
def destinations_txt(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    return _download(dest_svc.export_blocklist_txt(db), "aidlp-bloqueio.txt", "text/plain; charset=utf-8", ctx, db, "txt")


@router.get("/admin/destinos/exportar/edge-urlblocklist.reg")
def destinations_reg(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    data = dest_svc.export_edge_reg(db).encode("utf-16")  # .reg do Windows: UTF-16 com BOM
    audit(db, ctx, "destination.export", "edge")
    db.commit()
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": 'attachment; filename="aidlp-edge-urlblocklist.reg"'})


@router.get("/admin/destinos/exportar/mikrotik.rsc")
def destinations_rsc(request: Request, ctx: Ctx = Depends(need_login), db=Depends(get_db)):
    return _download(dest_svc.export_mikrotik(db), "aidlp-mikrotik.rsc", "text/plain; charset=utf-8", ctx, db, "mikrotik")


async def _form_text(form, field="file", textfield="md", limit=dest_svc.MAX_MD_BYTES):
    up = form.get(field)
    if hasattr(up, "read") and getattr(up, "filename", ""):
        raw = await up.read(limit + 1)
        try:
            return raw.decode("utf-8-sig"), None
        except UnicodeDecodeError:
            return None, "O arquivo precisa estar em UTF-8."
    return str(form.get(textfield, "") or ""), None


@router.post("/admin/destinos/importar", response_class=HTMLResponse)
async def destinations_import(request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    form = await request.form()
    check_csrf(request, ctx, str(form.get("csrf", "")))
    text, err = await _form_text(form)
    if err or not (text or "").strip():
        return _dest_page(request, ctx, db, error=err or "Envie um arquivo .md ou cole o conteúdo.")
    items, errors = dest_svc.parse_md(text)
    if not items:
        return _dest_page(request, ctx, db, error=" ".join(errors))
    imp = RuleImport(content={"kind": "destinations", "items": items, "errors": errors}, created_by=ctx.user.username)
    db.add(imp)
    db.flush()
    audit(db, ctx, "destination.import", str(imp.id), {"items": len(items), "errors": len(errors)})
    db.commit()
    return RedirectResponse(f"/admin/destinos/importacoes/{imp.id}", status_code=303)


def _dest_import(db, iid: int):
    import copy
    imp = db.get(RuleImport, iid)
    if imp is None or (imp.content or {}).get("kind") != "destinations":
        raise HTTPException(404, "Importação não encontrada.")
    return imp, dest_svc.evaluate(db, copy.deepcopy(imp.content["items"]))


@router.get("/admin/destinos/importacoes/{iid}", response_class=HTMLResponse)
def destinations_import_view(iid: int, request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    imp, rep = _dest_import(db, iid)
    return render(request, "destinations_import.html", ctx, active="destinos", imp=imp, rep=rep,
                  parse_errors=imp.content.get("errors", []))


@router.post("/admin/destinos/importacoes/{iid}/aplicar")
async def destinations_import_apply(iid: int, request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    form = await request.form()
    check_csrf(request, ctx, str(form.get("csrf", "")))
    imp, rep = _dest_import(db, iid)
    if imp.applied_at:
        return RedirectResponse(f"/admin/destinos/importacoes/{iid}", status_code=303)
    accepted = [str(x) for x in form.getlist("accept")]
    counts = dest_svc.apply(db, rep, accepted, ctx.user.username)
    imp.applied_at = utcnow()
    audit(db, ctx, "destination.apply", str(iid), {**counts, "accepted": accepted[:100]})
    db.commit()
    return RedirectResponse(f"/admin/destinos?aplicado={counts['created']}-{counts['updated']}", status_code=303)


@router.post("/admin/destinos/observacoes", response_class=HTMLResponse)
async def destinations_observations(request: Request, ctx: Ctx = Depends(need_admin), db=Depends(get_db)):
    form = await request.form()
    check_csrf(request, ctx, str(form.get("csrf", "")))
    text, err = await _form_text(form, textfield="csv", limit=20 * 1024 * 1024)
    if err or not (text or "").strip():
        return _dest_page(request, ctx, db, error=err or "Envie o arquivo de domínios (CSV: domínio,acessos).")
    n, errors = dest_svc.import_observations(db, text, str(form.get("source", "")))
    audit(db, ctx, "destination.observations", str(form.get("source", ""))[:64], {"domains": n})
    db.commit()
    msg = f"{n} domínio(s) importado(s)." + (" " + " ".join(errors) if errors else "")
    return _dest_page(request, ctx, db, ok=msg)
