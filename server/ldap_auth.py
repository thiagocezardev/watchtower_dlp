"""Login do painel com conta do Active Directory (LDAPS).

Fluxo: bind simples com o UPN e a senha do usuário (o próprio AD valida
senha, conta desativada, expirada ou bloqueada), busca do DN do usuário e
verificação de pertença aos grupos do painel, incluindo grupos aninhados
(regra LDAP_MATCHING_RULE_IN_CHAIN, OID 1.2.840.113556.1.4.1941).

- Só ``ldaps://`` (TLS desde a conexão); o certificado do controlador é
  validado pela cadeia confiável do Windows (a raiz do AD CS chega por GPO)
  ou por ``AIDLP_LDAP_CA_FILE``.
- Nenhuma conta de serviço: a busca usa a própria sessão do usuário.
- Senha vazia é recusada antes de tudo (no LDAP, bind com senha vazia vira
  bind anônimo e "funciona").
- A senha nunca é registrada.
"""
from __future__ import annotations

import logging
import re
import ssl
from dataclasses import dataclass
from typing import Callable, Optional

log = logging.getLogger("ai_dlp.server.ldap")
IN_CHAIN = "1.2.840.113556.1.4.1941"
USERNAME = re.compile(r"^[A-Za-z0-9._-]{1,64}(@[A-Za-z0-9.-]{1,190})?$")


@dataclass(frozen=True)
class LdapSettings:
    urls: tuple
    base_dn: str
    upn_suffix: str
    admin_group: str
    viewer_group: str = ""
    ca_file: Optional[str] = None
    timeout: int = 5
    netbios: str = ""        # aceita DOMINIO\\usuario quando informado

    def __post_init__(self):
        if not self.urls or any(not u.lower().startswith("ldaps://") for u in self.urls):
            raise ValueError("AIDLP_LDAP_URL precisa usar ldaps://")
        if not self.base_dn or not self.admin_group or not self.upn_suffix:
            raise ValueError("AIDLP_LDAP_BASE_DN, AIDLP_LDAP_UPN_SUFFIX e AIDLP_LDAP_ADMIN_GROUP são obrigatórios")


@dataclass(frozen=True)
class AdResult:
    status: str                      # ok | invalid | forbidden | unavailable
    upn: str = ""
    role: Optional[str] = None       # admin | viewer
    display_name: str = ""


def normalize(cfg: LdapSettings, username: str) -> Optional[str]:
    """usuario, usuario@dominio ou DOMINIO\\usuario → UPN em minúsculas (None se inválido)."""
    u = username.strip()
    if "\\" in u:
        dom, _, u = u.partition("\\")
        if not cfg.netbios or dom.lower() != cfg.netbios.lower():
            return None
    if not USERNAME.match(u):
        return None
    if "@" not in u:
        u = f"{u}@{cfg.upn_suffix}"
    return u.lower()


def _connect(cfg: LdapSettings, upn: str, password: str):
    from ldap3 import NONE, SIMPLE, Connection, Server, ServerPool, Tls, FIRST

    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=cfg.ca_file or None)
    servers = [Server(u, use_ssl=True, tls=tls, get_info=NONE, connect_timeout=cfg.timeout) for u in cfg.urls]
    pool = ServerPool(servers, FIRST, active=1, exhaust=False)
    return Connection(pool, user=upn, password=password, authentication=SIMPLE, receive_timeout=cfg.timeout,
                      raise_exceptions=False, read_only=True)


def authenticate(cfg: LdapSettings, username: str, password: str,
                 connect: Optional[Callable] = None) -> AdResult:
    from ldap3 import BASE, SUBTREE
    from ldap3.core.exceptions import LDAPException
    from ldap3.utils.conv import escape_filter_chars

    upn = normalize(cfg, username)
    if upn is None or not password:
        return AdResult("invalid")
    try:
        conn = (connect or _connect)(cfg, upn, password)
        if not conn.bind():
            # 49 = invalidCredentials (senha errada, conta desativada/bloqueada/expirada: o AD não distingue aqui)
            code = (conn.result or {}).get("result")
            if code == 49:
                return AdResult("invalid", upn)
            log.warning("LDAP: bind recusado (código %s)", code)
            return AdResult("unavailable", upn)
        try:
            ok = conn.search(cfg.base_dn, f"(&(objectCategory=person)(objectClass=user)"
                                          f"(userPrincipalName={escape_filter_chars(upn)}))",
                             SUBTREE, attributes=["displayName"], size_limit=2)
            if not ok or len(conn.entries) != 1:
                return AdResult("forbidden", upn)
            entry = conn.entries[0]
            dn = entry.entry_dn
            names = entry.entry_attributes_as_dict.get("displayName") or [""]
            display = str(names[0] or "")

            def member(group: str) -> bool:
                if not group:
                    return False
                f = f"(memberOf:{IN_CHAIN}:={escape_filter_chars(group)})"
                return bool(conn.search(dn, f, BASE, attributes=[]) and conn.entries)

            role = "admin" if member(cfg.admin_group) else "viewer" if member(cfg.viewer_group) else None
            return AdResult("ok" if role else "forbidden", upn, role, display[:128])
        finally:
            conn.unbind()
    except (LDAPException, OSError, ssl.SSLError) as exc:
        log.warning("LDAP indisponível: %s", type(exc).__name__)
        return AdResult("unavailable", upn)


def from_env(env) -> Optional[LdapSettings]:
    urls = tuple(u for u in re.split(r"[\s,;]+", env.get("AIDLP_LDAP_URL", "").strip()) if u)
    if not urls:
        return None
    return LdapSettings(
        urls=urls,
        base_dn=env.get("AIDLP_LDAP_BASE_DN", "").strip(),
        upn_suffix=env.get("AIDLP_LDAP_UPN_SUFFIX", "").strip().lstrip("@"),
        admin_group=env.get("AIDLP_LDAP_ADMIN_GROUP", "").strip(),
        viewer_group=env.get("AIDLP_LDAP_VIEWER_GROUP", "").strip(),
        ca_file=env.get("AIDLP_LDAP_CA_FILE", "").strip() or None,
        timeout=int(env.get("AIDLP_LDAP_TIMEOUT", "5")),
        netbios=env.get("AIDLP_LDAP_NETBIOS", "").strip(),
    )
