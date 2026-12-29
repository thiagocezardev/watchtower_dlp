"""Configuração do servidor (variáveis de ambiente).

No Windows Server, o serviço lê ``%ProgramData%\\AI-DLP-Server\\server.env``
(KEY=VALOR, uma por linha; ver deployment/windows/server/server.env.example)
antes de montar a configuração. O arquivo tem ACL restrita (SYSTEM e
Administradores) porque contém a senha do banco.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .ldap_auth import LdapSettings, from_env as ldap_from_env

HERE = Path(__file__).resolve().parent
SERVER_VERSION = "0.3.0"
_ENV_LINE = re.compile(r"^\s*(AIDLP_[A-Z0-9_]+)\s*=\s*(.*?)\s*$")


def load_env_file(path: Path, environ=None) -> dict:
    """Lê KEY=VALOR (só chaves AIDLP_*), ignorando comentários e linhas vazias;
    aspas externas são removidas. Grava em ``environ`` (os.environ por padrão)."""
    environ = os.environ if environ is None else environ
    loaded = {}
    for n, raw in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _ENV_LINE.match(line)
        if not m:
            raise ValueError(f"{path}: linha {n} inválida (use AIDLP_NOME=valor)")
        key, val = m.groups()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        loaded[key] = val
    environ.update(loaded)
    return loaded


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    database_url: str
    signing_key_file: Path
    cookie_secure: bool
    session_hours: int
    base_policy: Path
    base_recognizers: Path
    catalog: Path
    fp_corpus: Path
    admx_dir: Path
    event_retention_days: int = 180
    rate_agent_per_min: int = 120
    rate_register_per_min: int = 10
    rate_login_per_min: int = 20
    rate_query_per_min: int = 120
    ldap: Optional[LdapSettings] = None

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = Path(os.environ.get("AIDLP_DATA_DIR", HERE.parent / "server-data"))
        return cls(
            data_dir=data_dir,
            database_url=os.environ.get("AIDLP_DATABASE_URL", f"sqlite:///{data_dir / 'aidlp.db'}"),
            signing_key_file=Path(os.environ.get("AIDLP_SIGNING_KEY_FILE", data_dir / "policy_signing_key.pem")),
            cookie_secure=os.environ.get("AIDLP_COOKIE_SECURE", "true").lower() != "false",
            session_hours=int(os.environ.get("AIDLP_SESSION_HOURS", "8")),
            base_policy=HERE / "data" / "base_policy.json",
            base_recognizers=HERE / "data" / "base_recognizers.json",
            catalog=HERE / "data" / "builtin_catalog.json",
            fp_corpus=HERE / "data" / "fp_corpus.json",
            admx_dir=HERE.parent / "deployment" / "gpo",
            event_retention_days=int(os.environ.get("AIDLP_EVENT_RETENTION_DAYS", "180")),
            rate_agent_per_min=int(os.environ.get("AIDLP_RATE_AGENT_PER_MIN", "120")),
            rate_register_per_min=int(os.environ.get("AIDLP_RATE_REGISTER_PER_MIN", "10")),
            rate_login_per_min=int(os.environ.get("AIDLP_RATE_LOGIN_PER_MIN", "20")),
            rate_query_per_min=int(os.environ.get("AIDLP_RATE_QUERY_PER_MIN", "120")),
            ldap=ldap_from_env(os.environ),
        )
