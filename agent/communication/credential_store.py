"""Armazenamento da credencial individual do agente.

Windows: DPAPI com escopo de máquina (CRYPTPROTECT_LOCAL_MACHINE) + entropia
própria. O arquivo só é legível na mesma máquina; a ACL do diretório de dados
(definida pelo instalador) restringe a leitura a SYSTEM/Administradores e à
conta do serviço.

Outros sistemas (somente desenvolvimento): JSON com permissão 0600.
"""
from __future__ import annotations

import json
import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

log = logging.getLogger("ai_dlp.credentials")

_ENTROPY = b"ai-dlp-agent-credential-v1"
_CRYPTPROTECT_LOCAL_MACHINE = 0x4
_CRYPTPROTECT_UI_FORBIDDEN = 0x1


@dataclass(frozen=True)
class Credentials:
    agent_id: str
    secret: str

    def __repr__(self) -> str:  # nunca expor o segredo em logs/tracebacks
        return f"Credentials(agent_id={self.agent_id!r}, secret=***)"


class CredentialStore:
    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / "agent.cred"

    def save(self, creds: Credentials) -> None:
        raw = json.dumps({"agent_id": creds.agent_id, "secret": creds.secret}).encode("utf-8")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        if sys.platform == "win32":
            import win32crypt  # pywin32

            blob = win32crypt.CryptProtectData(
                raw, "ai-dlp-agent", _ENTROPY, None, None,
                _CRYPTPROTECT_LOCAL_MACHINE | _CRYPTPROTECT_UI_FORBIDDEN,
            )
            tmp.write_bytes(blob)
        else:
            log.warning("credential store sem DPAPI (somente desenvolvimento)")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
        os.replace(tmp, self.path)

    def load(self) -> Optional[Credentials]:
        if not self.path.exists():
            return None
        data = self.path.read_bytes()
        try:
            if sys.platform == "win32":
                import win32crypt

                _descr, data = win32crypt.CryptUnprotectData(data, _ENTROPY, None, None, _CRYPTPROTECT_UI_FORBIDDEN)
            obj = json.loads(data.decode("utf-8"))
            return Credentials(agent_id=str(obj["agent_id"]), secret=str(obj["secret"]))
        except Exception as exc:
            log.error("credencial ilegível: %s", type(exc).__name__)
            return None

    def delete(self) -> None:
        if self.path.exists():
            self.path.unlink()
