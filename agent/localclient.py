"""Cliente local do serviço AI-DLP para processos do usuário (hooks, guarda da
área de transferência). Leve: só biblioteca padrão; quem inspeciona é o serviço.

Fala pelo mesmo pipe (Windows) ou socket Unix (desenvolvimento) da extensão;
a identidade do usuário vem do sistema operacional, não da mensagem.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

TIMEOUT_S = 25.0
COPY_DIR = "aidlp-copias"                  # em %TEMP% do usuário
COPY_TTL_S = 6 * 3600

KIND_NAMES = {
    "CPF": "CPF", "CNPJ": "CNPJ", "EMAIL_ADDRESS": "e-mail", "BR_PHONE": "telefone", "PERSON": "nome de pessoa",
    "CREDIT_CARD": "cartão de crédito", "SECRET": "senha ou credencial", "API_KEY": "chave de API",
    "ACCESS_TOKEN": "token de acesso", "PRIVATE_KEY": "chave privada", "CONNECTION_STRING": "string de conexão",
    "PASSWORD_CANDIDATE": "possível senha", "HIGH_ENTROPY_STRING": "possível chave ou token",
    "BR_BANK_ACCOUNT": "dados bancários", "BR_ADDRESS": "endereço", "BR_CEP": "CEP",
}


class AgentUnavailable(Exception):
    pass


# ------------------------------------------------------------------ canal
def _address() -> str:
    env = os.environ.get("AIDLP_AGENT_ADDRESS")
    if env:
        return env
    if sys.platform == "win32":
        return r"\\.\pipe\ai-dlp-agent"
    base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "ai-dlp"
    return str(base / "agent.sock")


def _connect(address: str):
    if sys.platform == "win32":
        from .ipc.native_host import _open_windows_pipe  # pywin32; importa config só no Windows
        return _open_windows_pipe(address, 3.0)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT_S)
    s.connect(address)
    return s.makefile("rwb", buffering=0)


def _read_exact(f, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = f.read(n - len(buf))
        if not chunk:
            raise AgentUnavailable("closed")
        buf += chunk
    return buf


def ask(kind: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Uma requisição ao serviço. Devolve o ``result`` ou levanta AgentUnavailable."""
    msg = {"v": 1, "id": uuid.uuid4().hex[:16], "type": kind, "payload": payload}
    body = json.dumps(msg, ensure_ascii=False).encode("utf-8")
    try:
        with _connect(_address()) as ch:
            ch.write(len(body).to_bytes(4, "little") + body)
            ch.flush()
            n = int.from_bytes(_read_exact(ch, 4), "little")
            if n > 64 * 1024 * 1024:
                raise AgentUnavailable("frame too large")
            resp = json.loads(_read_exact(ch, n))
    except (OSError, ValueError) as exc:
        raise AgentUnavailable(type(exc).__name__) from None
    if not resp.get("ok") or "result" not in resp:
        raise AgentUnavailable(str(resp.get("error", "ERROR")))
    return resp["result"]


def scan_text(text: str, application: str, destination: str, channel: str) -> Dict[str, Any]:
    return ask("scan_text", {"text": text, "application": application, "destination": destination, "channel": channel})


def scan_file(data: bytes, name: str, application: str, destination: str, channel: str = "file") -> Dict[str, Any]:
    """Texto, CSV, Office, PDF, OpenDocument ou imagem: o agente identifica o formato pelos bytes."""
    return ask("scan_file", {"data": base64.b64encode(data).decode(), "name": name[:255], "application": application,
                             "destination": destination, "channel": channel})


def fetch_output(output_id: str, size: int) -> Optional[bytes]:
    buf, offset = bytearray(), 0
    for _ in range(400):
        r = ask("fetch_output", {"scan_id": output_id, "offset": offset})
        buf += base64.b64decode(r.get("data", ""))
        offset = int(r.get("next", 0))
        if r.get("done"):
            break
    return bytes(buf) if len(buf) == size else None


def copies_root() -> Path:
    return Path(tempfile.gettempdir()) / COPY_DIR


def save_copy(name: str, data: bytes) -> Optional[Path]:
    """Grava a cópia sanitizada na pasta temporária do usuário (só ele lê) e
    apaga cópias antigas. Devolve o caminho ou None se não conseguir gravar."""
    root = copies_root()
    try:
        root.mkdir(mode=0o700, exist_ok=True)
        now = time.time()
        for old in root.iterdir():
            try:
                if now - old.stat().st_mtime > COPY_TTL_S:
                    shutil.rmtree(old, ignore_errors=True) if old.is_dir() else old.unlink()
            except OSError:
                pass
        folder = root / uuid.uuid4().hex[:12]
        folder.mkdir(mode=0o700)
        safe = re.sub(r"[^\w.\- ]", "_", Path(name).name)[:120] or "arquivo"
        dest = folder / safe
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return dest
    except OSError:
        return None


# ------------------------------------------------------------- utilidades
_RANK = {"ALLOW": 0, "SANITIZE": 1, "REVIEW": 2, "BLOCK": 3}


def worst(results: Iterable[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    best = None
    for r in results:
        if best is None or _RANK.get(r.get("decision"), 3) > _RANK.get(best.get("decision"), 3):
            best = r
    return best


def describe(result: Dict[str, Any]) -> str:
    kinds = []
    for e in result.get("entities") or []:
        name = KIND_NAMES.get(e.get("type"), e.get("type", "dado sensível"))
        if name not in kinds:
            kinds.append(name)
    return ", ".join(kinds) or "dado sensível"
