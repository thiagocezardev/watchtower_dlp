"""Ciclo de vida do agente: logging, diretório de dados, núcleo, worker e IPC.

Usado pelo serviço Windows (service.py) e pelo modo em primeiro plano
(python -m agent.main run).
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .config import AgentConfig
from .core import AgentCore, Peer
from .events.event_sender import AgentWorker
from .ipc.server import create_server

# Diretório de dados: só SYSTEM e Administradores (protege credencial DPAPI de
# máquina, fila de eventos e cache de política contra usuários comuns).
DATA_DIR_SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

_SAFE_EXTRA = ("event", "count", "status")


class JsonFormatter(logging.Formatter):
    """Uma linha JSON por registro. Só mensagem + metadados; nunca conteúdo
    (os módulos do agente não registram texto inspecionado)."""

    def format(self, record: logging.LogRecord) -> str:
        out = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            # só o tipo da exceção: mensagens de exceção podem carregar conteúdo
            out["exc_type"] = record.exc_info[0].__name__ if record.exc_info[0] else None
        return json.dumps(out, ensure_ascii=False)


def setup_logging(cfg: AgentConfig, console: bool) -> None:
    log_dir = cfg.data_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(cfg.agent.log_level)
    fh = logging.handlers.RotatingFileHandler(log_dir / "agent.log", maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8")
    fh.setFormatter(JsonFormatter())
    root.addHandler(fh)
    if console:
        ch = logging.StreamHandler(sys.stderr)
        ch.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(ch)
    # bibliotecas de terceiros que registram conteúdo/URLs em níveis baixos
    for name in ("presidio-analyzer", "presidio-anonymizer", "httpx", "httpcore", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)


def secure_data_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        path.chmod(0o700)
        return
    import win32security

    sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(DATA_DIR_SDDL, win32security.SDDL_REVISION_1)
    win32security.SetFileSecurity(
        str(path),
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        sd,
    )


class AgentRuntime:
    def __init__(self, cfg: AgentConfig, console_logs: bool = False, secure_dir: bool = True) -> None:
        self.cfg = cfg
        if secure_dir:
            secure_data_dir(cfg.data_dir)
        setup_logging(cfg, console_logs)
        self.log = logging.getLogger("ai_dlp.runtime")
        self.core = AgentCore(cfg)
        self.worker = AgentWorker(self.core)
        self.ipc = create_server(cfg.ipc_address, self.core.handle, cfg.ipc.max_message_bytes, lambda u, p: Peer(u, p))
        self._stopped = threading.Event()

    def start(self) -> None:
        self.ipc.start()
        self.worker.start()
        h = self.core.health()
        self.log.info(
            "agent started version=%s policy=%s/%s server=%s",
            h["agent_version"], h["policy_id"], h["policy_version"], h["server_state"],
        )

    def stop(self) -> None:
        if self._stopped.is_set():
            return
        self._stopped.set()
        self.log.info("agent stopping")
        self.ipc.stop()
        self.worker.stop()
        self.core.close()

    def wait(self, timeout: Optional[float] = None) -> bool:
        return self._stopped.wait(timeout)
