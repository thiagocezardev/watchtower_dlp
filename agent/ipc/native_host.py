"""Native Messaging host: ponte entre a extensão do Edge e o serviço.

O Edge inicia este processo (como o usuário logado) e troca quadros via
stdin/stdout. O host apenas repassa os quadros ao pipe local do serviço e
devolve as respostas. Não inspeciona, não registra conteúdo, não guarda nada.

Se o serviço não responder, devolve ``AGENT_UNAVAILABLE`` — a extensão deve
bloquear o envio para destinos protegidos (falha segura).

Defesa em profundidade: além do ``allowed_origins`` do manifesto do host, a
origem recebida como argumento (chrome-extension://<id>/) é conferida contra
``AIDLP_ALLOWED_ORIGINS`` (separadas por vírgula) ou ``allowed_origins.json``
ao lado do executável, quando configurados.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import BinaryIO, List, Optional

from . import protocol
from ..config import default_ipc_address

HOST_NAME = "com.PUBLIC.aidlp"
MAX_FROM_BROWSER = 48 * 1024 * 1024  # arquivo de até 35 MB em base64; o Chromium aceita até 64 MiB
MAX_TO_BROWSER = 1024 * 1024        # limite do Chromium para host -> extensão


def _allowed_origins() -> Optional[List[str]]:
    env = os.environ.get("AIDLP_ALLOWED_ORIGINS")
    if env:
        return [o.strip() for o in env.split(",") if o.strip()]
    f = Path(sys.executable if getattr(sys, "frozen", False) else __file__).with_name("allowed_origins.json")
    if f.exists():
        return list(json.loads(f.read_text(encoding="utf-8")))
    return None


_ERROR_PIPE_BUSY = 231


def _open_windows_pipe(address: str, busy_timeout: float) -> BinaryIO:
    """Abre o pipe com CreateFile (pywin32) em vez de open().

    open() passa pela CRT, que converte ERROR_PIPE_BUSY em EINVAL genérico e
    perde o código original. Com CreateFile o código é preservado: em
    ERROR_PIPE_BUSY (todas as instâncias ocupadas), WaitNamedPipe espera uma
    ficar livre, até ``busy_timeout`` s. Pipe inexistente (serviço parado)
    falha na hora.
    """
    import msvcrt

    import pywintypes
    import win32file
    import win32pipe

    deadline = time.monotonic() + busy_timeout
    while True:
        try:
            handle = win32file.CreateFile(
                address, win32file.GENERIC_READ | win32file.GENERIC_WRITE, 0, None, win32file.OPEN_EXISTING, 0, None
            )
            break
        except pywintypes.error as exc:
            remaining = deadline - time.monotonic()
            if exc.winerror != _ERROR_PIPE_BUSY or remaining <= 0:
                raise OSError(exc.winerror, exc.strerror) from None
            try:
                win32pipe.WaitNamedPipe(address, max(1, int(remaining * 1000)))
            except pywintypes.error:
                pass  # tempo esgotado ou pipe sumiu: o laço decide
    fd = msvcrt.open_osfhandle(int(handle.Detach()), 0)
    return os.fdopen(fd, "r+b", buffering=0)


def connect(address: str, busy_timeout: float = 3.0) -> BinaryIO:
    """Abre o canal com o serviço (pipe no Windows, socket Unix nos demais)."""
    if sys.platform == "win32":
        return _open_windows_pipe(address, busy_timeout)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(address)
    return s.makefile("rwb", buffering=0)


def request(address: str, message: dict, max_bytes: int = MAX_FROM_BROWSER) -> dict:
    """Uma requisição/resposta (usado pelo CLI `health` e pelos testes)."""
    with connect(address) as ch:
        protocol.write_frame(ch, message)
        body = protocol.read_frame(ch, max_bytes)
    if body is None:
        raise ConnectionError("agent closed connection")
    return json.loads(body)


def _req_id(body: bytes) -> Optional[str]:
    try:
        v = json.loads(body).get("id")
        return v if isinstance(v, str) and len(v) <= 64 else None
    except Exception:
        return None


def run(stdin: BinaryIO, stdout: BinaryIO, address: str, origin: Optional[str]) -> int:
    allowed = _allowed_origins()
    if allowed is not None and origin not in allowed:
        protocol.write_frame(stdout, protocol.error(None, "ORIGIN_NOT_ALLOWED"))
        return 2

    channel: Optional[BinaryIO] = None
    while True:
        try:
            body = protocol.read_frame(stdin, MAX_FROM_BROWSER)
        except protocol.ProtocolError as exc:
            protocol.write_frame(stdout, protocol.error(None, exc.code))
            return 1
        if body is None:  # extensão fechou a porta
            return 0
        resp: dict
        for attempt in (1, 2):  # reconecta uma vez se o serviço reiniciou
            try:
                if channel is None:
                    channel = connect(address)
                channel.write(len(body).to_bytes(4, "little") + body)
                channel.flush()
                reply = protocol.read_frame(channel, MAX_TO_BROWSER)
                if reply is None:
                    raise ConnectionError
                resp = json.loads(reply)
                break
            except (OSError, ConnectionError, ValueError, protocol.ProtocolError):
                try:
                    if channel:
                        channel.close()
                except OSError:
                    pass
                channel = None
                resp = protocol.error(_req_id(body), "AGENT_UNAVAILABLE")
        protocol.write_frame(stdout, resp)


def main() -> int:
    if sys.platform == "win32":
        import msvcrt

        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    origin = next((a for a in sys.argv[1:] if a.startswith("chrome-extension://")), None)
    address = os.environ.get("AIDLP_AGENT_ADDRESS") or default_ipc_address()
    return run(sys.stdin.buffer, sys.stdout.buffer, address, origin)


if __name__ == "__main__":
    raise SystemExit(main())
