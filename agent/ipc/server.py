"""Servidor IPC local do agente.

Windows: named pipe ``\\\\.\\pipe\\ai-dlp-agent``
  - DACL: SYSTEM e Administradores com controle total; usuários autenticados
    só leitura/escrita (não podem criar instâncias do pipe).
  - FILE_FLAG_FIRST_PIPE_INSTANCE: falha se outro processo já tiver criado o
    pipe (proteção contra "pipe squatting").
  - PIPE_REJECT_REMOTE_CLIENTS: sem acesso pela rede.
  - Identidade do usuário obtida por ImpersonateNamedPipeClient, não pela
    mensagem.
Linux/macOS (desenvolvimento e testes): socket Unix 0600 com SO_PEERCRED.

Não há porta TCP: nada é exposto na rede.
"""
from __future__ import annotations

import io
import logging
import os
import socket
import struct
import sys
import threading
from typing import Callable, Dict, Optional

from . import protocol

log = logging.getLogger("ai_dlp.ipc")

Handler = Callable[[bytes, "object"], Dict]  # (body, Peer) -> resposta


class _SockStream(io.RawIOBase):
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        return self.sock.recv_into(b)

    def write(self, b) -> int:
        self.sock.sendall(b)
        return len(b)


def serve_connection(stream, get_peer, handler, max_bytes: int, stop: threading.Event) -> None:
    """Laço de uma conexão: lê quadros, chama o handler, escreve respostas.

    A identidade do cliente é resolvida só depois do primeiro quadro lido:
    no Windows, ImpersonateNamedPipeClient usa o contexto de segurança da
    última mensagem lida do pipe e falha se nada foi lido ainda.
    Se a identidade não puder ser obtida, a conexão é recusada.
    """
    peer = None
    while not stop.is_set():
        try:
            body = protocol.read_frame(stream, max_bytes)
        except protocol.ProtocolError as exc:
            try:
                protocol.write_frame(stream, protocol.error(None, exc.code))
            except OSError:
                pass
            return
        except OSError:
            return
        if body is None:
            return
        if peer is None:
            try:
                peer = get_peer()
            except Exception as exc:
                log.error("cannot identify ipc client: %s", type(exc).__name__)
                try:
                    protocol.write_frame(stream, protocol.error(None, "IDENTITY_UNAVAILABLE"))
                except OSError:
                    pass
                return
        resp = handler(body, peer)
        try:
            protocol.write_frame(stream, resp)
        except OSError:
            return


# --------------------------------------------------------------------- Unix
class UnixSocketServer:
    def __init__(self, path: str, handler, max_bytes: int, peer_factory) -> None:
        self.path = path
        self.handler = handler
        self.max_bytes = max_bytes
        self.peer_factory = peer_factory
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        if os.path.exists(self.path):
            os.unlink(self.path)
        old = os.umask(0o177)
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(self.path)
        finally:
            os.umask(old)
        s.listen(16)
        s.settimeout(0.5)
        self._sock = s
        self._thread = threading.Thread(target=self._accept_loop, name="ipc-accept", daemon=True)
        self._thread.start()
        log.info("ipc listening on unix socket")

    def _peer(self, conn: socket.socket):
        uid = pid = None
        if hasattr(socket, "SO_PEERCRED"):
            creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, _gid = struct.unpack("3i", creds)
        try:
            import pwd

            name = pwd.getpwuid(uid if uid is not None else os.getuid()).pw_name
        except (ImportError, KeyError):
            name = f"uid:{uid}"
        return self.peer_factory(name, pid)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(None)
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn: socket.socket) -> None:
        with conn:
            stream = io.BufferedRWPair(_SockStream(conn), _SockStream(conn))
            serve_connection(stream, lambda: self._peer(conn), self.handler, self.max_bytes, self._stop)

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            self._sock.close()
        if self._thread:
            self._thread.join(2)
        if os.path.exists(self.path):
            os.unlink(self.path)


# ------------------------------------------------------------------ Windows
# SDDL: Protected DACL; SYSTEM (SY) e Administradores (BA) controle total (GA);
# Usuários autenticados (AU) leitura+escrita (GR|GW), sem FILE_CREATE_PIPE_INSTANCE.
PIPE_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"


class _PipeStream(io.RawIOBase):
    def __init__(self, handle) -> None:
        import win32file

        self._wf = win32file
        self.h = handle

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        import pywintypes

        try:
            _rc, data = self._wf.ReadFile(self.h, len(b))
        except pywintypes.error as exc:
            if exc.winerror in (109, 232):  # ERROR_BROKEN_PIPE, ERROR_NO_DATA
                return 0
            if exc.winerror == 234:  # ERROR_MORE_DATA: leitura parcial válida
                data = exc.args[2] if len(exc.args) > 2 else b""
            else:
                raise OSError(exc.winerror, exc.strerror) from None
        n = len(data)
        b[:n] = data
        return n

    def write(self, b) -> int:
        _rc, n = self._wf.WriteFile(self.h, bytes(b))
        return n


class WindowsPipeServer:
    def __init__(self, name: str, handler, max_bytes: int, peer_factory) -> None:
        self.name = name
        self.handler = handler
        self.max_bytes = max_bytes
        self.peer_factory = peer_factory
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._first = True

    def start(self) -> None:
        self._thread = threading.Thread(target=self._accept_loop, name="ipc-accept", daemon=True)
        self._thread.start()
        log.info("ipc listening on named pipe")

    def _create_instance(self):
        import win32pipe
        import win32security

        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            PIPE_SDDL, win32security.SDDL_REVISION_1
        )
        open_mode = win32pipe.PIPE_ACCESS_DUPLEX
        if self._first:
            open_mode |= win32pipe.FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = (
            win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT
            | win32pipe.PIPE_REJECT_REMOTE_CLIENTS
        )
        h = win32pipe.CreateNamedPipe(
            self.name, open_mode, pipe_mode, win32pipe.PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, sa
        )
        self._first = False
        return h

    def _peer(self, handle):
        import win32api
        import win32con
        import win32pipe
        import win32security

        pid = None
        try:
            pid = win32pipe.GetNamedPipeClientProcessId(handle)
        except Exception:
            pass
        win32security.ImpersonateNamedPipeClient(handle)
        try:
            user = win32api.GetUserNameEx(win32con.NameSamCompatible)  # DOMINIO\usuario
        finally:
            win32security.RevertToSelf()
        return self.peer_factory(user, pid)

    def _accept_loop(self) -> None:
        import win32pipe

        while not self._stop.is_set():
            try:
                h = self._create_instance()
            except Exception as exc:
                log.error("cannot create pipe instance: %s", type(exc).__name__)
                self._stop.wait(5)
                continue
            try:
                win32pipe.ConnectNamedPipe(h, None)
            except Exception as exc:
                # 535 = ERROR_PIPE_CONNECTED (cliente conectou antes do Connect): ok
                if getattr(exc, "winerror", None) != 535:
                    self._close(h)
                    continue
            if self._stop.is_set():
                self._close(h)
                break
            threading.Thread(target=self._client, args=(h,), daemon=True).start()

    def _client(self, h) -> None:
        try:
            raw = _PipeStream(h)
            stream = io.BufferedRWPair(raw, raw)
            serve_connection(stream, lambda: self._peer(h), self.handler, self.max_bytes, self._stop)
        except Exception as exc:
            log.error("pipe client error: %s", type(exc).__name__)
        finally:
            self._close(h)

    @staticmethod
    def _close(h) -> None:
        import win32file
        import win32pipe

        for fn in (lambda: win32file.FlushFileBuffers(h), lambda: win32pipe.DisconnectNamedPipe(h), lambda: win32file.CloseHandle(h)):
            try:
                fn()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        # desbloqueia o ConnectNamedPipe pendente com uma conexão local
        try:
            with open(self.name, "r+b", buffering=0):
                pass
        except OSError:
            pass
        if self._thread:
            self._thread.join(2)


def create_server(address: str, handler, max_bytes: int, peer_factory):
    if sys.platform == "win32":
        return WindowsPipeServer(address, handler, max_bytes, peer_factory)
    return UnixSocketServer(address, handler, max_bytes, peer_factory)
