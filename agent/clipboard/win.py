"""Guarda da área de transferência no Windows (processo do usuário).

- Janela oculta com laço de mensagens (pywin32).
- ``AddClipboardFormatListener``: aviso de mudança na área de transferência.
- ``SetWinEventHook(EVENT_SYSTEM_FOREGROUND)``: aviso de troca de janela ativa
  (não é captura de teclado; o hook roda fora do processo dos outros programas).
- Ícone na área de notificação, com avisos em balão (notificação do Windows).
- Uma instância por sessão (mutex ``Local\\AiDlpClipboardGuard``).
- Inspeção numa thread de trabalho; o resultado volta para a thread da janela
  (só ela mexe na área de transferência, como dona).

Nada de conteúdo vai para log. A lógica fica em guard.py (testada em qualquer SO).
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import io
import logging
import os
import queue
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, List, Optional

import pywintypes
import win32api
import win32clipboard
import win32con
import win32event
import win32gui
import win32process

from .. import localclient
from .guard import DEFAULT_APPS, Guard, Snapshot

log = logging.getLogger("ai_dlp.clipboard")

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

WM_CLIPBOARDUPDATE = 0x031D
EVENT_SYSTEM_FOREGROUND = 0x0003
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
WM_APP_RUN = win32con.WM_APP + 1
WM_TRAY = win32con.WM_APP + 2
TIMER_CONFIG = 1
CONFIG_REFRESH_MS = 10 * 60 * 1000
MUTEX_NAME = "Local\\AiDlpClipboardGuard"
VIRTUAL_FILE_FORMATS = {"FileGroupDescriptorW", "FileGroupDescriptor", "FileContents"}

# Formatos que não são memória simples (objetos GDI, formatos privados): não são copiados.
_SKIP = {win32con.CF_BITMAP, win32con.CF_METAFILEPICT, win32con.CF_PALETTE, win32con.CF_ENHMETAFILE,
         win32con.CF_OWNERDISPLAY, win32con.CF_DSPBITMAP, win32con.CF_DSPMETAFILEPICT,
         win32con.CF_DSPENHMETAFILE, win32con.CF_DSPTEXT}

WinEventProc = ctypes.WINFUNCTYPE(None, wt.HANDLE, wt.DWORD, wt.HWND, wt.LONG, wt.LONG, wt.DWORD, wt.DWORD)
user32.SetWinEventHook.restype = wt.HANDLE
user32.SetWinEventHook.argtypes = [wt.DWORD, wt.DWORD, wt.HMODULE, WinEventProc, wt.DWORD, wt.DWORD, wt.DWORD]
user32.UnhookWinEvent.argtypes = [wt.HANDLE]
user32.AddClipboardFormatListener.argtypes = [wt.HWND]
user32.AddClipboardFormatListener.restype = wt.BOOL
user32.RemoveClipboardFormatListener.argtypes = [wt.HWND]
user32.GetClipboardSequenceNumber.restype = wt.DWORD
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wt.BOOL
kernel32.CloseHandle.argtypes = [wt.HANDLE]
user32.SetTimer.argtypes = [wt.HWND, ctypes.c_size_t, wt.UINT, ctypes.c_void_p]
user32.SetTimer.restype = ctypes.c_size_t


def exe_of_window(hwnd) -> Optional[str]:
    """Nome do executável dono da janela (ex.: claude.exe)."""
    try:
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
    except pywintypes.error:
        return None
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        size = wt.DWORD(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return None
        return os.path.basename(buf.value).lower()
    finally:
        kernel32.CloseHandle(h)


def _dropfiles(paths: List[str]) -> bytes:
    """Estrutura DROPFILES (CF_HDROP) com caminhos em UTF-16."""
    header = struct.pack("<IiiII", 20, 0, 0, 0, 1)  # pFiles, pt.x, pt.y, fNC, fWide
    body = "".join(p + "\0" for p in paths) + "\0"
    return header + body.encode("utf-16-le")


def _dib_to_png(dib: bytes) -> Optional[bytes]:
    try:
        from PIL import BmpImagePlugin

        im = BmpImagePlugin.DibImageFile(io.BytesIO(dib))
        out = io.BytesIO()
        im.save(out, "PNG")
        return out.getvalue()
    except Exception:  # noqa: BLE001
        return None


def _png_to_dib(png: bytes) -> Optional[bytes]:
    try:
        from PIL import Image

        im = Image.open(io.BytesIO(png)).convert("RGB")
        out = io.BytesIO()
        im.save(out, "BMP")
        return out.getvalue()[14:]  # sem o cabeçalho de arquivo BMP
    except Exception:  # noqa: BLE001
        return None


class WinClipboard:
    def __init__(self, hwnd) -> None:
        self.hwnd = hwnd
        self.cf_png = win32clipboard.RegisterClipboardFormat("PNG")

    def _open(self) -> None:
        for _ in range(25):  # outro programa pode estar com a área de transferência aberta
            try:
                win32clipboard.OpenClipboard(self.hwnd)
                return
            except pywintypes.error:
                time.sleep(0.02)
        raise OSError("clipboard busy")

    def sequence(self) -> int:
        return int(user32.GetClipboardSequenceNumber())

    def snapshot(self) -> Snapshot:
        snap = Snapshot()
        fmts = []
        self._open()
        try:
            fmt = 0
            while True:
                fmt = win32clipboard.EnumClipboardFormats(fmt)
                if not fmt:
                    break
                fmts.append(fmt)
            for f in fmts:
                if f in _SKIP or 0x0200 <= f <= 0x03FF:
                    continue
                try:
                    snap.formats[f] = win32clipboard.GetClipboardData(f)
                except (pywintypes.error, TypeError, MemoryError):
                    continue
        finally:
            win32clipboard.CloseClipboard()
        text = snap.formats.get(win32con.CF_UNICODETEXT)
        snap.text = text if isinstance(text, str) else None
        for f in fmts:
            if f >= 0xC000:
                try:
                    if win32clipboard.GetClipboardFormatName(f) in VIRTUAL_FILE_FORMATS:
                        snap.virtual_files = True
                except pywintypes.error:
                    pass
        files = snap.formats.get(win32con.CF_HDROP)
        snap.files = list(files) if isinstance(files, (tuple, list)) else []
        png = snap.formats.get(self.cf_png)
        if isinstance(png, bytes) and png:
            snap.image_png = png
        elif isinstance(snap.formats.get(win32con.CF_DIB), bytes):
            snap.image_png = _dib_to_png(snap.formats[win32con.CF_DIB])
        return snap

    def clear(self) -> int:
        self._open()
        try:
            win32clipboard.EmptyClipboard()
        finally:
            win32clipboard.CloseClipboard()
        return self.sequence()

    def write(self, text: Optional[str], files: List[str], image_png: Optional[bytes]) -> int:
        self._open()
        try:
            win32clipboard.EmptyClipboard()
            if text:
                win32clipboard.SetClipboardData(win32con.CF_UNICODETEXT, text)
            if files:
                win32clipboard.SetClipboardData(win32con.CF_HDROP, _dropfiles(files))
            if image_png:
                win32clipboard.SetClipboardData(self.cf_png, image_png)
                dib = _png_to_dib(image_png)
                if dib:
                    win32clipboard.SetClipboardData(win32con.CF_DIB, dib)
        finally:
            win32clipboard.CloseClipboard()
        return self.sequence()

    def restore(self, snap: Snapshot) -> int:
        self._open()
        try:
            win32clipboard.EmptyClipboard()
            for f, data in snap.formats.items():
                try:
                    if f == win32con.CF_HDROP:
                        win32clipboard.SetClipboardData(f, _dropfiles(list(data)))
                    elif isinstance(data, (str, bytes)):
                        win32clipboard.SetClipboardData(f, data)
                except (pywintypes.error, TypeError):
                    continue
        finally:
            win32clipboard.CloseClipboard()
        return self.sequence()


class App:
    def __init__(self) -> None:
        self.calls: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aidlp-clip")
        self.hwnd = None
        self.hicon = 0
        self._hook = None
        self._proc = WinEventProc(self._on_win_event)  # referência viva (senão o ctypes libera)
        self.msg_taskbar = win32gui.RegisterWindowMessage("TaskbarCreated")

    # -------------------------------------------------------- janela/laço
    def run(self) -> int:
        mutex = win32event.CreateMutex(None, False, MUTEX_NAME)
        if win32api.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            return 0
        wc = win32gui.WNDCLASS()
        wc.hInstance = win32api.GetModuleHandle(None)
        wc.lpszClassName = "AiDlpClipboardGuard"
        wc.lpfnWndProc = self._wndproc
        win32gui.RegisterClass(wc)
        self.hwnd = win32gui.CreateWindow(wc.lpszClassName, "AI-DLP", 0, 0, 0, 0, 0, 0, 0, wc.hInstance, None)
        clipboard = WinClipboard(self.hwnd)
        self.guard = Guard(clipboard, self.notify, run_async=self._run_async, dispatch=self._dispatch)
        self._load_config()
        if not user32.AddClipboardFormatListener(self.hwnd):
            log.error("AddClipboardFormatListener failed: %s", ctypes.get_last_error())
            return 1
        self._hook = user32.SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, None, self._proc,
                                            0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS)
        if not self._hook:
            log.error("SetWinEventHook failed: %s", ctypes.get_last_error())
            return 1
        self._add_icon()
        user32.SetTimer(self.hwnd, TIMER_CONFIG, CONFIG_REFRESH_MS, None)
        # já começa com um aplicativo protegido em primeiro plano?
        self.guard.on_foreground(exe_of_window(win32gui.GetForegroundWindow()))
        win32gui.PumpMessages()
        user32.UnhookWinEvent(self._hook)
        user32.RemoveClipboardFormatListener(self.hwnd)
        self.pool.shutdown(wait=False)
        del mutex
        return 0

    def _wndproc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == WM_CLIPBOARDUPDATE:
                self.guard.on_clipboard_update()
                return 0
            if msg == WM_APP_RUN:
                while True:
                    try:
                        fn = self.calls.get_nowait()
                    except queue.Empty:
                        break
                    fn()
                return 0
            if msg == win32con.WM_TIMER and wparam == TIMER_CONFIG:
                self._run_async(self._fetch_config, lambda cfg: self._dispatch(lambda: self._apply_config(cfg)))
                return 0
            if msg == self.msg_taskbar:  # Explorer reiniciado: recoloca o ícone
                self._add_icon()
                return 0
            if msg == win32con.WM_DESTROY:
                win32gui.PostQuitMessage(0)
                return 0
        except Exception as exc:  # noqa: BLE001 - não derruba o laço; sem conteúdo no log
            log.error("clipboard guard error: %s", type(exc).__name__)
        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

    def _on_win_event(self, hook, event, hwnd, id_obj, id_child, thread, ms):
        try:
            self.guard.on_foreground(exe_of_window(hwnd) if hwnd else None)
        except Exception as exc:  # noqa: BLE001
            log.error("foreground handler error: %s", type(exc).__name__)

    # -------------------------------------------------------- threads
    def _run_async(self, work: Callable[[], Any], done: Callable[[Any], None]) -> None:
        from .guard import _call

        def job():
            done(_call(work))
        self.pool.submit(job)

    def _dispatch(self, fn: Callable[[], None]) -> None:
        self.calls.put(fn)
        win32gui.PostMessage(self.hwnd, WM_APP_RUN, 0, 0)

    # -------------------------------------------------------- configuração
    def _fetch_config(self):
        try:
            return localclient.ask("client_config", {}).get("clipboard")
        except localclient.AgentUnavailable:
            return None

    def _apply_config(self, cfg) -> None:
        if not isinstance(cfg, dict):
            return  # agente fora: mantém o que tinha (a guarda continua, falha segura)
        self.guard.enabled = bool(cfg.get("enabled", True))
        self.guard.restore_on_leave = bool(cfg.get("restore_on_leave", True))
        apps = cfg.get("apps")
        if isinstance(apps, list) and apps:
            self.guard.set_apps(apps)

    def _load_config(self) -> None:
        self.guard.set_apps(DEFAULT_APPS)
        self._apply_config(self._fetch_config())

    # -------------------------------------------------------- avisos
    def _add_icon(self) -> None:
        try:
            self.hicon = win32gui.LoadIcon(0, 32518)  # IDI_SHIELD
        except pywintypes.error:
            self.hicon = win32gui.LoadIcon(0, win32con.IDI_APPLICATION)
        nid = (self.hwnd, 0, win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP, WM_TRAY, self.hicon,
               "AI-DLP: área de transferência protegida")
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, nid)
        except pywintypes.error:
            pass

    def notify(self, kind: str, title: str, detail: str) -> None:
        flags = {"block": win32gui.NIIF_ERROR, "review": win32gui.NIIF_WARNING}.get(kind, win32gui.NIIF_INFO)
        nid = (self.hwnd, 0, win32gui.NIF_INFO, WM_TRAY, self.hicon, "AI-DLP", detail[:255], 10000,
               title[:63], flags)
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, nid)
        except Exception:  # noqa: BLE001 - aviso é acessório; a proteção já foi aplicada
            pass


def main() -> int:
    if sys.platform != "win32":
        print("A guarda da área de transferência só roda no Windows.", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.WARNING)
    return App().run()
