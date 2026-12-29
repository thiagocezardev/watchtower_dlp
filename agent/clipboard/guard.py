"""Guarda da área de transferência: a lógica, sem nada do Windows.

Roda no processo do usuário (agent/clipboard/win.py fornece a área de
transferência, a janela em primeiro plano e os avisos). Fluxo:

1. Um aplicativo de IA protegido (ex.: o Claude para desktop) passa a ser a
   janela ativa, ou algo é copiado enquanto ele está ativo.
2. O conteúdo copiado é **retirado** da área de transferência na hora (um
   Ctrl+V durante a inspeção não cola nada) e guardado só em memória.
3. O agente inspeciona texto, arquivos copiados no Explorer e imagens.
4. Tudo limpo: o conteúdo original volta, idêntico. Dado pessoal: entra a
   versão sanitizada (texto com [CPF_001]; arquivos trocados pelas cópias
   sanitizadas). Segredo ou conteúdo não verificável: sai, com um aviso.
5. Ao sair do aplicativo, o original volta para a área de transferência (se
   nada novo foi copiado), para não atrapalhar o trabalho em outros programas.

Agente fora do ar: nada é colado no aplicativo protegido (falha segura).
Sem captura de teclado: só a troca de janela ativa e a mudança da área de
transferência. Nada é registrado; os eventos (sem conteúdo) são do agente.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from .. import localclient
from ..localclient import AgentUnavailable

TEXT_LIMIT_FOR_SCAN_TEXT = 40_000   # acima disso o texto vai como arquivo (limite maior)
MAX_FILE_BYTES = 25 * 1024 * 1024
DEFAULT_APPS = [
    {"exe": "claude.exe", "application": "claude-desktop", "destination": "claude.ai"},
    {"exe": "chatgpt.exe", "application": "chatgpt-desktop", "destination": "chatgpt.com"},
]


@dataclass(frozen=True)
class Target:
    exe: str
    application: str
    destination: str


@dataclass
class Snapshot:
    """Conteúdo da área de transferência (formatos brutos para devolver igual)."""
    formats: Dict[int, Any] = field(default_factory=dict)
    text: Optional[str] = None
    files: List[str] = field(default_factory=list)
    image_png: Optional[bytes] = None
    # arquivos "virtuais" (anexo arrastado/copiado do Outlook, FileGroupDescriptorW): não dá para inspecionar
    virtual_files: bool = False

    @property
    def empty(self) -> bool:
        return not (self.text and self.text.strip()) and not self.files and not self.image_png \
            and not self.virtual_files

    def digest(self) -> str:
        """Impressão do conteúdo (só em memória) para não inspecionar de novo a
        cada troca de janela. Arquivos entram com tamanho e data de alteração."""
        h = hashlib.sha256()
        h.update((self.text or "").encode("utf-8", "surrogatepass"))
        for p in self.files:
            try:
                st = os.stat(p)
                h.update(f"\0{p}\0{st.st_size}\0{st.st_mtime_ns}".encode("utf-8", "surrogatepass"))
            except OSError:
                h.update(f"\0{p}\0?".encode("utf-8", "surrogatepass"))
        h.update(b"\0" + (self.image_png or b"") + (b"\0v" if self.virtual_files else b""))
        return h.hexdigest()


@dataclass
class Outcome:
    changed: bool
    text: Optional[str] = None
    files: List[str] = field(default_factory=list)
    image_png: Optional[bytes] = None
    sanitized: List[str] = field(default_factory=list)        # o que foi trocado
    removed: List[Tuple[str, str]] = field(default_factory=list)  # (o quê, por quê)
    unavailable: bool = False


class Inspector:
    """Pergunta ao agente pelo cliente local (pipe/socket)."""

    def text(self, text: str, t: Target) -> Dict[str, Any]:
        if len(text) <= TEXT_LIMIT_FOR_SCAN_TEXT:
            return localclient.scan_text(text, t.application, t.destination, "paste")
        r = localclient.scan_file(text.encode("utf-8"), "area-de-transferencia.txt", t.application, t.destination, "paste")
        if r.get("decision") == "SANITIZE":
            out = localclient.fetch_output(r["output_id"], int(r.get("output_size", 0))) if r.get("output_id") else None
            if out is None:
                return {**r, "decision": "BLOCK"}
            r = {**r, "sanitized_text": out.decode("utf-8")}
        return r

    def file(self, path: str, t: Target) -> Dict[str, Any]:
        try:
            if os.path.isdir(path):
                return {"decision": "BLOCK", "reason": "FOLDER", "entities": []}
            if os.path.getsize(path) > MAX_FILE_BYTES:
                return {"decision": "BLOCK", "reason": "FILE_TOO_LARGE", "entities": []}
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return {"decision": "BLOCK", "reason": "FILE_UNREADABLE", "entities": []}
        name = os.path.basename(path)
        r = localclient.scan_file(data, name, t.application, t.destination, "file")
        if r.get("decision") == "SANITIZE":
            out = localclient.fetch_output(r["output_id"], int(r.get("output_size", 0))) if r.get("output_id") else None
            copy = localclient.save_copy(name, out) if out else None
            if copy is None:
                return {**r, "decision": "BLOCK"}
            r = {**r, "copy_path": str(copy)}
        return r

    def image(self, png: bytes, t: Target) -> Dict[str, Any]:
        return localclient.scan_file(png, "imagem.png", t.application, t.destination, "image")


REASONS = {
    "FOLDER": "pasta não pode ser verificada",
    "FILE_TOO_LARGE": "grande demais para ser verificado",
    "FILE_UNREADABLE": "não pôde ser lido",
    "UNSUPPORTED_FORMAT": "formato não suportado",
    "FILE_ENCRYPTED": "protegido por senha",
    "IMAGE_NO_TEXT": "não foi possível ler a imagem para confirmar que é segura",
    "FILE_CONTENT_UNVERIFIED": "tem conteúdo que não pode ser verificado",
    "CONTENT_TOO_LARGE": "grande demais para ser verificado",
}


def why(r: Dict[str, Any]) -> str:
    if r.get("entities"):
        return "contém " + localclient.describe(r)
    return REASONS.get(r.get("reason", ""), "não pode ser enviado")


def decide(snap: Snapshot, t: Target, insp: Inspector) -> Outcome:
    """Inspeciona tudo o que foi copiado. Levanta AgentUnavailable."""
    out = Outcome(changed=False)
    if snap.text and snap.text.strip():
        r = insp.text(snap.text, t)
        d = r.get("decision")
        if d == "ALLOW":
            out.text = snap.text
        elif d == "SANITIZE" and r.get("sanitized_text") is not None:
            out.text, out.changed = r["sanitized_text"], True
            out.sanitized.append("texto copiado (" + localclient.describe(r) + ")")
        else:
            out.changed = True
            out.removed.append(("texto copiado", why(r)))
    for path in snap.files:
        r = insp.file(path, t)
        d, name = r.get("decision"), os.path.basename(path.rstrip("\\/")) or path
        if d == "ALLOW":
            out.files.append(path)
        elif d == "SANITIZE" and r.get("copy_path"):
            out.files.append(r["copy_path"])
            out.changed = True
            out.sanitized.append(f'"{name}" ({localclient.describe(r)})')
        else:
            out.changed = True
            out.removed.append((f'"{name}"', why(r)))
    if snap.virtual_files:
        out.changed = True
        out.removed.append(("anexo copiado de outro programa (ex.: Outlook)", "não pode ser verificado"))
    if snap.image_png and not snap.files:
        r = insp.image(snap.image_png, t)
        if r.get("decision") == "ALLOW":
            out.image_png = snap.image_png
        else:
            out.changed = True
            out.removed.append(("imagem copiada", why(r)))
    return out


def notice(o: Outcome) -> str:
    if o.unavailable:
        return "[AI-DLP: proteção indisponível; o conteúdo copiado não pode ser colado aqui agora.]"
    parts = [f"{what}: {reason}" for what, reason in o.removed]
    return "[AI-DLP: conteúdo retido da área de transferência. " + "; ".join(parts) + ".]"


class Guard:
    """Máquina de estados. As chamadas chegam pela thread da interface (Windows)
    ou direto (testes); a inspeção roda em `run_async` e o resultado volta por
    `dispatch` para a mesma thread da interface."""

    def __init__(self, clipboard, notifier, inspector: Optional[Inspector] = None,
                 apps: Optional[List[Dict[str, str]]] = None, restore_on_leave: bool = True,
                 run_async: Optional[Callable[[Callable[[], Any], Callable[[Any], None]], None]] = None,
                 dispatch: Optional[Callable[[Callable[[], None]], None]] = None) -> None:
        self.cb = clipboard
        self.notify = notifier
        self.insp = inspector or Inspector()
        self.restore_on_leave = restore_on_leave
        self.enabled = True
        self.set_apps(apps or DEFAULT_APPS)
        # padrão síncrono (testes): roda na hora e devolve na hora
        self.run_async = run_async or (lambda work, done: done(_call(work)))
        self.dispatch = dispatch or (lambda fn: fn())
        self.target: Optional[Target] = None
        self.original: Optional[Snapshot] = None   # o que o usuário copiou (só em memória)
        self.our_seq: Optional[int] = None         # sequência do que este processo gravou
        self.checked_seq: Optional[int] = None     # sequência já inspecionada e liberada
        self.pending_seq: Optional[int] = None     # área esvaziada aguardando a inspeção
        self.token = 0
        self._cache: Optional[Tuple[str, Target, Outcome]] = None  # último resultado (memória)

    def set_apps(self, apps: List[Dict[str, str]]) -> None:
        self.apps = {a["exe"].lower(): Target(a["exe"].lower(), a["application"], a["destination"]) for a in apps}

    # ------------------------------------------------------------ eventos
    def on_foreground(self, exe: Optional[str]) -> None:
        t = self.apps.get((exe or "").lower()) if self.enabled else None
        if t is not None:
            if self.target != t:
                self.target = t
            self._protect()
        elif self.target is not None:
            self._leave()

    def on_clipboard_update(self) -> None:
        if self.target is None:
            return
        seq = self.cb.sequence()
        if seq in (self.our_seq, self.pending_seq):
            return  # gravação deste processo
        # cópia nova enquanto o aplicativo protegido está ativo (inclusive o histórico Win+V)
        self.original = None
        self._protect()

    # ------------------------------------------------------------ internos
    def _protect(self) -> None:
        seq = self.cb.sequence()
        if seq in (self.our_seq, self.checked_seq, self.pending_seq):
            return
        snap = self.cb.snapshot()
        if snap.empty:
            self.checked_seq = seq
            return
        self.original = snap
        self.pending_seq = self.cb.clear()      # Ctrl+V durante a inspeção não cola o original
        self.token += 1
        token, target = self.token, self.target
        digest = snap.digest()
        if self._cache and self._cache[0] == digest and self._cache[1] == target \
                and all(os.path.exists(f) for f in self._cache[2].files):
            self._apply(token, self._cache[2])  # mesmo conteúdo já inspecionado
            return

        def work():
            res = decide(snap, target, self.insp)
            self._cache = (digest, target, res)
            return res

        def done(res):
            self.dispatch(lambda: self._apply(token, res))

        self.run_async(work, done)

    def _apply(self, token: int, res: Any) -> None:
        if token != self.token or self.original is None:
            return  # saiu do aplicativo ou copiou outra coisa: resultado descartado
        if self.cb.sequence() != self.pending_seq:
            self.original = None  # algo novo foi copiado durante a inspeção; ele terá a sua vez
            return
        snap = self.original
        self.pending_seq = None
        if isinstance(res, AgentUnavailable) or isinstance(res, BaseException):
            o = Outcome(changed=True, unavailable=True)
            self.our_seq = self.cb.write(notice(o), [], None)
            self.notify("block", "Colagem bloqueada: proteção indisponível",
                        "O conteúdo copiado não pode ser colado no aplicativo de IA agora. Ele volta ao sair do aplicativo.")
            return
        o: Outcome = res
        if not o.changed:
            self.our_seq = self.checked_seq = self.cb.restore(snap)
            self.original = None
            return
        text = o.text
        if not (o.text or o.files or o.image_png):
            text = notice(o)
        self.our_seq = self.cb.write(text, o.files, o.image_png)
        if o.removed and not (o.text or o.files or o.image_png):
            self.notify("block", "Conteúdo copiado retido",
                        "; ".join(f"{w}: {r}" for w, r in o.removed) + ". O original volta ao sair do aplicativo.")
        elif o.removed:
            self.notify("review", "Parte do conteúdo copiado foi retida",
                        "; ".join(f"{w}: {r}" for w, r in o.removed) +
                        (". Dados pessoais substituídos em: " + ", ".join(o.sanitized) if o.sanitized else "") + ".")
        else:
            self.notify("sanitize", "Dados pessoais substituídos antes de colar",
                        "Substituído em: " + ", ".join(o.sanitized) + ". O original volta ao sair do aplicativo.")

    def _leave(self) -> None:
        self.target = None
        self.token += 1  # descarta inspeção em andamento
        seq = self.cb.sequence()
        if self.original is not None and self.restore_on_leave and seq in (self.our_seq, self.pending_seq):
            self.our_seq = self.cb.restore(self.original)
            self.checked_seq = None
        self.original = None
        self.pending_seq = None


def _call(work):
    try:
        return work()
    except AgentUnavailable as exc:
        return exc
    except Exception as exc:  # noqa: BLE001 - qualquer falha: falha segura
        return exc
