"""Hook do Claude Code: inspeção antes de o conteúdo ir para o modelo.

Registrado pela configuração gerenciada do Claude Code (managed-settings),
roda como o usuário a cada evento e conversa com o serviço AI-DLP pelo mesmo
pipe da extensão. Leve de propósito: só json/os/sys (sem pydantic nem
Presidio); quem inspeciona é o serviço.

Eventos tratados:
- UserPromptSubmit: o prompt (já com texto colado expandido) e os arquivos
  citados com @caminho (o Claude Code insere o conteúdo deles sem disparar
  PreToolUse). Qualquer achado bloqueia o prompt; para dado pessoal, a
  mensagem de bloqueio traz a versão sanitizada para reenviar.
- PreToolUse Read: confere o arquivo antes de ser lido (texto, CSV, Office, PDF,
  imagem por OCR). Com dado pessoal, nega e indica uma cópia sanitizada em
  %TEMP%\\aidlp-copias; com segredo ou formato não suportado, nega.
  Ferramentas MCP: confere o que o agente vai enviar para fora.
- PostToolUse (Bash, Grep, Read, MCP...): confere a saída antes de o modelo vê-la
  e, se preciso, troca o texto por uma versão sanitizada ou por um aviso
  (`updatedToolOutput`, mesma estrutura, só os textos mudam).

Falha segura: sem o serviço, bloqueia (prompt), nega (leitura) ou retém a
saída inteira. A configuração gerenciada também usa ``onFailure: block``.
Nada é registrado em log; o serviço gera os eventos (sem conteúdo).
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

APPLICATION = "claude-code"
DESTINATION = "api.anthropic.com"
MAX_STDIN = 64 * 1024 * 1024
MAX_FILE_BYTES = 25 * 1024 * 1024         # mesmo limite do agente; acima disso: nega
MAX_MENTIONS = 20
# Ferramentas internas cuja saída não carrega conteúdo de arquivos/sistemas.
SKIP_OUTPUT_TOOLS = {"Glob", "TodoWrite", "ExitPlanMode", "AskUserQuestion", "Task", "Agent", "Write", "Edit",
                     "MultiEdit", "NotebookEdit", "LS"}
_MENTION = re.compile(r"(?<![\w`])@(\"[^\"]+\"|[^\s`'\"<>|]+)")

from ..localclient import (KIND_NAMES, AgentUnavailable, ask, copies_root, describe, fetch_output,  # noqa: F401
                           save_copy, worst)
from .. import localclient


def scan_text(text: str, channel: str) -> Dict[str, Any]:
    return localclient.scan_text(text, APPLICATION, DESTINATION, channel)


def scan_file(data: bytes, name: str) -> Dict[str, Any]:
    return localclient.scan_file(data, name, APPLICATION, DESTINATION, "file")


def _resolve(cwd: str, p: str) -> Path:
    p = p.strip('"')
    path = Path(os.path.expandvars(os.path.expanduser(p)))
    return path if path.is_absolute() else Path(cwd or ".") / path


def mentioned_files(prompt: str, cwd: str) -> List[Path]:
    out: List[Path] = []
    for m in _MENTION.finditer(prompt):
        token = m.group(1).rstrip(".,;:!?)")
        token = re.sub(r"#L\d+(?:-\d+)?$", "", token)  # @arquivo#L10-20
        path = _resolve(cwd, token)
        if path.is_file() and path not in out:
            out.append(path)
        if len(out) >= MAX_MENTIONS:
            break
    return out


def inspect_file(path: Path) -> Dict[str, Any]:
    """Inspeção de um arquivo pelo agente. Com dado pessoal sanitizável, grava a
    cópia sanitizada e devolve o caminho em ``copy_path``."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return {"decision": "BLOCK", "reason": "FILE_TOO_LARGE", "entities": []}
        data = path.read_bytes()
    except OSError:
        return {"decision": "BLOCK", "reason": "FILE_UNREADABLE", "entities": []}
    if not data.strip():
        return {"decision": "ALLOW", "entities": []}
    r = scan_file(data, path.name)
    if r.get("decision") == "SANITIZE":
        out = fetch_output(r["output_id"], int(r.get("output_size", 0))) if r.get("output_id") else None
        copy = save_copy(path.name, out) if out else None
        if copy is None:
            return {**r, "decision": "BLOCK"}
        r = {**r, "copy_path": str(copy)}
    return r


_REASONS = {
    "UNSUPPORTED_FORMAT": "o tipo de arquivo não pode ser inspecionado (.zip, .doc/.xls antigos, binários)",
    "FILE_TOO_LARGE": "o arquivo é grande demais para ser inspecionado (até 25 MB)",
    "CONTENT_TOO_LARGE": "o arquivo tem texto demais para ser inspecionado",
    "IMAGE_TOO_LARGE": "a imagem é grande demais para ser inspecionada",
    "IMAGE_NO_TEXT": "não foi possível ler texto na imagem para confirmar que é segura",
    "FILE_ENCRYPTED": "o arquivo é protegido por senha e não pode ser inspecionado",
    "FILE_UNREADABLE": "o arquivo está corrompido ou não pôde ser lido",
    "FILE_SCAN_TIMEOUT": "a inspeção demorou demais",
    "FILE_CONTENT_UNVERIFIED": "tem conteúdo que não pode ser verificado (macro, objeto incorporado, página ilegível)",
    "SANITIZATION_UNSUPPORTED": "tem dados pessoais e este formato não pode ser corrigido automaticamente",
    "SANITIZATION_UNVERIFIED": "tem dados pessoais num ponto que não pôde ser corrigido com segurança",
    "OCR_FAILED": "não foi possível inspecionar o conteúdo",
    "OCR_TIMEOUT": "não foi possível inspecionar o conteúdo",
}


def _why(result: Dict[str, Any]) -> str:
    reason = result.get("reason", "")
    if reason in _REASONS:
        return _REASONS[reason]
    return f"contém {describe(result)}"


# ---------------------------------------------------------------- eventos
def on_prompt(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    prompt = str(data.get("prompt") or "")
    cwd = str(data.get("cwd") or "")
    problems: List[str] = []
    sanitized = None
    if prompt.strip():
        r = scan_text(prompt, "prompt")
        if r.get("decision") == "SANITIZE":
            sanitized = r.get("sanitized_text")
            problems.append(f"A mensagem contém {describe(r)}.")
        elif r.get("decision") != "ALLOW":
            problems.append(f"A mensagem {_why(r)}.")
    for path in mentioned_files(prompt, cwd):
        r = inspect_file(path)
        if r.get("decision") == "SANITIZE" and r.get("copy_path"):
            problems.append(f"O arquivo {path.name} contém {describe(r)}. Uma cópia com esses dados trocados foi "
                            f'salva em "{r["copy_path"]}"; cite essa cópia no lugar do original.')
            sanitized = None
        elif r.get("decision") != "ALLOW":
            problems.append(f"O arquivo {path.name} {_why(r)}.")
            sanitized = None  # não dá para sugerir reenvio com o arquivo junto
    if not problems:
        return None
    reason = "AI-DLP: envio bloqueado para proteger dados da empresa. " + " ".join(problems)
    if sanitized:
        reason += ("\n\nSe os dados não forem necessários, reenvie esta versão (os dados foram trocados por "
                   "marcadores):\n\n" + sanitized)
    return {"decision": "block", "reason": reason,
            "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}}


def _deny(reason: str) -> Dict[str, Any]:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def _strings(obj: Any) -> List[str]:
    out: List[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_strings(v))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(_strings(v))
    return out


def on_pre_tool(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    tool = str(data.get("tool_name") or "")
    tin = data.get("tool_input") or {}
    if tool in ("Read", "NotebookRead") and isinstance(tin, dict):
        p = tin.get("file_path") or tin.get("notebook_path")
        if not p:
            return None
        path = _resolve(str(data.get("cwd") or ""), str(p))
        if not path.is_file():
            return None  # o Claude Code devolve o erro normal
        r = inspect_file(path)
        if r.get("decision") == "ALLOW":
            return None
        if r.get("decision") == "SANITIZE" and r.get("copy_path"):
            # A leitura é negada e a cópia é indicada (em vez de trocar o caminho por
            # baixo): a leitura da cópia passa pelas regras de permissão normais.
            return _deny(f"AI-DLP: {path.name} contém {describe(r)}. Uma cópia com esses dados trocados por "
                         f'marcadores (ex.: [CPF_001]) foi salva em "{r["copy_path"]}". Leia essa cópia no lugar '
                         "do original.")
        return _deny(f"AI-DLP: leitura de {path.name} negada: {_why(r)}. Use uma cópia sem dados sensíveis "
                     "ou peça ao usuário para descrever o conteúdo necessário.")
    if tool.startswith("mcp__"):
        text = "\n".join(_strings(tin))
        if text.strip():
            r = scan_text(text, "action")
            if r.get("decision") != "ALLOW":
                return _deny(f"AI-DLP: envio para {tool} negado: {_why(r)}.")
    return None


NOTICE = "[AI-DLP: conteúdo retido ({kinds}). O original não foi enviado ao modelo.]"


def _rewrite(obj: Any, fn) -> Any:
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, dict):
        return {k: _rewrite(v, fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_rewrite(v, fn) for v in obj]
    return obj


def on_post_tool(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    tool = str(data.get("tool_name") or "")
    if tool in SKIP_OUTPUT_TOOLS:
        return None
    resp = data.get("tool_response")
    texts = [s for s in _strings(resp) if s.strip()]
    if not texts:
        return None
    r = scan_text("\n".join(texts), "output")
    if r.get("decision") == "ALLOW":
        return None

    def fix(s: str) -> str:
        if not s.strip():
            return s
        one = scan_text(s, "output")
        d = one.get("decision")
        if d == "ALLOW":
            return s
        if d == "SANITIZE" and one.get("sanitized_text") is not None:
            return one["sanitized_text"]
        return NOTICE.format(kinds=describe(one) if one.get("entities") else _why(one))

    new = _rewrite(resp, fix)
    return {"hookSpecificOutput": {
        "hookEventName": "PostToolUse",
        "updatedToolOutput": new,
        "additionalContext": f"AI-DLP: parte da saída de {tool} foi sanitizada ou retida por conter {describe(r)}. "
                             "Não tente obter os valores originais por outro caminho.",
    }}


def _fail_closed(event: str) -> Dict[str, Any]:
    msg = "AI-DLP: a proteção de dados está indisponível (serviço parado?). Por segurança, o conteúdo não foi enviado."
    if event == "UserPromptSubmit":
        return {"decision": "block", "reason": msg,
                "hookSpecificOutput": {"hookEventName": event, "suppressOriginalPrompt": True}}
    if event == "PreToolUse":
        return _deny(msg)
    if event == "PostToolUse":
        return {"hookSpecificOutput": {"hookEventName": event, "updatedToolOutput": None}}  # substituído abaixo
    return {}


HANDLERS = {"UserPromptSubmit": on_prompt, "PreToolUse": on_pre_tool, "PostToolUse": on_post_tool}


def handle(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    event = str(data.get("hook_event_name") or "")
    fn = HANDLERS.get(event)
    if fn is None:
        return None
    try:
        return fn(data)
    except AgentUnavailable:
        out = _fail_closed(event)
        if event == "PostToolUse":
            out["hookSpecificOutput"]["updatedToolOutput"] = _rewrite(
                data.get("tool_response"), lambda s: "[AI-DLP indisponível: saída retida.]" if s.strip() else s)
        return out


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_STDIN + 1)
    if len(raw) > MAX_STDIN:
        print("AI-DLP: evento grande demais para inspecionar.", file=sys.stderr)
        return 2  # bloqueia
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        print("AI-DLP: evento inválido.", file=sys.stderr)
        return 2
    out = handle(data)
    if out:
        sys.stdout.buffer.write(json.dumps(out).encode("ascii"))  # ASCII: independe da página de código do console
        sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
