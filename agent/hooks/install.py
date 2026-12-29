"""Instala (ou remove) a proteção AI-DLP nas ferramentas de IA da máquina.

    python -m agent.hooks.install claude-code --write     (como Administrador)
    python -m agent.hooks.install claude-code --print     (só mostra o JSON)
    python -m agent.hooks.install claude-code --remove

Claude Code: grava ``managed-settings.d/50-aidlp.json`` no diretório de
configuração gerenciada do sistema (Windows: ``C:\\Program Files\\ClaudeCode``),
que o Claude Code mescla com as demais políticas. Só administradores escrevem
ali, então o usuário não desliga a proteção. ``allowManagedHooksOnly`` impede
hooks do usuário/projeto/plugins de rodar antes/depois para contornar.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional

REPO = Path(__file__).resolve().parents[2]
RUN = REPO / "agent" / "hooks" / "run.py"
POLICY_FILE = "50-aidlp.json"
HOOK_TIMEOUT_S = 60

# Ferramentas cujo resultado vai ao modelo e pode trazer dados internos.
PRE_MATCHER = "Read|NotebookRead|mcp__.*"
POST_MATCHER = "Bash|BashOutput|Grep|Read|NotebookRead|mcp__.*"


def claude_code_dir() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClaudeCode"
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    return Path("/etc/claude-code")


def _python() -> str:
    """Executável real (forma exec do hook exige um .exe, não .cmd/.bat)."""
    exe = Path(sys.executable)
    if sys.platform == "win32" and exe.name.lower() == "pythonw.exe":
        exe = exe.with_name("python.exe")
    return str(exe)


def claude_code_settings(python: Optional[str] = None, run: Optional[Path] = None,
                         allow_managed_only: bool = True) -> Dict[str, Any]:
    hook = {"type": "command", "command": python or _python(), "args": [str(run or RUN), "claude-code"],
            "timeout": HOOK_TIMEOUT_S, "onFailure": "block"}
    settings: Dict[str, Any] = {
        "hooks": {
            "UserPromptSubmit": [{"hooks": [dict(hook)]}],
            "PreToolUse": [{"matcher": PRE_MATCHER, "hooks": [dict(hook)]}],
            "PostToolUse": [{"matcher": POST_MATCHER, "hooks": [dict(hook)]}],
        }
    }
    if allow_managed_only:
        settings["allowManagedHooksOnly"] = True
    return settings


def policy_path(base: Optional[Path] = None) -> Path:
    return (base or claude_code_dir()) / "managed-settings.d" / POLICY_FILE


def status_claude_code(base: Optional[Path] = None) -> Dict[str, Any]:
    """Proteção instalada? (usado pelo inventário do agente)."""
    p = policy_path(base)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"installed": False}
    hooks = data.get("hooks") or {}
    events = sorted(e for e in ("UserPromptSubmit", "PreToolUse", "PostToolUse") if hooks.get(e))
    has_run = any("run.py" in " ".join(h.get("args") or []) for e in events for m in hooks[e] for h in m.get("hooks", []))
    return {"installed": len(events) == 3 and has_run, "events": events,
            "managed_only": bool(data.get("allowManagedHooksOnly"))}


def write(base: Optional[Path] = None, allow_managed_only: bool = True) -> Path:
    p = policy_path(base)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(claude_code_settings(allow_managed_only=allow_managed_only), indent=2), encoding="utf-8")
    os.replace(tmp, p)
    return p


def remove(base: Optional[Path] = None) -> bool:
    p = policy_path(base)
    if p.exists():
        p.unlink()
        return True
    return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent.hooks.install")
    ap.add_argument("tool", choices=["claude-code"])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--print", action="store_true", dest="show")
    g.add_argument("--write", action="store_true")
    g.add_argument("--remove", action="store_true")
    g.add_argument("--status", action="store_true")
    ap.add_argument("--dir", help="diretório de configuração gerenciada (testes)")
    ap.add_argument("--allow-user-hooks", action="store_true",
                    help="não define allowManagedHooksOnly (hooks do usuário continuam rodando)")
    a = ap.parse_args(argv)
    base = Path(a.dir) if a.dir else None
    if a.show:
        print(json.dumps(claude_code_settings(allow_managed_only=not a.allow_user_hooks), indent=2))
    elif a.write:
        try:
            p = write(base, allow_managed_only=not a.allow_user_hooks)
        except PermissionError:
            print("Sem permissão: execute como Administrador.", file=sys.stderr)
            return 1
        print(f"Proteção do Claude Code instalada em {p}. Abra uma nova sessão do Claude Code e confira com /status.")
    elif a.remove:
        print("Removido." if remove(base) else "Nada a remover.")
    else:
        print(json.dumps(status_claude_code(base), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
