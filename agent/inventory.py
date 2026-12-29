"""Inventário de ferramentas de IA instaladas na máquina (somente presença).

Confere caminhos conhecidos em cada perfil de usuário (e em Program Files)
e informa ao servidor, no heartbeat, quais ferramentas existem e se estão
protegidas. Não lê conteúdo de arquivos nem histórico, não lista nomes de
usuário: só "ferramenta X presente em N perfis".

As regras vêm do catálogo de destinos do servidor (pacote de política,
campo ``tools``); sem catálogo, valem as padrão abaixo.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .hooks import install as hooks_install

# key, nome, caminhos ({home} = perfil do usuário, {pf} = Program Files), proteção disponível
DEFAULT_TOOLS: List[Dict[str, Any]] = [
    {"key": "claude-code", "name": "Claude Code", "protection": "hook",
     "paths": ["{home}/.local/bin/claude.exe", "{home}/.local/bin/claude", "{home}/AppData/Roaming/npm/claude.cmd",
               "{home}/.claude/settings.json", "{home}/.claude.json"]},
    {"key": "codex", "name": "OpenAI Codex CLI", "protection": "planned",
     "paths": ["{home}/.codex/config.toml", "{home}/AppData/Roaming/npm/codex.cmd"]},
    {"key": "gemini-cli", "name": "Gemini CLI", "protection": "planned",
     "paths": ["{home}/.gemini/settings.json", "{home}/AppData/Roaming/npm/gemini.cmd"]},
    {"key": "cursor", "name": "Cursor", "protection": "planned",
     "paths": ["{home}/AppData/Local/Programs/cursor/Cursor.exe", "{home}/.cursor/argv.json"]},
    {"key": "kimi-code", "name": "Kimi Code CLI", "protection": "planned",
     "paths": ["{home}/.kimi-code/config.toml", "{home}/.kimi/config.toml"]},
    {"key": "claude-desktop", "name": "Claude (app de desktop)", "protection": "none",
     "paths": ["{home}/AppData/Local/AnthropicClaude/claude.exe", "{home}/AppData/Roaming/Claude/config.json"]},
    {"key": "chatgpt-desktop", "name": "ChatGPT (app de desktop)", "protection": "none",
     "paths": ["{home}/AppData/Local/Packages/OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0"]},
    {"key": "copilot-cli", "name": "GitHub Copilot CLI", "protection": "planned",
     "paths": ["{home}/.copilot/config.json", "{home}/AppData/Roaming/npm/copilot.cmd"]},
]
CACHE_S = 600
_SKIP_PROFILES = {"public", "default", "default user", "all users", "defaultapppool", "wdagutilityaccount"}


def user_homes() -> List[Path]:
    if sys.platform != "win32":
        return [Path.home()]
    root = Path(os.environ.get("SystemDrive", "C:") + "\\") / "Users"
    try:
        return [p for p in root.iterdir() if p.is_dir() and p.name.lower() not in _SKIP_PROFILES]
    except OSError:
        return []


def _expand(pattern: str, home: Path) -> Path:
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    return Path(pattern.replace("{home}", str(home)).replace("{pf}", pf))


def protection_status(key: str) -> Optional[bool]:
    if key == "claude-code":
        return bool(hooks_install.status_claude_code().get("installed"))
    return None  # sem proteção disponível ainda


class Inventory:
    def __init__(self, tools: Optional[Iterable[Dict[str, Any]]] = None, homes=user_homes) -> None:
        self._tools = list(tools or DEFAULT_TOOLS)
        self._homes = homes
        self._cache: Optional[List[Dict[str, Any]]] = None
        self._at = 0.0

    def set_tools(self, tools: Iterable[Dict[str, Any]]) -> None:
        tools = [t for t in tools if isinstance(t, dict) and t.get("key") and t.get("paths")]
        if tools:
            self._tools = tools
            self._cache = None

    def scan(self, force: bool = False) -> List[Dict[str, Any]]:
        if not force and self._cache is not None and time.monotonic() - self._at < CACHE_S:
            return self._cache
        homes = self._homes()
        out = []
        for t in self._tools:
            profiles = 0
            for h in homes:
                if any(_expand(p, h).exists() for p in t["paths"] if "{home}" in p):
                    profiles += 1
            system = any(_expand(p, Path("/")).exists() for p in t["paths"] if "{home}" not in p)
            if profiles or system:
                out.append({"key": t["key"], "name": t.get("name", t["key"])[:64], "profiles": profiles,
                            "protected": protection_status(t["key"]), "protection": t.get("protection", "none")})
        self._cache, self._at = out, time.monotonic()
        return out
