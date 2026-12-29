"""Controle de integridade do agente instalado.

O build do instalador grava ``integrity.json`` (SHA-256 de cada arquivo de
código do agente) ao lado do pacote ``agent``. Na instalação o MSI deixa a
pasta só com escrita para administradores; mesmo assim o agente confere os
arquivos ao iniciar e a cada heartbeat. Alteração vira evento CRITICAL
(``AGENT_INTEGRITY_FAILED``) e aparece no painel.

Em desenvolvimento (sem integrity.json) o estado é ``unknown``.

    python -m agent.integrity build <pasta_app>   # gera o manifesto (build)
    python -m agent.integrity check <pasta_app>   # confere (diagnóstico)
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List, Tuple

MANIFEST = "integrity.json"
PATTERNS = ("*.py", "*.json", "*.html", "*.js")   # código e dados que mudam comportamento
SKIP_DIRS = {"__pycache__", "tests"}


def app_root() -> Path:
    """Pasta que contém o pacote ``agent`` (no instalado: <INSTALLDIR>\\app)."""
    return Path(__file__).resolve().parent.parent


def _files(root: Path) -> List[Path]:
    out = []
    for pattern in PATTERNS:
        for p in (root / "agent").rglob(pattern):
            if not SKIP_DIRS.intersection(p.relative_to(root).parts):
                out.append(p)
    return sorted(set(out))


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def build(root: Path, version: str = "") -> Dict[str, str]:
    files = {p.relative_to(root).as_posix(): _sha256(p) for p in _files(root)}
    (root / MANIFEST).write_text(json.dumps({"version": version, "files": files}, indent=1, sort_keys=True),
                                 encoding="utf-8")
    return files


def check(root: Path = None) -> Tuple[str, List[str]]:
    """("ok" | "modified" | "unknown", [arquivos alterados, novos ou ausentes])."""
    root = root or app_root()
    mf = root / MANIFEST
    if not mf.is_file():
        return "unknown", []
    try:
        expected: Dict[str, str] = json.loads(mf.read_text(encoding="utf-8"))["files"]
    except (OSError, ValueError, KeyError, TypeError):
        return "modified", [MANIFEST]
    current = {p.relative_to(root).as_posix(): p for p in _files(root)}
    problems = []
    for rel, digest in expected.items():
        p = current.pop(rel, None)
        if p is None:
            problems.append(rel)
        else:
            try:
                if _sha256(p) != digest:
                    problems.append(rel)
            except OSError:
                problems.append(rel)
    problems += sorted(current)  # arquivos novos (código injetado)
    return ("modified" if problems else "ok"), problems


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if len(argv) < 2 or argv[0] not in ("build", "check"):
        print("uso: python -m agent.integrity build|check <pasta_app> [versão]", file=sys.stderr)
        return 2
    root = Path(argv[1]).resolve()
    if argv[0] == "build":
        n = len(build(root, argv[2] if len(argv) > 2 else ""))
        print(f"{n} arquivos no manifesto")
        return 0
    status, problems = check(root)
    print(status)
    for p in problems:
        print("  " + p)
    return 0 if status == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
