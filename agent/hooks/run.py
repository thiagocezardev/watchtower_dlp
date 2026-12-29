"""Ponto de entrada dos hooks, chamado pelas ferramentas de IA.

    python <repo>/agent/hooks/run.py claude-code    (lê o evento em stdin)

Não depende do diretório atual (o Claude Code roda o hook na pasta do projeto).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

TOOLS = {"claude-code": "agent.hooks.claude_code"}


def _main() -> int:
    name = sys.argv[1] if len(sys.argv) > 1 else ""
    mod = TOOLS.get(name)
    if mod is None:
        print(f"AI-DLP: ferramenta desconhecida: {name}", file=sys.stderr)
        return 2
    import importlib
    return importlib.import_module(mod).main()


if __name__ == "__main__":
    raise SystemExit(_main())
