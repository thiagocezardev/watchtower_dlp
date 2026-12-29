"""Ponto de entrada da guarda da área de transferência (pythonw.exe run.py).

Iniciada no logon de cada usuário (HKLM\\...\\Run, gravado pelo instalador).
Coloca a raiz do repositório no caminho de importação, como agent/hooks/run.py.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from agent.clipboard.win import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
