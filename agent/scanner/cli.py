"""CLI local para testar o motor de inspeção (sem serviço, sem rede).

Modo interativo (digite mensagens, uma por linha; 'sair' para encerrar):
    python -m agent.scanner.cli

Uma mensagem:
    python -m agent.scanner.cli --text "Mensagem de exemplo com [DADO_PESSOAL]"

Arquivo de texto (UTF-8):
    python -m agent.scanner.cli --file mensagem.txt

--audit mostra só os metadados que iriam ao servidor (sem conteúdo).
--json mostra a resposta completa em JSON.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .policy_engine import Policy
from .text_scanner import DEFAULT_POLICY, DEFAULT_RECOGNIZERS, ScanResult, TextScanner

_ICON = {"ALLOW": "LIBERADO", "SANITIZE": "SANITIZADO", "BLOCK": "BLOQUEADO", "REVIEW": "REVISAO"}


def _print(result: ScanResult, audit: bool, as_json: bool) -> None:
    if audit:
        print(json.dumps(result.audit_dict(), ensure_ascii=False, indent=2))
        return
    if as_json:
        print(json.dumps(result.response_dict(), ensure_ascii=False, indent=2))
        return
    d = result.response_dict()
    ents = ", ".join(f"{e['type']} x{e['count']}" for e in d["entities"]) or "nenhuma"
    print(f"  Decisao : {d['decision']} ({_ICON[d['decision']]})")
    print(f"  Motivo  : {d['reason']}   Severidade: {d['severity']}")
    print(f"  Entidades: {ents}")
    if "sanitized_text" in d:
        print(f"  Texto enviado a IA: {d['sanitized_text']}")
    print(f"  Tempo   : {result.duration_ms:.1f} ms")


def main() -> int:
    ap = argparse.ArgumentParser(description="AI-DLP: inspeção local de texto")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--text", help="mensagem a inspecionar")
    src.add_argument("--file", help="arquivo de texto UTF-8 a inspecionar")
    ap.add_argument("--policy", default=str(DEFAULT_POLICY))
    ap.add_argument("--recognizers", default=str(DEFAULT_RECOGNIZERS))
    ap.add_argument("--content-type", default="text", choices=["text", "image"])
    ap.add_argument("--audit", action="store_true", help="mostra só metadados de auditoria")
    ap.add_argument("--json", action="store_true", help="resposta completa em JSON")
    args = ap.parse_args()

    # Só força UTF-8 quando a entrada/saída é redirecionada. No console do
    # Windows o Python já usa a API Unicode do console; forçar UTF-8 ali
    # produz texto corrompido ("inspeÃ§Ã£o").
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure") and not stream.isatty():
            stream.reconfigure(encoding="utf-8")

    scanner = TextScanner(policy=Policy.load(args.policy), recognizers_config=args.recognizers)

    if args.text is not None or args.file is not None:
        text = args.text if args.text is not None else Path(args.file).read_text(encoding="utf-8")
        _print(scanner.scan(text, content_type=args.content_type), args.audit, args.json)
        return 0

    if not sys.stdin.isatty():  # texto via pipe/redirecionamento
        _print(scanner.scan(sys.stdin.read(), content_type=args.content_type), args.audit, args.json)
        return 0

    print("AI-DLP - teste do motor de inspeção. Digite uma mensagem e Enter ('sair' encerra).")
    print("Carregando modelos (alguns segundos na primeira vez)...", flush=True)
    warm = scanner.scan("aquecimento contato@exemplo.com.br")  # carrega NLP e lista de domínios
    if warm.result == "ERROR":
        print("Falha ao carregar o motor de inspeção. Veja a mensagem acima ou rode com -X faulthandler.", file=sys.stderr)
        return 1
    print("Pronto.", flush=True)
    while True:
        try:
            line = input("\nMensagem> ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if line.strip().lower() in {"sair", "exit", "quit"}:
            break
        _print(scanner.scan(line, content_type=args.content_type), args.audit, args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
