"""Linha de comando do agente.

    python -m agent.main run      [--config CAMINHO] [--data-dir DIR]   # primeiro plano
    python -m agent.main health   [--address ENDERECO]                 # consulta o agente em execução
    python -m agent.main register --enrollment-token TOKEN [--config]  # registro no servidor (uma vez)
    python -m agent.main validate-config --config CAMINHO

Serviço Windows: ver agent/service.py e docs/INSTALLATION.md.
"""
from __future__ import annotations

import argparse
import json
import signal
import socket
import sys
import uuid
from pathlib import Path

from pydantic import ValidationError

from .config import AgentConfig, apply_registry_policy, default_config_path


def _load_config(args, use_default: bool = True) -> AgentConfig:
    if args.config:
        cfg = AgentConfig.load(Path(args.config))
    else:
        path = default_config_path()
        cfg = AgentConfig.load(path if use_default and path.exists() else None)
    cfg = apply_registry_policy(cfg)  # GPO (HKLM\\SOFTWARE\\Policies\\PUBLIC\\AI-DLP)
    if getattr(args, "data_dir", None):
        cfg = cfg.model_copy(update={"agent": cfg.agent.model_copy(update={"data_dir": args.data_dir})})
    return cfg


def cmd_run(args) -> int:
    from .config import REPO_ROOT
    from .runtime import AgentRuntime

    # Primeiro plano não lê %ProgramData%\AI-DLP (do serviço, ACL só para
    # administradores); use --config para apontar outra configuração.
    cfg = _load_config(args, use_default=False)
    if not (args.data_dir or cfg.agent.data_dir):
        # Modo desenvolvimento sem config: dados no repositório, sem tocar em
        # %ProgramData% (que é do serviço e tem ACL só para administradores).
        cfg = cfg.model_copy(update={"agent": cfg.agent.model_copy(update={"data_dir": str(REPO_ROOT / ".dev-data")})})
    rt = AgentRuntime(cfg, console_logs=True, secure_dir=sys.platform != "win32")
    rt.start()
    print(f"Agente em execução. Dados em {cfg.data_dir}. Ctrl+C para encerrar.", file=sys.stderr)

    stop_requested = []

    def _stop(*_):  # só sinaliza; o encerramento acontece fora do handler
        stop_requested.append(True)

    signal.signal(signal.SIGINT, _stop)
    for name in ("SIGTERM", "SIGBREAK"):  # SIGBREAK: Ctrl+Break no Windows
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _stop)
    while not stop_requested:
        rt.wait(0.5)  # espera curta: permite Ctrl+C no Windows
    rt.stop()
    print("Agente encerrado.", file=sys.stderr)
    return 0


def cmd_health(args) -> int:
    from .config import default_ipc_address
    from .ipc.native_host import request

    address = args.address or default_ipc_address()
    try:
        resp = request(address, {"v": 1, "id": f"cli-{uuid.uuid4().hex[:8]}", "type": "health"})
    except OSError:
        print("Agente indisponível (não está em execução ou sem permissão no canal local).", file=sys.stderr)
        return 1
    print(json.dumps(resp, ensure_ascii=False, indent=2))
    return 0 if resp.get("ok") else 1


def cmd_register(args) -> int:
    from .communication.credential_store import CredentialStore
    from .communication.server_client import AuthError, ServerClient, ServerError

    cfg = _load_config(args)
    if not cfg.server.url:
        print("server.url não configurado no config.json.", file=sys.stderr)
        return 2
    client = ServerClient(cfg.server.url, timeout=cfg.server.timeout_seconds, ca_bundle=cfg.server.ca_bundle)
    try:
        creds = client.register(args.enrollment_token, socket.gethostname())
    except (ServerError, AuthError) as exc:
        print(f"Falha no registro: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()
    CredentialStore(cfg.data_dir).save(creds)
    print(f"Agente registrado: {creds.agent_id}")
    return 0


def cmd_validate(args) -> int:
    try:
        cfg = AgentConfig.load(args.config)
    except (ValidationError, ValueError, OSError) as exc:
        print(f"Configuração inválida:\n{exc}", file=sys.stderr)
        return 1
    print(json.dumps(json.loads(cfg.model_dump_json()), ensure_ascii=False, indent=2))
    return 0


def cmd_ocr_check(args) -> int:
    """Confere se o OCR de imagens funciona: Tesseract encontrado, idioma por e uma leitura real."""
    import tempfile
    from pathlib import Path

    from .scanner.image_scanner import OCR_LANG, ImageScanner, find_tesseract
    from .scanner.text_scanner import TextScanner

    insp = AgentConfig.load(args.config).inspection if args.config else AgentConfig().inspection
    cmd = find_tesseract(insp.tesseract_cmd)
    out = {"tesseract": cmd, "language": OCR_LANG, "available": False, "read_test": False}
    if cmd:
        with tempfile.TemporaryDirectory() as d:
            s = ImageScanner(TextScanner(), Path(d) / "t", max_bytes=1, ocr_timeout_s=insp.ocr_timeout_seconds,
                             tesseract_cmd=insp.tesseract_cmd, tessdata_dir=insp.tessdata_dir)
            out["available"] = s.available()
            if out["available"]:
                from PIL import Image, ImageDraw

                img = Image.new("L", (900, 120), 255)
                ImageDraw.Draw(img).text((20, 30), "Teste de leitura AI-DLP 2026", fill=0, font_size=40)
                import pytesseract
                txt = pytesseract.image_to_string(img, lang=OCR_LANG, config=s._config(), timeout=10)
                out["read_test"] = "2026" in txt
    print(json.dumps(out, ensure_ascii=False))
    return 0 if out["available"] and out["read_test"] else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ai-dlp-agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="executa o agente em primeiro plano")
    p.add_argument("--config")
    p.add_argument("--data-dir")
    p = sub.add_parser("health", help="consulta o agente em execução")
    p.add_argument("--address")
    p = sub.add_parser("register", help="registra o agente no servidor")
    p.add_argument("--enrollment-token", required=True)
    p.add_argument("--config")
    p.add_argument("--data-dir")
    p = sub.add_parser("validate-config", help="valida um config.json")
    p.add_argument("--config", required=True)
    p = sub.add_parser("ocr-check", help="confere o OCR de imagens (Tesseract + idioma por)")
    p.add_argument("--config")
    args = ap.parse_args(argv)
    return {"run": cmd_run, "health": cmd_health, "register": cmd_register, "validate-config": cmd_validate,
            "ocr-check": cmd_ocr_check}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
