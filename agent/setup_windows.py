"""Instalação e remoção do agente no Windows (chamado pelo MSI, como SYSTEM).

    python.exe -m agent.setup_windows install --extension-id <id> [--server-url URL] [--enroll-token T]
                                              [--no-claude-code] [--no-clipboard] [--allow-user-hooks]
    python.exe -m agent.setup_windows uninstall [--remove-data]
    python.exe -m agent.setup_windows status

Layout instalado (C:\\Program Files\\AI-DLP):

    python\\            Python 3.11 embutido + Lib\\site-packages (dependências fixadas)
    app\\agent\\        código do agente
    app\\tesseract\\    Tesseract OCR + tessdata (por, osd)
    app\\integrity.json manifesto SHA-256 (agent/integrity.py)
    app\\native-host\\  lançador e manifesto do Native Messaging (gerados aqui)

Dados (configuração, fila, credencial, logs): %ProgramData%\\AI-DLP, com ACL só
para SYSTEM e Administradores (agent/runtime.py). A configuração vinda da GPO
(HKLM\\SOFTWARE\\Policies\\PUBLIC\\AI-DLP) prevalece sobre o config.json.

Cada passo é independente: uma falha num passo opcional (Claude Code, guarda)
não impede o serviço; falha no serviço faz a instalação falhar (o MSI desfaz).
Nada de conteúdo é registrado; o log de instalação vai para
%ProgramData%\\AI-DLP\\logs\\setup.log e para a saída (log do MSI).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable, List, Optional

SERVICE = "AiDlpAgent"
HOST_NAME = "com.PUBLIC.aidlp"
RUN_VALUE = "AiDlpClipboardGuard"
RUN_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
HOST_KEYS = (r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts", r"SOFTWARE\Google\Chrome\NativeMessagingHosts")
CREATE_NO_WINDOW = 0x08000000


# ---------------------------------------------------------------- caminhos
def app_dir() -> Path:
    return Path(__file__).resolve().parent.parent


def install_dir() -> Path:
    return app_dir().parent


def python_exe(gui: bool = False) -> Path:
    """python.exe do pacote (embutido). Em desenvolvimento, o do processo atual."""
    p = install_dir() / "python" / ("pythonw.exe" if gui else "python.exe")
    if p.is_file():
        return p
    exe = Path(sys.executable)
    return exe.with_name("pythonw.exe") if gui and exe.with_name("pythonw.exe").exists() else exe


class Log:
    def __init__(self, path: Optional[Path]) -> None:
        self.path = path
        self.failed = False

    def __call__(self, msg: str) -> None:
        line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
        print(line, flush=True)
        if self.path:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass


def run(cmd: List[str], log: Log, check: bool = True, timeout: int = 300) -> int:
    log("  $ " + " ".join(f'"{c}"' if " " in c else c for c in cmd))
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"    falhou: {type(exc).__name__}")
        if check:
            raise
        return 1
    for line in (p.stdout + p.stderr).splitlines()[-20:]:
        log("    " + line)
    if check and p.returncode != 0:
        raise RuntimeError(f"comando falhou ({p.returncode})")
    return p.returncode


# ---------------------------------------------------------- configuração
def write_config(data: Path, server_url: Optional[str], enroll_token: Optional[str], log: Log) -> Path:
    """Cria o config.json a partir do exemplo (se não existir) e grava servidor/token
    quando informados pelo MSI. A GPO, se configurada, prevalece."""
    from .config import AgentConfig

    data.mkdir(parents=True, exist_ok=True)
    cfg_path = data / "config.json"
    if cfg_path.exists():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        log("config.json existente mantido")
    else:
        cfg = json.loads((app_dir() / "agent" / "config.example.json").read_text(encoding="utf-8"))
        log("config.json criado a partir do exemplo")
    if server_url:
        cfg.setdefault("server", {})["url"] = server_url
    if enroll_token:
        cfg.setdefault("server", {})["enrollment_token"] = enroll_token
    AgentConfig.model_validate(cfg)  # falha cedo se ficar inválido
    tmp = cfg_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, cfg_path)
    return cfg_path


def native_host_files(extension_ids: Iterable[str], out_dir: Path) -> Path:
    """Gera o lançador (.cmd) e o manifesto do Native Messaging. Devolve o manifesto."""
    ids = [e for e in extension_ids if e]
    for e in ids:
        if len(e) != 32 or any(c not in "abcdefghijklmnop" for c in e):
            raise ValueError("ID de extensão inválido (32 letras a-p)")
    out_dir.mkdir(parents=True, exist_ok=True)
    launcher = out_dir / "aidlp-native-host.cmd"
    launcher.write_text(f'@echo off\r\n"{python_exe()}" -m agent.ipc.native_host %*\r\n', encoding="ascii")
    origins = [f"chrome-extension://{e}/" for e in ids]
    manifest = {"name": HOST_NAME, "description": "AI-DLP Agent native messaging host", "path": str(launcher),
                "type": "stdio", "allowed_origins": origins}
    mpath = out_dir / f"{HOST_NAME}.json"
    mpath.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    # o host confere a origem de novo (defesa em profundidade)
    (app_dir() / "agent" / "ipc" / "allowed_origins.json").write_text(json.dumps(origins), encoding="utf-8")
    return mpath


def guard_command() -> str:
    return f'"{python_exe(gui=True)}" "{app_dir() / "agent" / "clipboard" / "run.py"}"'


# ------------------------------------------------------------ registro
def _reg_set(path: str, name: str, value: str) -> None:
    import winreg

    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)


def _reg_delete_value(path: str, name: str) -> None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
            winreg.DeleteValue(k, name)
    except FileNotFoundError:
        pass


def _reg_delete_key(path: str) -> None:
    import winreg

    try:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, path, winreg.KEY_WOW64_64KEY, 0)
    except FileNotFoundError:
        pass


# ------------------------------------------------------------- serviço
def service_cmd(*args: str) -> List[str]:
    return [str(python_exe()), "-s", str(app_dir() / "agent" / "service.py"), *args]


def install_service(log: Log) -> None:
    import win32service
    import win32serviceutil

    try:
        win32serviceutil.QueryServiceStatus(SERVICE)
        exists = True
    except Exception:  # noqa: BLE001
        exists = False
    if exists:
        log("serviço existente: atualizando")
        stop_service(log)
        run(service_cmd("--startup", "auto", "update"), log)
    else:
        log("instalando o serviço")
        run(service_cmd("--startup", "auto", "install"), log)
    # reinício automático em falha (5 s), zera a contagem em 1 dia
    run(["sc.exe", "failure", SERVICE, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/5000"], log)
    run(["sc.exe", "failureflag", SERVICE, "1"], log, check=False)
    # só administradores podem parar/alterar o serviço (padrão do Windows); usuários só consultam
    log("iniciando o serviço")
    win32serviceutil.StartService(SERVICE)
    for _ in range(60):
        if win32serviceutil.QueryServiceStatus(SERVICE)[1] == win32service.SERVICE_RUNNING:
            break
        time.sleep(1)


def stop_service(log: Log) -> None:
    import win32service
    import win32serviceutil

    try:
        if win32serviceutil.QueryServiceStatus(SERVICE)[1] != win32service.SERVICE_STOPPED:
            win32serviceutil.StopService(SERVICE)
            for _ in range(30):
                if win32serviceutil.QueryServiceStatus(SERVICE)[1] == win32service.SERVICE_STOPPED:
                    break
                time.sleep(1)
    except Exception as exc:  # noqa: BLE001
        log(f"  serviço não parou: {type(exc).__name__}")


def wait_health(log: Log, seconds: int = 90) -> bool:
    from . import localclient

    for _ in range(seconds):
        try:
            h = localclient.ask("health", {})
            log(f"agente respondendo (versão {h.get('agent_version')}, integridade {h.get('integrity')})")
            return True
        except localclient.AgentUnavailable:
            time.sleep(1)
    log("AVISO: o agente não respondeu; veja %ProgramData%\\AI-DLP\\logs\\agent.log")
    return False


def kill_guards(log: Log) -> None:
    """Encerra as guardas da área de transferência (todas as sessões)."""
    script = ("Get-CimInstance Win32_Process -Filter \"Name='pythonw.exe'\" | "
              "Where-Object { $_.CommandLine -like '*agent\\clipboard\\run.py*' } | "
              "ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName Terminate | Out-Null }")
    run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], log, check=False)


# ------------------------------------------------------------- ações
def install(args, log: Log) -> int:
    from .config import default_data_dir
    from .runtime import secure_data_dir

    data = default_data_dir()
    log(f"instalação em {install_dir()} (dados em {data})")
    secure_data_dir(data)
    write_config(data, args.server_url, args.enroll_token, log)

    from . import integrity
    status, problems = integrity.check()
    log(f"integridade dos arquivos: {status}" + (f" ({len(problems)} divergente(s))" if problems else ""))

    install_service(log)

    if args.extension_id:
        mpath = native_host_files(args.extension_id, app_dir() / "native-host")
        for key in HOST_KEYS:
            _reg_set(f"{key}\\{HOST_NAME}", "", str(mpath))
        log(f"Native Messaging registrado para {', '.join(args.extension_id)}")
    else:
        log("AVISO: sem --extension-id: Native Messaging não registrado (a extensão bloqueará tudo)")

    if not args.no_claude_code:
        try:
            from .hooks.install import write as write_cc

            path = write_cc(allow_managed_only=not args.allow_user_hooks)
            log(f"proteção do Claude Code: {path}")
        except Exception as exc:  # noqa: BLE001
            log(f"AVISO: proteção do Claude Code não instalada ({type(exc).__name__})")

    if not args.no_clipboard:
        kill_guards(log)  # atualização: a versão anterior para
        _reg_set(RUN_KEY, RUN_VALUE, guard_command())
        log("guarda da área de transferência: inicia no próximo logon de cada usuário")

    wait_health(log)
    log("instalação concluída")
    return 0


def uninstall(args, log: Log) -> int:
    from .config import default_data_dir

    log("remoção")
    _reg_delete_value(RUN_KEY, RUN_VALUE)
    kill_guards(log)
    try:
        from .hooks.install import remove as remove_cc

        remove_cc()  # sem o serviço, os hooks bloqueariam tudo
        log("proteção do Claude Code removida")
    except Exception as exc:  # noqa: BLE001
        log(f"AVISO: Claude Code: {type(exc).__name__}")
    for key in HOST_KEYS:
        _reg_delete_key(f"{key}\\{HOST_NAME}")
    stop_service(log)
    run(service_cmd("remove"), log, check=False)
    for p in (app_dir() / "native-host", app_dir() / "agent" / "ipc" / "allowed_origins.json"):
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        elif p.exists():
            p.unlink()
    for cache in install_dir().rglob("__pycache__"):  # gerados em execução; o MSI só remove o que instalou
        shutil.rmtree(cache, ignore_errors=True)
    if args.remove_data:
        shutil.rmtree(default_data_dir(), ignore_errors=True)
        log("dados removidos")
    log("remoção concluída")
    return 0


def status(args, log: Log) -> int:
    from . import integrity, localclient

    st, problems = integrity.check()
    print(f"integridade: {st}")
    for p in problems[:20]:
        print("  " + p)
    try:
        h = localclient.ask("health", {})
        print(json.dumps(h, ensure_ascii=False, indent=2))
        return 0 if st != "modified" else 1
    except localclient.AgentUnavailable as exc:
        print(f"agente indisponível: {exc}")
        return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent.setup_windows")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install")
    i.add_argument("--extension-id", action="append", default=[])
    i.add_argument("--server-url")
    i.add_argument("--enroll-token")
    i.add_argument("--no-claude-code", action="store_true")
    i.add_argument("--no-clipboard", action="store_true")
    i.add_argument("--allow-user-hooks", action="store_true")
    # forma usada pelo MSI (propriedades 1/0): --claude-code 0 equivale a --no-claude-code
    i.add_argument("--claude-code", choices=("0", "1", ""), default="1")
    i.add_argument("--clipboard", choices=("0", "1", ""), default="1")
    i.add_argument("--user-hooks", choices=("0", "1", ""), default="0")
    u = sub.add_parser("uninstall")
    u.add_argument("--remove-data", action="store_true")
    u.add_argument("--remove-data-flag", choices=("0", "1", ""), default="0")
    sub.add_parser("status")
    args = ap.parse_args(argv)
    # propriedades vazias do MSI chegam como "" ou "-"
    for name in ("server_url", "enroll_token"):
        if getattr(args, name, None) in ("", "-"):
            setattr(args, name, None)
    if args.cmd == "install":
        args.no_claude_code = args.no_claude_code or args.claude_code == "0"
        args.no_clipboard = args.no_clipboard or args.clipboard == "0"
        args.allow_user_hooks = args.allow_user_hooks or args.user_hooks == "1"
    if args.cmd == "uninstall":
        args.remove_data = args.remove_data or args.remove_data_flag == "1"
    if hasattr(args, "extension_id"):
        args.extension_id = [e for x in args.extension_id for e in x.replace(";", ",").split(",") if e.strip() not in ("", "-")]
        args.extension_id = [e.strip() for e in args.extension_id]
    from .config import default_data_dir

    log = Log(default_data_dir() / "logs" / "setup.log" if args.cmd != "status" else None)
    try:
        return {"install": install, "uninstall": uninstall, "status": status}[args.cmd](args, log)
    except Exception as exc:  # noqa: BLE001
        log(f"ERRO: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
