"""Serviço Windows do servidor AI-DLP (pywin32 + uvicorn com TLS).

Instalado por deployment/windows/server/install-server.ps1. Configuração em
``%ProgramData%\\AI-DLP-Server\\server.env`` (ACL: SYSTEM e Administradores):

    AIDLP_DATABASE_URL=postgresql+psycopg://aidlp:...@localhost:5432/aidlp
    AIDLP_DATA_DIR=C:\\ProgramData\\AI-DLP-Server\\data
    AIDLP_HOST=0.0.0.0
    AIDLP_PORT=8443
    AIDLP_TLS_CERT=C:\\ProgramData\\AI-DLP-Server\\tls\\server.crt   (cadeia PEM)
    AIDLP_TLS_KEY=C:\\ProgramData\\AI-DLP-Server\\tls\\server.key
    AIDLP_DIRECTORY_URL=ldaps://directory.example.test
    ...

Comandos (PowerShell como Administrador, na pasta de instalação):

    python\\python.exe -s -m server.winservice --startup auto install
    python\\python.exe -s -m server.winservice start | stop | remove
    python\\python.exe -s -m server.winservice run      # primeiro plano, para diagnóstico
"""
from __future__ import annotations

import logging
import logging.handlers
import os
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP_ROOT = HERE.parent
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

SERVICE_NAME = "AiDlpServer"


def program_data() -> Path:
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "AI-DLP-Server"


def setup_logging(log_dir: Path) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    h = logging.handlers.RotatingFileHandler(log_dir / "server.log", maxBytes=10 * 2**20, backupCount=5, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [h]
    root.setLevel(logging.INFO)


def uvicorn_config(env=None):
    """Lê server.env (se houver) e monta a configuração do uvicorn com TLS."""
    import uvicorn

    from server.settings import load_env_file

    env = os.environ if env is None else env
    f = Path(env.get("AIDLP_ENV_FILE") or program_data() / "server.env")
    if f.is_file():
        load_env_file(f, env)
    env.setdefault("AIDLP_DATA_DIR", str(program_data() / "data"))
    cert, key = env.get("AIDLP_TLS_CERT", ""), env.get("AIDLP_TLS_KEY", "")
    if not (cert and key and Path(cert).is_file() and Path(key).is_file()):
        raise RuntimeError("AIDLP_TLS_CERT/AIDLP_TLS_KEY ausentes: o servidor só atende por HTTPS")
    return uvicorn.Config(
        "server.main:get_app", factory=True,
        host=env.get("AIDLP_HOST", "0.0.0.0"), port=int(env.get("AIDLP_PORT", "8443")),
        ssl_certfile=cert, ssl_keyfile=key,
        proxy_headers=False, server_header=False, date_header=True,
        log_config=None, access_log=env.get("AIDLP_ACCESS_LOG", "false").lower() == "true",
        timeout_keep_alive=15, limit_concurrency=int(env.get("AIDLP_MAX_CONNECTIONS", "500")),
    )


def run_foreground() -> int:
    import uvicorn

    logging.basicConfig(level=logging.INFO)
    uvicorn.Server(uvicorn_config()).run()
    return 0


def _service_class():
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    class AiDlpServerService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = "AI-DLP Server"
        _svc_description_ = "Servidor interno do AI-DLP: eventos, políticas assinadas e painel (HTTPS)."
        _exe_name_ = getattr(sys, "_base_executable", None) or sys.executable
        _exe_args_ = '-s -m server.winservice'

        def __init__(self, args):
            super().__init__(args)
            self._stop = win32event.CreateEvent(None, 0, 0, None)
            self.server = None

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            if self.server is not None:
                self.server.should_exit = True
            win32event.SetEvent(self._stop)

        def SvcDoRun(self):
            import uvicorn

            os.chdir(APP_ROOT)  # -m server.winservice precisa do app no caminho
            setup_logging(program_data() / "logs")
            try:
                self.server = uvicorn.Server(uvicorn_config())
            except Exception as exc:  # noqa: BLE001
                logging.exception("configuração inválida")
                servicemanager.LogErrorMsg(f"AI-DLP Server não iniciou: {exc}")
                return
            t = threading.Thread(target=self.server.run, name="uvicorn", daemon=True)
            t.start()
            servicemanager.LogInfoMsg("AI-DLP Server iniciado")
            while t.is_alive():
                if win32event.WaitForSingleObject(self._stop, 1000) == win32event.WAIT_OBJECT_0:
                    break
            if self.server is not None:
                self.server.should_exit = True
            t.join(30)
            if not self.server.started or not self.server.should_exit:
                # uvicorn saiu sozinho (porta ocupada, banco fora, erro de TLS): o SCM reinicia pelo "failure actions"
                servicemanager.LogErrorMsg("AI-DLP Server parou inesperadamente; veja logs\\server.log")
                raise SystemExit(1)
            servicemanager.LogInfoMsg("AI-DLP Server parado")

    return AiDlpServerService


def main(argv=None) -> int:
    argv = sys.argv if argv is None else argv
    if len(argv) > 1 and argv[1] == "run":
        return run_foreground()
    import servicemanager
    import win32serviceutil

    cls = _service_class()
    if len(argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(cls)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(cls, argv=argv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
