"""Serviço Windows do agente (pywin32).

Em desenvolvimento, a partir do venv e num PowerShell como Administrador:

    .\\.venv\\Scripts\\python.exe agent\\service.py --startup auto install
    .\\.venv\\Scripts\\python.exe agent\\service.py start
    .\\.venv\\Scripts\\python.exe agent\\service.py stop
    .\\.venv\\Scripts\\python.exe agent\\service.py remove

``_exe_name_``/``_exe_args_`` fazem o Windows iniciar o serviço com o
python.exe **base** (não o do venv) executando este arquivo. O python.exe de
um venv no Windows é só um lançador que cria um processo filho; o Service
Control Manager acompanharia o processo errado (erro 1053). As bibliotecas do
venv são carregadas abaixo com ``site.addsitedir`` (o que também processa o
pywin32.pth e localiza as DLLs do pywin32). Sem argumentos, este arquivo entra
no dispatcher do Service Control Manager.

Python da Microsoft Store não é suportado para o serviço (fica em
WindowsApps, inacessível para a conta do serviço): use o instalador do
python.org.

Configuração: %ProgramData%\\AI-DLP\\config.json (opcional; sem ele, valores
padrão em modo offline).
"""
from __future__ import annotations

import os
import site
import sys
from typing import TYPE_CHECKING, Optional

# Executado como script pelo SCM: garante que o pacote `agent` e as
# bibliotecas do venv sejam importáveis.
_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)
_VENV = os.environ.get("AIDLP_VENV") or os.path.join(_REPO, ".venv")
_VENV_SITE = os.path.join(_VENV, "Lib", "site-packages")
if os.path.isdir(_VENV_SITE):
    # Na frente do site-packages do Python base, para que versões instaladas
    # globalmente não substituam as do venv. addsitedir processa os .pth
    # (pywin32_bootstrap) sem duplicar o caminho.
    sys.path.insert(0, _VENV_SITE)
    site.addsitedir(_VENV_SITE)

import servicemanager  # noqa: E402
import win32event  # noqa: E402
import win32service  # noqa: E402
import win32serviceutil  # noqa: E402

if TYPE_CHECKING:
    from agent.runtime import AgentRuntime


class AiDlpService(win32serviceutil.ServiceFramework):
    _svc_name_ = "AiDlpAgent"
    _svc_display_name_ = "AI-DLP Agent"
    _svc_description_ = "Inspeção local de conteúdo enviado a ferramentas de IA (PUBLIC AI-DLP)."
    _exe_name_ = getattr(sys, "_base_executable", None) or sys.executable
    _exe_args_ = '-s "' + os.path.abspath(__file__) + '"'  # -s: ignora site-packages do usuário

    def __init__(self, args) -> None:
        super().__init__(args)
        self._stop_event = win32event.CreateEvent(None, 0, 0, None)
        self.runtime: Optional["AgentRuntime"] = None

    def SvcStop(self) -> None:
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self._stop_event)

    def SvcDoRun(self) -> None:
        from agent.config import AgentConfig, apply_registry_policy, default_config_path
        from agent.runtime import AgentRuntime

        try:
            path = default_config_path()
            cfg = apply_registry_policy(AgentConfig.load(path if path.exists() else None))
            self.runtime = AgentRuntime(cfg, console_logs=False)
            self.runtime.start()
        except Exception as exc:  # config inválida etc.: registra e encerra
            servicemanager.LogErrorMsg(f"AI-DLP Agent não iniciou: {type(exc).__name__}: {exc}")
            return
        servicemanager.LogInfoMsg("AI-DLP Agent iniciado")
        win32event.WaitForSingleObject(self._stop_event, win32event.INFINITE)
        self.runtime.stop()
        servicemanager.LogInfoMsg("AI-DLP Agent parado")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(AiDlpService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(AiDlpService)
