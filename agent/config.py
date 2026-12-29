"""Configuração do agente (config.json), validada na inicialização.

Credenciais nunca ficam aqui: ficam no credential store (DPAPI no Windows).
Campo desconhecido ou valor inválido impede o agente de iniciar.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Literal, List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .scanner.policy_engine import Decision

AGENT_VERSION = "0.1.6"  # MVP 0.1, pacote da Fase 6 (o MSI exige que suba a cada atualização)
IS_WINDOWS = sys.platform == "win32"
REPO_ROOT = Path(__file__).resolve().parents[1]


def default_data_dir() -> Path:
    """%ProgramData%\\AI-DLP no Windows; ~/.local/share/ai-dlp em desenvolvimento."""
    if IS_WINDOWS:
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "AI-DLP"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "ai-dlp"


def default_ipc_address() -> str:
    if IS_WINDOWS:
        return r"\\.\pipe\ai-dlp-agent"
    return str(default_data_dir() / "agent.sock")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AgentSection(_Strict):
    environment: str = Field("pilot", pattern=r"^[a-z0-9_-]{1,32}$")
    log_level: str = Field("INFO", pattern=r"^(DEBUG|INFO|WARNING|ERROR)$")
    data_dir: Optional[str] = None  # padrão: default_data_dir()


class ServerSection(_Strict):
    url: Optional[str] = None  # None = modo offline (eventos ficam na fila)
    # Token de inscrição (gerado no painel). Com ele, o agente se registra
    # sozinho na primeira conexão; depois usa a credencial individual.
    enrollment_token: Optional[str] = Field(None, min_length=16, max_length=128)
    heartbeat_seconds: int = Field(60, ge=10, le=3600)
    retry_interval_seconds: int = Field(30, ge=5, le=3600)
    policy_poll_seconds: int = Field(300, ge=30, le=86400)
    timeout_seconds: float = Field(10, gt=0, le=60)
    ca_bundle: Optional[str] = None  # CA interna (PEM). None = repositório do sistema
    event_batch_size: int = Field(100, ge=1, le=1000)

    @field_validator("url")
    @classmethod
    def _https_only(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        u = urlparse(v)
        if u.scheme != "https" or not u.hostname:
            raise ValueError("server.url deve ser https://host[:porta]")
        if u.username or u.password:
            raise ValueError("server.url não pode conter credenciais")
        return v.rstrip("/")


class InspectionSection(_Strict):
    text_enabled: bool = True
    image_enabled: bool = True
    max_text_chars: int = Field(50_000, gt=0, le=1_000_000)
    max_image_size_mb: int = Field(10, ge=1, le=50)
    ocr_timeout_seconds: int = Field(10, ge=1, le=120)
    max_concurrent_scans: int = Field(1, ge=1, le=8)
    scan_timeout_seconds: float = Field(10, gt=0, le=120)
    preload_models: bool = False
    unload_models_after_idle_minutes: int = Field(0, ge=0, le=1440)  # 0 = nunca
    # OCR (Fase 2). Sem caminho: procura no pacote do agente, no PATH e em Program Files.
    tesseract_cmd: Optional[str] = None
    tessdata_dir: Optional[str] = None
    ocr_backend: Literal["tesseract", "presidio"] = "tesseract"
    # Arquivos com texto (txt, csv, docx, xlsx, pptx, pdf, odt). Fila própria: um
    # arquivo grande não atrasa a inspeção das mensagens.
    file_enabled: bool = True
    max_file_size_mb: int = Field(25, ge=1, le=35)
    file_timeout_seconds: int = Field(90, ge=5, le=600)
    max_concurrent_file_scans: int = Field(1, ge=1, le=4)


class PolicySection(_Strict):
    default_action: Decision = Decision.REVIEW
    block_on_scanner_error: bool = True
    sanitize_personal_data: bool = True
    block_secrets: bool = True
    policy_file: Optional[str] = None       # padrão: policies/default.json do pacote
    recognizers_file: Optional[str] = None  # padrão: policies/recognizers.json
    # Chave pública Ed25519 (base64, 32 bytes) que assina os pacotes de
    # política publicados no painel. Com ela definida, pacote sem assinatura
    # válida (do servidor ou do arquivo GPO) é rejeitado.
    public_key: Optional[str] = Field(None, pattern=r"^[A-Za-z0-9+/]{43}=$")
    # Arquivo de pacote distribuído por GPO. Padrão: <data_dir>/policy_bundle.json
    bundle_file: Optional[str] = None


class EventsSection(_Strict):
    send_allow_events: bool = False  # ALLOW só entra em contadores do heartbeat
    max_queue_events: int = Field(50_000, ge=100, le=1_000_000)


class IpcSection(_Strict):
    address: Optional[str] = None  # padrão: default_ipc_address()
    # arquivo de até max_file_size_mb em base64 (+33%) cabe com folga
    max_message_bytes: int = Field(48 * 1024 * 1024, ge=64 * 1024, le=64 * 1024 * 1024)
    max_requests_per_minute: int = Field(600, ge=10, le=10_000)  # agentes de código fazem rajadas


class ClipboardApp(_Strict):
    exe: str = Field(..., pattern=r"^[A-Za-z0-9_.\-]{1,64}\.exe$")   # nome do executável (sem caminho)
    application: str = Field(..., pattern=r"^[a-z0-9_-]{1,32}$")
    destination: str = Field(..., min_length=1, max_length=253)    # precisa estar em destinations


class ClipboardSection(_Strict):
    """Guarda da área de transferência (processo do usuário, agent/clipboard).

    Quando um destes aplicativos fica em primeiro plano, o que estiver copiado é
    inspecionado antes de poder ser colado: dado pessoal vira a versão
    sanitizada; segredo é retido. Ao sair do aplicativo, o conteúdo original
    volta para a área de transferência.
    """
    enabled: bool = True
    apps: List[ClipboardApp] = Field(default_factory=lambda: [
        ClipboardApp(exe="claude.exe", application="claude-desktop", destination="claude.ai"),
        ClipboardApp(exe="chatgpt.exe", application="chatgpt-desktop", destination="chatgpt.com"),
    ])
    restore_on_leave: bool = True


class AgentConfig(_Strict):
    agent: AgentSection = AgentSection()
    server: ServerSection = ServerSection()
    inspection: InspectionSection = InspectionSection()
    policy: PolicySection = PolicySection()
    events: EventsSection = EventsSection()
    ipc: IpcSection = IpcSection()
    clipboard: ClipboardSection = ClipboardSection()
    destinations: List[str] = Field(default_factory=lambda: ["chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com",
                                                             "api.anthropic.com"])

    @field_validator("destinations")
    @classmethod
    def _hosts(cls, v: List[str]) -> List[str]:
        out = []
        for h in v:
            h = h.strip().lower()
            if not h or "/" in h or ":" in h or " " in h:
                raise ValueError(f"destino inválido: {h!r} (use só o host, ex.: chatgpt.com)")
            out.append(h)
        if not out:
            raise ValueError("ao menos um destino protegido é obrigatório")
        return out

    @model_validator(mode="after")
    def _secrets_cannot_be_disabled(self) -> "AgentConfig":
        if not self.policy.block_secrets:
            raise ValueError("policy.block_secrets=false não é suportado no MVP")
        return self

    # ------------------------------------------------------------- helpers
    @property
    def data_dir(self) -> Path:
        return Path(self.agent.data_dir) if self.agent.data_dir else default_data_dir()

    @property
    def ipc_address(self) -> str:
        return self.ipc.address or default_ipc_address()

    @property
    def policy_file(self) -> Path:
        return Path(self.policy.policy_file) if self.policy.policy_file else REPO_ROOT / "policies" / "default.json"

    @property
    def bundle_file(self) -> Path:
        return Path(self.policy.bundle_file) if self.policy.bundle_file else self.data_dir / "policy_bundle.json"

    @property
    def recognizers_file(self) -> Path:
        return Path(self.policy.recognizers_file) if self.policy.recognizers_file else REPO_ROOT / "policies" / "recognizers.json"

    def is_protected(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.destinations)

    @classmethod
    def load(cls, path: Path | str | None) -> "AgentConfig":
        if path is None:
            return cls()
        return cls.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))


def default_config_path() -> Path:
    return default_data_dir() / "config.json"


# ------------------------------------------------------- GPO (registro)
# Modelo ADMX: deployment/gpo/ai-dlp.admx. Valores em
# HKLM\SOFTWARE\Policies\PUBLIC\AI-DLP sobrepõem o config.json.
REGISTRY_KEY = r"SOFTWARE\Policies\PUBLIC\AI-DLP"
_REGISTRY_MAP = {
    "ServerUrl": ("server", "url"),
    "CaBundle": ("server", "ca_bundle"),
    "EnrollmentToken": ("server", "enrollment_token"),
    "PolicyPollSeconds": ("server", "policy_poll_seconds"),
    "PolicyPublicKey": ("policy", "public_key"),
    "ClipboardGuard": ("clipboard", "enabled"),      # DWORD 1/0 (Fase 6)
}


def read_registry_policy() -> dict:
    """Lê as políticas de grupo do agente (somente Windows)."""
    if not IS_WINDOWS:
        return {}
    import winreg

    out = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REGISTRY_KEY) as key:
            for name in _REGISTRY_MAP:
                try:
                    out[name], _type = winreg.QueryValueEx(key, name)
                except FileNotFoundError:
                    pass
    except FileNotFoundError:
        pass
    return out


def apply_registry_policy(cfg: AgentConfig, values: Optional[dict] = None) -> AgentConfig:
    """Retorna uma cópia validada do config com os valores de GPO aplicados.
    Valor de GPO inválido é ignorado com o restante mantido (o agente sobe)."""
    values = read_registry_policy() if values is None else values
    if not values:
        return cfg
    data = json.loads(cfg.model_dump_json())
    for name, value in values.items():
        if name in _REGISTRY_MAP:
            section, field = _REGISTRY_MAP[name]
            data[section][field] = value
    try:
        return AgentConfig.model_validate(data)
    except ValueError:
        import logging

        logging.getLogger("ai_dlp.config").error("GPO policy values invalid; ignored")
        return cfg
