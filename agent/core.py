"""Núcleo do agente: atende requisições locais, aplica política, gera eventos.

Independente de plataforma. O serviço Windows (service.py) e o modo de
desenvolvimento (main.py run) só fornecem o transporte IPC e o ciclo de vida.
"""
from __future__ import annotations

import json
import logging
import socket
import base64
import binascii
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, Optional

from pydantic import ValidationError

from .communication.credential_store import CredentialStore
from . import policy_bundle
from .config import AGENT_VERSION, AgentConfig
from .events import event_builder
from .events.event_queue import EventQueue
from .ipc import protocol
from .scanner.policy_engine import Decision, Policy
from .inventory import Inventory
from .scanner.document_scanner import DocumentScanner
from .scanner.image_scanner import ImageScanner
from .scanner.text_scanner import SCANNER_VERSION, TextScanner

log = logging.getLogger("ai_dlp.core")


@dataclass(frozen=True)
class Peer:
    """Quem chamou, segundo o sistema operacional (não segundo a mensagem)."""

    user_id: str
    pid: Optional[int] = None


class _RateLimiter:
    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= self.per_minute:
                return False
            q.append(now)
            return True


def apply_config_overrides(policy: Policy, cfg: AgentConfig) -> Policy:
    """Os campos de policy no config.json sobrepõem o arquivo de política."""
    return policy.model_copy(
        update={
            "unknown_entity_action": cfg.policy.default_action,
            "block_on_scanner_error": cfg.policy.block_on_scanner_error,
            "sanitize_personal_data": cfg.policy.sanitize_personal_data,
            "limits": policy.limits.model_copy(
                update={"max_text_chars": min(policy.limits.max_text_chars, cfg.inspection.max_text_chars)}
            ),
        }
    )


class _OutputStore:
    """Cópias sanitizadas aguardando download pela extensão/hook.

    Só em memória, por no máximo TTL segundos, para o mesmo usuário do sistema
    que pediu a inspeção; apagadas após a última parte ou ao expirar.
    """

    TTL = 120
    MAX_ITEMS = 8
    MAX_BYTES = 200 * 1024 * 1024

    def __init__(self) -> None:
        self._items: Dict[str, tuple] = {}
        self._lock = threading.Lock()

    def _expire(self) -> None:
        now = time.monotonic()
        for k in [k for k, v in self._items.items() if v[2] < now]:
            del self._items[k]
        while self._items and (len(self._items) > self.MAX_ITEMS or
                               sum(len(v[1]) for v in self._items.values()) > self.MAX_BYTES):
            oldest = min(self._items, key=lambda k: self._items[k][2])
            del self._items[oldest]

    def put(self, key: str, user: str, data: bytes) -> None:
        with self._lock:
            self._items[key] = (user, data, time.monotonic() + self.TTL)
            self._expire()

    def read(self, key: str, user: str, offset: int, size: int):
        with self._lock:
            self._expire()
            item = self._items.get(key)
            if item is None or item[0] != user or offset > len(item[1]):
                return None
            data = item[1]
            chunk = data[offset:offset + size]
            if offset + len(chunk) >= len(data):
                del self._items[key]
            return chunk, len(data)


class AgentCore:
    def __init__(self, config: AgentConfig, hostname: Optional[str] = None) -> None:
        self.config = config
        self.hostname = hostname or socket.gethostname()
        self.started_at = time.time()
        data = config.data_dir
        data.mkdir(parents=True, exist_ok=True)
        self.policy_cache = data / "policy_cache.json"
        self.credentials = CredentialStore(data)
        self.queue = EventQueue(data / "events.db", max_events=config.events.max_queue_events)

        self.policy_etag: Optional[str] = None
        self.bundle_seq = -1
        self.catalog_destinations: frozenset = frozenset()
        self.inventory = Inventory()
        self.policy_source = "bundled"
        self._gpo_mtime: Optional[float] = None
        initial = self._initial_bundle()
        if initial:
            base, recognizers = initial.policy, initial.recognizers
        else:
            base, recognizers = Policy.load(config.policy_file), config.recognizers_file
        self.scanner = TextScanner(
            policy=apply_config_overrides(base, config),
            recognizers_config=recognizers,
            preload=config.inspection.preload_models,
        )
        insp = config.inspection
        self.image_scanner = ImageScanner(
            self.scanner, data / "tmp", max_bytes=insp.max_image_size_mb * 1024 * 1024,
            ocr_timeout_s=insp.ocr_timeout_seconds, tesseract_cmd=insp.tesseract_cmd,
            tessdata_dir=insp.tessdata_dir, backend=insp.ocr_backend,
        )
        self.document_scanner = DocumentScanner(
            self.scanner, self.image_scanner, max_bytes=insp.max_file_size_mb * 1024 * 1024,
            timeout_s=insp.file_timeout_seconds,
        )
        self._scan_slots = threading.BoundedSemaphore(config.inspection.max_concurrent_scans)
        self._file_slots = threading.BoundedSemaphore(config.inspection.max_concurrent_file_scans)
        self._outputs = _OutputStore()
        self._guards: Dict[str, float] = {}       # guarda da área de transferência: usuário → último contato
        self.integrity = "unknown"
        self.check_integrity()
        self._limiter = _RateLimiter(config.ipc.max_requests_per_minute)
        self._last_scan = time.monotonic()
        self._stats_lock = threading.Lock()
        self.stats: Dict[str, int] = defaultdict(int)
        self.last_server_ok: Optional[float] = None
        self.server_state = "not_configured" if not config.server.url else "unknown"
        self.on_event: Optional[Callable[[], None]] = None  # acorda o worker de envio
        self._agent_id: Optional[str] = None

    # ------------------------------------------------------------ policy
    def _initial_bundle(self) -> Optional[policy_bundle.ValidBundle]:
        """Pacote válido de maior sequência entre o cache do servidor e o
        arquivo distribuído por GPO. None = usar os arquivos embutidos."""
        best = None
        key = self.config.policy.public_key
        if self.policy_cache.exists():
            try:
                data = json.loads(self.policy_cache.read_text(encoding="utf-8"))
                vb = policy_bundle.validate(data["bundle"], key)
                self.policy_etag = data.get("etag")
                best = (vb, "server")
            except (OSError, ValueError, KeyError, TypeError) as exc:
                log.error("policy cache invalid (%s); ignored", type(exc).__name__)
        try:
            gpo = policy_bundle.load_file(self.config.bundle_file, key)
            if gpo and (best is None or gpo.sequence > best[0].sequence):
                best = (gpo, "gpo")
            self._gpo_mtime = self._mtime(self.config.bundle_file)
        except policy_bundle.BundleError as exc:
            log.error("gpo policy bundle rejected: %s", exc)
        if best:
            self.bundle_seq, self.policy_source = best[0].sequence, best[1]
            log.info("policy bundle %s (seq %d) from %s", best[0].version, best[0].sequence, best[1])
            return best[0]
        return None

    @staticmethod
    def _mtime(path) -> Optional[float]:
        try:
            return path.stat().st_mtime
        except OSError:
            return None

    def apply_bundle(self, bundle: Dict[str, Any], source: str, etag: Optional[str] = None) -> bool:
        """Valida e aplica um pacote (servidor ou GPO). Só dados validados;
        nunca código. Ignora pacotes com sequência menor ou igual à atual.
        Levanta policy_bundle.BundleError se inválido (mantém o atual)."""
        vb = policy_bundle.validate(bundle, self.config.policy.public_key)
        if vb.sequence <= self.bundle_seq:
            return False
        self.scanner.set_recognizers(vb.recognizers)
        self.scanner.set_policy(apply_config_overrides(vb.policy, self.config))
        self.catalog_destinations = frozenset(vb.destinations)
        if vb.tools:
            self.inventory.set_tools(vb.tools)
        if source == "server":
            tmp = self.policy_cache.with_suffix(".tmp")
            tmp.write_text(json.dumps({"etag": etag, "bundle": bundle}, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.policy_cache)
            self.policy_etag = etag
        self.bundle_seq, self.policy_source = vb.sequence, source
        log.info("policy bundle applied: %s (seq %d) from %s", vb.version, vb.sequence, source)
        return True

    def update_policy(self, policy_json: Dict[str, Any], etag: Optional[str]) -> None:
        """Compatibilidade: servidor que envia só {"policy": ...} (sem regras).
        Mantém as regras atuais. Rejeitado se houver chave pública exigindo
        assinatura."""
        bundle = {
            "format": policy_bundle.FORMAT,
            "sequence": self.bundle_seq + 1,
            "version": str(policy_json.get("version", "")) if isinstance(policy_json, dict) else "",
            "policy": policy_json,
            "recognizers": self.scanner._recognizers_config_dict(),
        }
        self.apply_bundle(bundle, "server", etag)

    def maybe_reload_gpo_bundle(self) -> bool:
        """Chamado periodicamente: aplica o arquivo GPO se mudou e for mais novo."""
        mtime = self._mtime(self.config.bundle_file)
        if mtime is None or mtime == self._gpo_mtime:
            return False
        self._gpo_mtime = mtime
        try:
            vb = policy_bundle.load_file(self.config.bundle_file, self.config.policy.public_key)
            return bool(vb) and self.apply_bundle(vb.raw, "gpo")
        except policy_bundle.BundleError as exc:
            log.error("gpo policy bundle rejected: %s", exc)
            self._count("policy_rejected_gpo")
            return False

    # ------------------------------------------------------------- stats
    def _count(self, key: str, n: int = 1) -> None:
        with self._stats_lock:
            self.stats[key] += n

    def snapshot_stats(self) -> Dict[str, int]:
        with self._stats_lock:
            return dict(self.stats)

    def consume_stats(self, sent: Dict[str, int]) -> None:
        """Desconta o que o servidor já recebeu (não perde contagens se o
        heartbeat falhar)."""
        with self._stats_lock:
            for k, v in sent.items():
                self.stats[k] -= v
                if self.stats[k] <= 0:
                    del self.stats[k]

    # ------------------------------------------------------------ events
    @property
    def agent_id(self) -> str:
        if self._agent_id is None:
            creds = self.credentials.load()
            self._agent_id = creds.agent_id if creds else "unregistered"
        return self._agent_id

    def reload_credentials(self) -> None:
        self._agent_id = None

    def _ctx(self, peer: Peer, application: str, destination: str, channel: str) -> event_builder.EventContext:
        return event_builder.EventContext(
            agent_id=self.agent_id, hostname=self.hostname, user_id=peer.user_id,
            application=application, destination=destination.lower(), channel=channel,
        )

    def _enqueue(self, event: Dict[str, Any]) -> None:
        try:
            self.queue.put(event)
        except Exception as exc:  # fila indisponível não pode derrubar a inspeção
            log.error("event queue error: %s", type(exc).__name__)
            self._count("queue_errors")
            return
        if self.on_event:
            self.on_event()

    # ---------------------------------------------------------- requests
    def handle(self, body: bytes, peer: Peer) -> Dict[str, Any]:
        """Processa uma requisição já desenquadrada. Sempre devolve uma resposta."""
        try:
            req = protocol.parse_request(body)
        except protocol.ProtocolError as exc:
            self._count("rejected_requests")
            return protocol.error(None, exc.code)
        if not self._limiter.allow(peer.user_id):
            self._count("rate_limited")
            return protocol.error(req.id, "RATE_LIMITED")
        try:
            if req.type == "scan_text":
                return self._scan_text(req, peer)
            if req.type == "scan_image":
                return self._scan_image(req, peer)
            if req.type == "scan_file":
                return self._scan_file(req, peer)
            if req.type == "fetch_output":
                return self._fetch_output(req, peer)
            if req.type == "health":
                return protocol.ok(req.id, self.health())
            if req.type == "client_config":
                self._guards[peer.user_id] = time.monotonic()  # a guarda pede a configuração a cada 10 min
                return protocol.ok(req.id, self.client_config())
            if req.type == "report":
                return self._report(req, peer)
        except Exception as exc:
            log.error("request %s failed: %s", req.type, type(exc).__name__)
            self._count("internal_errors")
            return protocol.error(req.id, "INTERNAL_ERROR")
        return protocol.error(req.id, "UNSUPPORTED_TYPE")

    def _scan_text(self, req: protocol.Request, peer: Peer) -> Dict[str, Any]:
        try:
            p = protocol.ScanTextPayload.model_validate(req.payload)
        except ValidationError:
            self._count("rejected_requests")
            return protocol.error(req.id, "INVALID_PAYLOAD")
        if not self.is_protected(p.destination):
            self._count("rejected_requests")
            return protocol.error(req.id, "DESTINATION_NOT_PROTECTED")
        if not self.config.inspection.text_enabled:
            return protocol.error(req.id, "TEXT_INSPECTION_DISABLED")

        if not self._scan_slots.acquire(timeout=self.config.inspection.scan_timeout_seconds):
            self._count("busy")
            return protocol.error(req.id, "BUSY")
        try:
            self._last_scan = time.monotonic()
            result = self.scanner.scan(p.text, content_type="text")
        finally:
            self._scan_slots.release()

        self._count(f"decision_{result.decision.value.lower()}")
        if result.decision != Decision.ALLOW or self.config.events.send_allow_events:
            self._enqueue(event_builder.from_scan(self._ctx(peer, p.application, p.destination, p.channel), result))
        return protocol.ok(req.id, result.response_dict())

    def _scan_image(self, req: protocol.Request, peer: Peer) -> Dict[str, Any]:
        try:
            p = protocol.ScanImagePayload.model_validate(req.payload)
            data = base64.b64decode(p.data, validate=True)
        except (ValidationError, binascii.Error, ValueError):
            self._count("rejected_requests")
            return protocol.error(req.id, "INVALID_PAYLOAD")
        if not self.is_protected(p.destination):
            self._count("rejected_requests")
            return protocol.error(req.id, "DESTINATION_NOT_PROTECTED")
        if not self.config.inspection.image_enabled:
            return protocol.error(req.id, "IMAGE_INSPECTION_DISABLED")

        # o OCR tem prazo próprio; a espera pela vaga soma no máximo scan_timeout_seconds
        if not self._scan_slots.acquire(timeout=self.config.inspection.scan_timeout_seconds):
            self._count("busy")
            return protocol.error(req.id, "BUSY")
        try:
            self._last_scan = time.monotonic()
            result = self.image_scanner.scan(data)
        finally:
            self._scan_slots.release()
            del data

        self._count(f"image_decision_{result.decision.value.lower()}")
        if result.decision != Decision.ALLOW or self.config.events.send_allow_events:
            self._enqueue(event_builder.from_scan(self._ctx(peer, p.application, p.destination, p.channel), result))
        return protocol.ok(req.id, result.response_dict())

    def _scan_file(self, req: protocol.Request, peer: Peer) -> Dict[str, Any]:
        try:
            p = protocol.ScanFilePayload.model_validate(req.payload)
            data = base64.b64decode(p.data, validate=True)
        except (ValidationError, binascii.Error, ValueError):
            self._count("rejected_requests")
            return protocol.error(req.id, "INVALID_PAYLOAD")
        if not self.is_protected(p.destination):
            self._count("rejected_requests")
            return protocol.error(req.id, "DESTINATION_NOT_PROTECTED")
        if not self.config.inspection.file_enabled:
            return protocol.error(req.id, "FILE_INSPECTION_DISABLED")

        # fila própria: arquivo grande não segura as mensagens
        if not self._file_slots.acquire(timeout=self.config.inspection.file_timeout_seconds):
            self._count("busy")
            return protocol.error(req.id, "BUSY")
        try:
            self._last_scan = time.monotonic()
            fr = self.document_scanner.scan(data, p.name)
        finally:
            self._file_slots.release()
            del data

        res = fr.result
        self._count(f"file_decision_{res.decision.value.lower()}")
        if res.decision != Decision.ALLOW or self.config.events.send_allow_events:
            self._enqueue(event_builder.from_scan(self._ctx(peer, p.application, p.destination, p.channel), res))
        out = fr.response_dict()
        if fr.output:
            self._outputs.put(res.scan_id, peer.user_id, fr.output)
            out["output_id"] = res.scan_id
        return protocol.ok(req.id, out)

    def _fetch_output(self, req: protocol.Request, peer: Peer) -> Dict[str, Any]:
        try:
            p = protocol.FetchOutputPayload.model_validate(req.payload)
        except ValidationError:
            self._count("rejected_requests")
            return protocol.error(req.id, "INVALID_PAYLOAD")
        part = self._outputs.read(p.scan_id, peer.user_id, p.offset, protocol.OUTPUT_CHUNK)
        if part is None:
            return protocol.error(req.id, "OUTPUT_NOT_FOUND")
        chunk, total = part
        nxt = p.offset + len(chunk)
        return protocol.ok(req.id, {"data": base64.b64encode(chunk).decode("ascii"), "offset": p.offset,
                                    "next": nxt, "total": total, "done": nxt >= total})

    def _report(self, req: protocol.Request, peer: Peer) -> Dict[str, Any]:
        try:
            p = protocol.ReportPayload.model_validate(req.payload)
        except ValidationError:
            self._count("rejected_requests")
            return protocol.error(req.id, "INVALID_PAYLOAD")
        pol = self.scanner.policy
        ev = event_builder.from_report(
            self._ctx(peer, p.application, p.destination, p.channel), p.kind, pol.policy_id, pol.version, SCANNER_VERSION
        )
        self._count(f"report_{p.kind.lower()}")
        self._enqueue(ev)
        return protocol.ok(req.id, {"recorded": True})

    # ------------------------------------------------------------ health
    def health(self) -> Dict[str, Any]:
        pol = self.scanner.policy
        return {
            "status": "ok",
            "agent_version": AGENT_VERSION,
            "scanner_version": SCANNER_VERSION,
            "policy_id": pol.policy_id,
            "policy_version": pol.version,
            "policy_sequence": self.bundle_seq,
            "policy_source": self.policy_source,
            "models_loaded": self.scanner.loaded,
            "image_inspection": self.config.inspection.image_enabled and self.image_scanner.available(),
            "file_inspection": self.config.inspection.file_enabled,
            "queue_size": self.queue.size(),
            "server_state": self.server_state,
            "registered": self.credentials.path.exists(),
            "uptime_seconds": int(time.time() - self.started_at),
            "destinations": self.config.destinations,
            "integrity": self.integrity,
            "clipboard_guards": self.active_guards(),
        }

    def active_guards(self) -> int:
        """Usuários com a guarda da área de transferência ativa (contato nos últimos 15 min)."""
        limit = time.monotonic() - 15 * 60
        for u in [u for u, t in self._guards.items() if t < limit]:
            del self._guards[u]
        return len(self._guards)

    def check_integrity(self) -> str:
        """Confere os arquivos do agente instalado (agent/integrity.py). Ao passar a
        "modified", gera um evento CRITICAL; o estado vai no heartbeat."""
        from . import integrity

        try:
            status, problems = integrity.check()
        except Exception as exc:  # noqa: BLE001 - verificação nunca derruba o agente
            log.error("integrity check error: %s", type(exc).__name__)
            return self.integrity
        if status == "modified" and self.integrity != "modified":
            log.critical("agent files modified: %d file(s)", len(problems))
            ctx = event_builder.EventContext(agent_id=self.agent_id, hostname=self.hostname, user_id="SYSTEM",
                                             application="agent", destination="localhost", channel="action")
            pol = self.scanner.policy
            self._enqueue(event_builder.from_report(ctx, "AGENT_INTEGRITY_FAILED", pol.policy_id, pol.version,
                                                    SCANNER_VERSION))
        self.integrity = status
        return status

    def client_config(self) -> Dict[str, Any]:
        """Configuração para os processos do usuário (o config.json só é legível
        por administradores). Só regras de funcionamento, nada sensível."""
        cb = self.config.clipboard
        return {"clipboard": {
            "enabled": cb.enabled and self.config.inspection.text_enabled,
            "restore_on_leave": cb.restore_on_leave,
            "apps": [a.model_dump() for a in cb.apps if self.is_protected(a.destination)],
        }}

    def is_protected(self, host: str) -> bool:
        """Destinos do config.json + os aprovados no catálogo do servidor (Fase 8)."""
        if self.config.is_protected(host):
            return True
        host = (host or "").lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.catalog_destinations)

    def heartbeat_payload(self) -> Dict[str, Any]:
        h = self.health()
        return {
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "agent_version": AGENT_VERSION,
            "scanner_version": SCANNER_VERSION,
            "policy_id": h["policy_id"],
            "policy_version": h["policy_version"],
            "policy_sequence": h["policy_sequence"],
            "policy_source": h["policy_source"],
            "models_loaded": h["models_loaded"],
            "queue_size": h["queue_size"],
            "events_dropped": self.queue.dropped(),
            "uptime_seconds": h["uptime_seconds"],
            "stats": self.snapshot_stats(),
            "ai_tools": self._ai_tools(),
            "integrity": self.check_integrity(),
            "clipboard_guards": self.active_guards(),
        }

    def _ai_tools(self):
        try:
            return self.inventory.scan()
        except Exception:  # noqa: BLE001 - inventário nunca derruba o heartbeat
            return []

    # ------------------------------------------------------- maintenance
    def maybe_unload_models(self) -> bool:
        minutes = self.config.inspection.unload_models_after_idle_minutes
        if minutes and self.scanner.loaded and time.monotonic() - self._last_scan > minutes * 60:
            return self.scanner.unload()
        return False

    def close(self) -> None:
        self.queue.close()
