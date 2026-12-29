"""Worker em segundo plano: envio de eventos, heartbeat, política e manutenção.

Uma única thread que dorme em ``Event.wait`` até o próximo prazo — CPU em
repouso praticamente zero. Sem servidor configurado ou sem registro, os
eventos apenas se acumulam na fila local.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Optional

from pydantic import ValidationError

from ..communication.server_client import AuthError, ServerClient, ServerError
from ..core import AgentCore
from ..policy_bundle import BundleError
from ..scanner.text_scanner import SCANNER_VERSION
from . import event_builder

log = logging.getLogger("ai_dlp.worker")


class AgentWorker(threading.Thread):
    def __init__(self, core: AgentCore, client_factory: Optional[Callable[[], Optional[ServerClient]]] = None,
                 transport=None) -> None:
        super().__init__(name="ai-dlp-worker", daemon=True)
        self.core = core
        self.cfg = core.config.server
        self._stop_evt = threading.Event()
        self._wake = threading.Event()
        self._client_factory = client_factory or self._default_client
        self._client: Optional[ServerClient] = None
        self._transport = transport  # somente testes (httpx transport em memória)
        now = time.monotonic()
        self._next = {"events": now, "heartbeat": now, "policy": now, "maintenance": now + 60}
        self._auth_failed_until = 0.0
        core.on_event = self._wake.set

    # ------------------------------------------------------------ lifecycle
    def stop(self, timeout: float = 5.0) -> None:
        self._stop_evt.set()
        self._wake.set()
        self.join(timeout)
        if self._client:
            self._client.close()

    def _default_client(self) -> Optional[ServerClient]:
        if not self.cfg.url:
            return None
        creds = self.core.credentials.load()
        if creds is None and self.cfg.enrollment_token:
            creds = self._auto_register()
        if creds is None:
            return None
        return ServerClient(self.cfg.url, timeout=self.cfg.timeout_seconds, ca_bundle=self.cfg.ca_bundle, credentials=creds,
                            transport=self._transport)

    def _auto_register(self):
        """Inscrição automática com o token distribuído por GPO."""
        client = ServerClient(self.cfg.url, timeout=self.cfg.timeout_seconds, ca_bundle=self.cfg.ca_bundle,
                              transport=self._transport)
        try:
            creds = client.register(self.cfg.enrollment_token, self.core.hostname)
        except (ServerError, AuthError) as exc:
            log.error("auto-registration failed: %s", type(exc).__name__)
            return None
        finally:
            client.close()
        self.core.credentials.save(creds)
        self.core.reload_credentials()
        log.info("agent registered: %s", creds.agent_id)
        return creds

    def _get_client(self) -> Optional[ServerClient]:
        if self._client is None:
            self._client = self._client_factory()
            if self._client is None:
                self.core.server_state = "not_configured" if not self.cfg.url else "not_registered"
        return self._client

    # ----------------------------------------------------------------- loop
    def run(self) -> None:
        while not self._stop_evt.is_set():
            now = time.monotonic()
            if self._wake.is_set():
                self._wake.clear()
                self._next["events"] = min(self._next["events"], now)
            try:
                self._tick(now)
            except Exception as exc:  # o worker nunca pode morrer
                log.error("worker tick failed: %s", type(exc).__name__)
            delay = max(0.0, min(self._next.values()) - time.monotonic())
            self._wake.wait(timeout=delay)

    def _tick(self, now: float) -> None:
        if now >= self._next["maintenance"]:
            self.core.maybe_unload_models()
            self.core.maybe_reload_gpo_bundle()
            self._next["maintenance"] = now + 60
        client = self._get_client() if now >= self._auth_failed_until else None
        if client is None:
            # sem servidor/registro: reavalia periodicamente (ex.: após registrar)
            for k in ("events", "heartbeat", "policy"):
                self._next[k] = max(self._next[k], now + self.cfg.retry_interval_seconds)
            self._client = None
            return
        try:
            if now >= self._next["events"]:
                self._next["events"] = now + self._flush_events(client)
            if now >= self._next["heartbeat"]:
                self._heartbeat(client)
                self._next["heartbeat"] = now + self.cfg.heartbeat_seconds
            if now >= self._next["policy"]:
                self._poll_policy(client)
                self._next["policy"] = now + self.cfg.policy_poll_seconds
            self.core.server_state = "ok"
            self.core.last_server_ok = time.time()
        except AuthError:
            log.error("server rejected agent credentials")
            self.core.server_state = "auth_failed"
            self._auth_failed_until = now + max(300, self.cfg.retry_interval_seconds)
            self._client = None
        except ServerError as exc:
            log.warning("server unavailable: %s", exc)
            self.core.server_state = "unavailable"
            for k in ("events", "heartbeat", "policy"):
                self._next[k] = max(self._next[k], now + self.cfg.retry_interval_seconds)

    # ---------------------------------------------------------------- tasks
    def _flush_events(self, client: ServerClient) -> float:
        """Envia lotes até esvaziar o que está vencido. Retorna o atraso até a
        próxima tentativa."""
        q = self.core.queue
        while not self._stop_evt.is_set():
            batch = q.due_batch(self.cfg.event_batch_size)
            if not batch:
                return float(self.cfg.retry_interval_seconds)
            seqs = [s for s, _ in batch]
            try:
                res = client.send_events([e for _, e in batch])
            except ServerError:
                q.nack(seqs, base_delay=self.cfg.retry_interval_seconds)
                raise
            done = set(res.acked_event_ids) | set(res.rejected_event_ids)
            if res.rejected_event_ids:
                log.error("server rejected %d events", len(res.rejected_event_ids))
                self.core._count("events_rejected_by_server", len(res.rejected_event_ids))
            q.ack([s for s, e in batch if e["event_id"] in done])
            q.nack([s for s, e in batch if e["event_id"] not in done], base_delay=self.cfg.retry_interval_seconds)
            if len(batch) < self.cfg.event_batch_size:
                return float(self.cfg.retry_interval_seconds)
        return 0.0

    def _heartbeat(self, client: ServerClient) -> None:
        payload = self.core.heartbeat_payload()
        client.heartbeat(payload)
        self.core.consume_stats(payload["stats"])

    def _poll_policy(self, client: ServerClient) -> None:
        status, etag, body = client.get_policy(self.core.policy_etag)
        if status == 304 or body is None:
            return
        try:
            if isinstance(body, dict) and "bundle" in body:
                self.core.apply_bundle(body["bundle"], "server", etag)
            else:
                self.core.update_policy(body["policy"], etag)
        except (KeyError, ValidationError, TypeError, BundleError) as exc:
            reason = "POLICY_SIGNATURE_INVALID" if str(exc) == "SIGNATURE" else "POLICY_INVALID"
            log.error("server policy rejected (%s); keeping current", reason)
            ctx = event_builder.EventContext(self.core.agent_id, self.core.hostname, "SYSTEM", "agent", "-", "unknown")
            self.core._enqueue(event_builder.agent_failure(ctx, reason, self.core.scanner.policy.policy_id, SCANNER_VERSION))
