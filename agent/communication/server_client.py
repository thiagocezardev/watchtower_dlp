"""Cliente HTTPS do servidor interno (contrato em docs/API.md).

O agente só fala com ``server.url`` da configuração. Autenticação individual:
``Authorization: Bearer <segredo do agente>`` + ``X-Agent-Id``.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import httpx

from ..config import AGENT_VERSION
from .credential_store import Credentials

log = logging.getLogger("ai_dlp.server")


class ServerError(Exception):
    """Falha transitória (rede, 5xx, 429). Reenviar depois."""


class AuthError(Exception):
    """401/403: credencial inválida ou agente revogado."""


@dataclass
class SendResult:
    acked_event_ids: List[str]       # aceitos ou duplicados: remover da fila
    rejected_event_ids: List[str]    # inválidos para o servidor: remover e contar


class ServerClient:
    def __init__(
        self,
        base_url: str,
        timeout: float = 10.0,
        ca_bundle: Optional[str] = None,
        credentials: Optional[Credentials] = None,
        transport: Optional[httpx.BaseTransport] = None,  # usado nos testes
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.credentials = credentials
        self._http = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            verify=ca_bundle if ca_bundle else True,
            follow_redirects=False,  # nunca seguir para outro host
            headers={"User-Agent": f"ai-dlp-agent/{AGENT_VERSION}"},
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    # ------------------------------------------------------------- helpers
    def _auth_headers(self) -> Dict[str, str]:
        if not self.credentials:
            raise AuthError("agente não registrado")
        return {"Authorization": f"Bearer {self.credentials.secret}", "X-Agent-Id": self.credentials.agent_id}

    def _request(self, method: str, path: str, *, auth: bool = True, **kw) -> httpx.Response:
        headers = kw.pop("headers", {})
        if auth:
            headers.update(self._auth_headers())
        try:
            resp = self._http.request(method, path, headers=headers, **kw)
        except httpx.HTTPError as exc:
            raise ServerError(type(exc).__name__) from None
        if resp.status_code in (401, 403):
            raise AuthError(str(resp.status_code))
        if resp.status_code == 429 or resp.status_code >= 500:
            raise ServerError(str(resp.status_code))
        return resp

    # ----------------------------------------------------------------- API
    def register(self, enrollment_token: str, hostname: str) -> Credentials:
        resp = self._request(
            "POST", "/api/v1/agents/register", auth=False,
            json={"enrollment_token": enrollment_token, "hostname": hostname, "agent_version": AGENT_VERSION},
        )
        if resp.status_code != 201:
            raise ServerError(f"register {resp.status_code}")
        body = resp.json()
        return Credentials(agent_id=str(body["agent_id"]), secret=str(body["agent_secret"]))

    def heartbeat(self, payload: Dict[str, Any]) -> None:
        resp = self._request("POST", "/api/v1/agents/heartbeat", json=payload)
        if resp.status_code not in (200, 204):
            raise ServerError(f"heartbeat {resp.status_code}")

    def send_events(self, events: List[Dict[str, Any]]) -> SendResult:
        resp = self._request("POST", "/api/v1/events", json={"events": events})
        if resp.status_code not in (200, 207):
            raise ServerError(f"events {resp.status_code}")
        body = resp.json()
        acked = list(body.get("accepted", [])) + list(body.get("duplicates", []))
        rejected = [r.get("event_id") for r in body.get("rejected", []) if r.get("event_id")]
        return SendResult(acked_event_ids=acked, rejected_event_ids=rejected)

    def get_policy(self, etag: Optional[str]) -> Tuple[int, Optional[str], Optional[Dict[str, Any]]]:
        headers = {"If-None-Match": etag} if etag else {}
        resp = self._request("GET", "/api/v1/policies/current", headers=headers)
        if resp.status_code == 304:
            return 304, etag, None
        if resp.status_code != 200:
            raise ServerError(f"policy {resp.status_code}")
        return 200, resp.headers.get("ETag"), resp.json()
