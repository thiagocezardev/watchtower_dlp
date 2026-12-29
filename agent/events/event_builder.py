"""Montagem de eventos de segurança (formato da seção 9.3 da especificação).

Um evento só contém metadados. Nunca: texto, valores detectados, texto
sanitizado, imagens ou nomes de arquivo.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from ..config import AGENT_VERSION
from ..scanner.policy_engine import Decision, Severity
from ..scanner.text_scanner import ScanResult

# Tipos de evento (seção 10: distinguir inspeção, sanitização, bloqueio, falha, bypass)
INSPECTION = "INSPECTION"
SANITIZATION = "SANITIZATION"
BLOCK = "BLOCK"
REVIEW = "REVIEW"
FAILURE = "FAILURE"
POSSIBLE_BYPASS = "POSSIBLE_BYPASS"

_REPORT_SEVERITY = {
    "AGENT_UNAVAILABLE_BLOCK": Severity.MEDIUM,
    "UNSUPPORTED_UPLOAD_BLOCKED": Severity.LOW,
    "INTERCEPTION_FAILED": Severity.HIGH,
    "POSSIBLE_BYPASS": Severity.CRITICAL,
    "USER_OVERRIDE_DENIED": Severity.MEDIUM,
    "AGENT_INTEGRITY_FAILED": Severity.CRITICAL,   # arquivo do agente instalado alterado
}
_REPORT_TYPE = {
    "AGENT_UNAVAILABLE_BLOCK": FAILURE,
    "UNSUPPORTED_UPLOAD_BLOCKED": BLOCK,
    "INTERCEPTION_FAILED": FAILURE,
    "POSSIBLE_BYPASS": POSSIBLE_BYPASS,
    "USER_OVERRIDE_DENIED": POSSIBLE_BYPASS,
    "AGENT_INTEGRITY_FAILED": POSSIBLE_BYPASS,
}


@dataclass(frozen=True)
class EventContext:
    agent_id: str
    hostname: str
    user_id: str
    application: str
    destination: str
    channel: str


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _base(ctx: EventContext) -> Dict[str, Any]:
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": _now(),
        "agent_id": ctx.agent_id,
        "agent_version": AGENT_VERSION,
        "hostname": ctx.hostname,
        "user_id": ctx.user_id,
        "application": ctx.application,
        "destination": ctx.destination,
        "channel": ctx.channel,
    }


def event_type_for(result: ScanResult) -> str:
    if result.result == "ERROR":
        return FAILURE
    return {
        Decision.ALLOW: INSPECTION,
        Decision.SANITIZE: SANITIZATION,
        Decision.BLOCK: BLOCK,
        Decision.REVIEW: REVIEW,
    }[result.decision]


def from_scan(ctx: EventContext, result: ScanResult) -> Dict[str, Any]:
    audit = result.audit_dict()
    ev = _base(ctx)
    ev.update(
        {
            "event_type": event_type_for(result),
            "scan_id": audit["scan_id"],
            "content_type": audit["content_type"],
            "detected_entities": audit["detected_entities"],
            "severity": audit["severity"].lower(),
            "decision": audit["decision"],
            "reason": audit["reason"],
            "result": audit["result"],
            "policy_id": audit["policy_id"],
            "policy_version": audit["policy_version"],
            "scanner_version": audit["scanner_version"],
            "duration_ms": audit["duration_ms"],
        }
    )
    return ev


def from_report(ctx: EventContext, kind: str, policy_id: str, policy_version: str, scanner_version: str) -> Dict[str, Any]:
    ev = _base(ctx)
    ev.update(
        {
            "event_type": _REPORT_TYPE[kind],
            "scan_id": None,
            "content_type": "unknown",
            "detected_entities": [],
            "severity": _REPORT_SEVERITY[kind].value.lower(),
            "decision": "BLOCK",
            "reason": kind,
            "result": "SUCCESS",
            "policy_id": policy_id,
            "policy_version": policy_version,
            "scanner_version": scanner_version,
            "duration_ms": None,
        }
    )
    return ev


def agent_failure(ctx: EventContext, reason: str, policy_id: Optional[str], scanner_version: str) -> Dict[str, Any]:
    ev = _base(ctx)
    ev.update(
        {
            "event_type": FAILURE,
            "scan_id": None,
            "content_type": "unknown",
            "detected_entities": [],
            "severity": Severity.MEDIUM.value.lower(),
            "decision": "BLOCK",
            "reason": reason,
            "result": "ERROR",
            "policy_id": policy_id,
            "policy_version": None,
            "scanner_version": scanner_version,
            "duration_ms": None,
        }
    )
    return ev
