"""Pacote de política: ações (default.json) + regras de detecção (recognizers.json).

Formato (contrato com o servidor; ver docs/API.md):

    {
      "format": "aidlp-policy-bundle/1",
      "sequence": 12,                      # inteiro crescente; o agente ignora menores
      "version": "2026.12.03-12",
      "created_at": "2026-12-03T18:00:00Z",
      "created_by": "admin",
      "comment": "nova regra de contrato",
      "policy": { ... Policy ... },
      "recognizers": { "custom_recognizers": [ ... ] },
      "signature": { "alg": "Ed25519", "key_id": "...", "value": "<base64>" }
    }

A assinatura cobre o JSON canônico do pacote sem o campo "signature"
(chaves ordenadas, separadores compactos, UTF-8). Com chave pública
configurada, pacote sem assinatura válida é rejeitado.

Origens: servidor (GET /api/v1/policies/current) e arquivo distribuído por
GPO (%ProgramData%\\AI-DLP\\policy_bundle.json). Vale o válido de maior
"sequence".
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from .scanner.policy_engine import Policy
from .scanner.recognizers import RecognizerConfigError, load_custom_recognizers

FORMAT = "aidlp-policy-bundle/1"


class BundleError(ValueError):
    pass


def canonical(bundle: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in bundle.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def verify_signature(bundle: Dict[str, Any], public_key_b64: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    sig = bundle.get("signature") or {}
    if sig.get("alg") != "Ed25519" or not isinstance(sig.get("value"), str):
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        key.verify(base64.b64decode(sig["value"]), canonical(bundle))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


@dataclass(frozen=True)
class ValidBundle:
    sequence: int
    version: str
    policy: Policy
    recognizers: Dict[str, Any]
    raw: Dict[str, Any]
    signed: bool
    destinations: tuple = ()      # catálogo (Fase 8): destinos protegidos extras
    tools: tuple = ()             # catálogo (Fase 8): regras do inventário


_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})+$")
_TOOL_KEY = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def _catalog(bundle: Dict[str, Any]) -> tuple:
    """Campo opcional ``catalog``: dados, nunca código. Inválido -> BundleError."""
    cat = bundle.get("catalog")
    if cat is None:
        return (), ()
    if not isinstance(cat, dict):
        raise BundleError("CATALOG")
    dests = cat.get("destinations") or []
    tools = cat.get("tools") or []
    if not isinstance(dests, list) or not isinstance(tools, list) or len(dests) > 2000 or len(tools) > 500:
        raise BundleError("CATALOG")
    for d in dests:
        if not isinstance(d, str) or not _HOST.match(d):
            raise BundleError("CATALOG")
    clean_tools = []
    for t in tools:
        if not isinstance(t, dict) or not _TOOL_KEY.match(str(t.get("key", ""))):
            raise BundleError("CATALOG")
        paths = t.get("paths") or []
        if not isinstance(paths, list) or len(paths) > 20 or not all(
            isinstance(x, str) and 3 <= len(x) <= 260 and (x.startswith("{home}") or x.startswith("{pf}")) and ".." not in x
            for x in paths
        ):
            raise BundleError("CATALOG")
        clean_tools.append({"key": t["key"], "name": str(t.get("name", t["key"]))[:64], "paths": paths,
                            "protection": str(t.get("protection", "none"))[:16]})
    return tuple(dests), tuple(clean_tools)


def validate(bundle: Any, public_key_b64: Optional[str]) -> ValidBundle:
    """Valida formato, assinatura (se houver chave), política e regras.
    Levanta BundleError com motivo curto (sem conteúdo)."""
    if not isinstance(bundle, dict) or bundle.get("format") != FORMAT:
        raise BundleError("FORMAT")
    seq = bundle.get("sequence")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise BundleError("SEQUENCE")
    signed = False
    if public_key_b64:
        if not verify_signature(bundle, public_key_b64):
            raise BundleError("SIGNATURE")
        signed = True
    try:
        policy = Policy.model_validate(bundle.get("policy"))
    except Exception:
        raise BundleError("POLICY") from None
    recognizers = bundle.get("recognizers") or {"custom_recognizers": []}
    try:
        load_custom_recognizers(recognizers)  # compila e valida cada regex
    except (RecognizerConfigError, TypeError, AttributeError):
        raise BundleError("RECOGNIZERS") from None
    dests, tools = _catalog(bundle)
    return ValidBundle(seq, str(bundle.get("version", seq)), policy, recognizers, bundle, signed, dests, tools)


def load_file(path: Path, public_key_b64: Optional[str]) -> Optional[ValidBundle]:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        raise BundleError("UNREADABLE") from None
    return validate(data, public_key_b64)
