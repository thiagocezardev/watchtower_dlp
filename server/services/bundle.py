"""Montagem, assinatura e publicação de pacotes de política.

Formato idêntico ao validado pelo agente (agent/policy_bundle.py):
política (ações) + regras de detecção, sequência crescente, assinatura Ed25519
sobre o JSON canônico. Versões publicadas são imutáveis; "voltar" para uma
versão antiga cria uma nova sequência com o conteúdo antigo.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import ActionOverride, PolicyVersion, Rule
from ..security import key_id

FORMAT = "aidlp-policy-bundle/1"


def canonical(bundle: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in bundle.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _label(entity: str) -> str:
    return entity[:32]


def rule_to_recognizer(r: Rule) -> Dict[str, Any]:
    out: Dict[str, Any] = {"name": f"Custom_{r.entity}", "entity": r.entity, "enabled": True}
    if r.patterns:
        out["patterns"] = [
            {"name": p.get("name") or f"{r.entity.lower()}_{i}", "regex": p["regex"], "score": float(p.get("score", 0.8))}
            for i, p in enumerate(r.patterns, 1)
        ]
    if r.deny_list:
        out["deny_list"] = list(r.deny_list)
        out["deny_list_score"] = 0.9
    if r.context:
        out["context"] = list(r.context)
    return out


def build_content(db: Session, base_policy: Dict[str, Any]) -> Dict[str, Any]:
    """Conteúdo do pacote a partir do estado atual (rascunho) do painel."""
    policy = copy.deepcopy(base_policy)
    for ov in db.scalars(select(ActionOverride)):
        if ov.entity in policy["entities"]:
            policy["entities"][ov.entity]["action"] = ov.action
            policy["entities"][ov.entity]["severity"] = ov.severity
    recognizers = []
    for r in db.scalars(select(Rule).where(Rule.enabled.is_(True)).order_by(Rule.entity)):
        policy["entities"][r.entity] = {
            "action": r.action, "category": r.category, "severity": r.severity,
            "min_score": float(r.min_score), "label": _label(r.entity),
        }
        recognizers.append(rule_to_recognizer(r))
    from . import destinations as destinations_svc  # evita import circular
    return {"policy": policy, "recognizers": {"custom_recognizers": recognizers},
            "catalog": destinations_svc.bundle_catalog(db)}


def _strip_version(content: Dict[str, Any]) -> Dict[str, Any]:
    c = copy.deepcopy(content)
    c["policy"].pop("version", None)
    return c


def latest(db: Session) -> Optional[PolicyVersion]:
    return db.scalars(select(PolicyVersion).order_by(PolicyVersion.sequence.desc()).limit(1)).first()


def has_unpublished_changes(db: Session, base_policy: Dict[str, Any]) -> bool:
    cur = latest(db)
    if cur is None:
        return True
    published = json.loads(cur.bundle)
    draft = build_content(db, base_policy)
    pub = {"policy": published["policy"], "recognizers": published["recognizers"],
           "catalog": published.get("catalog", {"destinations": [], "tools": []})}
    return _strip_version(draft) != _strip_version(pub)


def publish(db: Session, content: Dict[str, Any], signing_key, actor: str, comment: str) -> PolicyVersion:
    cur = latest(db)
    seq = (cur.sequence if cur else 0) + 1
    now = datetime.now(timezone.utc)
    version = f"{now:%Y.%m.%d}-{seq}"
    policy = copy.deepcopy(content["policy"])
    policy["version"] = version
    bundle = {
        "format": FORMAT,
        "sequence": seq,
        "version": version,
        "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "created_by": actor,
        "comment": comment[:500],
        "policy": policy,
        "recognizers": content["recognizers"],
    }
    if content.get("catalog") is not None:
        bundle["catalog"] = content["catalog"]  # agentes antigos ignoram o campo
    sig = signing_key.sign(canonical(bundle))
    bundle["signature"] = {"alg": "Ed25519", "key_id": key_id(signing_key), "value": base64.b64encode(sig).decode()}
    text = json.dumps(bundle, ensure_ascii=False, separators=(",", ":"))
    pv = PolicyVersion(sequence=seq, version=version, bundle=text, sha256=hashlib.sha256(text.encode()).hexdigest(),
                       comment=comment[:500], created_by=actor, created_at=now)
    db.add(pv)
    db.flush()
    return pv
