"""Exporta para o servidor o catálogo das regras nativas do agente e o
conjunto de frases que não podem ser bloqueadas (teste de falso positivo).

    python -m agent.tools.export_catalog            # grava server/data/*.json

O servidor não carrega o motor de detecção (Presidio/spaCy): ele mostra as
regras nativas a partir deste catálogo e testa regras novas com o módulo
`regex`, como o agente faz.
"""
from __future__ import annotations

import json

from ..config import REPO_ROOT
from ..scanner import recognizers as rec
from ..scanner.secret_heuristics import _STRUCTURED, SecretHeuristicRecognizer
from ..tests.data import secrets_corpus, secrets_holdout, secrets_lowercase
from .benchmark_text import NEUTROS

OUT = REPO_ROOT / "server" / "data"

DESCRIPTIONS = {
    "CPF": "CPF com ou sem máscara; só conta se os dígitos verificadores forem válidos.",
    "CNPJ": "CNPJ numérico e alfanumérico (IN RFB 2.229/2024), com dígitos verificadores.",
    "BR_PHONE": "Telefone brasileiro com DDD válido (fixo ou celular).",
    "BR_CEP": "CEP no formato 00000-000 (precisa de contexto como 'CEP').",
    "BR_ADDRESS": "Logradouro + número (Rua, Av., Travessa...).",
    "BR_BANK_ACCOUNT": "Agência e conta bancária.",
    "EMAIL_ADDRESS": "E-mail (domínio validado sem acesso à internet).",
    "CREDIT_CARD": "Cartão de crédito (validação de Luhn).",
    "PERSON": "Nome de pessoa (modelo de linguagem pt-BR, com filtro de ruído).",
    "LOCATION": "Cidade/estado (modelo de linguagem). Apenas informativo.",
    "API_KEY": "Chaves de API com prefixo conhecido (AWS, GitHub, OpenAI/Anthropic, Google, Slack, Stripe).",
    "ACCESS_TOKEN": "JWT e cabeçalho Bearer.",
    "PRIVATE_KEY": "Bloco de chave privada PEM.",
    "CONNECTION_STRING": "URL com usuário:senha, string ADO com Password=, AccountKey do Azure.",
    "SECRET": "Palavra-chave + valor em qualquer frase; .env, JSON, XML, linha de comando, URL, Basic; prefixos GitLab, Hugging Face, SendGrid, Azure, npm, PGP...",
    "PASSWORD_CANDIDATE": "Palavra solta com maiúscula, minúscula, dígito e símbolo (sem palavra-chave).",
    "HIGH_ENTROPY_STRING": "Sequência aleatória longa com cara de chave (sem prefixo conhecido).",
}


def _patterns(r):
    return [{"name": p.name, "regex": p.regex, "score": p.score} for p in getattr(r, "patterns", None) or []]


def build_catalog() -> dict:
    items = []
    for r in rec.build_recognizers(None):
        if isinstance(r, SecretHeuristicRecognizer):
            items.append({
                "recognizer": r.name, "entities": r.supported_entities,
                "kind": "heuristic",
                "patterns": [{"name": n, "regex": p.pattern, "score": 0.85 if not w else 0.9} for n, p, w in _STRUCTURED],
            })
            continue
        kind = "nlp" if r.name == "SpacyRecognizer" else ("validated_pattern" if type(r).validate_result is not rec.PatternRecognizer.validate_result else "pattern")
        items.append({"recognizer": r.name, "entities": r.supported_entities, "kind": kind, "patterns": _patterns(r)})
    policy = json.loads((REPO_ROOT / "policies" / "default.json").read_text(encoding="utf-8"))
    entities = sorted({e for it in items for e in it["entities"]})
    return {
        "generated_from": "agent " + __import__("agent.config", fromlist=["AGENT_VERSION"]).AGENT_VERSION,
        "entities": [
            {"entity": e, "description": DESCRIPTIONS.get(e, ""), "default": policy["entities"].get(e),
             "recognizers": [it["recognizer"] for it in items if e in it["entities"]]}
            for e in entities
        ],
        "recognizers": items,
    }


def build_fp_corpus() -> dict:
    return {
        "description": "Frases que não devem ser bloqueadas: usadas pelo painel para testar regras novas antes de publicar.",
        "phrases": sorted(set(NEUTROS + secrets_corpus.NEGATIVOS + secrets_holdout.NEGATIVOS + secrets_lowercase.NEGATIVOS)),
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "builtin_catalog.json").write_text(json.dumps(build_catalog(), ensure_ascii=False, indent=2), encoding="utf-8")
    (OUT / "fp_corpus.json").write_text(json.dumps(build_fp_corpus(), ensure_ascii=False, indent=2), encoding="utf-8")
    base = json.loads((REPO_ROOT / "policies" / "default.json").read_text(encoding="utf-8"))
    (OUT / "base_policy.json").write_text(json.dumps(base, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"catálogo e corpus gravados em {OUT}")


if __name__ == "__main__":
    main()
