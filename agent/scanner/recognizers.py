"""Reconhecedores Presidio para português brasileiro, segredos e dados internos.

Observações de implementação (Presidio 2.2.366):
- ``PatternRecognizer.validate_result`` -> True eleva o score para 1.0,
  False descarta o achado, None mantém o score do padrão.
- O AnalyzerEngine aplica as flags IGNORECASE|MULTILINE|DOTALL por padrão;
  padrões que dependem de maiúsculas usam o escopo ``(?-i:...)``.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, List, Optional

import regex
import tldextract
from presidio_analyzer import EntityRecognizer, Pattern, PatternRecognizer
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    EmailRecognizer,
    SpacyRecognizer,
)

from . import validators
from .secret_heuristics import SecretHeuristicRecognizer

LANG = "pt"


class CpfRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern("cpf_formatado", r"(?<![\w.\-/])\d{3}\.\d{3}\.\d{3}-\d{2}(?![\w\-/])", 0.6),
        Pattern("cpf_numerico", r"(?<![\w.\-/])\d{11}(?![\w\-/])", 0.3),
    ]
    CONTEXT = ["cpf", "cadastro", "contribuinte", "documento", "titular"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="CPF",
            name="BrCpfRecognizer",
            supported_language=LANG,
            patterns=self.PATTERNS,
            context=self.CONTEXT,
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        return validators.is_valid_cpf(pattern_text)


class CnpjRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern(
            "cnpj_formatado",
            r"(?<![\w.\-/])(?-i:[0-9A-Z]{2}\.[0-9A-Z]{3}\.[0-9A-Z]{3}/[0-9A-Z]{4}-\d{2})(?![\w\-/])",
            0.6,
        ),
        Pattern("cnpj_numerico", r"(?<![\w.\-/])\d{14}(?![\w\-/])", 0.3),
    ]
    CONTEXT = ["cnpj", "empresa", "razão social", "razao social", "fornecedor"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="CNPJ",
            name="BrCnpjRecognizer",
            supported_language=LANG,
            patterns=self.PATTERNS,
            context=self.CONTEXT,
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        return validators.is_valid_cnpj(pattern_text)


class BrPhoneRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern(
            "telefone_br",
            r"(?<![\w\-/.])(?:\+?55[\s.\-]?)?(?:\(0?\d{2}\)|0?\d{2})[\s.\-]?(?:9[\s.]?)?\d{4}[\s.\-]?\d{4}(?![\w\-/])",
            0.4,
        ),
    ]
    CONTEXT = ["telefone", "tel", "celular", "cel", "whatsapp", "contato", "fone", "ligar"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_PHONE",
            name="BrPhoneRecognizer",
            supported_language=LANG,
            patterns=self.PATTERNS,
            context=self.CONTEXT,
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        if not validators.is_valid_br_phone(pattern_text):
            return False
        formatted = pattern_text.startswith("+") or any(c in pattern_text for c in "( -.")
        # Sequência só de dígitos é ambígua (pode ser CPF, pedido etc.):
        # mantém score baixo e deixa o contexto decidir.
        return True if formatted else None


# O EmailRecognizer padrão chama tldextract.extract(), que tenta baixar a
# Public Suffix List da internet na primeira execução. No endpoint isso é uma
# chamada externa indesejada (e pode travar atrás de proxy). Usamos o snapshot
# embutido no pacote, sem rede.
_OFFLINE_TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


class OfflineEmailRecognizer(EmailRecognizer):
    def validate_result(self, pattern_text: str) -> Optional[bool]:
        # Sufixo público conhecido -> confiança máxima. Domínio interno
        # (.local, .internal, .corp) -> mantém o score do padrão (None) em vez
        # de descartar, para não perder e-mails corporativos.
        return True if _OFFLINE_TLD(pattern_text).fqdn else None


class CepRecognizer(PatternRecognizer):
    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_CEP",
            name="BrCepRecognizer",
            supported_language=LANG,
            patterns=[Pattern("cep", r"(?<![\w\-/.])\d{5}-\d{3}(?![\w\-/])", 0.4)],
            context=["cep", "endereço", "endereco", "residência", "residencia"],
        )


class BrAddressRecognizer(PatternRecognizer):
    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_ADDRESS",
            name="BrAddressRecognizer",
            supported_language=LANG,
            patterns=[
                Pattern(
                    "logradouro_numero",
                    r"\b(?:rua|r\.|avenida|av\.|travessa|tv\.|alameda|al\.|rodovia|estrada|praça|praca|largo)"
                    r"\s+[^\n,;]{2,60}?,?\s*(?:n[º°o.]?\s*)?\d{1,5}\b",
                    0.6,
                )
            ],
            context=["endereço", "endereco", "mora", "reside", "residência"],
        )


class BrBankAccountRecognizer(PatternRecognizer):
    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_BANK_ACCOUNT",
            name="BrBankAccountRecognizer",
            supported_language=LANG,
            patterns=[
                Pattern(
                    "agencia_conta",
                    r"\bag(?:[eê]ncia|\.)?\s*:?\s*\d{3,5}(?:-[\dxX])?[\s,;/]+"
                    r"(?:c/?c|conta(?:\s+corrente|\s+poupan[cç]a)?)\s*:?\s*\d{3,12}-?[\dxX]\b",
                    0.7,
                )
            ],
            context=["banco", "pix", "depósito", "deposito", "transferência"],
        )


# --- Segredos e credenciais -------------------------------------------------

_SECRET_DEFS = [
    (
        "API_KEY",
        "ApiKeyRecognizer",
        [
            Pattern("aws_access_key", r"(?-i:\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)", 0.9),
            Pattern("github_token", r"(?-i:\bgh[pousr]_[A-Za-z0-9]{36,255}\b)", 0.95),
            Pattern("github_pat", r"(?-i:\bgithub_pat_[A-Za-z0-9_]{50,}\b)", 0.95),
            Pattern("openai_anthropic_key", r"(?-i:\bsk-(?:ant-|proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,})", 0.9),
            Pattern("google_api_key", r"(?-i:\bAIza[0-9A-Za-z_\-]{35}\b)", 0.9),
            Pattern("slack_token", r"(?-i:\bxox[abprs]-[A-Za-z0-9\-]{10,})", 0.9),
            Pattern("stripe_key", r"(?-i:\b[rs]k_live_[A-Za-z0-9]{16,}\b)", 0.95),
        ],
    ),
    (
        "ACCESS_TOKEN",
        "AccessTokenRecognizer",
        [
            Pattern("jwt", r"(?-i:\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})", 0.9),
            Pattern("bearer", r"\bbearer\s+[A-Za-z0-9\-._~+/]{20,}=*", 0.85),
        ],
    ),
    (
        "PRIVATE_KEY",
        "PrivateKeyRecognizer",
        [Pattern("pem_private_key", r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", 1.0)],
    ),
    (
        "CONNECTION_STRING",
        "ConnectionStringRecognizer",
        [
            Pattern("url_com_credencial", r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@]+:[^\s@/]+@[^\s/]+", 0.9),
            Pattern(
                "ado_com_senha",
                r"\b(?:server|data source|host)\s*=[^;\n]+;[^\n]*?\b(?:password|pwd)\s*=\s*[^;\s]+",
                0.9,
            ),
            Pattern("azure_account_key", r"\bAccountKey\s*=\s*[A-Za-z0-9+/=]{40,}", 0.95),
        ],
    ),
]


def secret_recognizers() -> List[PatternRecognizer]:
    return [
        PatternRecognizer(
            supported_entity=entity,
            name=name,
            supported_language=LANG,
            patterns=patterns,
        )
        for entity, name, patterns in _SECRET_DEFS
    ]


# --- Reconhecedores configuráveis (dados corporativos) ------------------------


class RecognizerConfigError(ValueError):
    pass


def load_custom_recognizers(source: Path | str | dict | None) -> List[PatternRecognizer]:
    """Cria reconhecedores a partir de ``policies/recognizers.json`` (caminho)
    ou do mesmo conteúdo já carregado (dict, ex.: pacote vindo do servidor).

    Somente dados (regex, listas, scores). Nenhum código é executado; cada
    regex é compilada aqui para falhar cedo se for inválida.
    """
    if not source:
        return []
    data = source if isinstance(source, dict) else json.loads(Path(source).read_text(encoding="utf-8"))
    out: List[PatternRecognizer] = []
    for i, item in enumerate(data.get("custom_recognizers", [])):
        if not item.get("enabled", True):
            continue
        try:
            entity = str(item["entity"])
            name = str(item.get("name", f"Custom{i}"))
        except KeyError as exc:
            raise RecognizerConfigError(f"custom_recognizers[{i}]: campo obrigatório ausente {exc}") from None
        if not regex.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", entity):
            raise RecognizerConfigError(f"custom_recognizers[{i}]: entidade inválida")
        patterns = []
        for j, p in enumerate(item.get("patterns", [])):
            try:
                regex.compile(p["regex"])
            except (regex.error, KeyError) as exc:
                raise RecognizerConfigError(f"custom_recognizers[{i}].patterns[{j}]: {exc}") from None
            score = float(p.get("score", 0.6))
            if not 0 < score <= 1:
                raise RecognizerConfigError(f"custom_recognizers[{i}].patterns[{j}]: score fora de (0,1]")
            patterns.append(Pattern(p.get("name", f"{name}_{j}"), p["regex"], score))
        deny_list = [str(x) for x in item.get("deny_list", [])] or None
        if not patterns and not deny_list:
            raise RecognizerConfigError(f"custom_recognizers[{i}]: sem patterns nem deny_list")
        out.append(
            PatternRecognizer(
                supported_entity=entity,
                name=name,
                supported_language=LANG,
                patterns=patterns or None,
                deny_list=deny_list,
                context=item.get("context") or None,
                deny_list_score=float(item.get("deny_list_score", 0.9)),
            )
        )
    return out


def build_recognizers(custom_config: Path | str | dict | None = None) -> List[EntityRecognizer]:
    recognizers: List[EntityRecognizer] = [
        CpfRecognizer(),
        CnpjRecognizer(),
        BrPhoneRecognizer(),
        CepRecognizer(),
        BrAddressRecognizer(),
        BrBankAccountRecognizer(),
        OfflineEmailRecognizer(supported_language=LANG, context=["email", "e-mail", "correio"]),
        CreditCardRecognizer(
            supported_language=LANG,
            context=["cartão", "cartao", "crédito", "credito", "débito", "visa", "mastercard", "elo", "amex"],
        ),
        SpacyRecognizer(supported_language=LANG, supported_entities=["PERSON", "LOCATION"]),
    ]
    recognizers.extend(secret_recognizers())
    recognizers.append(SecretHeuristicRecognizer(supported_language=LANG))
    recognizers.extend(load_custom_recognizers(custom_config))
    return recognizers


def supported_entities(recognizers: Iterable[EntityRecognizer]) -> List[str]:
    seen: list[str] = []
    for r in recognizers:
        for e in r.supported_entities:
            if e not in seen:
                seen.append(e)
    return seen


def describe(recognizers: Iterable[EntityRecognizer]) -> List[dict[str, Any]]:
    return [{"name": r.name, "entities": r.supported_entities} for r in recognizers]
