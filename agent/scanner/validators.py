"""Validadores determinísticos para identificadores brasileiros e cartões.

Nenhuma função aqui registra (loga) o valor recebido.
"""
from __future__ import annotations

import re

_NON_DIGIT = re.compile(r"\D")
_NON_ALNUM = re.compile(r"[^0-9A-Za-z]")

# DDDs válidos (Anatel). Usado para reduzir falsos positivos de telefone.
VALID_DDDS = frozenset(
    {
        11, 12, 13, 14, 15, 16, 17, 18, 19,
        21, 22, 24, 27, 28,
        31, 32, 33, 34, 35, 37, 38,
        41, 42, 43, 44, 45, 46, 47, 48, 49,
        51, 53, 54, 55,
        61, 62, 63, 64, 65, 66, 67, 68, 69,
        71, 73, 74, 75, 77, 79,
        81, 82, 83, 84, 85, 86, 87, 88, 89,
        91, 92, 93, 94, 95, 96, 97, 98, 99,
    }
)


def only_digits(value: str) -> str:
    return _NON_DIGIT.sub("", value)


def is_valid_cpf(value: str) -> bool:
    """Valida CPF (11 dígitos, com ou sem máscara) pelos dígitos verificadores."""
    digits = only_digits(value)
    if len(digits) != 11 or digits == digits[0] * 11:
        return False
    nums = [int(d) for d in digits]
    for size in (9, 10):
        total = sum(n * w for n, w in zip(nums[:size], range(size + 1, 1, -1)))
        check = (total * 10) % 11 % 10
        if check != nums[size]:
            return False
    return True


_CNPJ_W1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
_CNPJ_W2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]


def is_valid_cnpj(value: str) -> bool:
    """Valida CNPJ numérico ou alfanumérico (IN RFB 2.229/2024).

    No formato alfanumérico, as 12 primeiras posições aceitam [0-9A-Z] e os
    2 dígitos verificadores são numéricos. Cada caractere vale ord(c) - 48,
    o que mantém o cálculo idêntico ao do CNPJ numérico.
    """
    raw = _NON_ALNUM.sub("", value).upper()
    if len(raw) != 14 or not raw[12:].isdigit():
        return False
    if not all(c.isdigit() or "A" <= c <= "Z" for c in raw[:12]):
        return False
    if raw == raw[0] * 14:
        return False
    vals = [ord(c) - 48 for c in raw]

    def _dv(base: list[int], weights: list[int]) -> int:
        rest = sum(v * w for v, w in zip(base, weights)) % 11
        return 0 if rest < 2 else 11 - rest

    if _dv(vals[:12], _CNPJ_W1) != vals[12]:
        return False
    return _dv(vals[:13], _CNPJ_W2) == vals[13]


def is_valid_br_phone(value: str) -> bool:
    """Valida telefone brasileiro: DDD válido e 8 (fixo) ou 9 (celular) dígitos."""
    digits = only_digits(value)
    if digits.startswith("55") and len(digits) in (12, 13):
        digits = digits[2:]
    if digits.startswith("0") and len(digits) in (11, 12):  # 0 + DDD
        digits = digits[1:]
    if len(digits) not in (10, 11):
        return False
    if int(digits[:2]) not in VALID_DDDS:
        return False
    local = digits[2:]
    if len(local) == 9:
        return local[0] == "9"
    return local[0] in "2345"  # fixos começam com 2-5


def luhn_ok(value: str) -> bool:
    digits = only_digits(value)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0
