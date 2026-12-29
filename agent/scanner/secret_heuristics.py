"""Detecção heurística de credenciais além do formato "chave: valor".

Quatro estratégias, todas determinísticas (regex + regras), sem rede e sem
modelos:

1. **Palavra-chave + valor** (entidade ``SECRET``): procura um valor com cara
   de senha numa janela curta após "senha", "password", "token", "pin"... em
   qualquer forma de frase ("a senha do servidor é X", "pass X", "X é a
   minha senha").
2. **Formatos técnicos** (``SECRET``): .env, JSON, XML, ``mysql -p``,
   ``curl -u``, parâmetros de URL, ``Authorization: Basic`` e prefixos de
   provedores (GitLab, Hugging Face, SendGrid, Google OAuth, Azure, PGP...).
3. **Senha solta** (``PASSWORD_CANDIDATE``): palavra com maiúscula, minúscula,
   dígito e símbolo (ex.: ``Verao@2024``), sem palavra-chave por perto.
4. **Alta entropia** (``HIGH_ENTROPY_STRING``): sequência longa e aleatória
   com cara de chave, sem prefixo conhecido.

As estratégias 3 e 4 têm mais risco de falso positivo; a política padrão as
envia para ``REVIEW`` (impede o envio automático e pede revisão) em vez de
``BLOCK``.

Nenhuma função registra o texto ou os valores encontrados.
"""
from __future__ import annotations

import math
from collections import Counter
from typing import Iterable, List, Tuple

import regex
from presidio_analyzer import AnalysisExplanation, EntityRecognizer, RecognizerResult

SECRET = "SECRET"
PASSWORD_CANDIDATE = "PASSWORD_CANDIDATE"
HIGH_ENTROPY = "HIGH_ENTROPY_STRING"

_F = regex.IGNORECASE | regex.MULTILINE

# --- 1. palavra-chave + valor --------------------------------------------------

# Palavras-chave fortes: o valor que vem depois quase sempre é a credencial.
_KEYWORDS = regex.compile(
    r"(?<![\w-])(?:senhas?|password|passwd|passphrase|pass|pwd|psw|"
    r"credencia(?:l|is)|credentials?|tokens?|secrets?|segredos?|apikey|api[\s_-]key|keys?|"
    r"chaves?\s+(?:d[aeo]\s+)?(?:acesso|api|seguran[cç]a|secreta)|chave\s+secreta|pin|"
    r"c[oó]digo\s+de\s+(?:acesso|seguran[cç]a)|"
    # identificadores: client_secret, access_token, api-key, db_password
    r"[a-z0-9]+(?:[_-][a-z0-9]+)*[_-](?:secret|token|password|passwd|pwd|key|senha))(?![\w-])",
    _F,
)
# Palavra-chave que aceita valor numérico sem delimitador ("PIN do cartão 4821").
_NUMERIC_KEYWORDS = regex.compile(r"^(?:senhas?|password|pass|pwd|pin|c[oó]digo.*)$", _F)
_DELIM = regex.compile(r"^\s*(?:[:=]|->|=>|é|eh|is|was|fica|ficou)\s*", _F)
_WINDOW_TOKENS = 7
_WINDOW_CHARS = 90
_UNIT_WORDS = {
    "caracteres", "caractere", "chars", "characters", "dígitos", "digitos", "digits",
    "segundos", "seconds", "s", "minutos", "minutes", "min", "horas", "hours", "h",
    "dias", "days", "vezes", "times", "tentativas", "attempts", "%", "anos", "meses",
}
# Valores que só com letras não são senha mesmo após delimitador.
_COMMON_VALUES = {
    "obrigatória", "obrigatoria", "necessária", "necessaria", "forte", "fraca",
    "incorreta", "inválida", "invalida", "válida", "valida", "padrão", "padrao",
    "nova", "antiga", "temporária", "temporaria", "expirada", "segura", "errada",
    "required", "invalid", "valid", "strong", "weak", "none", "null", "true",
    "false", "undefined", "string", "password", "senha", "secret", "token",
}

# --- 2. formatos técnicos ------------------------------------------------------

_SECRET_WORDS = (
    r"pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"credentials?|credenciais|credencial|auth|senha|segredo|chave|key|api"
)
_SECRET_KEY_NAME = rf"[\w.-]*(?:{_SECRET_WORDS})[\w.-]*"
# Nome que TERMINA numa palavra inequivocamente sensível: qualquer valor real
# é tratado como segredo (DB_PASSWORD, client_secret, db.senha, ACCESS_TOKEN,
# api_key, chave_secreta). Nos demais (token_type, auth_mode, chave_api,
# senha_banco), o valor também precisa parecer um segredo.
_TERMINAL_SECRET_NAME = regex.compile(
    r"(?:^|[_.\-])(?:pass(?:word|wd)?|pwd|secret|senha|segredo|token|credentials?|credenciais|credencial|"
    r"(?:api|access|private|secret|client)[_-]?key|apikey|chave[_-]?secreta|secret[_-]?key)$|"
    r"[a-z0-9](?:Password|Secret|Token|ApiKey|Key)$",  # camelCase: dbPassword, apiKey
)
_STRUCTURED: List[Tuple[str, regex.Pattern, int]] = [
    # .env / shell / ini: DB_PASSWORD=valor  |  aws_secret_access_key = valor
    ("env_assignment", regex.compile(rf"(?:^|[\s;:])(?:export\s+|set\s+)?(?P<name>{_SECRET_KEY_NAME})\s*=\s*[\"']?(?P<v>[^\s\"';,]+)", _F), 0),
    # chave: 'valor' (YAML/objeto JS com aspas no valor), ex.: apiKey: 'xyz'
    ("colon_quoted", regex.compile(rf"(?:^|[\s,{{])(?P<name>{_SECRET_KEY_NAME})\s*:\s*[\"'](?P<v>[^\"'\s]+)[\"']", _F), 0),
    # JSON / YAML com aspas: "password": "valor"
    ("json_field", regex.compile(rf"[\"'](?P<name>{_SECRET_KEY_NAME})[\"']\s*:\s*[\"'](?P<v>[^\"']+)[\"']", _F), 0),
    # XML: <password>valor</password>
    ("xml_field", regex.compile(rf"<(?P<tag>{_SECRET_KEY_NAME})>(?P<v>[^<]+)</(?P=tag)>", _F), 0),
    # mysql -pSENHA  /  --password=SENHA / --password SENHA
    ("cli_mysql_p", regex.compile(r"\b(?:mysql|mysqldump|mariadb)\b[^\n]*?\s-p(?P<v>[^\s-][^\s]{2,})", _F), 0),
    ("cli_password_flag", regex.compile(r"(?:^|\s)--?(?:password|passwd|pass|pwd|token|secret)(?:=|\s+)(?P<v>[^\s-][^\s]*)", _F), 0),
    # Windows: net user usuario SENHA [/add]
    ("cli_net_user", regex.compile(r"\bnet\s+user\s+\S+\s+(?P<v>[^\s/*][^\s]{3,})", _F), 0),
    # curl -u usuario:senha  /  --user usuario:senha
    ("cli_user_pass", regex.compile(r"(?:^|\s)(?:-u|--user)\s+[^\s:]+:(?P<v>[^\s]{3,})", _F), 0),
    # parâmetro de URL
    ("url_param", regex.compile(r"[?&](?:password|passwd|pwd|pass|senha|token|access_token|api_?key|apikey|key|secret|sig|signature|client_secret)=(?P<v>[^&\s#]{6,})", _F), 0),
    # cabeçalho Basic
    ("http_basic", regex.compile(r"\bAuthorization\s*:\s*Basic\s+(?P<v>[A-Za-z0-9+/]{8,}={0,2})", _F), 0),
    # prefixos de provedores
    ("gitlab_pat", regex.compile(r"(?-i:\bglpat-[A-Za-z0-9_\-]{20,})"), 1),
    ("huggingface", regex.compile(r"(?-i:\bhf_[A-Za-z0-9]{30,})"), 1),
    ("sendgrid", regex.compile(r"(?-i:\bSG\.[A-Za-z0-9_\-]{16,32}\.[A-Za-z0-9_\-]{20,64})"), 1),
    ("google_oauth", regex.compile(r"(?-i:\bya29\.[A-Za-z0-9_\-]{20,}|\bGOCSPX-[A-Za-z0-9_\-]{20,})"), 1),
    ("azure_client_secret", regex.compile(r"(?-i:(?<![\w~.-])[A-Za-z0-9_~.\-]{3}\dQ~[A-Za-z0-9_~.\-]{31,34}(?![\w~.-]))"), 1),
    ("npm_token", regex.compile(r"(?-i:\bnpm_[A-Za-z0-9]{36}\b)"), 1),
    ("shopify", regex.compile(r"(?-i:\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b)"), 1),
    ("digitalocean", regex.compile(r"(?-i:\bdo[por]_v1_[a-f0-9]{64}\b)"), 1),
    ("atlassian", regex.compile(r"(?-i:\bATATT[A-Za-z0-9_\-=]{30,})"), 1),
    ("telegram_bot", regex.compile(r"(?<!\d)\d{8,10}:AA[A-Za-z0-9_\-]{30,}"), 1),
    ("slack_webhook", regex.compile(r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", _F), 1),
    ("discord_webhook", regex.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+", _F), 1),
    ("pgp_private", regex.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----"), 1),
    ("putty_key", regex.compile(r"PuTTY-User-Key-File-\d"), 1),
    ("mailgun", regex.compile(r"(?-i:\bkey-[0-9a-z]{32}\b)"), 1),
    ("twilio_api_key", regex.compile(r"(?-i:\bSK[0-9a-fA-F]{32}\b)"), 1),
    ("datadog_like_env", regex.compile(r"(?-i:\b(?:DD|DATADOG)_(?:API|APP)_KEY\s*[=:]\s*[\"']?(?P<v>[0-9a-f]{32,40}))"), 0),
]

# --- 3/4. formas sem palavra-chave ---------------------------------------------

_PW_SYMBOLS = set("!@#$%&*?+=~^")
_TOKEN = regex.compile(r"[^\s]+")
_STRIP = "\"'`“”‘’()[]{}<>,;.:!?"
_PLACEHOLDER = regex.compile(
    r"^(?:\*+|x+|\.{3,}|#+|•+|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|%[A-Za-z_]+%|\$[A-Z_][A-Z0-9_]*|"
    r"changeme|change_me|(?:your|sua|seu|my|minha|meu)[_-][\w-]*|example|exemplo|placeholder|redacted|\[[A-Z_]+_\d{3,}\])$",
    regex.IGNORECASE,
)
_CODE_LIKE = regex.compile(
    r"[()\[\]{}\\]|^(?:os|process|env|self|this|config|settings|req|request|res|response)\.|getpass|environ|\.get\("
    r"|^[A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*){2,}"  # acesso encadeado: req.headers.authorization
)
_EMAIL = regex.compile(r"^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$")
_URLISH = regex.compile(r"://|^www\.|^/|/.*/", regex.IGNORECASE)
_UUID = regex.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", regex.IGNORECASE)
_HEX = regex.compile(r"^(?:0x)?[0-9a-f]+$", regex.IGNORECASE)
_DATEISH = regex.compile(r"^\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}(?:t[\d:.]+z?)?$", regex.IGNORECASE)
_NUM_UNIT = regex.compile(r"^\d+(?:[.,]\d+)?[a-zA-Z%]{1,3}$")
_WORDLIKE_SEG = regex.compile(r"^(?:[A-Z]?[a-z]{2,})+$|^[A-Z]{2,5}$|^\d{1,4}$|^v\d+$")
_FILE_EXT = regex.compile(r"\.(?:[a-z]{2,4}\d?)$", regex.IGNORECASE)


def _classes(tok: str) -> Tuple[bool, bool, bool, bool]:
    core = tok.rstrip("=")  # padding de base64 não conta como símbolo
    return (
        any(c.islower() for c in core),
        any(c.isupper() for c in core),
        any(c.isdigit() for c in core),
        any(c in _PW_SYMBOLS for c in core),
    )


def _entropy(tok: str) -> float:
    n = len(tok)
    return -sum((c / n) * math.log2(c / n) for c in Counter(tok).values())


def _excluded(tok: str) -> bool:
    return bool(
        _PLACEHOLDER.match(tok)
        or _CODE_LIKE.search(tok)
        or _EMAIL.match(tok)
        or _URLISH.search(tok)
        or _DATEISH.match(tok)
        or len(set(tok)) <= 2
    )


def _strip_span(text: str, start: int, end: int) -> Tuple[int, int]:
    while start < end and text[start] in _STRIP:
        start += 1
    while end > start and text[end - 1] in _STRIP:
        end -= 1
    return start, end


_VOWELS = set("aeiouáéíóúâêôãõày")


def looks_random(tok: str) -> bool:
    """Sequência de letras que não parece palavra (ex.: ``xkqzvbnmwplr``).

    Português e inglês alternam vogais e consoantes: menos de 25% de vogais,
    5+ consoantes seguidas ou sequência alfabética longa são raros em palavras
    reais. Medido no vocabulário do modelo pt_core_news_sm (25.833 palavras com
    10+ letras): ver docs/TESTING.md. Só é usada com palavra-chave por perto.
    """
    core = tok.replace("-", "").replace("_", "")
    if len(core) < 10 or not core.isalpha() or _excluded(tok):
        return False
    low = core.lower()
    vowels = sum(c in _VOWELS for c in low)
    run = best = 0
    for c in low:
        run = 0 if c in _VOWELS else run + 1
        best = max(best, run)
    alphabetic_seq = sum(1 for a, b in zip(low, low[1:]) if ord(b) - ord(a) == 1) >= 5  # abcdefgh...
    return vowels / len(low) < 0.25 or best >= 5 or alphabetic_seq


def looks_like_password(tok: str) -> bool:
    """Valor "forte" o bastante para ser senha quando há palavra-chave perto."""
    if len(tok) < 6 or _excluded(tok) or _NUM_UNIT.match(tok):
        return False
    low, up, dig, sym = _classes(tok)
    letters = low or up
    return (letters and dig) or (letters and sym) or (dig and sym)


def is_standalone_password(tok: str) -> bool:
    """Senha solta: 8-64 caracteres com maiúscula, minúscula, dígito e símbolo."""
    if "/" in tok and not _URLISH.search(tok):  # "admin/Admin@123"
        return any(is_standalone_password(p) for p in tok.split("/") if p)
    if not 8 <= len(tok) <= 64 or _excluded(tok):
        return False
    return all(_classes(tok))


def is_high_entropy(tok: str) -> bool:
    """Sequência aleatória com cara de chave (>= 20 chars, mista, alta entropia)."""
    if not 20 <= len(tok) <= 256:
        return False
    if _PLACEHOLDER.match(tok) or _CODE_LIKE.search(tok) or _EMAIL.match(tok) or _DATEISH.match(tok):
        return False
    if _UUID.match(tok) or _HEX.match(tok) or _FILE_EXT.search(tok) or "://" in tok or tok.lower().startswith("www."):
        return False
    if not regex.fullmatch(r"[A-Za-z0-9+/=_\-.~]+", tok):
        return False
    low, up, dig, _ = _classes(tok)
    if not (low and dig):
        return False
    if not up:
        # só minúsculas e dígitos (tokens base36, PATs): exige mistura real
        letters = sum(c.isalpha() for c in tok)
        digits = sum(c.isdigit() for c in tok)
        if digits < 4 or letters < 6 or not (0.15 <= digits / len(tok) <= 0.75):
            return False
    segs = [s for s in regex.split(r"[_.\-/]", tok) if s]
    if len(segs) >= 2 and sum(bool(_WORDLIKE_SEG.match(s)) for s in segs) * 2 >= len(segs):
        return False  # MyReport_2024_Final_v2
    if len(segs) == 1 and regex.fullmatch(r"(?:[A-Z][a-z]+\d*)+", tok):
        return False  # CamelCaseComNumero
    return _entropy(tok) >= (4.0 if len(tok) >= 24 else 3.7)


# Hex longo solto (32+): chave de API de vários provedores (Azure, Datadog,
# Mailchimp...) ou hash/commit. Sem palavra de hash por perto, trata como chave.
_HASH_CONTEXT = regex.compile(
    r"(?:commit|sha-?\d*|hash|md5|checksum|digest|etag|fingerprint|impress[aã]o\s+digital|"
    r"\bid\b|uuid|guid|request|trace|build|vers[aã]o|version|git|blob|tree|merge|revis[aã]o|rev)\W*$",
    _F,
)


def is_bare_hex_key(text: str, s: int, e: int) -> bool:
    tok = text[s:e]
    if not 32 <= len(tok) <= 128 or not regex.fullmatch(r"[0-9a-fA-F]+", tok):
        return False
    if tok.isdigit() or not any(c.isdigit() for c in tok) or len(set(tok.lower())) < 8:
        return False
    if _HASH_CONTEXT.search(text[max(0, s - 40):s]):
        return False
    return True


def is_suspicious_token(tok: str) -> bool:
    """Critério mais rígido para mensagens que já têm dado pessoal (mixed_content_strict):
    16+ caracteres sem espaço, letras e dígitos misturados, sem cara de código de
    pedido/arquivo/URL. Na mensagem mista, preferir reter a vazar uma chave."""
    if not 16 <= len(tok) <= 256 or _excluded(tok) or _FILE_EXT.search(tok) or _UUID.match(tok):
        return False
    if not regex.fullmatch(r"[A-Za-z0-9+/=_\-.~]+", tok):
        return False
    letters = sum(c.isalpha() for c in tok)
    digits = sum(c.isdigit() for c in tok)
    if letters < 4 or digits < 3:
        return False
    segs = [x for x in regex.split(r"[_.\-/]", tok) if x]
    if len(segs) >= 2 and sum(bool(_WORDLIKE_SEG.match(x)) or x.isdigit() for x in segs) * 2 >= len(segs):
        return False  # PED-2024-00123, relatorio_2024_v2
    return _entropy(tok) >= 3.3


class SecretHeuristicRecognizer(EntityRecognizer):
    ENTITIES = [SECRET, PASSWORD_CANDIDATE, HIGH_ENTROPY]

    def __init__(self, supported_language: str = "pt") -> None:
        super().__init__(
            supported_entities=self.ENTITIES,
            name="SecretHeuristicRecognizer",
            supported_language=supported_language,
            version="0.2.0",
        )

    def load(self) -> None:  # nada a carregar
        pass

    # ------------------------------------------------------------------ helpers
    def _result(self, entity: str, start: int, end: int, score: float, rule: str) -> RecognizerResult:
        expl = AnalysisExplanation(recognizer=self.name, original_score=score, pattern_name=rule)
        return RecognizerResult(
            entity, start, end, score, analysis_explanation=expl,
            recognition_metadata={RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                                  RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id},
        )

    def _value_ok_after_delim(self, text: str, start: int, end: int, quoted: bool) -> bool:
        tok = text[start:end]
        raw_l = start - 1 if start > 0 else start
        if _PLACEHOLDER.match(text[raw_l:end + 1]):  # <sua-senha-aqui>
            return False
        if len(tok) < 4 or _excluded(tok) or tok.casefold() in _COMMON_VALUES:
            return False
        if looks_like_password(tok) or looks_random(tok):
            return True
        if tok.isdigit():
            return True
        if quoted and tok.isalpha():
            return True
        # Só letras: aceito se o valor encerra a oração ("senha: girassol").
        rest = text[end:end + 2]
        return tok.isalpha() and (rest == "" or rest[0] in ".,;\n" or rest.strip() == "")

    # --------------------------------------------------------------- strategies
    def _keyword_values(self, text: str) -> Iterable[RecognizerResult]:
        for kw in _KEYWORDS.finditer(text):
            kw_text = kw.group(0)
            after = text[kw.end(): kw.end() + _WINDOW_CHARS]
            d = _DELIM.match(after)
            # (a) delimitador logo após a palavra-chave: "senha: X", "senha é X"
            if d:
                m = _TOKEN.search(text, kw.end() + d.end())
                if m and m.start() - (kw.end() + d.end()) <= 1:
                    raw_s, raw_e = m.span()
                    quoted = text[raw_s] in "\"'`“‘"
                    s, e = _strip_span(text, raw_s, raw_e)
                    if s < e and self._value_ok_after_delim(text, s, e, quoted):
                        yield self._result(SECRET, s, e, 0.85, "keyword_delimiter")
                        continue
            # (b) valor forte em janela curta: "senha do servidor é X", "pass X"
            window_end = min(len(text), kw.end() + _WINDOW_CHARS)
            nl = text.find("\n", kw.end(), window_end)
            if nl != -1 and text[kw.end():nl].strip():  # não atravessa linha
                window_end = nl
            toks = list(_TOKEN.finditer(text, kw.end(), window_end))[:_WINDOW_TOKENS]
            for i, m in enumerate(toks):
                ms, me = m.span()
                while ms < me and text[ms] in "=:>-":  # "=valor", ":valor", "->valor"
                    ms += 1
                if _PLACEHOLDER.match(text[ms:me].rstrip(".,;")):
                    continue  # <preencher>, ${VAR}, ****
                s, e = _strip_span(text, ms, me)
                if s >= e:
                    continue
                tok = text[s:e]
                quoted = text[m.start()] in "\"'`“‘"
                if looks_like_password(tok) or looks_random(tok) or (
                    quoted and tok.isalpha() and len(tok) >= 4 and tok.casefold() not in _COMMON_VALUES
                ):
                    yield self._result(SECRET, s, e, 0.8, "keyword_window")
                    break
                numeric = tok.isdigit() or bool(regex.fullmatch(r"\d{2,}(?:[-.\s]\d{2,})+", tok) and not _DATEISH.match(tok))
                digits_only = regex.sub(r"\D", "", tok)
                if (
                    numeric and (
                        (4 <= len(tok) <= 14 and _NUMERIC_KEYWORDS.match(kw_text))
                        # token/chave/credencial + 6 ou mais dígitos: código OTP, chave numérica
                        or (6 <= len(digits_only) <= 64 and len(digits_only) != 44
                            and not _NUMERIC_KEYWORDS.match(kw_text))  # 44 = chave de acesso de NF-e (pública)
                    )
                    and not (tok.isdigit() and len(tok) == 4 and 1900 <= int(tok) <= 2099)
                ):
                    nxt = toks[i + 1].group(0).strip(_STRIP).casefold() if i + 1 < len(toks) else ""
                    if nxt not in _UNIT_WORDS:
                        yield self._result(SECRET, s, e, 0.75, "keyword_numeric")
                        break
            # (c) valor antes: "Mudar123 é a minha senha"
            before = text[max(0, kw.start() - 40): kw.start()]
            b = regex.search(r"(?P<v>[^\s]+)\s+(?:é|eh|is)\s+(?:a\s+|o\s+|my\s+|the\s+)?(?:minha\s+|meu\s+|sua\s+|seu\s+|nova\s+)?$", before, _F)
            if b:
                off = kw.start() - len(before)
                s, e = _strip_span(text, off + b.start("v"), off + b.end("v"))
                if s < e and looks_like_password(text[s:e]):
                    yield self._result(SECRET, s, e, 0.8, "keyword_before")

    @staticmethod
    def _secretish(val: str) -> bool:
        return (
            looks_like_password(val) or looks_random(val) or is_high_entropy(val)
            or (val.isdigit() and len(val) >= 6)
        )

    def _structured(self, text: str) -> Iterable[RecognizerResult]:
        for rule, pattern, whole in _STRUCTURED:
            for m in pattern.finditer(text):
                if whole:
                    yield self._result(SECRET, m.start(), m.end(), 0.9, rule)
                    continue
                raw = m.group("v")
                s, e = _strip_span(text, *m.span("v"))
                val = text[s:e]
                if len(val) < 3 or _PLACEHOLDER.match(raw) or _PLACEHOLDER.match(val) or _CODE_LIKE.search(raw) or len(set(val)) <= 2:
                    continue
                if val.casefold() in _COMMON_VALUES or _URLISH.search(val):
                    continue
                name = m.groupdict().get("name")
                if name and not _TERMINAL_SECRET_NAME.search(name) and not self._secretish(val):
                    continue  # token_type=bearer, auth_mode=oauth, chave_primaria=id_cliente
                # 0.85: abaixo dos reconhecedores de provedor (>= 0.9), que são
                # mais específicos e devem prevalecer no mesmo trecho.
                yield self._result(SECRET, s, e, 0.85, rule)

    def _standalone(self, text: str) -> Iterable[RecognizerResult]:
        for m in _TOKEN.finditer(text):
            s, e = _strip_span(text, *m.span())
            if s >= e:
                continue
            if is_bare_hex_key(text, s, e):
                yield self._result(HIGH_ENTROPY, s, e, 0.65, "hex_key")
                continue
            spans = [(s, e)]
            # "chave_api=q8zr3..." / "key:valor" grudados: avalia também cada parte
            if not _URLISH.search(text[s:e]) and regex.search(r"[=:]", text[s:e]):
                spans += [(s + p.start(), s + p.end()) for p in regex.finditer(r"[^=:]+", text[s:e])]
            yield from self._standalone_spans(text, spans)

    def _standalone_spans(self, text: str, spans) -> Iterable[RecognizerResult]:
        for s, e in spans:
            s, e = _strip_span(text, s, e)
            if s >= e:
                continue
            tok = text[s:e]
            if is_high_entropy(tok):
                yield self._result(HIGH_ENTROPY, s, e, 0.65, "high_entropy")
            elif is_standalone_password(tok):
                yield self._result(PASSWORD_CANDIDATE, s, e, 0.6, "password_shape")
            else:
                continue
            return  # um achado por token basta

    def analyze(self, text: str, entities: List[str], nlp_artifacts=None) -> List[RecognizerResult]:
        results: List[RecognizerResult] = []
        if SECRET in entities:
            results.extend(self._keyword_values(text))
            results.extend(self._structured(text))
        if PASSWORD_CANDIDATE in entities or HIGH_ENTROPY in entities:
            results.extend(r for r in self._standalone(text) if r.entity_type in entities)
        return results
