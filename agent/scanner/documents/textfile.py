"""Arquivos de texto: txt, csv, tsv, md, json, xml, html, log, código, .env, rtf...

A codificação é detectada (BOM, UTF-8, Windows-1252) e mantida na cópia
sanitizada; as quebras de linha não mudam. CSV/TSV são lidos célula a célula
com o nome da coluna como contexto ("cpf: 52998224725", "senha: ...").
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from ..policy_engine import Reason
from .base import DocumentError, Extraction, apply_spans

_BOMS = (
    (b"\xef\xbb\xbf", "utf-8-sig"),
    (b"\xff\xfe", "utf-16-le"),
    (b"\xfe\xff", "utf-16-be"),
)
DELIMITERS = (";", ",", "\t", "|")
MAX_HEADER = 40


def decode(data: bytes) -> Optional[Tuple[str, str, bytes]]:
    """(texto, codificação, bom) ou None se não parecer texto."""
    for mark, enc in _BOMS:
        if data.startswith(mark):
            try:
                return data[len(mark):].decode(enc.replace("-sig", "")), enc, mark
            except UnicodeDecodeError:
                return None
    if b"\x00" in data[:65536]:
        return None
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:  # pragma: no cover - latin-1 sempre decodifica
        return None
    sample = text[:65536]
    if sample:
        ctrl = sum(1 for ch in sample if ord(ch) < 32 and ch not in "\t\n\r\f\v\x1b")
        if ctrl / len(sample) > 0.02:
            return None
    return text, enc, b""


def looks_like_text(data: bytes) -> bool:
    return decode(data) is not None


def _fields(text: str, delim: str):
    """Linhas de campos com posição: [[(início, fim), ...], ...]. Aspas respeitadas."""
    rows, row = [], []
    i, n = 0, len(text)
    start, quoted = 0, False
    while i <= n:
        ch = text[i] if i < n else "\n"
        if quoted:
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                quoted = False
            i += 1
            continue
        if ch == '"' and i == start:
            quoted = True
            i += 1
            continue
        if ch == delim or ch in "\r\n" or i == n:
            s, e = start, i
            if e - s >= 2 and text[s] == '"' and text[e - 1] == '"':
                s, e = s + 1, e - 1
            row.append((s, e))
            if ch != delim:
                if any(text[a:b].strip() for a, b in row):
                    rows.append(row)
                row = []
                if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                    i += 1
            start = i + 1
        i += 1
    return rows


def delimiter(text: str, hint: str = "") -> Optional[str]:
    """Separador de CSV/TSV, se o texto tiver cara de tabela."""
    lines = [l for l in text[:20000].splitlines() if l.strip()][:20]
    if len(lines) < 2:
        return None
    if hint in (".tsv", ".tab"):
        return "\t"
    for d in DELIMITERS:
        counts = [len(_fields(l, d)[0]) - 1 if _fields(l, d) else 0 for l in lines]
        if counts[0] >= 1 and sum(1 for c in counts if c == counts[0]) >= max(2, int(len(lines) * 0.8)):
            return d
    return None


def extract(data: bytes, hint: str = "") -> Extraction:
    dec = decode(data)
    if dec is None:
        raise DocumentError(Reason.UNSUPPORTED_FORMAT)
    text, enc, bom = dec
    if text.lstrip().startswith("{\\rtf"):
        ex = Extraction("rtf", state=(text, enc, bom))
        ex.add(text, ("text", 0))
        return ex
    delim = None if hint in (".json", ".xml", ".html", ".md", ".py", ".js", ".sql") else delimiter(text, hint)
    if not delim:
        ex = Extraction("text", state=(text, enc, bom))
        ex.add(text, ("text", 0))
        return ex
    ex = Extraction("csv", state=(text, enc, bom))
    rows = _fields(text, delim)
    header = [" ".join(text[s:e].split())[:MAX_HEADER] for s, e in rows[0]] if rows else []
    for r, row in enumerate(rows):
        for c, (s, e) in enumerate(row):
            prefix = f"{header[c]}: " if r > 0 and c < len(header) and header[c] else ""
            ex.add(text[s:e], ("text", s), prefix)
    return ex


def sanitize(data: bytes, ex: Extraction, repl: Dict[int, List[Tuple[int, int, str]]]) -> bytes:
    text, enc, bom = ex.state
    spans = []
    for idx, lst in repl.items():
        base = ex.segments[idx].ref[1]
        spans += [(base + s, base + e, tok) for s, e, tok in lst]
    new = apply_spans(text, spans)
    return bom + new.encode(enc.replace("-sig", ""), errors="strict")
