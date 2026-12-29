"""Peças comuns da inspeção de documentos.

Cada formato (texto, OOXML, PDF, ODF) extrai o conteúdo em *segmentos*: um
trecho de texto e uma referência a onde ele mora no arquivo (um parágrafo do
Word, uma célula, a página de um PDF...). A detecção roda sobre os segmentos
agrupados em blocos de tamanho limitado; o resultado volta como posições
dentro de cada segmento. A sanitização devolve ao formato a lista de trocas
(início, fim, token) por segmento, e o formato grava o arquivo novo.

Nada aqui registra conteúdo em log.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ..policy_engine import Reason

CHUNK_CHARS = 4_000  # o realce por contexto do Presidio é quadrático no tamanho do bloco
NER_TYPES = {"PERSON", "LOCATION"}


class DocumentError(Exception):
    """Arquivo que não pode ser inspecionado (motivo vira a decisão)."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class Unsanitizable(Exception):
    """Uma troca não pôde ser aplicada com segurança: o arquivo é bloqueado."""


class ScanTimeout(Exception):
    pass


@dataclass
class Segment:
    text: str
    # Onde o texto mora. None = o formato não sabe trocar esse trecho (se houver
    # detecção nele, a sanitização falha e o arquivo é bloqueado).
    ref: Any
    # Contexto só para a detecção (ex.: "CPF: " vindo do cabeçalho da coluna).
    prefix: str = ""
    # Nomes/lugares (NER) só em conteúdo; em metadados e marcações gera ruído.
    ner: bool = True


@dataclass
class Embedded:
    name: str
    data: bytes


@dataclass
class Extraction:
    kind: str                                              # text, docx, xlsx, pptx, odf, pdf...
    segments: List[Segment] = field(default_factory=list)
    images: List[Embedded] = field(default_factory=list)   # OCR
    nested: List[Embedded] = field(default_factory=list)   # arquivos dentro do arquivo
    unverifiable: List[str] = field(default_factory=list)  # partes que não podem ser lidas
    state: Any = None                                      # dados do formato para a sanitização

    def add(self, text: Optional[str], ref: Any, prefix: str = "", ner: bool = True) -> None:
        if text and text.strip():
            self.segments.append(Segment(text, ref, prefix, ner))


@dataclass(frozen=True)
class Hit:
    segment: int
    start: int
    end: int
    entity_type: str
    score: float


class Deadline:
    def __init__(self, seconds: float) -> None:
        self.end = time.monotonic() + seconds

    def left(self) -> float:
        return self.end - time.monotonic()

    def check(self) -> None:
        if time.monotonic() > self.end:
            raise ScanTimeout()


@dataclass
class _Piece:
    segment: int
    seg_start: int       # posição do pedaço dentro do segmento
    chunk_start: int     # posição do conteúdo (depois do prefixo) dentro do bloco
    length: int


def _split(text: str, limit: int) -> List[Tuple[int, str]]:
    """Divide em pedaços de até `limit` caracteres, de preferência em quebras de linha."""
    if len(text) <= limit:
        return [(0, text)]
    out, pos = [], 0
    while pos < len(text):
        end = min(pos + limit, len(text))
        if end < len(text):
            cut = text.rfind("\n", pos + limit // 2, end)
            if cut == -1:
                cut = text.rfind(" ", pos + limit // 2, end)
            if cut != -1:
                end = cut + 1
        out.append((pos, text[pos:end]))
        pos = end
    return out


def chunks(segments: List[Segment], limit: int = 0):
    """Gera (texto_do_bloco, pedaços) agrupando segmentos em blocos de até `limit`."""
    limit = limit or CHUNK_CHARS
    buf: List[str] = []
    pieces: List[_Piece] = []
    size = 0
    for idx, seg in enumerate(segments):
        for k, (off, part) in enumerate(_split(seg.text, limit)):
            prefix = seg.prefix if k == 0 else ""
            need = len(prefix) + len(part) + 1
            if buf and size + need > limit:
                yield "".join(buf), pieces
                buf, pieces, size = [], [], 0
            buf.append(prefix)
            size += len(prefix)
            pieces.append(_Piece(idx, off, size, len(part)))
            buf.append(part)
            buf.append("\n")
            size += len(part) + 1
    if buf:
        yield "".join(buf), pieces


def detect(scanner, segments: List[Segment], deadline: Deadline, batch: int = 8, mode: str = "document") -> List[Hit]:
    """Roda o detector do TextScanner sobre todos os segmentos (blocos em lote)."""
    hits: List[Hit] = []
    pending: List[Tuple[str, list]] = []

    def flush():
        deadline.check()
        results = scanner.detect_many([t for t, _ in pending], mode)
        for (text, pieces), dets in zip(pending, results):
            for d in dets:
                for p in pieces:
                    a, b = p.chunk_start, p.chunk_start + p.length
                    if d.start < b and d.end > a:  # sobrepõe o conteúdo do pedaço
                        s = max(d.start, a) - a + p.seg_start
                        e = min(d.end, b) - a + p.seg_start
                        if e > s and _keep(segments[p.segment], s, e, d.entity_type):
                            hits.append(Hit(p.segment, s, e, d.entity_type, d.score))
                        break
        pending.clear()

    for item in chunks(segments):
        pending.append(item)
        if len(pending) >= batch:
            flush()
    if pending:
        flush()
    return hits


def _keep(seg: Segment, s: int, e: int, entity_type: str) -> bool:
    """Em documentos, nome/lugar só conta em conteúdo e com duas palavras ou mais
    ("João Pereira"): palavras soltas em células e títulos geram falso positivo."""
    if entity_type not in NER_TYPES:
        return True
    if not seg.ner:
        return False
    return len(seg.text[s:e].split()) >= 2


class TokenMap:
    """Mesmo valor → mesmo token em todo o arquivo (inclusive arquivos internos).
    Não guarda o valor original: a chave é normalizada e descartada no fim."""

    def __init__(self, scanner) -> None:
        self.scanner = scanner
        self._table: Dict[Tuple[str, str], str] = {}
        self._count: Dict[str, int] = {}

    def token(self, entity_type: str, value: str) -> str:
        key = (entity_type, self.scanner.norm_key(entity_type, value))
        tok = self._table.get(key)
        if tok is None:
            label = self.scanner.token_label(entity_type)
            self._count[label] = self._count.get(label, 0) + 1
            tok = f"[{label}_{self._count[label]:03d}]"
            self._table[key] = tok
        return tok

    @property
    def replaced(self) -> int:
        return len(self._table)


def merge_spans(spans: List[Tuple[int, int, str]]) -> List[Tuple[int, int, str]]:
    """Ordena e remove sobreposições (o mesmo trecho pode vir de duas leituras)."""
    out: List[Tuple[int, int, str]] = []
    for s, e, t in sorted(spans, key=lambda x: (x[0], -(x[1] - x[0]))):
        if out and s < out[-1][1]:
            ps, pe, pt = out[-1]
            if e > pe:
                out[-1] = (ps, e, pt)
            continue
        out.append((s, e, t))
    return out


def apply_spans(text: str, spans: List[Tuple[int, int, str]]) -> str:
    out, pos = [], 0
    for s, e, tok in merge_spans(spans):
        out.append(text[pos:s])
        out.append(tok)
        pos = e
    out.append(text[pos:])
    return "".join(out)


def apply_spans_to_nodes(texts: List[str], spans: List[Tuple[int, int, str]]) -> List[str]:
    """Trocas sobre o texto concatenado de vários nós (runs do Word, por exemplo).
    O token fica no nó onde o trecho começa; o resto do trecho sai dos nós seguintes."""
    bounds, pos = [], 0
    for t in texts:
        bounds.append((pos, pos + len(t)))
        pos += len(t)
    out = []
    spans = merge_spans(spans)
    for (a, b), t in zip(bounds, texts):
        pieces, cur = [], a
        for s, e, tok in spans:
            if e <= a or s >= b:
                continue
            if s >= a:  # começa neste nó
                pieces.append(t[cur - a:s - a])
                pieces.append(tok)
            cur = max(cur, min(e, b))
        pieces.append(t[cur - a:])
        out.append("".join(pieces))
    return out


def binary_strings(data: bytes, limit: int = 2_000_000) -> str:
    """Texto legível dentro de um binário (EMF/WMF): trechos UTF-16LE e ASCII."""
    import re

    data = data[:limit]
    found = []
    for m in re.finditer(rb"(?:[\x20-\x7e\xa0-\xff]\x00){4,}", data):
        found.append(m.group().decode("utf-16-le", "ignore"))
    for m in re.finditer(rb"[\x20-\x7e]{6,}", data):
        found.append(m.group().decode("ascii", "ignore"))
    return "\n".join(found)
