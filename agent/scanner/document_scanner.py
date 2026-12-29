"""Inspeção de arquivos: texto, Office (docx/xlsx/pptx), PDF, OpenDocument e imagens.

Decisão por arquivo:
- nada encontrado → ALLOW (o arquivo segue como está);
- só dados pessoais → SANITIZE: cópia no mesmo formato com tokens ([CPF_001]);
  PDF vira "PDF tarjado" (páginas em imagem com tarjas pretas);
- segredo, dado crítico, conteúdo que não pode ser verificado, formato não
  suportado, arquivo protegido por senha → BLOCK ou REVIEW conforme a política.

A cópia sanitizada é verificada de novo antes de ser devolvida; se algo
sobrar, o arquivo é bloqueado. Conteúdo, nomes de arquivo internos e valores
nunca vão para log ou evento: só tipos, contagens e o formato do arquivo.
"""
from __future__ import annotations

import hashlib
import io
import logging
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import regex

from .documents import base, odf, ooxml, pdf, textfile
from .documents.base import Deadline, DocumentError, Embedded, Extraction, Hit, ScanTimeout, TokenMap, Unsanitizable
from .image_scanner import ImageScanner, OcrError, sniff as sniff_image
from .policy_engine import Decision, Detection, Reason, Severity
from .text_scanner import EntitySummary, ScanResult, TextScanner

log = logging.getLogger("ai_dlp.document")

MAX_DEPTH = 2
MAX_NESTED = 20
MIN_IMAGE_SIDE = 48
_TOKEN_RE = regex.compile(r"\[[A-Z][A-Z0-9_]*_\d{3,}\]")

SUPPORTED_KINDS = ("text", "csv", "rtf", "docx", "xlsx", "pptx", "pdf", "odf")
MIME = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "pdf": "application/pdf",
    "text": "text/plain",
    "csv": "text/csv",
    "rtf": "application/rtf",
}


def sniff(data: bytes) -> str:
    """Formato pelos bytes, nunca pelo nome."""
    head = data[:1024]
    if b"%PDF-" in head:
        return "pdf"
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                return ooxml.detect_kind(zf) or odf.detect_kind(zf) or "zip"
        except (zipfile.BadZipFile, OSError):
            return "zip"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"  # .doc/.xls/.ppt antigos ou Office protegido por senha
    img = sniff_image(data)
    if img:
        return "image"
    if data[:6] in (b"GIF87a", b"GIF89a") or data[:4] in (b"II*\x00", b"MM\x00*"):
        return "raster"
    if textfile.looks_like_text(data):
        return "text"
    return "binary"


@dataclass
class FileScanResult:
    result: ScanResult
    kind: str
    output: Optional[bytes] = None
    output_mime: Optional[str] = None
    replaced: int = 0

    def response_dict(self) -> dict:
        d = self.result.response_dict()
        d.pop("sanitized_text", None)
        d["file_kind"] = self.kind
        d["output_size"] = len(self.output) if self.output else 0
        if self.output:
            d["output_mime"] = self.output_mime
            d["replaced"] = self.replaced
        return d


@dataclass
class _Node:
    kind: str
    data: bytes
    ex: Extraction
    hits: List[Hit]
    children: List[Tuple[Embedded, "_Node"]] = field(default_factory=list)


@dataclass
class _Ctx:
    deadline: Deadline
    rules: object
    images_left: int
    nested_left: int = MAX_NESTED
    extra: List[Tuple[Decision, Reason, Severity]] = field(default_factory=list)
    image_entities: List[EntitySummary] = field(default_factory=list)
    seen_images: set = field(default_factory=set)
    chars: int = 0
    hint: str = ""


class DocumentScanner:
    def __init__(self, text_scanner: TextScanner, image_scanner: ImageScanner, *, max_bytes: int,
                 timeout_s: float) -> None:
        self.text_scanner = text_scanner
        self.image_scanner = image_scanner
        self.max_bytes = max_bytes
        self.timeout_s = timeout_s

    # ------------------------------------------------------------------ scan
    def scan(self, data: bytes, name: str = "") -> FileScanResult:
        """`name` serve só de dica de formato (.csv, .tsv); nunca é registrado."""
        t0 = time.perf_counter()
        pol = self.text_scanner.policy
        rules = pol.documents
        kind = "file"

        def result(decision, reason, severity, entities=None, status="SUCCESS", output=None, replaced=0):
            res = ScanResult(scan_id=str(uuid.uuid4()), content_type=kind, decision=decision, reason=reason,
                             severity=severity, entities=entities or [], policy_id=pol.policy_id,
                             policy_version=pol.version, duration_ms=(time.perf_counter() - t0) * 1000, result=status)
            return FileScanResult(res, kind, output, MIME.get(kind) if output else None, replaced)

        if not data:
            return result(rules.unsupported_action, Reason.FILE_UNREADABLE, Severity.LOW)
        if len(data) > self.max_bytes:
            return result(rules.unsupported_action, Reason.FILE_TOO_LARGE, Severity.LOW)
        kind = sniff(data)
        if kind in ("image", "raster"):
            img = self.image_scanner.scan(data if kind == "image" else _to_png(data) or b"")
            kind = "image"
            img.content_type = "image"
            img.duration_ms = (time.perf_counter() - t0) * 1000
            return FileScanResult(img, "image")
        if kind not in SUPPORTED_KINDS:
            return result(rules.unsupported_action, Reason.UNSUPPORTED_FORMAT, Severity.LOW)

        ctx = _Ctx(Deadline(self.timeout_s), rules, rules.max_embedded_images)
        ctx.hint = _ext(name)
        try:
            root = self._inspect(data, kind, 0, ctx)
            kind = root.ex.kind
            decision, reason, severity, entities, san_types = self._decide(root, ctx)
            if decision != Decision.SANITIZE:
                return result(decision, reason, severity, entities)
            if kind == "odf" or self._has_kind(root, "odf"):
                return result(Decision.BLOCK, Reason.SANITIZATION_UNSUPPORTED, max(severity, Severity.MEDIUM, key=_rank), entities)
            tokens = TokenMap(self.text_scanner)
            try:
                out = self._sanitize(root, san_types, tokens, ctx)
                values = self._values(root)
                if kind != "pdf" and pol.verify_sanitized_output and not self._verify(out, kind, 0, ctx, values):
                    raise Unsanitizable()
            except Unsanitizable:
                return result(Decision.BLOCK, Reason.SANITIZATION_UNVERIFIED, max(severity, Severity.MEDIUM, key=_rank), entities)
            return result(Decision.SANITIZE, reason, severity, entities, output=out, replaced=tokens.replaced)
        except DocumentError as exc:
            return result(self._action_for_error(exc.reason, rules), exc.reason, Severity.LOW)
        except ScanTimeout:
            return result(rules.timeout_action, Reason.FILE_SCAN_TIMEOUT, Severity.LOW)
        except Exception as exc:  # noqa: BLE001 - falha segura, sem conteúdo no log
            log.error("file scan failed: %s", type(exc).__name__)
            return result(pol.error_decision(), Reason.SCANNER_ERROR, Severity.MEDIUM, status="ERROR")

    # ------------------------------------------------------------- inspeção
    @staticmethod
    def _action_for_error(reason: Reason, rules) -> Decision:
        if reason == Reason.FILE_ENCRYPTED:
            return rules.encrypted_action
        if reason == Reason.CONTENT_TOO_LARGE:
            return rules.timeout_action
        return rules.unsupported_action

    def _extract(self, data: bytes, kind: str, ctx: _Ctx) -> Extraction:
        if kind in ("text", "csv", "rtf"):
            return textfile.extract(data, ctx.hint)
        if kind in ("docx", "xlsx", "pptx"):
            return ooxml.extract(data)
        if kind == "odf":
            return odf.extract(data)
        if kind == "pdf":
            return pdf.extract(data, max_pages=ctx.rules.max_pdf_pages, max_ocr_pages=ctx.rules.max_ocr_pages,
                               ocr=self._ocr_words if self.image_scanner.available() else None, deadline=ctx.deadline)
        raise DocumentError(Reason.UNSUPPORTED_FORMAT)

    def _inspect(self, data: bytes, kind: str, depth: int, ctx: _Ctx) -> _Node:
        ex = self._extract(data, kind, ctx)
        ctx.chars += sum(len(s.text) for s in ex.segments)
        if ctx.chars > ctx.rules.max_text_chars:
            raise DocumentError(Reason.CONTENT_TOO_LARGE)
        hits = base.detect(self.text_scanner, ex.segments, ctx.deadline)
        node = _Node(ex.kind, data, ex, hits)
        for _ in ex.unverifiable:
            ctx.extra.append((ctx.rules.unverifiable_action, Reason.FILE_CONTENT_UNVERIFIED, Severity.LOW))
        for img in ex.images:
            self._inspect_image(img.data, ctx)
        for emb in ex.nested:
            ckind = sniff(emb.data)
            if depth + 1 > MAX_DEPTH or ctx.nested_left <= 0 or ckind not in SUPPORTED_KINDS:
                ctx.extra.append((ctx.rules.unverifiable_action, Reason.FILE_CONTENT_UNVERIFIED, Severity.LOW))
                continue
            ctx.nested_left -= 1
            try:
                node.children.append((emb, self._inspect(emb.data, ckind, depth + 1, ctx)))
            except DocumentError as exc:
                ctx.extra.append((self._action_for_error(exc.reason, ctx.rules), exc.reason, Severity.LOW))
        return node

    def _inspect_image(self, data: bytes, ctx: _Ctx) -> None:
        digest = hashlib.sha256(data).digest()
        if digest in ctx.seen_images:
            return
        ctx.seen_images.add(digest)
        if sniff_image(data) is None:
            data = _to_png(data)
            if data is None:
                ctx.extra.append((ctx.rules.unverifiable_action, Reason.FILE_CONTENT_UNVERIFIED, Severity.LOW))
                return
        size = _image_size(data)
        if size and (size[0] < MIN_IMAGE_SIDE or size[1] < 16):
            return  # ícone/marcador: pequeno demais para texto legível
        if ctx.images_left <= 0:
            ctx.extra.append((ctx.rules.unverifiable_action, Reason.FILE_CONTENT_UNVERIFIED, Severity.LOW))
            return
        ctx.images_left -= 1
        ctx.deadline.check()
        res = self.image_scanner.scan(data)
        if res.entities:
            ctx.extra.append((Decision.BLOCK if res.decision != Decision.ALLOW else Decision.ALLOW,
                              res.reason, res.severity))
            ctx.image_entities += res.entities
        elif res.reason == Reason.IMAGE_NO_TEXT:
            ctx.extra.append((ctx.rules.embedded_image_no_text_action, Reason.IMAGE_NO_TEXT, Severity.LOW))
        elif res.reason in (Reason.OCR_FAILED, Reason.OCR_TIMEOUT):
            ctx.extra.append((ctx.rules.ocr_failure_action, res.reason, Severity.LOW))
        elif res.decision != Decision.ALLOW:
            ctx.extra.append((ctx.rules.unverifiable_action, Reason.FILE_CONTENT_UNVERIFIED, Severity.LOW))

    def _ocr_words(self, img, deadline: Deadline):
        try:
            return self.image_scanner.ocr_words(img, max(0.5, min(deadline.left(), self.image_scanner.ocr_timeout_s * 2)))
        except OcrError:
            return None

    @staticmethod
    def _has_kind(node: _Node, kind: str) -> bool:
        return node.kind == kind or any(DocumentScanner._has_kind(c, kind) for _, c in node.children)

    def _all_hits(self, node: _Node) -> List[Hit]:
        out = list(node.hits)
        for _, c in node.children:
            out += self._all_hits(c)
        return out

    # -------------------------------------------------------------- decisão
    def _decide(self, root: _Node, ctx: _Ctx):
        engine = self.text_scanner.engine
        dets = [Detection(h.entity_type, 0, 1, h.score) for h in self._all_hits(root)]
        outcome = engine.evaluate(dets, "document")
        decision, reason, severity = outcome.decision, outcome.reason, outcome.severity
        if decision == Decision.SANITIZE and not ctx.rules.sanitize:
            decision, reason = Decision.BLOCK, Reason.SENSITIVE_INFORMATION_DETECTED
        for d, r, s in ctx.extra:
            if d.rank > decision.rank:
                decision, reason = d, r
            if d != Decision.ALLOW and s.rank > severity.rank:
                severity = s
        entities = _merge_entities(self.text_scanner.summarize(dets, "document"), ctx.image_entities)
        return decision, reason, severity, entities, outcome.sanitize_types

    # ---------------------------------------------------------- sanitização
    def _sanitize(self, node: _Node, san_types, tokens: TokenMap, ctx: _Ctx) -> bytes:
        engine = self.text_scanner.engine
        nested_out: Dict[str, bytes] = {}
        for emb, child in node.children:
            if node.kind == "pdf":
                continue  # anexos não vão para o PDF tarjado
            if self._all_hits(child):
                nested_out[emb.name] = self._sanitize(child, san_types, tokens, ctx)
        repl: Dict[int, List[Tuple[int, int, str]]] = {}
        for h in node.hits:
            if engine.action_for(h.entity_type, "document") == Decision.ALLOW:
                continue
            if h.entity_type not in san_types:
                raise Unsanitizable()
            seg = node.ex.segments[h.segment]
            tok = tokens.token(h.entity_type, seg.text[h.start:h.end])
            repl.setdefault(h.segment, []).append((h.start, h.end, tok))
        if node.kind in ("text", "csv", "rtf"):
            return textfile.sanitize(node.data, node.ex, repl) if repl else node.data
        if node.kind in ("docx", "xlsx", "pptx"):
            return ooxml.sanitize(node.data, node.ex, repl, nested_out)
        if node.kind == "pdf":
            r = ctx.rules
            return pdf.sanitize(node.data, node.ex, repl, dpi=r.redact_dpi, max_pages=r.max_redact_pages,
                                deadline=ctx.deadline)
        raise Unsanitizable()

    def _values(self, node: _Node) -> set:
        """Valores detectados (só em memória, durante a inspeção) para conferir a cópia."""
        out = {node.ex.segments[h.segment].text[h.start:h.end] for h in node.hits if h.entity_type not in base.NER_TYPES}
        for _, c in node.children:
            out |= self._values(c)
        return {v for v in out if len(v.strip()) >= 4}

    def _verify(self, data: bytes, kind: str, depth: int, ctx: _Ctx, values: set) -> bool:
        """Lê a cópia sanitizada de novo: nenhum valor original pode ter sobrado e
        os trechos alterados (com token) são inspecionados outra vez."""
        engine = self.text_scanner.engine
        try:
            ex = self._extract(data, kind, ctx)
            changed = [seg for seg in ex.segments if _TOKEN_RE.search(seg.text)]
            whole = "\x00".join(seg.text for seg in ex.segments)
            if any(v in whole for v in values):
                return False
            for h in base.detect(self.text_scanner, changed, ctx.deadline, mode="light"):
                if h.entity_type in base.NER_TYPES:
                    continue  # NER muda com o contexto; o valor original já foi trocado
                text = changed[h.segment].text
                if any(s <= h.start and h.end <= e for s, e in (m.span() for m in _TOKEN_RE.finditer(text))):
                    continue
                if engine.action_for(h.entity_type, "document") != Decision.ALLOW:
                    return False
            for emb in ex.nested:
                ck = sniff(emb.data)
                if ck in SUPPORTED_KINDS and ck != "pdf" and depth < MAX_DEPTH:
                    if not self._verify(emb.data, ck, depth + 1, ctx, values):
                        return False
        except DocumentError:
            return False
        return True


def _ext(name: str) -> str:
    name = (name or "").lower()
    return name[name.rfind("."):] if "." in name[-8:] else ""


def _rank(s: Severity) -> int:
    return s.rank


def _merge_entities(a: List[EntitySummary], b: List[EntitySummary]) -> List[EntitySummary]:
    out: Dict[str, EntitySummary] = {}
    for e in a + b:
        cur = out.get(e.type)
        if cur is None:
            out[e.type] = EntitySummary(e.type, e.count, e.confidence)
        else:
            cur.count += e.count
            cur.confidence = max(cur.confidence, e.confidence)
    return list(out.values())


def _image_size(data: bytes) -> Optional[Tuple[int, int]]:
    from PIL import Image

    try:
        with Image.open(io.BytesIO(data)) as im:
            return im.size
    except Exception:  # noqa: BLE001
        return None


def _to_png(data: bytes) -> Optional[bytes]:
    """GIF/TIFF (e outros que o Pillow abre) → PNG da 1ª página, para o OCR."""
    from PIL import Image

    try:
        with Image.open(io.BytesIO(data)) as im:
            w, h = im.size
            if w * h > 40_000_000:
                return None
            im.seek(0)
            buf = io.BytesIO()
            im.convert("RGB").save(buf, "PNG")
            return buf.getvalue()
    except Exception:  # noqa: BLE001
        return None
