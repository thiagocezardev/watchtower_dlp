"""PDF com pypdfium2 (PDFium; licenças Apache-2.0/BSD-3).

Inspeção: camada de texto de cada página, metadados, marcadores, anotações
(comentários e valores de formulário) e anexos internos. Páginas com imagem
relevante (digitalizadas, prints colados) ou sem texto legível passam por OCR.

Sanitização (PDF tarjado): todas as páginas viram imagem, com tarjas pretas
sobre os dados, e o PDF é montado de novo só com essas imagens. Assim não
sobra texto oculto, metadado, anotação, anexo ou script do original. O texto
deixa de ser selecionável; as ferramentas de IA leem PDFs como imagem também.
Cada trecho detectado precisa ganhar ao menos uma tarja; se não ganhar, o
arquivo é bloqueado.
"""
from __future__ import annotations

import ctypes
import io
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from ..policy_engine import Reason
from .base import Deadline, DocumentError, Embedded, Extraction, Unsanitizable

OCR_DPI = 200
TEXT_MIN_CHARS = 30
IMAGE_AREA_FOR_OCR = 0.10
JPEG_QUALITY = 82

# ocr(pil_image, deadline) -> [(palavra, (x0, y0, x1, y1))] em pixels da imagem
OcrFn = Callable[[object, Deadline], List[Tuple[str, Tuple[int, int, int, int]]]]


@dataclass
class _PageInfo:
    ocr_words: List[Tuple[int, int, Tuple[int, int, int, int]]] = field(default_factory=list)  # (ini, fim, caixa)
    ocr_scale: float = 0.0


@dataclass
class _State:
    data: bytes
    pages: int
    info: Dict[int, _PageInfo] = field(default_factory=dict)


def _open(data: bytes):
    import pypdfium2 as pdfium

    try:
        return pdfium.PdfDocument(data)
    except pdfium.PdfiumError as exc:
        msg = str(exc).lower()
        if "password" in msg or "security" in msg:
            raise DocumentError(Reason.FILE_ENCRYPTED) from None
        raise DocumentError(Reason.FILE_UNREADABLE) from None


def _page_text(textpage) -> str:
    import pypdfium2.raw as raw

    n = textpage.count_chars()
    chars = []
    for i in range(n):
        cp = raw.FPDFText_GetUnicode(textpage, i)
        try:
            ch = chr(cp) if cp else " "
        except (ValueError, OverflowError):
            ch = " "
        if 0xD800 <= cp <= 0xDFFF:
            ch = " "
        chars.append(ch)
    return "".join(chars)


def _garbled(text: str) -> bool:
    """Fonte sem tabela Unicode: o texto sai como símbolos de uso privado."""
    visible = [c for c in text if not c.isspace()]
    if len(visible) < 20:
        return False
    bad = sum(1 for c in visible if 0xE000 <= ord(c) <= 0xF8FF or ord(c) < 32 or c == "�")
    return bad / len(visible) > 0.2


def _annot_strings(page) -> List[str]:
    import pypdfium2.raw as raw

    out = []
    count = raw.FPDFPage_GetAnnotCount(page)
    for i in range(max(count, 0)):
        annot = raw.FPDFPage_GetAnnot(page, i)
        if not annot:
            continue
        try:
            for key in (b"Contents", b"T", b"V", b"Subj", b"RC"):
                n = raw.FPDFAnnot_GetStringValue(annot, key, None, 0)
                if n and n > 2:
                    buf = ctypes.create_string_buffer(n)
                    raw.FPDFAnnot_GetStringValue(annot, key, ctypes.cast(buf, ctypes.POINTER(raw.FPDF_WCHAR)), n)
                    out.append(buf.raw[: n - 2].decode("utf-16-le", "ignore"))
        finally:
            raw.FPDFPage_CloseAnnot(annot)
    return out


def _image_fraction(page) -> float:
    import pypdfium2.raw as raw

    w, h = page.get_width(), page.get_height()
    if w <= 0 or h <= 0:
        return 0.0
    area = 0.0
    for obj in page.get_objects(filter=[raw.FPDF_PAGEOBJ_IMAGE], max_depth=4):
        try:
            l, b, r, t = obj.get_bounds()
        except Exception:  # noqa: BLE001
            continue
        area += max(0.0, min(r, w) - max(l, 0)) * max(0.0, min(t, h) - max(b, 0))
    return min(1.0, area / (w * h))


def extract(data: bytes, *, max_pages: int, max_ocr_pages: int, ocr: Optional[OcrFn],
            deadline: Deadline) -> Extraction:
    pdf = _open(data)
    try:
        n = len(pdf)
        if n > max_pages:
            raise DocumentError(Reason.FILE_TOO_LARGE)
        st = _State(data, n)
        ex = Extraction("pdf", state=st)
        for key, val in (pdf.get_metadata_dict(skip_empty=True) or {}).items():
            ex.add(str(val), ("drop",), ner=False)
        try:
            for bm in pdf.get_toc(max_depth=10):
                ex.add(bm.get_title(), ("drop",), ner=False)
        except Exception:  # noqa: BLE001 - marcadores quebrados não impedem a leitura
            pass
        ocr_done = 0
        for i in range(n):
            deadline.check()
            page = pdf[i]
            try:
                tp = page.get_textpage()
                text = _page_text(tp)
                tp.close()
                ex.add(text, ("page", i))
                for s in _annot_strings(page):
                    ex.add(s, ("annot", i))
                visible = len(text.strip())
                needs_ocr = _garbled(text) or (visible < TEXT_MIN_CHARS and _image_fraction(page) > 0) \
                    or _image_fraction(page) >= IMAGE_AREA_FOR_OCR
                if needs_ocr:
                    if ocr is None or ocr_done >= max_ocr_pages:
                        ex.unverifiable.append(f"page-{i + 1}")
                    else:
                        ocr_done += 1
                        scale = OCR_DPI / 72
                        img = page.render(scale=scale, may_draw_forms=False).to_pil().convert("RGB")
                        words = ocr(img, deadline)
                        info = _PageInfo(ocr_scale=scale)
                        parts, pos = [], 0
                        for w, box in words:
                            parts.append(w)
                            info.ocr_words.append((pos, pos + len(w), box))
                            pos += len(w) + 1
                        st.info[i] = info
                        ex.add(" ".join(parts), ("ocr", i))
            finally:
                page.close()
        for j in range(pdf.count_attachments()):
            att = pdf.get_attachment(j)
            try:
                ex.nested.append(Embedded(att.get_name() or f"anexo-{j + 1}", bytes(att.get_data())))
            except Exception:  # noqa: BLE001
                ex.unverifiable.append(f"anexo-{j + 1}")
        return ex
    finally:
        pdf.close()


# ---------------------------------------------------------------- PDF tarjado
def sanitize(data: bytes, ex: Extraction, repl: Dict[int, List[Tuple[int, int, str]]], *,
             dpi: int, max_pages: int, deadline: Deadline) -> bytes:
    from PIL import ImageDraw

    st: _State = ex.state
    if st.pages > max_pages:
        raise Unsanitizable()
    text_spans: Dict[int, List[Tuple[int, int]]] = {}
    ocr_spans: Dict[int, List[Tuple[int, int]]] = {}
    no_annots: set = set()
    for idx, spans in repl.items():
        ref = ex.segments[idx].ref
        if ref is None:
            raise Unsanitizable()
        kind = ref[0]
        if kind == "drop":
            continue  # metadados e marcadores não vão para o PDF novo
        if kind == "annot":
            no_annots.add(ref[1])
        elif kind == "page":
            text_spans.setdefault(ref[1], []).extend((s, e) for s, e, _ in spans)
        elif kind == "ocr":
            ocr_spans.setdefault(ref[1], []).extend((s, e) for s, e, _ in spans)
        else:
            raise Unsanitizable()

    pdf = _open(data)
    pages: List[Tuple[bytes, int, int, float, float]] = []
    scale = dpi / 72
    try:
        try:
            pdf.init_forms()
        except Exception:  # noqa: BLE001
            pass
        for i in range(len(pdf)):
            deadline.check()
            page = pdf[i]
            try:
                hide = i in no_annots
                bitmap = page.render(scale=scale, may_draw_forms=not hide, draw_annots=not hide)
                conv = bitmap.get_posconv(page)
                img = bitmap.to_pil().convert("RGB")
                boxes = []
                if i in text_spans:
                    tp = page.get_textpage()
                    try:
                        for s, e in text_spans[i]:
                            got = _char_boxes(tp, conv, s, e, ex.segments, i)
                            if not got:
                                raise Unsanitizable()
                            boxes += got
                    finally:
                        tp.close()
                if i in ocr_spans:
                    info = st.info.get(i)
                    if info is None:
                        raise Unsanitizable()
                    k = scale / info.ocr_scale
                    for s, e in ocr_spans[i]:
                        got = [b for ws, we, b in info.ocr_words if ws < e and we > s]
                        if not got:
                            raise Unsanitizable()
                        boxes += [(b[0] * k, b[1] * k, b[2] * k, b[3] * k) for b in got]
                draw = ImageDraw.Draw(img)
                pad = max(2, int(scale * 1.5))
                for x0, y0, x1, y1 in boxes:
                    draw.rectangle([min(x0, x1) - pad, min(y0, y1) - pad, max(x0, x1) + pad, max(y0, y1) + pad],
                                   fill=(0, 0, 0))
                pages.append(_encode_page(img, scale))
                del img, bitmap
            finally:
                page.close()
    finally:
        pdf.close()
    return _write_pdf(pages)


def _char_boxes(tp, conv, s: int, e: int, segments, page_index) -> List[Tuple[float, float, float, float]]:
    out = []
    n = tp.count_chars()
    for ci in range(max(0, s), min(e, n)):
        try:
            l, b, r, t = tp.get_charbox(ci, loose=True)
        except Exception:  # noqa: BLE001
            continue
        if r <= l or t <= b:
            continue
        x0, y0 = conv.to_bitmap(l, b)
        x1, y1 = conv.to_bitmap(r, t)
        out.append((x0, y0, x1, y1))
    return out


def _encode_page(img, scale: float):
    """Página em tons de cinza (o caso comum: texto) vira imagem de 16 níveis
    sem perdas (Flate, ~1/3 do JPEG e sem borrão nas letras); página colorida vira JPEG."""
    import zlib

    import numpy as np

    w, h = img.width, img.height
    a = np.asarray(img)
    if int(np.abs(a[..., 0].astype(np.int16) - a[..., 2]).max()) <= 8 and \
            int(np.abs(a[..., 0].astype(np.int16) - a[..., 1]).max()) <= 8:
        g = (np.asarray(img.convert("L")).astype(np.uint16) * 15 + 127) // 255  # 0..15
        if w % 2:
            g = np.pad(g, ((0, 0), (0, 1)), constant_values=15)
        packed = (g[:, 0::2] << 4 | g[:, 1::2]).astype(np.uint8)  # 2 pixels por byte; linhas alinhadas
        body = zlib.compress(packed.tobytes(), 6)
        return (body, w, h, w / scale, h / scale, b"/ColorSpace /DeviceGray /BitsPerComponent 4 /Filter /FlateDecode")
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=JPEG_QUALITY, optimize=True)
    return (buf.getvalue(), w, h, w / scale, h / scale, b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode")


def _write_pdf(pages) -> bytes:
    """PDF mínimo: uma imagem por página, sem metadados."""
    objs: List[bytes] = []
    kids = []
    for stream, wpx, hpx, wpt, hpt, fmt in pages:
        img_id = len(objs) + 3
        objs.append(b"<< /Type /XObject /Subtype /Image /Width %d /Height %d " % (wpx, hpx) + fmt +
                    b" /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
        content = b"q %.3f 0 0 %.3f 0 0 cm /Im0 Do Q" % (wpt, hpt)
        objs.append(b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream")
        page_id = len(objs) + 3
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.3f %.3f] /Resources << /XObject << /Im0 %d 0 R >> >> "
                    b"/Contents %d 0 R >>" % (wpt, hpt, img_id, img_id + 1))
        kids.append(page_id)
    all_objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(b"%d 0 R" % k for k in kids), len(kids))] + objs
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for n, body in enumerate(all_objs, start=1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % n + body + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(all_objs) + 1))
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    out.write(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(all_objs) + 1, xref))
    return out.getvalue()
