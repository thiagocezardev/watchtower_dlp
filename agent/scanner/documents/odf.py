"""OpenDocument (odt, ods, odp): só inspeção.

O texto do ODF fica misturado com as marcas de formatação (texto + "cauda" de
cada elemento), e a troca segura ainda não foi implementada: arquivo limpo
passa; com dado pessoal, é bloqueado (SANITIZATION_UNSUPPORTED) com a dica de
salvar como .docx/.xlsx/.pptx.
"""
from __future__ import annotations

import io
import posixpath
import zipfile

from ..policy_engine import Reason
from .base import DocumentError, Embedded, Extraction
from .ooxml import IMAGE_EXT, VECTOR_EXT, check_zip, parse_xml
from .base import binary_strings

PARA = {"p", "h"}
VALUE_ATTRS = {"value", "string-value", "date-value", "title", "name", "href"}


def detect_kind(zf: zipfile.ZipFile):
    try:
        mime = zf.read("mimetype").decode("ascii", "ignore").strip()
    except KeyError:
        return None
    if mime.startswith("application/vnd.oasis.opendocument"):
        return "odf"
    return None


def extract(data: bytes) -> Extraction:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise DocumentError(Reason.FILE_UNREADABLE) from None
    with zf:
        check_zip(zf)
        if detect_kind(zf) is None:
            raise DocumentError(Reason.UNSUPPORTED_FORMAT)
        ex = Extraction("odf")
        for name in zf.namelist():
            if name.endswith("/") or name == "mimetype":
                continue
            ext = posixpath.splitext(name.lower())[1]
            blob = zf.read(name)
            if ext == ".xml" or ext == ".rdf":
                tree = parse_xml(blob)
                if tree is None:
                    ex.unverifiable.append(name)
                    continue
                for el in tree.getroot().iter():
                    if not isinstance(el.tag, str):
                        continue
                    loc = el.tag.rsplit("}", 1)[-1]
                    if loc in PARA:
                        ex.add("".join(el.itertext()), None)
                    elif el.text and el.text.strip() and not _inside_para(el):
                        ex.add(el.text, None, ner=name == "content.xml")
                    for attr, val in el.attrib.items():
                        if attr.rsplit("}", 1)[-1] in VALUE_ATTRS:
                            ex.add(val, None, ner=False)
            elif ext in IMAGE_EXT:
                ex.images.append(Embedded(name, blob))
            elif ext in VECTOR_EXT or ext == ".svm":
                ex.add(binary_strings(blob), None)
            elif name.startswith("Thumbnails/") or name.startswith("Configurations2/") or ext in (".ttf", ".otf"):
                continue
            elif ext in (".odt", ".ods", ".odp", ".pdf", ".docx", ".xlsx", ".pptx"):
                ex.nested.append(Embedded(name, blob))
            else:
                ex.unverifiable.append(name)  # macros Basic, objetos OLE
    return ex


def _inside_para(el) -> bool:
    p = el.getparent()
    while p is not None:
        if isinstance(p.tag, str) and p.tag.rsplit("}", 1)[-1] in PARA:
            return True
        p = p.getparent()
    return False
