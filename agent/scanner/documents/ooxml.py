"""Office Open XML: docx, xlsx, pptx (e as versões com macro, só para leitura).

Inspeção: todas as partes XML do pacote (corpo, cabeçalhos, rodapés, notas,
comentários, revisões, caixas de texto, propriedades, gráficos, tabelas
dinâmicas, links externos), imagens internas por OCR, textos dentro de EMF/WMF
e pacotes Office incorporados (planilha dentro do Word, por exemplo).

Sanitização: troca o texto onde ele mora (parágrafo, célula, comentário,
propriedade) mantendo a formatação; o token fica no primeiro trecho de
formatação do dado. Na planilha, o cabeçalho da coluna entra como contexto
("CPF: 52998224725"). A miniatura de pré-visualização é removida. Trechos que
o formato não sabe trocar com segurança (fórmulas, nomes de abas, caches
numéricos, tabelas dinâmicas) deixam o arquivo sem cópia sanitizada: bloqueia.

XML lido com lxml sem DTD, sem entidades externas e sem rede.
"""
from __future__ import annotations

import io
import posixpath
import re
import zipfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..policy_engine import Reason
from .base import DocumentError, Extraction, Unsanitizable, apply_spans, apply_spans_to_nodes, binary_strings

MAX_ENTRIES = 10_000
MAX_TOTAL_BYTES = 400 * 1024 * 1024
MAX_RATIO = 200

IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp"}
VECTOR_EXT = {".emf", ".wmf", ".emz", ".wmz"}
PACKAGE_EXT = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".dotx", ".xltx", ".potx"}
BENIGN_EXT = {".odttf", ".fntdata", ".ttf", ".otf", ".sigs"}
XML_EXT = {".xml", ".rels", ".vml"}

_FAMILIES = ("wordprocessingml", "drawingml", "spreadsheetml", "presentationml")
TEXT_LOCAL = {"t", "delText", "instrText"}
PARA_LOCAL = {"p", "si", "is", "text"}
SCAN_ATTRS = {"descr", "title", "instr"}           # trocáveis
READ_ONLY_ATTRS = {"name", "v", "caption", "uniqueName"}  # só leitura
XML_NS = "{http://www.w3.org/XML/1998/namespace}space"

KINDS = {"word/document.xml": "docx", "xl/workbook.xml": "xlsx", "ppt/presentation.xml": "pptx"}


def _parser():
    from lxml import etree

    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False,
                           remove_comments=False, recover=False)


def _local(tag) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _ns(tag) -> str:
    if isinstance(tag, str) and tag.startswith("{"):
        return tag[1:].split("}", 1)[0]
    return ""


def _office_ns(tag) -> bool:
    ns = _ns(tag)
    return any(f in ns for f in _FAMILIES)


def detect_kind(zf: zipfile.ZipFile) -> Optional[str]:
    names = set(zf.namelist())
    if "[Content_Types].xml" not in names:
        return None
    for main, kind in KINDS.items():
        if main in names:
            return kind
    return None


def check_zip(zf: zipfile.ZipFile) -> None:
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise DocumentError(Reason.FILE_TOO_LARGE)
    total = 0
    for i in infos:
        if i.flag_bits & 0x1:
            raise DocumentError(Reason.FILE_ENCRYPTED)
        total += i.file_size
        if i.file_size > 10 * 1024 * 1024 and i.compress_size and i.file_size / i.compress_size > MAX_RATIO:
            raise DocumentError(Reason.FILE_UNREADABLE)  # bomba de compressão
    if total > MAX_TOTAL_BYTES:
        raise DocumentError(Reason.FILE_TOO_LARGE)


def parse_xml(raw: bytes):
    from lxml import etree

    head = raw[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in raw[:65536].lower():
        raise DocumentError(Reason.FILE_UNREADABLE)  # OOXML nunca tem DTD
    try:
        return etree.parse(io.BytesIO(raw), _parser())
    except etree.XMLSyntaxError:
        return None


@dataclass
class _Part:
    name: str
    tree: object
    groups: List[list] = field(default_factory=list)  # listas de nós de texto
    dirty: bool = False


@dataclass
class _State:
    kind: str
    parts: Dict[str, _Part] = field(default_factory=dict)
    order: List[str] = field(default_factory=list)
    nested_names: List[str] = field(default_factory=list)


def _ext(name: str) -> str:
    return posixpath.splitext(name.lower())[1]


def _is_thumbnail(name: str) -> bool:
    return name.lower().startswith("docProps/thumbnail".lower())


def extract(data: bytes) -> Extraction:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise DocumentError(Reason.FILE_UNREADABLE) from None
    with zf:
        check_zip(zf)
        kind = detect_kind(zf)
        if kind is None:
            raise DocumentError(Reason.UNSUPPORTED_FORMAT)
        st = _State(kind, order=zf.namelist())
        ex = Extraction(kind, state=st)
        try:
            raw = {n: zf.read(n) for n in st.order if not n.endswith("/")}
        except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, NotImplementedError):
            raise DocumentError(Reason.FILE_UNREADABLE) from None

    # textos compartilhados da planilha primeiro (contexto das células)
    sst_name = next((n for n in raw if n.lower() == "xl/sharedstrings.xml"), None)
    sst_groups: List[int] = []  # índice do segmento de cada string compartilhada
    for name in sorted(raw, key=lambda n: 0 if n == sst_name else 1):
        blob = raw[name]
        ext = _ext(name)
        if _is_thumbnail(name):
            continue  # removida na cópia sanitizada; o conteúdo é a 1ª página, já lida como texto
        if name.endswith(".rels"):
            ext = ".rels"
        if ext in XML_EXT or (ext == "" and blob[:5] == b"<?xml"):
            tree = parse_xml(blob)
            if tree is None:
                # XML malformado (VML antigo costuma ser): lê o texto entre as marcas
                ex.add(re.sub(r"<[^>]+>", " ", blob.decode("utf-8", "ignore")), None)
                continue
            part = _Part(name, tree)
            st.parts[name] = part
            if name == sst_name:
                sst_groups = _scan_tree(ex, part, collect_si=True)
            elif re.match(r"xl/worksheets/sheet[^/]*\.xml$", name, re.I):
                _scan_sheet(ex, part, raw_sst_groups=sst_groups, sst_part=sst_name)
            else:
                _scan_tree(ex, part)
        elif ext in IMAGE_EXT:
            ex.images.append(_embedded(name, blob))
        elif ext in VECTOR_EXT:
            if ext in (".emz", ".wmz"):
                import gzip

                try:
                    blob = gzip.decompress(blob)
                except (OSError, EOFError):
                    ex.unverifiable.append(name)
                    continue
            ex.add(binary_strings(blob), None)
        elif ext == ".svg":
            tree = parse_xml(blob)
            if tree is None:
                ex.unverifiable.append(name)
            else:
                ex.add(" ".join(t for t in tree.getroot().itertext()), None)
        elif ext in PACKAGE_EXT or ext == ".pdf":
            ex.nested.append(_embedded(name, blob))
            st.nested_names.append(name)
        elif ext in BENIGN_EXT or re.search(r"printersettings\d*\.bin$", name, re.I):
            continue
        elif ext in (".txt", ".csv"):
            ex.add(blob.decode("utf-8", "ignore"), None)
        else:
            ex.unverifiable.append(name)  # macro (vbaProject.bin), objeto OLE, áudio, vídeo...
    return ex


def _embedded(name, blob):
    from .base import Embedded

    return Embedded(name, blob)


def _para_of(el):
    p = el.getparent()
    while p is not None:
        if _local(p.tag) in PARA_LOCAL and _office_ns(p.tag):
            return p
        p = p.getparent()
    return None


def _scan_tree(ex: Extraction, part: _Part, collect_si: bool = False) -> List[int]:
    """Parágrafos (texto agrupado), demais textos e atributos. Devolve, para o
    sharedStrings, o índice do segmento de cada <si>."""
    root = part.tree.getroot()
    groups: Dict[object, list] = {}
    order: List[object] = []
    text_nodes = set()
    for el in root.iter():
        if _local(el.tag) in TEXT_LOCAL and _office_ns(el.tag):
            text_nodes.add(el)
            para = _para_of(el)
            key = para if para is not None else el
            loc = _local(el.tag)
            if loc == "delText":
                # texto apagado com controle de alterações: não emenda no texto atual
                anc = el.getparent()
                while anc is not None and _local(anc.tag) != "del":
                    anc = anc.getparent()
                key = ("del", anc if anc is not None else el)
            elif loc == "instrText":
                key = ("instr", key)  # código de campo (HYPERLINK "mailto:...")
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(el)
    si_index: List[int] = []
    group_seg: Dict[object, int] = {}
    for key in order:
        nodes = groups[key]
        gid = len(part.groups)
        part.groups.append(nodes)
        text = "".join(n.text or "" for n in nodes)
        group_seg[key] = len(ex.segments)
        ex.segments.append(_seg(text, ("group", part.name, gid)))
    if collect_si:
        for si in root:  # <si> é a própria chave do grupo
            if _local(si.tag) == "si":
                si_index.append(group_seg.get(si, -1))
    _scan_rest(ex, part, text_nodes)
    return si_index


def _seg(text, ref, prefix=""):
    from .base import Segment

    return Segment(text, ref, prefix)


def _read_only_value(el) -> bool:
    """Textos que não podem virar token sem quebrar o arquivo."""
    loc = _local(el.tag)
    if loc == "f":  # fórmula
        return True
    if loc == "v":
        p = el.getparent()
        while p is not None:
            if _local(p.tag) in ("numCache", "numRef"):
                return True  # cache numérico de gráfico
            p = p.getparent()
    return False


def _scan_rest(ex: Extraction, part: _Part, skip: set) -> None:
    rels = part.name.endswith(".rels")
    low = part.name.lower()
    pivot = "pivotcache" in low
    # textos soltos de conteúdo (comentários antigos do PowerPoint, gráficos); não metadados nem temas
    content = not (low.startswith("docprops/") or "/theme/" in low or low.endswith(("styles.xml", "fonttable.xml",
                   "settings.xml", "websettings.xml", "numbering.xml", "presprops.xml", "viewprops.xml",
                   "tablestyles.xml", "workbook.xml", "app.xml", "core.xml", "custom.xml")))
    for el in part.tree.getroot().iter():
        if not isinstance(el.tag, str):
            continue
        if el not in skip and el.text and el.text.strip():
            ref = None if (_read_only_value(el) or pivot) else ("elem", part.name, el)
            ex.add(el.text, ref, ner=content)
        if el.tail and el.tail.strip():
            ex.add(el.tail, None, ner=False)
        for attr, val in el.attrib.items():
            loc = _local(attr)
            if rels:
                if loc == "Target" and el.get("TargetMode") == "External":
                    ex.add(val, ("attr", part.name, el, attr), ner=False)
            elif loc in SCAN_ATTRS:
                ex.add(val, None if pivot else ("attr", part.name, el, attr), ner=loc == "descr")
            elif loc in READ_ONLY_ATTRS:
                ex.add(val, None, ner=False)


_COL = re.compile(r"^([A-Z]+)(\d+)$")


def _scan_sheet(ex: Extraction, part: _Part, raw_sst_groups: List[int], sst_part: Optional[str]) -> None:
    """Células com o cabeçalho da coluna como contexto; o resto como XML comum."""
    root = part.tree.getroot()
    handled = set()
    header: Dict[str, str] = {}
    header_row = None

    def cell_text(c) -> Tuple[Optional[str], object]:
        t = c.get("t")
        v = next((x for x in c if _local(x.tag) == "v"), None)
        if t == "s" and v is not None and (v.text or "").strip().isdigit():
            idx = int(v.text)
            if 0 <= idx < len(raw_sst_groups) and raw_sst_groups[idx] >= 0:
                seg = ex.segments[raw_sst_groups[idx]]
                return seg.text, seg.ref
            return None, None
        if t == "inlineStr":
            is_ = next((x for x in c if _local(x.tag) == "is"), None)
            if is_ is not None:
                nodes = [n for n in is_.iter() if _local(n.tag) == "t"]
                gid = len(part.groups)
                part.groups.append(nodes)
                handled.update(nodes)
                return "".join(n.text or "" for n in nodes), ("group", part.name, gid)
            return None, None
        if v is not None and t in (None, "n", "str", "d"):
            handled.add(v)
            f = next((x for x in c if _local(x.tag) == "f"), None)
            if f is not None:
                handled.add(f)
                ex.add(f.text, None)
            return v.text, ("cell", part.name, c)
        return None, None

    for row in root.iter():
        if _local(row.tag) != "row":
            continue
        cells = [c for c in row if _local(c.tag) == "c"]
        values = []
        for c in cells:
            text, ref = cell_text(c)
            m = _COL.match(c.get("r") or "")
            col = m.group(1) if m else ""
            values.append((col, text, ref))
        if header_row is None and any(t and t.strip() for _, t, _ in values):
            header_row = row
            header = {col: re.sub(r"\s+", " ", t.strip())[:40] for col, t, _ in values if t and t.strip() and col}
            for _, t, ref in values:
                ex.add(t, ref)
            continue
        for col, t, ref in values:
            if t and t.strip():
                prefix = f"{header[col]}: " if col in header else ""
                ex.add(t, ref, prefix)
    # cabeçalhos/rodapés de impressão, comentários antigos etc.
    text_nodes = {n for n in root.iter() if _local(n.tag) in TEXT_LOCAL and _office_ns(n.tag)}
    _scan_rest(ex, part, handled | text_nodes)


# ---------------------------------------------------------------- sanitização
def sanitize(data: bytes, ex: Extraction, repl: Dict[int, List[Tuple[int, int, str]]],
             nested_out: Dict[str, bytes]) -> bytes:
    from lxml import etree

    st: _State = ex.state
    calc_chain_stale = False
    by_ref: Dict[tuple, Tuple[tuple, List[Tuple[int, int, str]]]] = {}
    for idx, spans in repl.items():
        ref = ex.segments[idx].ref
        if ref is None:
            raise Unsanitizable()
        key = tuple(x if isinstance(x, (str, int)) else id(x) for x in ref)
        by_ref.setdefault(key, (ref, []))[1].extend(spans)

    for ref, spans in by_ref.values():
        kind, pname = ref[0], ref[1]
        part = st.parts.get(pname)
        if part is None:
            raise Unsanitizable()
        if kind == "group":
            nodes = part.groups[ref[2]]
            new = apply_spans_to_nodes([n.text or "" for n in nodes], spans)
            for n, t in zip(nodes, new):
                n.text = t
                if t != t.strip() and "wordprocessingml" in _ns(n.tag):
                    n.set(XML_NS, "preserve")
        elif kind == "elem":
            el = ref[2]
            el.text = apply_spans(el.text or "", spans)
        elif kind == "attr":
            el, attr = ref[2], ref[3]
            el.set(attr, apply_spans(el.get(attr) or "", spans))
        elif kind == "cell":
            c = ref[2]
            v = next((x for x in c if _local(x.tag) == "v"), None)
            f = next((x for x in c if _local(x.tag) == "f"), None)
            if v is None:
                raise Unsanitizable()
            if f is not None:
                if f.get("t") == "shared" and f.get("ref"):
                    raise Unsanitizable()  # fórmula compartilhada: outras células dependem dela
                calc_chain_stale = True
            new = apply_spans(v.text or "", spans)
            ns = _ns(c.tag)
            for x in (v, f):
                if x is not None:
                    c.remove(x)
            c.set("t", "inlineStr")
            is_ = etree.SubElement(c, f"{{{ns}}}is")
            t = etree.SubElement(is_, f"{{{ns}}}t")
            t.text = new
        else:
            raise Unsanitizable()
        part.dirty = True

    drop = {n for n in st.order if _is_thumbnail(n)}
    if calc_chain_stale:
        drop |= {n for n in st.order if n.lower() == "xl/calcchain.xml"}
    if drop:
        _unlink_parts(st, drop)

    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            name = info.filename
            if name in drop:
                continue
            if name in st.parts and st.parts[name].dirty:
                tree = st.parts[name].tree
                blob = etree.tostring(tree, xml_declaration=True, encoding="UTF-8",
                                      standalone=tree.docinfo.standalone)
            elif name in nested_out:
                blob = nested_out[name]
            else:
                blob = src.read(name)
            zi = zipfile.ZipInfo(name, date_time=info.date_time)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = info.external_attr
            dst.writestr(zi, blob)
    return out.getvalue()


def _unlink_parts(st: _State, drop: set) -> None:
    """Remove partes do pacote: relações que apontam para elas e o registro de tipo."""
    targets = {"/" + n for n in drop}
    ct = st.parts.get("[Content_Types].xml")
    if ct is not None:
        root = ct.tree.getroot()
        for el in list(root):
            if _local(el.tag) == "Override" and el.get("PartName") in targets:
                root.remove(el)
                ct.dirty = True
    for name, part in st.parts.items():
        if not name.endswith(".rels"):
            continue
        base = posixpath.dirname(posixpath.dirname(name))  # pasta da parte dona da relação
        root = part.tree.getroot()
        for el in list(root):
            if _local(el.tag) != "Relationship" or el.get("TargetMode") == "External":
                continue
            target = el.get("Target") or ""
            full = posixpath.normpath(target.lstrip("/") if target.startswith("/") else posixpath.join(base, target))
            if full in drop:
                root.remove(el)
                part.dirty = True
