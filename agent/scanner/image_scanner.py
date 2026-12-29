"""Inspeção de imagens com OCR local (Fase 2).

Fluxo: valida tamanho e tipo (bytes iniciais) → grava uma cópia temporária em
diretório restrito → confere as dimensões antes de decodificar → prepara a
imagem (tons de cinza, ampliação de imagens pequenas, inversão de tema
escuro) → OCR com Tesseract (idioma por) com prazo total → se o texto parecer
girado, detecta a orientação e repete → o texto extraído passa pelo mesmo
TextScanner das mensagens, com content_type="image" (a política troca
SANITIZE por BLOCK: o MVP não gera imagem sanitizada) → apaga os temporários.

O texto extraído nunca sai deste módulo: a resposta e o evento levam só tipos
e contagens. Nada é registrado em log além de códigos de erro.

Por que não `presidio_image_redactor` direto: o pacote 0.0.62 importa, no
`__init__`, OpenCV, matplotlib, pydicom, gdcm e o SDK do Azure (3,2 s e
238 MB de memória só para importar, medidos), contra a meta de baixo impacto.
A chamada de OCR é a mesma que o `TesseractOCR` do Image Redactor faz
(`pytesseract.image_to_data`) e a análise usa o Presidio Analyzer via
TextScanner, como o `ImageAnalyzerEngine`. O backend `presidio` continua
disponível em `inspection.ocr_backend` para comparação (ver docs/TESTING.md).
"""
from __future__ import annotations

import logging
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from .policy_engine import Decision, Reason, Severity
from .text_scanner import ScanResult, TextScanner

log = logging.getLogger("ai_dlp.image")

# Tipos aceitos, reconhecidos pelos bytes iniciais (não pela extensão/MIME do navegador).
_MAGIC = (
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"BM", "bmp"),
)
SUPPORTED = ("png", "jpeg", "webp", "bmp")
OCR_LANG = "por"
MIN_GOOD_WORDS_RATIO = 0.5
UPSCALE_BELOW_PX = 1200
MAX_UPSCALED_SIDE = 4000


def sniff(data: bytes) -> Optional[str]:
    for magic, kind in _MAGIC:
        if data.startswith(magic):
            return kind
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


# Artefatos comuns do OCR em endereços de e-mail ("@" lido como "(D", "©"...).
_EMAIL_AT = re.compile(r"(?<=[\w.+-])\s?(?:\([DOQ0@©]|\(a\)|©|®|\[at\])\s?(?=[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b)")


def normalize_ocr_text(text: str) -> str:
    """Corrige artefatos de OCR que impediriam a detecção (só para análise)."""
    text = _EMAIL_AT.sub("@", text)
    # "DB PASSWORD=..." — o OCR costuma trocar "_" por espaço em nomes de variável
    text = re.sub(r"\b([A-Z][A-Z0-9]{1,20}) ([A-Z][A-Z0-9]{1,20})(?=\s?[=:])", r"\1_\2", text)
    return text


@dataclass
class OcrOutcome:
    text: str
    words: int
    good_words: int
    rotated: int = 0
    passes: int = 1


class OcrError(Exception):
    def __init__(self, code: Reason) -> None:
        super().__init__(code.value)
        self.code = code


def find_tesseract(configured: Optional[str] = None) -> Optional[str]:
    """Caminho do executável: configuração > instalação do agente > PATH > Program Files."""
    candidates = []
    if configured:
        candidates.append(configured)
    exe = "tesseract.exe" if os.name == "nt" else "tesseract"
    here = Path(__file__).resolve().parents[2]
    candidates.append(str(here / "tesseract" / exe))  # empacotado com o instalador (Fase 6)
    found = shutil.which("tesseract")
    if found:
        candidates.append(found)
    if os.name == "nt":
        for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
            if base:
                candidates.append(str(Path(base) / "Tesseract-OCR" / exe))
    for c in candidates:
        if c and Path(c).is_file():
            return c
    return None


class ImageScanner:
    def __init__(
        self,
        text_scanner: TextScanner,
        temp_dir: Path,
        *,
        max_bytes: int,
        ocr_timeout_s: float,
        tesseract_cmd: Optional[str] = None,
        tessdata_dir: Optional[str] = None,
        backend: str = "tesseract",
    ) -> None:
        self.text_scanner = text_scanner
        self.temp_dir = Path(temp_dir)
        self.max_bytes = max_bytes
        self.ocr_timeout_s = ocr_timeout_s
        self.backend = backend
        self._tesseract_cmd = tesseract_cmd
        self._tessdata_dir = tessdata_dir
        self._ready: Optional[bool] = None
        self._lock = threading.Lock()
        prepare_temp_dir(self.temp_dir)

    # ------------------------------------------------------------ disponibilidade
    def available(self) -> bool:
        """Tesseract encontrado e com o idioma português instalado (verificado uma vez)."""
        with self._lock:
            if self._ready is None:
                self._ready = self._probe()
            return self._ready

    def _probe(self) -> bool:
        try:
            import pytesseract
        except ImportError:
            log.error("pytesseract ausente")
            return False
        cmd = find_tesseract(self._tesseract_cmd)
        if not cmd:
            log.error("tesseract não encontrado")
            return False
        pytesseract.pytesseract.tesseract_cmd = cmd
        try:
            langs = pytesseract.get_languages(config=self._config())
        except Exception as exc:  # noqa: BLE001
            log.error("tesseract indisponível: %s", type(exc).__name__)
            return False
        if OCR_LANG not in langs:
            log.error("idioma %s ausente no tesseract", OCR_LANG)
            return False
        return True

    def _config(self, extra: str = "") -> str:
        cfg = extra
        if self._tessdata_dir:
            cfg += f' --tessdata-dir "{self._tessdata_dir}"'
        return cfg.strip()

    # ------------------------------------------------------------------ scan
    def scan(self, data: bytes) -> ScanResult:
        t0 = time.perf_counter()
        pol = self.text_scanner.policy
        rules = pol.images

        def result(decision: Decision, reason: Reason, severity: Severity, status: str = "SUCCESS") -> ScanResult:
            return ScanResult(scan_id=str(uuid.uuid4()), content_type="image", decision=decision, reason=reason,
                              severity=severity, entities=[], policy_id=pol.policy_id, policy_version=pol.version,
                              duration_ms=(time.perf_counter() - t0) * 1000, result=status)

        if not data:
            return result(rules.unsupported_action, Reason.IMAGE_UNREADABLE, Severity.LOW)
        if len(data) > self.max_bytes:
            return result(rules.unsupported_action, Reason.IMAGE_TOO_LARGE, Severity.LOW)
        kind = sniff(data)
        if kind not in SUPPORTED:
            return result(rules.unsupported_action, Reason.UNSUPPORTED_FORMAT, Severity.LOW)
        if not self.available():
            return result(rules.ocr_failure_action, Reason.OCR_FAILED, Severity.MEDIUM, "ERROR")

        tmp = self.temp_dir / f"img-{secrets.token_hex(12)}.{kind}"
        try:
            _write_private(tmp, data)
            try:
                img = self._open(tmp, rules.max_megapixels)
            except OcrError as exc:
                return result(rules.unsupported_action, exc.code, Severity.LOW)
            deadline = time.monotonic() + self.ocr_timeout_s
            try:
                outcome = self._ocr(img, deadline)
            except OcrError as exc:
                return result(rules.ocr_failure_action, exc.code, Severity.MEDIUM, "ERROR")
            if outcome.words == 0 or not outcome.text.strip():
                return result(rules.no_text_action, Reason.IMAGE_NO_TEXT, Severity.LOW)
            res = self.text_scanner.scan(normalize_ocr_text(outcome.text), content_type="image")
            res.sanitized_text = None  # imagem não é sanitizada no MVP; texto nunca volta
            res.duration_ms = (time.perf_counter() - t0) * 1000
            return res
        except Exception as exc:  # noqa: BLE001 - falha segura, sem conteúdo no log
            log.error("image scan failed: %s", type(exc).__name__)
            return result(rules.ocr_failure_action, Reason.OCR_FAILED, Severity.MEDIUM, "ERROR")
        finally:
            _remove(tmp)

    def ocr_words(self, img, timeout_s: float) -> List[Tuple[str, Tuple[float, float, float, float]]]:
        """Palavras e caixas (em pixels de `img`) para tarjar páginas de PDF.
        Levanta OcrError se o OCR não estiver disponível, falhar ou estourar o tempo."""
        import pytesseract

        if not self.available():
            raise OcrError(Reason.OCR_FAILED)
        prepared = self._prepare(img)
        kx, ky = img.width / prepared.width, img.height / prepared.height
        deadline = time.monotonic() + timeout_s
        try:
            d = pytesseract.image_to_data(prepared, lang=OCR_LANG, config=self._config("--psm 3"),
                                          output_type=pytesseract.Output.DICT, timeout=self._remaining(deadline))
        except RuntimeError as exc:
            raise OcrError(Reason.OCR_TIMEOUT if "timeout" in str(exc).lower() else Reason.OCR_FAILED) from None
        except pytesseract.TesseractError:
            raise OcrError(Reason.OCR_FAILED) from None
        words = []
        for i, w in enumerate(d.get("text", [])):
            w = (w or "").strip()
            if not w:
                continue
            l, t, wd, ht = (int(d[k][i]) for k in ("left", "top", "width", "height"))
            words.append((_EMAIL_AT.sub("@", w), (l * kx, t * ky, (l + wd) * kx, (t + ht) * ky)))
        return words

    # -------------------------------------------------------------- internos
    @staticmethod
    def _open(path: Path, max_megapixels: float):
        from PIL import Image, ImageOps, UnidentifiedImageError

        import warnings

        try:
            warnings.simplefilter("ignore", Image.DecompressionBombWarning)  # o limite próprio vem logo abaixo
            with Image.open(path) as probe:  # verify(): confere a estrutura (CRC no PNG) sem decodificar
                probe.verify()
            img = Image.open(path)  # só lê o cabeçalho
            w, h = img.size
            if w * h > max_megapixels * 1_000_000 or w < 8 or h < 8:
                raise OcrError(Reason.IMAGE_TOO_LARGE if w * h > 8 * 8 else Reason.IMAGE_UNREADABLE)
            if getattr(img, "n_frames", 1) > 1:
                img.seek(0)
            img.load()
            img = ImageOps.exif_transpose(img)  # fotos de celular giradas pelo EXIF
            return img.convert("RGB")
        except OcrError:
            raise
        except Image.DecompressionBombError:
            raise OcrError(Reason.IMAGE_TOO_LARGE) from None
        except (UnidentifiedImageError, OSError, ValueError, SyntaxError):
            raise OcrError(Reason.IMAGE_UNREADABLE) from None

    @staticmethod
    def _prepare(img):
        from PIL import Image, ImageOps, ImageStat

        g = ImageOps.grayscale(img)
        if ImageStat.Stat(g).mean[0] < 110:  # tema escuro: texto claro em fundo escuro
            g = ImageOps.invert(g)
        g = ImageOps.autocontrast(g, cutoff=1)
        side = max(g.size)
        if side < UPSCALE_BELOW_PX:
            factor = min(3.0, MAX_UPSCALED_SIDE / side, UPSCALE_BELOW_PX * 2 / side)
            g = g.resize((int(g.width * factor), int(g.height * factor)), Image.LANCZOS)
        return g

    def _remaining(self, deadline: float) -> float:
        left = deadline - time.monotonic()
        if left <= 0.2:
            raise OcrError(Reason.OCR_TIMEOUT)
        return left

    def _run(self, img, deadline: float) -> Tuple[str, int, int]:
        """Um passe de OCR. Devolve (texto, palavras, palavras confiáveis)."""
        import pytesseract

        timeout = self._remaining(deadline)
        try:
            if self.backend == "presidio":
                from presidio_image_redactor import TesseractOCR  # import pesado; só para comparação
                d = TesseractOCR().perform_ocr(img, lang=OCR_LANG, config=self._config("--psm 3"), timeout=timeout)
            else:
                d = pytesseract.image_to_data(img, lang=OCR_LANG, config=self._config("--psm 3"),
                                              output_type=pytesseract.Output.DICT, timeout=timeout)
        except RuntimeError as exc:
            if "timeout" in str(exc).lower():
                raise OcrError(Reason.OCR_TIMEOUT) from None
            raise OcrError(Reason.OCR_FAILED) from None
        except pytesseract.TesseractError:
            raise OcrError(Reason.OCR_FAILED) from None
        return _text_from_data(d)

    def _orientation(self, img, deadline: float) -> int:
        import pytesseract

        try:
            osd = pytesseract.image_to_osd(img, config=self._config("--psm 0"), output_type=pytesseract.Output.DICT,
                                           timeout=self._remaining(deadline))
            return int(osd.get("rotate", 0)) if float(osd.get("orientation_conf", 0)) >= 1.0 else 0
        except OcrError:
            raise
        except Exception:  # noqa: BLE001 - pouco texto para estimar: segue sem girar
            return 0

    def _ocr(self, img, deadline: float) -> OcrOutcome:
        prepared = self._prepare(img)
        text, words, good = self._run(prepared, deadline)
        out = OcrOutcome(text, words, good)
        if words >= 3 and good < words * MIN_GOOD_WORDS_RATIO:
            # Texto de baixa confiança: talvez girado. Detecta a orientação e tenta de novo.
            angles = [a for a in (self._orientation(prepared, deadline),) if a]
            for angle in angles or (90, 270, 180):
                rotated = prepared.rotate(-angle, expand=True)  # rotate do OSD é no sentido horário
                t2, w2, g2 = self._run(rotated, deadline)
                out.passes += 1
                # fica com o passe mais confiável (texto de passe errado vira lixo e gera falso positivo)
                if g2 > out.good_words:
                    out = OcrOutcome(t2, w2, g2, rotated=angle, passes=out.passes)
                if w2 >= 3 and g2 >= w2 * MIN_GOOD_WORDS_RATIO:
                    break
        return out


def _text_from_data(d: dict) -> Tuple[str, int, int]:
    """Reconstrói o texto por linha a partir do dicionário do image_to_data."""
    lines: dict = {}
    words = good = 0
    for i, w in enumerate(d.get("text", [])):
        w = (w or "").strip()
        if not w:
            continue
        words += 1
        try:
            conf = float(d["conf"][i])
        except (KeyError, ValueError, TypeError):
            conf = -1
        if conf >= 60 and sum(ch.isalnum() for ch in w) >= 3:
            good += 1
        key = (d["block_num"][i], d["par_num"][i], d["line_num"][i])
        lines.setdefault(key, []).append(w)
    return "\n".join(" ".join(ws) for ws in lines.values()), words, good


# ------------------------------------------------------------ temporários
def prepare_temp_dir(path: Path) -> None:
    """Diretório só do agente; o Tesseract também grava nele (tempfile.tempdir).

    Windows: herda a ACL de %ProgramData%\\AI-DLP (SYSTEM e Administradores,
    aplicada pelo instalador). Unix: 0700. Restos de execuções anteriores são
    apagados na inicialização.
    """
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(path, 0o700)
    for old in path.glob("*"):
        _remove(old)
    # pytesseract usa tempfile.NamedTemporaryFile sem dir: aponta para cá
    tempfile.tempdir = str(path)


def _write_private(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _remove(path: Path) -> None:
    try:
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink(missing_ok=True)
    except OSError:
        pass


def leftover_files(path: Path) -> List[str]:
    return [p.name for p in Path(path).glob("*")]
