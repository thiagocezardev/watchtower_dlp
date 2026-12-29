"""Protocolo de mensagens entre extensão → native host → serviço.

Enquadramento idêntico ao Native Messaging do Chromium: 4 bytes de tamanho
(uint32 little-endian) + JSON UTF-8. O mesmo formato é usado no pipe local,
então o native host só repassa os quadros.

Requisição:
    {"v": 1, "id": "<até 64 chars>",
     "type": "scan_text" | "scan_image" | "scan_file" | "fetch_output" | "health" | "report",
     "payload": {...}}

A cópia sanitizada de um arquivo pode passar do limite de 1 MB por mensagem
do Native Messaging (serviço → extensão): ``scan_file`` devolve só a decisão
e o tamanho, e a extensão busca a cópia em partes com ``fetch_output``.
Resposta:
    {"v": 1, "id": "...", "ok": true,  "result": {...}}
    {"v": 1, "id": "...", "ok": false, "error": "<CODIGO>"}
"""
from __future__ import annotations

import json
import struct
from typing import Any, BinaryIO, Dict, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

PROTOCOL_VERSION = 1
_LEN = struct.Struct("<I")


class ProtocolError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ------------------------------------------------------------------ framing
def encode(obj: Dict[str, Any]) -> bytes:
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return _LEN.pack(len(data)) + data


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def read_frame(stream: BinaryIO, max_bytes: int) -> Optional[bytes]:
    """Lê um quadro. None em fim de fluxo limpo; ProtocolError se inválido."""
    header = _read_exact(stream, 4)
    if not header:
        return None
    if len(header) < 4:
        raise ProtocolError("TRUNCATED_FRAME")
    (size,) = _LEN.unpack(header)
    if size == 0 or size > max_bytes:
        raise ProtocolError("MESSAGE_TOO_LARGE" if size else "EMPTY_FRAME")
    body = _read_exact(stream, size)
    if len(body) < size:
        raise ProtocolError("TRUNCATED_FRAME")
    return body


def write_frame(stream: BinaryIO, obj: Dict[str, Any]) -> None:
    stream.write(encode(obj))
    stream.flush()


# ------------------------------------------------------------------ schemas
class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScanTextPayload(_Strict):
    text: str
    application: str = Field(..., pattern=r"^[a-z0-9_-]{1,32}$")
    destination: str = Field(..., min_length=1, max_length=253)
    # prompt/output/action: ferramentas instaladas (hooks); message/paste/file: extensão
    channel: Literal["message", "paste", "file", "prompt", "output", "action"] = "message"


class ScanImagePayload(_Strict):
    # imagem em base64 (sem prefixo data:); o tipo é conferido pelos bytes, não pelo nome
    data: str = Field(..., min_length=8, max_length=16 * 1024 * 1024)
    application: str = Field(..., pattern=r"^[a-z0-9_-]{1,32}$")
    destination: str = Field(..., min_length=1, max_length=253)
    channel: Literal["file", "image"] = "file"


MAX_FILE_B64 = 48 * 1024 * 1024  # arquivo de até ~35 MB em base64 (limite real: inspection.max_file_size_mb)
OUTPUT_CHUNK = 512 * 1024        # bytes por parte (≈700 KB em base64, abaixo de 1 MB)


class ScanFilePayload(_Strict):
    data: str = Field(..., min_length=4, max_length=MAX_FILE_B64)
    # nome do arquivo: só dica de formato (.csv, .tsv); nunca vai para log ou evento
    name: str = Field("", max_length=255)
    application: str = Field(..., pattern=r"^[a-z0-9_-]{1,32}$")
    destination: str = Field(..., min_length=1, max_length=253)
    channel: Literal["file", "image", "paste"] = "file"


class FetchOutputPayload(_Strict):
    scan_id: str = Field(..., pattern=r"^[0-9a-f-]{36}$")
    offset: int = Field(0, ge=0)


REPORT_KINDS = (
    "AGENT_UNAVAILABLE_BLOCK",     # extensão bloqueou porque o agente não respondeu
    "UNSUPPORTED_UPLOAD_BLOCKED",  # anexo de tipo não suportado bloqueado
    "INTERCEPTION_FAILED",         # interface do site mudou; envio não pôde ser interceptado
    "POSSIBLE_BYPASS",             # tentativa de contornar a inspeção
    "USER_OVERRIDE_DENIED",        # usuário tentou forçar envio de conteúdo bloqueado
)


class ReportPayload(_Strict):
    kind: Literal[REPORT_KINDS]  # type: ignore[valid-type]
    application: str = Field(..., pattern=r"^[a-z0-9_-]{1,32}$")
    destination: str = Field(..., min_length=1, max_length=253)
    channel: Literal["message", "paste", "file", "image", "unknown"] = "unknown"


class Request(_Strict):
    v: Literal[1]
    id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    type: Literal["scan_text", "scan_image", "scan_file", "fetch_output", "health", "report", "client_config"]
    payload: Dict[str, Any] = Field(default_factory=dict)


def parse_request(body: bytes) -> Request:
    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ProtocolError("INVALID_JSON") from None
    try:
        return Request.model_validate(obj)
    except ValidationError:
        raise ProtocolError("INVALID_REQUEST") from None


def ok(req_id: str, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "id": req_id, "ok": True, "result": result}


def error(req_id: Optional[str], code: str) -> Dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "id": req_id, "ok": False, "error": code}
