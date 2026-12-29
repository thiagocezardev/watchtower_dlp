"""Distribuição da extensão para instalação forçada por GPO (Edge/Chrome).

O navegador busca ``/ext/update.xml`` (endereço da política
ExtensionInstallForcelist) e baixa o ``.crx`` indicado ali. Os arquivos são
gerados por ``deployment/windows/build/extension_tools.py pack`` e copiados
para ``<AIDLP_DATA_DIR>/extension``. Sem autenticação: o navegador não envia
credencial, e o pacote só contém o código da extensão (nada sigiloso).
"""
from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

router = APIRouter()
CRX_NAME = re.compile(r"^ai-dlp-[0-9]+(\.[0-9]+){0,3}\.crx$")


def _dir(request: Request):
    return request.app.state.settings.data_dir / "extension"


@router.get("/ext/update.xml", include_in_schema=False)
def update_xml(request: Request):
    p = _dir(request) / "update.xml"
    if not p.is_file():
        raise HTTPException(404, "Extensão não publicada no servidor.")
    return FileResponse(p, media_type="application/xml", headers={"Cache-Control": "no-cache"})


@router.get("/ext/{name}", include_in_schema=False)
def crx(name: str, request: Request):
    if not CRX_NAME.match(name):
        raise HTTPException(404)
    p = _dir(request) / name
    if not p.is_file():
        raise HTTPException(404)
    return FileResponse(p, media_type="application/x-chrome-extension",
                        headers={"Cache-Control": "public, max-age=86400"})


def published(data_dir) -> dict | None:
    """ID e versão da extensão publicada (lidos do update.xml), para a página de GPO."""
    p = data_dir / "extension" / "update.xml"
    if not p.is_file():
        return None
    m = re.search(r"appid='([a-p]{32})'.*?version='([0-9.]+)'", p.read_text(encoding="utf-8"), re.S)
    return {"id": m.group(1), "version": m.group(2)} if m else None
