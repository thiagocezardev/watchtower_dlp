"""Gráficos em SVG gerados no servidor (sem JS de terceiros, compatível com a CSP).

Regras de forma (skill de dataviz): uma cor por gráfico (verde escuro PUBLIC
#6e9e26, validado para daltonismo e contraste), barras finas com ponta
arredondada de 4px ancorada na base, 2px de espaço entre barras, grade
discreta, rótulos em cor de texto, valor visível nas barras ranqueadas e
dica (tooltip) ao passar o mouse via data-tip (static/charts.js).
Cada gráfico vem com uma tabela equivalente (ver templates).
"""
from __future__ import annotations

import math

from markupsafe import Markup, escape

BAR = "#6e9e26"
GRID = "#e6e7e4"
INK = "#494949"
INK_SOFT = "#6b6b6b"
FONT = 'font-family="Inter,system-ui,sans-serif"'


def nice_max(v: int) -> int:
    if v <= 4:
        return 4
    exp = 10 ** int(math.floor(math.log10(v)))
    for m in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if v <= m * exp:
            top = m * exp
            return int(top) if top >= 4 else 4
    return v


def fmt(n) -> str:
    return f"{int(n):,}".replace(",", ".")


def _top_rounded(x, y, w, h, r=4.0) -> str:
    r = max(0.0, min(r, w / 2, h))
    return (f"M{x:.1f},{y + h:.1f}V{y + r:.1f}Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f}"
            f"H{x + w - r:.1f}Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f}V{y + h:.1f}Z")


def _right_rounded(x, y, w, h, r=4.0) -> str:
    r = max(0.0, min(r, h / 2, w))
    return (f"M{x:.1f},{y:.1f}H{x + w - r:.1f}Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f}"
            f"V{y + h - r:.1f}Q{x + w:.1f},{y + h:.1f} {x + w - r:.1f},{y + h:.1f}H{x:.1f}Z")


def columns(points: list[tuple[str, int]], *, title: str, unit: str = "eventos", height: int = 180,
            width: int = 1080, ymax: int | None = None, compact: bool = False) -> Markup:
    """Colunas verticais (série temporal). points = [(rótulo, valor)]."""
    left, right, top, bottom = (40, 8, 10, 24) if not compact else (30, 4, 8, 22)
    pw, ph = width - left - right, height - top - bottom
    n = max(1, len(points))
    top_v = nice_max(ymax if ymax is not None else max([v for _, v in points] + [0]))
    slot = pw / n
    bw = max(1.0, slot - 2)  # 2px de espaço entre barras
    out = [f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}" {FONT}>']
    for i in range(3):  # grade: 0, metade, topo
        v = top_v * i / 2
        y = top + ph - ph * i / 2
        out.append(f'<line x1="{left}" x2="{width - right}" y1="{y:.1f}" y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>')
        out.append(f'<text x="{left - 6}" y="{y + 4:.1f}" text-anchor="end" font-size="11" fill="{INK_SOFT}">{fmt(v)}</text>')
    step = max(1, math.ceil(n / (4 if compact else 12)))
    for i, (label, v) in enumerate(points):
        x = left + i * slot + 1
        tip = escape(f"{label}: {fmt(v)} {unit}")
        if v > 0:
            h = max(2.0, ph * v / top_v)
            out.append(f'<path d="{_top_rounded(x, top + ph - h, bw, h)}" fill="{BAR}"/>')
        # alvo de mouse maior que a barra (coluna inteira)
        out.append(f'<rect class="hit" x="{x - 1:.1f}" y="{top}" width="{slot:.1f}" height="{ph}" fill="transparent" data-tip="{tip}"/>')
        if i % step == 0 or i == n - 1:
            out.append(f'<text x="{x + bw / 2:.1f}" y="{height - 5}" text-anchor="middle" font-size="11" fill="{INK_SOFT}">{escape(label)}</text>')
    out.append("</svg>")
    return Markup("".join(out))


def ranked(items: list[tuple[str, int]], *, title: str, unit: str = "eventos", labels: dict | None = None,
           width: int = 420, link: str | None = None) -> Markup:
    """Barras horizontais ranqueadas com valor visível. link: URL com {key} para filtrar."""
    labels = labels or {}
    row, bar_h, label_w, val_w = 28, 12, 150, 56
    height = max(row, row * len(items)) + 4
    pw = width - label_w - val_w
    top_v = max([v for _, v in items] + [1])
    out = [f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}" {FONT}>']
    for i, (key, v) in enumerate(items):
        y = 4 + i * row
        name = labels.get(key, key)
        short = name if len(name) <= 22 else name[:21] + "…"
        w = max(2.0, pw * v / top_v)
        tip = escape(f"{name}: {fmt(v)} {unit}")
        g_open = f'<a href="{escape(link.format(key=key))}">' if link else ""
        g_close = "</a>" if link else ""
        out.append(g_open)
        out.append(f'<text x="0" y="{y + bar_h - 1}" font-size="12" fill="{INK}">{escape(short)}</text>')
        out.append(f'<path d="{_right_rounded(label_w, y + 1, w, bar_h)}" fill="{BAR}"/>')
        out.append(f'<text x="{label_w + w + 6:.1f}" y="{y + bar_h - 1}" font-size="12" fill="{INK}" font-weight="600">{fmt(v)}</text>')
        out.append(f'<rect class="hit" x="0" y="{y - 6}" width="{width}" height="{row}" fill="transparent" data-tip="{tip}"/>')
        out.append(g_close)
    out.append("</svg>")
    return Markup("".join(out))
