"""Catálogo de destinos de IA (Fase 8).

Cada destino (site, API, CLI, IDE, app) recebe um tratamento:
  protect  - extensão do navegador inspeciona (sites com adaptador)
  hook     - ganchos gerenciados da ferramenta instalada (Fase 7)
  gateway  - roteamento por gateway corporativo (uso com chave da empresa)
  block    - bloqueio (Edge, firewall/DNS)
  monitor  - só inventário/observação

O ciclo com IA é o mesmo das regras: exportar .md -> IA pesquisa e propõe
blocos ```aidlp-destination``` -> importar com validação -> aprovar.
Nada entra aprovado pela importação; nada é apagado.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

import regex
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Agent, Destination, DomainObservation, utcnow

FORMAT = "aidlp-destinations/1"
KINDS = ("web", "api", "cli", "ide", "desktop")
TREATMENTS = ("protect", "hook", "gateway", "block", "monitor")
STATUSES = ("proposed", "approved", "rejected")
KEY_RE = regex.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
HOST_RE = regex.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})+$")
PATH_RE = regex.compile(r"^\{(?:home|pf)\}[/\\][^\0<>|\"*?]{1,250}$")
MAX_MD_BYTES = 2 * 1024 * 1024
FIELDS = ("key", "name", "vendor", "kind", "domains", "api_hosts", "paths", "treatment", "data_policy", "notes")

# Sites com adaptador próprio na extensão (o resto ainda não tem cobertura técnica pela extensão).
EXTENSION_ADAPTERS = {"chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com"}
# Ferramentas com hook implementado.
HOOK_TOOLS = {"claude-code"}
# Domínios grandes demais para bloquear/proteger inteiros (pegariam e-mail, documentos, buscas...).
BROAD_DOMAINS = {"google.com", "googleapis.com", "microsoft.com", "live.com", "office.com", "github.com",
                 "githubusercontent.com", "amazonaws.com", "cloudfront.net", "azure.com", "apple.com", "meta.com",
                 "facebook.com", "huggingface.co", "openai.com", "anthropic.com", "cloudflare.com", "akamai.net"}

LABELS = {
    "kind": {"web": "Site", "api": "API", "cli": "Terminal (CLI)", "ide": "Editor (IDE)", "desktop": "App de desktop"},
    "treatment": {"protect": "Proteger (extensão)", "hook": "Proteger (hook)", "gateway": "Gateway",
                  "block": "Bloquear", "monitor": "Só monitorar"},
    "status": {"proposed": "Proposto", "approved": "Aprovado", "rejected": "Rejeitado"},
}

# Sugestão inicial: só os 4 já cobertos vêm aprovados; o resto é proposta a revisar.
SEED: List[dict] = [
    {"key": "chatgpt-web", "name": "ChatGPT", "vendor": "OpenAI", "kind": "web", "treatment": "protect",
     "status": "approved", "domains": ["chatgpt.com", "chat.openai.com"], "api_hosts": []},
    {"key": "claude-web", "name": "Claude (site)", "vendor": "Anthropic", "kind": "web", "treatment": "protect",
     "status": "approved", "domains": ["claude.ai"], "api_hosts": []},
    {"key": "gemini-web", "name": "Gemini (site)", "vendor": "Google", "kind": "web", "treatment": "protect",
     "status": "approved", "domains": ["gemini.google.com"], "api_hosts": []},
    {"key": "claude-code", "name": "Claude Code", "vendor": "Anthropic", "kind": "cli", "treatment": "hook",
     "status": "approved", "domains": [], "api_hosts": ["api.anthropic.com"],
     "paths": ["{home}/.local/bin/claude.exe", "{home}/AppData/Roaming/npm/claude.cmd", "{home}/.claude/settings.json",
               "{home}/.claude.json"]},
    {"key": "codex", "name": "OpenAI Codex CLI", "vendor": "OpenAI", "kind": "cli", "treatment": "monitor",
     "api_hosts": ["api.openai.com"], "paths": ["{home}/.codex/config.toml", "{home}/AppData/Roaming/npm/codex.cmd"]},
    {"key": "gemini-cli", "name": "Gemini CLI", "vendor": "Google", "kind": "cli", "treatment": "monitor",
     "api_hosts": ["generativelanguage.googleapis.com"],
     "paths": ["{home}/.gemini/settings.json", "{home}/AppData/Roaming/npm/gemini.cmd"]},
    {"key": "cursor", "name": "Cursor", "vendor": "Anysphere", "kind": "ide", "treatment": "monitor",
     "domains": ["cursor.com"], "api_hosts": ["cursor.sh"],
     "paths": ["{home}/AppData/Local/Programs/cursor/Cursor.exe", "{home}/.cursor/argv.json"]},
    {"key": "kimi-web", "name": "Kimi (site)", "vendor": "Moonshot AI", "kind": "web", "treatment": "block",
     "domains": ["kimi.com", "kimi.moonshot.cn"], "api_hosts": []},
    {"key": "kimi-code", "name": "Kimi Code CLI", "vendor": "Moonshot AI", "kind": "cli", "treatment": "block",
     "api_hosts": ["api.moonshot.ai", "api.kimi.com"],
     "paths": ["{home}/.kimi-code/config.toml", "{home}/.kimi/config.toml"]},
    {"key": "deepseek-web", "name": "DeepSeek", "vendor": "DeepSeek", "kind": "web", "treatment": "block",
     "domains": ["chat.deepseek.com"], "api_hosts": ["api.deepseek.com"]},
    {"key": "perplexity-web", "name": "Perplexity", "vendor": "Perplexity AI", "kind": "web", "treatment": "monitor",
     "domains": ["perplexity.ai"]},
    {"key": "copilot-web", "name": "Microsoft Copilot (site)", "vendor": "Microsoft", "kind": "web",
     "treatment": "monitor", "domains": ["copilot.microsoft.com"]},
    {"key": "mistral-web", "name": "Le Chat (Mistral)", "vendor": "Mistral AI", "kind": "web", "treatment": "monitor",
     "domains": ["chat.mistral.ai"], "api_hosts": ["api.mistral.ai"]},
    {"key": "grok-web", "name": "Grok", "vendor": "xAI", "kind": "web", "treatment": "monitor", "domains": ["grok.com"]},
    {"key": "qwen-web", "name": "Qwen Chat", "vendor": "Alibaba", "kind": "web", "treatment": "block",
     "domains": ["chat.qwen.ai"]},
    {"key": "poe-web", "name": "Poe", "vendor": "Quora", "kind": "web", "treatment": "monitor", "domains": ["poe.com"]},
]


# ------------------------------------------------------------- validação
def clean(data: dict) -> Tuple[dict, List[str], List[str]]:
    """Normaliza um destino. Devolve (dados, erros, avisos)."""
    errs: List[str] = []
    warns: List[str] = []

    def lst(v, lower=True):
        if isinstance(v, str):
            v = [x for x in v.replace(",", "\n").splitlines()]
        if not isinstance(v, list):
            return []
        out = []
        for x in v:
            x = str(x).strip()
            if lower:
                x = x.lower().removeprefix("https://").removeprefix("http://").split("/")[0].removeprefix("*.").rstrip(".")
            if x and x not in out:
                out.append(x)
        return out[:50]

    d = {
        "key": str(data.get("key", "")).strip().lower()[:32],
        "name": str(data.get("name", "")).strip()[:80],
        "vendor": str(data.get("vendor", "")).strip()[:80],
        "kind": str(data.get("kind", "")).strip().lower(),
        "domains": lst(data.get("domains")),
        "api_hosts": lst(data.get("api_hosts")),
        "paths": [p.replace("\\", "/") for p in lst(data.get("paths"), lower=False)][:20],
        "treatment": str(data.get("treatment", "")).strip().lower(),
        "data_policy": str(data.get("data_policy", "")).strip()[:2000],
        "notes": str(data.get("notes", "")).strip()[:2000],
    }
    if not KEY_RE.match(d["key"]):
        errs.append("Identificador: 2 a 32 caracteres, letras minúsculas, números e hífen (ex.: kimi-web).")
    if not d["name"]:
        errs.append("Nome é obrigatório.")
    if d["kind"] not in KINDS:
        errs.append("Tipo inválido (web, api, cli, ide, desktop).")
    if d["treatment"] not in TREATMENTS:
        errs.append("Tratamento inválido (protect, hook, gateway, block, monitor).")
    for h in d["domains"] + d["api_hosts"]:
        if not HOST_RE.match(h):
            errs.append(f"Domínio inválido: {h}")
        elif h in BROAD_DOMAINS:
            warns.append(f"{h} é amplo demais: bloquear ou proteger o domínio inteiro afeta outros serviços. "
                         "Use o subdomínio específico (ex.: gemini.google.com).")
    for p in d["paths"]:
        if not PATH_RE.match(p) or ".." in p:
            errs.append(f"Caminho de inventário inválido: {p} (use {{home}}/... ou {{pf}}/...)")
    if not (d["domains"] or d["api_hosts"] or d["paths"]):
        errs.append("Informe ao menos um domínio, host de API ou caminho de instalação.")
    if d["treatment"] == "protect" and d["kind"] == "web" and not (set(d["domains"]) & EXTENSION_ADAPTERS):
        warns.append("A extensão ainda não tem adaptador para este site: 'proteger' não terá efeito até existir "
                     "um adaptador. Até lá, considere bloquear ou monitorar.")
    if d["treatment"] == "hook" and d["key"] not in HOOK_TOOLS:
        warns.append("Ainda não há hook para esta ferramenta (hoje: Claude Code).")
    if d["treatment"] == "gateway":
        warns.append("Gateway só funciona com chave de API da empresa; logins pessoais vão direto ao fornecedor.")
    return d, errs, warns


def coverage(d: Destination) -> str:
    """Situação técnica real do tratamento escolhido."""
    if d.status != "approved":
        return "—"
    if d.treatment == "block":
        return "bloqueio exportável"
    if d.treatment == "protect":
        return "coberto" if set(d.domains or []) & EXTENSION_ADAPTERS else "sem adaptador"
    if d.treatment == "hook":
        return "coberto" if d.key in HOOK_TOOLS else "sem hook"
    if d.treatment == "gateway":
        return "planejado"
    return "inventário"


def seed(db: Session) -> int:
    if db.scalar(select(func.count(Destination.id))):
        return 0
    for s in SEED:
        data, _, _ = clean(s)
        db.add(Destination(**data, status=s.get("status", "proposed"), source="sugestao", updated_by="sistema"))
    return len(SEED)


# ----------------------------------------------------- distribuição
def bundle_catalog(db: Session) -> dict:
    """Parte do pacote assinado que vai para os agentes (só aprovados)."""
    rows = db.scalars(select(Destination).where(Destination.status == "approved").order_by(Destination.key)).all()
    dests = sorted({h for d in rows if d.treatment in ("protect", "hook", "gateway") for h in (d.domains or []) + (d.api_hosts or [])})
    tools = [{"key": d.key, "name": d.name, "paths": list(d.paths), "protection": d.treatment}
             for d in rows if d.paths]
    return {"destinations": dests, "tools": tools}


def blocked_hosts(db: Session) -> List[Tuple[str, str]]:
    rows = db.scalars(select(Destination).where(Destination.status == "approved", Destination.treatment == "block")
                      .order_by(Destination.key)).all()
    out, seen = [], set()
    for d in rows:
        for h in (d.domains or []) + (d.api_hosts or []):
            if h not in seen:
                seen.add(h)
                out.append((h, d.name))
    return out


def export_blocklist_txt(db: Session) -> str:
    return "".join(f"{h}\n" for h, _ in blocked_hosts(db))


def export_edge_reg(db: Session) -> str:
    """Política URLBlocklist do Edge (máquina). Valores numerados 1, 2, 3..."""
    lines = ["Windows Registry Editor Version 5.00", "",
             "; AI-DLP: sites de IA bloqueados no Microsoft Edge (politica URLBlocklist).",
             "; Atencao: substitui a lista inteira desta chave. Se ja houver uma URLBlocklist por GPO, junte as listas.",
             "[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Edge\\URLBlocklist]",
             "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Edge\\URLBlocklist]"]
    for i, (h, _) in enumerate(blocked_hosts(db), 1):
        lines.append(f'"{i}"="{h}"')
    return "\r\n".join(lines) + "\r\n"


def export_mikrotik(db: Session) -> str:
    """Script RouterOS 7: o DNS do roteador responde NXDOMAIN para o domínio e subdomínios."""
    out = ["# AI-DLP: bloqueio de destinos de IA por DNS (RouterOS 7).",
           "# Requisitos: as estacoes precisam usar o DNS do roteador (/ip dns allow-remote-requests=yes,",
           "# DHCP entregando o roteador como DNS) e o DNS criptografado do navegador (DoH) precisa estar",
           "# desativado por politica, senao o bloqueio e contornado. VPNs com saida propria tambem contornam.",
           "# Remover tudo: /ip dns static remove [find comment~\"AI-DLP\"]",
           "/ip dns static"]
    for h, name in blocked_hosts(db):
        safe = name.replace('"', "'")
        out.append(f'add name={h} type=NXDOMAIN match-subdomain=yes comment="AI-DLP: {safe}"')
    return "\n".join(out) + "\n"


# ------------------------------------------------------------ observações
def import_observations(db: Session, text: str, source: str) -> Tuple[int, List[str]]:
    """CSV/TXT de domínios vistos (domínio[,contagem]). Agrega por domínio."""
    counts: Dict[str, int] = {}
    errors: List[str] = []
    for i, row in enumerate(csv.reader(io.StringIO(text)), 1):
        if not row or not row[0].strip() or row[0].strip().startswith("#"):
            continue
        dom = row[0].strip().lower().removeprefix("*.").rstrip(".")
        if i == 1 and not HOST_RE.match(dom):
            continue  # cabeçalho
        if not HOST_RE.match(dom):
            if len(errors) < 5:
                errors.append(f"Linha {i}: domínio inválido.")
            continue
        try:
            n = int(row[1]) if len(row) > 1 and row[1].strip() else 1
        except ValueError:
            n = 1
        counts[dom] = counts.get(dom, 0) + max(0, n)
        if len(counts) > 50000:
            errors.append("Mais de 50.000 domínios: o restante foi ignorado.")
            break
    src = source.strip()[:64] or "importado"
    db.execute(DomainObservation.__table__.delete().where(DomainObservation.source == src))
    for dom, n in counts.items():
        db.add(DomainObservation(domain=dom, count=n, source=src))
    return len(counts), errors


def _known_hosts(db: Session) -> set:
    hs = set()
    for d in db.scalars(select(Destination)):
        hs.update(d.domains or [])
        hs.update(d.api_hosts or [])
    return hs


def _covered(host: str, known: set) -> bool:
    return any(host == k or host.endswith("." + k) for k in known)


def unclassified(db: Session, limit: int = 300) -> List[Tuple[str, int]]:
    known = _known_hosts(db)
    agg: Dict[str, int] = {}
    for o in db.scalars(select(DomainObservation)):
        if not _covered(o.domain, known):
            agg[o.domain] = agg.get(o.domain, 0) + o.count
    return sorted(agg.items(), key=lambda x: (-x[1], x[0]))[:limit]


def inventory_summary(db: Session) -> List[dict]:
    """Ferramentas encontradas nas máquinas (agregado: máquinas, protegidas)."""
    agg: Dict[str, dict] = {}
    for a in db.scalars(select(Agent).where(Agent.revoked.is_(False))):
        for t in a.ai_tools or []:
            k = str(t.get("key", ""))[:32]
            if not k:
                continue
            e = agg.setdefault(k, {"key": k, "name": str(t.get("name", k))[:64], "machines": 0, "protected": 0,
                                   "unprotected_hosts": []})
            e["machines"] += 1
            if t.get("protected"):
                e["protected"] += 1
            elif len(e["unprotected_hosts"]) < 50:
                e["unprotected_hosts"].append(a.hostname)
    return sorted(agg.values(), key=lambda e: (-e["machines"], e["key"]))


# ----------------------------------------------------------------- .md
def _dest_dict(d: Destination) -> dict:
    return {k: getattr(d, k) for k in FIELDS} | {"status": d.status}


def export_md(db: Session, user: str = "") -> str:
    rows = db.scalars(select(Destination).order_by(Destination.status, Destination.key)).all()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out: List[str] = []
    w = out.append
    w("# Catálogo de destinos de IA — AI-DLP")
    w("")
    w(f"<!-- formato: {FORMAT} · exportado em {now}{' por ' + user if user else ''} -->")
    w("")
    w("> Este arquivo não contém dados de pessoas nem conteúdo de mensagens: só nomes de serviços, domínios e "
      "contagens agregadas. Pode ser enviado a uma IA aprovada pela empresa.")
    w("")
    w("## 1. Instruções para a IA")
    w("")
    w("Você ajuda a equipe de Segurança da Informação de uma empresa brasileira a mapear **ferramentas de "
      "inteligência artificial** por onde colaboradores podem enviar dados da empresa (sites de chat, APIs, "
      "assistentes de código em terminal e IDE, apps de desktop, extensões, tradutores e transcritores com IA).")
    w("")
    w("Faça o seguinte:")
    w("")
    w("1. Revise o catálogo atual (seção 3) e corrija domínios, hosts de API ou caminhos de instalação que "
      "estejam incompletos ou errados. Para alterar, devolva o bloco com o mesmo `key`.")
    w("2. Classifique os domínios observados na rede que ainda não estão no catálogo (seção 4): para cada um que "
      "for serviço de IA, crie um destino. Ignore os que não forem de IA.")
    w("3. Considere as ferramentas encontradas nas máquinas (seção 5).")
    w("4. Proponha outros serviços de IA relevantes no Brasil que faltem, principalmente os que guardam ou usam "
      "os dados enviados para treinar modelos.")
    w("5. Para cada destino, sugira o tratamento e explique em `notes` o motivo e as fontes (documentação oficial "
      "do fornecedor). Em `data_policy`, resuma país de processamento, retenção e uso para treino, se souber.")
    w("6. **Não invente domínios.** Se não tiver certeza de um domínio ou caminho, não inclua e diga isso em `notes`.")
    w("")
    w("Formato (a importação recusa o que não seguir): um bloco de código com a linguagem `aidlp-destination` por "
      "destino, contendo um objeto JSON:")
    w("")
    w("- `key`: 2 a 32 caracteres, minúsculas, números e hífen (ex.: `kimi-web`). `name`, `vendor`.")
    w(f"- `kind`: {', '.join(KINDS)}. `treatment`: protect (inspecionar pela extensão do navegador), hook "
      "(ganchos da ferramenta instalada), gateway (roteamento por gateway com chave da empresa), block (bloquear), "
      "monitor (só acompanhar).")
    w("- `domains`: domínios da interface (sem `https://`, sem caminho, sem `*`); `api_hosts`: hosts de API; "
      "`paths`: arquivos que indicam a instalação, relativos a `{home}` (perfil do usuário no Windows) ou `{pf}` "
      "(Program Files), ex.: `{home}/.kimi-code/config.toml`.")
    w("- Prefira o subdomínio específico: `gemini.google.com`, nunca `google.com`.")
    w("- O status (aprovado, proposto) é decidido pela empresa: não precisa informar.")
    w("")
    w("## 2. Situação técnica de cada tratamento")
    w("")
    w(f"- `protect`: a extensão tem adaptador hoje só para {', '.join(sorted(EXTENSION_ADAPTERS))}.")
    w(f"- `hook`: implementado para {', '.join(sorted(HOOK_TOOLS))} (login pessoal).")
    w("- `block`: o painel gera a política de bloqueio do Microsoft Edge e um script de DNS para o roteador MikroTik.")
    w("")
    w("## 3. Catálogo atual")
    w("")
    for d in rows:
        w(f"### {d.name} ({LABELS['status'][d.status].lower()})")
        w("")
        w(f"```aidlp-destination\n{json.dumps(_dest_dict(d), ensure_ascii=False, indent=2)}\n```")
        w("")
    w("<!-- Destinos novos: acrescente blocos aidlp-destination abaixo desta linha. -->")
    w("")
    w("## 4. Domínios observados na rede, ainda não classificados")
    w("")
    unc = unclassified(db, 200)
    if unc:
        w("| Domínio | Acessos |")
        w("|---|---|")
        for h, n in unc:
            w(f"| {h} | {n} |")
    else:
        w("_Nenhum log de firewall/proxy importado ainda._")
    w("")
    w("## 5. Ferramentas encontradas nas máquinas")
    w("")
    inv = inventory_summary(db)
    if inv:
        w("| Ferramenta | Máquinas | Com proteção |")
        w("|---|---|---|")
        for e in inv:
            w(f"| {e['name']} (`{e['key']}`) | {e['machines']} | {e['protected']} |")
    else:
        w("_Nenhum agente informou ferramentas ainda._")
    w("")
    return "\n".join(out)


_BLOCK = regex.compile(r"^```[ \t]*aidlp-destination[ \t]*\n(.*?)^```[ \t]*$", regex.MULTILINE | regex.DOTALL)


def parse_md(text: str) -> Tuple[List[dict], List[str]]:
    if len(text.encode("utf-8")) > MAX_MD_BYTES:
        return [], [f"Arquivo maior que {MAX_MD_BYTES // 1024 // 1024} MB."]
    items, errors = [], []
    for m in _BLOCK.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        try:
            obj = json.loads(m.group(1))
        except json.JSONDecodeError as exc:
            errors.append(f"Linha {line}: JSON inválido ({exc.msg}).")
            continue
        for o in obj if isinstance(obj, list) else [obj]:
            if isinstance(o, dict):
                o["_line"] = line
                items.append(o)
            else:
                errors.append(f"Linha {line}: cada destino precisa ser um objeto JSON.")
    if not items and not errors:
        errors.append("Nenhum bloco aidlp-destination encontrado no arquivo.")
    return items[:500], errors


def evaluate(db: Session, items: List[dict]) -> List[dict]:
    existing = {d.key: d for d in db.scalars(select(Destination))}
    host_owner = {}
    for d in existing.values():
        for h in (d.domains or []) + (d.api_hosts or []):
            host_owner[h] = d.key
    out, seen = [], set()
    for raw in items:
        line = raw.pop("_line", None)
        raw.pop("status", None)  # status é decisão da empresa
        data, errs, warns = clean(raw)
        item = {"key": data["key"], "line": line, "data": data, "errors": errs, "warnings": warns}
        if data["key"] in seen:
            item["status"] = "duplicado"
            item["errors"] = ["Mesmo key aparece mais de uma vez; só o primeiro vale."]
        else:
            seen.add(data["key"])
            cur = existing.get(data["key"])
            if cur is None:
                item["status"] = "novo"
            elif all(getattr(cur, k) == data[k] for k in FIELDS):
                item["status"] = "sem mudança"
            else:
                item["status"] = "alterado"
                item["before"] = _dest_dict(cur)
            for h in data["domains"] + data["api_hosts"]:
                owner = host_owner.get(h)
                if owner and owner != data["key"]:
                    item["warnings"].append(f"{h} já pertence a '{owner}'.")
        out.append(item)
    return out


def apply(db: Session, report: List[dict], accepted: Iterable[str], user: str) -> Dict[str, int]:
    """Grava os aceitos. Novos entram como 'proposto'; alterados mantêm o status
    atual, exceto aprovados que voltam a 'proposto' se o tratamento mudar."""
    accepted = set(accepted)
    counts = {"created": 0, "updated": 0}
    for item in report:
        if item["key"] not in accepted or item["errors"] or item["status"] not in ("novo", "alterado"):
            continue
        cur = db.scalars(select(Destination).where(Destination.key == item["key"])).first()
        if cur is None:
            db.add(Destination(**item["data"], status="proposed", source="importacao", updated_by=user))
            counts["created"] += 1
        else:
            if cur.status == "approved" and cur.treatment != item["data"]["treatment"]:
                cur.status = "proposed"
            for k, v in item["data"].items():
                setattr(cur, k, v)
            cur.updated_by, cur.updated_at = user, utcnow()
            counts["updated"] += 1
    return counts
