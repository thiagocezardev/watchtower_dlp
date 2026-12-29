"""Treinamento das regras com IA por meio de um arquivo .md.

Ciclo:
 1. O painel exporta um .md com: instruções para a IA, o que as regras nativas
    já cobrem, as regras próprias atuais e os casos de teste (fictícios).
 2. O administrador leva o .md a uma IA aprovada pela empresa, que devolve o
    mesmo .md com regras novas ou ajustadas e casos novos, nos blocos
    ```aidlp-rule``` e ```aidlp-case``` (JSON).
 3. A importação interpreta só esses blocos (nada é executado), valida cada
    regra (regex, risco de travamento, exemplos, falsos positivos, casos de
    teste) e mostra um relatório. Nada muda até o administrador aceitar.
 4. Aceitar cria regras novas e atualiza as escolhidas; nunca apaga nenhuma.
    A publicação para as máquinas continua sendo um passo separado.

O .md não deve conter dados reais: os casos de teste são fictícios e o
servidor não guarda conteúdo de mensagens.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

import regex
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Rule, RuleTestCase
from . import rules as rules_svc

FORMAT = "aidlp-training/1"
MAX_MD_BYTES = 2 * 1024 * 1024
MAX_RULES = 200
MAX_CASES = 2000
MAX_CASE_CHARS = 2000
EXPECTS = ("DETECT", "IGNORE")
RULE_FIELDS = ("entity", "name", "description", "patterns", "deny_list", "context", "action", "severity", "category",
               "min_score", "enabled")

_BLOCK = regex.compile(r"^```[ \t]*(aidlp-rule|aidlp-case)[ \t]*\n(.*?)^```[ \t]*$", regex.MULTILINE | regex.DOTALL)


# ------------------------------------------------------------------ exportar
def rule_to_dict(r: Rule) -> dict:
    return {k: getattr(r, k) for k in RULE_FIELDS}


def _fence(kind: str, obj) -> str:
    return f"```{kind}\n{json.dumps(obj, ensure_ascii=False, indent=2)}\n```"


def export_md(db: Session, catalog: dict, fp_corpus: Iterable[str], *, server_name: str = "", user: str = "") -> str:
    rules = db.scalars(select(Rule).order_by(Rule.entity)).all()
    cases = db.scalars(select(RuleTestCase).order_by(RuleTestCase.id)).all()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out: List[str] = []
    w = out.append
    w("# Treinamento de regras AI-DLP")
    w("")
    w(f"<!-- formato: {FORMAT} · exportado em {now}{' por ' + user if user else ''}{' · ' + server_name if server_name else ''} -->")
    w("")
    w("> **Não coloque dados reais neste arquivo.** Use apenas valores fictícios nos exemplos e casos de teste. "
      "O arquivo pode ser enviado a uma IA aprovada pela empresa.")
    w("")
    w("## 1. Instruções para a IA")
    w("")
    w("Você é um especialista em prevenção de vazamento de dados (DLP) para mensagens em português do Brasil "
      "enviadas a ferramentas de IA. Sua tarefa é **melhorar as regras de detecção abaixo** para que os casos "
      "marcados como `DETECT` sejam detectados e os marcados como `IGNORE` não sejam, sem criar falsos positivos "
      "em textos comuns de trabalho.")
    w("")
    w("Faça o seguinte:")
    w("")
    w("1. Leia o que as regras nativas já detectam (seção 2): **não duplique** essas regras.")
    w("2. Para cada caso `DETECT` que nenhuma regra cobre, crie ou ajuste uma regra própria (seção 3).")
    w("3. Sugira novos casos de teste realistas e **fictícios** (seção 4), incluindo variações de formato "
      "(com e sem separadores, maiúsculas/minúsculas, dentro de frases, em código, em JSON) e casos `IGNORE` "
      "parecidos que não podem ser bloqueados.")
    w("4. Devolva **este arquivo inteiro**, mantendo as regras atuais. Para mudar uma regra, altere o bloco dela "
      "mantendo o mesmo `entity`. Não remova regras: a importação nunca apaga nada.")
    w("")
    w("Regras do formato (a importação recusa o que não seguir):")
    w("")
    w("- Cada regra é um bloco de código com a linguagem `aidlp-rule` contendo **um objeto JSON**. "
      "Cada caso de teste é um bloco `aidlp-case` com um objeto ou uma lista de objetos JSON.")
    w(f"- `entity`: 3 a 32 caracteres, `[A-Z][A-Z0-9_]*`, diferente dos nomes nativos. `action`: {', '.join(rules_svc.ACTIONS)}. "
      f"`severity`: {', '.join(rules_svc.SEVERITIES)}. `category`: {', '.join(rules_svc.CATEGORIES)}.")
    w("- Use `BLOCK` para credenciais e segredos (a mensagem inteira não é enviada), `SANITIZE` para dados "
      "pessoais que podem ser trocados por um marcador, `REVIEW` quando houver dúvida.")
    w("- `patterns`: lista de `{\"name\", \"regex\", \"score\"}`. Expressões no módulo Python `regex`, aplicadas com "
      "IGNORECASE, MULTILINE e DOTALL. Para diferenciar maiúsculas use `(?-i:...)`. Máximo de "
      f"{rules_svc.MAX_REGEX_LEN} caracteres. Use limites (`\\b`, `(?<![\\w-])`), quantificadores com teto "
      "(`{20,64}`) e **nunca** quantificadores aninhados como `(a+)+` ou `(\\w+\\s?)*`: o servidor recusa expressões "
      "que possam travar.")
    w("- `score` de 0,1 a 1 (0,9 para formatos inequívocos; 0,6 a 0,8 quando depende de contexto). "
      "`context`: palavras que aumentam a confiança quando aparecem perto. `deny_list`: termos exatos.")
    w("- `examples`: `{\"must_match\": [...], \"must_not_match\": [...]}` com valores fictícios. "
      "A importação confere cada exemplo.")
    w("- Caso de teste: `{\"text\": \"...\", \"expect\": \"DETECT\" ou \"IGNORE\", \"entity\": \"TIPO opcional\", "
      "\"note\": \"opcional\"}`.")
    w("")
    w("## 2. O que as regras nativas já detectam")
    w("")
    w("| Tipo | O que detecta | Ação padrão |")
    w("|---|---|---|")
    for e in catalog.get("entities", []):
        w(f"| `{e['entity']}` | {e.get('description', '').replace('|', '/')} | {e.get('default', {}).get('action', '')} |")
    w("")
    w("Observação: as regras nativas incluem heurísticas (palavra-chave + valor, sequências aleatórias, senhas "
      "soltas) que não aparecem como expressão regular. Um caso `DETECT` que só as nativas pegam não precisa de "
      "regra própria; na dúvida, crie a regra própria mesmo assim.")
    w("")
    w("## 3. Regras próprias")
    w("")
    if not rules:
        w("_Nenhuma regra própria ainda. Crie as regras novas aqui._")
        w("")
    for r in rules:
        d = rule_to_dict(r)
        w(f"### {r.entity} — {r.name}")
        w("")
        w(_fence("aidlp-rule", d))
        w("")
    w("<!-- Regras novas: acrescente blocos aidlp-rule abaixo desta linha. -->")
    w("")
    w("## 4. Casos de teste")
    w("")
    if not cases:
        w("_Nenhum caso cadastrado. Acrescente blocos `aidlp-case` com exemplos fictícios._")
        w("")
    else:
        w(_fence("aidlp-case", [_case_dict(c) for c in cases]))
        w("")
    w("<!-- Casos novos: acrescente blocos aidlp-case abaixo desta linha. -->")
    w("")
    w("## 5. Frases que não podem ser bloqueadas (referência)")
    w("")
    w("Amostra do conjunto de frases de trabalho usado para medir falsos positivos. Nenhuma regra pode casar com elas.")
    w("")
    for s in list(fp_corpus)[:60]:
        w(f"- {s}")
    w("")
    return "\n".join(out)


def _case_dict(c: RuleTestCase) -> dict:
    d = {"text": c.text, "expect": c.expect}
    if c.entity:
        d["entity"] = c.entity
    if c.note:
        d["note"] = c.note
    return d


# ------------------------------------------------------------------ importar
def parse_md(text: str) -> Tuple[List[dict], List[dict], List[str]]:
    """Extrai regras e casos dos blocos ```aidlp-rule``` e ```aidlp-case```.

    Só JSON é interpretado; o resto do arquivo é ignorado.
    """
    rules: List[dict] = []
    cases: List[dict] = []
    errors: List[str] = []
    if len(text.encode("utf-8")) > MAX_MD_BYTES:
        return [], [], [f"Arquivo maior que {MAX_MD_BYTES // 1024 // 1024} MB."]
    for n, m in enumerate(_BLOCK.finditer(text), 1):
        kind, body = m.group(1), m.group(2)
        line = text.count("\n", 0, m.start()) + 1
        try:
            obj = json.loads(body)
        except json.JSONDecodeError as exc:
            errors.append(f"Linha {line}: bloco {kind} com JSON inválido ({exc.msg}, linha {exc.lineno} do bloco).")
            continue
        if kind == "aidlp-rule":
            if not isinstance(obj, dict):
                errors.append(f"Linha {line}: bloco aidlp-rule precisa ser um objeto JSON.")
                continue
            obj["_line"] = line
            rules.append(obj)
        else:
            items = obj if isinstance(obj, list) else [obj]
            for it in items:
                c = _clean_case(it)
                if isinstance(c, str):
                    errors.append(f"Linha {line}: caso de teste ignorado: {c}")
                else:
                    cases.append(c)
    if len(rules) > MAX_RULES:
        errors.append(f"Mais de {MAX_RULES} regras; só as primeiras foram consideradas.")
        rules = rules[:MAX_RULES]
    if len(cases) > MAX_CASES:
        errors.append(f"Mais de {MAX_CASES} casos; só os primeiros foram considerados.")
        cases = cases[:MAX_CASES]
    if not rules and not cases and not errors:
        errors.append("Nenhum bloco aidlp-rule ou aidlp-case encontrado no arquivo.")
    return rules, cases, errors


def _clean_case(it) -> dict | str:
    if not isinstance(it, dict):
        return "precisa ser um objeto JSON."
    text = str(it.get("text", ""))
    expect = str(it.get("expect", "")).upper()
    if not text.strip() or len(text) > MAX_CASE_CHARS:
        return f"'text' vazio ou maior que {MAX_CASE_CHARS} caracteres."
    if expect not in EXPECTS:
        return "'expect' deve ser DETECT ou IGNORE."
    ent = it.get("entity")
    ent = str(ent).strip().upper()[:40] if ent else None
    return {"text": text, "expect": expect, "entity": ent or None, "note": str(it.get("note", ""))[:300]}


def _examples(obj: dict) -> Tuple[List[str], List[str]]:
    ex = obj.get("examples") or {}
    if not isinstance(ex, dict):
        return [], []
    def lst(v):
        return [str(x)[:MAX_CASE_CHARS] for x in v][:50] if isinstance(v, list) else []
    return lst(ex.get("must_match")), lst(ex.get("must_not_match"))


def _same(a: dict, b: dict) -> bool:
    def norm(d):
        return json.dumps({k: d.get(k) for k in RULE_FIELDS if k != "enabled"}, sort_keys=True, ensure_ascii=False)
    return norm(a) == norm(b)


def evaluate(db: Session, parsed_rules: List[dict], parsed_cases: List[dict], builtin_names: List[str],
             fp_corpus: List[str]) -> dict:
    """Relatório da importação. Nada é gravado."""
    existing = {r.entity: r for r in db.scalars(select(Rule))}
    stored_cases = db.scalars(select(RuleTestCase)).all()
    known_texts = {c.text for c in stored_cases}
    all_cases = [_case_dict(c) for c in stored_cases] + [c for c in parsed_cases if c["text"] not in known_texts]

    report_rules = []
    seen = set()
    for obj in parsed_rules:
        line = obj.pop("_line", None)
        must, must_not = _examples(obj)
        inp = rules_svc.from_form(obj)
        item = {"entity": inp.entity, "name": inp.name, "line": line, "data": {k: getattr(inp, k) for k in RULE_FIELDS},
                "examples": {"must_match": must, "must_not_match": must_not}, "errors": [], "warnings": []}
        if inp.entity in seen:
            item["status"] = "duplicada"
            item["errors"].append("Mesma regra aparece mais de uma vez no arquivo; só a primeira vale.")
            report_rules.append(item)
            continue
        seen.add(inp.entity)
        current = existing.get(inp.entity)
        others = [e for e in existing if e != inp.entity]
        item["errors"] = rules_svc.validate(inp, builtin_names, others)
        if current is None:
            item["status"] = "nova"
        elif _same(rule_to_dict(current), item["data"]):
            item["status"] = "sem mudança"
        else:
            item["status"] = "alterada"
            item["before"] = rule_to_dict(current)
        if item["errors"]:
            item["status_detail"] = "inválida"
            report_rules.append(item)
            continue
        # exemplos da própria regra
        item["examples_failed"] = [t for t in must if not rules_svc.find_matches(inp, t)] + \
                                  [t for t in must_not if rules_svc.find_matches(inp, t)]
        if item["examples_failed"]:
            item["warnings"].append(f"{len(item['examples_failed'])} exemplo(s) da regra com resultado diferente do esperado.")
        fps = rules_svc.false_positives(inp, fp_corpus)
        item["false_positives"] = fps
        if fps:
            item["warnings"].append(f"Casa com {len(fps)} frase(s) comuns de trabalho (falso positivo).")
        # casos IGNORE que a regra pegaria
        hits_ignore = [c["text"] for c in all_cases if c["expect"] == "IGNORE" and rules_svc.find_matches(inp, c["text"])]
        item["ignore_hits"] = hits_ignore
        if hits_ignore:
            item["warnings"].append(f"Detecta {len(hits_ignore)} caso(s) marcados como IGNORE.")
        item["detect_hits"] = sum(1 for c in all_cases if c["expect"] == "DETECT" and rules_svc.find_matches(inp, c["text"]))
        report_rules.append(item)

    new_cases = [c for c in parsed_cases if c["text"] not in known_texts]
    dedup, texts = [], set()
    for c in new_cases:
        if c["text"] not in texts:
            texts.add(c["text"])
            dedup.append(c)
    return {"format": FORMAT, "rules": report_rules, "new_cases": dedup,
            "skipped_cases": len(parsed_cases) - len(dedup)}


def coverage(db: Session, rules: Optional[List[Rule]] = None) -> List[dict]:
    """Para cada caso de teste: quais regras próprias (ativas) detectam."""
    rules = rules if rules is not None else db.scalars(select(Rule).where(Rule.enabled.is_(True))).all()
    inputs = [(r.entity, rules_svc.from_form(rule_to_dict(r))) for r in rules]
    out = []
    for c in db.scalars(select(RuleTestCase).order_by(RuleTestCase.id)):
        hits = [ent for ent, inp in inputs if rules_svc.find_matches(inp, c.text)]
        if c.expect == "DETECT":
            ok = bool(hits) if not c.entity else c.entity in hits
            status = "ok" if ok else "sem regra própria"
        else:
            ok = not hits
            status = "ok" if ok else "falso positivo"
        out.append({"case": c, "hits": hits, "ok": ok, "status": status})
    return out


def apply(db: Session, report: dict, accepted: Iterable[str], include_cases: bool, user: str) -> Dict[str, int]:
    """Grava as regras aceitas (só as válidas) e os casos novos. Nunca apaga."""
    from ..models import utcnow

    accepted = set(accepted)
    counts = {"created": 0, "updated": 0, "cases": 0}
    for item in report["rules"]:
        if item["entity"] not in accepted or item.get("errors") or item["status"] in ("sem mudança", "duplicada"):
            continue
        data = dict(item["data"])
        current = db.scalars(select(Rule).where(Rule.entity == item["entity"])).first()
        if current is None:
            db.add(Rule(**data, created_by=user, updated_by=user))
            counts["created"] += 1
        else:
            for k, v in data.items():
                if k != "entity":
                    setattr(current, k, v)
            current.updated_by, current.updated_at = user, utcnow()
            counts["updated"] += 1
    if include_cases:
        known = {c.text for c in db.scalars(select(RuleTestCase))}
        for c in report["new_cases"]:
            if c["text"] in known:
                continue
            db.add(RuleTestCase(text=c["text"], expect=c["expect"], entity=c.get("entity"), note=c.get("note", ""),
                                source="importacao", created_by=user))
            counts["cases"] += 1
    return counts
