"""Avalia um .md de treinamento com o motor completo do agente.

    python -m agent.tools.evaluate_cases aidlp-treinamento.md [--only-md-rules]

O painel só consegue testar as expressões das regras próprias. Esta ferramenta
roda cada caso de teste do .md pelo mesmo caminho de uma mensagem real
(regras nativas, heurísticas de segredo, NER, política) com as regras do .md
somadas às padrão, e mostra o que passaria. Nada sai da máquina.

Saída: tabela por caso e um resumo; código de saída 1 se algum caso falhar
(útil para automatizar: devolva as falhas à IA e importe de novo).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from agent.scanner.policy_engine import Decision
from agent.scanner.text_scanner import DEFAULT_RECOGNIZERS, TextScanner

_BLOCK = re.compile(r"^```[ \t]*(aidlp-rule|aidlp-case)[ \t]*\n(.*?)^```[ \t]*$", re.MULTILINE | re.DOTALL)


def parse(md: str):
    rules, cases = [], []
    for kind, body in _BLOCK.findall(md):
        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            continue
        if kind == "aidlp-rule" and isinstance(obj, dict):
            rules.append(obj)
        elif kind == "aidlp-case":
            cases += [c for c in (obj if isinstance(obj, list) else [obj]) if isinstance(c, dict) and c.get("text")]
    return rules, cases


def build_scanner(rules: list, only_md: bool) -> TextScanner:
    base = {"custom_recognizers": []} if only_md else json.loads(Path(DEFAULT_RECOGNIZERS).read_text(encoding="utf-8"))
    recs = list(base.get("custom_recognizers", []))
    names = {r.get("entity") for r in recs}
    scanner = TextScanner(recognizers_config=None)
    entities = dict(scanner.policy.entities)
    from agent.scanner.policy_engine import EntityRule
    for r in rules:
        if not r.get("enabled", True) or r.get("entity") in names:
            continue
        rec = {"name": f"Custom_{r['entity']}", "entity": r["entity"], "enabled": True}
        if r.get("patterns"):
            rec["patterns"] = [{"name": p.get("name") or f"p{i}", "regex": p["regex"], "score": float(p.get("score", 0.8))}
                               for i, p in enumerate(r["patterns"], 1)]
        if r.get("deny_list"):
            rec["deny_list"] = r["deny_list"]
        if r.get("context"):
            rec["context"] = r["context"]
        recs.append(rec)
        entities[r["entity"]] = EntityRule(action=r.get("action", "BLOCK"), category=r.get("category", "OTHER"),
                                           severity=r.get("severity", "MEDIUM"), min_score=float(r.get("min_score", 0.5)),
                                           label=r["entity"][:32])
    scanner.set_policy(scanner.policy.model_copy(update={"entities": entities}))
    scanner.set_recognizers({"custom_recognizers": recs})
    return scanner


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("md")
    ap.add_argument("--only-md-rules", action="store_true", help="ignora policies/recognizers.json local")
    ap.add_argument("--json", action="store_true", help="saída em JSON")
    args = ap.parse_args(argv)
    md = Path(args.md).read_text(encoding="utf-8-sig")
    rules, cases = parse(md)
    if not cases:
        print("Nenhum caso aidlp-case no arquivo.", file=sys.stderr)
        return 2
    scanner = build_scanner(rules, args.only_md_rules)
    rows, fails = [], 0
    for c in cases:
        r = scanner.scan(c["text"])
        types = sorted({e.type for e in r.entities})
        detected = r.decision != Decision.ALLOW
        want = str(c.get("expect", "DETECT")).upper()
        ok = detected if want == "DETECT" else not detected
        if ok and want == "DETECT" and c.get("entity"):
            ok = c["entity"] in types
        fails += not ok
        rows.append({"ok": ok, "expect": want, "decision": r.decision.value, "types": types,
                     "text": c["text"] if len(c["text"]) <= 90 else c["text"][:87] + "..."})
    if args.json:
        print(json.dumps({"cases": rows, "failures": fails}, ensure_ascii=False, indent=2))
    else:
        for x in rows:
            print(f"{'OK ' if x['ok'] else 'ERRO'}  {x['expect']:6} -> {x['decision']:8} {','.join(x['types']) or '-':30} {x['text']}")
        print(f"\n{len(rows) - fails} de {len(rows)} casos como esperado; {fails} com erro.")
        if fails:
            print("Devolva os casos com ERRO à IA junto com o .md e importe a nova versão.")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
