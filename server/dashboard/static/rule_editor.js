// Editor de regra: expressões dinâmicas, teste ao vivo e salvamento.
"use strict";
(() => {
  const root = document.getElementById("editor");
  if (!root) return;
  const csrf = document.querySelector("meta[name=csrf-token]").content;
  const rule = JSON.parse(root.dataset.rule || "null");
  const readonly = root.dataset.readonly === "true";
  const $ = (id) => document.getElementById(id);
  const patternsBox = $("patterns");

  function addPattern(p = { regex: "", score: 0.8 }) {
    const row = document.createElement("div");
    row.className = "pattern";
    const rx = Object.assign(document.createElement("input"), { type: "text", className: "mono", value: p.regex, placeholder: "\\bCTR-\\d{4}-\\d{5}\\b" });
    rx.dataset.role = "regex";
    const sc = Object.assign(document.createElement("input"), { type: "number", min: "0.1", max: "1", step: "0.05", value: p.score ?? 0.8, title: "Confiança" });
    sc.dataset.role = "score";
    const del = Object.assign(document.createElement("button"), { type: "button", className: "btn danger", textContent: "×", title: "Remover" });
    del.addEventListener("click", () => { row.remove(); schedule(); });
    row.append(rx, sc, del);
    patternsBox.append(row);
    if (readonly) [rx, sc, del].forEach((el) => (el.disabled = true));
  }

  function read() {
    return {
      entity: $("f-entity").value.trim().toUpperCase(),
      name: $("f-name").value.trim(),
      description: $("f-desc").value.trim(),
      patterns: [...patternsBox.querySelectorAll(".pattern")].map((r) => ({
        regex: r.querySelector("[data-role=regex]").value,
        score: parseFloat(r.querySelector("[data-role=score]").value),
      })).filter((p) => p.regex.trim()),
      deny_list: $("f-terms").value.split("\n").map((s) => s.trim()).filter(Boolean),
      context: $("f-context").value.split(",").map((s) => s.trim()).filter(Boolean),
      action: $("f-action").value,
      severity: $("f-severity").value,
      category: $("f-category").value,
      min_score: parseFloat($("f-min").value),
      enabled: $("f-enabled").checked,
    };
  }

  function fill(r) {
    $("f-entity").value = r.entity; $("f-name").value = r.name; $("f-desc").value = r.description || "";
    (r.patterns || []).forEach(addPattern);
    $("f-terms").value = (r.deny_list || []).join("\n");
    $("f-context").value = (r.context || []).join(", ");
    $("f-action").value = r.action; $("f-severity").value = r.severity; $("f-category").value = r.category;
    $("f-min").value = r.min_score; $("f-enabled").checked = r.enabled;
  }

  function showErrors(list) {
    const box = $("errors");
    box.textContent = "";
    if (!list || !list.length) { box.hidden = true; return; }
    const ul = document.createElement("ul");
    ul.className = "errors";
    list.forEach((t) => ul.append(Object.assign(document.createElement("li"), { textContent: t })));
    box.append(ul);
    box.hidden = false;
  }

  function renderHighlight(text, matches) {
    const out = $("highlight");
    out.textContent = "";
    if (!text) { out.textContent = "Digite um exemplo para ver o que a regra encontra."; out.classList.add("muted"); return; }
    out.classList.remove("muted");
    if (!matches.length) { out.textContent = "Nada encontrado neste exemplo."; return; }
    let pos = 0;
    for (const m of matches) {
      if (m.start < pos) continue;
      out.append(document.createTextNode(text.slice(pos, m.start)));
      out.append(Object.assign(document.createElement("mark"), { className: "hl", textContent: text.slice(m.start, m.end), title: m.source }));
      pos = m.end;
    }
    out.append(document.createTextNode(text.slice(pos)));
  }

  function renderFp(list, size) {
    $("corpus-size").textContent = size ? `(testado em ${size} frases)` : "";
    const box = $("fp");
    box.textContent = "";
    if (!size) { box.textContent = "—"; return; }
    if (!list.length) {
      box.append(Object.assign(document.createElement("span"), { className: "pill ok", textContent: "Nenhuma frase comum seria afetada" }));
      return;
    }
    box.append(Object.assign(document.createElement("div"), { className: "pill BLOCK", textContent: `${list.length} frase(s) comum(ns) seriam afetadas — revise a expressão` }));
    const ul = document.createElement("ul");
    ul.className = "fp";
    list.slice(0, 12).forEach((f) => ul.append(Object.assign(document.createElement("li"), { textContent: `${f.phrase}  →  ${f.matches.join(", ")}` })));
    box.append(ul);
  }

  let timer;
  function schedule() { clearTimeout(timer); timer = setTimeout(test, 350); }

  async function test() {
    const sample = $("sample").value;
    const r = read();
    if (!r.patterns.length && !r.deny_list.length) { renderHighlight(sample, []); renderFp([], 0); showErrors([]); return; }
    const resp = await fetch("/admin/api/regras/testar", {
      method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ rule: r, sample }),
    });
    if (!resp.ok) { showErrors(["Não foi possível testar agora. Recarregue a página."]); return; }
    const data = await resp.json();
    showErrors(data.errors);
    renderHighlight(sample, data.matches || []);
    renderFp(data.false_positives || [], data.corpus_size);
  }

  async function save() {
    const btn = $("save");
    btn.disabled = true;
    try {
      const resp = await fetch(rule ? `/admin/api/regras/${rule.id}` : "/admin/api/regras", {
        method: rule ? "PUT" : "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(read()),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) { showErrors(data.errors || [data.detail || "Não foi possível salvar."]); return; }
      window.location.href = "/admin/regras";
    } finally {
      btn.disabled = false;
    }
  }

  if (rule) fill(rule);
  else { addPattern(); $("f-action").value = "BLOCK"; $("f-severity").value = "MEDIUM"; $("f-category").value = "CORPORATE_CRITICAL"; }
  if (readonly) document.querySelectorAll("#editor ~ .grid2 input, #editor ~ .grid2 select, #editor ~ .grid2 textarea").forEach((el) => { if (el.id !== "sample") el.disabled = true; });
  $("add-pattern")?.addEventListener("click", () => addPattern());
  document.addEventListener("input", (e) => { if (e.target.closest(".grid2")) schedule(); });
  document.addEventListener("change", (e) => { if (e.target.closest(".grid2")) schedule(); });
  $("save")?.addEventListener("click", save);
})();
