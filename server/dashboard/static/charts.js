// Dica (tooltip) dos gráficos: lê data-tip dos alvos de mouse. Sem scripts inline (CSP).
"use strict";
(() => {
  const tip = document.createElement("div");
  tip.className = "tip";
  tip.hidden = true;
  tip.setAttribute("role", "tooltip");
  document.body.append(tip);
  const show = (el) => {
    const r = el.getBoundingClientRect();
    tip.textContent = el.dataset.tip;
    tip.hidden = false;
    tip.style.left = `${Math.min(window.innerWidth - 80, Math.max(80, r.left + r.width / 2))}px`;
    tip.style.top = `${Math.max(40, r.top)}px`;
  };
  document.addEventListener("mouseover", (e) => {
    const el = e.target.closest && e.target.closest("[data-tip]");
    if (el) show(el);
    else tip.hidden = true;
  });
  document.addEventListener("focusin", (e) => {
    const el = e.target.closest && e.target.closest("[data-tip]");
    if (el) show(el);
  });
  document.addEventListener("scroll", () => (tip.hidden = true), true);
  // linhas de tabela clicáveis (detalhe do evento)
  document.addEventListener("click", (e) => {
    const row = e.target.closest && e.target.closest("tr[data-href]");
    if (row && !e.target.closest("a,button")) window.location.href = row.dataset.href;
  });
})();
