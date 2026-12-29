// Comportamentos comuns do painel (sem scripts inline: CSP 'self').
"use strict";
document.addEventListener("submit", (e) => {
  const form = e.target;
  if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) e.preventDefault();
});
document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-copy]");
  if (!btn) return;
  const el = document.getElementById(btn.dataset.copy);
  if (!el) return;
  navigator.clipboard.writeText(el.textContent.trim()).then(() => {
    const old = btn.textContent;
    btn.textContent = "Copiado";
    setTimeout(() => (btn.textContent = old), 1500);
  });
});
