"use strict";
const $ = (id) => document.getElementById(id);
const SERVER = {
  ok: "conectado", unavailable: "indisponível (eventos na fila)", not_configured: "não configurado (modo offline)",
  not_registered: "não registrado", auth_failed: "credencial recusada", unknown: "verificando",
};
chrome.runtime.sendMessage({ type: "health" }, (resp) => {
  const st = $("status");
  if (chrome.runtime.lastError || !resp || !resp.ok) {
    st.className = "st bad";
    $("label").textContent = "Agente indisponível: envios bloqueados";
    return;
  }
  const h = resp.result;
  st.className = "st ok";
  $("label").textContent = "Protegido";
  $("agent").textContent = `versão ${h.agent_version}`;
  $("policy").textContent = `${h.policy_id} (${h.policy_version})`;
  $("server").textContent = SERVER[h.server_state] || h.server_state;
  $("details").hidden = false;
});
