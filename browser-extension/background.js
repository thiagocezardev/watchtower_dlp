/*
 * AI-DLP — service worker (Manifest V3).
 *
 * Única ponte entre os content scripts e o agente local (Native Messaging,
 * host "com.PUBLIC.aidlp"). Regras de segurança:
 *  - Aplicação e destino são derivados da URL real da aba (sender.url),
 *    nunca do que o content script informa.
 *  - Só atende mensagens desta extensão, vindas de abas de sites protegidos
 *    (ou do popup, apenas para "health").
 *  - Qualquer falha (agente ausente, tempo esgotado, resposta inválida)
 *    vira uma resposta de erro: o content script bloqueia o envio.
 *  - Não registra texto em console nem em storage.
 */
"use strict";

const HOST_NAME = "com.PUBLIC.aidlp";
const SCAN_TIMEOUT_MS = 20000;
const IMAGE_SCAN_TIMEOUT_MS = 35000; // espera por vaga + OCR (10 s) com folga
const MAX_IMAGE_B64 = Math.ceil((10 * 1024 * 1024) / 3) * 4; // 10 MB em base64
const FILE_SCAN_TIMEOUT_MS = 200000; // fila de arquivos (90 s) + inspeção (90 s) com folga
const MAX_FILE_B64 = Math.ceil((25 * 1024 * 1024) / 3) * 4; // 25 MB em base64
const REPORT_TIMEOUT_MS = 5000;
const PENDING_REPORTS_KEY = "pendingReports";
const MAX_PENDING_REPORTS = 100;

// host -> aplicação. Um destino novo exige também um adaptador de conteúdo.
const PROTECTED = {
  "chatgpt.com": "chatgpt",
  "chat.openai.com": "chatgpt",
  "claude.ai": "claude",
  "gemini.google.com": "gemini",
};

const REPORT_KINDS = new Set([
  "AGENT_UNAVAILABLE_BLOCK",
  "UNSUPPORTED_UPLOAD_BLOCKED",
  "INTERCEPTION_FAILED",
  "POSSIBLE_BYPASS",
  "USER_OVERRIDE_DENIED",
]);

function appForUrl(url) {
  let host;
  try {
    const u = new URL(url);
    if (u.protocol !== "https:") return null;
    host = u.hostname.toLowerCase();
  } catch {
    return null;
  }
  for (const [h, app] of Object.entries(PROTECTED)) {
    if (host === h || host.endsWith("." + h)) return { app, host };
  }
  return null;
}

// ---------------------------------------------------------------- native port
let port = null;
const pending = new Map(); // id -> {resolve, timer}

function failAll(code) {
  for (const [id, p] of pending) {
    clearTimeout(p.timer);
    p.resolve({ v: 1, id, ok: false, error: code });
  }
  pending.clear();
}

function getPort() {
  if (port) return port;
  port = chrome.runtime.connectNative(HOST_NAME);
  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== "object") return;
    const p = pending.get(msg.id);
    if (p) {
      pending.delete(msg.id);
      clearTimeout(p.timer);
      p.resolve(msg);
    } else if (msg.ok === false && msg.id == null) {
      // erro sem id (ex.: ORIGIN_NOT_ALLOWED, quadro inválido): falha tudo
      failAll(msg.error || "AGENT_UNAVAILABLE");
    }
  });
  port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError; // host ausente/encerrado
    port = null;
    failAll("AGENT_UNAVAILABLE");
  });
  return port;
}

function newId() {
  return crypto.randomUUID().replace(/-/g, "");
}

function callAgent(type, payload, timeoutMs) {
  return new Promise((resolve) => {
    const id = newId();
    const timer = setTimeout(() => {
      pending.delete(id);
      resolve({ v: 1, id, ok: false, error: "TIMEOUT" });
    }, timeoutMs);
    pending.set(id, { resolve, timer });
    try {
      getPort().postMessage({ v: 1, id, type, payload });
    } catch {
      clearTimeout(timer);
      pending.delete(id);
      port = null;
      resolve({ v: 1, id, ok: false, error: "AGENT_UNAVAILABLE" });
    }
  });
}

// ------------------------------------------- relatórios pendentes (sem agente)
async function queueReport(payload) {
  const data = await chrome.storage.local.get(PENDING_REPORTS_KEY);
  const list = Array.isArray(data[PENDING_REPORTS_KEY]) ? data[PENDING_REPORTS_KEY] : [];
  list.push(payload);
  await chrome.storage.local.set({ [PENDING_REPORTS_KEY]: list.slice(-MAX_PENDING_REPORTS) });
}

async function flushReports() {
  const data = await chrome.storage.local.get(PENDING_REPORTS_KEY);
  const list = Array.isArray(data[PENDING_REPORTS_KEY]) ? data[PENDING_REPORTS_KEY] : [];
  if (!list.length) return;
  await chrome.storage.local.set({ [PENDING_REPORTS_KEY]: [] });
  const failed = [];
  for (const payload of list) {
    const r = await callAgent("report", payload, REPORT_TIMEOUT_MS);
    if (!r.ok) failed.push(payload);
  }
  if (failed.length) {
    const now = await chrome.storage.local.get(PENDING_REPORTS_KEY);
    const merged = failed.concat(Array.isArray(now[PENDING_REPORTS_KEY]) ? now[PENDING_REPORTS_KEY] : []);
    await chrome.storage.local.set({ [PENDING_REPORTS_KEY]: merged.slice(-MAX_PENDING_REPORTS) });
  }
}

async function report(kind, target, channel) {
  const payload = { kind, application: target.app, destination: target.host, channel };
  const r = await callAgent("report", payload, REPORT_TIMEOUT_MS);
  if (!r.ok) await queueReport(payload); // agente fora: registra quando voltar
  return r;
}

// ------------------------------------------------------------------ mensagens
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !msg || typeof msg !== "object") return false;

  // Popup da extensão: só consulta de estado.
  if (!sender.tab) {
    if (msg.type === "health") {
      callAgent("health", {}, REPORT_TIMEOUT_MS).then(sendResponse);
      return true;
    }
    return false;
  }

  const target = appForUrl(sender.url || "");
  if (!target) {
    sendResponse({ v: 1, ok: false, error: "DESTINATION_NOT_PROTECTED" });
    return false;
  }

  if (msg.type === "scan_text") {
    if (typeof msg.text !== "string") {
      sendResponse({ v: 1, ok: false, error: "INVALID_PAYLOAD" });
      return false;
    }
    const channel = msg.channel === "paste" ? "paste" : "message";
    callAgent("scan_text", { text: msg.text, application: target.app, destination: target.host, channel }, SCAN_TIMEOUT_MS)
      .then((r) => {
        if (r.ok) flushReports().catch(() => {});
        else if (r.error === "AGENT_UNAVAILABLE" || r.error === "TIMEOUT") {
          queueReport({ kind: "AGENT_UNAVAILABLE_BLOCK", application: target.app, destination: target.host, channel: "message" });
        }
        sendResponse(r);
      });
    return true;
  }

  if (msg.type === "scan_image") {
    if (typeof msg.data !== "string" || !msg.data.length || msg.data.length > MAX_IMAGE_B64) {
      sendResponse({ v: 1, ok: false, error: "INVALID_PAYLOAD" });
      return false;
    }
    const channel = msg.channel === "image" ? "image" : "file";
    callAgent("scan_image", { data: msg.data, application: target.app, destination: target.host, channel }, IMAGE_SCAN_TIMEOUT_MS)
      .then((r) => {
        if (r.ok) flushReports().catch(() => {});
        else if (r.error === "AGENT_UNAVAILABLE" || r.error === "TIMEOUT") {
          queueReport({ kind: "AGENT_UNAVAILABLE_BLOCK", application: target.app, destination: target.host, channel });
        }
        sendResponse(r);
      });
    return true;
  }

  if (msg.type === "scan_file") {
    if (typeof msg.data !== "string" || !msg.data.length || msg.data.length > MAX_FILE_B64) {
      sendResponse({ v: 1, ok: false, error: "INVALID_PAYLOAD" });
      return false;
    }
    const channel = msg.channel === "image" ? "image" : "file";
    const name = typeof msg.name === "string" ? msg.name.slice(0, 255) : "";
    callAgent("scan_file", { data: msg.data, name, application: target.app, destination: target.host, channel }, FILE_SCAN_TIMEOUT_MS)
      .then((r) => {
        if (r.ok) flushReports().catch(() => {});
        else if (r.error === "AGENT_UNAVAILABLE" || r.error === "TIMEOUT") {
          queueReport({ kind: "AGENT_UNAVAILABLE_BLOCK", application: target.app, destination: target.host, channel });
        }
        sendResponse(r);
      });
    return true;
  }

  if (msg.type === "fetch_output") {
    if (typeof msg.scan_id !== "string" || !/^[0-9a-f-]{36}$/.test(msg.scan_id) || !Number.isInteger(msg.offset) || msg.offset < 0) {
      sendResponse({ v: 1, ok: false, error: "INVALID_PAYLOAD" });
      return false;
    }
    callAgent("fetch_output", { scan_id: msg.scan_id, offset: msg.offset }, SCAN_TIMEOUT_MS).then(sendResponse);
    return true;
  }

  if (msg.type === "report") {
    if (!REPORT_KINDS.has(msg.kind)) {
      sendResponse({ v: 1, ok: false, error: "INVALID_PAYLOAD" });
      return false;
    }
    const channel = ["message", "paste", "file", "image"].includes(msg.channel) ? msg.channel : "unknown";
    report(msg.kind, target, channel).then(sendResponse);
    return true;
  }

  return false;
});

// ------------------------------------------- reinjeção após instalar/atualizar
// Quando a extensão é instalada, atualizada ou recarregada, as abas já abertas
// ficam com o script antigo sem contexto (ou sem script). Reinjeta nas abas
// dos sites protegidos para que a proteção continue sem exigir F5; o script
// antigo detecta a nova instância e sai do caminho.
async function reinjectOpenTabs() {
  for (const cs of chrome.runtime.getManifest().content_scripts || []) {
    let tabs = [];
    try {
      tabs = await chrome.tabs.query({ url: cs.matches });
    } catch {
      continue;
    }
    for (const tab of tabs) {
      if (tab.discarded || tab.id == null) continue; // aba descartada recarrega sozinha
      chrome.scripting
        .executeScript({ target: { tabId: tab.id }, files: cs.js })
        .catch(() => {}); // aba em erro/carregando: o content script normal cobre
    }
  }
}
chrome.runtime.onInstalled.addListener(({ reason }) => {
  // "chrome_update"/"shared_module_update": os scripts das abas continuam válidos.
  if (reason === "install" || reason === "update") reinjectOpenTabs();
});
