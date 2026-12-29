/*
 * AI-DLP — motor de interceptação compartilhado (content script, mundo isolado).
 *
 * Cada site chama AIDLP.start(adapter). O adaptador só sabe encontrar o
 * campo de mensagem e o botão de envio; toda a lógica de segurança está aqui.
 *
 * Princípios:
 *  - Escuta apenas eventos de envio (Enter no campo de mensagem, clique no
 *    botão de envio, submit do formulário) e de anexo. Não há captura de
 *    teclado: teclas fora do campo de mensagem, ou que não sejam Enter, são
 *    ignoradas sem leitura de conteúdo.
 *  - Listeners na fase de captura em `window`, antes do código do site.
 *  - O conteúdo original só segue se o agente responder ALLOW. Em SANITIZE,
 *    o texto do campo é trocado pelo sanitizado e conferido antes do envio.
 *    Qualquer falha bloqueia (falha segura).
 *  - Nenhum texto é registrado em console ou storage.
 */
(() => {
  "use strict";
  // Contexto da extensão válido? Após atualizar/recarregar a extensão, o script
  // antigo continua na página mas perde o acesso ao chrome.runtime ("órfão").
  const contextValid = () => {
    try {
      return !!chrome.runtime?.id;
    } catch {
      return false;
    }
  };
  if (globalThis.AIDLP && globalThis.AIDLP.alive()) return;

  const DEFAULT_CONFIG = { blockFileUploads: true, inspectImages: true, inspectFiles: true, selectors: {} };
  const SEND_WAIT_MS = 3000;
  const ASK_TIMEOUT_MS = 25000; // > SCAN_TIMEOUT_MS do background (20 s)
  const FILE_ASK_TIMEOUT_MS = 210000; // > FILE_SCAN_TIMEOUT_MS do background (200 s)
  const APPROVED_TTL_MS = 60000; // texto já verificado pode seguir sem nova checagem
  const INSTANCE_ATTR = "data-aidlp-instance";
  const STOP_LABEL = /\b(stop|parar|interromper|cancel)/i;

  // ------------------------------------------------------------------ util
  const norm = (s) => (s || "").replace(/ /g, " ").replace(/\s+/g, " ").trim();
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  function safeMatches(el, selectors) {
    for (const sel of selectors) {
      try {
        if (el.matches(sel)) return true;
      } catch {
        /* seletor inválido vindo da política: ignora */
      }
    }
    return false;
  }

  function safeQuery(selectors, root = document) {
    for (const sel of selectors) {
      try {
        const el = root.querySelector(sel);
        if (el) return el;
      } catch {
        /* ignora seletor inválido */
      }
    }
    return null;
  }

  function isVisible(el) {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }

  // Botão de "parar resposta": no ChatGPT é o mesmo #composer-submit-button
  // trocando de função enquanto a IA responde. Nunca é tratado como envio.
  function isStopButton(btn) {
    return STOP_LABEL.test(btn.getAttribute("data-testid") || "") || STOP_LABEL.test(btn.getAttribute("aria-label") || "");
  }

  function isDisabled(btn) {
    return btn.disabled || btn.getAttribute("aria-disabled") === "true";
  }

  async function loadConfig() {
    try {
      const managed = await chrome.storage.managed.get(null);
      return { ...DEFAULT_CONFIG, ...managed };
    } catch {
      return { ...DEFAULT_CONFIG };
    }
  }

  // -------------------------------------------------------------------- UI
  // Aviso em Shadow DOM (não interfere no CSS do site; texto via textContent).
  let toastHost = null;
  function toast(kind, title, detail) {
    const root = document.body || document.documentElement;
    if (!root) return;
    if (!toastHost || !toastHost.isConnected) {
      toastHost = document.createElement("aidlp-toast");
      toastHost.style.cssText = "all:initial;position:fixed;z-index:2147483647;right:16px;bottom:16px;";
      const shadow = toastHost.attachShadow({ mode: "open" });
      const style = document.createElement("style");
      style.textContent = `
        .box{font:14px/1.4 system-ui,-apple-system,"Segoe UI",sans-serif;max-width:380px;padding:12px 14px;
             border-radius:10px;box-shadow:0 6px 24px rgba(0,0,0,.25);color:#111;background:#fff;border-left:6px solid #888}
        .box.block{border-left-color:#c62828}.box.review{border-left-color:#ef6c00}
        .box.sanitize{border-left-color:#2e7d32}.box.info{border-left-color:#1565c0}
        .t{font-weight:600;margin-bottom:4px}.d{color:#333}`;
      const box = document.createElement("div");
      box.className = "box";
      box.setAttribute("role", "status");
      box.setAttribute("aria-live", "polite");
      box.append(Object.assign(document.createElement("div"), { className: "t" }));
      box.append(Object.assign(document.createElement("div"), { className: "d" }));
      shadow.append(style, box);
      root.append(toastHost);
    }
    const box = toastHost.shadowRoot.querySelector(".box");
    box.className = `box ${kind}`;
    box.dataset.kind = kind;
    box.querySelector(".t").textContent = title;
    box.querySelector(".d").textContent = detail || "";
    toastHost.style.display = "block";
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => {
      if (toastHost) toastHost.style.display = "none";
    }, kind === "info" || kind === "sanitize" ? 6000 : 12000);
  }

  function hideToast() {
    if (toastHost) toastHost.style.display = "none";
  }

  const ENTITY_NAMES = {
    CPF: "CPF", CNPJ: "CNPJ", EMAIL_ADDRESS: "e-mail", BR_PHONE: "telefone", PERSON: "nome de pessoa",
    BR_ADDRESS: "endereço", BR_CEP: "CEP", CREDIT_CARD: "cartão de crédito", BR_BANK_ACCOUNT: "dados bancários",
    SECRET: "senha/credencial", API_KEY: "chave de API", ACCESS_TOKEN: "token de acesso", PRIVATE_KEY: "chave privada",
    CONNECTION_STRING: "string de conexão", PASSWORD_CANDIDATE: "possível senha", HIGH_ENTROPY_STRING: "possível chave/token",
    CUSTOM_SENSITIVE: "informação interna", INTERNAL_PROJECT: "código de projeto interno",
  };
  const describe = (entities) =>
    [...new Set((entities || []).map((e) => ENTITY_NAMES[e.type] || e.type))].join(", ");

  function showDecision(result) {
    const what = describe(result.entities);
    switch (result.decision) {
      case "SANITIZE":
        return toast("sanitize", "Dados pessoais substituídos antes do envio", what && `Substituído: ${what}.`);
      case "BLOCK":
        return toast("block", "Mensagem bloqueada", what ? `Contém ${what}. Remova antes de enviar.` : "A mensagem contém informação que não pode ser enviada.");
      case "REVIEW":
        return toast("review", "Mensagem retida para revisão", what ? `Parece conter ${what}. Revise o texto antes de enviar.` : "Não foi possível confirmar que a mensagem é segura.");
      default:
        return null;
    }
  }

  function showUnavailable(code) {
    if (code === "EXTENSION_RELOADED") {
      toast("block", "A proteção AI-DLP foi atualizada", "Recarregue a página (F5) para continuar. A mensagem não foi enviada.");
      return;
    }
    const detail =
      code === "RATE_LIMITED" || code === "BUSY"
        ? "Muitas verificações seguidas. Aguarde alguns segundos e tente de novo."
        : "Não foi possível verificar a mensagem, então ela não foi enviada. Se persistir, contate o suporte.";
    toast("block", "Envio bloqueado: proteção indisponível", detail);
  }

  // ------------------------------------------------------------ mensagens
  // Sempre resolve (nunca fica pendente): um prazo próprio garante que a
  // verificação termina mesmo se o service worker for encerrado no meio.
  function ask(msg, timeoutMs = ASK_TIMEOUT_MS) {
    return new Promise((resolve) => {
      let done = false;
      const finish = (r) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(r);
      };
      const timer = setTimeout(() => finish({ ok: false, error: "TIMEOUT" }), timeoutMs);
      if (!contextValid()) return finish({ ok: false, error: "EXTENSION_RELOADED" });
      try {
        chrome.runtime.sendMessage(msg, (resp) => {
          const err = chrome.runtime.lastError;
          if (err || !resp) finish({ ok: false, error: contextValid() ? "AGENT_UNAVAILABLE" : "EXTENSION_RELOADED" });
          else finish(resp);
        });
      } catch {
        finish({ ok: false, error: contextValid() ? "AGENT_UNAVAILABLE" : "EXTENSION_RELOADED" });
      }
    });
  }
  const report = (kind, channel) => ask({ type: "report", kind, channel }).catch(() => {});

  // ------------------------------------------------------------------ core
  let running = false;
  function start(adapter) {
    // Uma instância viva por mundo isolado (evita duas interceptações).
    if (running && contextValid()) return;
    running = true;
    const state = { busy: false, bypass: 0, config: { ...DEFAULT_CONFIG }, approved: null, seq: 0 };
    loadConfig().then((c) => (state.config = c));

    // Uma instância por página. Se a extensão for atualizada, a nova instância
    // (reinjetada pelo background) assume e a antiga sai do caminho.
    const instanceId = crypto.randomUUID();
    document.documentElement.setAttribute(INSTANCE_ATTR, instanceId);
    const lifetime = new AbortController();
    const on = (type, fn) => window.addEventListener(type, fn, { capture: true, signal: lifetime.signal });

    /** "live" = esta instância trata o evento; "gone" = outra assumiu; "orphan" = sem substituta. */
    function role() {
      if (contextValid()) return "live";
      if (document.documentElement.getAttribute(INSTANCE_ATTR) !== instanceId) {
        lifetime.abort(); // remove todos os listeners desta instância
        return "gone";
      }
      return "orphan";
    }

    // Texto idêntico ao que acabou de ser verificado (e aprovado) pode seguir
    // pelo envio nativo do site: cobre o caso em que o envio automático não
    // foi possível (botão indisponível enquanto a IA responde, por exemplo).
    function isApproved(composer) {
      const a = state.approved;
      if (!a) return false;
      if (Date.now() > a.until) {
        state.approved = null;
        return false;
      }
      return norm(getText(composer)) === a.text;
    }
    const approve = (text) => (state.approved = { text: norm(text), until: Date.now() + APPROVED_TTL_MS });

    const extra = () => (state.config.selectors && state.config.selectors[adapter.application]) || {};
    const composerSelectors = () => [...(extra().composer || []), ...adapter.composerSelectors];
    const sendSelectors = () => [...(extra().send || []), ...adapter.sendSelectors];

    function findComposer() {
      const all = [];
      for (const sel of composerSelectors()) {
        try {
          document.querySelectorAll(sel).forEach((el) => all.push(el));
        } catch {
          /* ignora */
        }
      }
      return all.find(isVisible) || all[0] || null;
    }

    function container(composer) {
      return composer.closest("form") || composer.closest("fieldset") ||
        composer.parentElement?.parentElement?.parentElement?.parentElement || document.body;
    }

    function isSendButton(btn, composer) {
      if (!composer || isStopButton(btn) || !safeMatches(btn, sendSelectors())) return false;
      // Só conta botões perto do campo de mensagem (evita "Send feedback" etc.).
      let node = composer;
      for (let i = 0; i < 8 && node; i++, node = node.parentElement) {
        if (node.contains(btn)) return true;
      }
      return false;
    }

    function findSendButton(composer) {
      let node = composer;
      for (let i = 0; i < 8 && node; i++, node = node.parentElement) {
        for (const sel of sendSelectors()) {
          let found = [];
          try {
            found = node.querySelectorAll(sel);
          } catch {
            continue; // seletor inválido vindo da política
          }
          for (const btn of found) if (!isStopButton(btn)) return btn;
        }
      }
      return null;
    }

    function getText(composer) {
      if (composer.tagName === "TEXTAREA" || composer.tagName === "INPUT") return composer.value;
      return composer.innerText;
    }

    function selectAll(composer) {
      composer.focus();
      if (composer.tagName === "TEXTAREA" || composer.tagName === "INPUT") {
        composer.select();
        return;
      }
      const range = document.createRange();
      range.selectNodeContents(composer);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }

    async function replaceText(composer, text) {
      const want = norm(text);
      if (composer.tagName === "TEXTAREA" || composer.tagName === "INPUT") {
        const proto = composer.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        Object.getOwnPropertyDescriptor(proto, "value").set.call(composer, text);
        composer.dispatchEvent(new Event("input", { bubbles: true }));
        await sleep(30);
        return norm(getText(composer)) === want;
      }
      // 1) Colagem sintética: editores (ProseMirror, Quill) tratam paste e
      //    preservam quebras de linha.
      state.bypass++;
      try {
        selectAll(composer);
        const dt = new DataTransfer();
        dt.setData("text/plain", text);
        composer.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
      } finally {
        state.bypass--;
      }
      await sleep(60);
      if (norm(getText(composer)) === want) return true;
      // 2) insertText: aciona o fluxo de input do editor.
      selectAll(composer);
      document.execCommand("insertText", false, text);
      await sleep(60);
      return norm(getText(composer)) === want;
    }

    // Envia e confirma que o site aceitou (o campo é esvaziado/alterado).
    // A confirmação roda em paralelo (não segura a trava "busy").
    async function sendAndConfirm(composer) {
      const before = norm(getText(composer));
      await triggerSend(composer);
      confirmSent(before, ++state.seq);
    }
    async function confirmSent(before, seq) {
      for (let i = 0; i < 10; i++) {
        await sleep(100);
        if (seq !== state.seq) return; // outra verificação começou
        const c = findComposer();
        if (!c || norm(getText(c)) !== before) return;
      }
      toast("info", "Mensagem verificada", "O site não aceitou o envio agora (a IA ainda está respondendo?). Envie de novo quando quiser; o texto já foi liberado.");
    }

    async function triggerSend(composer) {
      const deadline = Date.now() + SEND_WAIT_MS;
      let btn = findSendButton(composer);
      while (btn && isDisabled(btn) && Date.now() < deadline) {
        await sleep(50);
        btn = findSendButton(composer); // o site pode recriar o botão
      }
      state.bypass++;
      try {
        if (btn && !isDisabled(btn)) {
          btn.click();
          return true;
        }
        // Sem botão: Enter sintético no campo (alguns editores aceitam).
        composer.focus();
        const ev = { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true };
        composer.dispatchEvent(new KeyboardEvent("keydown", ev));
        return !btn;
      } finally {
        state.bypass--;
      }
    }

    async function intercept(composer) {
      if (state.busy) {
        toast("info", "Verificando a mensagem…", "Aguarde a verificação terminar.");
        return;
      }
      state.busy = true;
      state.seq++;
      try {
        const original = getText(composer);
        if (!norm(original)) {
          await triggerSend(composer); // nada a inspecionar
          return;
        }
        state.approved = null;
        const resp = await ask({ type: "scan_text", text: original, channel: "message" });
        if (!resp.ok || !resp.result) {
          showUnavailable(resp.error);
          return;
        }
        const result = resp.result;
        // O usuário editou durante a verificação: não envia algo não inspecionado.
        if (norm(getText(composer)) !== norm(original)) {
          toast("info", "Mensagem alterada durante a verificação", "Envie novamente para verificar o texto atual.");
          return;
        }
        if (result.decision === "ALLOW") {
          approve(original);
          await sendAndConfirm(composer);
          return;
        }
        if (result.decision === "SANITIZE" && typeof result.sanitized_text === "string") {
          const ok = await replaceText(composer, result.sanitized_text);
          if (!ok) {
            toast("block", "Envio bloqueado", "Não foi possível aplicar a substituição dos dados pessoais neste campo.");
            report("INTERCEPTION_FAILED", "message");
            return;
          }
          approve(result.sanitized_text);
          showDecision(result);
          await sendAndConfirm(composer);
          return;
        }
        showDecision(result); // BLOCK, REVIEW ou SANITIZE sem texto: não envia
      } catch {
        showUnavailable("INTERNAL_ERROR");
      } finally {
        state.busy = false;
      }
    }

    // ---------------------------------------------------------- listeners
    function stop(e) {
      e.preventDefault();
      e.stopImmediatePropagation();
    }

    // Decide o que fazer com um envio detectado. true = já tratado.
    function gate(e, composer, act) {
      const r = role();
      if (r === "gone") return true;
      if (r === "orphan") {
        stop(e);
        if (act) showUnavailable("EXTENSION_RELOADED");
        return true;
      }
      if (isApproved(composer)) return true; // segue pelo envio nativo
      stop(e);
      if (act) intercept(composer);
      return true;
    }

    on("keydown", (e) => {
      if (state.bypass || e.key !== "Enter" || e.shiftKey || e.altKey || e.isComposing || e.keyCode === 229) return;
      const composer = findComposer();
      if (!composer || !(e.target instanceof Node) || !composer.contains(e.target)) return;
      gate(e, composer, true);
    });

    // pointerdown/mousedown: alguns sites enviam já no mousedown
    for (const type of ["click", "pointerup", "mouseup", "pointerdown", "mousedown"]) {
      on(type, (e) => {
        if (state.bypass || !(e.target instanceof Element)) return;
        const btn = e.target.closest("button, [role='button']");
        if (!btn) return;
        const composer = findComposer();
        if (!isSendButton(btn, composer)) return;
        gate(e, composer, type === "click");
      });
    }

    on("submit", (e) => {
      if (state.bypass) return;
      const composer = findComposer();
      if (!composer || !(e.target instanceof Element) || !e.target.contains(composer)) return;
      gate(e, composer, true);
    });

    // ------------------------------------------------------- anexos (arquivos)
    // Cada arquivo (texto, CSV, Word, Excel, PowerPoint, PDF, OpenDocument,
    // imagem) é inspecionado no agente antes de chegar ao site, e decidido
    // separadamente: limpo segue como está; com dado pessoal segue a cópia
    // sanitizada (mesmo nome e formato; PDF com tarjas); com segredo, conteúdo
    // não verificável ou formato não suportado fica de fora. O evento original
    // é retido e entregue de novo só com os arquivos liberados. Falha do agente
    // bloqueia todos (falha segura).
    const MAX_FILE_BYTES = 25 * 1024 * 1024;
    const MAX_FILES = 10;
    const imagesInspected = () => state.config.inspectImages !== false;
    const filesInspected = () => state.config.inspectFiles !== false;
    const otherFilesBlocked = () => state.config.blockFileUploads !== false;
    const isImage = (f) => /^image\//.test(f.type) || /\.(png|jpe?g|webp|bmp|gif|tiff?)$/i.test(f.name || "");
    const hasFiles = (dt) => !!dt && (dt.files?.length > 0 || [...(dt.items || [])].some((i) => i.kind === "file"));
    const filesOf = (dt) => {
      if (dt.files?.length) return [...dt.files];
      return [...(dt.items || [])].filter((i) => i.kind === "file").map((i) => i.getAsFile()).filter(Boolean);
    };

    function toBase64(buffer) {
      const bytes = new Uint8Array(buffer);
      let bin = "";
      for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      return btoa(bin);
    }
    function fromBase64(b64) {
      const bin = atob(b64);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }

    const FILE_REASONS = {
      IMAGE_NO_TEXT: "não foi possível ler texto na imagem para confirmar que ela é segura",
      OCR_FAILED: "não foi possível analisar a imagem",
      OCR_TIMEOUT: "a análise da imagem demorou demais; tente uma imagem menor ou recortada",
      IMAGE_TOO_LARGE: "imagem grande demais para ser verificada (até 10 MB e 40 megapixels)",
      IMAGE_UNREADABLE: "o arquivo de imagem está corrompido ou não pôde ser aberto",
      UNSUPPORTED_FORMAT: "formato não suportado (use texto, CSV, Word, Excel, PowerPoint, PDF ou imagem; .doc/.xls antigos: salve como .docx/.xlsx)",
      FILE_TOO_LARGE: "arquivo grande demais para ser verificado (até 25 MB)",
      FILE_UNREADABLE: "o arquivo está corrompido ou não pôde ser aberto",
      FILE_ENCRYPTED: "arquivo protegido por senha não pode ser verificado; remova a senha antes de enviar",
      FILE_SCAN_TIMEOUT: "a verificação demorou demais; tente um arquivo menor",
      CONTENT_TOO_LARGE: "o arquivo tem texto demais para ser verificado; divida em partes menores",
      FILE_CONTENT_UNVERIFIED: "tem conteúdo que não pode ser verificado (macro, objeto incorporado, áudio/vídeo ou página digitalizada ilegível)",
      SANITIZATION_UNSUPPORTED: "tem dados pessoais e este formato não pode ser corrigido automaticamente; salve como .docx/.xlsx/.pptx ou remova os dados",
      SANITIZATION_UNVERIFIED: "tem dados pessoais num ponto que não pôde ser corrigido com segurança (fórmula, nome de aba...); remova os dados antes de enviar",
    };

    function whyNot(r) {
      if (FILE_REASONS[r.reason]) return FILE_REASONS[r.reason];
      const what = describe(r.entities);
      if (what) return r.decision === "BLOCK" ? `contém ${what}` : `parece conter ${what}`;
      return "não pode ser enviado";
    }

    // Baixa a cópia sanitizada em partes (limite de 1 MB por mensagem do Native Messaging).
    async function fetchOutput(id, size) {
      const parts = [];
      let offset = 0;
      for (let i = 0; i < 200; i++) {
        const resp = await ask({ type: "fetch_output", scan_id: id, offset }, ASK_TIMEOUT_MS);
        if (!resp.ok || !resp.result || typeof resp.result.data !== "string") return null;
        parts.push(fromBase64(resp.result.data));
        offset = resp.result.next;
        if (resp.result.done) break;
      }
      const total = parts.reduce((n, p) => n + p.length, 0);
      return total === size ? parts : null;
    }

    // {file?, status: allow|sanitize|block|review|error, result?, error?}
    async function inspectOne(f, channel) {
      if (f.size > MAX_FILE_BYTES) return { status: "block", result: { decision: "BLOCK", reason: "FILE_TOO_LARGE", entities: [] } };
      let data;
      try {
        data = toBase64(await f.arrayBuffer());
      } catch {
        return { status: "block", result: { decision: "BLOCK", reason: "FILE_UNREADABLE", entities: [] } };
      }
      const resp = await ask({ type: "scan_file", data, name: String(f.name || "").slice(0, 255), channel }, FILE_ASK_TIMEOUT_MS);
      data = null;
      if (!resp.ok || !resp.result) return { status: "error", error: resp.error };
      const r = resp.result;
      if (r.decision === "ALLOW") return { status: "allow", file: f, result: r };
      if (r.decision === "SANITIZE" && r.output_id) {
        const parts = await fetchOutput(r.output_id, r.output_size);
        if (!parts) return { status: "error", error: "AGENT_UNAVAILABLE" };
        const file = new File(parts, f.name, { type: r.output_mime || f.type, lastModified: Date.now() });
        return { status: "sanitize", file, result: r };
      }
      return { status: r.decision === "REVIEW" ? "review" : "block", result: r };
    }

    /** Inspeciona os arquivos. Devolve os que podem seguir (originais ou
     *  sanitizados), na ordem; [] = nada segue. Mostra o aviso. */
    async function inspectFiles(files, channel) {
      if (!files.length) return [];
      if (files.length > MAX_FILES) {
        toast("block", "Envio de arquivos bloqueado", `Envie até ${MAX_FILES} arquivos por vez.`);
        return [];
      }
      const blockedLocally = files.filter((f) => (isImage(f) ? !imagesInspected() : !filesInspected() && otherFilesBlocked()));
      if (blockedLocally.length) {
        toast("block", "Envio de arquivo bloqueado", "A política da empresa não permite enviar este tipo de arquivo a ferramentas de IA.");
        report("UNSUPPORTED_UPLOAD_BLOCKED", channel);
        return [];
      }
      const n = files.length;
      const results = [];
      for (let i = 0; i < n; i++) {
        toast("info", n > 1 ? `Verificando arquivo ${i + 1} de ${n}…` : "Verificando arquivo…",
          "Documentos grandes podem levar alguns segundos.");
        const res = await inspectOne(files[i], channel === "paste" ? "image" : "file");
        if (res.status === "error") {
          showUnavailable(res.error);
          return [];
        }
        results.push({ name: files[i].name || "arquivo", ...res });
      }
      const kept = results.filter((r) => r.file).map((r) => r.file);
      const out = results.filter((r) => !r.file);
      const san = results.filter((r) => r.status === "sanitize");
      const names = (list) => list.map((r) => `"${r.name}"`).join(", ");
      if (out.length) {
        const first = out[0];
        const reason = out.length === 1 ? `${names(out)}: ${whyNot(first.result)}.` : `${names(out)}. Primeiro motivo: ${whyNot(first.result)}.`;
        if (!kept.length) {
          toast(out.some((r) => r.status === "block") ? "block" : "review",
            out.length > 1 ? "Arquivos não enviados" : (isImage(files[0]) ? "Imagem bloqueada" : "Arquivo não enviado"), reason);
        } else {
          const extra = san.length ? ` Em ${names(san)}, dados pessoais foram substituídos.` : "";
          toast("review", `${out.length} de ${n} arquivos não foram anexados`, `${reason} Os demais foram anexados.${extra}`);
        }
      } else if (san.length) {
        const what = describe(san.flatMap((r) => r.result.entities || []));
        const pdf = san.some((r) => r.result.file_kind === "pdf");
        toast("sanitize", san.length > 1 ? "Dados pessoais substituídos nos arquivos" : "Dados pessoais substituídos no arquivo",
          `${names(san)}: ${what || "dados pessoais"} ${pdf ? "cobertos com tarjas pretas" : "trocados por marcadores como [CPF_001]"}. Confira o anexo antes de enviar.`);
      } else {
        hideToast();
      }
      return kept;
    }

    // Entrega de novo o evento retido, com os mesmos dados, sem nova inspeção.
    function redeliver(fn) {
      state.bypass++;
      try {
        fn();
      } finally {
        state.bypass--;
      }
    }
    function cloneTransfer(dt, files) {
      const out = new DataTransfer();
      for (const type of dt.types || []) {
        if (type !== "Files") {
          try {
            out.setData(type, dt.getData(type));
          } catch {
            /* tipo não copiável */
          }
        }
      }
      for (const f of files) out.items.add(f);
      return out;
    }

    // Anexos: instância substituída sai do caminho; órfã continua bloqueando.
    const uploadRole = () => role();
    function orphanUpload(e) {
      stop(e);
      showUnavailable("EXTENSION_RELOADED");
    }

    on("change", (e) => {
      const t = e.target;
      if (state.bypass || !(t instanceof HTMLInputElement) || t.type !== "file" || !t.files?.length) return;
      const r = uploadRole();
      if (r === "gone") return;
      if (r === "orphan") {
        orphanUpload(e);
        t.value = "";
        return;
      }
      stop(e);
      const files = [...t.files];
      inspectFiles(files, "file").then((kept) => {
        if (!kept.length || !t.isConnected) {
          t.value = "";
          return;
        }
        const dt = new DataTransfer();
        for (const f of kept) dt.items.add(f);
        redeliver(() => {
          t.files = dt.files; // só os liberados (e as cópias sanitizadas)
          t.dispatchEvent(new Event("input", { bubbles: true }));
          t.dispatchEvent(new Event("change", { bubbles: true }));
        });
      });
    });

    on("drop", (e) => {
      if (state.bypass || !hasFiles(e.dataTransfer)) return;
      const r = uploadRole();
      if (r === "gone") return;
      if (r === "orphan") return orphanUpload(e);
      stop(e);
      const target = e.target;
      const files = filesOf(e.dataTransfer);
      const src = cloneTransfer(e.dataTransfer, []); // o original deixa de ser legível após o evento
      const init = { bubbles: true, cancelable: true, composed: true, clientX: e.clientX, clientY: e.clientY };
      inspectFiles(files, "file").then((kept) => {
        if (kept.length && target.isConnected) {
          const dt = cloneTransfer(src, kept);
          redeliver(() => target.dispatchEvent(new DragEvent("drop", { ...init, dataTransfer: dt })));
        }
      });
    });

    on("paste", (e) => {
      if (state.bypass || !hasFiles(e.clipboardData)) return;
      const r = uploadRole();
      if (r === "gone") return;
      if (r === "orphan") return orphanUpload(e);
      stop(e);
      const target = e.target;
      const files = filesOf(e.clipboardData);
      const src = cloneTransfer(e.clipboardData, []);
      inspectFiles(files, "paste").then((kept) => {
        if (kept.length && target.isConnected) {
          const dt = cloneTransfer(src, kept);
          redeliver(() => target.dispatchEvent(new ClipboardEvent("paste", { bubbles: true, cancelable: true, composed: true, clipboardData: dt })));
        }
      });
    });

    // Página restaurada do cache de voltar/avançar: relê a política gerenciada.
    on("pageshow", (e) => {
      if (e.persisted && contextValid()) loadConfig().then((c) => (state.config = c));
    });

    // ------------------------------------- detecção de mudança de interface
    // Se a página tem um campo editável mas nenhum é reconhecido como o campo
    // de mensagem, os seletores podem estar desatualizados: avisa o usuário e
    // registra o evento (uma vez por aba). Páginas sem campo (configurações,
    // listas) não geram alerta.
    (async () => {
      for (let i = 0; i < 30; i++) {
        await sleep(1000);
        if (lifetime.signal.aborted || findComposer()) return;
      }
      const editable = document.querySelector("[contenteditable='true'], textarea");
      if (!editable || !isVisible(editable)) return;
      if (sessionStorage.getItem("aidlp-interception-reported")) return;
      sessionStorage.setItem("aidlp-interception-reported", "1");
      report("INTERCEPTION_FAILED", "unknown");
      toast("review", "Proteção AI-DLP pode não estar ativa nesta página", "O campo de mensagem não foi reconhecido. Avise a equipe de segurança.");
    })();
  }

  globalThis.AIDLP = { start, alive: contextValid };
})();
