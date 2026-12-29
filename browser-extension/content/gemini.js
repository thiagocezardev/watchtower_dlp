/*
 * Adaptador Gemini (gemini.google.com). O editor é Quill dentro de
 * <rich-textarea>. Seletores conhecidos em dez/2026; ajustáveis pela política
 * gerenciada (selectors.gemini).
 */
AIDLP.start({
  application: "gemini",
  composerSelectors: [
    "rich-textarea .ql-editor[contenteditable='true']",
    ".ql-editor[contenteditable='true'][role='textbox']",
    ".ql-editor[contenteditable='true']",
  ],
  sendSelectors: [
    "button.send-button",
    "button[aria-label='Send message']",
    "button[aria-label='Enviar mensagem']",
    "button[aria-label='Enviar']",
    "button[data-test-id='send-button']",
  ],
});
