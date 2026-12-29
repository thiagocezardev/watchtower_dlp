/*
 * Adaptador Claude (claude.ai). Seletores conhecidos em dez/2026; ajustáveis
 * pela política gerenciada (selectors.claude).
 */
AIDLP.start({
  application: "claude",
  composerSelectors: [
    "div.ProseMirror[contenteditable='true']",
    "fieldset [contenteditable='true'][role='textbox']",
    "[data-testid='chat-input'][contenteditable='true']",
  ],
  sendSelectors: [
    "button[aria-label='Send message']",
    "button[aria-label='Enviar mensagem']",
    "button[aria-label='Send Message']",
    "button[data-testid='send-button']",
    "fieldset button[type='submit']",
  ],
});
