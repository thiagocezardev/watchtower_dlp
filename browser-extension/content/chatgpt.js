/*
 * Adaptador ChatGPT. Seletores conhecidos em dez/2026; se a interface mudar,
 * a equipe de segurança pode acrescentar seletores pela política gerenciada
 * (selectors.chatgpt) sem nova versão da extensão.
 */
AIDLP.start({
  application: "chatgpt",
  composerSelectors: [
    "#prompt-textarea[contenteditable='true']",
    "div.ProseMirror#prompt-textarea",
    "form div.ProseMirror[contenteditable='true']",
    "textarea#prompt-textarea",
    "form textarea[name='prompt-textarea']",
  ],
  sendSelectors: [
    "button[data-testid='send-button']",
    "button#composer-submit-button",
    "button[aria-label='Send prompt']",
    "button[aria-label='Enviar prompt']",
    "button[aria-label='Send message']",
    "button[aria-label='Enviar mensagem']",
  ],
});
