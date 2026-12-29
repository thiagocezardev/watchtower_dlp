# Extensão AI-DLP (Edge / Chromium, Manifest V3)

Intercepta o envio de mensagens no ChatGPT, Claude e Gemini, pede a decisão ao agente local (Native Messaging `com.PUBLIC.aidlp`) e aplica:

| Decisão do agente | O que a extensão faz |
|---|---|
| `ALLOW` | envia como está |
| `SANITIZE` | troca o texto do campo pelo sanitizado, **confere** a troca e só então envia; avisa o usuário |
| `BLOCK` | não envia; o texto fica no campo para o usuário corrigir; aviso vermelho |
| `REVIEW` | não envia; aviso laranja ("revise o texto") |
| erro / agente fora / tempo esgotado | **não envia** (falha segura); aviso "proteção indisponível" |

Arquivos anexados, arrastados ou colados (texto, CSV, Word, Excel, PowerPoint, PDF, OpenDocument e imagens) são **inspecionados no agente** antes de chegar ao site, **um a um**: o evento original é retido e entregue de novo só com os arquivos liberados. Limpo segue como está; com dado pessoal segue a **cópia sanitizada** (mesmo nome e formato; PDF com tarjas), baixada do agente em partes; com segredo, conteúdo não verificável ou formato não suportado fica de fora, e o aviso diz qual e por quê. Falha do agente: nenhum arquivo segue. Configurável pela política gerenciada: `inspectFiles`, `inspectImages` e `blockFileUploads` (este só vale com `inspectFiles=false`).

- **ID fixo:** `kgdmmeidbciehlcngelgbimepoohmgmd` (campo `key` do manifesto). O native host só aceita essa origem.
- **Permissões:** `nativeMessaging` e `storage`. Não pede acesso a outros sites: os scripts só são injetados nos domínios do manifesto.
- **Sem captura de teclado:** só reage a Enter dentro do campo de mensagem, a clique no botão de envio e a eventos de anexo. Nada é lido em outras páginas ou campos.
- **Sem conteúdo em logs:** nem no console, nem no storage.

## Estrutura

```text
manifest.json          MV3, ID fixo, scripts por site
background.js          ponte com o agente (Native Messaging); deriva app/destino da URL real da aba
content/core.js        motor de interceptação compartilhado (envio, sanitização, anexos, avisos)
content/chatgpt.js     adaptador: seletores do campo e do botão
content/claude.js      idem
content/gemini.js      idem
popup/                 estado do agente (ícone da extensão)
managed_schema.json    política gerenciada (GPO): inspectFiles, inspectImages, blockFileUploads, selectors
tests/                 testes de ponta a ponta (Playwright + agente real)
```

## Quando um site muda a interface

Os seletores de cada adaptador são a parte frágil: ChatGPT, Claude e Gemini mudam o HTML sem aviso. A extensão:
1. avisa o usuário ("Proteção AI-DLP pode não estar ativa nesta página") e registra `INTERCEPTION_FAILED` quando há um campo editável na página, mas nenhum é reconhecido;
2. aceita **seletores extras por política gerenciada**, sem nova versão:

```json
{ "selectors": { "chatgpt": { "composer": ["#novo-campo"], "send": ["button.novo-enviar"] } } }
```

## Testes

```bash
cd browser-extension
npm install
AIDLP_CHROME=/caminho/do/chrome npm test   # Linux/macOS; requer ../.venv com o agente
```

Os testes sobem o agente real, registram o native host num perfil temporário do Chrome, carregam a extensão e servem páginas simuladas **nos domínios reais**, com os editores que os sites usam: ProseMirror (ChatGPT, Claude) e Quill (Gemini). No Windows, use o roteiro manual em `docs/INSTALLATION.md`.
