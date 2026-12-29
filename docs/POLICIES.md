# Políticas

Arquivos em `policies/` são **dados**, validados na carga. Campo desconhecido, ação inválida ou regex inválida fazem a carga falhar (o agente não deve iniciar com política inválida).

## `default.json`

| Campo | Significado |
|---|---|
| `policy_id`, `version` | Identificação enviada em cada evento. |
| `unknown_entity_action` | Ação para entidade detectada sem regra (padrão `REVIEW`). |
| `sanitize_personal_data` | Se `false`, toda ação `SANITIZE` vira `BLOCK`. |
| `block_on_scanner_error` | Erro de inspeção → `BLOCK` (true) ou `REVIEW` (false). |
| `verify_sanitized_output` | Reanalisa o texto sanitizado; se sobrar entidade determinística → `BLOCK`. |
| `limits.max_text_chars` | Texto maior → `REVIEW` (`CONTENT_TOO_LARGE`). |
| `severity_rules.medium_personal_entity_count` | A partir de N dados pessoais na mesma mensagem, severidade mínima `MEDIUM`. |
| `content_type_overrides` | Troca de ação por tipo de conteúdo. Padrão: em `image`, `SANITIZE` → `BLOCK` (o MVP não gera imagem sanitizada). |
| `images` (opcional) | Decisões para imagens quando o OCR não permite concluir: `no_text_action` (nenhum texto lido; padrão `REVIEW`), `ocr_failure_action` (OCR falhou ou passou do tempo; padrão `REVIEW`), `unsupported_action` (formato não suportado, corrompida ou grande demais; padrão `BLOCK`), `max_megapixels` (padrão 40). Políticas sem o campo usam esses padrões. |
| `allow_list` | Valores exatos (normalizados) que nunca são tratados como sensíveis. |
| `mixed_content_strict` (opcional, padrão `true`) | Mensagem que já tem dado pessoal: sequências de 16+ caracteres com letras e dígitos e cara de chave também são retidas (`HIGH_ENTROPY_STRING`), mesmo sem palavra-chave. Evita "CPF sanitizado + chave sem prefixo conhecido saindo junto". Códigos de pedido/arquivo (`PED-2024-00123`, `relatorio_2024_v2.xlsx`) não contam. |
| `entities.<TIPO>` | `action` (`ALLOW`/`SANITIZE`/`REVIEW`/`BLOCK`), `category` (`SECRET`/`CORPORATE_CRITICAL`/`PERSONAL`/`OTHER`), `severity`, `min_score` (0–1), `label` (prefixo do token). |

`REVIEW` impede o envio automático, como o `BLOCK`, mas indica ao usuário que a inspeção não teve certeza ("parece uma senha — revise"). Para tratar senhas soltas com o mesmo rigor de uma senha com palavra-chave, troque a ação de `PASSWORD_CANDIDATE` e `HIGH_ENTROPY_STRING` para `BLOCK`.

### Precedência
A decisão vale para a **mensagem inteira**: se um trecho pede `BLOCK` e outro `SANITIZE`, a mensagem não é enviada (nada sai, nem o trecho que seria sanitizado). Quando todos os achados são `SANITIZE`, **todos** são trocados por marcadores.

1. Ação: `BLOCK` > `REVIEW` > `SANITIZE` > `ALLOW`.
2. Motivo: `SECRET` > `CORPORATE_CRITICAL` > `PERSONAL`.
3. Quando trechos se sobrepõem, vence o de ação mais restritiva, depois maior score, depois o mais longo.

### Entidades disponíveis

| Tipo | Origem | Ação padrão |
|---|---|---|
| `CPF`, `CNPJ` | regex + dígitos verificadores (CNPJ numérico e alfanumérico) | SANITIZE |
| `BR_PHONE` | regex + DDD válido + formato celular/fixo | SANITIZE |
| `EMAIL_ADDRESS` | Presidio (validação de domínio offline) | SANITIZE |
| `BR_CEP`, `BR_ADDRESS` | regex + contexto | SANITIZE |
| `PERSON` | spaCy `pt_core_news_sm` + filtro de ruído | SANITIZE |
| `LOCATION` | spaCy | ALLOW (informativo) |
| `CREDIT_CARD` | Presidio (Luhn) | BLOCK |
| `BR_BANK_ACCOUNT` | regex agência + conta | BLOCK |
| `API_KEY`, `ACCESS_TOKEN`, `PRIVATE_KEY`, `CONNECTION_STRING` | regex de formatos conhecidos (AWS, GitHub, OpenAI/Anthropic, Google, Slack, Stripe, JWT, PEM...) | BLOCK |
| `SECRET` | `secret_heuristics.py`: palavra-chave + valor em qualquer frase ("a senha do servidor é X", "X é a minha senha", "PIN do cartão 4821"); `.env`, JSON, XML, `mysql -p`, `curl -u`, `net user`, parâmetros de URL, `Authorization: Basic`; prefixos GitLab, Hugging Face, SendGrid, Google OAuth, Azure, npm, Shopify, PGP etc.; valores só com letras que "parecem aleatórios" quando há palavra-chave (`token xkqzvbnm...`); nomes de variável como `client_secret`, `access_token`, `api-key` | BLOCK |
| `PASSWORD_CANDIDATE` | palavra solta com maiúscula, minúscula, dígito e símbolo (`Verao@2024`), sem palavra-chave | REVIEW |
| `HIGH_ENTROPY_STRING` | sequência aleatória ≥ 20 caracteres com cara de chave, sem prefixo conhecido (com ou sem maiúsculas; hex puro e UUID são ignorados por serem comuns em hashes e IDs) | REVIEW |
| `CUSTOM_SENSITIVE`, `INTERNAL_PROJECT` | `recognizers.json` | BLOCK / SANITIZE |

## `recognizers.json`

Reconhecedores corporativos. Cada item: `name`, `entity` (`[A-Z][A-Z0-9_]+`), `patterns` (`regex`, `score`), `deny_list`, `context`, `enabled`. Toda entidade nova precisa de regra em `default.json`; caso contrário cai em `unknown_entity_action`.

Os exemplos (`CONFIDENCIAL - USO INTERNO`, `PRJ-12345`) devem ser trocados pelos identificadores reais da empresa.

## `destinations.json`
Domínios protegidos por aplicação e `fail_mode` (usado pela extensão na Fase 5).

## Imagens (Fase 2)

O texto lido pelo OCR passa pelas **mesmas regras** das mensagens (incluindo as regras criadas no painel). Diferenças:

- `SANITIZE` vira `BLOCK`: um CPF em print é bloqueado (na mensagem, seria trocado por `[CPF_001]`).
- **Imagem sem texto legível** (foto, diagrama, gráfico sem rótulos) fica em `REVIEW` por padrão: a especificação pede para não considerar uma imagem segura só porque o OCR não achou texto. Se isso atrapalhar o piloto (fotos e diagramas retidos), troque `images.no_text_action` para `ALLOW`, sabendo que uma foto de documento ilegível para o OCR também passaria.
- O agente só aceita PNG, JPEG, WebP e BMP, conferidos pelos bytes do arquivo. GIF, SVG, HEIC, PDF e demais formatos são bloqueados (`unsupported_action`).
- Na extensão, `blockFileUploads` (padrão `true`) bloqueia arquivos que não são imagem, e `inspectImages` (padrão `true`) liga a inspeção; com `false`, toda imagem é bloqueada.

## Arquivos com texto (`documents`, 2026-12-04)

Anexos na extensão e arquivos lidos pelo Claude Code passam pelo agente e são decididos **um a um**: limpo segue como está; só dado pessoal segue a **cópia sanitizada no mesmo formato**; segredo, dado crítico ou conteúdo que não pode ser verificado ficam de fora. Os demais arquivos do mesmo envio seguem.

| Formato | Inspeção | Cópia sanitizada |
|---|---|---|
| Texto (txt, md, json, xml, html, log, código, .env, rtf) | texto inteiro; codificação detectada | mesma codificação e quebras de linha |
| CSV/TSV | célula a célula, com o nome da coluna como contexto (`cpf: 52998224725`) | mesma estrutura |
| Word (docx) | corpo, tabelas, cabeçalhos, rodapés, notas, comentários, caixas de texto, revisões apagadas, links `mailto:`, propriedades, imagens (OCR), planilhas incorporadas | formatação mantida; miniatura removida |
| Excel (xlsx) | células (com o cabeçalho da coluna como contexto), abas ocultas, comentários, gráficos, tabelas dinâmicas, nomes de abas | número de CPF vira texto `[CPF_001]`; fórmulas que não envolvem o dado continuam |
| PowerPoint (pptx) | slides, anotações, comentários, imagens (OCR) | formatação mantida |
| PDF | texto, metadados, marcadores, comentários, campos de formulário, anexos; páginas digitalizadas ou com imagem grande por OCR | **PDF tarjado**: páginas viram imagem com tarjas pretas; nada do original sobra (texto oculto, metadados, anexos, scripts) |
| OpenDocument (odt, ods, odp) | conteúdo, propriedades, imagens | **não**: com dado pessoal, bloqueia (`SANITIZATION_UNSUPPORTED`) |
| Imagem | OCR (como na seção Imagens) | não: com dado, bloqueia |
| .doc/.xls/.ppt antigos, Office com senha, .zip e outros | não | bloqueia (`UNSUPPORTED_FORMAT`) |

O formato é identificado pelos **bytes**, não pelo nome. A cópia é lida de novo antes de sair: se um valor original sobrar, o arquivo é bloqueado (`SANITIZATION_UNVERIFIED`). Também bloqueia quando o dado está num ponto que não dá para trocar sem quebrar o arquivo (fórmula compartilhada, nome de aba, cache numérico de gráfico, tabela dinâmica).

Nomes de pessoa em documentos só contam com **duas palavras ou mais** e só no conteúdo (não em estilos, temas ou propriedades): palavras soltas em células e títulos geravam falso positivo.

Campo opcional `documents` da política (pacotes sem ele usam estes padrões):

| Campo | Padrão | Efeito |
|---|---|---|
| `sanitize` | `true` | `false`: arquivo com dado pessoal é bloqueado em vez de sanitizado |
| `max_text_chars` | 2.000.000 | texto demais → `timeout_action` |
| `max_pdf_pages` | 500 | acima → `unsupported_action` |
| `max_ocr_pages` | 20 | páginas de PDF lidas por OCR; as excedentes contam como não verificáveis |
| `max_redact_pages` | 200 | PDF maior que isso com dado pessoal: bloqueia |
| `redact_dpi` | 150 | resolução do PDF tarjado (texto: 16 tons de cinza sem perdas; cor: JPEG) |
| `max_embedded_images` | 30 | imagens internas lidas por OCR |
| `embedded_image_no_text_action` | `ALLOW` | foto/logotipo sem texto **dentro** de um documento (imagem solta segue `images.no_text_action`) |
| `ocr_failure_action` | `REVIEW` | OCR falhou numa imagem interna ou página |
| `unverifiable_action` | `REVIEW` | macro (`vbaProject.bin`), objeto OLE, áudio/vídeo, imagens além do limite |
| `unsupported_action` | `BLOCK` | formato não suportado, corrompido ou grande demais |
| `encrypted_action` | `BLOCK` | protegido por senha |
| `timeout_action` | `REVIEW` | passou de `inspection.file_timeout_seconds` (config.json, padrão 90 s) |

Agentes anteriores a 2026-12-04 rejeitam pacotes com o campo `documents`; só acrescente o campo à política depois de atualizar os agentes. Na extensão, a política gerenciada `inspectFiles` (padrão `true`) liga a inspeção de arquivos; com `false`, vale o comportamento antigo (`blockFileUploads` bloqueia o que não é imagem).

## Endurecimento de 2026-12-04

- Hex de 32 a 128 caracteres solto no texto (formato de chave de vários provedores) passa a ser `HIGH_ENTROPY_STRING`, exceto quando vem depois de `commit`, `sha`, `hash`, `md5`, `checksum`, `id`, `uuid`, `build`, `versão`...
- Palavra-chave `credencial` (antes só `credenciais`) e números com `token`/`chave de API`/`credencial` (6+ dígitos; a chave de acesso de NF-e, 44 dígitos, é ignorada por ser pública).
- Novos formatos: Mailgun (`key-` + 32), Twilio (`SK` + 32 hex), `DD_API_KEY`/`DATADOG_APP_KEY`.
- Modo estrito para mensagens mistas (`mixed_content_strict`, acima).

## Treinamento com IA (.md)

O painel exporta as regras próprias e os casos de teste em `.md` (menu *Treinamento (IA)*), para uma IA aprovada pela empresa propor regras novas. A importação valida tudo e só grava o que o administrador aceitar; nada é apagado. Formato e ciclo completo em `docs/SERVER.md`.
