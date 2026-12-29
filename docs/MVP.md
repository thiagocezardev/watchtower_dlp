# AI-DLP — resumo do MVP (versão para piloto)

**Agente 0.1.6 · Extensão 0.3.0 · Servidor 0.3.0 · dezembro/2026**

Camada leve de prevenção de vazamento de dados no uso de ferramentas públicas de IA. Os colaboradores continuam usando ChatGPT, Claude, Gemini e Claude Code, inclusive com conta própria. O conteúdo é inspecionado **na própria máquina, antes do envio**:
- **dado pessoal** é trocado por marcadores (`[CPF_001]`, `[PERSON_001]`);
- **segredo** (senha, chave de API, token, chave privada, string de conexão) é bloqueado;
- **conteúdo que não dá para verificar** é retido para revisão.

O servidor interno recebe só **metadados** e mostra tudo num painel.

> É uma camada adicional de proteção, não um DLP completo, e não garante detectar toda informação sensível (especificação, item 1.2).

## 1. O que o MVP entrega

| Capacidade (especificação, item 19) | Como |
|---|---|
| Detectar e tratar informação sensível em mensagens antes do envio | Extensão do Edge/Chrome intercepta o envio (Enter, botão, colagem) e pergunta ao agente local; o agente decide e devolve o texto sanitizado ou bloqueia |
| Identificar dados pessoais em imagens com OCR local e bloquear as suspeitas | Tesseract (português) no agente, sob demanda; imagem com dado pessoal é bloqueada, imagem sem texto vai para revisão |
| Registrar eventos no servidor sem o conteúdo original | Evento só com tipo, contagem, decisão, severidade, aplicação e máquina; fila local quando o servidor está fora |

Além do pedido original, foram acrescentados:

- **Arquivos com texto** (txt, csv, docx, xlsx, pptx, pdf, odt/ods/odp): decisão por arquivo. Arquivo limpo segue. Arquivo com dado pessoal segue como **cópia sanitizada no mesmo formato**; no PDF, as páginas com dados saem tarjadas. Arquivo com segredo ou que não dá para ler fica de fora.
- **Claude Code**: hooks gerenciados que o usuário não desliga. Cobrem o prompt, os arquivos citados com `@`, as leituras de arquivo, as saídas de ferramentas e os servidores MCP.
- **Aplicativos Claude e ChatGPT para desktop**: guarda da área de transferência. O que é colado nesses aplicativos sai sanitizado, e o original volta quando o usuário sai do aplicativo.
- **Painel com regras próprias** (expressão regular ou termos), teste de falso positivo e **publicação assinada (Ed25519)** distribuída às máquinas sem reiniciar.
- **Treinamento com IA por .md**: a IA propõe regras e destinos; o servidor valida tudo e nada é aplicado sem aprovação.
- **Catálogo de destinos de IA**: inventário das ferramentas instaladas e listas de bloqueio para o Edge e para o MikroTik.
- **Integridade do agente**: arquivos alterados na máquina geram um evento CRITICAL e um alerta no painel.

## 2. Componentes

```
Estação Windows                                              Servidor interno (Windows Server)
┌──────────────────────────────────────────────┐            ┌─────────────────────────────────┐
│ Edge/Chrome ─ extensão MV3 (forçada por GPO) │            │ AiDlpServer (FastAPI, HTTPS)    │
│      │ Native Messaging (sem porta TCP)      │  eventos   │  · API dos agentes              │
│      ▼                                       │  ────────► │  · painel (login AD / LDAPS)    │
│ AiDlpAgent (serviço) ◄─ pipe ─ hooks Claude  │  política  │  · política assinada            │
│  Presidio + spaCy pt + Tesseract             │  ◄──────── │  · /ext/update.xml + .crx       │
│  fila SQLite · credencial DPAPI · integridade│  assinada  │ PostgreSQL · backup diário      │
│      ▲ pipe                                  │            └─────────────────────────────────┘
│ Guarda da área de transferência (por usuário)│
└──────────────────────────────────────────────┘
```

| Componente | Tecnologia | Instalação |
|---|---|---|
| Agente | Python 3.11 embutido, Presidio 2.2, spaCy `pt_core_news_sm`, Tesseract 5, pywin32 | MSI assinado (WiX 5), por GPO |
| Extensão | Manifest V3, JavaScript | CRX assinado, servido pelo servidor, ExtensionInstallForcelist |
| Servidor | FastAPI, SQLAlchemy/Alembic, PostgreSQL, uvicorn com TLS | `install-server.ps1` (serviço Windows) |
| Login do painel | LDAPS com grupos do AD (aninhados) + contas locais de emergência | `server.env` |
| Certificados | AD CS: Servidor Web (TLS) e Assinatura de Código (MSI e scripts) | modelos do AD CS |

## 3. Cobertura

| Canal | Texto digitado | Colado | Imagem | Arquivo |
|---|---|---|---|---|
| ChatGPT, Claude e Gemini no Edge/Chrome | ✅ | ✅ | ✅ OCR | ✅ |
| Claude Code (terminal e IDE) | ✅ prompt | ✅ | — | ✅ arquivos lidos e citados |
| Claude e ChatGPT para desktop | ❌ | ✅ guarda da área de transferência | ✅ (colada) | ✅ (colado/arrastado do Explorer) / ❌ (botão de anexo) |
| Outros sites e ferramentas de IA | bloqueio por catálogo (Edge e DNS) ou só inventário | | | |

### Decisões

| Situação | Decisão | Severidade |
|---|---|---|
| Nada sensível | ALLOW (sem evento) | — |
| CPF, CNPJ, e-mail, telefone, nome, endereço | SANITIZE | LOW (MEDIUM com vários) |
| Senha, chave de API, token, chave privada, string de conexão | BLOCK | HIGH |
| Imagem com dado pessoal legível | BLOCK | a dos dados encontrados |
| OCR falhou, imagem sem texto, inspeção inconclusiva | REVIEW (não envia) | conforme a política |
| Agente indisponível, formato não suportado, erro na inspeção | BLOCK (falha segura) | — |
| Tentativa de contorno, agente adulterado | evento POSSIBLE_BYPASS | CRITICAL |

## 4. Privacidade (garantido e testado)

- Nenhum conteúdo vai ao servidor: nem texto, nem valores detectados, nem texto sanitizado, nem imagens ou nomes de arquivo. Os testes enviam eventos com conteúdo e confirmam a recusa.
- Os logs não têm conteúdo, nem os do Presidio. A senha do AD nunca é registrada, e os testes verificam isso.
- Não existe tabela token → valor original. Arquivos temporários ficam numa pasta restrita e são apagados após a inspeção.
- Nenhuma chamada de rede durante a inspeção. O agente não executa código vindo do servidor: a política é dado validado e assinado.
- Sem captura global de teclado e sem interceptação de HTTPS.

## 5. Implantação em Active Directory

Roteiro completo: [`docs/AD-GPO.md`](AD-GPO.md). Em resumo:

1. **AD CS**: modelos `AIDLPWebServer` (chave exportável) e `AIDLPCodeSigning`. **Grupos**: `GG-AIDLP-Admins` e `GG-AIDLP-Leitura`.
2. **Servidor**: `build-server-package.ps1` gera o pacote; no Windows Server, `install-server.ps1 -DnsName ... -CertTemplate ... -Ldap...`.
3. **Extensão**: `extension_tools.py keygen` (uma vez, chave em cofre), depois `pack`; os arquivos são publicados em `/ext/`.
4. **Agente**: `build-agent-msi.ps1 -ExtensionId ... -CertThumbprint ...` gera o MSI assinado.
5. **GPO**:
   - Instalação de Software (MSI atribuído);
   - ADMX do AI-DLP (servidor, token de inscrição, chave pública, área de transferência);
   - Edge (forcelist, InPrivate desligado, DoH desligado);
   - Windows (histórico da área de transferência desligado).
6. **Validação**: `agent.main health`, `edge://policy`, teste com CPF, painel *Agentes*, `perf-report.ps1`.

## 6. Critérios de aceite (especificação, item 14)

| Critério | Situação | Evidência |
|---|---|---|
| Agente instalável em Windows | 🟡 | Serviço instalado e respondendo no Windows (instalação de desenvolvimento). MSI e `setup_windows` com testes automatizados; **MSI a validar no Windows** |
| Agente inicia automaticamente | 🟡 | Serviço `auto` com reinício em falha; validar pelo MSI |
| Extensão funciona no Edge | 🟡 | 89 testes ponta a ponta no Chromium (agente real); instalação **por política e atualização automática testadas no Chromium 158**; validação nos sites reais em andamento |
| Domínios de IA configuráveis | ✅ | Catálogo no painel, distribuído no pacote assinado |
| Mensagens inspecionadas antes do envio | ✅ | Testes ponta a ponta (Enter, botão, colagem, edição) |
| CPF, CNPJ, e-mail e telefone identificados | ✅ | Validação de dígitos, CNPJ alfanumérico |
| Dados pessoais substituídos conforme política | ✅ | Tokens consistentes por mensagem e por arquivo |
| Segredos bloqueados | ✅ | Detector próprio: 92% de detecção e 4% de falso positivo num conjunto independente (antes do ajuste final) |
| Imagens inspecionadas por OCR local | ✅ | P95 1,66 s (Linux); remedir no Windows |
| Imagens suspeitas bloqueadas | ✅ | Imagens sintéticas (rotação, baixa resolução, texto pequeno) |
| Eventos encaminhados ao servidor | ✅ | API autenticada por agente (credencial individual, DPAPI) |
| Dashboard exibe os eventos | ✅ | Visão geral, filtros, detalhe, alertas |
| Eventos sem conteúdo original | ✅ | Validação no servidor + testes |
| Fila durante indisponibilidade do servidor | ✅ | Fila SQLite com reenvio, testada |
| Consumo baixo em repouso | 🟡 | Linux: CPU ≈0% em repouso, 111 MB antes da 1ª inspeção, 237 MB depois. **Rodar `perf-report.ps1` no Windows do piloto** |
| Testes automatizados executados e documentados | ✅ | Ver a seção 7 e `docs/TESTING.md` |

## 7. Testes

| Bateria | Testes |
|---|---|
| Agente (motor, imagens, arquivos, serviço, fila, IPC, hooks, área de transferência, instalação, integridade, relatório de consumo) | 624 |
| Servidor (API, painel, AD/LDAPS, extensão, Windows Server, migrações; SQLite e PostgreSQL 16) | 72 |
| Extensão (Chromium com agente e native host reais) | 89 |

Testes de verdade, além dos automatizados:
- instalação da extensão por política e atualização automática 0.3.0 → 0.3.1 no Chromium 158;
- LDAPS contra OpenLDAP real, com cadeia e nome do certificado conferidos;
- SQL de criação do banco no PostgreSQL 16, rodado duas vezes;
- servidor HTTPS com a cadeia raiz → intermediária → servidor;
- relatório de consumo contra o agente em execução.

## 8. Limitações conhecidas

- **Validação no Windows pendente**: MSI e serviço do servidor no Windows Server; camada Win32 da guarda da área de transferência; consumo real. Os scripts PowerShell só tiveram conferência estrutural; o analisador do PowerShell e a execução ficam para o laboratório Windows.
- **Aplicativos de desktop**: texto digitado e anexo pelo botão não são inspecionados. Com conta pessoal, não existe ponto oficial de inspeção. O histórico do Win+V precisa estar desligado por GPO.
- **Extensão**: depende dos seletores de cada site; quando a interface muda, aparece um aviso e um evento, e há seletores extras por política. Não cobre "regenerar", voz, sugestões clicáveis nem edição de mensagens antigas.
- **Detecção**: o NER de nomes é probabilístico. Senha só de letras sem palavra-chave não é detectada. Credenciais "disfarçadas" (espaçadas, divididas) passam.
- **Arquivos**: ODF não tem cópia sanitizada (é bloqueado se tiver dado pessoal). CPF com zero à esquerda gravado como número no Excel não é detectado. PDF escaneado depende do OCR.
- **Painel**: login AD por LDAPS, sem SSO. Papel atualizado a cada login. Alertas só no painel (SIEM pela API de consulta).
- **ldap3** tem pouca manutenção (funciona no Python 3.11 fixado).

## 9. Próximos passos (piloto)

1. Laboratório Windows: gerar o MSI e o pacote do servidor nos scripts de build, instalar e rodar o roteiro de validação do `AD-GPO.md` (seção 6).
2. Piloto com um grupo pequeno (TI + Segurança): 2 a 4 semanas, com relatório de consumo em 3 perfis de máquina.
3. Medir falsos positivos com mensagens reais anonimizadas e ajustar as regras no painel (treinamento por .md).
4. Depois do piloto: hooks de Codex, Gemini CLI e Cursor; adaptador genérico da extensão; SSO; integração com SIEM.
