# Contratos de API

Dois contratos: o **protocolo local** (extensão ↔ agente) e a **API do servidor** (agente ↔ servidor interno). Ambos são independentes da linguagem do agente: uma futura reimplementação em .NET deve manter estes formatos.

## 1. Protocolo local

```
Extensão Edge ──Native Messaging──▶ native host (processo do usuário) ──pipe──▶ Serviço AiDlpAgent
```

- **Enquadramento:** 4 bytes com o tamanho (uint32 little-endian) seguidos de JSON UTF-8. É o mesmo formato do Native Messaging, então o host só repassa os quadros.
- **Canal:** `\\.\pipe\ai-dlp-agent` no Windows. Em desenvolvimento no Linux/macOS, um socket Unix 0600.
- **Limites:** requisições de até 16 MiB (configurável; cabe uma imagem de 10 MB em base64); respostas de até 1 MiB (limite do Chromium); 120 requisições por minuto por usuário.
- **Identidade:** o `user_id` dos eventos vem do sistema operacional (impersonação do cliente do pipe → `DOMINIO\usuario`), nunca da mensagem. Mensagens com campos extras são rejeitadas.

### Requisições

```json
{"v": 1, "id": "abc123", "type": "scan_text",
 "payload": {"text": "...", "application": "chatgpt", "destination": "chatgpt.com", "channel": "message"}}
```
`channel`: `message` | `paste` | `file`. O `destination` precisa estar em `destinations` do config.json (subdomínios aceitos).

```json
{"v": 1, "id": "abc126", "type": "scan_image",
 "payload": {"data": "<imagem em base64>", "application": "chatgpt", "destination": "chatgpt.com", "channel": "file"}}
```
`channel`: `file` (anexo ou arrastar e soltar) | `image` (colagem). O tipo é conferido pelos bytes iniciais (PNG, JPEG, WebP, BMP), não pelo nome. A resposta tem o mesmo formato de `scan_text`, com `content_type: "image"` e **nunca** traz texto (nem o lido pelo OCR, nem sanitizado). Motivos próprios de imagem: `IMAGE_NO_TEXT`, `OCR_FAILED`, `OCR_TIMEOUT`, `UNSUPPORTED_FORMAT`, `IMAGE_TOO_LARGE`, `IMAGE_UNREADABLE`. Erro `IMAGE_INSPECTION_DISABLED` quando `inspection.image_enabled = false`.

```json
{"v": 1, "id": "abc127", "type": "scan_file",
 "payload": {"data": "<arquivo em base64>", "name": "clientes.xlsx", "application": "chatgpt",
             "destination": "chatgpt.com", "channel": "file"}}
```
Qualquer arquivo (texto, CSV, Office, PDF, OpenDocument, imagem). O formato é identificado pelos bytes; `name` serve só de dica (.csv/.tsv) e **nunca** vai para log ou evento. Até `inspection.max_file_size_mb` (padrão 25 MB). Fila própria (`max_concurrent_file_scans`): um arquivo grande não atrasa as mensagens. Resposta: campos de `scan_text` sem `sanitized_text`, mais `file_kind` (`text`, `csv`, `rtf`, `docx`, `xlsx`, `pptx`, `pdf`, `odf`, `image`, `zip`, `ole`, `binary`, `file`) e `output_size`; com `SANITIZE`, também `output_id`, `output_mime` e `replaced` (valores distintos trocados). Motivos novos: `FILE_TOO_LARGE`, `FILE_UNREADABLE`, `FILE_ENCRYPTED`, `FILE_SCAN_TIMEOUT`, `FILE_CONTENT_UNVERIFIED`, `SANITIZATION_UNSUPPORTED`. Erro `FILE_INSPECTION_DISABLED` com `inspection.file_enabled = false`.

```json
{"v": 1, "id": "abc128", "type": "fetch_output", "payload": {"scan_id": "<output_id>", "offset": 0}}
```
Baixa a cópia sanitizada em partes de 512 KB (o Native Messaging limita a 1 MB cada mensagem do serviço para a extensão): `{"data": "<base64>", "offset", "next", "total", "done"}`. A cópia fica só na memória do agente, por até 2 minutos, para o **mesmo usuário do Windows** que pediu a inspeção, e é apagada depois da última parte. Outro usuário ou cópia expirada: `OUTPUT_NOT_FOUND`.

```json
{"v": 1, "id": "abc129", "type": "client_config", "payload": {}}
```
Configuração para os processos do usuário (o `config.json` só é legível por administradores): `{"clipboard": {"enabled", "restore_on_leave", "apps": [{"exe", "application", "destination"}]}}`. Só entram aplicativos cujo destino está protegido. Usado pela guarda da área de transferência, que também usa `scan_text` (canal `paste`; textos acima de 40 mil caracteres vão por `scan_file`) e `scan_file` (canais `file` e `image`) com aplicação `claude-desktop`/`chatgpt-desktop`.

```json
{"v": 1, "id": "abc124", "type": "health"}
```

```json
{"v": 1, "id": "abc125", "type": "report",
 "payload": {"kind": "POSSIBLE_BYPASS", "application": "claude", "destination": "claude.ai", "channel": "message"}}
```
`kind`: `AGENT_UNAVAILABLE_BLOCK`, `UNSUPPORTED_UPLOAD_BLOCKED`, `INTERCEPTION_FAILED`, `POSSIBLE_BYPASS`, `USER_OVERRIDE_DENIED`.

### Respostas

```json
{"v": 1, "id": "abc123", "ok": true,
 "result": {"scan_id": "...", "content_type": "text", "sensitive": true,
            "entities": [{"type": "CPF", "count": 1, "confidence": 1.0}],
            "decision": "SANITIZE", "reason": "PERSONAL_DATA_SANITIZED", "severity": "LOW",
            "sanitized_text": "Cliente [PERSON_001], CPF [CPF_001]"}}
```
`sanitized_text` só existe quando `decision = SANITIZE`.

```json
{"v": 1, "id": "abc123", "ok": false, "error": "AGENT_UNAVAILABLE"}
```

| Erro | Significado | Ação da extensão |
|---|---|---|
| `AGENT_UNAVAILABLE` | native host não conseguiu falar com o serviço | **bloquear** e enviar `report AGENT_UNAVAILABLE_BLOCK` quando possível |
| `BUSY` | limite de inspeções simultâneas | bloquear e sugerir nova tentativa |
| `RATE_LIMITED` | > N requisições/minuto | bloquear |
| `DESTINATION_NOT_PROTECTED` | destino fora da lista | não inspecionar (extensão não deveria pedir) |
| `INVALID_JSON`, `INVALID_REQUEST`, `INVALID_PAYLOAD`, `MESSAGE_TOO_LARGE`, `TRUNCATED_FRAME` | mensagem inválida | bloquear |
| `ORIGIN_NOT_ALLOWED` | extensão fora de `allowed_origins` | bloquear |
| `INTERNAL_ERROR`, `TEXT_INSPECTION_DISABLED`, `IMAGE_INSPECTION_DISABLED`, `FILE_INSPECTION_DISABLED`, `OUTPUT_NOT_FOUND` | — | bloquear |
| `IDENTITY_UNAVAILABLE` | o serviço não conseguiu identificar o usuário do Windows | bloquear |

**Regra geral: qualquer resposta que não seja `ok: true` com `decision` ALLOW ou SANITIZE bloqueia o envio do conteúdo original.** Para imagens, só `ALLOW` libera. Para arquivos, `SANITIZE` libera **só a cópia** baixada por `fetch_output`; se o download falhar, o arquivo fica de fora.

## 2. API do servidor

Base: `server.url` (somente HTTPS). Autenticação individual por agente:

```
Authorization: Bearer <agent_secret>
X-Agent-Id: <agent_id>
```

| Método e caminho | Corpo | Resposta |
|---|---|---|
| `POST /api/v1/agents/register` | `{"enrollment_token", "hostname", "agent_version"}` (sem autenticação; token de uso único emitido pelo administrador) | `201 {"agent_id", "agent_secret"}` |
| `POST /api/v1/agents/heartbeat` | ver abaixo | `204` |
| `POST /api/v1/events` | `{"events": [evento, ...]}` (até `event_batch_size`) | `200 {"accepted": [ids], "duplicates": [ids], "rejected": [{"event_id", "error"}]}` |
| `GET /api/v1/policies/current` | `If-None-Match: <etag>` | `200 {"bundle": {...}}` + `ETag`, ou `304` |
| `GET /api/v1/health` | — | `200` |

Códigos tratados pelo agente: `401`/`403` → credencial inválida ou revogada (o agente para de tentar por 5 min e mantém a fila); `429`/`5xx`/erro de rede → reenvio com backoff exponencial por evento; `rejected` → descartado e contado em `events_rejected_by_server`.

### Evento

```json
{
  "event_id": "uuid", "timestamp": "2026-12-03T14:30:00.123Z",
  "event_type": "SANITIZATION",
  "agent_id": "agent-uuid", "agent_version": "0.1.0", "hostname": "NB-02345",
  "user_id": "PUBLIC\\joao.silva",
  "application": "chatgpt", "destination": "chatgpt.com", "channel": "message",
  "scan_id": "uuid", "content_type": "text",
  "detected_entities": [{"type": "CPF", "count": 1}, {"type": "BR_PHONE", "count": 1}],
  "severity": "low", "decision": "SANITIZE", "reason": "PERSONAL_DATA_SANITIZED", "result": "SUCCESS",
  "policy_id": "AI-DLP-PII-001", "policy_version": "2026.12.03-2", "scanner_version": "0.1.0",
  "duration_ms": 8.4
}
```

`event_type`: `INSPECTION` (ALLOW, só se `send_allow_events`), `SANITIZATION`, `BLOCK`, `REVIEW`, `FAILURE`, `POSSIBLE_BYPASS`.

O evento nunca contém texto, valores detectados, texto sanitizado, imagens ou nomes de arquivo. O servidor deve **rejeitar campos desconhecidos**.

### Pacote de política

```json
{
  "format": "aidlp-policy-bundle/1",
  "sequence": 12,
  "version": "2026.12.03-12",
  "created_at": "2026-12-03T18:00:00Z",
  "created_by": "ana",
  "comment": "bloqueio de códigos de contrato",
  "policy": { "...": "mesmo formato de policies/default.json" },
  "recognizers": { "custom_recognizers": [ { "name": "Custom_CONTRATO_INTERNO", "entity": "CONTRATO_INTERNO",
                   "patterns": [ { "name": "...", "regex": "...", "score": 0.9 } ], "deny_list": [], "context": [] } ] },
  "signature": { "alg": "Ed25519", "key_id": "...", "value": "<base64>" }
}
```

A assinatura cobre o JSON canônico sem o campo `signature` (chaves ordenadas, separadores `,` e `:`, UTF-8). O agente aplica o pacote válido de **maior `sequence`** entre o servidor e o arquivo da GPO. Com `PolicyPublicKey` configurada, pacote sem assinatura válida é rejeitado e vira um evento `FAILURE` (`POLICY_SIGNATURE_INVALID` ou `POLICY_INVALID`).

### Heartbeat

```json
{
  "agent_id": "...", "hostname": "NB-02345", "agent_version": "0.1.0", "scanner_version": "0.1.0",
  "policy_id": "AI-DLP-PII-001", "policy_version": "2026.12.03-2",
  "policy_sequence": 2, "policy_source": "server",
  "models_loaded": true, "queue_size": 0, "events_dropped": 0, "uptime_seconds": 3600,
  "stats": {"decision_allow": 120, "decision_sanitize": 4, "decision_block": 1}
}
```
`stats` são contadores desde o último heartbeat aceito (inclui inspeções ALLOW, que não geram eventos por padrão).


## 3. API de consulta (somente leitura)

Para scripts, relatórios e SIEM. Autenticação por **token pessoal** criado em *Minha conta* no painel (`Authorization: Bearer aidlp_...`) ou pela sessão do painel (cookie, para uso no navegador). O token herda o usuário: deixa de valer se for revogado ou se o usuário for desativado. O servidor guarda só o hash do token. Limite padrão: 120 requisições por minuto por usuário (`AIDLP_RATE_QUERY_PER_MIN`).

| Método e caminho | Resposta |
|---|---|
| `GET /api/v1/events` | `{"events": [...], "next_cursor": n | null, "total": n}` (do mais recente para o mais antigo, por ordem de chegada) |
| `GET /api/v1/events/{event_id}` | o evento, ou `404` |
| `GET /api/v1/agents` | `{"agents": [...], "latest_policy_sequence": n}` |

Filtros de `/api/v1/events` (todos opcionais, combináveis):

| Parâmetro | Exemplo | Observação |
|---|---|---|
| `period` | `24h`, `7d`, `30d`, `90d` | ignorado se `start`/`end` forem informados |
| `start`, `end` | `2026-12-01` | dias inteiros, horário de Brasília, `end` inclusivo |
| `user`, `hostname` | `ana` | trecho, sem diferenciar maiúsculas |
| `application`, `severity`, `decision`, `event_type`, `agent_id` | `chatgpt`, `high`, `BLOCK`, `POSSIBLE_BYPASS` | valor exato |
| `entity` | `CPF` | eventos em que o tipo foi detectado |
| `limit` | `100` | 1 a 500 |
| `cursor` | `next_cursor` da página anterior | `total` só vem na primeira página |

Exemplo (PowerShell):

```powershell
$h = @{ Authorization = "Bearer aidlp_..." }
$r = Invoke-RestMethod -Headers $h "https://dlp-server.internal:8443/api/v1/events?period=7d&decision=BLOCK&limit=500"
while ($r.next_cursor) { ... ; $r = Invoke-RestMethod -Headers $h ".../api/v1/events?period=7d&decision=BLOCK&limit=500&cursor=$($r.next_cursor)" }
```

Campos de cada evento: `event_id`, `received_at`, `timestamp`, `agent_id`, `hostname`, `user_id`, `event_type`, `application`, `destination`, `channel`, `content_type`, `detected_entities`, `severity`, `decision`, `reason`, `result`, `policy_id`, `policy_version`, `scanner_version`, `duration_ms`. Nenhum campo traz conteúdo inspecionado.

Erros: `401` sem autenticação válida (o segredo de um agente **não** abre esta API); `422` parâmetro fora do intervalo; `429` excesso de requisições (`Retry-After`).


## 4. Ferramentas instaladas e catálogo (Fases 7 e 8)

- **Canais novos em `scan_text`:** `prompt` (prompt de ferramenta de IA), `output` (saída de ferramenta que vai ao modelo), `action` (dados que o agente de IA vai enviar a um serviço externo, ex.: MCP). Eventos com aplicação `claude-code` e destino `api.anthropic.com`.
- **Eventos de arquivo:** `channel` = `file` (anexo, arrastar, leitura pelo hook) ou `image` (colagem); `content_type` = formato detectado (`docx`, `pdf`, `xlsx`, `csv`, `text`, `zip`...). O painel filtra por "Conteúdo".
- **Hook do Claude Code:** `python agent/hooks/run.py claude-code` lê o evento do Claude Code em stdin e responde no formato dos hooks (`decision: block` + `suppressOriginalPrompt`; `permissionDecision: deny`; `updatedToolOutput` com a mesma estrutura, só os textos trocados). Sem o serviço: bloqueia/nega/retém.
- **Heartbeat:** campo opcional `ai_tools: [{key, name, profiles, protected, protection}]` (sem nomes de usuário).
- **Pacote de política:** campo opcional `catalog: {destinations: [hosts], tools: [{key, name, paths, protection}]}`, coberto pela assinatura. O agente soma `destinations` aos destinos protegidos do `config.json` e usa `tools` no inventário. Hosts sem curinga; caminhos só `{home}/...` ou `{pf}/...`, sem `..`.
