# Watchtower DLP

Camada local de proteção contra vazamento de dados no uso de ferramentas de IA. O projeto inspeciona mensagens, arquivos e imagens antes do envio, podendo sanitizar dados pessoais, bloquear segredos e registrar somente metadados.

> Projeto experimental para demonstração técnica. Não é uma solução pronta para produção e não garante a detecção de toda informação sensível.

## O que está incluído

- motor de inspeção de texto com políticas configuráveis;
- reconhecimento de dados pessoais, credenciais e tokens;
- sanitização com marcadores consistentes;
- inspeção local de arquivos e imagens;
- agente local com fila e envio de eventos;
- extensão de navegador para fluxos de IA;
- servidor FastAPI com painel e regras assinadas;
- políticas de exemplo em JSON;
- execução local com Docker Compose.

## Início rápido

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r agent\requirements-dev.txt
.\.venv\Scripts\python.exe -m agent.scanner.cli
.\.venv\Scripts\python.exe -m agent.scanner.cli --text "Mensagem de exemplo com [DADO_PESSOAL]"
```

O scanner trabalha localmente e retorna uma decisão (`ALLOW`, `SANITIZE`, `REVIEW` ou `BLOCK`) de acordo com as políticas carregadas.

## Estrutura

```text
agent/               agente, scanner, políticas e comunicação local
browser-extension/   extensão MV3 para navegadores compatíveis
server/              API FastAPI, painel e serviços de regras
policies/            políticas de exemplo
docs/                documentação técnica
docker-compose.yml   ambiente local opcional
```

## Privacidade

- a inspeção acontece localmente;
- o resultado de auditoria não inclui o texto original;
- os logs não devem conter conteúdo inspecionado;
- falhas de inspeção seguem uma política de bloqueio seguro;
- não há tabela de correspondência entre marcador e valor original.

Consulte [`docs/MVP.md`](docs/MVP.md), [`docs/API.md`](docs/API.md) e [`docs/POLICIES.md`](docs/POLICIES.md) para detalhes técnicos.
## Hospedagem segura

A publicação recomendada separa a interface estática da API e evita qualquer segredo no navegador:

1. **Frontend estático:** hospede os arquivos em um CDN/hosting estático. O navegador recebe somente a chave pública do Supabase para iniciar magic link ou Google Provider; ela não autoriza acesso direto aos dados.
2. **MFA obrigatório:** após o primeiro login, exija um segundo fator TOTP por aplicativo autenticador antes de liberar recursos protegidos.
3. **Sessão curta:** use TTL curto e rotação controlada. O frontend envia o JWT, e o backend valida assinatura, emissor, audiência, expiração e identidade.
4. **Backend e banco:** use o Supabase por transaction pool, com uma role exclusiva do projeto, acesso mínimo às tabelas necessárias e sem bypass de RLS. As políticas devem restringir leitura e alteração aos dados do próprio usuário.
5. **Sem service token:** não use `service_role` ou equivalente no frontend, no repositório ou no fluxo normal da aplicação.
6. **Secrets na nuvem:** mantenha variáveis somente no Secret Manager. Cada projeto deve ter uma conta de serviço própria, com leitura apenas dos seus secrets; faça rotação semanal e nunca imprima credenciais nos logs.
7. **Borda:** restrinja CORS a origens conhecidas, aplique rate limiting por IP/usuário/rota e proteção de geolocalização na borda ou WAF.

Antes de produção, valide RLS, MFA, rotação de secrets, CORS e rate limiting com testes automatizados e revisão de segurança.
