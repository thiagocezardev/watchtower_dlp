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
