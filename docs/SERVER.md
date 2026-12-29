# Servidor e painel

O servidor é uma API FastAPI com painel web para consultar eventos, editar políticas e publicar pacotes assinados para os agentes.

## Execução local

```powershell
docker compose up --build
```

O ambiente local usa PostgreSQL e pode ser iniciado apenas para demonstração. As variáveis de conexão devem ser fornecidas pelo arquivo `.env` local; nenhum valor real deve ser versionado.

## Componentes

- API de inscrição e eventos dos agentes;
- armazenamento de eventos e metadados;
- editor e publicação de políticas;
- verificação de assinatura dos pacotes;
- painel com autenticação local para desenvolvimento;
- endpoints de saúde e diagnóstico.

## Segurança

Use chaves geradas localmente e credenciais temporárias durante os testes. O servidor não deve receber o conteúdo original das mensagens: os agentes enviam apenas decisões, contagens e metadados necessários para auditoria.

Para a referência dos endpoints, consulte [`API.md`](API.md).
