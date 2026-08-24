# ImmutableLog Django Middleware

Middleware Django que captura automaticamente todas as requisições HTTP — erros, sucessos e exceções não tratadas — e envia eventos de auditoria imutáveis para o ImmutableLog.

---

## Instalação

A única dependência adicional é o `requests` (Django já está no projeto):

```bash
pip install requests
```

---

## Adicionar ao projeto

**Opção A — Copiar o arquivo:**

Copie `middleware.py` para dentro do seu projeto:

```
api_core/middleware.py
config/middleware.py
meu_projeto/middleware.py
```

**Opção B — Instalar em modo editável:**

```bash
pip install -e /caminho/para/integrations_immutablelog/immutablelog_django_middleware
```

---

## Variáveis de ambiente

| Variável             | Obrigatório | Default             | Descrição                              |
|----------------------|-------------|---------------------|----------------------------------------|
| `IMTBL_API_KEY`      | Sim         | —                   | Chave de API do ImmutableLog           |
| `IMTBL_URL`          | Sim         | —                   | URL base da API                        |
| `IMTBL_SERVICE_NAME` | Não         | `django-service`    | Nome do serviço exibido nos eventos    |
| `IMTBL_ENV`          | Não         | `production`        | Ambiente: `production`, `staging`, `development` |

> **Segurança:** nunca exponha `IMTBL_API_KEY` em código ou repositórios. Use sempre variáveis de ambiente.

---

## Configuração no `settings.py`

```python
# settings.py
import os

IMTBL_API_KEY      = os.environ.get("IMTBL_API_KEY", "")
IMTBL_URL          = os.environ.get("IMTBL_URL", "https://api.immutablelog.com")
IMTBL_SERVICE_NAME = os.environ.get("IMTBL_SERVICE_NAME", "django-service")
IMTBL_ENV          = os.environ.get("IMTBL_ENV", "production")
IMTBL_HEADERS      = {}  # headers extras opcionais

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",

    # ImmutableLog — adicione após os middlewares padrão do Django
    "api_core.middleware.ImmutableLogAuditMiddleware",
]
```

Se usou a Opção B (pacote instalado):

```python
"immutablelog_django_middleware.middleware.ImmutableLogAuditMiddleware",
```

Com `python-dotenv`:

```python
# settings.py (início do arquivo)
from dotenv import load_dotenv
from pathlib import Path

load_dotenv(Path(__file__).resolve().parent.parent / ".env")
```

Exemplo de `.env`:

```env
IMTBL_API_KEY=iml_live_xxxxxxxxxxxxxxxx
IMTBL_URL=https://api.immutablelog.com
IMTBL_SERVICE_NAME=meu-servico-django
IMTBL_ENV=production
```

---

## Como funciona

O middleware usa o padrão `MiddlewareMixin` do Django e intercepta o ciclo de vida completo de cada requisição:

| Hook                | Responsabilidade                                                  |
|---------------------|-------------------------------------------------------------------|
| `process_request`   | Captura o timestamp de início, gera o `request_id` e lê o body   |
| `process_response`  | Calcula a latência, emite o evento e injeta `X-Request-Id`        |
| `process_exception` | Captura exceções não tratadas e emite evento de erro              |

O header `X-Request-Id` é adicionado à resposta — ou reutilizado se já vier do cliente — para rastreabilidade end-to-end.

---

## Nome de evento customizado

Por padrão o evento é nomeado `http.{METHOD}.{view_name}` (ex: `http.GET.api:users-list`). Para sobrescrever em uma view específica:

```python
# views.py
def process_checkout(request):
    request.imtbl_event_name = "payment.checkout.initiated"
    # ... lógica de negócio ...
    return JsonResponse({"status": "ok"})
```

---

## Exclusão de rotas

Requisições para `http.GET.health-check` são ignoradas automaticamente. Para ignorar outras rotas, filtre pelo `imtbl_event_name` ou pelo path antes de registrar o evento dentro de `_emit`.

---

## Payload enviado

Cada evento enviado ao ImmutableLog segue esta estrutura:

```json
{
  "payload": "{\"id\":\"uuid\",\"kind\":\"success\",\"message\":\"GET /api/users concluído com sucesso\",\"timestamp\":\"2026-02-21T12:00:00Z\",\"context\":{\"ip\":\"1.2.3.4\",\"user_agent\":\"...\"},\"request\":{\"request_id\":\"uuid\",\"method\":\"GET\",\"path\":\"/api/users\",\"query_params\":null},\"metrics\":{\"latency_ms\":42,\"status_code\":200},\"severity\":\"low\"}",
  "meta": {
    "type": "success",
    "event_name": "http.GET.api:users-list",
    "service": "django-service",
    "request_id": "uuid",
    "env": "production",
    "environment": "production",
    "client_ip": "1.2.3.4",
    "http_method": "GET",
    "http_status": "200",
    "http_route": "api/users",
    "log_level": "info"
  }
}
```

> `env` é mantido por compatibilidade; `environment` é o nome canônico do contrato
> (`CONTRACT.md` §4.1 do `immutablelog_siem`). `client_ip`, `error_type` e `error_message`
> só aparecem quando o valor existe (IP resolvido, exceção capturada). `http_route` é a
> rota-template do framework quando disponível, não o caminho concreto — evita explodir a
> cardinalidade de `url.path` no Elasticsearch.

> O campo `payload` é uma **string JSON serializada** — não um objeto. Isso garante que o hash SHA-256 seja calculado sobre exatamente o que foi enviado.

---

## Comportamento

| Situação                           | Resultado                                               |
|------------------------------------|---------------------------------------------------------|
| `IMTBL_API_KEY` ou `IMTBL_URL` vazios | Evento não enviado (falha silenciosa, sem exceção)   |
| Requisição para `health-check`     | Evento ignorado                                         |
| Status 2xx                         | `kind: success`, `severity: low`                        |
| Status 3xx                         | `kind: info`, `severity: low`                           |
| Status 4xx / 5xx                   | `kind: error`, `severity: high`                         |
| Exceção não tratada                | `kind: error` com `exception` e `exception_message`     |
| Payload > 12KB                     | Campos `error` e `request_body` removidos automaticamente |
| Usuário autenticado                | `user_id`, `email` e `username` incluídos no contexto   |
