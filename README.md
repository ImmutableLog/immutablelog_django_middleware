# ImmutableLog Django Middleware

Middleware Django que captura automaticamente as requisições HTTP — erros, sucessos e exceções não tratadas — e envia eventos de auditoria imutáveis para o ImmutableLog. Todas, exceto: `GET` na view nomeada `health-check` (sem namespace); requisições respondidas por um middleware que vem antes dele na lista `MIDDLEWARE`; e qualquer requisição quando `IMTBL_API_KEY` ou `IMTBL_URL` estão vazios. Se o envio falhar por rede ou timeout, o middleware só registra um `warning` no log e o evento se perde.

> **Aviso de segurança — leia antes de usar em produção.** Em respostas 4xx/5xx e em exceções não tratadas, quando o body da requisição tem menos de 2000 bytes, o middleware coloca uma versão dele em `error.request_body` no payload do evento, e a query string vai sempre em `request.query_params`. Os dois passam pela redação descrita em [Redação de dados sensíveis](#redação-de-dados-sensíveis): o valor de chaves como `password`, `token` e `cpf` é trocado por `***REDACTED***`, e body que não é JSON nem form vira um marcador, sem o conteúdo. A redação é **por nome de chave**: segredo guardado numa chave com outro nome sai como veio. Confira se as chaves que a sua aplicação usa estão cobertas e acrescente as que faltarem em `IMTBL_SENSITIVE_KEYS`. O evento selado no ledger **não pode ser apagado** depois.
>
> **Copiou este arquivo antes de 2026-11-03?** A versão anterior enviava o body e a query **crus, sem redação nenhuma** — a senha de um login que falha ia inteira para o ledger. Ela continua assim na sua aplicação até você copiar o `middleware.py` de novo.

---

## Instalação

Requer **Python 3.10 ou superior** (o arquivo usa anotações `int | None` sem `from __future__ import annotations`).

A única dependência adicional é o `requests` (Django já está no projeto):

```bash
pip install requests
```

---

## Adicionar ao projeto

Copie `middleware.py` para dentro do seu projeto:

```
api_core/middleware.py
config/middleware.py
meu_projeto/middleware.py
```

Não há pacote instalável: este diretório só tem `README.md` e `middleware.py` (sem `setup.py`, `pyproject.toml` nem `__init__.py`), então `pip install` apontando para ele não funciona.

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
IMTBL_SENSITIVE_KEYS = []  # opcional: chaves extras a redigir (ex.: ["matricula"])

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
| `process_request`   | Captura o timestamp de início, gera o `request_id` e lê o body, quando é seguro ler (veja abaixo) |
| `process_response`  | Calcula a latência, emite o evento (se `process_exception` ainda não emitiu) e injeta `X-Request-Id` |
| `process_exception` | Captura exceções não tratadas e emite o evento de erro, com `error_type` e `error_message` |

Cada requisição gera **um** evento. Em exceção não tratada, ele sai do `process_exception`, e o `process_response` que o Django chama depois não emite de novo.

O body só é lido quando o `Content-Type` não é `multipart/*`, o `CONTENT_LENGTH` existe e é válido, e ele não passa de `DATA_UPLOAD_MAX_MEMORY_SIZE`. Se outro middleware já consumiu o stream, o middleware segue sem body, em vez de quebrar a requisição com 500. Quando o body não é lido, o evento sai sem `request_body` e sem `request_body_hash`, e a view recebe a requisição normalmente.

O `payload` tem teto de 12.000 bytes, medidos em UTF-8 sobre a string JSON que vai no evento (o ImmutableLog recusa acima de 16 KB). Se passar, o middleware tira primeiro o bloco `error` — e com ele `request_body` e `request_body_hash`. Se ainda passar, manda só `id` (até 128 caracteres), `kind`, `message` (até 500 caracteres) e `timestamp` (até 64): `context`, `request`, `metrics`, `severity` e o bloco `success`/`info`/`warning` se perdem. Se nem isso couber, manda `{"kind": ..., "message": "Event payload exceeded size limit"}`. Nos três casos o evento é enviado, com o `meta` inteiro.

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
  "payload": "{\"id\":\"uuid\",\"kind\":\"success\",\"message\":\"GET /api/users concluído com sucesso\",\"timestamp\":\"2026-02-21T12:00:00.123456+00:00\",\"context\":{\"ip\":\"1.2.3.4\",\"user_agent\":\"...\"},\"request\":{\"request_id\":\"uuid\",\"method\":\"GET\",\"path\":\"/api/users\",\"query_params\":null},\"metrics\":{\"latency_ms\":42,\"status_code\":200},\"severity\":\"low\",\"success\":{\"status_code\":200,\"result\":\"ok\"}}",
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
    "http_route": "/api/users",
    "log_level": "info"
  }
}
```

> `env` é mantido por compatibilidade; `environment` é o nome canônico do contrato
> (`CONTRACT.md` §4.1 do `immutablelog_siem`). `client_ip`, `error_type` e `error_message`
> só aparecem quando o valor existe (IP válido, exceção capturada). `http_route` é a
> rota-template do framework quando disponível, não o caminho concreto — evita explodir a
> cardinalidade de `url.path` no Elasticsearch.

> O campo `payload` é uma **string JSON serializada** — não um objeto. Isso garante que o hash SHA-256 seja calculado sobre exatamente o que foi enviado.

---

## Redação de dados sensíveis

A redação vale para `request.query_params` e para `error.request_body`. O `request_body_hash` continua sendo o SHA-256 do body original, sem redação.

**Como uma chave é reconhecida.** A chave é normalizada (minúsculas, sem `-` nem `_`) e comparada com a lista `SENSITIVE_KEYS` do `middleware.py`: `password`, `pwd`, `passwd`, `pass`, `senha`, `old_password`, `new_password`, `current_password`, `confirm_password`, `token`, `access_token`, `refresh_token`, `id_token`, `api_key`, `apikey`, `secret`, `client_secret`, `authorization`, `auth`, `cookie`, `session`, `sessionid`, `credit_card`, `card_number`, `card`, `cvv`, `cvc`, `pin`, `ssn`, `cpf`, `rg`, `otp`, `code`. Assim, `api_key`, `API-Key` e `apiKey` casam do mesmo jeito. Os termos de alto risco também casam quando aparecem dentro da chave: `password`, `passwd`, `senha`, `secret`, `token`, `apikey`, `authorization`, `cpf`, `cvv`, `card`. Por isso `userToken`, `senha_atual` e `card_cvv` também são redigidos.

**Chaves extras.** `IMTBL_SENSITIVE_KEYS` (lista no `settings.py`) acrescenta chaves à lista, com a mesma normalização. Ela não remove nenhuma das chaves padrão.

**O que acontece com cada body:**

| Body                                   | O que vai em `error.request_body`                                  |
|----------------------------------------|---------------------------------------------------------------------|
| JSON (objeto ou lista)                 | O JSON re-serializado, com chaves sensíveis redigidas em qualquer nível |
| `application/x-www-form-urlencoded`    | O form re-codificado, com chaves sensíveis redigidas                |
| `multipart/*`                          | Nada: o body não é lido (sem `request_body` e sem `request_body_hash`) |
| Binário (não é UTF-8)                  | `[omitido: binário]`                                                |
| Qualquer outro (texto, XML, JSON escalar) | `[omitido: não é JSON nem form]`                                 |

Na query, um parâmetro sensível repetido vira uma lista de `***REDACTED***` (ex.: `{"token": ["***REDACTED***"]}`).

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
| Payload > 12.000 bytes (UTF-8)     | Sai sem `error` (e sem `request_body`); se ainda passar, só `id`, `kind`, `message` e `timestamp`; em último caso, só `kind` e uma `message` fixa. O evento é enviado |
| Usuário autenticado                | `user_id`, `email` e `username` incluídos no contexto   |
| Body multipart, sem `CONTENT_LENGTH` ou acima de `DATA_UPLOAD_MAX_MEMORY_SIZE` | Body não é lido; a view responde normalmente; evento sem `request_body` e sem `request_body_hash` |
| ImmutableLog responde 4xx/5xx      | `warning` no log com o status; o evento não foi gravado |

---

## Limitações conhecidas

- **Redação só por nome de chave:** segredo numa chave fora da lista (ou dentro de um texto livre num campo comum) sai como veio. `error.exception_message`, `meta.error_message`, o path e o `user_agent` não passam por redação.
- **`client_ip` pode ser forjado:** vem do primeiro item do header `X-Forwarded-For`, sem verificar se a requisição passou por um proxy confiável. Sem esse header, ou se o primeiro item não for um IP válido, usa `REMOTE_ADDR`. Quem chama a API pode escrever o IP que quiser.
- **`client_ip` é sempre um IP puro, ou não vem:** a porta e os colchetes saem (`203.0.113.7:4711` vira `203.0.113.7`, `[2001:db8::1]:8080` vira `2001:db8::1`) e o valor é validado com `ipaddress`, sem DNS (`localhost` não passa). Sem nenhum IP válido, `client_ip` fica de fora do `meta` e `ip` fica de fora do `context` do payload. Nunca sai `"unknown"`.
- **`Idempotency-Key` controlada pelo cliente:** a chave é `{event_name}-{X-Request-Id}`, e o `X-Request-Id` é o que o cliente mandou (só é gerado quando falta). Duas requisições com o mesmo `X-Request-Id` na mesma view geram a mesma chave, e o ImmutableLog responde `duplicate` sem gravar a segunda.
- **Envio síncrono, sem retry:** o `POST` ao ImmutableLog roda dentro da requisição, com `timeout=5`. Se falhar por rede ou timeout, não há nova tentativa nem fila: o evento se perde e só fica um `warning` no log. Se o ImmutableLog responder com status de erro (ex.: 401), o middleware registra um `warning` com o status e o começo da resposta, e também não tenta de novo: o evento se perde.
- **Exceção sempre registrada como 500:** o evento de exceção sai do `process_exception`, antes de o Django montar a resposta, e leva `http_status` 500 mesmo quando a exceção vira outra resposta — por exemplo, `Http404` levantado na view vira 404 para o cliente e 500 no evento, com `error_type: Http404`.
- **Fuso fixo:** os headers `X-Client-TZ: America/Sao_Paulo` e `X-Client-Offset-Minutes: -180` são enviados sempre, a menos que você os defina em `IMTBL_HEADERS`.
- **Dados pessoais no payload:** com usuário autenticado, `user_id`, `email` e `username` vão em `context`.
- **Sem trilha:** o middleware não envia a chave `immutable_trail` no `meta`, e não há como acrescentá-la sem editar o `_emit`.
- **`env` e `environment` duplicados:** as duas chaves vão sempre juntas no `meta`, com o mesmo valor.
- **Evento enxuto acima de 12.000 bytes:** com query, path ou `User-Agent` grandes, o payload perde `context`, `request` e `metrics` — IP, user agent, método, path, query, latência e status deixam de estar no payload, e a `message` vai truncada em 500 caracteres. O `meta` continua com `http_method`, `http_status`, `http_route` e `client_ip`.
- **`meta` sem limite de tamanho:** o teto vale só para o `payload`. Numa URL que não resolve (404), `event_name` e `http_route` levam o path concreto inteiro, e a `Idempotency-Key` também: um path de 20 KB gera um `meta` de ~40 KB e um header de ~20 mil caracteres. Um `X-Request-Id` grande do cliente vai do mesmo jeito para `meta.request_id` e para a chave.

### Chaves sensíveis aninhadas

A sanitização reconhece também componentes de chaves em notação de colchetes e pontos, como `person[pin]`, `items[][code]` e `user.ssn`, mesmo quando o parser mantém a chave como uma string. Os valores dessas chaves são substituídos por `***REDACTED***`. Vale para o form, para chaves de JSON e para a query: `person[pin]`, `person[ssn]`, `items[][code]`, `user.pin`, `user.ssn` e `profile[password]` são redigidos.

Outros separadores **não** são reconhecidos: `user:pin`, `user/pin`, `user pin`, `user|ssn` e `user,pin` saem como vieram. `-` e `_` também não separam componentes — a normalização só os remove —, então `user-pin`, `user__pin`, `user_ssn`, `pin_code` e `ssn_number` também saem como vieram. Acrescente-os em `IMTBL_SENSITIVE_KEYS` se a sua aplicação usar. No sentido contrário, componentes curtos da lista passam a redigir chaves que não são segredo, como `error.code`, `status[code]`, `zip.code`, `country.code`, `auth.method`, `session.id` e `pass.through`.

Uma cópia do `middleware.py` sem esse reconhecimento deixa passar o valor de `person[pin]` e afins até você copiar o arquivo de novo.
