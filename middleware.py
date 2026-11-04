# flake8: noqa: E501
import hashlib
import ipaddress
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode

import requests
from django.conf import settings
from django.http import RawPostDataException
from django.utils.deprecation import MiddlewareMixin

logger = logging.getLogger(__name__)

MAX_PAYLOAD_BYTES = 12_000

# Chaves cujo valor nunca vai para o evento (body JSON/form e query string). A comparação
# usa a chave normalizada — minúscula, sem "-" e "_" —, então "api_key", "API-Key" e
# "apiKey" casam. Para acrescentar chaves sem editar este arquivo: settings.IMTBL_SENSITIVE_KEYS.
SENSITIVE_KEYS = {
    "password", "pwd", "passwd", "pass", "senha",
    "old_password", "new_password", "current_password", "confirm_password",
    "token", "access_token", "refresh_token", "id_token", "api_key", "apikey",
    "secret", "client_secret", "authorization", "auth", "cookie", "session", "sessionid",
    "credit_card", "card_number", "card", "cvv", "cvc",
    "pin", "ssn", "cpf", "rg", "otp", "code",
}
# Termos de alto risco: casam também como pedaço da chave ("userToken", "senha_atual", "card_cvv").
SENSITIVE_SUBSTRINGS = ("password", "passwd", "senha", "secret", "token", "apikey", "authorization", "cpf", "cvv", "card")
REDACTED = "***REDACTED***"


def _norm_key(key: str) -> str:
    return key.lower().replace("-", "").replace("_", "")


_SENSITIVE_NORM = frozenset(_norm_key(k) for k in SENSITIVE_KEYS)


def is_sensitive_key(key, extra=frozenset()) -> bool:
    if not isinstance(key, str):
        return False
    # Form/query parsers may preserve bracket or dotted notation as a flat key.
    parts = [key, *re.split(r"[\[\].]+", key)]
    return any(
        k in _SENSITIVE_NORM or k in extra or any(term in k for term in SENSITIVE_SUBSTRINGS)
        for k in (_norm_key(part) for part in parts if part)
    )


def redact(obj, extra=frozenset()):
    """Substitui, recursivamente, o valor de chaves sensíveis por REDACTED (lista vira lista de REDACTED)."""
    if isinstance(obj, dict):
        return {
            k: (([REDACTED] * len(v) if isinstance(v, list) else REDACTED) if is_sensitive_key(k, extra) else redact(v, extra))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact(v, extra) for v in obj]
    return obj


def safe_body(raw_data, content_type: str | None, extra=frozenset()) -> str:
    """Versão do body que pode ir para o evento: JSON (objeto/lista) ou form-urlencoded com
    as chaves sensíveis redigidas. Qualquer outro formato — multipart, binário, texto — vira
    um marcador curto; o conteúdo nunca vai."""
    ctype = (content_type or "").split(";")[0].strip().lower()
    if ctype.startswith("multipart/"):
        return "[omitido: multipart]"
    try:
        text = raw_data.decode("utf-8") if isinstance(raw_data, bytes) else str(raw_data)
    except UnicodeDecodeError:
        return "[omitido: binário]"
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, (dict, list)):
        return json.dumps(redact(parsed, extra), ensure_ascii=False)
    if ctype == "application/x-www-form-urlencoded":
        pairs = parse_qsl(text, keep_blank_values=True)
        return urlencode([(k, REDACTED if is_sensitive_key(k, extra) else v) for k, v in pairs], safe="*@")
    return "[omitido: não é JSON nem form]"


def body_is_safe_to_read(request) -> bool:
    """Ler request.body acima de DATA_UPLOAD_MAX_MEMORY_SIZE levanta RequestDataTooBig
    (400 antes da view, sem evento) e, em multipart, carrega o arquivo inteiro em memória.
    Só lê corpo não-multipart com CONTENT_LENGTH conhecido e dentro do limite."""
    if request.META.get("CONTENT_TYPE", "").lower().startswith("multipart/"):
        return False
    try:
        content_length = int(request.META.get("CONTENT_LENGTH"))
    except (TypeError, ValueError):
        return False
    max_size = settings.DATA_UPLOAD_MAX_MEMORY_SIZE
    return max_size is None or 0 <= content_length <= max_size

def clamp_payload(payload: dict) -> str:
    """Garante payload JSON abaixo do limite em bytes (UTF-8 do JSON, como o core mede)."""
    s = json.dumps(payload, ensure_ascii=False)
    b = s.encode("utf-8")
    if len(b) <= MAX_PAYLOAD_BYTES:
        return s

    # Se passou do limite, remove o bloco de erro (é nele que fica o request_body)
    payload = dict(payload)
    payload.pop("error", None)

    s2 = json.dumps(payload, ensure_ascii=False)
    if len(s2.encode("utf-8")) <= MAX_PAYLOAD_BYTES:
        return s2

    # Último recurso: payload mínimo, sem context/request/metrics/severity. Cada string
    # mantida tem teto: o escape JSON usa até 6 bytes por caractere (ex.: \u0000).
    minimal = {
        "id": (payload.get("id") or "")[:128],
        "kind": payload.get("kind"),
        "message": (payload.get("message") or "event")[:500],
        "timestamp": (payload.get("timestamp") or "")[:64],
    }
    s3 = json.dumps(minimal, ensure_ascii=False)
    if len(s3.encode("utf-8")) <= MAX_PAYLOAD_BYTES:
        return s3
    return json.dumps({"kind": payload.get("kind"), "message": "Event payload exceeded size limit"}, ensure_ascii=False)


def hash_body(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()

def severity_from(status_code: int | None, exc: Exception | None) -> str:
    if exc is not None:
        return "error"
    if status_code is None:
        return "info"
    if status_code >= 400:
        return "error"
    if status_code >= 300:
        return "info"
    if status_code >= 200:
        return "success"
    return "info"

def get_severity_level(kind: str, status_code: int | None) -> str:
    """Retorna o nível de severidade: low, medium, high"""
    if kind == "error":
        return "high"
    elif kind == "warning":
        return "medium"
    return "low"

def bare_ip(value) -> str | None:
    """IP puro de `value`, ou None se não for um IP válido.

    Faz strip, tira a porta ("10.0.0.1:8080", "[2001:db8::1]:8080") e os colchetes
    ("[2001:db8::1]") e valida com ipaddress, sem DNS ("localhost" não passa). A
    plataforma só promove a source.ip um IP sem porta e descarta o resto em silêncio.
    """
    if not isinstance(value, str):
        return None
    v = value.strip()
    if v.startswith("["):
        end = v.find("]")
        if end == -1:
            return None
        rest = v[end + 1:]
        if rest and not rest.startswith(":"):
            return None
        v = v[1:end]
    elif v.count(":") == 1:
        v = v.split(":", 1)[0]
    # Zona IPv6 ("fe80::1%eth0") passa no ipaddress, mas não no parser da plataforma.
    if not v or "%" in v:
        return None
    try:
        ipaddress.ip_address(v)
    except ValueError:
        return None
    return v

def get_client_ip(request) -> str | None:
    """IP do cliente: 1º item do X-Forwarded-For, senão REMOTE_ADDR.

    Candidato que não é IP válido é pulado. Nenhum válido: None (e client_ip fica
    de fora do evento). O X-Forwarded-For só é confiável atrás de um proxy que o
    sobrescreve; sem isso, quem chama escreve o IP que quiser.
    """
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = bare_ip(x_forwarded_for.split(',')[0])
        if ip:
            return ip
    return bare_ip(request.META.get('REMOTE_ADDR'))

def get_http_route(request) -> str:
    """Rota do evento para o meta.http_route.

    Prefere a rota-template resolvida pelo Django (ex.: 'api/orders/<int:pk>') ao path
    concreto (ex.: '/api/orders/42'): o path concreto carrega o ID e explode a
    cardinalidade do campo no Elasticsearch. Cai no path quando a URL ainda não foi
    resolvida (ex.: 404 antes do resolver).
    """
    rm = getattr(request, "resolver_match", None)
    route = getattr(rm, "route", None) if rm else None
    if route:
        return route if route.startswith("/") else f"/{route}"
    return request.path

def log_level_from(kind: str) -> str:
    """Mapeia o kind do middleware para o meta.log_level (ECS log.level).

    error -> error, warning -> warn, e tudo que é sucesso/informativo -> info.
    """
    if kind == "error":
        return "error"
    if kind == "warning":
        return "warn"
    return "info"

def extract_error_info(exc: Exception | None) -> tuple[str | None, str | None]:
    """Par (classe, mensagem) da exceção, usado tanto no payload.error quanto no meta.error_*."""
    if exc is None:
        return None, None
    return type(exc).__name__, str(exc)

def get_user_context(request) -> dict:
    """Extrai informações do usuário do request"""
    context = {
        "user_agent": request.META.get('HTTP_USER_AGENT', 'unknown'),
    }
    client_ip = get_client_ip(request)
    if client_ip:
        context["ip"] = client_ip
    
    # Adiciona dados do usuário autenticado se existir
    if hasattr(request, 'user') and request.user.is_authenticated:
        context["user_id"] = request.user.id
        context["email"] = getattr(request.user, 'email', None)
        context["username"] = getattr(request.user, 'username', None)
    
    return context

def generate_message(request, status_code: int | None, exc: Exception | None, kind: str) -> str:
    """Gera uma mensagem descritiva para o evento"""
    method = request.method
    path = request.path
    
    if exc:
        return f"{method} {path} falhou com exceção: {type(exc).__name__}"
    
    if kind == "error":
        return f"{method} {path} retornou erro {status_code}"
    elif kind == "success":
        return f"{method} {path} concluído com sucesso"
    elif kind == "warning":
        return f"{method} {path} concluído com avisos"
    else:
        return f"{method} {path} processado"

def default_event_name(request) -> str:
    # tenta rota nomeada, senão cai pro path
    rm = getattr(request, "resolver_match", None)
    if rm and rm.view_name:
        return f"http.{request.method}.{rm.view_name}"
    return f"http.{request.method} {request.path}"

class ImmutableLogAuditMiddleware(MiddlewareMixin):
    def process_request(self, request):
        request._imtbl_started_at = time.time()
        request.request_id = request.headers.get("X-Request-Id") or str(uuid.uuid4())
        try:
            request.data = request.body if body_is_safe_to_read(request) else None
        except RawPostDataException:
            # Outro middleware já consumiu o stream (ex.: leu request.POST de um multipart).
            request.data = None

    def process_response(self, request, response):
        # Um evento por requisição: se process_exception já emitiu (com a exceção), não
        # emite de novo — seria um segundo evento com a mesma Idempotency-Key.
        if not getattr(request, "_imtbl_emitted", False):
            self._emit(request, response=response, exc=None)
        response["X-Request-Id"] = getattr(request, "request_id", "")
        return response

    def process_exception(self, request, exception):
        # Emite aqui, e não no process_response, porque com DEBUG_PROPAGATE_EXCEPTIONS
        # o process_response nunca roda e o evento da exceção se perderia.
        request._imtbl_emitted = True
        self._emit(request, response=None, exc=exception)
        return None

    def _emit(self, request, response=None, exc=None):
        try:
            started = getattr(request, "_imtbl_started_at", None)
            latency_ms = int((time.time() - started) * 1000) if started else None
            status_code = getattr(response, "status_code", 500 if exc else None)

            event_name = getattr(request, "imtbl_event_name", None) or default_event_name(request)
            service_name = getattr(settings, "IMTBL_SERVICE_NAME", "django-service")
            kind = severity_from(status_code, exc)
            extra_keys = frozenset(_norm_key(k) for k in getattr(settings, "IMTBL_SENSITIVE_KEYS", ()))

            # Construir payload rico estruturado
            payload = {
                "id": str(uuid.uuid4()),
                "kind": kind,
                "message": generate_message(request, status_code, exc, kind),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "context": get_user_context(request),
                "request": {
                    "request_id": getattr(request, "request_id", None),
                    "method": request.method,
                    "path": request.path,
                    "query_params": redact(dict(request.GET), extra_keys) if request.GET else None,
                },
                "metrics": {
                    "latency_ms": latency_ms,
                    "status_code": status_code,
                },
                "severity": get_severity_level(kind, status_code),
            }

            # Adiciona detalhes específicos por tipo de evento
            if kind == "error":
                error_details = {
                    "status_code": status_code,
                    "retryable": status_code in [408, 429, 500, 502, 503, 504] if status_code else False,
                }
                
                if exc:
                    error_details["exception"], error_details["exception_message"] = extract_error_info(exc)

                # Adiciona body e hash apenas em erros
                try:
                    raw_data = getattr(request, "data", None)
                    if raw_data:
                        error_details["request_body_hash"] = hash_body(raw_data)
                        if len(raw_data) < 2000:  # Só incluir body pequeno, e nunca cru
                            error_details["request_body"] = safe_body(raw_data, request.META.get("CONTENT_TYPE"), extra_keys)
                except Exception:
                    pass
                
                payload["error"] = error_details

            elif kind == "success":
                payload["success"] = {
                    "status_code": status_code,
                    "result": "ok" if status_code == 200 else "processed",
                }

            elif kind == "warning":
                payload["warning"] = {
                    "status_code": status_code,
                    "details": f"Response status {status_code} may indicate issues",
                }

            elif kind == "info":
                payload["info"] = {
                    "status_code": status_code,
                    "action": request.method.lower(),
                }

            # Construir meta
            # Além das chaves próprias do middleware, aqui vão as chaves reservadas de
            # observabilidade do contrato (service, environment, client_ip, http_method,
            # http_status, http_route, log_level, error_type, error_message). Todas string:
            # o core só aceita meta como mapa string -> string.
            env_name = getattr(settings, "IMTBL_ENV", "production")
            meta = {
                "type": kind,
                "event_name": event_name,
                "service": service_name,
                "request_id": getattr(request, "request_id", None),
                # "env" é o nome legado, mantido porque há cliente em produção que pode lê-lo;
                # "environment" é o nome canônico do contrato. Os dois carregam o mesmo valor.
                "env": env_name,
                "environment": env_name,
                "http_method": request.method,
                "http_route": get_http_route(request),
                "log_level": log_level_from(kind),
            }

            # client_ip precisa vir no meta (e não só no payload) para o SIEM promover a
            # source.ip. Sem IP válido, a chave fica de fora (nunca "unknown").
            client_ip = get_client_ip(request)
            if client_ip:
                meta["client_ip"] = client_ip

            if status_code is not None:
                meta["http_status"] = str(status_code)

            error_type, error_message = extract_error_info(exc)
            if error_type:
                meta["error_type"] = error_type
            if error_message:
                meta["error_message"] = error_message[:500]

            # Construir evento
            event = {
                "payload": clamp_payload(payload),  # API expects payload as JSON string
                "meta": meta,
            }

            # Construir headers
            app_headers = dict(getattr(settings, 'IMTBL_HEADERS', {}))
            app_headers['Authorization'] = f'Bearer {settings.IMTBL_API_KEY}'
            app_headers['Content-Type'] = 'application/json'
            app_headers['Idempotency-Key'] = f'{event_name}-{request.request_id}'
            app_headers['Request-Id'] = request.request_id
            # Timezone do cliente (default São Paulo) - não sobrescreve se já vier do cliente
            app_headers.setdefault('X-Client-TZ', 'America/Sao_Paulo')
            app_headers.setdefault('X-Client-Offset-Minutes', '-180')

            # Validações antes de enviar
            if not settings.IMTBL_API_KEY or not settings.IMTBL_URL:
                return
            
            if event_name == 'http.GET.health-check':
                return
            
            # Enviar evento
            url_imtbl = f'{settings.IMTBL_URL}/v1/events'
            res = requests.post(url_imtbl, json=event, headers=app_headers, timeout=5)
            
            # Status de erro do ImmutableLog: o evento não foi gravado (não há retry).
            if res.status_code >= 400:
                logger.warning("ImmutableLog event rejected: status=%s body=%s", res.status_code, (res.text or "")[:300])
                return

            # Log de sucesso
            try:
                if res.content and "application/json" in (res.headers.get("Content-Type") or ""):
                    logger.info("ImmutableLog event sent: %s", res.json())
                else:
                    logger.info("ImmutableLog event sent: status=%s", res.status_code)
            except ValueError:
                logger.info("ImmutableLog event sent: status=%s", res.status_code)

        except Exception as e:
            logger.warning("ImmutableLogAuditMiddleware _emit failed: %s", e)
            return 
