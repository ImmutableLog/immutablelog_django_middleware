# flake8: noqa: E501
import hashlib
import json
import logging
import time
import uuid
from datetime import datetime, timezone

import requests
from django.conf import settings
from django.utils.deprecation import MiddlewareMixin

logger = logging.getLogger(__name__)

MAX_PAYLOAD_BYTES = 12_000

def clamp_payload(payload: dict) -> str:
    """Garante payload JSON abaixo do limite em bytes."""
    s = json.dumps(payload, ensure_ascii=False)
    b = s.encode("utf-8")
    if len(b) <= MAX_PAYLOAD_BYTES:
        return s
    
    # Se passou do limite, remove campos grandes
    payload = dict(payload)
    payload.pop("error", None)
    payload.pop("request_body", None)
    
    s2 = json.dumps(payload, ensure_ascii=False)
    if len(s2.encode("utf-8")) <= MAX_PAYLOAD_BYTES:
        return s2
    
    # Último recurso: payload mínimo
    minimal = {
        "id": payload.get("id"),
        "kind": payload.get("kind"),
        "message": (payload.get("message") or "event")[:500],
        "timestamp": payload.get("timestamp"),
    }
    return json.dumps(minimal, ensure_ascii=False)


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

def get_client_ip(request) -> str:
    """Extrai o IP real do cliente considerando proxies"""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', 'unknown')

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
        "ip": get_client_ip(request),
        "user_agent": request.META.get('HTTP_USER_AGENT', 'unknown'),
    }
    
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
        request.data = request.body

    def process_response(self, request, response):
        self._emit(request, response=response, exc=None)
        response["X-Request-Id"] = getattr(request, "request_id", "")
        return response

    def process_exception(self, request, exception):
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
                    "query_params": dict(request.GET) if request.GET else None,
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
                        if len(raw_data) < 2000:  # Só incluir body pequeno
                            if isinstance(raw_data, bytes):
                                error_details["request_body"] = raw_data.decode("utf-8", errors="replace")
                            else:
                                error_details["request_body"] = raw_data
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
            # source.ip; "unknown" não é IP, então não vale a pena mandar.
            client_ip = get_client_ip(request)
            if client_ip and client_ip != "unknown":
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
