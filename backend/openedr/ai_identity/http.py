"""Cliente HTTP dos conectores (contrato ``docs/features/identidade-agentes-ia.md`` §4.4).

* **Token**: fluxo de credenciais do cliente (OAuth 2.0 ``client_credentials``) no endpoint do provedor de
  identidade, um token por audiência, guardado só em memória até perto de vencer.
* **Repetição**: 429 e 503/504 e falha de conexão são repetidos com espera exponencial e variação aleatória;
  ``Retry-After`` (segundos ou data HTTP) manda quando existe, limitado a :data:`MAX_RETRY_AFTER_S`. A soma das
  esperas não passa do orçamento da sincronização (``deadline``): sem tempo, a leitura termina como ``throttled``.
* **Sigilo**: nenhum log, exceção ou registro de erro leva o token, o segredo, o cabeçalho ``Authorization`` ou o
  corpo da resposta de token; as mensagens de erro do provedor entram cortadas e sem dados de credencial.
* **Somente leitura**: o cliente só faz ``GET`` nos recursos (e o ``POST`` do token). Uma escrita lança erro. A
  escrita da resposta coordenada (fase 3C) usa outro cliente, ``ai_identity.response.ResponseClient``, com a credencial
  ``response`` própria: este nunca escreve.
"""

import email.utils
import logging
import random
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger("openedr.ai_identity.http")

MAX_ATTEMPTS = 5
BASE_BACKOFF_S = 1.0
MAX_BACKOFF_S = 60.0
MAX_RETRY_AFTER_S = 300.0
MAX_PAGES = 2000
RETRYABLE = {429, 500, 502, 503, 504}
_SECRETISH = re.compile(r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]+|eyJ[A-Za-z0-9._-]{10,}|client_secret=[^&\s]+)")


class ProviderError(Exception):
    """Uma leitura que falhou. ``status``: o HTTP (0 sem resposta); ``code``: o código do provedor, se houver.
    ``kind``: ``forbidden`` (401/403), ``throttled`` (429 sem tempo para esperar), ``not_found``, ``error``."""

    def __init__(self, kind: str, status: int, message: str, code: str = "") -> None:
        text = redact(message)[:300]
        super().__init__(f"{kind} ({status}): {text}")
        self.kind, self.status, self.code, self.text = kind, status, code[:64], text


def redact(text: str) -> str:
    return _SECRETISH.sub("[redigido]", text or "")


def retry_after(value: str | None, now: float | None = None) -> float | None:
    """Segundos a esperar pelo ``Retry-After`` (delta em segundos ou data HTTP); None quando ausente ou inválido."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return min(float(value), MAX_RETRY_AFTER_S)
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    delta = when.timestamp() - (now if now is not None else time.time())
    return min(max(delta, 0.0), MAX_RETRY_AFTER_S)


def backoff(attempt: int, rand: Callable[[], float] = random.random) -> float:
    """Espera exponencial com variação total (``full jitter``): 0..min(teto, base·2^tentativa)."""
    return rand() * min(MAX_BACKOFF_S, BASE_BACKOFF_S * (2**attempt))


def _provider_message(response: httpx.Response) -> tuple[str, str]:
    try:
        body = response.json()
    except ValueError:
        return "", response.reason_phrase or ""
    err = body.get("error") if isinstance(body, dict) else None
    if isinstance(err, dict):
        return str(err.get("code") or "")[:64], str(err.get("message") or "")
    if isinstance(err, str):  # OAuth: {"error": "invalid_client", "error_description": ...}
        return err[:64], str(body.get("error_description") or "")[:200]
    return "", response.reason_phrase or ""


@dataclass
class TokenSource:
    """Token por credenciais do cliente. ``secret`` vem de ``sealed.load`` e só vive neste objeto."""

    token_url: str
    client_id: str
    secret: str = field(repr=False)
    tokens: dict[str, tuple[str, float]] = field(default_factory=dict, repr=False)

    def __repr__(self) -> str:  # nunca o segredo nem o token
        return f"TokenSource(client_id={self.client_id!r})"


@dataclass
class ProviderClient:
    """Leituras paginadas com repetição. ``sleep`` e ``clock`` são injetáveis para os testes."""

    http: httpx.Client
    tokens: TokenSource | None
    deadline: float = field(default_factory=lambda: time.monotonic() + 300)
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    rand: Callable[[], float] = random.random
    requests: int = 0
    throttled: int = 0
    waited_s: float = 0.0
    # Métodos de escrita aceitos: nenhum neste cliente (somente leitura). Só o ``ResponseClient`` da fase 3C os abre.
    write_methods: frozenset[str] = frozenset()

    def token(self, scope: str) -> str | None:
        if self.tokens is None:
            return None
        cached = self.tokens.tokens.get(scope)
        if cached and cached[1] - 120 > time.time():
            return cached[0]
        data = {
            "grant_type": "client_credentials",
            "client_id": self.tokens.client_id,
            "client_secret": self.tokens.secret,
            "scope": scope,
        }
        response = self._send("POST", self.tokens.token_url, data=data, auth=False)
        body = response.json()
        token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise ProviderError("forbidden", response.status_code, "token endpoint returned no access token")
        expires = body.get("expires_in")
        ttl = float(expires) if isinstance(expires, int | float | str) and str(expires).isdigit() else 3000.0
        self.tokens.tokens[scope] = (token, time.time() + ttl)
        return token

    def _send(
        self,
        method: str,
        url: str,
        *,
        scope: str | None = None,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        auth: bool = True,
    ) -> httpx.Response:
        if method != "GET" and not (method == "POST" and not auth) and method not in self.write_methods:
            raise RuntimeError("connectors are read-only in phase 3B")
        attempt = 0
        while True:
            hdrs = dict(headers or {})
            if auth and scope is not None:
                token = self.token(scope)
                if token:
                    hdrs["Authorization"] = f"Bearer {token}"
            self.requests += 1
            try:
                response = self.http.request(method, url, headers=hdrs, data=data, json=json_body)
            except httpx.TransportError as exc:
                status, wait, message = 0, None, type(exc).__name__
            else:
                status = response.status_code
                if status < 400:
                    return response
                code, message = _provider_message(response)
                if status in (401, 403):
                    raise ProviderError("forbidden", status, message, code)
                if status == 404:
                    raise ProviderError("not_found", status, message, code)
                if status not in RETRYABLE:
                    raise ProviderError("error", status, message, code)
                wait = retry_after(response.headers.get("Retry-After"))
                if status == 429:
                    self.throttled += 1
            attempt += 1
            pause = wait if wait is not None else backoff(attempt, self.rand)
            if attempt >= MAX_ATTEMPTS or self.clock() + pause > self.deadline:
                kind = "throttled" if status == 429 else "error"
                raise ProviderError(kind, status, message or "retries exhausted")
            logger.info("provider read retry", extra={"status": status, "attempt": attempt, "wait_s": round(pause, 2)})
            self.waited_s += pause
            self.sleep(pause)

    def get_json(self, url: str, scope: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
        response = self._send("GET", url, scope=scope, headers=headers)
        try:
            body = response.json()
        except ValueError as exc:
            raise ProviderError("error", response.status_code, "response is not JSON") from exc
        if not isinstance(body, dict):
            raise ProviderError("error", response.status_code, "response is not a JSON object")
        return body

    def pages(
        self, url: str, scope: str, headers: dict[str, str] | None = None
    ) -> Iterator[tuple[list[dict[str, Any]], str | None]]:
        """Cada página (``value``) e, na última, o ``@odata.deltaLink`` quando o recurso é incremental. Segue
        ``@odata.nextLink`` sem montar URL: o link do provedor é opaco."""
        next_url: str | None = url
        origin = httpx.URL(url).host
        pages = 0
        while next_url:
            if httpx.URL(next_url).host != origin:  # o token nunca vai a outro host por um link da resposta
                raise ProviderError("error", 200, "next link points to another host")
            body = self.get_json(next_url, scope, headers)
            items = body.get("value")
            if not isinstance(items, list):
                raise ProviderError("error", 200, "page without 'value'")
            nxt = body.get("@odata.nextLink")
            delta = body.get("@odata.deltaLink")
            pages += 1
            if pages > MAX_PAGES:
                raise ProviderError("error", 200, f"more than {MAX_PAGES} pages")
            next_url = nxt if isinstance(nxt, str) and nxt else None
            yield (
                [i for i in items if isinstance(i, dict)],
                (delta if isinstance(delta, str) and not next_url else None),
            )
