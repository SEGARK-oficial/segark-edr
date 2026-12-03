"""Structured JSON logging with a per-request id and credential redaction."""

import contextvars
import json
import logging
import re
import sys
from datetime import UTC, datetime

request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_id", default=None)

_REDACT = re.compile(
    r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+|"
    r"((?:password|passwd|secret|token|registration_token|session_bearer)\"?\s*[:=]\s*\"?)[^\s\",}]+"
)


def redact(text: str) -> str:
    return _REDACT.sub(lambda m: (m.group(1) or m.group(2) or "") + "[REDACTED]", text)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact(record.getMessage()),
        }
        rid = request_id_var.get()
        if rid:
            payload["request_id"] = rid
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            payload.update({k: v for k, v in extra.items() if k not in payload})
        if record.exc_info:
            payload["exc"] = redact(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


# HTTP client libraries log every request URL at INFO/DEBUG ("HTTP Request: GET https://…?sig=…"): a
# redirect to a pre-signed object URL (GitHub release assets) carries a short-lived download credential
# in its query string. Our own messages name URLs as scheme://host/path only.
QUIET_LOGGERS = ("httpx", "httpcore")


def quiet_http_clients() -> None:
    for name in QUIET_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root.addHandler(handler)
    root.setLevel(level.upper())
    # uvicorn's access log duplicates our request log and would print raw paths with tokens.
    logging.getLogger("uvicorn.access").disabled = True
    quiet_http_clients()


def log_event(logger: logging.Logger, level: int, msg: str, **fields: object) -> None:
    logger.log(level, msg, extra={"fields": fields})
