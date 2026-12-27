"""Controle de aplicativos imposto pelo próprio Windows (App Control for Business), como o agente o relata no contato
(contrato ``controle-aplicativos.md`` §4.4.1): ``<policy appControlNative="1" appControlNativePhase=…>``.

Só anuncia quem tem o mecanismo. O estado é número e código fechado: valor malformado sai do contato e o resto dele
fica, porque um atributo ilegível não pode custar o status do dispositivo. ``audit`` e ``confirm`` não são bloqueio
firme: em ``audit`` o Windows só registra; em ``confirm`` já nega, e volta sozinho se o host não confirmar a saúde.
"""

import re
from typing import Any

from openedr.models import Device

ANNOUNCE = "appControlNative"
PHASES = ("off", "audit", "confirm", "enforced", "removing")
MAX_DENIALS = 100_000
MAX_SKIPPED_TEXT = 256
VERSIONS = frozenset({1, 2})  # a v3 (perfil de confiança) não existe no Windows

_CODE = re.compile(r"[a-z0-9_]{1,40}")
_SKIPPED = re.compile(r"([a-z0-9_]{1,40})=([0-9]{1,9})")
_NUMBER = re.compile(r"[0-9]{1,6}")


def _phase(raw: str) -> str | None:
    return raw if raw in PHASES else None


def _denials(raw: str) -> int | None:
    return int(raw) if _NUMBER.fullmatch(raw) and int(raw) <= MAX_DENIALS else None


def _skipped(raw: str) -> list[dict[str, Any]] | None:
    """``codigo=n`` por motivo; vazio = tudo traduzido. Um pedaço ilegível invalida o texto: meia conta engana."""
    if len(raw) > MAX_SKIPPED_TEXT:
        return None
    found = [_SKIPPED.fullmatch(part) for part in raw.split()]
    if any(m is None for m in found):
        return None
    return [{"code": m[1], "items": int(m[2])} for m in found if m is not None]


def _hold(raw: str) -> str | None:
    return raw if _CODE.fullmatch(raw) else None


_READERS = {"phase": _phase, "denials": _denials, "skipped": _skipped, "hold": _hold}
_ATTRIBUTES = {f"{ANNOUNCE}{field.capitalize()}": field for field in _READERS}


def clean(policy: dict[str, str]) -> None:
    """Tira do ``<policy>`` recebido os atributos do mecanismo que não se leem."""
    for name, field in _ATTRIBUTES.items():
        if name in policy and _READERS[field](policy[name]) is None:
            del policy[name]


def _policy(device: Device) -> dict[str, Any]:
    policy = (device.status_snapshot or {}).get("policy")
    return policy if isinstance(policy, dict) else {}


def announced(device: Device) -> bool:
    return device.os == "windows" and _policy(device).get(ANNOUNCE) == "1"


def report(device: Device) -> dict[str, Any] | None:
    """O estado para a console, ou None em quem não anuncia o mecanismo. ``skipped`` nulo = não há política a traduzir
    (ou o agente não disse); lista vazia = tudo traduzido; conta itens (regra, aplicativo do catálogo ou arquivo
    visto), não regras."""
    if not announced(device):
        return None
    policy = _policy(device)
    out: dict[str, Any] = {}
    for name, field in _ATTRIBUTES.items():
        raw = policy.get(name)
        out[field] = _READERS[field](raw) if isinstance(raw, str) else None
    return out
