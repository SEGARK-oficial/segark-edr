"""Espelho do chunk ``device_control`` do agente (contrato do agente ``docs/contratos/controle-dispositivos.md`` §1 e
§1.1; parser ``sensor_wire::device_control``).

Acesso padrão por categoria de dispositivo (``allow``, ``read_only`` ou ``block``; categoria ausente = ``allow``) e
exceções por identidade do hardware (VID/PID, série, ID de instância e, na v2, padrão de série, classe USB, endereço
Bluetooth e validade). O MESMO esquema vale no Windows e no Linux. Estrito como o agente: campo desconhecido, faixa
inválida ou combinação sem sentido recusa o chunk inteiro (o agente mantém a política anterior). Este espelho nunca é
mais frouxo que o agente; em alguns pontos é mais estrito (inteiros e booleanos só como JSON de verdade).

Versões:

* ``v=1``: semântica congelada. Um chunk v1 com qualquer campo ou categoria da v2 é recusado;
* ``v=2`` (aditiva): categorias ``bluetooth_file_transfer``, ``usb_other``, ``printer`` e ``imaging``,
  ``defaults.encrypted_removable_storage``, exceções por ``serial_pattern``/``usb_class``/``bt_address`` e com
  ``expires_at``, ``portable_read_only_fallback`` e ``messages``. Só vai a quem anuncia ``deviceControlPolicyVersions``
  com ``2`` em ``<capabilities>``; os demais recebem :func:`for_v1` (``compiler``).
"""

import copy
import unicodedata
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Constantes do agente (sensor_wire::device_control).
VERSION_V1 = 1
VERSION_V2 = 2
VERSIONS = (VERSION_V1, VERSION_V2)
MAX_BYTES = 128 * 1024
MAX_EXCEPTIONS = 1024
MAX_SERIAL = 128
MAX_INSTANCE_ID = 512
MAX_LABEL = 128
MAX_MESSAGE = 512
MAX_MESSAGES = 16

CATEGORIES_V1 = ("removable_storage", "optical", "portable_devices", "bluetooth", "wireless_network")
CATEGORIES_V2 = ("bluetooth_file_transfer", "usb_other", "printer", "imaging")
CATEGORIES = (*CATEGORIES_V1, *CATEGORIES_V2)
# ``read_only`` só tem sentido para o que guarda arquivos.
READ_ONLY_CATEGORIES = ("removable_storage", "optical", "portable_devices")
ACCESS = ("allow", "read_only", "block")
MODES = ("off", "audit", "enforce")
# Classes USB nunca controladas pelo agente (HID e hub): uma exceção para elas não tem efeito.
UNCONTROLLED_USB_CLASSES = ("03", "09")

Access = Literal["allow", "read_only", "block"]
Category = Literal[
    "removable_storage",
    "optical",
    "portable_devices",
    "bluetooth",
    "wireless_network",
    "bluetooth_file_transfer",
    "usb_other",
    "printer",
    "imaging",
]


def printable(value: str, limit: int) -> bool:
    """O ``printable`` do agente: não vazio, até ``limit`` caracteres, sem caractere de controle (``Cc``)."""
    return bool(value) and len(value) <= limit and not any(unicodedata.category(c) == "Cc" for c in value)


def valid_id(value: str) -> bool:
    return 0 < len(value) <= 64 and all(c.isascii() and (c.isalnum() or c in "._-") for c in value)


def _hex(value: str, size: int) -> bool:
    return len(value) == size and all(c in "0123456789abcdefABCDEF" for c in value)


def valid_lang(value: str) -> bool:
    """Etiqueta de idioma simples do agente (``pt``, ``pt-BR``, ``es-419``, ``zh-Hans``)."""
    primary, *rest = value.split("-")
    return (
        2 <= len(primary) <= 3
        and all(c.isascii() and c.isalpha() for c in primary)
        and len(rest) <= 1
        and all(2 <= len(r) <= 8 and all(c.isascii() and c.isalnum() for c in r) for r in rest)
    )


def _strict_int(value: Any) -> Any:
    if type(value) is not int:  # os inteiros do agente: nada de true, 5.0 ou "5"
        raise ValueError("must be an integer")
    return value


def _strict_bool(value: Any) -> Any:
    if type(value) is not bool:
        raise ValueError("must be true or false")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Defaults(_Strict):
    """Acesso padrão por categoria (ausente = ``allow``: a política nunca bloqueia o que não citou)."""

    removable_storage: Access | None = None
    optical: Access | None = None
    portable_devices: Access | None = None
    bluetooth: Access | None = None
    wireless_network: Access | None = None
    bluetooth_file_transfer: Access | None = None
    usb_other: Access | None = None
    printer: Access | None = None
    imaging: Access | None = None
    # v2: armazenamento removível protegido por criptografia de volume (ausente = o de ``removable_storage``).
    encrypted_removable_storage: Access | None = None

    def has_v2(self) -> bool:
        return any(getattr(self, c) is not None for c in CATEGORIES_V2) or self.encrypted_removable_storage is not None


class UsbClass(_Strict):
    """v2: classe USB de interface (``bInterfaceClass``/``SubClass``/``Protocol``, 2 dígitos hex cada)."""

    class_: str = Field(alias="class")
    subclass: str | None = None
    protocol: str | None = None


class DeviceException(_Strict):
    """Exceção por identidade do hardware (comparação sem diferenciar maiúsculas no agente)."""

    id: str
    vid: str | None = None
    pid: str | None = None
    serial: str | None = None
    serial_pattern: str | None = None
    instance_id: str | None = None
    bt_address: str | None = None
    usb_class: UsbClass | None = None
    categories: list[Category] = Field(default_factory=list)
    access: Access
    label: str | None = None
    expires_at: int | None = None

    @field_validator("expires_at", mode="before")
    @classmethod
    def _int(cls, value: Any) -> Any:
        return value if value is None else _strict_int(value)

    def has_v2(self) -> bool:
        return (
            self.serial_pattern is not None
            or self.bt_address is not None
            or self.usb_class is not None
            or self.expires_at is not None
            or any(c in CATEGORIES_V2 for c in self.categories)
        )

    def check(self, v2: bool) -> None:
        """As regras de ``DeviceControlPolicy::validate`` para uma exceção (o id já conferido)."""
        at = f"exceptions[{self.id}]"
        if self.vid is None and self.instance_id is None and self.bt_address is None and self.usb_class is None:
            raise ValueError(f"{at}: exige vid, instance_id, bt_address ou usb_class")
        if (self.vid is not None and not _hex(self.vid, 4)) or (self.pid is not None and not _hex(self.pid, 4)):
            raise ValueError(f"{at}: vid/pid com 4 dígitos hex")
        if self.pid is not None and self.vid is None:
            raise ValueError(f"{at}: pid exige vid")
        if (self.serial is not None or self.serial_pattern is not None) and (self.vid is None or self.pid is None):
            raise ValueError(f"{at}: serial/serial_pattern exige vid e pid")
        if self.serial is not None and self.serial_pattern is not None:
            raise ValueError(f"{at}: serial e serial_pattern são exclusivos")
        if self.serial is not None and not printable(self.serial, MAX_SERIAL):
            raise ValueError(f"{at}: serial vazio, longo ou com controle")
        if self.serial_pattern is not None and (
            not printable(self.serial_pattern, MAX_SERIAL) or all(c in "*?" for c in self.serial_pattern)
        ):
            raise ValueError(f"{at}: serial_pattern vazio, longo, com controle ou só curinga")
        if self.instance_id is not None and not printable(self.instance_id, MAX_INSTANCE_ID):
            raise ValueError(f"{at}: instance_id vazio, longo ou com controle")
        if self.bt_address is not None:
            if not _hex(self.bt_address, 12):
                raise ValueError(f"{at}: bt_address com 12 dígitos hex")
            if self.instance_id is not None or self.vid is not None or self.usb_class is not None:
                raise ValueError(f"{at}: bt_address não combina com instance_id, vid ou usb_class")
        if self.usb_class is not None:
            uc = self.usb_class
            if not _hex(uc.class_, 2) or any(x is not None and not _hex(x, 2) for x in (uc.subclass, uc.protocol)):
                raise ValueError(f"{at}: usb_class com 2 dígitos hex")
            if uc.protocol is not None and uc.subclass is None:
                raise ValueError(f"{at}: usb_class.protocol exige subclass")
            if uc.class_.lower() in UNCONTROLLED_USB_CLASSES:
                raise ValueError(f"{at}: usb_class 03 (HID) e 09 (hub) nunca são controladas")
            if self.instance_id is not None:
                raise ValueError(f"{at}: usb_class não combina com instance_id")
        if self.expires_at is not None and not 0 < self.expires_at < 2**64:
            raise ValueError(f"{at}: expires_at inválido")
        if self.label is not None and not printable(self.label, MAX_LABEL):
            raise ValueError(f"{at}: label vazio, longo ou com controle")
        if len(set(self.categories)) != len(self.categories):
            raise ValueError(f"{at}: categorias repetidas")
        if self.access == "read_only":
            cats = self.categories or (CATEGORIES if v2 else CATEGORIES_V1)
            if not any(c in READ_ONLY_CATEGORIES for c in cats):
                raise ValueError(f"{at}: read_only só para armazenamento")


class DeviceControl(_Strict):
    """O chunk ``device_control`` (v1 ou v2)."""

    v: int
    mode: Literal["off", "audit", "enforce"]
    defaults: Defaults = Field(default_factory=Defaults)
    exceptions: list[DeviceException] = Field(default_factory=list)
    # Avisar o usuário logado no bloqueio (ausente = sim no agente).
    notify_user: bool | None = None
    message: str | None = None
    # v2: ``portable_devices: read_only`` que o agente não consegue impor por dispositivo (ausente = ``audit``).
    portable_read_only_fallback: Literal["block", "audit"] | None = None
    # v2: texto do aviso por idioma (vence ``message`` no idioma do usuário).
    messages: dict[str, str] | None = None

    @field_validator("v", mode="before")
    @classmethod
    def _v(cls, value: Any) -> Any:
        return _strict_int(value)

    @field_validator("notify_user", mode="before")
    @classmethod
    def _bool(cls, value: Any) -> Any:
        return value if value is None else _strict_bool(value)

    @model_validator(mode="after")
    def _agent_rules(self) -> "DeviceControl":
        if self.v not in VERSIONS:
            raise ValueError(f"versão {self.v} (suportadas 1,2)")
        v2 = self.v >= VERSION_V2
        if not v2 and (
            self.defaults.has_v2()
            or self.portable_read_only_fallback is not None
            or self.messages is not None
            or any(e.has_v2() for e in self.exceptions)
        ):
            raise ValueError("campo ou categoria da v2 num chunk v1")
        for c in CATEGORIES:
            if getattr(self.defaults, c) == "read_only" and c not in READ_ONLY_CATEGORIES:
                raise ValueError(f"defaults.{c}: read_only não se aplica")
        if len(self.exceptions) > MAX_EXCEPTIONS:
            raise ValueError(f"exceptions: até {MAX_EXCEPTIONS}")
        ids: set[str] = set()
        for e in self.exceptions:
            if not valid_id(e.id) or e.id in ids:
                raise ValueError(f"exceptions[{e.id[:64]}]: id vazio, inválido ou repetido")
            ids.add(e.id)
            e.check(v2)
        if self.message is not None and not printable(self.message, MAX_MESSAGE):
            raise ValueError(f"message: até {MAX_MESSAGE} caracteres, sem controle")
        if self.messages is not None:
            if not 1 <= len(self.messages) <= MAX_MESSAGES:
                raise ValueError(f"messages: de 1 a {MAX_MESSAGES} idiomas")
            for lang, text in self.messages.items():
                if not valid_lang(lang) or not isinstance(text, str) or not printable(text, MAX_MESSAGE):
                    raise ValueError(f"messages[{lang[:16]}]: idioma inválido ou texto vazio/longo/com controle")
        return self


def default() -> dict[str, Any]:
    """O chunk desligado (o que a política guarda até o administrador ligar), na v2 (a política guarda a versão mais
    nova; o compilador rebaixa para a v1 quem não anuncia a v2)."""
    return DeviceControl.model_validate({"v": VERSION_V2, "mode": "off", "notify_user": True}).model_dump(
        mode="json", exclude_none=True, by_alias=True
    )


def for_v1(chunk: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """O chunk v1 de um chunk normalizado (``compiler``, agentes sem ``deviceControlPolicyVersions`` com 2): sem as
    categorias da v2 nos padrões, sem ``encrypted_removable_storage``, ``portable_read_only_fallback`` e ``messages``,
    e sem as exceções que só a v2 entende (``serial_pattern``, ``usb_class``, ``bt_address``, ``expires_at``). Uma
    exceção restrita a categorias perde as da v2 e, se não sobrar nenhuma, sai inteira (lista vazia = todas as
    categorias: ficaria mais ampla). Sem ``message``, o texto ``pt-BR`` (ou ``pt``) de ``messages`` vira o ``message``.

    Tirar uma exceção pode deixar a política MAIS restritiva nesses agentes (a API de impacto avisa). Devolve o chunk e
    se algo mudou além do número da versão."""
    if chunk.get("v") == VERSION_V1:
        return chunk, False
    out = copy.deepcopy(chunk)
    out["v"] = VERSION_V1
    changed = False
    defaults = out.get("defaults") or {}
    for key in CATEGORIES_V2:
        if key in defaults:
            changed |= defaults.pop(key) not in (None, "allow")  # ausente = allow: tirar um allow não muda nada
    if "encrypted_removable_storage" in defaults:
        # ausente = o mesmo de removable_storage
        changed |= defaults.pop("encrypted_removable_storage") != defaults.get("removable_storage", "allow")
    for key in ("portable_read_only_fallback", "messages"):
        if key in out:
            changed = True
            value = out.pop(key)
            if key == "messages" and isinstance(value, dict) and "message" not in out:
                text = value.get("pt-BR") or value.get("pt")
                if isinstance(text, str):
                    out["message"] = text
    kept = []
    for e in out.get("exceptions") or []:
        if any(e.get(k) is not None for k in ("serial_pattern", "usb_class", "bt_address", "expires_at")):
            changed = True
            continue
        cats = e.get("categories") or []
        if cats:
            v1 = [c for c in cats if c in CATEGORIES_V1]
            if not v1:
                changed = True
                continue
            if len(v1) != len(cats):
                changed = True
                e["categories"] = v1
        kept.append(e)
    if "exceptions" in out:
        out["exceptions"] = kept
    return out, changed


def removed_by_v1(chunk: dict[str, Any]) -> int:
    """Quantas exceções a v1 perde (para a mensagem de impacto)."""
    before = len(chunk.get("exceptions") or [])
    return before - len(for_v1(chunk)[0].get("exceptions") or [])
