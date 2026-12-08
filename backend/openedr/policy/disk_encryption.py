"""Espelho do chunk ``disk_encryption`` do agente (contrato do agente ``docs/contratos/criptografia-disco.md`` §1;
parser ``sensor_wire::disk_encryption``).

* Windows: o agente gere o BitLocker (volume do sistema e volumes fixos de dados) e GUARDA a senha de recuperação na
  plataforma antes de cifrar (``openedr/recovery_keys.py``); ``audit`` só reporta a conformidade.
* Linux: só postura LUKS (``enforce`` vale como ``audit``); os campos da v2 são do BitLocker e o Linux os ignora.

Versões: a v2 acrescenta ``os_volume.pin``, ``recovery.escrow_in_audit``/``directory_backup``, ``suspension``,
``notify_user`` e ``message``; um campo da v2 num chunk ``v:1`` recusa o chunk. A v2 só vai a quem anuncia
``diskEncryptionPolicyVersions`` com ``2`` em ``<policy>``; os demais recebem :func:`for_v1` (``compiler``).
"""

import copy
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from openedr.policy.device_control import printable

# Constantes do agente (sensor_wire::disk_encryption).
VERSION_V1 = 1
VERSION_V2 = 2
MAX_BYTES = 16 * 1024
MAX_MESSAGE = 512
MODES = ("off", "audit", "enforce")
PROTECTORS = ("tpm", "tpm_pin")
METHODS = ("xts_aes_128", "xts_aes_256")
PIN_MIN_LENGTH = (6, 20)
PIN_DEADLINE_HOURS = (1, 720)
ROTATE_DAYS = (30, 3650)
SUSPENSION_MAX_HOURS = (1, 720)


def _strict(value: Any, kind: type) -> Any:
    if value is not None and type(value) is not kind:
        raise ValueError("must be true or false" if kind is bool else "must be an integer")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Pin(_Strict):
    """``os_volume.pin`` (v2): cadastro do PIN no boot pelo agente (o PIN nunca sai da máquina)."""

    enroll: Literal["prompt", "off"]
    min_length: int | None = None
    enhanced: bool | None = None
    deadline_hours: int | None = None

    @field_validator("min_length", "deadline_hours", mode="before")
    @classmethod
    def _ints(cls, value: Any) -> Any:
        return _strict(value, int)

    @field_validator("enhanced", mode="before")
    @classmethod
    def _bools(cls, value: Any) -> Any:
        return _strict(value, bool)


class OsVolume(_Strict):
    require: bool = False
    protector: Literal["tpm", "tpm_pin"] | None = None
    method: Literal["xts_aes_128", "xts_aes_256"] | None = None
    used_space_only: bool | None = None
    pin: Pin | None = None

    @field_validator("require", "used_space_only", mode="before")
    @classmethod
    def _bools(cls, value: Any) -> Any:
        return _strict(value, bool)


class DataVolumes(_Strict):
    require: bool = False
    method: Literal["xts_aes_128", "xts_aes_256"] | None = None
    used_space_only: bool | None = None
    # Desbloqueio automático (padrão sim); com ``require``, ``false`` é recusado.
    auto_unlock: bool | None = None

    @field_validator("require", "used_space_only", "auto_unlock", mode="before")
    @classmethod
    def _bools(cls, value: Any) -> Any:
        return _strict(value, bool)


class Recovery(_Strict):
    rotate_after_use: bool | None = None
    rotate_days: int | None = None
    escrow_in_audit: bool | None = None
    directory_backup: Literal["auto", "off"] | None = None

    @field_validator("rotate_after_use", "escrow_in_audit", mode="before")
    @classmethod
    def _bools(cls, value: Any) -> Any:
        return _strict(value, bool)

    @field_validator("rotate_days", mode="before")
    @classmethod
    def _ints(cls, value: Any) -> Any:
        return _strict(value, int)


class Suspension(_Strict):
    max_hours: int | None = None

    @field_validator("max_hours", mode="before")
    @classmethod
    def _ints(cls, value: Any) -> Any:
        return _strict(value, int)


class DiskEncryption(_Strict):
    """O chunk ``disk_encryption`` (v1 ou v2)."""

    v: int
    mode: Literal["off", "audit", "enforce"]
    os_volume: OsVolume = Field(default_factory=OsVolume)
    fixed_data_volumes: DataVolumes = Field(default_factory=DataVolumes)
    recovery: Recovery = Field(default_factory=Recovery)
    skip_hardware_test: bool | None = None
    suspension: Suspension | None = None
    notify_user: bool | None = None
    message: str | None = None

    @field_validator("v", mode="before")
    @classmethod
    def _v(cls, value: Any) -> Any:
        return _strict(value, int)

    @field_validator("skip_hardware_test", "notify_user", mode="before")
    @classmethod
    def _bools(cls, value: Any) -> Any:
        return _strict(value, bool)

    @model_validator(mode="after")
    def _agent_rules(self) -> "DiskEncryption":
        if self.v not in (VERSION_V1, VERSION_V2):
            raise ValueError(f"versão {self.v} (suportadas 1,2)")
        if self.v == VERSION_V1:
            v2_fields = (
                ("os_volume.pin", self.os_volume.pin),
                ("recovery.escrow_in_audit", self.recovery.escrow_in_audit),
                ("recovery.directory_backup", self.recovery.directory_backup),
                ("suspension", self.suspension),
                ("notify_user", self.notify_user),
                ("message", self.message),
            )
            for name, value in v2_fields:
                if value is not None:
                    raise ValueError(f"{name}: só na v2")
        days = self.recovery.rotate_days
        if days is not None and not ROTATE_DAYS[0] <= days <= ROTATE_DAYS[1]:
            raise ValueError(f"recovery.rotate_days: {days} fora de 30..=3650")
        pin = self.os_volume.pin
        if pin is not None:
            if (self.os_volume.protector or "tpm") != "tpm_pin":
                raise ValueError("os_volume.pin: só com protector=tpm_pin")
            length = pin.min_length if pin.min_length is not None else 6
            if not PIN_MIN_LENGTH[0] <= length <= PIN_MIN_LENGTH[1]:
                raise ValueError(f"os_volume.pin.min_length: {length} fora de 6..=20")
            hours = pin.deadline_hours if pin.deadline_hours is not None else 72
            if not PIN_DEADLINE_HOURS[0] <= hours <= PIN_DEADLINE_HOURS[1]:
                raise ValueError(f"os_volume.pin.deadline_hours: {hours} fora de 1..=720")
        max_hours = self.suspension.max_hours if self.suspension is not None else None
        if max_hours is not None and not SUSPENSION_MAX_HOURS[0] <= max_hours <= SUSPENSION_MAX_HOURS[1]:
            raise ValueError(f"suspension.max_hours: {max_hours} fora de 1..=720")
        if self.message is not None and not printable(self.message, MAX_MESSAGE):
            raise ValueError(f"message: 1..={MAX_MESSAGE} caracteres, sem controle")
        data = self.fixed_data_volumes
        if data.require and data.auto_unlock is False:
            raise ValueError("fixed_data_volumes.require sem auto_unlock travaria o volume a cada inicialização")
        if data.require and not self.os_volume.require:
            raise ValueError("fixed_data_volumes.require (com auto_unlock) exige os_volume.require")
        return self


def default() -> dict[str, Any]:
    """O chunk desligado, v2, com os padrões do agente explícitos para o formulário."""
    return DiskEncryption.model_validate(
        {
            "v": VERSION_V2,
            "mode": "off",
            "os_volume": {"require": False, "protector": "tpm", "method": "xts_aes_256", "used_space_only": True},
            "fixed_data_volumes": {"require": False, "auto_unlock": True},
            "recovery": {"rotate_after_use": True},
            "skip_hardware_test": False,
        }
    ).model_dump(mode="json", exclude_none=True)


def for_v1(chunk: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """O chunk v1 de um chunk normalizado (agentes sem ``diskEncryptionPolicyVersions`` com 2): sem os campos da v2.
    Devolve o chunk e se algum campo da v2 saiu (o número da versão sempre muda)."""
    if chunk.get("v") == VERSION_V1:
        return chunk, False
    out = copy.deepcopy(chunk)
    out["v"] = VERSION_V1
    removed = False
    for parent, key in (("os_volume", "pin"), ("recovery", "escrow_in_audit"), ("recovery", "directory_backup")):
        section = out.get(parent)
        if isinstance(section, dict) and key in section:
            section.pop(key)
            removed = True
    for key in ("suspension", "notify_user", "message"):
        if key in out:
            out.pop(key)
            removed = True
    return out, removed
