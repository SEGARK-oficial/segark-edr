"""Espelho do chunk ``firewall_rules`` do agente (contrato do agente ``docs/contratos/firewall-politica.md`` §1; parser
``sensor_wire::firewall_rules``), v1.

Padrões de entrada/saída e uma lista de regras (sentido, ação, protocolo, portas, endereços e, só no Windows,
programa e perfis). O MESMO esquema vale nos dois sistemas: no Windows o agente gere o firewall nativo num grupo de
regras próprio; no Linux, uma tabela nftables própria. Regra que o sistema não suporta (``program`` no Linux) é
ignorada pelo agente e reportada como ``unsupported``, sem recusar a política. Estrito: campo desconhecido ou valor
fora de faixa recusa o chunk inteiro.
"""

import ipaddress
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from openedr.policy.device_control import printable, valid_id

# Constantes do agente (sensor_wire::firewall_rules).
VERSION = 1
MAX_BYTES = 256 * 1024
MAX_RULES = 512
MAX_PORTS_PER_RULE = 32
MAX_ADDRESSES_PER_RULE = 64
MAX_NAME = 128
MAX_PROGRAM = 1024
MODES = ("off", "audit", "enforce")
INBOUND_DEFAULTS = ("allow", "block", "block_all")
OUTBOUND_DEFAULTS = ("allow", "block")
PROTOCOLS = ("any", "tcp", "udp", "icmp")
PROFILES = ("domain", "private", "public")


def port_range_ok(value: Any) -> bool:
    """``"443"`` ou ``"1000-2000"`` (1..=65535, início <= fim), como ``parse_port_range`` do agente."""
    if not isinstance(value, str):
        return False
    lo, _, hi = value.partition("-") if "-" in value else (value, "", value)

    def num(t: str) -> int | None:
        if not t or len(t) > 5 or not all(c in "0123456789" for c in t):
            return None
        n = int(t)
        return n if 1 <= n <= 65535 else None

    a, b = num(lo), num(hi)
    return a is not None and b is not None and a <= b


def ip_or_cidr_ok(value: Any) -> bool:
    """IP ou CIDR de REDE (``10.0.0.0/8``, ``2001:db8::/32``); bits de host ligados são recusados, como
    ``parse_ip_or_cidr`` do agente. Sem índice de zona."""
    if not isinstance(value, str) or "%" in value or value != value.strip():
        return False
    addr, slash, bits = value.partition("/")
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if slash:
        if not bits or len(bits) > 3 or not all(c in "0123456789" for c in bits):
            return False
        if int(bits) > ip.max_prefixlen:
            return False
        try:
            ipaddress.ip_network(value, strict=True)
        except ValueError:
            return False
    return True


def windows_abs_path_ok(value: str) -> bool:
    """Caminho absoluto Windows (``X:\\...``), sem ``..``, sem controle e sem curinga."""
    return (
        len(value.encode()) >= 4
        and len(value) <= MAX_PROGRAM
        and value[0].isascii()
        and value[0].isalpha()
        and value[1:3] == ":\\"
        and not any(not printable(c, 1) or c in '*?"<>|' for c in value)
        and ".." not in value.split("\\")
    )


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Rule(_Strict):
    id: str
    name: str | None = None
    direction: Literal["in", "out"]
    action: Literal["allow", "block"]
    protocol: Literal["any", "tcp", "udp", "icmp"] = "any"
    local_ports: list[str] = Field(default_factory=list)
    remote_ports: list[str] = Field(default_factory=list)
    remote_addresses: list[str] = Field(default_factory=list)
    local_addresses: list[str] = Field(default_factory=list)
    # Só Windows (caminho absoluto, sem curinga); o agente Linux ignora a regra e a reporta como unsupported.
    program: str | None = None
    # Perfis do Windows em que vale (vazio = todos); ignorado no Linux.
    profiles: list[Literal["domain", "private", "public"]] = Field(default_factory=list)
    # Desligar a regra sem tirá-la da política (ausente = ligada).
    enabled: bool | None = None

    @field_validator("enabled", mode="before")
    @classmethod
    def _bool(cls, value: Any) -> Any:
        if value is not None and type(value) is not bool:
            raise ValueError("must be true or false")
        return value

    def check(self) -> None:
        at = f"rules[{self.id[:64]}]"
        if self.name is not None and not printable(self.name, MAX_NAME):
            raise ValueError(f"{at}: name vazio, longo ou com controle")
        if (self.local_ports or self.remote_ports) and self.protocol not in ("tcp", "udp"):
            raise ValueError(f"{at}: portas só com tcp ou udp")
        for ports in (self.local_ports, self.remote_ports):
            if len(ports) > MAX_PORTS_PER_RULE or not all(port_range_ok(p) for p in ports):
                raise ValueError(f'{at}: até {MAX_PORTS_PER_RULE} portas ou faixas "n"/"a-b" em 1..=65535')
        for addrs in (self.remote_addresses, self.local_addresses):
            if len(addrs) > MAX_ADDRESSES_PER_RULE or not all(ip_or_cidr_ok(a) for a in addrs):
                raise ValueError(f"{at}: até {MAX_ADDRESSES_PER_RULE} IPs ou CIDRs de rede")
        if self.program is not None and not windows_abs_path_ok(self.program):
            raise ValueError(f"{at}: program precisa ser caminho absoluto Windows sem curinga")
        if len(set(self.profiles)) != len(self.profiles):
            raise ValueError(f"{at}: perfis repetidos")


class FirewallRules(_Strict):
    """O chunk ``firewall_rules`` v1."""

    v: int
    mode: Literal["off", "audit", "enforce"]
    inbound_default: Literal["allow", "block", "block_all"] | None = None
    outbound_default: Literal["allow", "block"] | None = None
    rules: list[Rule] = Field(default_factory=list)

    @field_validator("v", mode="before")
    @classmethod
    def _v(cls, value: Any) -> Any:
        if type(value) is not int:
            raise ValueError("must be an integer")
        return value

    @model_validator(mode="after")
    def _agent_rules(self) -> "FirewallRules":
        if self.v != VERSION:
            raise ValueError(f"versão {self.v} (suportada {VERSION})")
        if len(self.rules) > MAX_RULES:
            raise ValueError(f"rules: até {MAX_RULES}")
        ids: set[str] = set()
        for r in self.rules:
            if not valid_id(r.id) or r.id in ids:
                raise ValueError(f"rules[{r.id[:64]}]: id vazio, inválido ou repetido")
            ids.add(r.id)
            r.check()
        return self


def default() -> dict[str, Any]:
    """O chunk desligado, com os padrões explícitos (permitir nos dois sentidos, como o agente sem a política)."""
    return FirewallRules.model_validate(
        {"v": VERSION, "mode": "off", "inbound_default": "allow", "outbound_default": "allow"}
    ).model_dump(mode="json", exclude_none=True)
