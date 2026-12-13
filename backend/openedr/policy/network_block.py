"""Espelho do chunk ``network_block`` do agente (contrato do agente ``docs/contratos/bloqueio-rede.md`` §1; parser
``sensor_wire::network_block``), v1.

Lista de bloqueio de rede (IOC) assinada pela plataforma, igual no Windows e no Linux: entradas por endereço (IP ou
CIDR de rede, com sentido) ou por domínio (o agente bloqueia a SAÍDA para os IPs que o domínio resolve), com expiração
opcional; ``never_block`` (redes que nenhum bloqueio atinge) e ``dynamic`` (limites dos bloqueios pedidos por
detecção, sempre com TTL). Estrito como o agente: campo desconhecido ou valor fora de faixa recusa o chunk inteiro, e
no agente um chunk inválido recusa a POLÍTICA inteira. As regras abaixo são as do agente, uma a uma (os vetores de
``network_block_tests.rs`` estão em ``tests/test_network_block.py``); o assinador revalida com o parser do agente.

O agente garante sozinho, qualquer que seja a política: o canal com a plataforma, o loopback, DHCP/NDP, os resolvedores
DNS e servidores DHCP configurados, os endereços do próprio host e ``never_block`` nunca são bloqueados.
"""

import ipaddress
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from openedr.policy.device_control import printable

# Constantes do agente (sensor_wire::network_block).
VERSION = 1
MAX_BYTES = 512 * 1024
MAX_ADDRESS_ENTRIES = 4096
MAX_DOMAIN_ENTRIES = 1024
MAX_NEVER_BLOCK = 256
MIN_DYNAMIC_TTL_SECS = 60
MAX_DYNAMIC_TTL_SECS = 30 * 24 * 3600
MAX_DYNAMIC_ENTRIES = 4096
MAX_DYNAMIC_PER_MINUTE = 600
DEFAULT_DYNAMIC_TTL_SECS = 3600
DEFAULT_DYNAMIC_MAX_TTL_SECS = 24 * 3600
DEFAULT_DYNAMIC_MAX_ENTRIES = 1024
DEFAULT_DYNAMIC_PER_MINUTE = 60
MAX_REASON = 128
MAX_ID = 64
# Epoch máximo aceito em ``expires_at`` (ano 2200): pega milissegundos mandados por engano.
MAX_EPOCH_SECS = 7_258_118_400
MODES = ("off", "audit", "enforce")
DIRECTIONS = ("in", "out", "both")
# Faixas que uma entrada da política não pode TOCAR (nem contendo, nem contida): ``RESERVED_NETS`` do agente.
RESERVED_NETS = (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fe80::/10",
    "ff00::/8",
)
_RESERVED = tuple(ipaddress.ip_network(n) for n in RESERVED_NETS)
_ID_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-")
_LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")

Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def valid_id(value: Any) -> bool:
    """``[A-Za-z0-9._:-]{1,64}`` (o ``valid_id`` do agente aceita ``:``; o do controle de dispositivos não)."""
    return isinstance(value, str) and 0 < len(value) <= MAX_ID and all(c in _ID_CHARS for c in value)


def parse_net(value: Any) -> Net | None:
    """``Net::parse`` do agente: IP ou CIDR de REDE (bits de host ligados = recusado, como ``parse_ip_or_cidr``),
    sem índice de zona, prefixo só com dígitos (até 3); IPv4 mapeado em IPv6 (``::ffff:a.b.c.d``) vira IPv4, com o
    prefixo menos 96. None quando não é IP nem CIDR."""
    if not isinstance(value, str) or "%" in value or value != value.strip() or not value:
        return None
    addr, slash, bits = value.partition("/")
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if slash:
        if not bits or len(bits) > 3 or not all(c in "0123456789" for c in bits) or int(bits) > ip.max_prefixlen:
            return None
        prefix = int(bits)
    else:
        prefix = ip.max_prefixlen
    try:
        net = ipaddress.ip_network(f"{ip}/{prefix}", strict=True)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ipaddress.ip_network(f"{ip.ipv4_mapped}/{max(prefix - 96, 0)}", strict=False)
    return net


def _is_host(net: Net) -> bool:
    return net.prefixlen == net.max_prefixlen


def never_blockable(net: Net) -> bool:
    """``never_blockable`` do agente para um host: loopback, multicast, link-local e, em IPv4, 0.0.0.0/8 ("esta
    rede", inclui o não especificado) e 240.0.0.0/4 (reservada, inclui o broadcast), as mesmas de ``RESERVED_NETS``;
    em IPv6, o não especificado."""
    ip = net.network_address
    if isinstance(ip, ipaddress.IPv4Address):
        first = ip.packed[0]
        return first == 0 or first >= 240 or ip.is_loopback or ip.is_multicast or ip.is_link_local
    return ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip in ipaddress.ip_network("fe80::/10")


def touches_reserved(net: Net) -> bool:
    """A rede tem algum endereço em ``RESERVED_NETS`` (contém ou está contida)."""
    return any(r.version == net.version and r.overlaps(net) for r in _RESERVED)


def too_broad(net: Net) -> bool:
    """``/0``..``/7`` em IPv4, ``/0``..``/15`` em IPv6."""
    return net.prefixlen < (8 if net.version == 4 else 16)


def address_error(value: Any) -> str | None:
    """Por que ``value`` não serve como ``address`` de uma entrada (None quando serve)."""
    net = parse_net(value)
    if net is None:
        return "address precisa ser IP ou CIDR de rede"
    if too_broad(net):
        return "rede larga demais (mínimo /8 em IPv4 e /16 em IPv6)"
    if (_is_host(net) and never_blockable(net)) or touches_reserved(net):
        return "endereço ou rede não bloqueável (loopback, multicast, link-local, reservada...)"
    return None


def valid_domain(value: Any) -> bool:
    """``valid_domain`` do agente: LDH em minúsculas, 2+ rótulos de 1..63, total <= 253, sem ponto final, rótulo sem
    hífen nas pontas, último rótulo não numérico; IDN só em punycode."""
    if not isinstance(value, str) or not value or len(value) > 253 or value.endswith("."):
        return False
    labels = value.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63 or label[0] == "-" or label[-1] == "-" or not all(c in _LDH for c in label):
            return False
    return not labels[-1].isdigit()


def _strict_int(value: Any) -> Any:
    if type(value) is not int:  # o agente (serde) recusa true, 1.0 e "1"
        raise ValueError("must be an integer")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Entry(_Strict):
    id: str
    address: str | None = None
    domain: str | None = None
    include_subdomains: bool | None = None
    direction: Literal["in", "out", "both"] | None = None
    expires_at: int | None = None
    reason: str | None = None

    @field_validator("include_subdomains", mode="before")
    @classmethod
    def _bool(cls, value: Any) -> Any:
        if value is not None and type(value) is not bool:
            raise ValueError("must be true or false")
        return value

    @field_validator("expires_at", mode="before")
    @classmethod
    def _epoch(cls, value: Any) -> Any:
        return value if value is None else _strict_int(value)

    def check(self) -> None:
        at = f"entries[{self.id[:64]}]"
        if self.address is not None and self.domain is None:
            if (why := address_error(self.address)) is not None:
                raise ValueError(f"{at}: {why}")
            if self.include_subdomains is not None:
                raise ValueError(f"{at}: include_subdomains só com domain")
        elif self.domain is not None and self.address is None:
            if not valid_domain(self.domain):
                raise ValueError(f"{at}: domain inválido (minúsculas, LDH, IDN em punycode, sem ponto final)")
            if self.direction not in (None, "out"):
                raise ValueError(f'{at}: domain só bloqueia a saída (direction ausente ou "out")')
        else:
            raise ValueError(f"{at}: exatamente um entre address e domain")
        if self.expires_at is not None and not 0 < self.expires_at <= MAX_EPOCH_SECS:
            raise ValueError(f"{at}: expires_at fora de faixa (epoch em segundos)")
        if self.reason is not None and not printable(self.reason, MAX_REASON):
            raise ValueError(f"{at}: reason vazio, longo ou com controle")


class Dynamic(_Strict):
    mode: Literal["off", "audit", "enforce"]
    default_ttl_secs: int = DEFAULT_DYNAMIC_TTL_SECS
    max_ttl_secs: int = DEFAULT_DYNAMIC_MAX_TTL_SECS
    max_entries: int = DEFAULT_DYNAMIC_MAX_ENTRIES
    max_per_minute: int = DEFAULT_DYNAMIC_PER_MINUTE

    @field_validator("default_ttl_secs", "max_ttl_secs", "max_entries", "max_per_minute", mode="before")
    @classmethod
    def _int(cls, value: Any) -> Any:
        return _strict_int(value)

    @model_validator(mode="after")
    def _ranges(self) -> "Dynamic":
        if not (
            MIN_DYNAMIC_TTL_SECS <= self.max_ttl_secs <= MAX_DYNAMIC_TTL_SECS
            and MIN_DYNAMIC_TTL_SECS <= self.default_ttl_secs <= self.max_ttl_secs
        ):
            raise ValueError(
                f"dynamic: {MIN_DYNAMIC_TTL_SECS} <= default_ttl_secs <= max_ttl_secs <= {MAX_DYNAMIC_TTL_SECS}"
            )
        if not 1 <= self.max_entries <= MAX_DYNAMIC_ENTRIES:
            raise ValueError(f"dynamic.max_entries: 1..={MAX_DYNAMIC_ENTRIES}")
        if not 1 <= self.max_per_minute <= MAX_DYNAMIC_PER_MINUTE:
            raise ValueError(f"dynamic.max_per_minute: 1..={MAX_DYNAMIC_PER_MINUTE}")
        return self


class NetworkBlock(_Strict):
    """O chunk ``network_block`` v1."""

    v: int
    mode: Literal["off", "audit", "enforce"]
    entries: list[Entry] = Field(default_factory=list)
    never_block: list[str] = Field(default_factory=list)
    dynamic: Dynamic | None = None

    @field_validator("v", mode="before")
    @classmethod
    def _v(cls, value: Any) -> Any:
        return _strict_int(value)

    @model_validator(mode="after")
    def _agent_rules(self) -> "NetworkBlock":
        if self.v != VERSION:
            raise ValueError(f"versão {self.v} (suportada {VERSION})")
        ids: set[str] = set()
        addresses = domains = 0
        for e in self.entries:
            if not valid_id(e.id) or e.id in ids:
                raise ValueError(f"entries[{e.id[:64]}]: id vazio, inválido ou repetido")
            ids.add(e.id)
            e.check()
            if e.address is not None:
                addresses += 1
            else:
                domains += 1
        if addresses > MAX_ADDRESS_ENTRIES:
            raise ValueError(f"entries: até {MAX_ADDRESS_ENTRIES} endereços")
        if domains > MAX_DOMAIN_ENTRIES:
            raise ValueError(f"entries: até {MAX_DOMAIN_ENTRIES} domínios")
        if len(self.never_block) > MAX_NEVER_BLOCK or not all(parse_net(a) is not None for a in self.never_block):
            raise ValueError(f"never_block: até {MAX_NEVER_BLOCK} IPs ou CIDRs de rede")
        return self


def default_dynamic() -> dict[str, Any]:
    return {
        "mode": "off",
        "default_ttl_secs": DEFAULT_DYNAMIC_TTL_SECS,
        "max_ttl_secs": DEFAULT_DYNAMIC_MAX_TTL_SECS,
        "max_entries": DEFAULT_DYNAMIC_MAX_ENTRIES,
        "max_per_minute": DEFAULT_DYNAMIC_PER_MINUTE,
    }


def default() -> dict[str, Any]:
    """O chunk desligado, com os padrões explícitos: nenhuma entrada e os bloqueios por detecção desligados. Prevenção
    de rede exige aceite explícito (ligue a auditoria num grupo piloto antes de impor)."""
    return NetworkBlock.model_validate(
        {"v": VERSION, "mode": "off", "entries": [], "never_block": [], "dynamic": default_dynamic()}
    ).model_dump(mode="json", exclude_none=True)


# ------------------------------------------------------------------------------ lista opcional: DoH/DoT públicos
# "Bloquear resolvedores DoH públicos": endereços dos resolvedores públicos de DNS cifrado (DoH na 443, DoT na 853)
# que um malware (ou um navegador) usa para escapar do DNS da empresa e, com ele, do bloqueio por domínio. Só a saída.
# Conferidos nas páginas oficiais em 12/12/2026:
#   Cloudflare  https://developers.cloudflare.com/1.1.1.1/ip-addresses/ (padrão e as duas variantes "for Families")
#   Google      https://developers.google.com/speed/public-dns/docs/using
#   Quad9       https://quad9.net/service/service-addresses-and-features/ (recomendado, com ECS e sem filtro)
#   AdGuard     https://adguard-dns.io/kb/general/dns-providers/ (padrão, proteção familiar e sem filtro)
#   OpenDNS     https://www.opendns.com/setupguide/ (padrão e FamilyShield; a página não publica os IPv6, que ficam
#               de fora até conferidos numa fonte da própria OpenDNS)
# Fora: NextDNS (não publica endereços fixos: os IPs anycast são por configuração) e os nomes de host do DoH (vários
# servem por IPs de CDN compartilhados; bloquear por domínio derrubaria terceiros).
_DOH_PUBLIC: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "cloudflare",
        "Cloudflare 1.1.1.1",
        (
            "1.1.1.1",
            "1.0.0.1",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "1.1.1.2",
            "1.0.0.2",
            "2606:4700:4700::1112",
            "2606:4700:4700::1002",
            "1.1.1.3",
            "1.0.0.3",
            "2606:4700:4700::1113",
            "2606:4700:4700::1003",
        ),
    ),
    ("google", "Google Public DNS", ("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844")),
    (
        "quad9",
        "Quad9",
        (
            "9.9.9.9",
            "149.112.112.112",
            "2620:fe::fe",
            "2620:fe::9",
            "9.9.9.11",
            "149.112.112.11",
            "2620:fe::11",
            "2620:fe::fe:11",
            "9.9.9.10",
            "149.112.112.10",
            "2620:fe::10",
            "2620:fe::fe:10",
        ),
    ),
    (
        "adguard",
        "AdGuard DNS",
        (
            "94.140.14.14",
            "94.140.15.15",
            "2a10:50c0::ad1:ff",
            "2a10:50c0::ad2:ff",
            "94.140.14.15",
            "94.140.15.16",
            "2a10:50c0::bad1:ff",
            "2a10:50c0::bad2:ff",
            "94.140.14.140",
            "94.140.14.141",
            "2a10:50c0::1:ff",
            "2a10:50c0::2:ff",
        ),
    ),
    ("opendns", "OpenDNS", ("208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123")),
)


def public_doh_entries() -> list[dict[str, Any]]:
    """As entradas da lista opcional (ids estáveis ``doh-<provedor>-<n>``, só a saída)."""
    out: list[dict[str, Any]] = []
    for key, name, addresses in _DOH_PUBLIC:
        for i, address in enumerate(addresses, 1):
            out.append(
                {
                    "id": f"doh-{key}-{i}",
                    "address": address,
                    "direction": "out",
                    "reason": f"Resolvedor DNS público ({name}): DoH/DoT fora do DNS da empresa",
                }
            )
    return out


PUBLIC_DOH_WARNING = (
    "Bloqueia a saída para os resolvedores DNS públicos (Cloudflare, Google, Quad9, AdGuard e OpenDNS), inclusive o "
    "DNS comum na porta 53. Um host, VPN, roteador ou aplicação que use um desses resolvedores de propósito perde a "
    "resolução de nomes: confira o DNS configurado no parque e comece em auditoria."
)
