"""Mirror of the agent's ``behavior`` policy chunk, v1, v2 and v3 (agent contract ``docs/contratos/comportamental.md``
§1).

O motor comportamental do agente em modo sombra: ``{"v":1,"mode":"off|shadow","disabled_rules":["OEDR-BHV-NNNN"]}``.
The 17th chunk kind of the signed manifest, last in the signing order (after ``ransomguard``). Strict JSON: an
unknown field, a ``mode`` outside the vocabulary, an id outside ``OEDR-BHV-NNNN``, a repeated id or more than 4096
ids refuse the chunk (the agent keeps its previous state), at most 64 KiB. Without the chunk the engine is ``off``:
nothing turns on by itself. The platform sends it only to agents that announce ``behavior`` in
``<policy chunkKinds>`` (``compiler.SUPPORTED_KINDS``).

The mirror is stricter than the agent in one place: ``alert`` (reserved for phase L2/W2; this agent version applies
it as ``shadow``) is not offered nor accepted, so the console never asks for something the fleet does not do.
``disabled_rules`` is the per-rule kill-switch (no new rule pack needed); an id the loaded pack does not have is
accepted and counted by the agent (``rulesDisabledUnknown`` in ``<behavior/>``).

v2 (contract §1.2): ``rules`` = rule id -> ``{"mode": "off|shadow|alert", "version": N}``, the mode of ONE rule in
ONE version. ``alert`` exists only here (a rule promoted after its false positives were measured in shadow); the
engine-wide ``mode`` never offers it. The version is pinned: when the agent's pack carries another version of the
rule, the override does not apply and the rule falls back to the engine mode (``rulesOverrideStale``). The wire
version is derived from the content (``rules`` present = 2, absent = 1), never chosen by hand, and an agent that
does not announce ``2`` in ``<policy behaviorPolicyVersions>`` receives the v1 chunk without ``rules``
(``to_v1``; ``compiler.behavior_v2_announced``): the strict schema would make it refuse the whole policy.

v3 (contract §1.3; agent ``sensor_wire::behavior::BehaviorPolicy``): the PERMISSION to respond, per rule and version,
``rules.<id>.response`` = a list of actions from a closed vocabulary (``RESPONSE_ACTIONS``: ``kill_process``), no
repetition, only on a rule with ``mode=alert`` (the permission follows the promotion: a new rule version loses
both); and the engine-wide latch ``response = {"enabled": bool, "dry_run": bool, "max_per_min": 1..60}``. Safe
defaults everywhere: no ``response`` object = latch off; ``enabled`` false, ``dry_run`` true and ``max_per_min`` 5
when omitted here, and the three are always written explicitly on the wire (the agent requires ``enabled``). Nothing
runs on the host from this chunk alone: the agent's gate (``behavior_engine::response``, ``MOTOR_COMPORTAMENTAL.md``
§13.1) decides, and with ``dry_run`` it only records what it would do. The wire version follows the content too (any
``response`` = 3), and an agent that does not announce ``3`` receives the v2 chunk without any response (``to_v2``;
``compiler.behavior_v3_announced``), or the v1 one when it does not announce ``2`` either (``to_v1``).
"""

import re
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    StrictBool,
    field_validator,
    model_serializer,
    model_validator,
)

MAX_BYTES = 64 * 1024
MAX_DISABLED_RULES = 4096
MAX_RULE_OVERRIDES = 4096
MODES = ("off", "shadow")
RULE_MODES = ("off", "shadow", "alert")
RULE_ID_RE = re.compile(r"^OEDR-BHV-[0-9]{4}$")
# v3: the agent's ``RESPONSE_ACTIONS`` and ``RESPONSE_DEFAULT_MAX_PER_MIN``/``RESPONSE_MAX_PER_MIN``.
RESPONSE_ACTIONS = ("kill_process",)
RESPONSE_DEFAULT_MAX_PER_MIN = 5
RESPONSE_MAX_PER_MIN = 60
# The chunk versions (``v`` is derived from the content, never chosen by hand) and the agent's announcement
# ``<policy behaviorPolicyVersions="1,2,3">``.
VERSION_V1 = 1
VERSION_RULES = 2
VERSION_RESPONSE = 3


def valid_rule_id(value: Any) -> bool:
    """``OEDR-BHV-NNNN`` (the agent's ``valid_behavior_rule_id``)."""
    return isinstance(value, str) and RULE_ID_RE.fullmatch(value) is not None


class RuleOverride(BaseModel):
    """The mode of one rule in one version (v2) and, in v3, the response actions it may propose in that version."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["off", "shadow", "alert"]
    version: int = Field(ge=1, le=4_294_967_295)
    response: list[Literal["kill_process"]] = Field(default_factory=list)

    @field_validator("version", mode="before")
    @classmethod
    def _version_integer(cls, value: Any) -> Any:
        if type(value) is not int:  # the agent's u32: no true, 1.0 or "1"
            raise ValueError("version must be an integer >= 1")
        return value

    @field_validator("response")
    @classmethod
    def _actions_once(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("response: repeated action")
        return value

    @model_validator(mode="after")
    def _response_needs_alert(self) -> "RuleOverride":
        # the agent's ``behavior.rules.<id>.response: só com mode=alert``
        if self.response and self.mode != "alert":
            raise ValueError("response: only on a rule with mode=alert")
        return self

    @model_serializer(mode="wrap")
    def _without_empty_response(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        # a v2 override never carries ``response`` (an agent before v3 refuses an unknown key)
        out = handler(self)
        if not out.get("response"):
            out.pop("response", None)
        return out


class ResponsePolicy(BaseModel):
    """v3: the engine-wide response latch. Every field has the safe default and is always written explicitly."""

    model_config = ConfigDict(extra="forbid")

    enabled: StrictBool = False
    dry_run: StrictBool = True
    max_per_min: int = Field(default=RESPONSE_DEFAULT_MAX_PER_MIN, ge=1, le=RESPONSE_MAX_PER_MIN)

    @field_validator("max_per_min", mode="before")
    @classmethod
    def _cap_integer(cls, value: Any) -> Any:
        if type(value) is not int:  # the agent's u32: no true, 5.0 or "5"
            raise ValueError(f"max_per_min must be an integer from 1 to {RESPONSE_MAX_PER_MIN}")
        return value


class Behavior(BaseModel):
    """``{"v":1|2|3,"mode":...,"disabled_rules":[...],"rules":{...},"response":{...}}``; ``disabled_rules``
    defaults to empty, ``rules`` (v2) and ``response`` (v3) to absent. ``v`` follows the content: 3 with any
    response (the latch or a rule permission), 2 with ``rules``, 1 without."""

    model_config = ConfigDict(extra="forbid")

    v: Literal[1, 2, 3]
    mode: Literal["off", "shadow"]
    disabled_rules: list[str] = Field(default_factory=list, max_length=MAX_DISABLED_RULES)
    rules: dict[str, RuleOverride] | None = Field(default=None, max_length=MAX_RULE_OVERRIDES)
    response: ResponsePolicy | None = None

    @field_validator("v", mode="before")
    @classmethod
    def _integer(cls, value: Any) -> Any:
        if type(value) is not int:  # the agent's u16: no true, 1.0 or "1"
            raise ValueError("v must be the integer 1, 2 or 3")
        return value

    @field_validator("rules")
    @classmethod
    def _rule_ids(cls, value: dict[str, RuleOverride] | None) -> dict[str, RuleOverride] | None:
        for rule in value or {}:
            if not valid_rule_id(rule):
                raise ValueError(f"rules: invalid id {str(rule)[:32]!r} (OEDR-BHV-NNNN)")
        return value or None

    @model_validator(mode="after")
    def _wire_version(self) -> "Behavior":
        # the content decides the version the agent reads: any response is v3, an empty or absent ``rules`` is v1
        if self.response is not None or any(o.response for o in (self.rules or {}).values()):
            self.v = VERSION_RESPONSE
        else:
            self.v = VERSION_RULES if self.rules else VERSION_V1
        return self

    @model_serializer(mode="wrap")
    def _without_absent_sections(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        # the v1 chunk never carries ``rules`` and the v2 one never ``response`` (an older agent refuses an unknown
        # key), on every dump path
        out = handler(self)
        for key in ("rules", "response"):
            if out.get(key) is None:
                out.pop(key, None)
        return out

    @field_validator("disabled_rules")
    @classmethod
    def _rules(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        for rule in value:
            if not valid_rule_id(rule):
                raise ValueError(f"disabled_rules: invalid id {str(rule)[:32]!r} (OEDR-BHV-NNNN)")
            if rule in seen:
                raise ValueError(f"disabled_rules: repeated id {rule}")
            seen.add(rule)
        return value


def to_v1(chunk: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """The chunk an agent that does not announce v2 receives: without ``rules`` (every rule in the engine mode;
    nothing becomes an alert) nor any v3 response, and ``v=1``. Returns the chunk and whether it changed."""
    if chunk.get("v") == VERSION_V1 and not chunk.get("rules") and "response" not in chunk:
        return chunk, False
    return {k: v for k, v in {**chunk, "v": VERSION_V1}.items() if k not in ("rules", "response")}, True


def to_v2(chunk: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """The chunk an agent that announces v2 but not v3 receives: the per-rule modes stay, every response goes (the
    latch and each ``rules.<id>.response``; the strict v2 schema would refuse the whole policy). ``v`` is 2, or 1
    when no ``rules`` remain. Returns the chunk and whether it changed."""
    rules = chunk.get("rules") or {}
    has_response = "response" in chunk or any(isinstance(o, dict) and "response" in o for o in rules.values())
    if chunk.get("v") != VERSION_RESPONSE and not has_response:
        return chunk, False
    out = {k: v for k, v in chunk.items() if k not in ("rules", "response")}
    kept = {r: {k: v for k, v in o.items() if k != "response"} for r, o in rules.items() if isinstance(o, dict)}
    if kept:
        out["rules"] = kept
    out["v"] = VERSION_RULES if kept else VERSION_V1
    return out, True


def for_versions(chunk: dict[str, Any], versions: frozenset[int]) -> tuple[dict[str, Any], bool]:
    """The chunk an agent that accepts ``versions`` (``<policy behaviorPolicyVersions>``) receives: as it is when it
    announces 3, else rebaixado to v2 (it announces 2) or to v1. Returns the chunk and whether it changed."""
    if VERSION_RESPONSE in versions:
        return chunk, False
    if VERSION_RULES in versions:
        return to_v2(chunk)
    return to_v1(chunk)


def promoted(chunk: dict[str, Any]) -> dict[str, int]:
    """The rules this chunk promotes to alert, with their pinned version."""
    rules = chunk.get("rules") or {}
    return {r: o["version"] for r, o in rules.items() if isinstance(o, dict) and o.get("mode") == "alert"}


def permitted(chunk: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """v3: the rules this chunk allows to respond, ``{rule: {"version": N, "actions": [...]}}`` (only a promoted
    rule carries a permission; the agent applies it only to the pack's rule in that same version)."""
    rules = chunk.get("rules") or {}
    return {
        r: {"version": o["version"], "actions": list(o["response"])}
        for r, o in rules.items()
        if isinstance(o, dict) and o.get("mode") == "alert" and o.get("response")
    }


def response_latch(chunk: dict[str, Any]) -> dict[str, Any]:
    """v3: the engine-wide latch as the agent reads it (no ``response`` object = off, dry-run, 5 per minute)."""
    return ResponsePolicy.model_validate(chunk.get("response") or {}).model_dump(mode="json")


def default() -> dict[str, Any]:
    """The off chunk, every field explicit (what a policy holds until the administrator turns the shadow on)."""
    return Behavior.model_validate({"v": 1, "mode": "off"}).model_dump(mode="json")
