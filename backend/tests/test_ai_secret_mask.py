"""Segunda máscara das conversas de IA (``ai_secret_mask``): os mesmos vetores do agente, sem banco.

``tests/fixtures/ai_mask_vectors.json`` é a cópia de ``crates/core/47_ai_conversations/testdata/mask_vectors.json`` do
agente (``input``, ``expected`` e ``secrets`` em partes, para o prefixo de provedor não parecer credencial a um
varredor). Os rótulos são os da plataforma; a forma do texto e a contagem têm de ser as do agente."""

import json
import re
import time
from pathlib import Path

import pytest

from openedr import ai_conversations as conv
from openedr.ai_secret_mask import mask

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "ai_mask_vectors.json").read_text())["vectors"]
_ANY_LABEL = re.compile(r"\[(?:REDACTED:[a-z0-9_]+|[A-Z][A-Z_]+)\]")


def _shape(text: str) -> str:
    return _ANY_LABEL.sub("[*]", text)


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["id"])
def test_the_platform_masks_like_the_agent(v):
    text, expected = "".join(v["input"]), "".join(v["expected"])
    out, counts = mask(text)
    if v["total"] == 0:
        assert (out, counts) == (text, {})
    else:
        assert _shape(out) == _shape(expected) and sum(counts.values()) == v["total"]
        assert not [s for s in v["secrets"] if "".join(s) in out]
    # idempotência: o que o agente ou a plataforma já mascarou passa igual e não conta de novo
    assert mask(expected) == (expected, {})
    assert mask(out) == (out, {})


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        ('{"command":"export DB_PASSWORD=\\"Xk93mPq2Lw\\""}', '{"command":"export DB_PASSWORD=\\"[PASSWORD]\\""}'),
        ("DB_SENHA=Xk93mPq2Lw", "DB_SENHA=[PASSWORD]"),
        ("senha: Xk93mPq2Lw", "senha: [PASSWORD]"),
        ("mysql -pXk93mPq2Lw", "mysql -p[CLI_SECRET]"),
        # o rótulo da extensão também não é mascarado de novo
        ("senha: [SEGREDO-password]", "senha: [SEGREDO-password]"),
    ],
)
def test_the_values_inside_the_arguments_are_masked(text, masked):
    assert conv.mask_secrets(text)[0] == masked


def test_masked_arguments_stay_valid_json():
    args = {"env": [{"name": "DB_PASSWORD", "value": "loja\nonline"}], "senha": 482913, "n": 1, "x": 'é \u0001 \\ "'}
    out, counts = mask(json.dumps(args))
    assert json.loads(out) == {**args, "env": [{"name": "DB_PASSWORD", "value": "[PASSWORD]"}], "senha": "[PASSWORD]"}
    assert counts == {"password": 2}


@pytest.mark.parametrize(
    "text",
    [
        "token" * 200_000,
        'token="a ' * 110_000,
        "mysql " * 170_000,
        "curl -u " * 130_000,
        "eyJaaaaa-" * 110_000,
        "senha" + " " * 1_000_000,
        "token:" + "\\" * 1_000_000,
        " --password " * 85_000,
        '{"a":' * 200_000,
        '["",' * 250_000,
        json.dumps(["-a", "-b"] * 70_000),
    ],
    ids=lambda t: t[:12],
)
def test_a_hostile_megabyte_costs_linear_time(text):
    began = time.perf_counter()
    mask(text)
    assert time.perf_counter() - began < 10  # ~1 s; quadrático passaria de minutos
