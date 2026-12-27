"""Os vetores compartilhados com a extensão (``extensions/navegador-ia/testes/paridade.test.js`` lê os mesmos arquivos):
os dois validadores aceitam e recusam o mesmo. Não usa banco."""

import copy
import json
from pathlib import Path

import pytest

from openedr import browser_data_policy as bp
from openedr import browser_regex

VECTORS = Path(__file__).resolve().parents[2] / "extensions/navegador-ia/testes/vetores"
POLICY = json.loads((VECTORS / "politica.json").read_text())
PATTERNS = json.loads((VECTORS / "regex.json").read_text())


def _document(case):
    doc = copy.deepcopy(POLICY["base"])

    def parent(path):
        node = doc
        for key in path[:-1]:
            node = node[key]
        return node

    for path, value in case["troca"]:
        parent(path)[path[-1]] = copy.deepcopy(value)
    for path in case["remove"]:
        del parent(path)[path[-1]]
    return doc


@pytest.mark.parametrize("case", POLICY["casos"], ids=lambda c: c["nome"])
def test_policy_vectors(case):
    try:
        bp.validate(_document(case))
        field = None
    except bp.PolicyError as exc:
        field = exc.path
    assert field == case["campo"]


def test_pattern_vectors():
    for case in PATTERNS["casos"]:
        reason = browser_regex.unsafe_reason(case["padrao"], case["flags"])
        assert reason == case.get("motivo"), case["padrao"]
        if reason is None:
            assert browser_regex.steps(case["padrao"], case["flags"]) == case["passos"], case["padrao"]


def test_whole_number_written_as_float_is_the_same_number():
    # ``1024.0`` no JSON é o inteiro 1024 para a extensão; a cópia guardada sai como inteiro (o esquema gerenciado do
    # navegador só aceita inteiro)
    doc = copy.deepcopy(POLICY["base"])
    doc["limits"] = json.loads('{"maxTextBytes": 2048.0}')
    bp.validate(doc)
    assert json.dumps(doc["limits"]) == '{"maxTextBytes": 2048}'
