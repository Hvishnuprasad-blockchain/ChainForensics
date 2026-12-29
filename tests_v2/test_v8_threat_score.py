from decimal import Decimal, ROUND_UP, localcontext

import pytest

from cf_v2.threat_score import CLASSES, VERSION, calculate
from cf_v2.v1_event_adapter import CLASSIFICATION


@pytest.mark.parametrize(("layer", "identifier"), CLASSES)
def test_each_approved_class(layer, identifier):
    result = calculate(layer, identifier, Decimal(".5"))
    family, base = CLASSES[layer, identifier]
    assert result["base_severity"] == base
    assert result["attack_class"] == family
    assert result["formula_version"] == result["class_table_version"] == VERSION
    if family == "benign":
        assert result["reason"] == "informational_class"
        assert "threat_level" not in result
    else:
        assert result["score"] == Decimal(15) + Decimal(base) / 2


def test_taxonomy_and_layer_isolation():
    assert {name for layer, name in CLASSES if layer == "flow"} == set(CLASSIFICATION)
    assert calculate("flow", "DoS", .5) == calculate("flow", "DoS", Decimal(".50"))
    for layer, label in (("host", "host_tamper"), ("health", "host_tamper"), ("rpc", "DoS"),
                         ("flow", None), ("campaign", "retracted")):
        result = calculate(layer, label, 1)
        assert result["reason"] == "unsupported_class"
        assert "threat_level" not in result


@pytest.mark.parametrize("confidence", [None, "0.5", True, -0.01, 1.01, float("nan"), float("inf")])
def test_bad_confidence_never_grades(confidence):
    result = calculate("flow", "DoS", confidence)
    assert result["status"] == "unscored"
    assert result["reason"] == ("missing_confidence" if confidence is None else "invalid_confidence")
    assert "threat_level" not in result


@pytest.mark.parametrize(("label", "confidence", "score", "level"), [
    ("PortScan", ".4164", "29.99", "Low"), ("PortScan", ".4165", "30.00", "Medium"),
    ("DoS", ".3331", "49.99", "Medium"), ("DoS", ".3332", "50.00", "High"),
    ("wallet_unauthorized_contract_success", ".8331", "74.99", "High"),
    ("wallet_unauthorized_contract_success", ".83315", "75.00", "Critical"),
])
def test_boundary_rounding(label, confidence, score, level):
    layer = "wallet" if label.startswith("wallet_") else "flow"
    with localcontext() as context:
        context.prec, context.rounding = 4, ROUND_UP
        result = calculate(layer, label, Decimal(confidence))
    assert (result["score"], result["threat_level"]) == (Decimal(score), level)


@pytest.mark.parametrize("label", ["wallet_unauthorized_contract_success",
                                    "wallet_unexpected_operator_tx_possible_key_compromise"])
def test_privileged_indicator_extrema_and_recurrence(label):
    assert calculate("wallet", label, 0)["score"] == 50
    assert calculate("wallet", label, 1)["score"] == 80
    for n, score in enumerate((65, 68.75, 72.5, 76.25, 80, 80)):
        result = calculate("wallet", label, .5, recurrence_count=n)
        assert result["score"] == score
        assert result["threat_level"] == ("Critical" if n >= 3 else "High")
    assert calculate("wallet", label, 1, recurrence_count=4, campaign_status="eligible")["score"] == 100
    assert calculate("wallet", label, .5, recurrence_count=4, recurrence_status="source_unavailable",
                     campaign_status="unavailable")["score"] == 65
    assert calculate("campaign", "complete", .5, campaign_status="eligible")["normalized"]["campaign"] == 0
    with pytest.raises(ValueError):
        calculate("wallet", label, 1, recurrence_count=-1)
