"""Versioned V8 threat grading over evidence-derived inputs."""

from decimal import Decimal, ROUND_HALF_EVEN, localcontext
from types import MappingProxyType

VERSION = "v8.threat.v1"
WEIGHTS = MappingProxyType({"confidence": 30, "base": 50, "recurrence": 15, "campaign": 5})
CENT = Decimal(".01")

# Identifiers are taken from the V1 adapter and the V4–V7 producers. Host
# integrity has no registered producer and is intentionally absent.
FLOW = {
    "benign": ("benign", 0), "portscan": ("port_scan", 35), "bruteforce": ("brute_force", 70),
    "dos": ("denial_of_service", 80), "ddos": ("denial_of_service", 80), "webattack": ("web_attack", 70),
    "sqlinjection": ("sql_injection", 85), "infiltration": ("infiltration", 90), "bot": ("bot", 75),
}
CLASSES = MappingProxyType({
    **{("flow", name): value for name, value in FLOW.items()},
    ("wallet", "wallet_erc20_unlimited_known_spender"): ("unlimited_approval", 45),
    ("wallet", "wallet_erc20_unlimited_prior_unknown"): ("unlimited_approval", 65),
    ("wallet", "wallet_erc20_unlimited_unknown_spender"): ("unlimited_approval", 85),
    ("wallet", "wallet_suspected_drain_pattern"): ("drain_pattern", 90),
    ("wallet", "wallet_unexpected_balance_drop"): ("drain_pattern", 90),
    ("wallet", "wallet_unexpected_operator_tx_possible_key_compromise"): ("key_compromise_indicator", 100),
    ("wallet", "wallet_unauthorized_contract_success"): ("key_compromise_indicator", 100),
    ("wallet", "wallet_suspected_address_poisoning"): ("address_poisoning", 65),
    ("rpc", "rpc_port_probe"): ("rpc_port_probe", 35),
    ("rpc", "rpc_transaction_burst"): ("rpc_transaction_burst", 55),
    ("rpc", "rpc_repeated_auth_failure"): ("rpc_repeated_auth_failure", 65),
    ("rpc", "rpc_privileged_namespace"): ("rpc_privileged_namespace", 80),
    ("gateway", "gw_injection_indicator"): ("gateway_input_indicator", 70),
    ("gateway", "gw_traversal_indicator"): ("gateway_input_indicator", 70),
    ("gateway", "gw_auth_invalid"): ("gateway_access_denial", 45),
    ("gateway", "gw_scope_denied"): ("gateway_access_denial", 45),
    ("gateway", "gw_origin_denied"): ("gateway_access_denial", 45),
    ("gateway", "gw_client_limit"): ("gateway_rate_limit", 40),
    ("gateway", "gw_route_limit"): ("gateway_rate_limit", 40),
    ("campaign", "complete"): ("campaign", 95),
    ("campaign", "partial"): ("campaign", 75),
})


def classify(layer, identifier):
    if not isinstance(layer, str) or not isinstance(identifier, str):
        return None
    key = identifier.casefold() if layer == "flow" else identifier
    return CLASSES.get((layer, key))


def calculate(layer, identifier, confidence, *, recurrence_count=0, recurrence_status="available",
              campaign_status="absent"):
    """Grade one classification. Optional contributions use fixed zero imputations."""
    return _calculate(layer, identifier, confidence, classify(layer, identifier), recurrence_count,
                      recurrence_status, campaign_status)


def _calculate(layer, identifier, confidence, classification, recurrence_count, recurrence_status, campaign_status):
    if type(recurrence_count) is not int or recurrence_count < 0:
        raise ValueError("Recurrence must be a nonnegative distinct-incident count")
    result = {"formula_version": VERSION, "class_table_version": VERSION,
              "layer": layer, "detector_identifier": identifier, "status": "unscored"}
    if classification is None:
        return result | {"reason": "unsupported_class"}
    family, base = classification
    result.update(attack_class=family, base_severity=base)
    if family == "benign":
        return result | {"reason": "informational_class"}
    if type(confidence) not in (float, int, Decimal):
        return result | {"reason": "missing_confidence" if confidence is None else "invalid_confidence"}
    value = Decimal(str(confidence))
    if not value.is_finite() or not 0 <= value <= 1:
        return result | {"reason": "invalid_confidence"}
    with localcontext() as context:
        context.prec = max(32, len(value.as_tuple().digits) + 2)
        context.rounding = ROUND_HALF_EVEN
        normalized = {
            "confidence": (value * 100).quantize(CENT),
            "base": base,
            "recurrence": 25 * min(4, recurrence_count) if recurrence_status == "available" else 0,
            "campaign": 100 if campaign_status == "eligible" and layer != "campaign" else 0,
        }
        contributions = {name: Decimal(component) * WEIGHTS[name] / 100
                         for name, component in normalized.items()}
        total = sum(contributions.values()).quantize(CENT)
    level = next(level for threshold, level in ((75, "Critical"), (50, "High"), (30, "Medium"), (0, "Low"))
                 if total >= threshold)
    return result | {"status": "scored", "detection_confidence": value, "normalized": normalized,
                     "contributions": contributions,
                     "recurrence_count": recurrence_count, "recurrence_status": recurrence_status,
                     "campaign_status": campaign_status, "score": total, "threat_level": level}
