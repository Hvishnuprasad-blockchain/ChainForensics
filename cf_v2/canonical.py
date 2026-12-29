"""Canonical JSON for V2 evidence. See docs_v2/ADR-V2-001-CANONICALIZATION.md."""

import json
import math
from decimal import Decimal, InvalidOperation

VERSION = 1
MAX_DEPTH = 64
MAX_BYTES = 1_048_576
MAX_DIGITS = 256
MAX_EXPONENT = 1000
_INT_LIMIT = 10 ** (MAX_EXPONENT + 1)


class CanonicalizationError(ValueError):
    """The input cannot be represented by the V2 canonical JSON profile."""


def _number(value: int | float | Decimal) -> str:
    if type(value) is int:
        if abs(value) >= _INT_LIMIT:
            raise CanonicalizationError("Number is outside the canonical range")
        value = Decimal(value)
    elif type(value) is float:
        if not math.isfinite(value):
            raise CanonicalizationError("Numbers must be finite")
        value = Decimal(repr(value))
    if not value.is_finite():
        raise CanonicalizationError("Numbers must be finite")
    if value.is_zero():
        return "0"

    parts = value.as_tuple()
    adjusted = value.adjusted()
    if abs(adjusted) > MAX_EXPONENT:
        raise CanonicalizationError("Number is outside the canonical range")
    digits = "".join(map(str, parts.digits)).rstrip("0")
    if len(digits) > MAX_DIGITS:
        raise CanonicalizationError("Number exceeds the canonical precision limit")
    sign = "-" if parts.sign else ""
    if not -6 <= adjusted <= 20:
        fraction = "." + digits[1:] if len(digits) > 1 else ""
        return f"{sign}{digits[0]}{fraction}e{adjusted}"
    point = adjusted + 1
    if point <= 0:
        return sign + "0." + "0" * -point + digits
    if point >= len(digits):
        return sign + digits.ljust(point, "0")
    return sign + digits[:point] + "." + digits[point:]


def _encode(value: object, depth: int) -> str:
    if depth > MAX_DEPTH:
        raise CanonicalizationError("Evidence exceeds the canonical nesting limit")
    kind = type(value)
    if value is None:
        return "null"
    if kind is bool:
        return "true" if value else "false"
    if kind is str:
        return json.dumps(value, ensure_ascii=False)
    if kind in (int, float, Decimal):
        return _number(value)
    if kind is list:
        return "[" + ",".join(_encode(item, depth + 1) for item in value) + "]"
    if kind is dict:
        if any(type(key) is not str for key in value):
            raise CanonicalizationError("Object keys must be strings")
        members = (
            json.dumps(key, ensure_ascii=False) + ":" + _encode(value[key], depth + 1)
            for key in sorted(value)
        )
        return "{" + ",".join(members) + "}"
    raise CanonicalizationError("Unsupported evidence value type")


def canonical_bytes(value: object) -> bytes:
    try:
        payload = _encode(value, 0).encode("utf-8")
    except UnicodeEncodeError:
        raise CanonicalizationError("Evidence must contain only Unicode scalar values") from None
    if len(payload) > MAX_BYTES:
        raise CanonicalizationError("Evidence exceeds the canonical byte limit")
    return payload


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalizationError("Duplicate JSON object key")
        result[key] = value
    return result


def _parse_number(token: str) -> Decimal:
    if len(token) > 2048:
        raise CanonicalizationError("JSON number token is too long")
    try:
        return Decimal(token)
    except InvalidOperation:
        raise CanonicalizationError("Invalid JSON number") from None


def _parse_integer(token: str) -> int:
    if len(token) > 2048:
        raise CanonicalizationError("JSON number token is too long")
    return int(token)


def parse_json(raw: bytes) -> object:
    """Decode strict UTF-8 JSON, preserving exact decimal values and rejecting duplicates."""
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise CanonicalizationError("JSON input must be bounded UTF-8 bytes")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_int=_parse_integer,
            parse_float=_parse_number,
            parse_constant=_parse_number,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise CanonicalizationError("Malformed UTF-8 JSON") from None
    canonical_bytes(value)
    return value
