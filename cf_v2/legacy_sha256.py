"""Read-only V1 verification using the original event hashing function."""

import re
from hmac import compare_digest
from typing import ClassVar

from chainforensics.event_builder import hash_forensic_event


class LegacySha256Verifier:
    algorithm: ClassVar[str] = "legacy_sha256"

    @staticmethod
    def verify(event: object, expected: str) -> bool:
        if type(event) is not dict or type(expected) is not str or not re.fullmatch("[0-9a-f]{64}", expected):
            return False
        try:
            actual = hash_forensic_event(event)
        except (TypeError, ValueError, RecursionError, OverflowError):
            return False
        return compare_digest(actual, expected)
