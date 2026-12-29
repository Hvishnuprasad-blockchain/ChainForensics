"""Verify evidence, reconcile a ledger, and manage the additive V2 migration."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from cf_v2.anchor_queue import RetryableAnchorError
from cf_v2.canonical import MAX_BYTES
from cf_v2.hash_provider import HashProvider
from cf_v2.ledger_client import reader_from_environment
from cf_v2.migration import migrate_down, migrate_up
from cf_v2.reconcile import reconcile
from cf_v2.verification import EvidenceVerifier
from cf_v2.verification_request import VerificationService


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify", help="read a verification request from a JSON file or standard input")
    verify.add_argument("file", help="use - to read standard input")
    compare = commands.add_parser("reconcile", help="compare SQLite evidence with the configured confirmed ledger")
    compare.add_argument("database", type=Path)
    up = commands.add_parser("migrate-up", help="create the additive V2 tables")
    up.add_argument("database", type=Path)
    down = commands.add_parser("migrate-down", help="remove V2 tables and their contents")
    down.add_argument("database", type=Path)
    down.add_argument("--confirm-v2-data-loss", action="store_true", required=True)
    args = parser.parse_args(argv)
    try:
        provider = HashProvider.from_flags()
        if args.command == "migrate-up":
            migrate_up(args.database, provider)
            return 0
        if args.command == "migrate-down":
            migrate_down(args.database)
            return 0
        reader, batch = reader_from_environment(provider)
        if args.command == "reconcile":
            if reader is None:
                parser.error("reconciliation requires a configured V2 ledger")
            findings = reconcile(args.database, provider, reader)
            print(json.dumps([asdict(item) for item in findings]))
            return int(bool(findings))
        if args.file == "-":
            raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            with Path(args.file).open("rb") as handle:
                raw = handle.read(MAX_BYTES + 1)
        service = VerificationService(EvidenceVerifier(provider), EvidenceVerifier(batch), reader)
        result, reference = service.verify(raw)
        print(json.dumps(asdict(result) | {"reference": reference}))
        return int(not result.valid)
    except (ValueError, OSError, RetryableAnchorError):
        print(json.dumps({"valid": False, "reason": "request_or_configuration_error"}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
