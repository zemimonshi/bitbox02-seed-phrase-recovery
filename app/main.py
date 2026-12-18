"""Command line entry point for the Bitbox02 Seed Phrase Recovery toolkit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app import __version__
from app.recovery import (
    RecoveryError,
    derive_seed,
    fingerprint,
    load_wordlist,
    mnemonic_to_entropy,
    scan_backups,
    validate_mnemonic,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bitbox02-seed-phrase",
        description="Offline BIP39 validation, seed derivation and backup scanning.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser("validate", help="validate a mnemonic phrase")
    validate.add_argument("--wordlist", required=True, help="path to a BIP39 wordlist file")
    validate.add_argument("--phrase", required=True, help="mnemonic phrase to validate")

    derive = subparsers.add_parser("derive", help="derive a seed fingerprint")
    derive.add_argument("--wordlist", required=True, help="path to a BIP39 wordlist file")
    derive.add_argument("--phrase", required=True, help="mnemonic phrase to derive from")
    derive.add_argument("--passphrase", default="", help="optional BIP39 passphrase")

    scan = subparsers.add_parser("scan", help="batch scan backup files")
    scan.add_argument("--wordlist", required=True, help="path to a BIP39 wordlist file")
    scan.add_argument("--dir", required=True, help="directory containing wallet backups")

    return parser


def _run_validate(args: argparse.Namespace) -> int:
    wordlist = load_wordlist(args.wordlist)
    report = validate_mnemonic(args.phrase, wordlist)
    print(report.describe())
    if report.valid:
        entropy = mnemonic_to_entropy(args.phrase, wordlist)
        print(f"entropy bytes: {len(entropy)}")
    return 0 if report.valid else 1


def _run_derive(args: argparse.Namespace) -> int:
    wordlist = load_wordlist(args.wordlist)
    report = validate_mnemonic(args.phrase, wordlist)
    if not report.valid:
        print(report.describe(), file=sys.stderr)
        return 1
    seed = derive_seed(args.phrase, args.passphrase)
    print(f"seed bytes: {len(seed)}")
    print(f"fingerprint: {fingerprint(args.phrase, args.passphrase)}")
    return 0


def _run_scan(args: argparse.Namespace) -> int:
    wordlist = load_wordlist(args.wordlist)
    summary = scan_backups(Path(args.dir), wordlist)
    print(f"files scanned: {summary.files_scanned}")
    print(f"lines scanned: {summary.lines_scanned}")
    print(f"valid phrases: {summary.valid}")
    print(f"invalid lines: {summary.invalid}")
    for hit in summary.hits:
        print(f"{hit.source}:{hit.line_number} ({hit.word_count} words) {hit.fingerprint}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "validate": _run_validate,
        "derive": _run_derive,
        "scan": _run_scan,
    }
    try:
        return handlers[args.command](args)
    except RecoveryError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
