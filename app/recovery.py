"""Offline BIP39 mnemonic validation, seed derivation and backup scanning.

All routines are pure and deterministic: no network access, no filesystem
access outside an explicitly supplied base directory and no randomness.
"""

from __future__ import annotations

import hashlib
import hmac
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Sequence

VALID_WORD_COUNTS = (12, 15, 18, 21, 24)
PBKDF2_ROUNDS = 2048
SEED_LENGTH = 64


class RecoveryError(ValueError):
    """Raised when a mnemonic or wordlist cannot be processed."""


@dataclass(frozen=True)
class ValidationReport:
    """Outcome of validating a single candidate mnemonic."""

    valid: bool
    word_count: int
    checksum_ok: bool
    reason: str = ""

    def describe(self) -> str:
        if self.valid:
            return f"valid {self.word_count}-word mnemonic"
        return f"invalid ({self.word_count} words): {self.reason}"


@dataclass(frozen=True)
class ScanHit:
    """A validated mnemonic discovered while scanning backup files."""

    source: str
    line_number: int
    word_count: int
    fingerprint: str


@dataclass(frozen=True)
class ScanSummary:
    """Aggregate result of a batch scan over a directory tree."""

    files_scanned: int
    lines_scanned: int
    valid: int
    invalid: int
    hits: tuple[ScanHit, ...]


def load_wordlist(path: Path | str) -> tuple[str, ...]:
    """Load a BIP39 wordlist from a plain text file, one word per line."""
    wordlist_path = Path(path)
    if not wordlist_path.is_file():
        raise RecoveryError(f"wordlist not found: {wordlist_path}")
    words: list[str] = []
    for raw in wordlist_path.read_text(encoding="utf-8").splitlines():
        word = raw.strip().lower()
        if word:
            words.append(word)
    if len(words) != 2048:
        raise RecoveryError(f"wordlist must contain 2048 words, found {len(words)}")
    if len(set(words)) != 2048:
        raise RecoveryError("wordlist contains duplicate entries")
    return tuple(words)


def normalize_mnemonic(phrase: str) -> list[str]:
    """Split a candidate phrase into NFKD-normalized lowercase words."""
    normalized = unicodedata.normalize("NFKD", phrase)
    return [word for word in normalized.strip().lower().split() if word]


def _checksum_bits(entropy: bytes) -> int:
    digest = hashlib.sha256(entropy).digest()
    return digest[0]


def validate_mnemonic(phrase: str, wordlist: Sequence[str]) -> ValidationReport:
    """Validate word count, dictionary membership and the BIP39 checksum."""
    words = normalize_mnemonic(phrase)
    count = len(words)
    if count not in VALID_WORD_COUNTS:
        return ValidationReport(False, count, False, "unsupported word count")

    index_of = {word: index for index, word in enumerate(wordlist)}
    indexes: list[int] = []
    for word in words:
        if word not in index_of:
            return ValidationReport(False, count, False, f"unknown word: {word}")
        indexes.append(index_of[word])

    combined = 0
    for index in indexes:
        combined = (combined << 11) | index

    entropy_bits = (count * 11) * 32 // 33
    checksum_len = count * 11 - entropy_bits
    entropy = (combined >> checksum_len).to_bytes(entropy_bits // 8, "big")
    provided = combined & ((1 << checksum_len) - 1)
    expected = _checksum_bits(entropy) >> (8 - checksum_len)
    if provided != expected:
        return ValidationReport(False, count, False, "checksum mismatch")
    return ValidationReport(True, count, True)


def mnemonic_to_entropy(phrase: str, wordlist: Sequence[str]) -> bytes:
    """Decode a valid mnemonic back into its raw entropy bytes."""
    report = validate_mnemonic(phrase, wordlist)
    if not report.valid:
        raise RecoveryError(report.describe())
    index_of = {word: index for index, word in enumerate(wordlist)}
    combined = 0
    for word in normalize_mnemonic(phrase):
        combined = (combined << 11) | index_of[word]
    entropy_bits = (report.word_count * 11) * 32 // 33
    checksum_len = report.word_count * 11 - entropy_bits
    return (combined >> checksum_len).to_bytes(entropy_bits // 8, "big")


def derive_seed(phrase: str, passphrase: str = "") -> bytes:
    """Derive the 64-byte BIP39 seed for a mnemonic and optional passphrase."""
    mnemonic = unicodedata.normalize("NFKD", " ".join(normalize_mnemonic(phrase)))
    salt = unicodedata.normalize("NFKD", "mnemonic" + passphrase)
    return hashlib.pbkdf2_hmac(
        "sha512",
        mnemonic.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ROUNDS,
        dklen=SEED_LENGTH,
    )


def fingerprint(phrase: str, passphrase: str = "") -> str:
    """Return a short, non-reversible identifier for a mnemonic."""
    seed = derive_seed(phrase, passphrase)
    return hmac.new(seed, b"bitbox02-seed-fingerprint", hashlib.sha256).hexdigest()[:16]


def iter_backup_files(base_dir: Path) -> Iterator[Path]:
    """Yield backup files under base_dir in a stable, sorted order."""
    if not base_dir.is_dir():
        raise RecoveryError(f"backup directory not found: {base_dir}")
    for path in sorted(base_dir.rglob("*")):
        if path.is_file() and path.suffix.lower() in (".txt", ".bak", ".seed", ".csv"):
            yield path


def _candidate_lines(text: str) -> Iterable[tuple[int, str]]:
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped:
            yield number, stripped


def scan_backups(base_dir: Path, wordlist: Sequence[str]) -> ScanSummary:
    """Scan every backup file under base_dir and validate candidate phrases."""
    files_scanned = 0
    lines_scanned = 0
    valid = 0
    invalid = 0
    hits: list[ScanHit] = []

    for path in iter_backup_files(base_dir):
        files_scanned += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        for line_number, line in _candidate_lines(text):
            lines_scanned += 1
            report = validate_mnemonic(line, wordlist)
            if report.valid:
                valid += 1
                hits.append(
                    ScanHit(
                        source=path.relative_to(base_dir).as_posix(),
                        line_number=line_number,
                        word_count=report.word_count,
                        fingerprint=fingerprint(line),
                    )
                )
            else:
                invalid += 1

    return ScanSummary(
        files_scanned=files_scanned,
        lines_scanned=lines_scanned,
        valid=valid,
        invalid=invalid,
        hits=tuple(hits),
    )
