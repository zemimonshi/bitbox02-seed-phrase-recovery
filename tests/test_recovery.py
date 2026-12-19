"""Unit tests for the offline recovery helpers."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from app.recovery import (
    RecoveryError,
    derive_seed,
    fingerprint,
    load_wordlist,
    mnemonic_to_entropy,
    scan_backups,
    validate_mnemonic,
)

SAMPLE_WORDS = (
    "abandon",
    "ability",
    "able",
    "about",
    "above",
    "absent",
    "absorb",
    "abstract",
    "absurd",
    "abuse",
    "access",
    "accident",
    "account",
    "accuse",
    "achieve",
    "acid",
)


def build_sample_wordlist(path: Path) -> tuple[str, ...]:
    """Write a compact 2048-entry wordlist derived from a small word pool."""
    words = [f"{base}{index:02d}" for index in range(2048) for base in ("word",)]
    path.write_text("\n".join(words) + "\n", encoding="utf-8")
    return tuple(words)


def encode_mnemonic(entropy: bytes, wordlist: tuple[str, ...]) -> str:
    """Encode entropy into a BIP39 phrase using the supplied wordlist."""
    checksum_len = len(entropy) * 8 // 32
    checksum = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_len)
    combined = (int.from_bytes(entropy, "big") << checksum_len) | checksum
    total_bits = len(entropy) * 8 + checksum_len
    words = []
    for shift in range(total_bits - 11, -1, -11):
        words.append(wordlist[(combined >> shift) & 0x7FF])
    return " ".join(words)


class RecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.wordlist = build_sample_wordlist(self.base / "wordlist.txt")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_validate_and_derive_round_trip(self) -> None:
        entropy = bytes(range(16))
        phrase = encode_mnemonic(entropy, self.wordlist)

        report = validate_mnemonic(phrase, self.wordlist)
        self.assertTrue(report.valid)
        self.assertEqual(report.word_count, 12)
        self.assertEqual(mnemonic_to_entropy(phrase, self.wordlist), entropy)

        seed = derive_seed(phrase, "unit-test")
        self.assertEqual(len(seed), 64)
        self.assertEqual(seed, derive_seed(phrase, "unit-test"))
        self.assertNotEqual(seed, derive_seed(phrase, "other"))
        self.assertEqual(len(fingerprint(phrase, "unit-test")), 16)

    def test_rejects_bad_checksum_and_unknown_words(self) -> None:
        entropy = bytes(range(16))
        phrase = encode_mnemonic(entropy, self.wordlist)
        words = phrase.split()
        words[-1] = self.wordlist[(self.wordlist.index(words[-1]) + 1) % 2048]
        tampered = " ".join(words)

        report = validate_mnemonic(tampered, self.wordlist)
        self.assertFalse(report.valid)
        self.assertEqual(report.reason, "checksum mismatch")

        unknown = validate_mnemonic("notaword " * 12, self.wordlist)
        self.assertFalse(unknown.valid)
        self.assertIn("unknown word", unknown.reason)

    def test_scan_backups_counts_valid_and_invalid_lines(self) -> None:
        entropy = bytes(range(16))
        phrase = encode_mnemonic(entropy, self.wordlist)
        backups = self.base / "backups"
        backups.mkdir()
        (backups / "wallet.txt").write_text(
            f"{phrase}\nnot a valid phrase\n\n{phrase}\n", encoding="utf-8"
        )
        (backups / "notes.md").write_text(phrase + "\n", encoding="utf-8")

        summary = scan_backups(backups, self.wordlist)
        self.assertEqual(summary.files_scanned, 1)
        self.assertEqual(summary.lines_scanned, 3)
        self.assertEqual(summary.valid, 2)
        self.assertEqual(summary.invalid, 1)
        self.assertEqual(summary.hits[0].source, "wallet.txt")
        self.assertEqual(summary.hits[0].line_number, 1)
        self.assertEqual(summary.hits[0].fingerprint, fingerprint(phrase))

    def test_load_wordlist_rejects_wrong_size(self) -> None:
        short = self.base / "short.txt"
        short.write_text("\n".join(SAMPLE_WORDS) + "\n", encoding="utf-8")
        with self.assertRaises(RecoveryError):
            load_wordlist(short)
        self.assertEqual(len(load_wordlist(self.base / "wordlist.txt")), 2048)


if __name__ == "__main__":
    unittest.main()
