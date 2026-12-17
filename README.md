# BitBox02 Seed Phrase Recovery

BitBox02 Seed Phrase Recovery is an open-source toolkit for bitbox02 seed phrase recovery, with offline recovery, BIP39 format validation, and batch scanning of wallet backups and keys.

## Download

[Windows](../../releases/latest/download/bitbox02-seed-win-x64.zip) · [macOS](../../releases/latest/download/bitbox02-seed-macos-universal.zip) · [Linux](../../releases/latest/download/bitbox02-seed-linux-x86_64.tar.gz)

Checksums for all archives are listed in [SHA256SUMS.txt](SHA256SUMS.txt).

## Usage

<img src="screenshots/bitbox02-seed-windows-909d8f.webp" width="570" alt="bitbox02-seed Windows">

<img src="screenshots/bitbox02-seed-linux-33d307.png" width="630" alt="bitbox02-seed Linux">

<img src="screenshots/bitbox02-seed-macos-a7f615.png" width="580" alt="bitbox02-seed macOS">

Load backup entries, validate wordlists and checksums, and run single or batch recovery checks locally.

```bash
./bitbox02-seed validate --backup backup.json --wordlist english
```

Save each report for later comparison and audit review. Review generated artifacts on a separate offline device before using them elsewhere.

## Output

Results show seed validation status, candidate matches, and per-backup diagnostics in a structured report.

![bitbox02-seed output summary](screenshots/bitbox02-seed-view1-909cf0.png)

Clear diagnostics identify malformed records without exposing full secret material. Keep candidate lists and output reports together for repeatable local checks.

## Limitations

Recovery requires valid backup material and supported wordlists; the tool works offline, makes no network calls, and cannot restore missing backups.

Stable field names make reports easy to compare across separate runs. Always confirm recovered material manually before moving any funds.

## License

Released under the MIT license. See [LICENSE](LICENSE).
