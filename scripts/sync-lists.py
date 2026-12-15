#!/usr/bin/env python3
"""Sync bundled Mozilla Public Suffix List and IANA Root Zone TLD snapshots.

Writes:
  - data/public_suffix_list.dat (MPL-2.0)
  - data/tlds-alpha-by-domain.txt (IANA factual registry data)
  - data/MANIFEST.json (source URLs, version/commit/date metadata, SHA-256 checksums)
  - testdata/test_psl.txt (official PSL test vectors, CC0-1.0)
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
TESTDATA_DIR = ROOT / "testdata"

PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
IANA_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
PSL_TEST_VECTORS_URL = "https://raw.githubusercontent.com/publicsuffix/list/main/tests/test_psl.txt"

MAX_BYTES = 10 * 1024 * 1024


def fetch(url: str) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "laravel-go-domain-parser-sync/0.1"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        if resp.status != 200:
            raise RuntimeError(f"unexpected HTTP {resp.status} for {url}")
        raw = resp.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise RuntimeError(f"response from {url} exceeded {MAX_BYTES} bytes")
        return raw


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_psl_metadata(raw: bytes) -> dict[str, str]:
    text = raw.decode("utf-8")
    version_match = re.search(r"^// VERSION:\s*(\S+)", text, re.MULTILINE)
    commit_match = re.search(r"^// COMMIT:\s*([0-9a-fA-F]{40})", text, re.MULTILINE)
    if "// ===BEGIN ICANN DOMAINS===" not in text or "// ===BEGIN PRIVATE DOMAINS===" not in text:
        raise RuntimeError("PSL snapshot missing ICANN or PRIVATE section markers")
    return {
        "version": version_match.group(1) if version_match else "",
        "commit": commit_match.group(1) if commit_match else "",
    }


def parse_iana_metadata(raw: bytes) -> dict[str, str]:
    text = raw.decode("utf-8")
    first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
    match = re.match(r"^# Version (\d+), Last Updated (.+)$", first_line)
    if not match:
        raise RuntimeError(f"unexpected IANA TLD header line: {first_line!r}")
    return {
        "version": match.group(1),
        "last_updated": match.group(2),
    }


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    TESTDATA_DIR.mkdir(parents=True, exist_ok=True)

    psl_bytes = fetch(PSL_URL)
    psl_meta = parse_psl_metadata(psl_bytes)
    (DATA_DIR / "public_suffix_list.dat").write_bytes(psl_bytes)

    iana_bytes = fetch(IANA_URL)
    iana_meta = parse_iana_metadata(iana_bytes)
    (DATA_DIR / "tlds-alpha-by-domain.txt").write_bytes(iana_bytes)

    vectors_bytes = fetch(PSL_TEST_VECTORS_URL)
    (TESTDATA_DIR / "test_psl.txt").write_bytes(vectors_bytes)

    manifest = {
        "synced_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "public_suffix_list": {
            "file": "data/public_suffix_list.dat",
            "source_url": PSL_URL,
            "license": "MPL-2.0",
            "version": psl_meta["version"],
            "commit": psl_meta["commit"],
            "bytes": len(psl_bytes),
            "sha256": sha256_hex(psl_bytes),
        },
        "iana_tlds": {
            "file": "data/tlds-alpha-by-domain.txt",
            "source_url": IANA_URL,
            "license": "CC0-1.0",
            "version": iana_meta["version"],
            "last_updated": iana_meta["last_updated"],
            "bytes": len(iana_bytes),
            "sha256": sha256_hex(iana_bytes),
        },
        "psl_test_vectors": {
            "file": "testdata/test_psl.txt",
            "source_url": PSL_TEST_VECTORS_URL,
            "license": "CC0-1.0",
            "bytes": len(vectors_bytes),
            "sha256": sha256_hex(vectors_bytes),
        },
    }
    (DATA_DIR / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
