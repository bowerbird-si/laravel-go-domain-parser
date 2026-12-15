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
import os
import pathlib
import re
import sys
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
TESTDATA_DIR = ROOT / "testdata"

PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
IANA_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
PSL_TEST_VECTORS_TEMPLATE = "https://raw.githubusercontent.com/publicsuffix/list/{commit}/tests/test_psl.txt"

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
    required_markers = (
        "// ===BEGIN ICANN DOMAINS===",
        "// ===END ICANN DOMAINS===",
        "// ===BEGIN PRIVATE DOMAINS===",
        "// ===END PRIVATE DOMAINS===",
    )
    for marker in required_markers:
        if marker not in text:
            raise RuntimeError(f"PSL snapshot missing marker: {marker}")
    commit = commit_match.group(1) if commit_match else ""
    if not commit:
        raise RuntimeError("PSL snapshot missing immutable COMMIT header")
    return {
        "version": version_match.group(1) if version_match else "",
        "commit": commit,
    }


def parse_iana_metadata(raw: bytes) -> dict[str, str]:
    text = raw.decode("utf-8")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    first_line = lines[0] if lines else ""
    match = re.match(r"^# Version (\d+), Last Updated (.+)$", first_line)
    if not match:
        raise RuntimeError(f"unexpected IANA TLD header line: {first_line!r}")
    records = [line for line in lines[1:] if not line.startswith("#")]
    if not records:
        raise RuntimeError("IANA TLD snapshot contains zero records")
    return {
        "version": match.group(1),
        "last_updated": match.group(2),
    }


def atomic_write(path: pathlib.Path, content: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    TESTDATA_DIR.mkdir(parents=True, exist_ok=True)

    # Fetch and validate all three snapshots before replacing any file on disk.
    psl_bytes = fetch(PSL_URL)
    psl_meta = parse_psl_metadata(psl_bytes)

    iana_bytes = fetch(IANA_URL)
    iana_meta = parse_iana_metadata(iana_bytes)

    vectors_url = PSL_TEST_VECTORS_TEMPLATE.format(commit=psl_meta["commit"])
    vectors_bytes = fetch(vectors_url)
    if b"checkPublicSuffix(" not in vectors_bytes:
        raise RuntimeError("PSL test vectors file did not contain checkPublicSuffix vectors")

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
            "terms": "Factual registry data published by IANA/PTI (https://www.iana.org/domains/root/files; https://www.iana.org/help/licensing-terms)",
            "version": iana_meta["version"],
            "last_updated": iana_meta["last_updated"],
            "bytes": len(iana_bytes),
            "sha256": sha256_hex(iana_bytes),
        },
        "psl_test_vectors": {
            "file": "testdata/test_psl.txt",
            "source_url": vectors_url,
            "commit": psl_meta["commit"],
            "license": "CC0-1.0",
            "bytes": len(vectors_bytes),
            "sha256": sha256_hex(vectors_bytes),
        },
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")

    # Atomically replace targets only after every fetch and validation check succeeded.
    atomic_write(DATA_DIR / "public_suffix_list.dat", psl_bytes)
    atomic_write(DATA_DIR / "tlds-alpha-by-domain.txt", iana_bytes)
    atomic_write(TESTDATA_DIR / "test_psl.txt", vectors_bytes)
    atomic_write(DATA_DIR / "MANIFEST.json", manifest_bytes)
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
