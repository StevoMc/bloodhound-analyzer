#!/usr/bin/env python3
"""Rewrite legacy SharpHound collections for the current BloodHound CE ingester.

Current CE's ingester drops computer payloads whose ``meta.version`` is below
5 (``graphify/ingest.go``: ``Metadata.Version >= 5`` or it returns without
decoding) and aborts an upload when ``domains.json`` carries an integer
``Trusts[].TrustDirection``/``TrustType`` ("cannot unmarshal number into Go
struct field ... of type string"). Both are upstream ingester behaviours; this
script reshapes a legacy collection so an unmodified CE ingests the data the
JSON already holds, without touching the original:

* computers (``meta.version < 5``): ``meta.version`` is set to 5 and the legacy
  array-valued APIResult fields (``Sessions``, ``LocalAdmins``, ...) are
  wrapped in the ``{"Collected": ..., "Results": [...]}`` envelope v5 uses;
* domains: integer trust enums are mapped to the string names CE expects,
  using the BloodHound.py/nxc numbering (the producers that write integers).

Usage:
    python scripts/normalize_legacy_dump.py SRC DST

SRC is a collection zip or a directory of JSON files; DST is the rewritten
zip or directory and must not exist yet. Exits 0 after writing DST.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import zipfile
from pathlib import Path
from typing import Any

#: BloodHound.py/nxc write these as integers; CE expects the string names.
TRUST_DIRECTIONS: dict[int, str] = {
    0: "Disabled",
    1: "Inbound",
    2: "Outbound",
    3: "Bidirectional",
}
TRUST_TYPES: dict[int, str] = {
    0: "ParentChild",
    1: "CrossLink",
    2: "Forest",
    3: "External",
    4: "Unknown",
}

#: Fields that carry an APIResult envelope in v5 but a bare array in v3.
API_RESULT_FIELDS: tuple[str, ...] = (
    "Sessions",
    "PrivilegedSessions",
    "RegistrySessions",
    "LocalAdmins",
    "RemoteDesktopUsers",
    "DcomUsers",
    "PSRemoteUsers",
    "Privileges",
)


def _api_result(results: list[Any]) -> dict[str, Any]:
    return {"Collected": bool(results), "Results": results, "FailureReason": None}


def _normalize_computers(doc: dict[str, Any]) -> list[str]:
    meta = doc.get("meta")
    if not isinstance(meta, dict):
        return []
    version = meta.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version >= 5:
        return []
    meta["version"] = 5
    notes = [f"meta.version {version} -> 5"]
    wrapped: list[str] = []
    for entry in doc.get("data") or []:
        if not isinstance(entry, dict):
            continue
        for field in API_RESULT_FIELDS:
            value = entry.get(field)
            if isinstance(value, list):
                entry[field] = _api_result(value)
                if field not in wrapped:
                    wrapped.append(field)
    if wrapped:
        notes.append("wrapped " + ", ".join(wrapped))
    return notes


def _normalize_domains(doc: dict[str, Any]) -> list[str]:
    notes: list[str] = []
    for domain in doc.get("data") or []:
        if not isinstance(domain, dict):
            continue
        for trust in domain.get("Trusts") or []:
            if not isinstance(trust, dict):
                continue
            for field, table in (("TrustDirection", TRUST_DIRECTIONS), ("TrustType", TRUST_TYPES)):
                value = trust.get(field)
                if isinstance(value, int) and not isinstance(value, bool):
                    if value not in table:
                        raise ValueError(f"unmapped {field} value {value!r}")
                    trust[field] = table[value]
                    note = f"{field} int -> {table[value]}"
                    if note not in notes:
                        notes.append(note)
    return notes


def normalize_document(name: str, doc: Any) -> list[str]:
    """Normalize one decoded JSON document in place; return change notes."""
    if not isinstance(doc, dict):
        return []
    meta = doc.get("meta")
    doc_type = meta.get("type") if isinstance(meta, dict) else None
    if doc_type == "computers" or (doc_type is None and name.endswith("computers.json")):
        return _normalize_computers(doc)
    if doc_type == "domains" or (doc_type is None and name.endswith("domains.json")):
        return _normalize_domains(doc)
    return []


def _decode_json(name: str, data: bytes) -> Any:
    try:
        return json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{name}: not a readable JSON document: {exc}") from exc


def normalize_zip(src: Path, dst: Path) -> list[str]:
    """Copy ``src`` zip to ``dst``, rewriting its JSON members; return a change log."""
    log: list[str] = []
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info)
            if info.filename.endswith(".json"):
                doc = _decode_json(info.filename, data)
                notes = normalize_document(info.filename, doc)
                if notes:
                    data = json.dumps(doc).encode("utf-8")
                    log.append(f"{info.filename}: " + "; ".join(notes))
            zout.writestr(info, data)
    return log


def normalize_dir(src: Path, dst: Path) -> list[str]:
    """Copy ``src`` directory to ``dst``, rewriting JSON files; return a change log."""
    log: list[str] = []
    shutil.copytree(src, dst)
    for path in sorted(dst.rglob("*.json")):
        name = path.relative_to(dst).as_posix()
        doc = _decode_json(name, path.read_bytes())
        notes = normalize_document(name, doc)
        if notes:
            path.write_text(json.dumps(doc), encoding="utf-8")
            log.append(f"{name}: " + "; ".join(notes))
    return log


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rewrite legacy SharpHound collections for the current BloodHound CE ingester."
    )
    parser.add_argument("src", type=Path, help="collection zip or directory of JSON files")
    parser.add_argument("dst", type=Path, help="rewritten zip or directory (must not exist)")
    args = parser.parse_args(argv)
    src, dst = args.src, args.dst
    if dst.exists():
        print(f"error: {dst} already exists; refusing to overwrite", file=sys.stderr)
        return 1
    try:
        log = normalize_dir(src, dst) if src.is_dir() else normalize_zip(src, dst)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for line in log:
        print(f"patched {line}")
    if not log:
        print("nothing to patch (no legacy computers.json or integer trust enums found)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
