"""Legacy-dump normalizer: CE's v5 envelope and trust-enum string names.

The script is a workaround for two upstream CE-ingester behaviours measured
2026-12-15 (issues #32/#33): computer payloads with ``meta.version < 5`` are
skipped (v4 props stripped, v3 computers dropped) and integer trust enums in
``domains.json`` abort the whole ingest. These tests pin the rewrite itself,
including that nothing else in the collection moves.
"""

from __future__ import annotations

import importlib.util
import json
import zipfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = _ROOT / "scripts" / "normalize_legacy_dump.py"


def _load():
    spec = importlib.util.spec_from_file_location("normalize_legacy_dump", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _computers_doc(version: int, entries: list[dict]) -> dict:
    return {
        "data": entries,
        "meta": {"type": "computers", "count": len(entries), "version": version},
    }


def test_v4_computers_are_relabelled_to_the_v5_envelope() -> None:
    mod = _load()
    doc = _computers_doc(
        4,
        [
            {
                "ObjectIdentifier": "S-1-5-21-1-2-3-1000",
                "Properties": {"name": "DC01.CORP.LOCAL", "haslaps": False},
                "Sessions": {"Collected": False, "Results": [], "FailureReason": None},
            }
        ],
    )
    notes = mod.normalize_document("20240605_computers.json", doc)
    assert doc["meta"]["version"] == 5
    assert "meta.version 4 -> 5" in notes
    # v4 already carries APIResult envelopes; they must be left exactly as they were.
    assert doc["data"][0]["Sessions"] == {"Collected": False, "Results": [], "FailureReason": None}


def test_v3_bare_array_api_result_fields_are_wrapped() -> None:
    mod = _load()
    results = [{"ComputerSID": "S-1-5-21-1-2-3-2001", "UserSID": "S-1-5-21-1-2-3-1101"}]
    doc = _computers_doc(
        3,
        [
            {
                "ObjectIdentifier": "S-1-5-21-1-2-3-2001",
                "Sessions": results,
                "LocalAdmins": [],
                "Privileges": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1101"}],
            }
        ],
    )
    mod.normalize_document("20261214_computers.json", doc)
    entry = doc["data"][0]
    assert doc["meta"]["version"] == 5
    assert entry["Sessions"] == {"Collected": True, "Results": results, "FailureReason": None}
    assert entry["LocalAdmins"] == {"Collected": False, "Results": [], "FailureReason": None}
    assert entry["Privileges"]["Collected"] is True


def test_a_v5_computer_document_is_not_touched() -> None:
    mod = _load()
    doc = _computers_doc(5, [{"Sessions": {"Collected": False, "Results": []}}])
    before = json.dumps(doc, sort_keys=True)
    assert mod.normalize_document("computers.json", doc) == []
    assert json.dumps(doc, sort_keys=True) == before


def test_integer_trust_enums_become_the_string_names_ce_expects() -> None:
    mod = _load()
    trusts = [
        {"TargetDomainName": "A", "TrustDirection": 1, "TrustType": 0},
        {"TargetDomainName": "B", "TrustDirection": 2, "TrustType": 1},
        {"TargetDomainName": "C", "TrustDirection": 3, "TrustType": 2},
        {"TargetDomainName": "D", "TrustDirection": 0, "TrustType": 3},
        {"TargetDomainName": "E", "TrustDirection": "Inbound", "TrustType": 4},
    ]
    doc = {
        "data": [{"ObjectIdentifier": "S-1-5-21-1-2-3", "Trusts": trusts}],
        "meta": {"type": "domains", "count": 1, "version": 5},
    }
    mod.normalize_document("domains.json", doc)
    assert [(t["TrustDirection"], t["TrustType"]) for t in trusts] == [
        ("Inbound", "ParentChild"),
        ("Outbound", "CrossLink"),
        ("Bidirectional", "Forest"),
        ("Disabled", "External"),
        # A value that is already a string is not an integer enum and stays put.
        ("Inbound", "Unknown"),
    ]


def test_an_unmapped_integer_trust_enum_is_an_error_not_a_guess() -> None:
    mod = _load()
    doc = {
        "data": [{"Trusts": [{"TrustDirection": 9, "TrustType": "Forest"}]}],
        "meta": {"type": "domains"},
    }
    try:
        mod.normalize_document("domains.json", doc)
    except ValueError as exc:
        assert "TrustDirection" in str(exc) and "9" in str(exc)
    else:
        raise AssertionError("an unmapped enum value was silently accepted")


def test_non_computer_non_domain_documents_are_left_alone() -> None:
    mod = _load()
    doc = {"data": [{"Properties": {"name": "x"}}], "meta": {"type": "users", "version": 3}}
    before = json.dumps(doc, sort_keys=True)
    assert mod.normalize_document("20261214_users.json", doc) == []
    assert json.dumps(doc, sort_keys=True) == before


def test_zip_roundtrip_rewrites_only_the_legacy_files(tmp_path: Path) -> None:
    mod = _load()
    src = tmp_path / "src.zip"
    with zipfile.ZipFile(src, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "20240605_computers.json",
            json.dumps(_computers_doc(4, [{"Properties": {"name": "DC01"}}])),
        )
        zf.writestr(
            "20240605_domains.json",
            json.dumps(
                {
                    "data": [{"Trusts": [{"TrustDirection": 3, "TrustType": 0}]}],
                    "meta": {"type": "domains", "count": 1, "version": 5},
                }
            ),
        )
        users_bytes = b"\xef\xbb\xbf" + json.dumps({"data": [], "meta": {"type": "users"}}).encode()
        zf.writestr("20240605_users.json", users_bytes)
        zf.writestr("notes.txt", b"not json, copied byte for byte")

    dst = tmp_path / "dst.zip"
    log = mod.normalize_zip(src, dst)
    assert len(log) == 2
    with zipfile.ZipFile(dst) as zf:
        assert json.loads(zf.read("20240605_computers.json"))["meta"]["version"] == 5
        domains = json.loads(zf.read("20240605_domains.json"))
        assert domains["data"][0]["Trusts"][0] == {
            "TrustDirection": "Bidirectional",
            "TrustType": "ParentChild",
        }
        # A BOM-prefixed JSON file (real Academy dumps carry one) passes through untouched.
        assert zf.read("20240605_users.json") == users_bytes
        assert zf.read("notes.txt") == b"not json, copied byte for byte"
    # The original collection is never edited.
    with zipfile.ZipFile(src) as zf:
        assert json.loads(zf.read("20240605_computers.json"))["meta"]["version"] == 4


def test_directory_roundtrip_copies_and_rewrites_json(tmp_path: Path) -> None:
    mod = _load()
    src = tmp_path / "src"
    (src / "nested").mkdir(parents=True)
    (src / "20240605_computers.json").write_text(
        json.dumps(_computers_doc(4, [{"Properties": {"name": "DC01"}}])), encoding="utf-8"
    )
    (src / "nested" / "20240605_domains.json").write_text(
        json.dumps(
            {
                "data": [{"Trusts": [{"TrustDirection": 3, "TrustType": 2}]}],
                "meta": {"type": "domains"},
            }
        ),
        encoding="utf-8",
    )
    (src / "notes.txt").write_text("keep me", encoding="utf-8")
    dst = tmp_path / "dst"
    log = mod.normalize_dir(src, dst)
    assert len(log) == 2
    assert json.loads((dst / "20240605_computers.json").read_text())["meta"]["version"] == 5
    assert json.loads((dst / "nested" / "20240605_domains.json").read_text())["data"][0]["Trusts"][
        0
    ] == {
        "TrustDirection": "Bidirectional",
        "TrustType": "Forest",
    }
    assert (dst / "notes.txt").read_text() == "keep me"
    # The source is unchanged.
    assert json.loads((src / "20240605_computers.json").read_text())["meta"]["version"] == 4


def test_cli_writes_the_output_and_refuses_to_overwrite(tmp_path: Path, capsys) -> None:
    mod = _load()
    src = tmp_path / "src.zip"
    with zipfile.ZipFile(src, "w") as zf:
        zf.writestr(
            "computers.json",
            json.dumps(_computers_doc(4, [{"Properties": {"name": "DC01"}}])),
        )
    dst = tmp_path / "dst.zip"
    assert mod.main([str(src), str(dst)]) == 0
    assert dst.is_file()
    assert "patched" in capsys.readouterr().out

    before = dst.read_bytes()
    assert mod.main([str(src), str(dst)]) == 1
    assert "already exists" in capsys.readouterr().err
    assert dst.read_bytes() == before


def test_cli_reports_a_missing_source_as_an_error(tmp_path: Path, capsys) -> None:
    mod = _load()
    dst = tmp_path / "dst.zip"
    assert mod.main([str(tmp_path / "does-not-exist.zip"), str(dst)]) == 1
    assert "error:" in capsys.readouterr().err
    assert not dst.exists()


def test_cli_reports_a_malformed_json_member(tmp_path: Path, capsys) -> None:
    mod = _load()
    src = tmp_path / "bad.zip"
    with zipfile.ZipFile(src, "w") as zf:
        zf.writestr("20240605_computers.json", b"{not json")
    dst = tmp_path / "dst.zip"
    assert mod.main([str(src), str(dst)]) == 1
    assert "not a readable JSON document" in capsys.readouterr().err
