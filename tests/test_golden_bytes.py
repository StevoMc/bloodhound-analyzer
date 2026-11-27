"""Stored byte-for-byte goldens for all seven report formats.

The inline assertions in ``test_phase5_golden_and_parity.py`` (and the
per-format ``test_reporters_*`` files) pin structure and identity. This file
pins the actual BYTES emitted by every registered reporter for the same
deterministic payload (``make_fixed_summary``, the builder behind the
``fixed_summary`` fixture). A formatting change that keeps those assertions
green but rewrites the artifact still fails here.

Regenerate after a deliberately reviewed report-format change, from the
repository root, with ONE command::

    UV_PROJECT_ENVIRONMENT=/tmp/opencode/bloodhound-analyzer/.venv uv run --no-sync python -m tests.test_golden_bytes --regenerate

It rewrites every file under ``tests/golden/<format>/`` from the same builder
the tests use and prints each file's sha256. The PDF leg is deterministic:
typst 0.15.0 embeds no creation timestamp (verified by regenerating across a
3-second delay), and ``pdftotext`` is present in the verification environment
(the existing PDF parity test reads it through the same tool).

The inline assertions above are NOT replaced by these files: both gates run.
"""

from __future__ import annotations

import argparse
import hashlib
import tempfile
from pathlib import Path

import pytest

from tests.test_phase5_golden_and_parity import make_fixed_summary
from utils.findings import ReportContext
from utils.reporters import REPORTERS

GOLDEN_DIR = Path(__file__).parent / "golden"


def _write_all(out: Path) -> dict[str, list[Path]]:
    """Write every registered format into its own subdirectory of ``out``."""
    summary = make_fixed_summary()
    written: dict[str, list[Path]] = {}
    for name in sorted(REPORTERS):
        dest = out / name
        dest.mkdir(parents=True, exist_ok=True)
        written[name] = list(REPORTERS[name]().write(summary, ReportContext(out_dir=dest)))
    return written


def _regenerate() -> None:
    """Replace stored goldens with freshly rendered bytes, printing hashes."""
    with tempfile.TemporaryDirectory(prefix="golden-regen-", dir="/tmp/opencode") as tmp:
        for name, paths in _write_all(Path(tmp)).items():
            for path in paths:
                target = GOLDEN_DIR / name / path.relative_to(Path(tmp) / name)
                target.parent.mkdir(parents=True, exist_ok=True)
                data = path.read_bytes()
                target.write_bytes(data)
                print(
                    f"{target.relative_to(GOLDEN_DIR.parent.parent)} "
                    f"sha256={hashlib.sha256(data).hexdigest()}"
                )


@pytest.fixture
def golden_summary():
    return make_fixed_summary()


@pytest.mark.parametrize("format", sorted(REPORTERS))
def test_stored_golden_bytes_match(format: str, tmp_path: Path, golden_summary) -> None:
    """Every file a reporter writes must exist in the golden tree with identical
    bytes, and no extra stored file may be left behind for that format."""
    out = tmp_path / format
    out.mkdir()
    written = list(REPORTERS[format]().write(golden_summary, ReportContext(out_dir=out)))

    stored_dir = GOLDEN_DIR / format
    stored = sorted(p.relative_to(stored_dir) for p in stored_dir.rglob("*") if p.is_file())
    actual = sorted(p.relative_to(out) for p in written)
    assert actual == stored, f"{format}: stored files {stored!r} != written files {actual!r}"

    for path in written:
        relative = path.relative_to(out)
        expected = (stored_dir / relative).read_bytes()
        assert path.read_bytes() == expected, (
            f"{format}/{relative}: rendered bytes differ from stored golden"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--regenerate",
        action="store_true",
        help="overwrite tests/golden/** from the fixed_summary builder",
    )
    args = parser.parse_args()
    if not args.regenerate:
        parser.error("pass --regenerate to rewrite the stored golden bytes")
    _regenerate()
