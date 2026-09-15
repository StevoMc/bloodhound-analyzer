"""Builds the JSON payload the client PDF template (``report.typ``) renders.

Task 2's engine (``utils.reporters.pdf.engine``) treats ``payload`` as
literal data — the compiler's source argument is the constant, hash-pinned
template, never this string. So every decision this module makes is a
*display* decision, not a security one. It owns three of them.

**Bounding is a document-quality decision, not a technical one.** Measured:
the ``sys_inputs`` channel the engine uses found no size limit up to
200,000 rows / 25 MB of JSON / a 265 MB PDF, scaling linearly at roughly
0.5 ms and 45 KB per row — the real 408-finding archive compiles in 0.36 s
to an 81 MB PDF. The channel could carry every finding a scan produces. A
client cannot read 408 of them. So :func:`build_payload` prints only the
first ``caps[tier]`` findings of each ``(query, severity)`` block and states,
in the payload itself, what it left out — never a silent drop.

**Property 1 — the ledger.** ``payload["ledger"]`` gives
``printed + withheld == total`` both overall and per severity tier
(``ledger["critical"]["printed"] + ledger["critical"]["withheld"] ==
ledger["critical"]["total"]``, and likewise for high/medium/low/info). This
reconciliation is what a client — or an auditor — checks first.

**Property 2 — nothing is dropped silently.** ``payload["blocks"]`` lists
*every* ``(query, severity)`` block — printed in full or not — each with its
own printed/withheld/total, so a later consumer (a page-budget calculation,
a per-severity appendix) never has to reconstruct the grouping from the flat
``findings`` list. ``payload["withheld"]`` is the subset of ``blocks`` whose
``withheld`` is nonzero: kept as its own key, even though it is a filter
over ``blocks`` computed in the same pass at no extra cost, because it is
the direct answer to "what did you leave out" — the one property 2 exists
to guarantee — without a consumer having to filter ``blocks`` itself just to
say so. ``payload["evidence_file"]`` names where the complete set lives:
``findings.csv``, the rolled-up CSV every run already writes (see
``utils.reporters.csv_reporter``).

**Property 3 — an oversized field is capped WITH A LABEL, never a bare
ellipsis.** Measured: a single 2,000,000-character field rendered through a
labelled display cap keeps the document at 13 pages; the same field with no
cap at all produces 717 pages — a 4.1 MB PDF whose footer reaches
"716/716". So the spec's rule "never ellipsise identifiers" is not
survivable taken literally: a bare ``…`` would satisfy it while hiding how
much text was cut. ``[+N more chars]`` does not violate that rule — it
*keeps* it, by stating exactly what was removed, while the untruncated value
still lives in ``findings.csv``. Do not "fix" this back to a bare ellipsis.

**No exploit command ever reaches this payload.** User decision
(2026-09-15): the client PDF carries no commands at all.
``queries/exploit_commands.py`` is the only place ``impacket-``/``bloodyAD``
strings are produced, and it puts them exclusively in
``Finding.extra["exploit_commands"]``. :func:`_finding_view` below is a
whitelist of the fields it copies out of a ``Finding`` — ``extra`` is not
among them, so nothing placed there can reach the JSON, regardless of what
key it is filed under. That is pinned here, at the payload, because the
repo's text sweeps run over generated *text* artefacts and cannot inspect a
compiled PDF.

**Document metadata (``doc``) is an open bag, not three named parameters.**
Later tasks add cover-page fields (classification, document status, the
assessor's name) driven by CLI flags this module does not know about.
Rather than grow ``build_payload``'s signature once per field — a break its
caller would also have to absorb — those fields pass through one optional
``meta`` mapping that lands verbatim under ``payload["doc"]``. Two rules
govern it: **a key absent from ``meta`` is absent from ``doc`` — never
defaulted.** In particular, an unstamped ``classification`` must read as
"the caller did not choose one," never silently render as some default
marking; a tool that stamps "CONFIDENTIAL" on a document nobody asked it to
mark is making a legal claim nobody authorised. And every value in ``meta``
is CLI-supplied, hostile in the same sense an AD field is, so it goes
through :func:`_cap_field` exactly like every other rendered string.
"""

from __future__ import annotations

from collections.abc import Mapping
from itertools import groupby
from typing import Any

from utils.findings import SEVERITY_ORDER, Finding, ReportSummary, severity_tier
from utils.reporters.base import dumps_strict

#: Caps validated against the real 408-finding archive
#: (``handoff/histogram-2026-09-14-report.json``): 30 ``(query, severity)``
#: blocks split 111 printed / 297 withheld at these numbers. Callers that
#: want a different bound pass their own ``caps`` mapping.
DEFAULT_CAPS: dict[str, int] = {
    "critical": 10,
    "high": 10,
    "medium": 5,
    "low": 3,
    "info": 3,
}

#: ``--pdf-appendix-pages``'s default. A second, independent guard on top of
#: :data:`DEFAULT_CAPS`: caps already flatten *instance* volume, so what
#: actually drives page count is finding-*type* diversity — a property of
#: the DATA the caps cannot see. Matches ``cli._DEFAULT_PDF_APPENDIX_PAGES``
#: (kept as an independent constant there, the same way
#: ``cli._DEFAULT_PDF_APPENDIX_N`` duplicates rather than imports this
#: module's own default).
DEFAULT_APPENDIX_PAGES = 14

#: Character budget for one displayed field before it is replaced with a
#: labelled cut (property 3). Chosen from the real archive: the longest
#: field there (a joined ``target`` list) is 285 characters, so this cap
#: leaves every field measured in production data untouched while still
#: bounding a pathological one (see the module docstring for the 2M-char
#: measurement).
_FIELD_CHAR_CAP = 300

#: Where the untruncated value of every field, and every withheld finding,
#: can be found. Named consistently with ``utils.reporters.csv_reporter``,
#: which is the rolled-up file every run writes.
_EVIDENCE_FILE = "findings.csv"

# Local rank so this module can sort ``ReportSummary.findings`` into
# ``(severity, query)`` order itself rather than trust the caller's
# ordering. ``ReportSummary.from_counts`` happens to produce that order, but
# ``itertools.groupby`` only merges *adjacent* equal keys — a summary built
# some other way (Trap #15: a hand-built ``ReportSummary``) would silently
# split one block into several. Sorting here makes the split correct
# regardless of how ``summary`` was constructed.
_RANK = {tier: i for i, tier in enumerate(SEVERITY_ORDER)}


def _cap_field(value: str) -> str:
    """Return ``value``, or a labelled cut of it at :data:`_FIELD_CHAR_CAP`.

    Never a bare ``…`` — see property 3 in the module docstring.
    """
    if len(value) <= _FIELD_CHAR_CAP:
        return value
    cut = len(value) - _FIELD_CHAR_CAP
    return f"{value[:_FIELD_CHAR_CAP]}\n[+{cut:,} more chars]"


def _finding_view(f: Finding) -> dict[str, str]:
    """The client-safe view of one finding.

    A whitelist, not a blacklist: only these seven fields are ever copied
    out of a :class:`Finding`. ``extra`` — the one field capable of carrying
    an exploit command — is deliberately absent.
    """
    return {
        "severity": f.severity,
        "query": f.query,
        "title": _cap_field(f.title),
        "source": _cap_field(f.source),
        "target": _cap_field(f.target),
        "domain": f.domain,
        "detail": _cap_field(f.detail),
    }


def _empty_tier_ledger() -> dict[str, int]:
    return {"printed": 0, "withheld": 0, "total": 0}


def _block_entry(query: str, tier: str, printed: int, withheld: int, total: int) -> dict[str, Any]:
    """One row of ``payload["blocks"]`` / ``payload["withheld"]``."""
    return {
        "query": query,
        "severity": tier,
        "printed": printed,
        "withheld": withheld,
        "total": total,
    }


def build_payload(
    summary: ReportSummary,
    *,
    caps: Mapping[str, int],
    client: str,
    meta: Mapping[str, str] | None = None,
) -> str:
    """Build the bounded client-PDF payload as a JSON string.

    ``summary`` should be built through :meth:`ReportSummary.from_counts` —
    it is the only place sorting, per-tier totals and zero-row dropping
    happen; a hand-built ``ReportSummary`` fabricates all three (Trap #15).

    ``caps`` maps each severity tier ("critical"/"high"/"medium"/"low"/
    "info") to the maximum number of findings printed per ``(query,
    severity)`` block; a tier absent from ``caps`` prints none of that
    tier's findings (all withheld). ``client`` is the client name shown on
    the document, always required, and capped through :func:`_cap_field`
    exactly like every ``meta`` value: it is CLI-supplied, hostile in the
    same sense an AD field is, and it renders on the cover — page 1 of the
    document. ``meta`` is the
    optional document-metadata bag (classification, document status,
    assessor, ...) — see the module docstring for the rule that an absent
    key stays absent, never defaulted.

    Returns a JSON string shaped ``{"client", "doc", "ledger", "findings",
    "blocks", "withheld", "evidence_file"}`` — see the module docstring for
    what each key promises.
    """
    tiers: dict[str, dict[str, int]] = {tier: _empty_tier_ledger() for tier in SEVERITY_ORDER}
    printed_findings: list[dict[str, str]] = []
    all_blocks: list[dict[str, Any]] = []
    withheld_blocks: list[dict[str, Any]] = []

    ordered = sorted(summary.findings, key=lambda f: (_RANK[severity_tier(f.severity)], f.query))
    for (tier, query), members in groupby(
        ordered, key=lambda f: (severity_tier(f.severity), f.query)
    ):
        block = list(members)
        cap = caps.get(tier, 0)
        keep, drop = block[:cap], block[cap:]
        printed_findings.extend(_finding_view(f) for f in keep)
        counts = tiers[tier]
        counts["printed"] += len(keep)
        counts["withheld"] += len(drop)
        counts["total"] += len(block)
        entry = _block_entry(query, tier, len(keep), len(drop), len(block))
        all_blocks.append(entry)
        if drop:
            withheld_blocks.append(entry)

    ledger: dict[str, Any] = {
        "printed": sum(t["printed"] for t in tiers.values()),
        "withheld": sum(t["withheld"] for t in tiers.values()),
        "total": sum(t["total"] for t in tiers.values()),
        **tiers,
    }

    doc: dict[str, str] = {}
    if meta is not None:
        doc = {k: _cap_field(v) for k, v in meta.items()}

    payload: dict[str, Any] = {
        "client": _cap_field(client),
        "doc": doc,
        "ledger": ledger,
        "findings": printed_findings,
        "blocks": all_blocks,
        "withheld": withheld_blocks,
        "evidence_file": _EVIDENCE_FILE,
    }
    return dumps_strict(payload)
