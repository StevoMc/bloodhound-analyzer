"""SARIF 2.1.0 reporter — a single ``report.sarif`` static-analysis log.

SARIF (Static Analysis Results Interchange Format) is what GitHub code
scanning, Azure DevOps and many IDEs ingest, so emitting it lets a BloodHound
run feed the same dashboards a SAST scan does.

Active Directory findings have no source file and no line number: the "defect"
is a relationship in the graph, not a locus in a checked-out tree. So every
result's ``physicalLocation`` points at one synthetic artifact URI
(``bhqc://active-directory``) shared by the whole run, and the principal each
finding is about rides in a ``logicalLocation.fullyQualifiedName`` instead —
SARIF's own home for a non-file locus. This is a deliberate modelling choice,
not a missing field.

INJECTION SAFETY: every attacker-controlled value (object name, description,
SPN) is placed into a Python ``dict`` and serialised with ``json.dumps``, whose
default ``ensure_ascii=True`` escapes control characters, quotes and newlines.
Nothing is ever string-concatenated into the JSON, so a hostile name round-trips
as inert data and cannot break out of its field.
"""

from __future__ import annotations

import json
from pathlib import Path

from utils.findings import Finding, ReportContext, ReportSummary
from utils.reporters.base import Reporter, atomic_write_text

_SARIF_VERSION = "2.1.0"
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOL_NAME = "bhqc"
# AD findings are not anchored to a file:line; one synthetic artifact stands in
# for the whole graph so every result still carries a valid physicalLocation.
_ARTIFACT_URI = "bhqc://active-directory"
_FINGERPRINT_KEY = "bhqcFingerprint/v1"


_SARIF_LEVELS: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _level_for(severity: str) -> str:
    """Map a finding severity onto a SARIF result level.

    critical/high -> ``error``, medium -> ``warning``, low/info -> ``note``.
    An unknown severity degrades to ``note`` (the least-alarming level) rather
    than raising mid-report.
    """
    return _SARIF_LEVELS.get(severity, "note")


def _principal(f: Finding) -> str:
    """The AD principal a finding is about, for the logicalLocation name.

    Prefers the ``source`` object, falls back to ``target`` and finally to the
    query name so ``fullyQualifiedName`` is never empty.
    """
    return f.source or f.target or f.query


def _message_text(f: Finding) -> str:
    """One-line result message drawn from the finding's title and detail."""
    if f.detail:
        return f"{f.title}: {f.detail}"
    return f.title


class SarifReporter(Reporter):
    """Serialise the findings as a single SARIF 2.1.0 log (``report.sarif``).

    One ``run`` with ``tool.driver.name = 'bhqc'``; ``rules`` derived from the
    distinct query names in first-seen order; one ``result`` per finding
    carrying its severity level, message, ``bhqcFingerprint/v1`` partial
    fingerprint and a synthetic location.
    """

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        rules, rule_index = self._rules(report.findings)
        results = [self._result(f, rule_index) for f in report.findings]

        driver: dict[str, object] = {"name": _TOOL_NAME}
        version = report.meta.tool_version if report.meta else ""
        if version:
            driver["version"] = version
        driver["rules"] = rules

        log = {
            "$schema": _SARIF_SCHEMA,
            "version": _SARIF_VERSION,
            "runs": [{"tool": {"driver": driver}, "results": results}],
        }

        target = ctx.out_dir / f"{ctx.basename or 'report'}.sarif"
        atomic_write_text(target, json.dumps(log, indent=2) + "\n")
        return [target]

    @staticmethod
    def _rules(findings: tuple[Finding, ...]) -> tuple[list[dict[str, object]], dict[str, int]]:
        """Distinct query names as SARIF reportingDescriptors, first-seen order."""
        rules: list[dict[str, object]] = []
        index: dict[str, int] = {}
        for f in findings:
            if f.query not in index:
                index[f.query] = len(rules)
                rules.append({"id": f.query, "shortDescription": {"text": f.query}})
        return rules, index

    @staticmethod
    def _result(f: Finding, rule_index: dict[str, int]) -> dict[str, object]:
        """One SARIF result for one finding."""
        return {
            "ruleId": f.query,
            "ruleIndex": rule_index[f.query],
            "level": _level_for(f.severity),
            "message": {"text": _message_text(f)},
            "partialFingerprints": {_FINGERPRINT_KEY: f.fingerprint},
            "locations": [
                {
                    "physicalLocation": {"artifactLocation": {"uri": _ARTIFACT_URI}},
                    "logicalLocations": [{"fullyQualifiedName": _principal(f)}],
                }
            ],
        }
