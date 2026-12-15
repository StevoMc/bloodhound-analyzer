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

from pathlib import Path

from utils.findings import (
    BASELINE_ESCALATED,
    BASELINE_NEW,
    FINGERPRINT_SCHEME,
    Finding,
    QueryError,
    ReportContext,
    ReportSummary,
    scope_prose,
    type_id_of,
)
from utils.reporters.base import Reporter, atomic_write_text, dumps_strict

_SARIF_VERSION = "2.1.0"
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOL_NAME = "bhqc"
# AD findings are not anchored to a file:line; one synthetic artifact stands in
# for the whole graph so every result still carries a valid physicalLocation.
_ARTIFACT_URI = "bhqc://active-directory"
# The partialFingerprints key has always been the scheme name; the constant now
# lives beside the algorithm it names so the baseline loader, ``meta`` and this
# key cannot drift apart.
_FINGERPRINT_KEY = FINGERPRINT_SCHEME

# bhqc's three baseline states onto SARIF's own vocabulary. ``escalated`` maps
# to ``updated``: the result is the same one SARIF saw last run — the
# fingerprint is unchanged — but something about it is not.
_BASELINE_STATES: dict[str, str] = {
    BASELINE_NEW: "new",
    BASELINE_ESCALATED: "updated",
    "unchanged": "unchanged",
}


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

    One ``run`` with ``tool.driver.name = 'bhqc'``; one ``rules`` entry per
    REGISTERED query (see :meth:`_rules`); one ``result`` per finding
    carrying its severity level, message, ``bhqcFingerprint/v3`` partial
    fingerprint and a synthetic location; and one ``invocation`` carrying the
    run's own status — both halves of it, execution AND domain scope — so
    neither a partial scan nor an empty-scope one can be read as a clean one.
    """

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        rules, rule_index = self._rules(report)
        results = [self._result(f, rule_index, report) for f in report.findings]

        driver: dict[str, object] = {"name": _TOOL_NAME}
        version = report.meta.tool_version if report.meta else ""
        if version:
            driver["version"] = version
        driver["rules"] = rules

        run: dict[str, object] = {
            "tool": {"driver": driver},
            "invocations": [self._invocation(report)],
            "results": results,
            # Unconditional: ``_run_properties`` always carries ``bhqcRunStatus``
            # now, so there is no longer an "empty bag" case to guard against.
            "properties": self._run_properties(report),
        }

        log = {
            "$schema": _SARIF_SCHEMA,
            "version": _SARIF_VERSION,
            "runs": [run],
        }

        target = ctx.out_dir / f"{ctx.basename or 'report'}.sarif"
        atomic_write_text(target, dumps_strict(log, indent=2) + "\n")
        return [target]

    @staticmethod
    def _invocation(report: ReportSummary) -> dict[str, object]:
        """SARIF's own record of whether the run succeeded.

        Without it a SARIF consumer cannot tell a complete scan from one whose
        queries failed: the results list is simply shorter, and a shorter list
        of alerts reads as an improvement. Every other format has said so since
        the exit-3 contract existed; this is the one boundary a code-scanning
        dashboard actually reads, and it said nothing at all.

        ``executionSuccessful`` is SARIF's required field for exactly this, and
        it is bound to ``report.complete and report.scope_matched`` — the same
        conjunction ``main._exit_code_for`` turns into exit 3 — so the dashboard
        and the pipeline cannot disagree. Each recorded error becomes a
        ``toolExecutionNotifications`` entry so the *reason* is readable too.

        The scope half is the newer one, and it is why ``complete`` alone was
        not enough. A mistyped ``--domain`` runs every query and every query
        SUCCEEDS; it simply runs against an empty slice of the graph. So
        ``complete`` stayed True, ``errors`` stayed empty, and ``report.sarif``
        came out BYTE-IDENTICAL to a genuinely clean domain — measured, not
        assumed. That is the worst reading of this file there is: GitHub code
        scanning closes previously-open alerts off an empty ``results`` array
        only when ``executionSuccessful`` is true, so a typo did not merely
        report "no findings", it resolved the estate's entire alert list.

        No ``exitCode``: this reporter is handed a ``ReportSummary``, and the
        process's actual exit code additionally depends on ``--fail-on``, which
        lives in ``main``. Emitting a guess here would put a second, wrong
        number next to the one field a consumer trusts.
        """
        invocation: dict[str, object] = {
            "executionSuccessful": report.complete and report.scope_matched
        }
        notifications = [SarifReporter._notification(e) for e in report.errors]
        if notifications:
            invocation["toolExecutionNotifications"] = notifications
        scope = SarifReporter._scope_notification(report)
        if scope is not None:
            invocation["toolConfigurationNotifications"] = [scope]
        return invocation

    @staticmethod
    def _scope_notification(report: ReportSummary) -> dict[str, object] | None:
        """Why the scope, not the execution, makes this run unreadable as clean.

        ``toolConfigurationNotifications`` rather than the execution array
        (SARIF 2.1.0 §3.20.22): nothing broke while running — every query
        delivered its rows — the run was *configured* to look at a slice this
        database does not hold. Filing it under execution failures would claim
        an outage that did not happen, and a consumer separating the two arrays
        would be told the wrong story about which half of the run to retry.

        The wording is :func:`utils.findings.scope_prose`, the same table the
        HTML banner, the Markdown callout, the terminal block, the PDF box and
        ``summary.csv``'s ``run_scope`` row all read. That is deliberate: this
        is the sixth format to state the fact and the fifth to reuse the
        sentence, so "NO MATCH" cannot come to mean one thing here and another
        there. It also keys on the state BY NAME, so ``unverified`` ("the probe
        could not run") and ``unknown`` ("the probe ran; no such domain") stay
        two answers rather than collapsing into one not-matched bucket.

        ``None`` — no entry at all — only for a run that really was in scope,
        via the same ``scope_matched`` the exit code uses; the positive claim is
        carried by ``executionSuccessful: true``, which is always present.
        """
        if report.scope_matched:
            return None
        meta = report.meta
        # ``scope_matched`` is True whenever ``meta`` is None, so this is
        # reachable only with metadata; the fallback keeps the annotation honest
        # rather than asserting.
        domain = meta.domain_filter if meta is not None else ""
        headline, detail = scope_prose(report.scope_state, domain)
        return {
            # ``error``, on the same reasoning as a failed query: this IS the
            # reason the totals are not an answer, and a warning could be
            # filtered away by the consumer that most needs to see it.
            "level": "error",
            "message": {"text": f"Domain scope: {headline}. {detail}"},
            "properties": {
                "scope_state": report.scope_state,
                "domain_filter": domain,
            },
        }

    @staticmethod
    def _notification(error: QueryError) -> dict[str, object]:
        """One run-level failure, as a SARIF notification.

        ``level: "error"`` for all of them: every entry in ``report.errors`` is
        a reason the totals are not an answer, and downgrading any of them to a
        warning would let a consumer filter away the incompleteness itself.
        """
        return {
            "level": "error",
            "message": {"text": f"{error.query}: {error.message}"},
            "properties": {"query": error.query, "kind": error.kind},
        }

    @staticmethod
    def _run_properties(report: ReportSummary) -> dict[str, object]:
        """Run-level delta and suppression record, in SARIF's own property bag.

        The per-result ``baselineState``/``suppressions`` fields say what
        happened to each finding; neither can state that a suppression file
        matched *nothing*, or that ``fixed`` was withheld, or that the baseline
        was not comparable. Without this block a stale suppress file and no
        suppress file at all read identically to a SARIF consumer, and the
        other five formats already refuse that ambiguity.

        ``bhqcRunStatus`` is the numbers behind ``executionSuccessful``, and
        unlike the two blocks below it is emitted unconditionally — an absent
        status block reads exactly like a complete run, which is the same
        reasoning ``ReportSummary.as_dict`` gives for never dropping it from
        ``report.json``. It does not *carry* the verdict (a property bag no
        consumer reads could not), it explains one: how many queries were
        attempted, how many delivered, and which of the two independent facts —
        execution or scope — spent the green.
        """
        properties: dict[str, object] = {
            "bhqcRunStatus": {
                **report.run_status(),
                # The scope pair travels beside the execution counts rather than
                # inside ``run_status()``: they are orthogonal, and every query
                # succeeding says nothing about whether ``--domain`` selected
                # anything. Collapsing them would re-create the ambiguity.
                "scope_state": report.scope_state,
                "scope_matched": report.scope_matched,
            }
        }
        if report.delta is not None:
            properties["bhqcBaselineDelta"] = {
                **report.delta.counts(),
                "baseline_total": report.delta.baseline_total,
                "fixed_withheld": report.delta.fixed_withheld,
                "warnings": list(report.delta.warnings),
            }
        if report.suppressed:
            properties["bhqcSuppressed"] = report.suppression_counts()
        return properties

    @staticmethod
    def _rules(report: ReportSummary) -> tuple[list[dict[str, object]], dict[str, int]]:
        """One reportingDescriptor per REGISTERED query, in registration order.

        Not per query that produced a finding, which is what this emitted
        before: the rules array then shrank as the estate got cleaner, and on a
        clean run it was empty. A code-scanning dashboard reads ``rules`` as
        "the checks this tool has", so it could not tell *this check ran and
        found nothing* from *this check does not exist* — the false-clean shape
        the exit-3 contract exists to refuse, wearing a different costume.

        Read from the registry rather than a literal list or count: the
        registry moves every wave, and ``--plugins`` adds to it at runtime, so
        a hard-coded set would describe a different tool than the one that ran.

        ``properties.attempted`` is the other half of the honesty. A rule with
        no results means "clean" only if the query actually ran; one excluded
        by ``--only``/``--skip``, or a heavy query without ``--heavy``, was
        never looked at, and a bare empty rule would read as a clean check.

        It is read from ``meta.attempted`` — the run's own record of what it
        reached — and not from ``report.queries`` alone, which is a *counts*
        table that ``core._iter_query_counts`` deliberately omits ``stats``
        from. On every real run ``stats`` therefore reported ``attempted:
        False`` while having just run, which is the same false-clean shape one
        row up.

        ``properties.failed`` is the third: a query that ran and *failed* also
        has no results, and ``attempted: True`` alone reads identically to
        "ran and found nothing". Only ``executionSuccessful`` and the
        notifications carried that, both run-level, so a dashboard filtering per
        rule could not see it.

        A finding whose query is in no registry — a library caller's hand-built
        summary — still gets a rule appended, because ``ruleIndex`` has to
        resolve for every result.
        """
        rules: list[dict[str, object]] = []
        index: dict[str, int] = {}
        failed = {error.query for error in report.errors}
        # Three records of one fact, unioned rather than ranked: ``meta`` is the
        # run's own attempt list, the counts table covers a library caller that
        # has no ``meta``, and a recorded failure IS an attempt — ``core``
        # appends to ``attempted`` for exactly that reason, and a summary built
        # by hand can carry the error without the row.
        attempted = {row.query for row in report.queries} | failed
        if report.meta is not None:
            attempted |= set(report.meta.attempted)

        def add(name: str, *, title: str, registered: bool) -> None:
            if name in index:
                return
            index[name] = len(rules)
            rules.append(
                {
                    "id": name,
                    "shortDescription": {"text": title},
                    "properties": {
                        "attempted": name in attempted,
                        "failed": name in failed,
                        "registered": registered,
                    },
                }
            )

        # Imported HERE, not at module scope. ``queries._registry`` pulls in the
        # whole ``queries`` package, whose modules import ``utils.formatting`` —
        # so an eager import made ``utils.reporters`` unimportable from
        # ``utils.formatting``, which is where R-C's terminal scrubber has to
        # reuse ``base.strip_ansi`` from. Nothing else in ``utils.reporters``
        # reaches into ``queries`` at all.
        from queries._registry import all_queries

        for name, cls in all_queries().items():
            # ``title`` is a class attribute of this repository's own code (or a
            # plugin's), never an AD-derived value.
            add(name, title=str(getattr(cls, "title", "") or name), registered=True)
        for f in report.findings:
            # The finding's TYPE, not the query that ran: ``_result`` below
            # emits the same value as ``ruleId`` and indexes into this list
            # with it, so a type id with no registered query of that name has
            # to get its own unregistered rule or the index would not resolve.
            type_id = type_id_of(f)
            add(type_id, title=type_id, registered=False)
        return rules, index

    @staticmethod
    def _result(f: Finding, rule_index: dict[str, int], report: ReportSummary) -> dict[str, object]:
        """One SARIF result for one finding.

        A ``fixed`` baseline entry gets no result at all: it is not in this run,
        so it has no severity, no principal and no location to carry, and
        SARIF's ``absent`` state is for a result the tool *did* produce.
        """
        type_id = type_id_of(f)
        result: dict[str, object] = {
            "ruleId": type_id,
            "ruleIndex": rule_index[type_id],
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
        # ``README.md`` has claimed since the severity_basis wave that the slug
        # "appears in report.json / report.html / the SARIF properties". It did
        # not: SARIF emitted no per-result property bag at all, so a consumer
        # comparing two domains saw the same detection at two tiers with no
        # recorded reason — the exact false-arbitrariness the slug exists to
        # close. The whole point of the vocabulary is that it is closed,
        # low-cardinality and carries no AD-derived value, so it is safe here.
        basis = (f.extra or {}).get("severity_basis")
        properties: dict[str, object] = {}
        if isinstance(basis, str) and basis:
            properties["severity_basis"] = basis
        # Exploit commands ride along when bhqc rendered them: they are
        # bhqc's own allow-listed strings, not a graph-derived free value,
        # so the closed-vocabulary point above does not apply to them — and
        # a SARIF consumer is still a consumer a customer validates from.
        from queries.exploit_commands import EXPLOIT_COMMANDS_KEY

        commands = (f.extra or {}).get(EXPLOIT_COMMANDS_KEY)
        if isinstance(commands, list) and commands and all(isinstance(c, str) for c in commands):
            properties[EXPLOIT_COMMANDS_KEY] = list(commands)
        if properties:
            result["properties"] = properties
        state = _BASELINE_STATES.get(report.baseline_state(f))
        if state is not None:
            result["baselineState"] = state
        if report.is_suppressed(f):
            # "external": the decision came from a file the operator maintains,
            # not from anything in the graph. A SARIF consumer greys the result
            # out instead of dropping it, which is exactly bhqc's own rule —
            # suppression narrows the gate, never the evidence.
            result["suppressions"] = [{"kind": "external"}]
        return result
