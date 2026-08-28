# The Bar

The single most important part of a Gauntlet Loop. A bar is **not** a rubric.
A rubric asks an agent to grade itself against words it wrote. A bar makes it
compare against something that already exists and is undeniably good.

Every bar below is **Named**, **Fetchable** (the critic can literally run or open
it) and **Comparable** (both artifacts can sit side by side and a judge can pick
one). A critic that cannot fetch its reference hallucinates the comparison and
approves everything — that is the number one failure mode of this pattern.

---

## Tier 1 — Mechanical gate (binary, non-negotiable)

Not a judgement call. The critic runs these and reads the exit code. A workstream
cannot pass while any of them are red.

| Gate | Command | Pass condition |
| --- | --- | --- |
| Lint | `uv run ruff check .` | exit 0 |
| Format | `uv run ruff format --check .` | exit 0 |
| Types | `uv run mypy .` | exit 0 |
| Tests | `uv run pytest` | exit 0, zero skips added |
| Coverage | `uv run pytest --cov --cov-fail-under=<target>` | exit 0 |
| Everything | `make check` | exit 0 |

**Baseline is RED.** See [memory/baseline.md](memory/baseline.md). Wave 0 exists
solely to make this gate green and enforced, because a gate that never passes
cannot judge anything.

### Coverage ratchet

Coverage is a ratchet, never a negotiation. `--cov-fail-under` starts at the
verified baseline and only ever increases. A workstream may not lower it, and may
not add `# pragma: no cover` to code it did not write.

| Wave | Floor |
| --- | --- |
| Baseline (verified) | 65% |
| After Wave 0 | 65% (enforced in config for the first time) |
| After Wave 1 | 75% |
| After Wave 2 | 82% |
| After Wave 3 | 88% |

Per-module target for any module a workstream touches: **≥ 90%**.

---

## Tier 2 — Blind differential comparison (judgement)

The critic receives two implementations of the same concern with **labels
stripped** — ours and the reference — and must *pick one*. A pick, not a score
out of ten: scores drift upward every round, picks do not. If ours loses, the
critic names the single biggest gap and sends it back.

| Concern | Named reference | Why this bar |
| --- | --- | --- |
| Neo4j/py2neo session, retry, timeout, credential handling | `bloodhound-python` (`dirkjanm/BloodHound.py`) connection layer | Same protocol, same threat model, battle-tested against real DCs |
| CLI ergonomics, secret handling, exit codes | `trufflesecurity/trufflehog` CLI + `impacket` example scripts | The de-facto standard for security CLIs that must never leak a credential |
| Report writing (atomicity, escaping, path safety) | `PyCQA/bandit` formatters and `aquasecurity/trivy` reporters | Multi-format reporters with a documented injection threat model |
| Test design + fixtures | `PyCQA/bandit` and `psf/black` test suites | Strong, readable, deterministic pytest suites in comparable Python tools |
| Timestamp/duration handling | CPython `datetime` docs + `arrow` test suite | Exhaustively covers the boundary cases we currently do not |

The critic must fetch the reference before judging. If it cannot, it reports
`BLOCKED: reference unfetchable` — it must never invent the comparison.

---

## Tier 3 — Adversarial review (Agent 1)

Every diff faces a harsh reviewer with **fresh context** that never sees the
builder's reasoning. It hunts unhandled exceptions and edge cases, security
vulnerabilities, and missing tests, with exact line references. Its verdict is
binary: `PASS` or `CHANGES REQUIRED`.

`CHANGES REQUIRED` on any **Critical** or **High** finding blocks the merge.

### Threat model for this repo

This tool ingests attacker-controlled Active Directory data. Object names,
descriptions and SPNs are **untrusted input** written by whoever controls the
directory. Treat every field that reaches a report as hostile:

- CSV formula injection (`=`, `+`, `-`, `@`, tab, CR) reaching Excel
- HTML/JS injection reaching the HTML report
- Markdown table breakout via pipes and newlines
- ANSI escape injection reaching a terminal
- Path traversal via domain names or query titles reaching a filename
- Neo4j credentials leaking into logs, reports, tracebacks, or `argv`
- Cypher injection via any user-supplied filter
- Resource exhaustion from unbounded result sets on large domains

Existing defences are real and must be **regression-tested, not re-implemented**.

---

## Stopping condition

The loop exits when the work **wins**, or when the human stops the run. Never
after a fixed number of rounds.

Guardrails, because nothing in this pattern stops on its own:

- **Budget ceiling:** max 5 builder/critic rounds per workstream.
- **No-progress detection:** two consecutive rounds with no new gate movement and
  no accepted critic finding ends the workstream and escalates to the human.
- **Honest failure:** a workstream that cannot clear the bar reports
  `BLOCKED` with the specific unresolved gap. It never lowers the bar to pass.
