# Writing a `bhqc` plugin

**A plugin runs as you.** It is Python that `bhqc` imports into its own process,
with your privileges and your file-system access, and the Cypher it registers is
sent to your Neo4j database under your credentials. Nothing in `bhqc` sandboxes
it, and the statement lint described below is a cost guard, not a jail — a module
that wants to misbehave has a whole interpreter. **Load only plugins you trust,
exactly as you would a `pytest` plugin or a `git` hook.**

That is why plugin loading is opt-in and never implied. Without `--plugins`,
`bhqc` imports nothing out of tree and does not even *enumerate* the
`bhqc.queries` entry-point group, so a distribution that happens to be installed
on the machine cannot join a run.

The one control that does not depend on the plugin cooperating is not in this
process at all: every Bolt session `bhqc` opens is `READ_ACCESS`, and a start-up
probe proves the *server* enforces it by attempting a write inside a read
transaction and requiring the refusal. A plugin's `CREATE`/`SET`/`DELETE` is
rejected by Neo4j whatever the plugin's code says. See `utils/neo4j.py`.

## Loading

```bash
# Entry points only: every installed distribution that declares bhqc.queries
bhqc --plugins -p "$PW"

# Plus a directory of loose .py files. Repeatable.
bhqc --plugins --plugin-dir ./detections --plugin-dir ~/eng/bhqc-extra -p "$PW"

# Confirm what registered, offline and without a database
bhqc --plugins --plugin-dir ./detections --list-queries
```

`--plugin-dir` without `--plugins` is a **parser error**, not a silent no-op: a
flag that looks like it loaded something and did not is the failure mode this
tool refuses everywhere (it is the same reason `--fail-on-new` requires
`--baseline`).

Load order is built-ins first, then entry points (sorted by entry-point name),
then each `--plugin-dir` in the order given, files sorted within a directory.

**That is the load order, not the run order, and the difference matters.**
`core._plan` runs every `critical` detection first and the rest after
(`list(critical_queries()) + [...]`), so:

- a plugin registered **without** `critical=True` runs last — measured, index
  29 of 30;
- a plugin registered **with** `critical=True` — the shape of the example
  below — lands at the end of the critical block instead: measured, index 16 of
  31, **ahead of all 14 non-critical shipped detections**. Its findings also
  default to the `critical` tier, which is what `--fail-on critical` gates on.

The one ordering guarantee is the front of the plan: shipped critical
detections are registered before any plugin and keep their relative order, so a
plugin can never get ahead of one. Nothing here is a security control — a
plugin is code you chose to run with your privileges, and ordering is a
scheduling fact, not a boundary.

### What is loaded from a directory

Every `*.py` whose name does **not** start with `_`. A leading underscore marks
a helper module (and covers `__init__.py`), because of the next rule.

### Known limitation: `--only` / `--skip` cannot name a plugin query

`--only` and `--skip` are validated against the registry by the **argument
parser**, and plugins are imported after `parse_args` has returned — so a plugin
name is not registered yet when the selection is checked:

```text
bhqc: error: argument --only: unknown query: my_plugin_query (see --list-queries)
```

Exit 2, nothing runs, no report written. It is documented rather than fixed
because the failure is loud: parse-time validation is what makes `--only typo` a
refusal instead of a silently empty plan, and that ordering is worth more than
the convenience. Run the plugin unfiltered, or narrow with `--skip` over the
shipped names you do not want.

## Every half-right load is a refusal

Each of these aborts the run with a message naming the source. None of them
degrades to "loaded fewer detections and carried on", because a half-loaded
plugin set is a silently different scan: the operator asked for detections that
are not there, and would read the resulting report as an answer.

| Situation | Why it is fatal |
| --- | --- |
| `--plugin-dir` names something that is not a directory | "Loaded nothing" is not an answer to "load these" |
| a module raises while importing | A detection that could not load did not run |
| a module registers **zero** queries | "0 loaded" reads as "ran fine" to whoever forgot the decorator; name it `_helper.py` if that is what it is |
| a name is already registered | Two registrations under one name mean one detection silently stops running |
| a module **un**-registers something | Popping an entry out of the registry before registering cleanly is the same outcome the duplicate-name check refuses, by a route it cannot see: measured, four popped entries produced `complete=true`, `errors=[]`, exit 0 with three CRITICAL detections missing |
| a registered class cannot be instantiated | `@register_query` checks the base class, which a subclass that never implements `execute()` passes — so the name registers, `--list-queries` shows it, and the run reports a failed query where a detection should have been |
| two plugin files share a module name | Both take one `sys.modules` key, so provenance would stop matching what ran |

## Provenance

Every run that loaded a plugin says so twice:

```text
[!] 2 out-of-tree queries loaded:
    shadow_creds <- /home/you/detections/shadow.py
    esc1_raw <- entry point 'esc1' (bhqc_adcs.detections)
```

and in `meta.plugins` of every report:

```json
"plugins": [
  "shadow_creds <- /home/you/detections/shadow.py",
  "esc1_raw <- entry point 'esc1' (bhqc_adcs.detections)"
]
```

A report produced by code this repository never reviewed has to name that code;
otherwise a reader who only ever sees `report.json` cannot tell a plugin's
finding from a shipped detection's.

A `.bhqc.toml` **cannot** set `plugins` or `plugin_dir`. A committed config file
that could switch plugin loading on would be arbitrary code execution authored
by anyone who can edit the repository, so both stay command-line only.

## Writing one

A plugin module is an ordinary query module: subclass `BaseQuery`, set a class
`title`, implement `execute()`, and register it.

```python
# detections/shadow.py
from queries._registry import register_query
from queries.base import BaseQuery


@register_query("shadow_creds", critical=True)
class ShadowCredentialsQuery(BaseQuery):
    title = "Shadow credentials (AddKeyCredentialLink)"

    def execute(self) -> None:
        query = f"""
        MATCH (s{self.domain_filter:s})-[:AddKeyCredentialLink]->(t:User{self.domain_filter:t})
        RETURN s.name, t.name, t.objectid
        ORDER BY s.name
        """
        self.process_rows(self.run_query(query), self._render, min_columns=3)

    def _render(self, row) -> None:
        self.record(
            severity="critical",
            title="Shadow credentials",
            source=row[0],
            target=row[1],
            extra={"objectid": row[2]},
        )
```

Rules that are not optional, because the tool's guarantees rest on them:

- **Iterate with `self.process_rows`**, never a bare `for` over the driver
  result and never the bare `utils.row_processor.process_rows` function. A
  malformed row must not abort a run, and the bare function is only half of
  that: `BaseQuery.process_rows` is the wrapper that keeps `rows_seen` /
  `rows_shown` / `rows_failed`, applies the `--limit` display cap, and — the
  load-bearing part — turns *every row failed to render* into a recorded `rows`
  failure. That failure is what makes the run incomplete and the process exit 3.
  Call the bare function and a query whose every row blew up finishes
  `errors=[]`, `complete=true`, **exit 0**: the silent false clean. All 41
  shipped call sites use `self.process_rows`; the bare function is called from
  exactly one place in this tree, inside that wrapper.
- **Give it the `min_columns` your `RETURN` actually projects.** It *skips*
  every shorter row, so a `min_columns` that outgrows the projection yields
  `findings=0, complete=true, exit 0` — the same silent false clean.
- **Never interpolate an AD-derived value into Cypher.** `self.domain_filter`
  is a validated constant selector; the operator's value travels as the
  `$domain` Bolt parameter and, when the domain resolved to a `:Domain` node's
  SID, the selector grows a second arm reading `$domain_sid_prefix`. Both are
  bound for you — your statement changes shape, never its interpolations.
  Anything else you need should be a module-level constant or a parameter. The
  structural sweep that enforces this for shipped queries (`test_d9_...`) walks
  `queries/*.py` and **cannot see your file**.
- **Render the selector for the node it filters: `{self.domain_filter:<alias>}`.**
  It is a node-pattern `WHERE`, so it has to name a node, and the alias rides in
  the *format spec*. The alias must be a Cypher identifier — letters, digits and
  `_`, not starting with a digit — and not one of Cypher's own literals (`null`,
  `true`, `false`, in any case), which are identifier-shaped and are not
  variables. Both are checked when the fragment renders, for your file as much
  as for a shipped one. **Never build the spec from a value you read out of the
  graph.** Unchecked, a plugin that did exactly that turned a `-d GHOST.CORP`
  run into 99 findings spanning GHOST.CORP, PHANTOM.CORP and WRAITH.CORP, with
  `errors: []` and exit 0 — the filter was gone and nothing said so. `null` is
  the quiet one: `WHERE (NULL.domain = $domain)` is legal Cypher evaluating to
  null, so the pattern matches nothing and the query returns no rows at all.
- **Carry a stable identity.** Put the principal's SID in `extra["objectid"]`
  so `Finding.fingerprint` keys on something an attacker cannot rename. If one
  `(source, target)` pair can yield several findings, give each a distinct
  `title` or an `extra["relation"]` so two of them cannot collapse into one.
- **Key on SIDs and BloodHound tags, never a display name.** A DC's UI language
  renames the built-in groups; `Domänen-Admins` is still RID 512.

### Migrating a plugin written before the alias

Earlier versions of this page wrote `(s{self.domain_filter})`, with no alias.
That spelling is still what an unscoped run always did — the fragment is empty,
the statement is byte-identical — so a plugin that never sees `-d` keeps
working unchanged. **Under `-d` it now raises**, the query is recorded as
failed, the run is incomplete and the process exits 3. That is a breaking
change and a deliberate one: an aliasless node-pattern `WHERE` names no node,
and the alternative to failing loudly is quietly running the query with no
domain filter at all. Add the alias to every occurrence:

```diff
- MATCH (s{self.domain_filter})-[:AddKeyCredentialLink]->(t:User{self.domain_filter})
+ MATCH (s{self.domain_filter:s})-[:AddKeyCredentialLink]->(t:User{self.domain_filter:t})
```

### Migrating a plugin that overrides `__init__`

Most plugins don't, and those need no change at all: the shape at the top of
this page inherits `BaseQuery.__init__` and keeps working through every keyword
this tool adds. If yours **does** override it, take `**kwargs` and forward them,
because `bhqc` constructs every registered query with a keyword set that grows:
`domain_sid_prefix` is the newest, added when `--domain` resolves to a `:Domain`
node's SID.

```diff
- def __init__(self, connection, domain_filter="", debug=False, limit=None, sink=None,
-              *, query_name=None, severity="info"):
-     super().__init__(connection, domain_filter, debug, limit, sink,
-                      query_name=query_name, severity=severity)
+ def __init__(self, connection, domain_filter="", debug=False, limit=None, sink=None, **kwargs):
+     super().__init__(connection, domain_filter, debug, limit, sink, **kwargs)
```

The five positional slots — `connection, domain_filter, debug, limit, sink` —
are fixed, and nothing is ever inserted before or between them; forwarding them
positionally stays correct. Everything after is keyword-only for exactly this
reason.

A plugin whose `__init__` raises is **not fatal to the run** — whatever it
raises, not only the `TypeError` of a keyword it cannot take: the query is
recorded as failed with the exception as its message, every other query still
runs and reports, and the process exits 3. You lose that one detection and you
are told which one and why, in every report format. `bhqc` proves the keywords
it shares with every query before the loop, so a rejection inside the loop is
unambiguously yours. The exception is a `BaseException` — `KeyboardInterrupt`
or `SystemExit` — which still ends the run, because Ctrl-C must work. A
`SystemExit` ends the run **where your code raised it, and nothing `bhqc` would
have printed after that point is printed**. What is already on the streams stays
there. Measured: `SystemExit(0)` from a plugin `__init__` exits **0** and writes
**zero report files** — `--output-dir` is created and left empty — while stdout
already carries the start-up banner, the finding-legend line and the two-line
provenance block naming your file (681 bytes on the measured run; the size
follows your path), and stderr carries the two connection `INFO` records (231
bytes). `SystemExit(7)` exits **7** on the same terms. No summary, no report, no
error line: that is the trust model at the top of this page, not a containment
this section withholds.

**A `SystemExit` *message* is printed, verbatim and unredacted.**
`SystemExit("...")` raised from `execute()` exits **1**, writes **zero report
files**, and puts its argument on stderr in cleartext. Nothing in `bhqc` renders
it: `core._run_one` catches `Exception`, not `BaseException`, and `main` re-raises
`SystemExit` untouched so your exit code reaches the shell — the print is CPython's
own interpreter shutdown, below every seam this tool owns. `redact()`,
`describe_exception` and `RedactingFormatter` are all off that path. Measured with a
synthetic secret registered through `utils.redaction.register_secret`: `redact()`
masked it, and the `SystemExit` message beside it did not. **Do not put a
credential, a token or a connection string in a `SystemExit` argument** — raise an
ordinary exception instead, which `core` records as that query's failure and
renders through the redacting path. This is documented rather than fixed:
intercepting it means `bhqc` swallowing your message and re-raising a bare code,
and a plugin runs as you.

**Your logger is not redacted; `bhqc`'s and the driver's are.** `bhqc` installs
`utils.redaction.RedactingFilter` at import on every logger that can emit a
record carrying a credential — its own six, plus the `neo4j*` tree — so a
registered secret is masked before the record reaches *any* handler, including
one a library caller installed. A plugin logger cannot be on that list: the
loader imports arbitrary Python that may log under any name, so there is nothing
to enumerate. Measured with a synthetic secret registered through
`utils.redaction.register_secret`, a plugin logging under
`some_plugin.deep.child` leaked it in **all four** fields — the message, a
`%`-argument, the traceback and `stack_info`.

Attach the filter to **the logger you actually log through**:

```python
import logging
from utils.redaction import RedactingFilter

logger = logging.getLogger(__name__)
logger.addFilter(RedactingFilter())
```

The emitting logger, specifically. A filter on a *parent* of it does nothing,
and neither does calling `install_redacting_filter()`: `Logger.handle` applies a
logger's filters only to records logged through that logger, so a propagated
record reaches an ancestor's **handlers** without ever passing its **filters**.
Both spellings were measured leaving all four occurrences in cleartext.

## The runtime statement lint

Two Cypher constructs are refused at the `BaseQuery` boundary, on the final
statement text, for built-ins and plugins alike:

- **`allShortestPaths(...)`.** Measured on the reference forest, five call sites
  cost 25.9 s of a 26.06 s run: the call enumerates the full node-pair cartesian
  (1,855,920 pairs, ~5.55M db_hits per statement) before it searches. Rewritten
  to a bounded typed var-length path, the same run returned byte-identical
  findings in 0.158 s. Singular `shortestPath` is **not** refused.
- **An untyped variable-length walk** — `-[*1..3]->`, `-[r*]->`. It expands over
  every relationship type in the graph. A **typed** walk is fine, bounded or
  not: `[:MemberOf*1..3]`, `[:Contains*1..5]` and `[:MemberOf*1..]` all pass,
  and every var-length pattern this tool ships is one of those.

A refused statement is **never sent**. It is recorded as a `lint` failure, which
makes the run incomplete and the process **exit 3** — the statement did not run,
so the run did not look, and blindness outranks every `--fail-on` value. Run
with `--debug` to see the statement that was refused; the failure message
deliberately does not quote it, because a plugin's Cypher may contain AD text
and that message reaches a terminal.

## Distributing one as a package

```toml
# pyproject.toml of your own distribution
[project.entry-points."bhqc.queries"]
adcs_esc1 = "bhqc_adcs.detections"
```

Point the entry point at the **module**; importing it is what runs your
`@register_query` decorators. `bhqc` does not call anything, so an entry point
naming a function registers nothing and is refused with a message saying so.
