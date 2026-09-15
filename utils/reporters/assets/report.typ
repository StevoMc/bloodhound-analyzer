#set document(date: none)      // load-bearing: timestamp= is a no-op without it
#set text(hyphenate: false)    // an English pattern must never break an identifier
#let DATA = json(bytes(sys.inputs.at("payload")))   // bytes() is MANDATORY

// ===========================================================================
// The client report: cover, executive page, Appendix A, reconciliation.
//
// DATA-INERT BY CONSTRUCTION. Report data is a parsed JSON *value* and is only
// ever SHOWN: a Typst string placed in markup prints its characters, it is
// never compiled as markup. There is no eval, no read, and no point anywhere
// below where payload text is interpolated into source. ``render`` exists to
// keep that single-channel.
//
// Every sentence in this file is document furniture written here, on purpose:
// ``payload.py`` selects WHICH verdict arm applies (logic, testable without a
// compiler) and this file owns the PROSE. Do not move prose into Python or
// arm selection into Typst.
// ===========================================================================

#let render(value) = if type(value) == str { value } else { repr(value) }

#let CLIENT = DATA.at("client", default: "")
#let DOC = DATA.at("doc", default: (:))
#let VERDICT = DATA.at("verdict", default: (:))
#let SCOPE = DATA.at("scope", default: (:))
#let COVERAGE = DATA.at("coverage", default: (:))
#let LEDGER = DATA.at("ledger", default: (:))
#let CAPS = DATA.at("caps", default: (:))
#let CAPS_REQUESTED = DATA.at("caps_requested", default: CAPS)
#let BLOCKS = DATA.at("blocks", default: ())
#let FINDINGS = DATA.at("findings", default: ())
#let RUN_DATE = DATA.at("run_date", default: "")
#let EVIDENCE = DATA.at("evidence_file", default: "")
#let CHECKS = DATA.at("checks_file", default: "")

#let int_of(value) = if type(value) == int { value } else { 0 }
#let str_of(key, bag) = render(bag.at(key, default: ""))
#let ledger_total(key) = int_of(LEDGER.at(key, default: 0))
#let tier_count(tier, key) = int_of(LEDGER.at(tier, default: (:)).at(key, default: 0))
#let coverage_count(key) = int_of(COVERAGE.at(key, default: 0))
#let verdict_count(key) = int_of(VERDICT.at(key, default: 0))

#let plural(n, one, many) = if int_of(n) == 1 { one } else { many }

// 1412 -> "1,412". A page can be photocopied or extracted alone, and a
// six-figure instance count without separators is not readable on its own.
#let num(value) = {
  let n = int_of(value)
  let digits = str(calc.abs(n))
  let groups = ()
  let i = digits.len()
  while i > 3 {
    groups.insert(0, digits.slice(i - 3, i))
    i -= 3
  }
  groups.insert(0, digits.slice(0, i))
  (if n < 0 { "-" } else { "" }) + groups.join(",")
}

// ---------------------------------------------------------------------------
// Severity presentation
// ---------------------------------------------------------------------------

#let TIERS = (
  (key: "critical", word: "Critical", weight: 5),
  (key: "high", word: "High", weight: 4),
  (key: "medium", word: "Medium", weight: 3),
  (key: "low", word: "Low", weight: 2),
  (key: "info", word: "Informational", weight: 1),
)

#let tier_word(key) = {
  let hit = TIERS.filter(t => t.key == key)
  if hit.len() == 0 { render(key) } else { hit.first().word }
}

// Greyscale, never colour. The document has to survive a monochrome printer
// and a photocopier, and a colour that means "bad" is a posture claim a meter
// must not make on its own.
// ``stack(dir: ltr)``, never a ``for`` loop in a box: measured, five ``rect``
// calls joined in a box body lay out as five BLOCKS, one per line, and one
// meter then makes its table row 92 pt tall (with an ``h()`` between them,
// a full page and the document doubles in length).
#let meter(weight) = box(
  baseline: 1pt,
  stack(
    dir: ltr,
    spacing: 1.2pt,
    ..range(5).map(i => rect(
      width: 2.6pt,
      height: 7pt,
      stroke: 0.3pt + luma(35%),
      fill: if i < weight { luma(20%) } else { white },
    )),
  ),
)

// ---------------------------------------------------------------------------
// Page furniture
// ---------------------------------------------------------------------------

#let CLASSIFICATION = str_of("classification", DOC)

// ``--pdf-paper``. Mapped through a whitelist rather than passed straight to
// ``page(paper: ...)``: ``doc`` is an open bag any library caller can fill,
// and an unrecognised paper name is a hard compile error -- a value that
// cannot execute but can still destroy the run. An unknown value falls back
// to the same A4 the flag defaults to, so the worst case is the behaviour
// this document had before the flag was honoured at all.
#let PAPER_NAMES = ("a4": "a4", "letter": "us-letter", "us-letter": "us-letter")
#let PAPER = PAPER_NAMES.at(str_of("paper", DOC), default: "a4")

#let band() = if CLASSIFICATION != "" {
  block(
    width: 100%,
    inset: 5pt,
    fill: luma(88%),
    align(center, smallcaps(strong(text(size: 9pt, CLASSIFICATION)))),
  )
}

#set page(
  paper: PAPER,
  margin: 2.2cm,
  header: context if here().page() > 1 {
    set text(size: 7.5pt, fill: luma(35%))
    grid(
      columns: (1fr, auto),
      align(left, CLIENT),
      align(right, if CLASSIFICATION != "" { smallcaps(CLASSIFICATION) }),
    )
    line(length: 100%, stroke: 0.4pt + luma(70%))
  },
  footer: context {
    set text(size: 7.5pt, fill: luma(35%))
    align(right, [Page #here().page()])
  },
)
#set text(font: "Libertinus Serif", size: 10pt)
#set par(leading: 0.62em, spacing: 0.9em)
#set heading(numbering: none)
#show heading.where(level: 1): it => block(below: 0.9em, text(size: 15pt, it.body))
#show heading.where(level: 2): it => block(above: 0.85em, below: 0.4em, text(size: 10.5pt, it.body))
#show raw: set text(font: "DejaVu Sans Mono", size: 8pt)

// ===========================================================================
// Cover
//
// Spec 5.6: client legal name verbatim, title, assessor, document status,
// classification band top and bottom. NO risk score, NO finding counts, NO
// severity colour -- a number on a cover gets quoted out of context and a
// grade on a cover is a marketing claim.
// ===========================================================================

#band()
#v(1fr)
#align(center)[
  #text(size: 24pt)[Active Directory Security Assessment]
  #v(10pt)
  #line(length: 45%, stroke: 0.6pt)
  #v(10pt)
  #text(size: 15pt)[#CLIENT]
]
#v(1fr)
#align(center)[
  #set text(size: 9.5pt, fill: luma(25%))
  #let status = str_of("doc_status", DOC)
  #if status != "" [#smallcaps(status) \ ]
  #let assessor = str_of("assessor", DOC)
  #if assessor != "" [Prepared by #assessor \ ]
  #if RUN_DATE != "" [Analysis run #RUN_DATE]
]
#band()

// ===========================================================================
// Executive summary -- spec 5.7, the honest-verdict rule.
//
// (a) classification banner, (b) title block, (c) the verdict sentence,
// (d) counts panel, (e) coverage panel, (f) scope, (g) the date, (h) the
// three fixed bullets. (i) the risk grade is NOT shown: this document has no
// grade anywhere, which is the only way a bare letter grade cannot leak onto
// this page.
// ===========================================================================

#pagebreak()

#let ARM = str_of("arm", VERDICT)
#let ZERO = ledger_total("total") == 0

// (c) The verdict sentence. One sentence, active voice, no tool vocabulary.
// A finding count never produces a headline on its own: the arm is chosen in
// payload.py from the EXECUTION RECORD, and only inside arm 3 does the
// finding set choose between a posture and the bounded negative.
#let worst_tier() = {
  let hit = TIERS.filter(t => tier_count(t.key, "total") > 0)
  if hit.len() == 0 { none } else { hit.first() }
}

#let posture_sentence() = {
  let t = worst_tier()
  if t == none {
    // Spec 5.7's bounded negative, verbatim.
    return "No check in this assessment found a way for an ordinary user account to reach full control of any domain in scope."
  }
  let count = tier_count(t.key, "total")
  // A client document that says "1 critical findings" has told the reader
  // something about the tool and nothing about the directory.
  let n = num(count) + " "
  let each = plural(count, "it lets", "each one lets")
  if t.key == "critical" {
    "This assessment found " + n + "critical " + plural(count, "finding", "findings") + ": " + each + " an account with no special privileges take full control of a domain in scope."
  } else if t.key == "high" {
    "This assessment found " + n + "high-severity " + plural(count, "finding", "findings") + ": " + each + " an attacker take over an account or a computer that is not their own."
  } else if t.key == "medium" {
    "This assessment found " + n + "medium-severity " + plural(count, "finding", "findings") + ": " + plural(count, "a weakness that shortens", "weaknesses that shorten") + " an attacker's route without handing over control alone."
  } else if t.key == "low" {
    "This assessment found " + n + "low-severity " + plural(count, "finding", "findings") + ": " + plural(count, "a hygiene weakness that hands", "hygiene weaknesses that hand") + " an attacker information or a small advantage."
  } else {
    "This assessment recorded " + n + "informational " + plural(count, "finding", "findings") + ": " + plural(count, "an observation", "observations") + " about the directory, not " + plural(count, "a weakness", "weaknesses") + " in it."
  }
}

#let verdict_sentence() = {
  if ARM == "non_result" {
    let dom = str_of("domain", VERDICT)
    if dom == "" {
      "This assessment did not examine the domain it was asked to examine."
    } else {
      "This assessment did not examine " + dom + "."
    }
  } else if ARM == "partial" {
    let missing = verdict_count("missing")
    // The scope could not be VERIFIED. Every check may have delivered, so
    // "N checks did not deliver" is the wrong sentence: what is unconfirmed
    // is which part of the directory was looked at, not whether the looking
    // happened.
    if VERDICT.at("scope_unverified", default: false) {
      if missing > 0 {
        "PARTIAL: this assessment could not confirm which part of the directory it examined, and " + num(missing) + " of " + num(verdict_count("attempted")) + " checks did not deliver."
      } else {
        "PARTIAL: this assessment could not confirm which part of the directory it examined, so what these results cover is unconfirmed."
      }
    } else if verdict_count("attempted") == 0 {
      "PARTIAL: this assessment kept no record of which checks ran, so nothing on this page can be read as a statement about the directory."
    } else {
      "PARTIAL: " + num(missing) + " of " + num(verdict_count("attempted")) + " checks did not deliver, so this assessment does not describe the whole directory."
    }
  } else {
    posture_sentence()
  }
}

= Executive summary

#block(
  width: 100%,
  inset: (x: 9pt, y: 7pt),
  stroke: 0.8pt + luma(20%),
  par(leading: 0.55em, text(size: 11.5pt, verdict_sentence())),
)

// The bounded negative is followed IMMEDIATELY by the sentence that bounds
// it: how many checks ran, and where they are listed.
#if ARM == "posture" and ZERO [
  #v(5pt)
  #num(verdict_count("attempted"))
  #plural(verdict_count("attempted"), "check", "checks") ran. #raw(CHECKS)
  lists every one of them, including the ones that recorded nothing.
]

// Arm 1's qualifier. It states WHAT WAS MEASURED, never an absolute negative
// about the counts: the box has to stay true whatever the ledger says, and a
// sentence beginning "A count of zero" is simply false above a non-zero
// ledger. The measurement is the probe's, and it is what makes any count on
// this page unusable as a statement about the named domain -- in either
// direction.
#if ARM == "non_result" [
  #v(6pt)
  #block(width: 100%, inset: 8pt, stroke: 0.8pt + luma(20%))[
    The scope probe measured this domain as #smallcaps(str_of("state_word", VERDICT)).
    No number on this page is a measurement of it: the checks ran against
    whatever the database holds under that name, which the probe found is not
    the collected objects of the domain itself. A low count here is an absence
    of data, and a high one is not about the domain named above either.
  ]
]

== Findings by severity

// One source, always: payload["ledger"]. The gate's own severity_totals()
// and this ledger are two records of one fact, and a document that printed
// both could contradict itself on its own face -- which is exactly what the
// reconciliation invariant exists to prevent.
#let tier_cells() = {
  let cells = ()
  for t in TIERS {
    cells += (
      meter(t.weight),
      [#t.word],
      [#num(tier_count(t.key, "total"))],
      [#num(tier_count(t.key, "printed"))],
      [#num(tier_count(t.key, "withheld"))],
    )
  }
  cells
}

#let total_cells() = (
  table.hline(stroke: 0.5pt + luma(20%)),
  [],
  [*Total*],
  [*#num(ledger_total("total"))*],
  [*#num(ledger_total("printed"))*],
  [*#num(ledger_total("withheld"))*],
)

#block(width: 100%, {
  set text(size: 9pt, number-type: "lining", number-width: "tabular")
  table(
    columns: (auto, 1fr, auto, auto, auto),
    align: (left + horizon, left + horizon, right, right, right),
    stroke: none,
    inset: (x: 5pt, y: 2.5pt),
    table.header(
      [],
      [*Severity*],
      [*Findings*],
      [*Listed in Appendix A*],
      [*Not listed*],
    ),
    table.hline(stroke: 0.5pt + luma(20%)),
    ..tier_cells(),
    // The zero case gets its own branch: a totals row over five zeros
    // degenerates to a bare "Total 0 0" header that reads as an emitter that
    // forgot to write anything. Five zeros with five meters, and a sentence
    // saying what zero means, say more than the arithmetic does.
    ..if ZERO { () } else { total_cells() },
  )
})

#if ZERO [
  #v(2pt)
  #text(size: 9pt)[
    Five zeros are a statement about these checks, not about the directory.
    Absence of a finding is evidence about what was looked for.
  ]
]

== Coverage

// A table, not a grid of blocks: the three columns must be the same shape in
// every report, and table cells share a row height where free-standing
// blocks do not.
//
// On the zero-findings branch the panel is set LARGER, because spec 5.7
// makes it the largest block on that page: with nothing found, what was and
// was not checked is the whole content of the page, and a counts panel of
// five zeros must not be the thing the eye lands on. Measured on the zero
// page before this: counts 121.0 pt against coverage 108.3 pt -- the wrong
// way round.
#let cover_figure = if ZERO { 36pt } else { 16pt }
#let cover_inset = if ZERO { 18pt } else { 6pt }

#let coverage_cell(caption, value, note) = [
  #text(size: cover_figure, number-width: "tabular")[#num(value)] \
  #text(size: 8.5pt)[#caption] \
  #text(size: 7.5pt, fill: luma(35%))[#note]
]

#table(
  columns: (1fr, 1fr, 1fr),
  inset: cover_inset,
  stroke: 0.5pt + luma(55%),
  coverage_cell(
    "checked, recorded nothing",
    coverage_count("clean"),
    "Checks that ran and came back empty.",
  ),
  coverage_cell(
    "checked, recorded something",
    coverage_count("found"),
    "Checks that ran and recorded at least one finding.",
  ),
  coverage_cell(
    "NOT CHECKED",
    coverage_count("failed"),
    "Checks attempted that did not deliver.",
  ),
)

#v(4pt)
#text(size: 8.5pt)[
  The third column counts only checks this tool attempted and failed to
  complete. Everything this tool does not check at all is not counted
  anywhere on this page. #raw(CHECKS) lists every check that was attempted.
]

== Scope

#let scope_domain = str_of("domain", SCOPE)
#let scope_word = str_of("state_word", SCOPE)

#block(width: 100%, inset: (y: 2pt))[
  #if scope_domain == "" [
    Every domain in the collected data set was in scope.
  ] else [
    Requested scope: #raw(scope_domain). Measured state: #smallcaps(scope_word).
  ]
]

== What this assessment is, and is not

#set text(size: 9pt)
- It describes the directory as it was collected before this analysis ran#if RUN_DATE != "" [ on #RUN_DATE], not as it is today.
- It reports what #num(coverage_count("attempted")) automated graph checks can
  see in collected data. It is not a penetration test, a configuration review,
  or an audit of anything outside Active Directory.
- Absence of a finding is evidence about these checks. It is not evidence
  about the directory.

// ===========================================================================
// Appendix A -- bounded evidence sample (spec 5.8)
//
// The page-budget markers. ``--pdf-appendix-pages`` is a budget for THIS
// SECTION -- ``cli.py``'s own help text says "page budget for the client
// PDF's findings appendix" -- so the number the shrink loop compares against
// it has to be the appendix's own page count, not the document's. Comparing
// the whole document spends the operator's appendix budget on the cover and
// the executive page and silently shrinks the sample below what was asked
// for.
//
// One ``state()`` per boundary, read back in the SAME context block that
// emits the final marker, so one label carries all three numbers and the
// shrink loop still pays exactly one ``typst.query`` per iteration (a query
// costs about one extra compile). Recording the END as well as the start is
// what keeps the arithmetic right when a later task adds a section after
// this one.
// ===========================================================================

#let appendix_start = state("appendix-start", 0)
#let appendix_end = state("appendix-end", 0)

#pagebreak()
#context appendix_start.update(here().page())

= Appendix A --- Bounded evidence sample

Every finding *type* this assessment recorded appears below. Types are never
truncated, sampled or rolled into "and others" --- only the *instances* within
a type are bounded, so the catalogue of problems is complete and only the
enumeration is a sample.

#let cap_list(bag) = [
  #num(int_of(bag.at("critical", default: 0))) critical,
  #num(int_of(bag.at("high", default: 0))) high,
  #num(int_of(bag.at("medium", default: 0))) medium,
  #num(int_of(bag.at("low", default: 0))) low and
  #num(int_of(bag.at("info", default: 0))) informational
]

#let bound_statement() = [
  This appendix lists at most #cap_list(CAPS) instances of each check. Every
  table below states its own bound three times, and the complete, unbounded
  set of findings is #raw(EVIDENCE).

  // Spec 5.8: "if it binds, N is reduced uniformly across all types of the
  // same tier and the reduction is stated on the appendix opener." Without
  // this line a reader cannot tell a bound the operator chose from one the
  // page budget imposed, and a cut sample presented as a chosen one is the
  // misrepresentation this document exists to close.
  #if CAPS != CAPS_REQUESTED [
    #v(2pt)
    That is a *reduction*: #cap_list(CAPS_REQUESTED) instances of each check
    were requested, and the page budget for this appendix required a smaller
    sample. The reduction is uniform across every check of the same severity
    --- no single check was cut further than another to make room.
  ]
]

#let block_rows(b) = FINDINGS.filter(f => (
  f.at("query", default: "") == b.at("query", default: "")
    and f.at("tier", default: "") == b.at("severity", default: "")
))

#let instance_table(index, b) = {
  let query = str_of("query", b)
  let tier = b.at("severity", default: "")
  let total = int_of(b.at("total", default: 0))
  let printed = int_of(b.at("printed", default: 0))
  let omitted = int_of(b.at("withheld", default: 0))
  let bounded = omitted > 0
  let rows = block_rows(b)

  // (1) Caption, above.
  block(above: 1.2em, below: 0.5em)[
    #text(size: 9.5pt)[
      *Table A-#num(index + 1) --- #str_of("title", b)* (#raw(query), #tier_word(tier)).
      #if bounded [
        Showing #num(printed) of #num(total) #plural(total, "instance", "instances").
      ] else [
        All #num(total) #plural(total, "instance is", "instances are") listed.
      ]
    ]
  ]

  // (2) Margin column, beside the first row. Driven off the TABLE, never off
  // ``rows``: a block whose cap is 0 prints no rows, and hanging the margin
  // cell off row zero then silently drops the second of the three statements
  // -- leaving a bare header over a terminal row. ``calc.max(1, ...)`` gives
  // the table a first row whatever the sample size is, so the margin cell
  // always exists and an empty table says so in the margin as well.
  let cells = ()
  for i in range(calc.max(1, rows.len())) {
    let f = if i < rows.len() { rows.at(i) } else { (:) }
    cells += (
      if i == 0 {
        text(size: 7pt)[
          #num(printed) of #num(total) \
          #smallcaps(if bounded { "Sample" } else { "Complete" })
        ]
      } else { [] },
      [#str_of("source", f)],
      [#str_of("target", f)],
      [#str_of("domain", f)],
      [#str_of("detail", f)],
    )
  }

  table(
    columns: (auto, 1fr, 1fr, auto, 1.3fr),
    align: (left + top, left + top, left + top, left + top, left + top),
    inset: (x: 4pt, y: 3pt),
    stroke: (x, y) => if y == 0 { (bottom: 0.5pt + luma(20%)) } else { none },
    table.header([], [*Source*], [*Target*], [*Domain*], [*Detail*]),
    ..cells,
    // (3) Terminal row: part of the table BODY, not a caption and not a
    // footnote, so a crop or a page break cannot separate it from the data.
    // The 1 pt dashed rule above it is a pattern break no other rule in this
    // document uses, so a truncated table is identifiable from a bad
    // photocopy of one page.
    table.hline(stroke: (paint: luma(20%), thickness: 1pt, dash: "dashed")),
    table.cell(colspan: 5, text(size: 8pt, if bounded [
      Showing #num(printed) of #num(total) #plural(total, "instance", "instances").
      The remaining #num(omitted) #plural(omitted, "is", "are") not listed in
      this document. Complete set: #raw(EVIDENCE), rows filtered on query =
      #raw(query) and severity = #raw(tier)
      (#num(total) #plural(total, "row", "rows")).
    ] else [
      All #num(total) #plural(total, "instance is", "instances are") listed.
    ])),
  )
}

#if BLOCKS.len() == 0 [
  No check recorded a finding, so this appendix has no instance tables. That
  is a statement about the #num(coverage_count("attempted")) checks that ran,
  not about the directory: #raw(CHECKS) lists every check that was attempted,
  and #raw(EVIDENCE) holds the complete --- here empty --- set of findings.
] else [
  #bound_statement()

  #for (index, b) in BLOCKS.enumerate() [
    #instance_table(index, b)
  ]

  == Reconciliation

  Every row below reconciles: listed here plus not listed equals the total,
  for each check and for the three column totals.

  #let recon_cells() = {
    let cells = ()
    for b in BLOCKS {
      cells += (
        [#raw(str_of("query", b))],
        [#str_of("title", b)],
        [#tier_word(b.at("severity", default: ""))],
        [#num(int_of(b.at("total", default: 0)))],
        [#num(int_of(b.at("printed", default: 0)))],
        [#num(int_of(b.at("withheld", default: 0)))],
      )
    }
    cells
  }

  #block(width: 100%, {
    set text(size: 8.5pt, number-width: "tabular")
    table(
      columns: (auto, 1fr, auto, auto, auto, auto),
      align: (left, left, left, right, right, right),
      inset: (x: 4pt, y: 3pt),
      stroke: (x, y) => if y == 0 { (bottom: 0.5pt + luma(20%)) } else { none },
      table.header(
        [*Check*],
        [*Title*],
        [*Severity*],
        [*Instances*],
        [*Listed here*],
        [*Not listed*],
      ),
      ..recon_cells(),
      table.hline(stroke: 0.5pt + luma(20%)),
      [], [*Total*], [],
      [*#num(ledger_total("total"))*],
      [*#num(ledger_total("printed"))*],
      [*#num(ledger_total("withheld"))*],
    )
  })
]

#context appendix_end.update(here().page())

// Task 8's page-budget marker, widened by Task 9. ``here().page()`` is the
// PHYSICAL page number at this point in the document -- unlike
// ``counter(page)``, which a numbering reset can put out of step with what a
// PDF viewer actually shows. Placed last, so ``total`` is the document's
// total physical page count, and ``appendix_start``/``appendix_end`` bound
// Appendix A inside it. Invisible: ``metadata`` never contributes to layout.
#context [
  #metadata((
    total: here().page(),
    appendix_start: appendix_start.final(),
    appendix_end: appendix_end.final(),
  )) <pgcount>
]
