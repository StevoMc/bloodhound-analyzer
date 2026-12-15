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

// Spec 5.6's recipient, on the cover and in the running header. A run that
// named no client -- ``--client`` is optional, and every ``-r all``/``-oA``
// run has one -- must still SAY so: an empty string renders as a title block
// whose subject has been deleted, and no reader can tell a document with no
// named recipient from one whose recipient was lost on the way to the page.
// The same defect shape as an unguarded ``#raw(CHECKS)``, and refused here for
// the same reason.
//
// The substitute is PROSE and therefore lives here, not in ``payload.py``:
// that module chooses which arm applies, this file owns the words (see the
// header of this file). It is bounded by being a constant, exactly as
// ``OUT_OF_CATALOGUE`` is; the payload's own ``client`` stays bounded by
// ``payload._cap_field``, which is what keeps the NAMED case inside the
// measured page bound.
#let NO_CLIENT = "Recipient not specified"
#let CLIENT_GIVEN = DATA.at("client", default: "")
#let CLIENT = if CLIENT_GIVEN != "" { CLIENT_GIVEN } else { NO_CLIENT }
#let DOC = DATA.at("doc", default: (:))
#let VERDICT = DATA.at("verdict", default: (:))
#let SCOPE = DATA.at("scope", default: (:))
#let COVERAGE = DATA.at("coverage", default: (:))
#let LEDGER = DATA.at("ledger", default: (:))
#let CAPS = DATA.at("caps", default: (:))
#let CAPS_REQUESTED = DATA.at("caps_requested", default: CAPS)
#let BUDGET_MET = DATA.at("caps_budget_met", default: true) == true
// WHICH overshoot, not just that there was one: "floor" is "no smaller sample
// exists", "no_progress" is "a smaller sample was compiled and came out no
// shorter, so the larger one was kept". Naming the state on the page is the
// only way the first sentence stays true after the shrink loop learned to
// stop early -- it used to say "every bound above is already at its floor",
// which a run that stopped short of the floor would have made false.
#let BUDGET_STOP = DATA.at("caps_budget_stop", default: "met")
// How many findings the page budget cost. Always present: a budget cut a
// client cannot size is not a disclosed budget cut. Read raw and coerced at
// the use site -- ``int_of`` is defined further down this file, and a
// top-level ``#let`` may only call what already exists above it.
#let CAPS_DROPPED = DATA.at("caps_dropped", default: 0)
#let BLOCKS = DATA.at("blocks", default: ())
#let FINDINGS = DATA.at("findings", default: ())
#let RUN_DATE = DATA.at("run_date", default: "")
#let EVIDENCE = DATA.at("evidence_file", default: "")
#let CHECKS = DATA.at("checks_file", default: "")
// Whether this run wrote a complete evidence file AT ALL. ``payload.py`` is
// handed the name by ``PdfReporter``, which reads it off the output directory
// after every other reporter has run, and sends "" for a run that wrote none
// -- a zero-findings run (the csv reporter writes no rollup), a library caller
// that asked for the PDF alone. Every sentence below that points a reader at
// the complete set branches on this: an empty ``#raw("")`` inside an otherwise
// finished sentence is a cross-reference to nothing, and a promise the output
// directory cannot keep is worse in this document than in any other.
#let EVIDENCE_NAMED = EVIDENCE != ""
// The same test for the OTHER cross-reference, and it needs its own: the two
// files are written by different reporters and a run can produce either
// without the other (a zero-findings run writes report.json and no findings
// CSV). ``#raw("")`` renders as an empty monospace run, so an unguarded
// ``#raw(CHECKS)`` inside a finished sentence deletes that sentence's SUBJECT
// and leaves the grammar around it standing --- "not about the directory:
// lists every check that was attempted". Every sentence below that names
// CHECKS branches on this.
#let CHECKS_NAMED = CHECKS != ""
#let CHECK_ROWS = DATA.at("checks", default: ())
#let OUT_OF_CATALOGUE = DATA.at("out_of_catalogue", default: ())
#let INCOMPLETE = DATA.at("incomplete", default: (:))
// Spec 5.7(d)'s suppression count. The ONE optional key in the payload: a run
// given no suppression list carries no "suppression" key at all, and the empty
// dictionary that stands in for it here is what makes the whole block absent
// rather than a pair of zeros. A list that matched nothing is a DIFFERENT
// statement from no list, and both have to be distinguishable on the page.
#let SUPPRESSION = DATA.at("suppression", default: (:))

#let int_of(value) = if type(value) == int { value } else { 0 }
#let str_of(key, bag) = render(bag.at(key, default: ""))
#let ledger_total(key) = int_of(LEDGER.at(key, default: 0))
#let tier_count(tier, key) = int_of(LEDGER.at(tier, default: (:)).at(key, default: 0))
#let coverage_count(key) = int_of(COVERAGE.at(key, default: 0))
#let verdict_count(key) = int_of(VERDICT.at(key, default: 0))
#let coverage_flag(key) = COVERAGE.at(key, default: false) == true
#let incomplete_count(key) = int_of(INCOMPLETE.at(key, default: 0))
#let suppression_count(key) = int_of(SUPPRESSION.at(key, default: 0))
#let HAS_SUPPRESSION = SUPPRESSION.len() > 0
#let RUN_INCOMPLETE = INCOMPLETE.at("any", default: false) == true
// How many EVIDENCE values this document cut -- see ``payload._Abridged`` for
// the exact set. Always present in the payload, ``0`` included, and read
// through ``int_of`` like every other number here.
#let ABRIDGED = int_of(DATA.at("abridged", default: 0))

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
  // The incompleteness indicator's most persistent leg (spec 5.7). The verdict
  // headline is on one page and is never seen again; a reader who turns
  // straight to the counts or to an appendix table has to be told there as
  // well. A running header carries it onto every page after the cover, which
  // is the only placement that survives a page being photocopied alone.
  header: context if here().page() > 1 {
    set text(size: 7.5pt, fill: luma(35%))
    grid(
      columns: (1fr, auto),
      align(left, CLIENT),
      align(right, {
        if RUN_INCOMPLETE { smallcaps(strong("Incomplete run")) }
        if RUN_INCOMPLETE and CLASSIFICATION != "" [ #sym.dot.c ]
        if CLASSIFICATION != "" { smallcaps(CLASSIFICATION) }
      }),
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

// I2: the RUN-level count and the CATALOGUE-level one are two different
// questions with two different denominators, and they shared one phrase.
// Live, with two plugins loaded and one of them raising, page 2 read
// "PARTIAL: 1 of 31 checks did not deliver" and, four lines below,
// "0 did not deliver --- ... Appendix B names them", while Appendix B showed
// the row. The split itself is deliberate (see ``_coverage_view``: the panel
// is a claim about the 30 checks this tool SHIPS; the verdict is a claim
// about everything this run attempted, plugins and probes included) --- what
// was wrong was printing both with the same words on the same page.
//
// So: anything counted over THIS RUN'S attempts says "did not finish" and
// names its denominator ("of the 31 checks this run attempted"). "Did not
// deliver" belongs to the catalogue and to the per-check rows in Appendix B,
// where it is defined in place as "checks that ran and could not complete".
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
        "PARTIAL: this assessment could not confirm which part of the directory it examined, and " + num(missing) + " of the " + num(verdict_count("attempted")) + " checks this run attempted did not finish."
      } else {
        "PARTIAL: this assessment could not confirm which part of the directory it examined, so what these results cover is unconfirmed."
      }
    } else if verdict_count("attempted") == 0 {
      "PARTIAL: this assessment kept no record of which checks ran, so nothing on this page can be read as a statement about the directory."
    } else {
      "PARTIAL: " + num(missing) + " of the " + num(verdict_count("attempted")) + " checks this run attempted did not finish, so this assessment does not describe the whole directory."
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
// Spec 5.7's zero-page sentences. Task 9 substituted report.json for
// "Appendix B lists them" and dropped the third sentence entirely, because
// neither Appendix B nor a list of what is not checked existed and a false
// cross-reference in a client deliverable is worse than a substituted one.
// Both exist now, so both are printed. "in the same appendix", not the
// spec's "on the same page": 30 check rows and the out-of-catalogue list do
// not fit one page, and the spec's own wording assumed the list lived on
// page 1.
#if ARM == "posture" and ZERO [
  #v(5pt)
  #num(verdict_count("attempted"))
  #plural(verdict_count("attempted"), "check", "checks") ran. Appendix B lists
  every one of them, including the ones that recorded nothing, and the list of
  what this assessment does not check at all is in the same appendix.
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

// The incompleteness indicator, beside the numbers the incompleteness affects.
// Spec 5.7 puts a failed check, a query timeout and a row cap where a reader
// cannot miss them; Task 9's ladder owns the headline, and this is the marker
// on the page carrying the counts. Ruled, so it reads as a stamp rather than
// as another sentence of body text.
#let incompleteness_note() = {
  let failed = incomplete_count("failed")
  let capped = INCOMPLETE.at("capped", default: false) == true
  let reasons = ()
  if failed > 0 {
    reasons.push(
      num(failed) + " " + plural(failed, "check", "checks") + " did not finish",
    )
  }
  if capped {
    reasons.push("the database returned more rows for one check than this run was allowed to read")
  }
  if reasons.len() == 0 { reasons.push("this assessment did not finish every check it planned") }
  [
    *This run is incomplete.* #reasons.join("; ").
    The counts above are a floor, not a total: there are findings this
    assessment could not reach, and this document cannot say how many.
  ]
}

#if RUN_INCOMPLETE [
  #v(4pt)
  #block(
    width: 100%,
    inset: (x: 7pt, y: 5pt),
    stroke: (left: 2pt + luma(20%)),
    text(size: 8.5pt, incompleteness_note()),
  )
]

// The document's own bound, stated where the "Not listed" column is read.
// It is not a coverage failure -- the checks ran and recorded all of it --
// so it is a separate sentence from the incompleteness stamp above, and it
// never enters the NOT CHECKED column.
#if incomplete_count("bounded") > 0 [
  #v(3pt)
  #text(size: 8.5pt)[
    The #plural(incomplete_count("bounded"), "finding", "findings") in the
    "Not listed" column #plural(incomplete_count("bounded"), "was", "were")
    recorded in full and #plural(incomplete_count("bounded"), "is", "are") not
    printed here: Appendix A is a bounded sample, and
    #if EVIDENCE_NAMED [
      #raw(EVIDENCE) holds every one of them.
    ] else [
      no file this run wrote holds them.
    ]
  ]
]

// Spec 5.7(d)'s suppression count, printed where the counts it is about are
// read -- and SUBTRACTING FROM NOTHING. A suppression list narrows the gate a
// run finishes on and narrows nothing else: every finding on it is still
// counted in the table above, still grouped, still sampled in Appendix A on
// the same terms as any other. So the table, the totals row and the
// reconciliation four pages later are the same numbers this document renders
// for a run that was given no list, and the block says so in words rather
// than leaving a reader to infer it from an unexplained second number.
//
// BOTH numbers, never only the second one. "listed" is the size of the list
// the run was given and "matched" how many of THIS run's findings are on it;
// a list whose entries no longer match anything is stale, and stating only
// how many were matched would hide that. 0 of 40 is a real thing to say.
//
// Tool vocabulary is banned on this page, so the numbers are stated in the
// reader's terms: a list of findings someone had already ruled on, and how
// many of the findings above are on it. No flag name, no file name, no path.
#let suppression_note() = {
  let listed = suppression_count("listed")
  let matched = suppression_count("suppressed")
  // A code block ends a statement at the newline, so every continuation line
  // inside one has to sit in parentheses -- built as a single grouped
  // expression rather than two, which is how the first draft of this arm
  // came out as a unary "+" applied to a string and refused to compile.
  let on_it = if matched == 0 {
    "none of the findings counted above are on it"
  } else {
    (num(matched) + " of the findings counted above "
      + plural(matched, "is", "are") + " on it")
  }
  (
    "This assessment was given a list of "
      + num(listed) + " " + plural(listed, "finding", "findings")
      + " ruled on before it ran; " + on_it
      // No hyphenated compound in this sentence: ``hyphenate: false`` stops
      // Typst inventing a break, not breaking at a hyphen that is already
      // there. Measured -- "pass-or-fail" wrapped as "pass-or- fail" on the
      // arm whose first clause is one word longer.
      + ". Being on that list removes nothing from this report and changes no "
      + "count on this page: it affects only whether the run that produced it "
      + "finished as a failure."
  )
}

#if HAS_SUPPRESSION [
  #v(3pt)
  #text(size: 8.5pt)[*Findings already ruled on.* #suppression_note()]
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
//
// The size it has to beat is the largest OTHER BLOCK on the page -- the
// severity table, a boxed note, the scope row -- not the whole "Findings by
// severity" section. Measured block-wise over 1,440 zero-page shapes at these
// numbers: the coverage panel is 118.9pt and the largest competing block is
// 109.6pt (the Scope block, at a capped domain string), a margin of +9.3pt,
// with ZERO violations. The counts panel never competes at all; it tops out
// at 93.9pt.
//
// Two rounds of this branch enlarged the panel to 246.6pt and then to 210.6pt
// with a denser zero-page table, because the test helper measured whole
// SECTIONS -- the severity table plus every prose note beneath it -- and 5.7
// says "the coverage panel is the largest BLOCK on the page". That was an
// instrument artifact, and correcting the instrument (see
// ``_exec_block_heights``) put these numbers back where they were at
// ``19857ff``. Do not re-enlarge this panel on a section-wise reading.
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
    coverage_count("not_checked"),
    "Weaknesses this assessment did not look at.",
  ),
)

// Spec 5.7(e): the third column is broken out by reason, and it is never
// empty and never zero, because "out of catalogue" is always populated. All
// three reasons below are counts of THINGS NOT LOOKED AT. A row cap and this
// document's own appendix bound are deliberately not among them -- they say
// the record is partial, not absent -- and are stated above instead.
//
// Built as STRINGS in code mode, never as markup blocks: an ``#if`` inside
// markup contributes the whitespace around its body, which rendered as
// "did not reach ; the deeper checks ... them ." on the page.
#let em = "\u{2014}"

// The causal clause is built from COUNTED facts, never from a mode flag. It
// used to append "the deeper checks run only when the tool is asked for them"
// whenever the run was not a deep one, regardless of how many unreached checks
// were actually deep -- accurate on a live non-heavy run (1 of 1) and false on
// an interrupted run where 13 went unreached and one of them is deep.
#let not_run_reason() = {
  let n = coverage_count("not_run")
  let deep = coverage_count("not_run_deep")
  let why = ()
  if n > 0 and coverage_flag("restricted") {
    why.push("this run was restricted to a subset of the checks")
  }
  if deep > 0 {
    // Every combination has to read as English, and the one that SHIPS is
    // deep == n == 1 (a plain, non-deep run, where exactly one of the thirty
    // checks is a deep one). "1 of it run" was measured on the executive page
    // of every default run; the pin that was supposed to cover this used a
    // 25-check fixture, so it only ever rendered "them".
    why.push(
      if deep == n {
        plural(n, "it runs", "all of them run")
      } else {
        num(deep) + " of them " + plural(deep, "runs", "run")
      }
        + " only when the tool is asked for its deeper checks",
    )
  }
  (
    num(n) + " did not run " + em + " " + plural(n, "a check", "checks")
      + " this tool ships that this assessment did not reach"
      + (if why.len() == 0 { "" } else { "; " + why.join("; " )}) + "."
  )
}

#let failed_reason() = {
  let n = coverage_count("failed")
  (
    num(n) + " did not deliver " + em + " " + plural(n, "a check", "checks")
      + " that ran and could not complete. Appendix B names "
      + plural(n, "it", "them") + "."
  )
}

// N1: "no check for at all" is absolute, and nine catalogue entries now say
// in their own words what this assessment DOES look at nearby. The claim the
// list can actually carry is about what a check SETS OUT to find.
#let catalogue_reason() = (
  num(coverage_count("out_of_catalogue")) + " are out of catalogue " + em
    + " classes of Active Directory weakness no check here sets out to find. "
    + "Appendix B lists every one, and says where a check looks at something "
    + "near it."
)

#v(4pt)
#block(width: 100%, {
  set text(size: 8pt)
  [*The third column, by reason.*]
  list(
    tight: true,
    spacing: 0.35em,
    [#not_run_reason()],
    [#failed_reason()],
    [#catalogue_reason()],
  )
  let plugins = coverage_count("plugins")
  if plugins > 0 {
    text(
      size: 8pt,
      "This run also executed " + num(plugins) + " " + plural(plugins, "check", "checks")
        + " this tool does not ship. Nothing in this document vouches for what "
        + plural(plugins, "it does", "they do") + ".",
    )
  }
})

== Scope

// Spec 5.7(f). ONE row, for the run's own scope: no per-domain user or
// computer count is recorded anywhere in a run, and inventing a forest-wide
// table needs a counting query this document is not allowed to add.
//
// The collected counts are the measurement that separates a mistyped
// --domain from a genuinely clean one. Both runs report every check
// succeeded and nothing found; only the population tells them apart, and it
// is domain-filtered, so the mistyped run records 0 users and 0 computers
// where the real one records its estate.
#let scope_domain = str_of("domain", SCOPE)
#let scope_word = str_of("state_word", SCOPE)
#let scope_note = str_of("note", SCOPE)

// Spec 5.7(f)'s line, verbatim, and it is a caption for a ZERO: payload.py
// routes it to the arm where the counts were recorded AND are zero. Printed
// over an unrecorded or a non-zero count it would caption a number that is
// not on the page, which is the fault Task 9's arm-1 box was corrected for.
#let ABSENCE_LINE = "A count of zero for those domains is not a clean result — it is an absence of data."

#block(width: 100%, inset: (y: 2pt))[
  #if scope_domain == "" [
    Every domain in the collected data set was in scope.
  ] else [
    Requested scope: #raw(scope_domain). Measured state: #smallcaps(scope_word).
  ]
  \
  #if SCOPE.at("population_recorded", default: false) == true [
    Collected in that scope: #num(SCOPE.at("users", default: 0))
    #plural(SCOPE.at("users", default: 0), "user", "users") and
    #num(SCOPE.at("computers", default: 0))
    #plural(SCOPE.at("computers", default: 0), "computer", "computers").
  ] else [
    Collected users and computers in that scope: not recorded.
  ]
]

#if scope_note != "" [
  #v(3pt)
  #block(width: 100%, inset: (x: 7pt, y: 5pt), stroke: 0.8pt + luma(20%), text(size: 9pt, {
    if scope_note == "absent" {
      ABSENCE_LINE
    } else if scope_note == "absent_with_findings" {
      // The same zero, over a ledger that is NOT empty. ABSENCE_LINE may not
      // print here: Task 9's _ABSOLUTE_NEGATIVES invariant forbids a sentence
      // that is true only of an empty ledger from appearing above a full one,
      // and a client told "a count of zero is not a clean result" directly
      // above 15 criticals is being told to disregard findings that are real.
      // This sentence is true of BOTH the zero and the findings.
      "No users and no computers were collected in this scope, so no count on this page was measured over the users and computers of the domain named above. The findings this report does list are real: they were recorded against other objects held under that name."
    } else if scope_note == "unrecorded" {
      "The collected object counts for this scope were not recorded, so this page carries no measurement of how much data these checks had to work with."
    } else {
      // The catch-all, so it may NOT name a cause. It covers an unverified
      // scope (the probe could not run) AND a measured absence whose
      // population contradicts it (the probe ran perfectly well and simply
      // disagrees). "a scope this assessment could not confirm" was false of
      // the second: the page read "Measured state: NO MATCH" directly above it.
      "This assessment could not establish that these counts describe the domain named above. Read them as a measurement of whatever this database holds under that name, which is not the same thing."
    }
  }))
]

== What this assessment is, and is not

#set text(size: 9pt)
- It describes the directory as it was collected before this analysis ran#if RUN_DATE != "" [ on #RUN_DATE], not as it is today.
- It reports what #num(coverage_count("delivered")) automated graph
  #plural(coverage_count("delivered"), "check", "checks") this tool ships can
  see in collected data. It is not a penetration test, a configuration review, or an
  audit of anything outside Active Directory.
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

// The incompleteness indicator's second leg. A reader who turns straight to
// the evidence tables never saw the executive page, and these tables are the
// numbers a failed check or a row cap is missing FROM.
#if RUN_INCOMPLETE [
  #block(
    width: 100%,
    inset: (x: 7pt, y: 5pt),
    stroke: (left: 2pt + luma(20%)),
    text(size: 8.5pt)[
      *This run is incomplete*, so the tables below are not the whole of what
      this assessment would have found. Appendix B names every check that did
      not deliver.
    ],
  )
  // ``#v``, not ``v``. Inside a markup block a bare call is BODY TEXT: this
  // line printed the literal string "v(4pt)" on Appendix A of every
  // incomplete run, directly under the stamp, and no assertion in the suite
  // could see it -- the payload was right, the prose was right, and the page
  // carried template source in front of a client. See
  // ``test_no_typst_call_reaches_the_page_as_text``, which sweeps the class.
  #v(4pt)
]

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

// The document's own abridgement disclosure, and it prints on EVERY run --
// "0 values abridged" included. An absent sentence reads exactly like a
// complete document, which is the false-clean shape this report exists to
// close: "not abridged" and "not measured" may not share a branch.
//
// It names WHAT IT COUNTED, in the same breath as the number, and what it
// counted is what this appendix DRAWS: the four tagged lines ``record()``
// prints for every listed finding, and the two values in every table caption.
// Two things are capped and deliberately not in it. The cover's client name
// and the document-metadata bag, because no run writes them to the evidence
// file, and a number that folded them in would carry the next sentence's
// recoverability promise to values that have nowhere to be recovered from.
// And a finding's own severity, check name and title, because ``record()``
// draws none of them -- counting a cut no reader can find would make the
// number LARGER than the abridged values on the page, under a sentence that
// says it is the number on the page. ``payload._RECORD_FIELDS`` is the one
// list both sides read, and a test parses ``record()`` below against it.
//
// ON THE APPENDIX OPENER, NOT THE EXECUTIVE PAGE. Measured here, over the
// twelve maximal executive pages
// (``test_the_worst_executive_page_that_can_be_built_still_fits``'s own
// fixtures: three verdict arms x zero/loaded x both papers), as footer top
// less the lowest content on page 2. The smallest slack is 6.22 pt, on the
// non-result zero page at Letter; the largest line pitch on that page is
// 10.86 pt. So page 2 has room for NO further rendered line at its worst
// shape, and this sentence -- which has to name what it counted, or the
// number carries a recoverability promise to values that have none -- is
// several.
//
// That 6.22 pt was 18.68 pt when this sentence was written. The other
// 12.46 pt went to work merged in between, none of it about this sentence and
// none of it announced as a change to page 2 -- remeasured here rather than
// carried forward, because a quoted margin is the one number that goes stale
// without anything editing it. Which is the argument, not a footnote to it:
// the slack moves under work that is not about this page, so "it fits today"
// was never a bound, and a sentence placed on page 2 on today's measurement
// would be a defect waiting for the next workstream.
//
// The appendix has no such cap: it is budgeted in PAGES by
// ``--pdf-appendix-pages``, and ``_fit_appendix_budget`` absorbs an added line
// by shrinking the sample -- a bound this document already states, three times
// per table.
#let abridgement_statement() = [
  *#num(ABRIDGED) #plural(ABRIDGED, "value", "values") abridged.* Counted over
  the evidence this appendix prints --- every value printed for every listed
  finding, and the check name and title of every table caption ---
  #if ABRIDGED == 0 [
    none of which was too long for the cell that holds it.
  ] else [
    each one printed cut, with the exact number of characters removed stated in
    the cell it was cut from --- never a bare ellipsis.
    #if EVIDENCE_NAMED [
      The complete value of every one of them is in #raw(EVIDENCE).
    ] else [
      This run wrote no complete set of findings, so no file beside this
      document holds them whole.
    ]
  ]
]

#let bound_statement() = [
  This appendix lists at most #cap_list(CAPS) instances of each check. Every
  table below states its own bound three times, and
  #if EVIDENCE_NAMED [
    the complete, unbounded set of findings is #raw(EVIDENCE).
  ] else [
    no file this run wrote holds the complete, unbounded set of findings.
  ]

  #v(2pt)
  #abridgement_statement()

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
    // The size of the cut, not only its shape. The caps say HOW the sample
    // was cut; only this number says how much of it went, and a client
    // cannot weigh an evidence sample they cannot size. Printed even when it
    // is zero -- a reduction that cost no instance at all is a real state
    // (every check had fewer instances than either bound), and it must not
    // share a branch with "not stated".
    That cut #num(int_of(CAPS_DROPPED))
    #plural(int_of(CAPS_DROPPED), "finding", "findings") from this appendix:
    #plural(int_of(CAPS_DROPPED), "it would", "they would") otherwise have
    been listed above.
  ]

  // The reduction sentence alone leaves a reader to infer that the budget was
  // then met. Measured at --pdf-appendix-pages 2: the caps fell to the floor,
  // the printed sample fell from 111 of 408 to 30, and this appendix still ran
  // to 5 pages. Stated on its own condition rather than inside the reduction
  // branch: the floor can also be where the operator ASKED to be, and then
  // there is no reduction to hang it on.
  #if not BUDGET_MET [
    #v(2pt)
    This appendix is still *longer than the page budget* it was given.
    // Each clause is one of the two facts the loop MEASURED before it
    // stopped: the smaller sample it compiled printed fewer findings, and it
    // came out no shorter. The sentence used to close on "shrinking it
    // further would have dropped findings without saving a page" -- a
    // counterfactual about a rung nothing had compiled, on a client
    // deliverable, and false on the runs where the rejected sample had
    // dropped nothing at all. A page may state what was measured; it may not
    // narrate what would have happened.
    #if BUDGET_STOP == "no_progress" [
      A smaller sample was compiled: it dropped findings and still came out no
      shorter, so the larger sample --- the one above --- was kept.
    ] else [
      Every bound above is already at its floor of one instance per check, and
      the only way to shorten it further would be to drop a finding *type* ---
      which this appendix never does.
    ]
  ]
]

#let block_rows(b) = FINDINGS.filter(f => (
  f.at("query", default: "") == b.at("query", default: "")
    and f.at("tier", default: "") == b.at("severity", default: "")
))

// ---------------------------------------------------------------------------
// One finding as a full-width labelled record (spec 5.8).
//
// Appendix A used to draw its instances in a five-column grid, and measured
// end to end through the shipped pipeline a 43-character AD identifier needed
// 83.47 mm in a column that gave 36.37 mm: it drew from x=104 pt to x=341 pt,
// across two neighbouring OCCUPIED cells at the same y. No wrap, no
// hyphenation, no clip, and no compile warning. 85.1% of real AD identifier
// strings hold no space, so that was the majority case.
//
// One payload field is ONE rendered line here, never fused with another, and
// there is NO break mechanism at all. That absence is the point: it makes
// marker-splitting, chunker ordering and East-Asian-width hazards
// INAPPLICABLE rather than solved, and a client who double-clicks a DN gets
// the DN. What is left to guard is arithmetic -- the field cap has to be small
// enough that the widest line it can mint still fits the value column -- and
// ``tests/test_pdf_appendix_bound.py`` holds that inequality over constants
// parsed out of this file.
//
// TAG_W and TAG_GAP are read by that test. Changing either without changing
// ``payload._APPENDIX_CELL_CAP`` fails it by name.
#let ID_FONT = "DejaVu Sans Mono"
#let ID_SIZE = 7.5pt
#let TAG_W = 18pt
#let TAG_GAP = 4pt
#let idtag(t) = text(size: 6.5pt, fill: luma(35%), smallcaps(t))
#let idval(v) = text(font: ID_FONT, size: ID_SIZE, v)
#let record(f) = {
  let rs = ()
  for (k, tag) in (("source", "src"), ("target", "dst"), ("domain", "dom"), ("detail", "det")) {
    let v = str_of(k, f)
    // An absent field prints NO line, rather than an empty one: a blank line
    // under a tag says the field was collected and was empty, which is a
    // different statement from "this finding has no target".
    if v != "" { rs += (idtag(tag), idval(v)) }
  }
  // Validation commands (present only on a run armed with
  // ``--exploit-commands``; the payload key is absent otherwise, so an
  // unarmed document is unchanged). Drawn BELOW the tagged grid, full
  // width, as wrapped paragraphs — never as grid lines: a command is
  // longer than the appendix cell cap and holds spaces, so the one-line
  // geometry the cap protects cannot hold it, and truncation would hand
  // the reader a broken command. A wrapped line break falls only where
  // the command already has a space; the words are exact and in order.
  let cmds = f.at("exploit_commands", default: ())
  if rs.len() == 0 and cmds.len() == 0 { return [] }
  [
    #if rs.len() > 0 [
      #grid(
        columns: (TAG_W, 1fr),
        column-gutter: TAG_GAP,
        row-gutter: 1.5pt,
        align: (right + top, left + top),
        ..rs,
      )
    ]
    #for c in cmds [
      // Sized to the line, not the page: a command that fits the text
      // block on one line copies out of the PDF as itself; one that wraps
      // gains a line break (at a space, or after a `/`) that a text-layer
      // copy cannot distinguish from the command's own characters. The
      // estimate is DejaVu Sans Mono's advance (1233/2048 em) against a
      // 460pt measure — under the narrowest paper's text block (A4 less
      // two 2.2cm margins ≈ 471pt) — clamped so short commands keep the
      // record size and very long ones wrap rather than shrink past
      // reading. Hyphenation is off so a wrap that does happen lands at a
      // space instead of inside a word like ``msDS-ManagedPassword``.
      #let n = str_of("command", c).len()
      #let sz = calc.max(4pt, calc.min(6.5pt, 460pt / (0.602 * n)))
      #block(above: 1pt)[
        #text(size: 6pt, fill: luma(35%), smallcaps(str_of("platform", c)))
        #linebreak()
        #text(font: ID_FONT, size: sz, hyphenate: false)[#str_of("command", c)]
      ]
    ]
  ]
}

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

  // (2) The second of the three statements, in the HEADER line. It used to sit
  // in a margin column beside the first row, which the record layout has no
  // room for; the header is the one place in the table that exists whatever
  // the sample size is, so a block whose cap is 0 still states its bound three
  // times rather than showing a bare rule over a terminal row.
  //
  // ``repeat: false`` is load-bearing, not tidiness: a typst header repeats on
  // every page its table covers, so one bounded block would state its sample
  // once per page. Measured with it removed: the 408-finding archive printed
  // 14 sample statements for 12 blocks, and a single 120-instance block
  // printed 5. That is the three-times rule turned into a claim a reader has
  // to reconcile -- on a photocopied page, a second sample statement with no
  // table under it. The existing three-times tests do NOT see this (their
  // tables are too short to break); ``test_a_table_that_spans_a_page_break_
  // states_its_sample_once`` is the pin that does.
  let cells = rows.map(f => table.cell(colspan: 2, record(f)))

  table(
    columns: (TAG_W, 1fr),
    column-gutter: TAG_GAP,
    // x: 0pt so the value column is exactly the width the bound computes
    // (text block less TAG_W less TAG_GAP). The terminal row overrides it
    // below.
    inset: (x: 0pt, y: 2.5pt),
    stroke: (x, y) => if y == 0 { (bottom: 0.5pt + luma(20%)) } else { none },
    table.header(
      repeat: false,
      table.cell(
        colspan: 2,
        text(size: 7pt)[
          #num(printed) of #num(total)
          #smallcaps(if bounded { "Sample" } else { "Complete" })
        ],
      ),
    ),
    ..cells,
    // (3) Terminal row: part of the table BODY, not a caption and not a
    // footnote, so a crop or a page break cannot separate it from the data.
    // The 1 pt dashed rule above it is a pattern break no other rule in this
    // document uses, so a truncated table is identifiable from a bad
    // photocopy of one page.
    table.hline(stroke: (paint: luma(20%), thickness: 1pt, dash: "dashed")),
    // The one cell that keeps a horizontal inset, and it is TYPOGRAPHY, not a
    // guard: it sets this sentence in from the records above it so a reader
    // sees where the data stops. The design this came from justified it as an
    // overflow fix; measured here, on the real 408-finding archive, the
    // terminal row reaches xMax 528.97 at x: 0pt and 508.82 at x: 4pt, against
    // a 532.9134 pt text block -- inside the block either way. Stated as what
    // it is, so nobody defends it as a bound it is not.
    table.cell(colspan: 2, inset: (x: 4pt), text(size: 8pt, if bounded [
      Showing #num(printed) of #num(total) #plural(total, "instance", "instances").
      The remaining #num(omitted) #plural(omitted, "is", "are") not listed in
      this document.
      #if EVIDENCE_NAMED [
        Complete set: #raw(EVIDENCE), rows filtered on query =
        #raw(query) and severity = #raw(tier)
        (#num(total) #plural(total, "row", "rows")).
      ] else [
        Complete set: not written by this run.
      ]
    ] else [
      All #num(total) #plural(total, "instance is", "instances are") listed.
    ])),
  )
}

// EVIDENCE is deliberately NOT named here. csv_reporter._plan_findings
// returns nothing when there are no findings, so a zero-findings run writes
// no findings.csv at all -- and this is the branch that named it most
// emphatically, in the deliverable where a false cross-reference is worst
// (Task 9's C2 ruling: worse than a substituted one). CHECKS is both true
// and the better citation here: with nothing found, "which checks ran" is
// the question an empty appendix raises, and report.json answers it for
// every check including the ones that came back empty.
#if BLOCKS.len() == 0 [
  No check recorded a finding, so this appendix has no instance tables. That
  is a statement about the #num(coverage_count("attempted")) checks that ran,
  not about the directory:
  #if CHECKS_NAMED [
    #raw(CHECKS) lists every check that was attempted, including every one
    that came back empty.
  ] else [
    Appendix B of this document lists every check that was attempted,
    including every one that came back empty.
  ]

  // Here TOO, not only in ``bound_statement``. An empty appendix is the one
  // place a reader has least to go on, and a disclosure that appears only
  // where there is something to disclose cannot be told apart from one that
  // was never written. The number is structurally 0 on this branch -- there
  // are no finding values to cut -- and stating it is what makes that
  // measured rather than assumed.
  #v(2pt)
  #abridgement_statement()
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

// ===========================================================================
// Appendix B --- Checks attempted (spec 5.6), and the list of what this tool
// does not check at all (spec 5.7(e)'s "out of catalogue").
//
// NEVER BOUNDED. A table that listed only the checks that found something
// could not answer "did you look at this?", which is the only question it
// exists for -- and the coverage panel's third column points here for its
// two largest reasons.
//
// Placed AFTER ``appendix_end`` on purpose: ``--pdf-appendix-pages`` is a
// budget for Appendix A's evidence sample, and letting an unbounded section
// spend that budget would shrink the sample to make room for a fixed-size
// table.
//
// Every row is derived, nothing here is prose: the check names and titles
// come from the query registry, the state from the run's own record of which
// identities it reached, and the failure kind from the recorded error. The
// kind only -- an error MESSAGE can carry a host or a path.
// ===========================================================================

#pagebreak()

= Appendix B --- Checks attempted

This tool ships #num(coverage_count("registered")) checks. Every one of them
is listed below with what this assessment did with it, whether it recorded
anything or not: a list of only the checks that found something cannot answer
"did you look at this?".
#if CHECKS_NAMED [
  #raw(CHECKS) carries the same list in machine-readable form.
] else [
  This run wrote no machine-readable copy of that list, so this table is the
  only place it exists.
]

// SHIPPED is not REGISTERED. ``--plugins`` loads out-of-tree checks into the
// same registry, so counting them as shipped made this paragraph say "31
// checks" on the same document whose executive page said "this run also
// executed 1 check this tool does not ship".
#if coverage_count("plugins") > 0 [
  This run also executed #num(coverage_count("plugins"))
  #plural(coverage_count("plugins"), "check", "checks") this tool does not
  ship. #plural(coverage_count("plugins"), "It is", "They are") listed below
  too, marked, and #plural(coverage_count("plugins"), "it is", "they are") not
  counted among the #num(coverage_count("registered")) above --- nothing in
  this document vouches for what #plural(coverage_count("plugins"), "it does", "they do").
]

#let check_state(row) = {
  let state = row.at("state", default: "")
  let count = int_of(row.at("count", default: 0))
  let kind = str_of("kind", row)
  if state == "found" {
    [#num(count) recorded]
  } else if state == "clean" {
    [Nothing recorded]
  } else if state == "failed" {
    [Did not deliver#if kind != "" [ (#kind)]]
  } else {
    [*Not run*]
  }
}

#block(width: 100%, {
  set text(size: 8.5pt, number-width: "tabular")
  table(
    columns: (auto, 1fr, auto),
    align: (left + top, left + top, right + top),
    inset: (x: 4pt, y: 2.5pt),
    stroke: (x, y) => if y == 0 { (bottom: 0.5pt + luma(20%)) } else { none },
    table.header([*Check*], [*What it looks for*], [*Result*]),
    ..CHECK_ROWS.map(row => (
      [#raw(str_of("name", row))],
      if row.at("shipped", default: true) == true {
        [#str_of("title", row)]
      } else {
        [*Not shipped with this tool.* #str_of("title", row)]
      },
      check_state(row),
    )).flatten(),
  )
})

== What this assessment does not check at all

This list is fixed. It is the same in every report this tool produces, it is
not narrowed for any engagement, and it is the reason the third column of the
coverage panel can never read zero. Each entry is a class of weakness no check
above sets out to find. Several entries name, in their own words, what this
assessment does look at nearby --- and that naming is the whole of it: outside
exactly what an entry says, nothing in this document, and nothing in the files
beside it, says anything about that entry in either direction.

#block(width: 100%, {
  set text(size: 8.5pt)
  list(tight: false, spacing: 0.5em, ..OUT_OF_CATALOGUE.map(item => [#render(item)]))
})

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
