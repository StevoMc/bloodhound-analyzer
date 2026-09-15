#set document(date: none)      // load-bearing: timestamp= is a no-op without it
#set text(hyphenate: false)    // an English pattern must never break an identifier
#let DATA = json(bytes(sys.inputs.at("payload")))   // bytes() is MANDATORY

#set page(margin: 2.2cm)
#set text(font: "Libertinus Serif", size: 10pt)
#show raw: set text(font: "DejaVu Sans Mono")

// Report data is a parsed JSON *value*, never re-entered as source: showing
// it below only ever prints characters, it is never compiled as markup.
#let render(value) = if type(value) == str { value } else { repr(value) }

#let findings = DATA.at("findings", default: ())
#let meta = DATA.at("meta", default: (:))

= BloodHound Analyzer --- Client Report

#if meta.len() > 0 [
  #for (key, value) in meta [
    *#key:* #render(value) \
  ]
]

== Findings

#if findings.len() == 0 [
  _No findings to report._
] else [
  #for f in findings [
    - #render(f)
  ]
]

// Task 8: the page-budget guard's marker. ``here().page()`` is the PHYSICAL
// page number at this point in the document — unlike ``counter(page)``,
// which a cover page's own numbering reset (Task 9) can put out of step
// with what a PDF viewer actually shows. Placed last, so its value is the
// document's total physical page count. Invisible: ``metadata`` never
// contributes to layout.
#context [#metadata(here().page()) <pgcount>]
