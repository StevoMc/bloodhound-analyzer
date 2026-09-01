"""HTML reporter — single self-contained, responsive, interactive report.

The output is a static document that works with JavaScript disabled
(every finding is server-rendered) but layers progressive enhancement
on top: live search, severity/query filters, click-to-sort, theme
toggle and a compact/full-width layout switch.

Security
--------
* All user-supplied strings are passed through :func:`html.escape` with
  ``quote=True`` before insertion into HTML (CWE-79).
* The embedded JSON payload is encoded with the standard ``<``/``>``/``&``
  and U+2028 / U+2029 escapes that make JSON safe to drop inside a
  ``<script>`` element.
* No external assets, scripts or fonts are loaded; the report runs
  fully offline behind the strictest CSP.
* ANSI/C1 escape sequences are stripped from every field, and the embedded
  JSON payload keeps its C1 bytes ``\\u``-escaped: ``cat report.html`` is as
  normal an operator workflow as ``cat report.md`` and must not hijack the
  terminal.
"""

from __future__ import annotations

import html as _html
import json
import math
import re
from dataclasses import asdict
from pathlib import Path
from typing import Any

from utils.findings import SCOPE_MATCHED, Finding, ReportContext, ReportSummary, scope_prose
from utils.reporters.base import (
    Reporter,
    atomic_write_text,
    json_safe,
    strip_ansi,
)

# ---------------------------------------------------------------------------
# Inline assets
# ---------------------------------------------------------------------------

_CSS = """
:root {
  color-scheme: light dark;
  --bg: #ffffff;
  --bg-alt: #f7f8fa;
  --bg-elev: #ffffff;
  --fg: #1c1f23;
  --fg-muted: #5b6370;
  --border: #e1e4e8;
  --border-strong: #c8ccd1;
  --accent: #2563eb;
  --accent-fg: #ffffff;
  --crit: #c81d25;
  --crit-bg: #fdecee;
  --high: #b64a06;
  --high-bg: #fcece0;
  --med: #8a6d0a;
  --med-bg: #fbf4dc;
  --low: #1f7a8c;
  --low-bg: #e3f3f6;
  --info: #1f6feb;
  --info-bg: #e7f0ff;
  --code-bg: #f1f3f5;
  --shadow: 0 1px 2px rgba(0,0,0,.04), 0 4px 16px rgba(0,0,0,.04);
  --radius: 8px;
  --content-max: 1400px;
}
@media (prefers-color-scheme: dark) {
  :root[data-theme="auto"] {
    --bg: #0d1117;
    --bg-alt: #161b22;
    --bg-elev: #161b22;
    --fg: #e6edf3;
    --fg-muted: #8b949e;
    --border: #30363d;
    --border-strong: #484f58;
    --accent: #58a6ff;
    --accent-fg: #0d1117;
    --crit: #ff6b74;
    --crit-bg: #2a1416;
    --high: #ffa657;
    --high-bg: #2a1c10;
    --med: #e3b341;
    --med-bg: #2a2410;
    --low: #56d4dd;
    --low-bg: #10262a;
    --info: #79c0ff;
    --info-bg: #11203b;
    --code-bg: #1c2128;
    --shadow: 0 1px 2px rgba(0,0,0,.5), 0 4px 16px rgba(0,0,0,.4);
  }
}
:root[data-theme="dark"] {
  --bg: #0d1117;
  --bg-alt: #161b22;
  --bg-elev: #161b22;
  --fg: #e6edf3;
  --fg-muted: #8b949e;
  --border: #30363d;
  --border-strong: #484f58;
  --accent: #58a6ff;
  --accent-fg: #0d1117;
  --crit: #ff6b74;
  --crit-bg: #2a1416;
  --high: #ffa657;
  --high-bg: #2a1c10;
  --med: #e3b341;
  --med-bg: #2a2410;
  --low: #56d4dd;
  --low-bg: #10262a;
  --info: #79c0ff;
  --info-bg: #11203b;
  --code-bg: #1c2128;
  --shadow: 0 1px 2px rgba(0,0,0,.5), 0 4px 16px rgba(0,0,0,.4);
}
:root[data-width="full"] { --content-max: 100%; }

* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
               "Helvetica Neue", Arial, sans-serif;
  background: var(--bg);
  color: var(--fg);
  line-height: 1.5;
  font-size: 15px;
  min-height: 100vh;
}
@media (prefers-reduced-motion: no-preference) {
  * { transition: background-color .15s ease, color .15s ease,
                  border-color .15s ease; }
}
code, .mono {
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo,
               Consolas, "Liberation Mono", monospace;
  font-size: .92em;
  background: var(--code-bg);
  padding: .05em .35em;
  border-radius: 4px;
}
a { color: var(--accent); text-decoration: none; }
a:hover, a:focus { text-decoration: underline; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

/* -- Layout ------------------------------------------------------------- */
.app {
  max-width: var(--content-max);
  margin: 0 auto;
  padding: 0 1.25rem 4rem;
}
header.top {
  position: sticky; top: 0; z-index: 20;
  background: var(--bg);
  border-bottom: 1px solid var(--border);
  backdrop-filter: saturate(140%) blur(8px);
}
header.top .inner {
  max-width: var(--content-max);
  margin: 0 auto;
  padding: .9rem 1.25rem;
  display: flex; flex-wrap: wrap; gap: .75rem; align-items: center;
}
.brand { font-weight: 700; font-size: 1.05rem; margin-right: auto; }
.brand small { color: var(--fg-muted); font-weight: 400; margin-left: .35rem; }

.toolbar { display: flex; gap: .5rem; flex-wrap: wrap; align-items: center; }
.toolbar .search {
  appearance: none;
  background: var(--bg-alt); color: var(--fg);
  border: 1px solid var(--border); border-radius: var(--radius);
  padding: .4rem .65rem; min-width: 14rem; font: inherit;
}
.toolbar .search:focus { border-color: var(--accent); }
.btn, .chip {
  appearance: none; cursor: pointer; font: inherit;
  background: var(--bg-alt); color: var(--fg);
  border: 1px solid var(--border); border-radius: var(--radius);
  padding: .35rem .7rem;
}
.btn:hover, .chip:hover { border-color: var(--border-strong); }
.chip[aria-pressed="true"] {
  background: var(--accent); color: var(--accent-fg); border-color: var(--accent);
}
.chip.crit[aria-pressed="true"] { background: var(--crit); border-color: var(--crit); color: #fff; }
.chip.high[aria-pressed="true"] { background: var(--high); border-color: var(--high); color: #fff; }
.chip.med[aria-pressed="true"]  { background: var(--med);  border-color: var(--med);  color: #000; }
.chip.low[aria-pressed="true"]  { background: var(--low);  border-color: var(--low);  color: #000; }
.chip.info[aria-pressed="true"] { background: var(--info); border-color: var(--info); color: #fff; }

/* -- Hero / totals ------------------------------------------------------ */
h1 { font-size: 1.6rem; margin: 1.5rem 0 .25rem; }
.subtitle { color: var(--fg-muted); margin: 0 0 1rem; }
.totals {
  display: grid; gap: .75rem;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  margin: 1rem 0 1.5rem;
}
.totals .card {
  background: var(--bg-elev); border: 1px solid var(--border);
  border-radius: var(--radius); padding: .85rem 1rem;
  box-shadow: var(--shadow);
}
.totals .card .num { font-size: 1.8rem; font-weight: 700; line-height: 1.1; }
.totals .card .lbl { color: var(--fg-muted); font-size: .9rem; }
.totals .card.crit .num { color: var(--crit); }
.totals .card.high .num { color: var(--high); }
.totals .card.med .num  { color: var(--med); }
.totals .card.low .num  { color: var(--low); }
.totals .card.info .num { color: var(--info); }

/* -- Sections ---------------------------------------------------------- */
section.panel {
  background: var(--bg-elev); border: 1px solid var(--border);
  border-radius: var(--radius); margin: 1.25rem 0;
  box-shadow: var(--shadow); overflow: hidden;
}
section.panel > header {
  padding: .8rem 1rem; border-bottom: 1px solid var(--border);
  display: flex; align-items: center; gap: .75rem; flex-wrap: wrap;
}
section.panel > header h2,
section.panel > header h3 { margin: 0; font-size: 1.05rem; }
section.panel > header .spacer { flex: 1; }
section.panel > .body { padding: .25rem 0; }
details.query-block > summary { list-style: none; cursor: pointer; }
details.query-block > summary::-webkit-details-marker { display: none; }
details.query-block > summary > header::before {
  content: "\\25B8"; display: inline-block; width: 1rem;
  color: var(--fg-muted); transition: transform .15s ease;
}
details.query-block[open] > summary > header::before { transform: rotate(90deg); }

/* -- Meta card -------------------------------------------------------- */
.meta-card { padding: 1rem 1.1rem 1.1rem; }
.meta-card .clusters {
  display: grid; gap: 1.1rem;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
}
.meta-cluster {
  background: var(--bg-alt);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: .85rem 1rem;
}
.meta-cluster h3 {
  margin: 0 0 .55rem;
  font-size: .72rem; font-weight: 700;
  text-transform: uppercase; letter-spacing: .08em;
  color: var(--fg-muted);
}
.meta-list { margin: 0; display: grid; gap: .35rem .9rem;
             grid-template-columns: minmax(7rem, auto) 1fr; }
.meta-list dt { color: var(--fg-muted); font-size: .85rem; align-self: center; }
.meta-list dd { margin: 0; font-weight: 500; word-break: break-word;
                font-variant-numeric: tabular-nums; }
.meta-list dd.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: .9em;
}
.meta-list dd.null { color: var(--fg-muted); font-weight: 400; }
.pill {
  display: inline-block; padding: .08rem .55rem; border-radius: 999px;
  font-size: .78rem; font-weight: 600;
  background: var(--bg-elev); border: 1px solid var(--border-strong);
  color: var(--fg);
}
.pill.yes { background: var(--info-bg); color: var(--info);
            border-color: var(--info); }
.pill.no  { background: var(--bg-alt); color: var(--fg-muted);
            border-color: var(--border); }
.pill.schema { background: var(--bg-elev); color: var(--fg-muted); }
.run-status {
  margin: 0 0 20px; padding: .7rem 1rem; border-radius: var(--radius);
  border: 1px solid var(--border); background: var(--bg-alt);
  color: var(--fg-muted); font-size: .92rem;
}
.run-status strong { color: var(--fg); }
.run-status.bad {
  border-color: var(--crit); background: var(--crit-bg); color: var(--fg);
}
.run-status.bad strong { color: var(--crit); }
.run-errors { margin: .55rem 0 0; padding-left: 1.2rem; }
.run-errors li { margin: .2rem 0; }
.hero-stat {
  display: inline-flex; align-items: baseline; gap: .35rem;
  margin-left: auto; padding: .15rem .65rem;
  background: var(--bg-alt); border: 1px solid var(--border);
  border-radius: 999px;
  font-variant-numeric: tabular-nums;
}
.hero-stat .num { font-weight: 700; }
.hero-stat .lbl { color: var(--fg-muted); font-size: .82rem; }
@media (max-width: 720px) {
  .meta-list { grid-template-columns: 1fr; gap: .15rem 0; }
  .meta-list dt { font-size: .75rem; text-transform: uppercase;
                  letter-spacing: .04em; }
  .meta-list dd { margin-bottom: .35rem; }
  .hero-stat { margin-left: 0; }
}

/* -- Tables ------------------------------------------------------------ */
.table-wrap { overflow-x: auto; }
table {
  width: 100%; border-collapse: collapse; font-size: .92rem;
}
th, td {
  padding: .55rem .75rem; text-align: left; vertical-align: top;
  border-bottom: 1px solid var(--border);
}
thead th {
  position: sticky; top: 0;
  background: var(--bg-alt); color: var(--fg);
  font-weight: 600; white-space: nowrap;
  border-bottom: 1px solid var(--border-strong);
}
th.sortable { cursor: pointer; user-select: none; }
th.sortable::after {
  content: " \\2195"; color: var(--fg-muted); font-size: .8em; opacity: .55;
}
th[aria-sort="ascending"]::after  { content: " \\2191"; opacity: 1; color: var(--accent); }
th[aria-sort="descending"]::after { content: " \\2193"; opacity: 1; color: var(--accent); }
tbody tr:hover { background: var(--bg-alt); }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }

/* Severity tags */
.sev {
  display: inline-block; padding: .1rem .55rem; border-radius: 999px;
  font-size: .78rem; font-weight: 600; text-transform: uppercase;
  letter-spacing: .03em;
}
.sev-critical { background: var(--crit-bg); color: var(--crit); }
.sev-high     { background: var(--high-bg); color: var(--high); }
.sev-medium   { background: var(--med-bg);  color: var(--med); }
.sev-low      { background: var(--low-bg);  color: var(--low); }
.sev-info     { background: var(--info-bg); color: var(--info); }

.badge {
  display: inline-block; padding: .05rem .45rem; margin: 0 .2rem .15rem 0;
  background: var(--bg-alt); color: var(--fg);
  border: 1px solid var(--border); border-radius: 999px; font-size: .78rem;
}
.bar {
  --pct: 0%;
  height: .5rem; width: 6rem; max-width: 100%;
  background: var(--bg-alt); border-radius: 999px; overflow: hidden;
  position: relative;
}
.bar > span {
  position: absolute; inset: 0 auto 0 0;
  width: var(--pct); background: var(--accent);
}
.bar.crit > span { background: var(--crit); }
.bar.high > span { background: var(--high); }
.bar.med > span  { background: var(--med); }
.bar.low > span  { background: var(--low); }
.bar.info > span { background: var(--info); }

.extra {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: .82em; white-space: pre-wrap; max-width: 32rem;
  color: var(--fg-muted);
}

.empty {
  padding: 2rem 1rem; text-align: center; color: var(--fg-muted);
}
.empty.hero {
  margin: 2rem 0; border: 1px dashed var(--border); border-radius: var(--radius);
  background: var(--bg-elev);
}

.hidden { display: none !important; }
.muted-small { color: var(--fg-muted); font-size: .85rem; }
.muted { color: var(--fg-muted); }

/* -- Section count badges (live) --------------------------------------- */
.section-count {
  display: inline-block; min-width: 1.5rem; padding: .05rem .55rem;
  background: var(--bg-alt); color: var(--fg-muted);
  border: 1px solid var(--border); border-radius: 999px;
  font-size: .78rem; font-variant-numeric: tabular-nums;
}

/* -- Skip-link & noscript --------------------------------------------- */
.skip-link {
  position: absolute; left: -9999px; top: .5rem;
  background: var(--accent); color: var(--accent-fg);
  padding: .5rem .9rem; border-radius: var(--radius);
  font-weight: 600; z-index: 100;
}
.skip-link:focus { left: 1rem; outline: 2px solid var(--accent-fg); }
.noscript-banner {
  margin: 1rem 0; padding: .75rem 1rem;
  background: var(--info-bg); color: var(--info);
  border: 1px solid var(--info); border-radius: var(--radius);
}

/* -- Toast confirmation ------------------------------------------------ */
.toast {
  position: fixed; bottom: 1.5rem; left: 50%; transform: translateX(-50%);
  background: var(--fg); color: var(--bg);
  padding: .55rem 1rem; border-radius: var(--radius);
  box-shadow: var(--shadow); z-index: 200;
  opacity: 0; pointer-events: none;
  transition: opacity .2s ease;
}
.toast.show { opacity: 1; }

/* Sortable TH renders as keyboard-activatable button-like control */
th.sortable { cursor: pointer; }
th.sortable:focus-visible { outline-offset: -2px; }

/* -- Mobile: tables become labelled cards ------------------------------ */
@media (max-width: 720px) {
  header.top .inner { padding: .6rem .9rem; }
  .toolbar .search { min-width: 0; flex: 1 1 100%; }
  table.findings, table.findings thead, table.findings tbody,
  table.findings tr, table.findings th, table.findings td {
    display: block; width: 100%;
  }
  table.findings thead { display: none; }
  table.findings tr {
    border: 1px solid var(--border); border-radius: var(--radius);
    margin: .5rem .75rem; padding: .5rem .25rem; background: var(--bg-elev);
  }
  table.findings td {
    border: none; padding: .25rem .75rem;
    display: grid; grid-template-columns: 7rem 1fr; gap: .5rem;
  }
  table.findings td::before {
    content: attr(data-label);
    color: var(--fg-muted); font-size: .78rem; text-transform: uppercase;
    letter-spacing: .04em; align-self: center;
  }
  table.findings td:empty { display: none; }
}

@media print {
  header.top, .toolbar, .btn, .chip { display: none !important; }
  section.panel { break-inside: avoid; box-shadow: none; }
  body { background: #fff; color: #000; }
}
"""

# Progressive-enhancement script. Disabled-JS users still get the
# server-rendered tables. Inline IIFE; no globals leaked.
_JS = r"""
(() => {
  const root = document.documentElement;
  const STORAGE = { theme: 'bha-theme', width: 'bha-width' };

  // --- Theme & layout persistence -----------------------------------------
  try {
    const savedTheme = localStorage.getItem(STORAGE.theme) || 'auto';
    const savedWidth = localStorage.getItem(STORAGE.width) || 'compact';
    root.dataset.theme = savedTheme;
    root.dataset.width = savedWidth;
  } catch (_) { /* localStorage may be blocked */ }

  const themeBtn = document.getElementById('theme-toggle');
  const widthBtn = document.getElementById('width-toggle');
  const updateThemeLabel = () => {
    const t = root.dataset.theme;
    themeBtn.textContent = t === 'auto' ? 'Theme: Auto'
      : t === 'dark' ? 'Theme: Dark' : 'Theme: Light';
  };
  const updateWidthLabel = () => {
    widthBtn.textContent = root.dataset.width === 'full'
      ? 'Layout: Full-width' : 'Layout: Compact';
  };
  if (themeBtn) {
    updateThemeLabel();
    themeBtn.addEventListener('click', () => {
      const order = ['auto', 'light', 'dark'];
      const next = order[(order.indexOf(root.dataset.theme) + 1) % order.length];
      root.dataset.theme = next;
      try { localStorage.setItem(STORAGE.theme, next); } catch (_) {}
      updateThemeLabel();
    });
  }
  if (widthBtn) {
    updateWidthLabel();
    widthBtn.addEventListener('click', () => {
      const next = root.dataset.width === 'full' ? 'compact' : 'full';
      root.dataset.width = next;
      try { localStorage.setItem(STORAGE.width, next); } catch (_) {}
      updateWidthLabel();
    });
  }

  // --- Filtering ----------------------------------------------------------
  const search = document.getElementById('search');
  const sevChips = document.querySelectorAll('.chip[data-sev]');
  const queryFilter = document.getElementById('query-filter');
  const counter = document.getElementById('result-count');
  const sections = document.querySelectorAll('section.panel.query');
  const state = { q: '', sev: 'all', query: 'all' };

  const apply = () => {
    let visible = 0, total = 0;
    const needle = state.q.trim().toLowerCase();
    sections.forEach(sec => {
      const secName = sec.dataset.query;
      const secMatchesQuery = state.query === 'all' || state.query === secName;
      let rowsShown = 0;
      let rowsTotal = 0;
      sec.querySelectorAll('tbody tr').forEach(tr => {
        total++; rowsTotal++;
        const sev = tr.dataset.sev;
        const text = tr.dataset.search || '';
        const sevOk = state.sev === 'all' || state.sev === sev;
        const textOk = !needle || text.includes(needle);
        const show = secMatchesQuery && sevOk && textOk;
        tr.classList.toggle('hidden', !show);
        if (show) { rowsShown++; visible++; }
      });
      const badge = sec.querySelector('.section-count');
      if (badge) {
        badge.textContent = rowsShown === rowsTotal
          ? `${rowsTotal}` : `${rowsShown} / ${rowsTotal}`;
      }
      const empty = sec.querySelector('.empty.no-match');
      if (empty) empty.classList.toggle('hidden', rowsShown !== 0);
      sec.classList.toggle('hidden', !secMatchesQuery || rowsShown === 0);
    });
    if (counter) {
      counter.textContent = visible === total
        ? `${total} finding${total === 1 ? '' : 's'}`
        : `${visible} of ${total} findings`;
    }
  };

  // --- Collapse / expand all ---------------------------------------------
  document.getElementById('expand-all')?.addEventListener('click', () => {
    document.querySelectorAll('details.query-block').forEach(d => d.open = true);
  });
  document.getElementById('collapse-all')?.addEventListener('click', () => {
    document.querySelectorAll('details.query-block').forEach(d => d.open = false);
  });

  // --- Sortable tables (mouse + keyboard) --------------------------------
  document.querySelectorAll('table.sortable').forEach(table => {
    const headers = table.querySelectorAll('th.sortable');
    const sortBy = (th, idx) => {
      const dir = th.getAttribute('aria-sort') === 'ascending'
        ? 'descending' : 'ascending';
      headers.forEach(h => h.removeAttribute('aria-sort'));
      th.setAttribute('aria-sort', dir);
      const tbody = table.tBodies[0];
      const rows = Array.from(tbody.rows);
      const numeric = th.classList.contains('num');
      rows.sort((a, b) => {
        const av = a.cells[idx]?.dataset.sort ?? a.cells[idx]?.textContent ?? '';
        const bv = b.cells[idx]?.dataset.sort ?? b.cells[idx]?.textContent ?? '';
        const cmp = numeric
          ? (parseFloat(av) || 0) - (parseFloat(bv) || 0)
          : av.localeCompare(bv, undefined, { numeric: true, sensitivity: 'base' });
        return dir === 'ascending' ? cmp : -cmp;
      });
      rows.forEach(r => tbody.appendChild(r));
    };
    headers.forEach((th, idx) => {
      th.tabIndex = 0;
      th.setAttribute('role', 'button');
      th.addEventListener('click', () => sortBy(th, idx));
      th.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault(); sortBy(th, idx);
        }
      });
    });
  });

  // --- URL hash state (shareable filtered links) --------------------------
  const readHash = () => {
    const h = (location.hash || '').replace(/^#/, '');
    if (!h) return;
    const params = new URLSearchParams(h);
    if (params.has('search') && search) {
      search.value = params.get('search'); state.q = search.value;
    }
    if (params.has('sev')) {
      state.sev = params.get('sev');
      sevChips.forEach(c => c.setAttribute('aria-pressed',
        String(c.dataset.sev === state.sev)));
    }
    if (params.has('q') && queryFilter) {
      queryFilter.value = params.get('q'); state.query = queryFilter.value;
    }
  };
  const writeHash = () => {
    const params = new URLSearchParams();
    if (state.q) params.set('search', state.q);
    if (state.sev !== 'all') params.set('sev', state.sev);
    if (state.query !== 'all') params.set('q', state.query);
    const s = params.toString();
    const newHash = s ? '#' + s : '';
    if (newHash !== location.hash) {
      history.replaceState(null, '', location.pathname + location.search + newHash);
    }
  };
  // Wrap apply() to also persist hash.
  const baseApply = apply;
  const wrappedApply = () => { baseApply(); writeHash(); };
  // Re-bind handlers to the wrapped version.
  if (search) search.oninput = e => { state.q = e.target.value; wrappedApply(); };
  sevChips.forEach(chip => chip.onclick = () => {
    state.sev = chip.dataset.sev;
    sevChips.forEach(c => c.setAttribute('aria-pressed',
      String(c.dataset.sev === state.sev)));
    wrappedApply();
  });
  if (queryFilter) queryFilter.onchange = e => {
    state.query = e.target.value; wrappedApply();
  };
  window.addEventListener('hashchange', () => { readHash(); baseApply(); });

  // --- Toast helper -------------------------------------------------------
  const toast = document.getElementById('toast');
  const showToast = msg => {
    if (!toast) return;
    toast.textContent = msg;
    toast.classList.add('show');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => toast.classList.remove('show'), 1800);
  };

  // --- Copy filtered findings as JSON ------------------------------------
  document.getElementById('copy-json')?.addEventListener('click', async () => {
    const dataNode = document.getElementById('bha-data');
    if (!dataNode) return;
    let parsed;
    try { parsed = JSON.parse(dataNode.textContent); }
    catch (_) { showToast('Copy failed'); return; }
    const visibleRows = document.querySelectorAll('section.panel.query tbody tr:not(.hidden)');
    // Position in parsed.findings, emitted server-side as data-finding-index.
    // Rebuilding a key from the payload fields silently dropped every finding
    // whose AD data carried an escape byte: the rendered attributes are
    // ANSI-stripped and the payload keeps the raw bytes, so they never matched.
    const want = new Set();
    visibleRows.forEach(r => {
      const i = r.dataset.findingIndex;
      if (i !== undefined) want.add(Number(i));
    });
    const filtered = {
      schema_version: parsed.schema_version,
      meta: parsed.meta,
      findings: (parsed.findings || []).filter((_f, i) => want.has(i)),
    };
    const text = JSON.stringify(filtered, null, 2);
    const got = filtered.findings.length;
    try {
      await navigator.clipboard.writeText(text);
      // Never report a short copy as a plain success: silent evidence loss is
      // exactly what the key-based mapping did.
      showToast(got === visibleRows.length
        ? `Copied ${got} finding(s)`
        : `Copied ${got} of ${visibleRows.length} finding(s)`);
    } catch (_) {
      showToast('Clipboard blocked');
    }
  });

  // --- Keyboard shortcuts -------------------------------------------------
  document.addEventListener('keydown', e => {
    const tag = (e.target?.tagName || '').toLowerCase();
    const typing = tag === 'input' || tag === 'textarea' || tag === 'select';
    if (e.key === '/' && !typing) {
      e.preventDefault(); search?.focus(); search?.select();
    } else if (e.key === 'Escape' && search && document.activeElement === search) {
      search.value = ''; state.q = ''; wrappedApply();
    } else if (!typing && (e.key === 'e' || e.key === 'E')) {
      document.querySelectorAll('details.query-block').forEach(d => d.open = true);
    } else if (!typing && (e.key === 'c' || e.key === 'C')) {
      document.querySelectorAll('details.query-block').forEach(d => d.open = false);
    }
  });

  readHash();
  wrappedApply();
})();
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _esc(value: object) -> str:
    """HTML-escape ``value`` after str() with quote escaping enabled."""
    # ANSI first, for the same reason the Markdown encoder does it: html.escape
    # leaves ESC/BEL/C1 untouched, so `cat report.html` on a report built from
    # hostile AD names cleared the screen and rewrote the window title.
    return _html.escape("" if value is None else strip_ansi(str(value)), quote=True)


# ensure_ascii=False lets the C1 block through raw; a JSON \u escape is
# semantically identical, so the payload survives and the file does not.
_C1_RE = re.compile(r"[\x80-\x9f]")


def _safe_json(payload: Any) -> str:
    """Encode ``payload`` so it can be embedded inside a ``<script>`` tag.

    ``json.dumps`` does not escape ``<`` / ``>`` / ``&`` nor the
    line-separator code points; both are required to avoid HTML parser
    confusion (and to satisfy the XSS-escape unit test that asserts the
    literal substring ``<script>alert(1)</script>`` never appears in the
    rendered document).
    """
    try:
        raw = json.dumps(json_safe(payload), default=str, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        # R3(c): this was the one unguarded dumps in the module, so a single
        # unencodable field cost the whole document. The visible tables are
        # server-rendered and unaffected, so degrade the payload instead.
        raw = json.dumps(
            json_safe(payload), default=repr, ensure_ascii=False, separators=(",", ":")
        )
    # json.dumps already escapes everything below U+0020 (ESC and BEL
    # included); ensure_ascii=False lets the C1 block through raw, and those
    # are live control bytes when the file is cat-ed.
    return _C1_RE.sub(
        lambda m: f"\\u{ord(m.group()):04x}",
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029"),
    )


# Maps a severity tier onto its CSS suffix. Unknown tiers fall back to the
# least-alarming "info" styling rather than borrowing "critical" red.
_SEV_SUFFIX: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}
# The short class token used by ``.bar.<x>`` / ``.chip.<x>`` / ``.card.<x>``.
_SEV_SHORT: dict[str, str] = {
    "critical": "crit",
    "high": "high",
    "medium": "med",
    "low": "low",
    "info": "info",
}


def _sev_class(sev: str) -> str:
    return f"sev-{_SEV_SUFFIX.get(sev, 'info')}"


def _sev_short(sev: str) -> str:
    return _SEV_SHORT.get(sev, "info")


def _flag_badges(flags: tuple[str, ...]) -> str:
    return "".join(f"<span class='badge'>{_esc(fl)}</span>" for fl in flags)


def _extra_json(extra: object) -> str:
    """Serialise ``extra`` for display, degrading instead of raising.

    A non-str key or an unserialisable value must cost one cell, not the
    whole report; CSV and Markdown already degraded here and HTML did not.
    """
    if not extra:
        return ""
    try:
        return json.dumps(json_safe(extra), default=str, sort_keys=True)
    except (TypeError, ValueError):
        return str(extra)


def _extra_cell(extra: object) -> str:
    text = _extra_json(extra)
    if not text:
        return ""
    return f"<span class='extra'>{_esc(text)}</span>"


def _search_blob(f: Finding) -> str:
    """Lower-cased haystack used by the JS free-text filter."""
    # Each part is stripped *before* joining: " " (0x20) is a CSI intermediate
    # byte, so stripping the joined blob let a trailing "\x1b[" in one field eat
    # the separator and the first character of the next. The Source cell still
    # rendered "WS01.CORP.LOCAL" while typing "ws01" hid the row, and Copy JSON
    # then correctly omitted a finding the analyst could see.
    parts = [
        f.query,
        f.severity,
        f.title,
        f.source,
        f.target,
        f.domain,
        f.detail,
        " ".join(strip_ansi(flag) for flag in f.flags),
        _extra_json(f.extra),
    ]
    return " ".join(strip_ansi(p) for p in parts if p).lower()


# ---------------------------------------------------------------------------
# Section renderers
# ---------------------------------------------------------------------------


def _toolbar(report: ReportSummary) -> str:
    queries = [r.query for r in report.queries]
    options = "".join(f"<option value='{_esc(q)}'>{_esc(q)}</option>" for q in queries)
    select = (
        (
            "<select id='query-filter' class='btn' aria-label='Filter by query'>"
            "<option value='all'>All queries</option>"
            f"{options}</select>"
        )
        if queries
        else ""
    )
    return (
        "<header class='top'><div class='inner'>"
        "<div class='brand'>BloodHound Analyzer "
        "<small>Findings report</small></div>"
        "<div class='toolbar' role='toolbar' aria-label='Report controls'>"
        "<input type='search' id='search' class='search' "
        "placeholder='Search findings…' aria-label='Search findings'>"
        "<button class='chip' data-sev='all' aria-pressed='true' type='button'>"
        "All</button>"
        "<button class='chip crit' data-sev='critical' aria-pressed='false' "
        "type='button'>Critical</button>"
        "<button class='chip high' data-sev='high' aria-pressed='false' "
        "type='button'>High</button>"
        "<button class='chip med' data-sev='medium' aria-pressed='false' "
        "type='button'>Medium</button>"
        "<button class='chip low' data-sev='low' aria-pressed='false' "
        "type='button'>Low</button>"
        "<button class='chip info' data-sev='info' aria-pressed='false' "
        "type='button'>Info</button>"
        f"{select}"
        "<button class='btn' id='expand-all' type='button' "
        "title='Expand all (e)'>Expand all</button>"
        "<button class='btn' id='collapse-all' type='button' "
        "title='Collapse all (c)'>Collapse all</button>"
        "<button class='btn' id='copy-json' type='button' "
        "title='Copy currently visible findings as JSON'>Copy JSON</button>"
        "<span id='result-count' class='muted-small' aria-live='polite'></span>"
        "<button class='btn' id='width-toggle' type='button'>Layout</button>"
        "<button class='btn' id='theme-toggle' type='button'>Theme</button>"
        "</div></div></header>"
    )


# (tier, short-class, card label), most-severe first — the order the hero
# cards and the summary table's per-tier columns both render in.
_TIER_CARDS: tuple[tuple[str, str, str], ...] = (
    ("critical", "crit", "Critical findings"),
    ("high", "high", "High findings"),
    ("medium", "med", "Medium findings"),
    ("low", "low", "Low findings"),
    ("info", "info", "Informational findings"),
)


def _hero(report: ReportSummary) -> str:
    totals = report.severity_totals()
    total = report.total_findings
    cards = "".join(
        f"<div class='card {short}'><div class='num'>{totals[tier]}</div>"
        f"<div class='lbl'>{label}</div></div>"
        for tier, short, label in _TIER_CARDS
    )
    # critical and informational always lead/trail for back-compat with the v2
    # prose; the three middle tiers are named only when non-zero so a clean run
    # still reads "N critical and M informational findings".
    middle = ", ".join(
        f"{count} {word}"
        for count, word in (
            (report.high_total, "high"),
            (report.medium_total, "medium"),
            (report.low_total, "low"),
        )
        if count
    )
    lead = f"{report.critical_total} critical"
    if middle:
        lead = f"{lead}, {middle},"
    return (
        "<h1>Findings overview</h1>"
        "<p class='subtitle'>"
        f"{lead} and {report.info_total} "
        f"informational findings across {len(report.queries)} "
        "queries with hits.</p>"
        "<section class='totals' aria-label='Totals'>"
        f"{cards}"
        f"<div class='card'><div class='num'>{len(report.queries)}</div>"
        "<div class='lbl'>Queries with findings</div></div>"
        f"<div class='card'><div class='num'>{total}</div>"
        "<div class='lbl'>Total findings</div></div>"
        "</section>"
    )


def _status_banner(report: ReportSummary) -> str:
    """Banner above every table: did this run actually see the whole graph?

    Rendered for a clean run too — a banner that only appears when something
    broke is indistinguishable from a reporter that forgot to write one. It
    carries no ``data-finding-key``/``data-sev`` attribute and no ``<tr>``, so
    the filter and Copy-JSON machinery never mistakes it for a finding.
    """
    status = report.run_status()
    complete = bool(status["complete"])
    truncated = (
        " Display was truncated; every finding is still recorded." if status["truncated"] else ""
    )
    if complete:
        headline = "Run status: complete"
        detail = (
            f"{status['queries_succeeded']} of {status['queries_attempted']} "
            f"attempted queries succeeded.{truncated}"
        )
    else:
        headline = "Run status: INCOMPLETE"
        detail = (
            f"{status['queries_failed']} of {status['queries_attempted']} attempted "
            "queries could not deliver their rows, so the totals below are a floor, "
            f"not a clean-domain result.{truncated}"
        )
    items = "".join(
        f"<li><code>{_esc(e.query)}</code> "
        f"<span class='badge'>{_esc(e.kind)}</span> {_esc(e.message)}</li>"
        for e in report.errors
    )
    errors = f"<ul class='run-errors'>{items}</ul>" if items else ""
    return (
        f"<section class='run-status{'' if complete else ' bad'}' "
        f"role='status' aria-label='Run status'>"
        f"<strong>{_esc(headline)}</strong> <span>{_esc(detail)}</span>{errors}"
        "</section>"
    ) + _scope_banner(report)


def _scope_banner(report: ReportSummary) -> str:
    """Second banner: what ``--domain`` actually selected.

    Its own section rather than a clause of the run-status one, because the two
    facts are independent — every query can succeed against a filter that
    matched no domain at all. Reuses the run-status classes so a scope miss is
    as loud as an outage, and carries no ``data-finding-key``/``<tr>`` so the
    filter and Copy-JSON machinery never mistakes it for a finding.
    """
    m = report.meta
    if m is None or not m.domain_filter:
        return ""
    # ``_esc`` before interpolation, not after: the wording is a constant of this
    # process and the filter is the only value in the sentence an attacker — or a
    # library caller bypassing the CLI allow-list — can influence.
    headline, detail = scope_prose(report.scope_state, _esc(m.domain_filter))
    bad = "" if report.scope_state == SCOPE_MATCHED else " bad"
    return (
        f"<section class='run-status run-scope{bad}' "
        f"role='status' aria-label='Domain scope'>"
        f"<strong>Domain scope: {headline}</strong> <span>{detail}</span>"
        "</section>"
    )


def _fmt_duration(seconds: float) -> str:
    """Friendly duration: "850 ms", "6.34 s", "1 m 12 s", "1 h 04 m 12 s"."""
    # int(round(nan)) raises ValueError and int(round(inf)) OverflowError,
    # either of which aborted the whole render for one unrenderable field.
    if not math.isfinite(seconds):
        return "\u2014"
    if seconds < 1:
        return f"{int(round(seconds * 1000))} ms"
    if seconds < 60:
        return f"{seconds:.2f} s"
    if seconds < 3600:
        m, s = divmod(int(round(seconds)), 60)
        return f"{m} m {s:02d} s"
    h, rem = divmod(int(round(seconds)), 3600)
    m, s = divmod(rem, 60)
    return f"{h} h {m:02d} m {s:02d} s"


def _time_el(iso: str) -> str:
    """Semantic <time> element. ``iso`` is shown verbatim; the browser
    can use the ``datetime`` attribute for tooling / a11y."""
    if not iso:
        return ""
    return f"<time datetime='{_esc(iso)}'>{_esc(iso)}</time>"


def _meta_section(report: ReportSummary) -> str:
    if report.meta is None:
        return ""
    m = report.meta

    def _row(
        label: str, value: str, *, mono: bool = False, null: bool = False, raw: bool = False
    ) -> str:
        cls = []
        if mono:
            cls.append("mono")
        if null:
            cls.append("null")
        cls_attr = f" class='{' '.join(cls)}'" if cls else ""
        body = value if raw else _esc(value)
        return f"<dt>{_esc(label)}</dt><dd{cls_attr}>{body}</dd>"

    heavy_pill = (
        "<span class='pill yes'>Yes</span>" if m.heavy else "<span class='pill no'>No</span>"
    )
    schema_pill = f"<span class='pill schema'>v{_esc(m.schema_version)}</span>"
    domain_value = (
        _row("Domain filter", m.domain_filter, mono=True)
        if m.domain_filter
        else _row("Domain filter", "—", null=True)
    )
    limit_value = (
        _row("Row limit", "unlimited", null=True)
        if m.limit is None
        else _row("Row limit", f"{m.limit:,}")
    )
    # Omitted entirely (not a "—" placeholder) when no selection was made:
    # unlike domain filter, most runs never touch --only/--skip, and a "None"
    # row on every single report would bury the runs where it actually matters.
    only_value = _row("Only", ", ".join(m.only), mono=True) if m.only else ""
    skip_value = _row("Skip", ", ".join(m.skip), mono=True) if m.skip else ""

    timing = (
        "<section class='meta-cluster' aria-label='Timing'>"
        "<h3>Timing</h3>"
        "<dl class='meta-list'>"
        f"{_row('Started', _time_el(m.started_at), raw=True)}"
        f"{_row('Finished', _time_el(m.finished_at), raw=True)}"
        f"{_row('Duration', _fmt_duration(m.duration_seconds))}"
        "</dl></section>"
    )
    connection = (
        "<section class='meta-cluster' aria-label='Connection'>"
        "<h3>Connection</h3>"
        "<dl class='meta-list'>"
        f"{_row('Bolt URL', m.bolt_url, mono=True)}"
        f"{domain_value}"
        f"{_row('Heavy queries', heavy_pill, raw=True)}"
        f"{limit_value}"
        f"{only_value}"
        f"{skip_value}"
        "</dl></section>"
    )
    environment = (
        "<section class='meta-cluster' aria-label='Environment'>"
        "<h3>Environment</h3>"
        "<dl class='meta-list'>"
        f"{_row('Tool version', m.tool_version, mono=True)}"
        f"{_row('Host', m.host, mono=True)}"
        f"{_row('Schema version', schema_pill, raw=True)}"
        "</dl></section>"
    )

    hero = (
        "<span class='hero-stat' aria-label='Run duration'>"
        f"<span class='num'>{_esc(_fmt_duration(m.duration_seconds))}</span>"
        "<span class='lbl'>run time</span></span>"
    )
    return (
        "<section class='panel' aria-labelledby='meta-h'>"
        f"<header><h2 id='meta-h'>Run metadata</h2>{hero}</header>"
        "<div class='body meta-card'><div class='clusters'>"
        f"{timing}{connection}{environment}"
        "</div></div>"
        "</section>"
    )


def _summary_section(report: ReportSummary) -> str:
    if not report.queries:
        return (
            "<section class='panel'><header><h2>Summary</h2></header>"
            "<div class='empty body'>No findings recorded.</div></section>"
        )
    top = max((r.count for r in report.queries), default=1) or 1
    rows: list[str] = []
    for r in report.queries:
        pct = int(round(100 * r.count / top))
        bar_class = f"bar {_sev_short(r.severity)}"
        tier_cells = "".join(
            f"<td class='num' data-label='{label.split(' ')[0]}' "
            f"data-sort='{getattr(r, tier)}'>{getattr(r, tier)}</td>"
            for tier, _short, label in _TIER_CARDS
        )
        rows.append(
            "<tr>"
            f"<td data-label='Severity' data-sort='{_esc(r.severity)}'>"
            f"<span class='sev {_sev_class(r.severity)}'>{_esc(r.severity)}</span>"
            "</td>"
            f"<td data-label='Query' data-sort='{_esc(r.query)}'>"
            f"<a href='#q-{_esc(r.query)}'><code>{_esc(r.query)}</code></a></td>"
            f"{tier_cells}"
            f"<td class='num' data-label='Total' data-sort='{r.count}'>"
            f"<strong>{r.count}</strong></td>"
            f"<td data-label='Share'>"
            f"<div class='{bar_class}' style='--pct:{pct}%' "
            f"role='img' aria-label='{pct} percent'><span></span></div></td>"
            "</tr>"
        )
    body = "\n".join(rows)
    tier_headers = "".join(
        f"<th scope='col' class='sortable num'>{label.split(' ')[0]}</th>"
        for _tier, _short, label in _TIER_CARDS
    )
    return (
        "<section class='panel' aria-labelledby='summary-h'>"
        "<header><h2 id='summary-h'>Summary</h2>"
        "<span class='spacer'></span>"
        "<small class='muted-small'>Click a column header to sort</small>"
        "</header>"
        "<div class='table-wrap body'>"
        "<table class='sortable summary-table'>"
        "<thead><tr>"
        "<th scope='col' class='sortable'>Severity</th>"
        "<th scope='col' class='sortable'>Query</th>"
        f"{tier_headers}"
        "<th scope='col' class='sortable num'>Total</th>"
        "<th scope='col'>Share</th>"
        "</tr></thead>"
        f"<tbody>{body}</tbody>"
        "</table></div></section>"
    )


def _findings_section(findings: tuple[Finding, ...]) -> str:
    if not findings:
        return ""
    parts: list[str] = []
    # Same first-seen grouping as group_by_query, carrying each finding's
    # position in ``findings`` — the index the "Copy JSON" button needs to map
    # a visible row onto its entry in the #bha-data payload.
    grouped: dict[str, list[tuple[int, Finding]]] = {}
    for position, finding in enumerate(findings):
        grouped.setdefault(finding.query, []).append((position, finding))
    for query, items in grouped.items():
        sev = items[0][1].severity
        rows: list[str] = []
        for position, f in items:
            blob = _esc(_search_blob(f))
            target_cell = f"<code>{_esc(f.target)}</code>" if f.target else ""
            # Rendered identity of the row, for tooling that reads the DOM. It
            # is ANSI-stripped like every other rendered field, so it must not
            # be matched against the payload, which keeps the raw bytes.
            # Stripped per component for the same reason: a field ending in a
            # lone ESC otherwise swallowed the "\x1f" that separates it from the
            # next, merging two fields into one ambiguous key.
            fkey = _esc(
                "\x1f".join(
                    strip_ansi(v) for v in (f.query, f.severity, f.title, f.source, f.target)
                )
            )
            rows.append(
                f"<tr data-sev='{_esc(f.severity)}' data-search='{blob}' "
                f"data-finding-key='{fkey}' data-finding-index='{position}'>"
                f"<td data-label='Severity' data-sort='{_esc(f.severity)}'>"
                f"<span class='sev {_sev_class(f.severity)}'>"
                f"{_esc(f.severity)}</span></td>"
                f"<td data-label='Title' data-sort='{_esc(f.title)}'>"
                f"{_esc(f.title)}</td>"
                f"<td data-label='Source' data-sort='{_esc(f.source)}'>"
                f"<code>{_esc(f.source)}</code></td>"
                f"<td data-label='Target' data-sort='{_esc(f.target)}'>"
                f"{target_cell}</td>"
                f"<td data-label='Domain' data-sort='{_esc(f.domain)}'>"
                f"{_esc(f.domain)}</td>"
                f"<td data-label='Flags'>{_flag_badges(f.flags)}</td>"
                f"<td data-label='Detail'>{_esc(f.detail)}</td>"
                f"<td data-label='Extra'>{_extra_cell(f.extra)}</td>"
                "</tr>"
            )
        body = "\n".join(rows)
        parts.append(
            f"<section class='panel query' id='q-{_esc(query)}' "
            f"data-query='{_esc(query)}' role='region' "
            f"aria-labelledby='qh-{_esc(query)}'>"
            "<details class='query-block' open>"
            "<summary><header>"
            f"<h3 id='qh-{_esc(query)}'><code>{_esc(query)}</code> "
            f"<span class='sev {_sev_class(sev)}'>{_esc(sev)}</span> "
            f"<span class='section-count' aria-label='visible findings'>"
            f"{len(items)}</span> "
            f"<small class='muted-small'>finding(s)</small></h3>"
            "</header></summary>"
            "<div class='table-wrap body'>"
            "<table class='sortable findings'>"
            "<thead><tr>"
            "<th scope='col' class='sortable'>Severity</th>"
            "<th scope='col' class='sortable'>Title</th>"
            "<th scope='col' class='sortable'>Source</th>"
            "<th scope='col' class='sortable'>Target</th>"
            "<th scope='col' class='sortable'>Domain</th>"
            "<th scope='col'>Flags</th>"
            "<th scope='col' class='sortable'>Detail</th>"
            "<th scope='col'>Extra</th>"
            "</tr></thead>"
            f"<tbody>{body}</tbody>"
            "</table>"
            "<div class='empty no-match hidden'>"
            "No findings match the current filters.</div>"
            "</div></details></section>"
        )
    return "\n".join(parts)


def _data_payload(report: ReportSummary) -> str:
    """Embed the raw report (including meta) as JSON so power-users can
    inspect / re-process it from the browser console without re-fetching
    the ``report.json`` sidecar.
    """
    payload: dict[str, Any] = {
        "schema_version": report.schema_version,
        "summary": {
            "critical_total": report.critical_total,
            "high_total": report.high_total,
            "medium_total": report.medium_total,
            "low_total": report.low_total,
            "info_total": report.info_total,
            "total": report.total_findings,
            "queries": [asdict(r) for r in report.queries],
        },
        "findings": [f.as_dict(drop_empty=False) for f in report.findings],
    }
    if report.meta is not None:
        payload["meta"] = report.meta.as_dict()
    return _safe_json(payload)


def _render(report: ReportSummary) -> str:
    title = "BloodHound Analyzer Report"
    return (
        "<!doctype html>\n"
        "<html lang='en' data-theme='auto' data-width='compact'><head>"
        "<meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{_esc(title)}</title>"
        f"<style>{_CSS}</style>"
        "</head><body>"
        "<a class='skip-link' href='#main'>Skip to content</a>"
        f"{_toolbar(report)}"
        "<main class='app' id='main' tabindex='-1'>"
        "<noscript><div class='noscript-banner'>"
        "JavaScript is disabled \u2014 search, filtering, sorting and "
        "theme switching are unavailable, but every finding is fully "
        "rendered below.</div></noscript>"
        f"{_hero(report)}"
        f"{_status_banner(report)}"
        f"{_meta_section(report)}"
        f"{_summary_section(report)}"
        f"{_findings_section(report.findings)}"
        "</main>"
        "<div id='toast' class='toast' role='status' aria-live='polite'></div>"
        "<script type='application/json' id='bha-data'>"
        f"{_data_payload(report)}</script>"
        f"<script>{_JS}</script>"
        "</body></html>\n"
    )


class HtmlReporter(Reporter):
    """Render the report as a single self-contained HTML document."""

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        target = ctx.out_dir / f"{ctx.basename or 'report'}.html"
        atomic_write_text(target, _render(report))
        return [target]
