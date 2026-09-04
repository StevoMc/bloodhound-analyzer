
(() => {
  const root = document.documentElement;
  const STORAGE = { theme: 'bha-theme', width: 'bha-width', view: 'bha-view' };

  // --- Theme & layout persistence -----------------------------------------
  try {
    const savedTheme = localStorage.getItem(STORAGE.theme) || 'auto';
    const savedWidth = localStorage.getItem(STORAGE.width) || 'compact';
    root.dataset.theme = savedTheme;
    root.dataset.width = savedWidth;
  } catch (_) { /* localStorage may be blocked */ }

  // The view switch is applied here rather than server-side on purpose: the
  // document ships with no data-view attribute, so a report opened with
  // JavaScript disabled matches no hiding rule and shows every section.
  const VIEWS = ['exec', 'analyst'];
  let savedView = 'exec';
  try { savedView = localStorage.getItem(STORAGE.view) || 'exec'; } catch (_) {}
  root.dataset.view = VIEWS.includes(savedView) ? savedView : 'exec';

  const themeBtn = document.getElementById('theme-toggle');
  const widthBtn = document.getElementById('width-toggle');
  const viewBtn = document.getElementById('view-toggle');
  const updateThemeLabel = () => {
    const t = root.dataset.theme;
    themeBtn.textContent = t === 'auto' ? 'Theme: Auto'
      : t === 'dark' ? 'Theme: Dark' : 'Theme: Light';
  };
  const updateViewLabel = () => {
    if (viewBtn) {
      viewBtn.textContent = root.dataset.view === 'analyst'
        ? 'View: Analyst' : 'View: Executive';
    }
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
  if (viewBtn) {
    updateViewLabel();
    viewBtn.addEventListener('click', () => {
      const next = root.dataset.view === 'analyst' ? 'exec' : 'analyst';
      root.dataset.view = next;
      try { localStorage.setItem(STORAGE.view, next); } catch (_) {}
      updateViewLabel();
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
        // Two filters hide rows and each owns its own class: this one writes
        // .hidden, the graph's node click writes .graph-hidden. Counting only
        // this one left #result-count and every .section-count badge quoting
        // pre-click numbers over a table the reader could see was shorter.
        if (show && !tr.classList.contains('graph-hidden')) { rowsShown++; visible++; }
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
  // The graph filters the same rows from the other script; it announces the
  // change rather than duplicating the counters. baseApply, not the wrapped
  // one: a node selection is not part of the shareable hash.
  document.addEventListener('bha:graph-filter', () => baseApply());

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
    // Both hiding classes, for the same reason the counters read both: a row
    // the graph filtered out is not on screen, and copying it would hand the
    // analyst evidence their own filter had just excluded.
    const visibleRows = document.querySelectorAll(
      'section.panel.query tbody tr:not(.hidden):not(.graph-hidden)');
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
