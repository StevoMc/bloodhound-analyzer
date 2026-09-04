
(() => {
  // Offline attack graph. Every element is built with createElementNS and
  // filled with textContent: this file renders Active Directory display names,
  // so it must never hand a markup string to the parser. A test scans this
  // asset's text for the whole family of parser-invoking sinks.
  const wrap = document.querySelector('.graph-wrap');
  const canvas = document.getElementById('graph-canvas');
  const svg = document.getElementById('graph-svg');
  const detail = document.getElementById('graph-detail');
  const dataNode = document.getElementById('bha-data');
  if (!wrap || !canvas || !svg || !dataNode) return;

  let payload;
  try { payload = JSON.parse(dataNode.textContent); } catch (_) { return; }
  const graph = payload && payload.graph;
  if (!graph || !Array.isArray(graph.nodes) || graph.nodes.length === 0) return;

  // Read off the server-rendered element rather than written as a literal: the
  // report must contain no absolute URL at all, and the pin that enforces that
  // is a plain substring scan which an XML namespace would trip just as a CDN
  // would. The parser has already assigned the right namespace here.
  const SVGNS = svg.namespaceURI;
  const root = document.documentElement;
  const styles = getComputedStyle(root);
  const colorOf = sev => (styles.getPropertyValue('--' + ({
    critical: 'crit', high: 'high', medium: 'med', low: 'low', info: 'info',
  }[sev] || 'info')) || '#888').trim();

  // --- Model -------------------------------------------------------------
  const index = new Map();
  const nodes = graph.nodes.map((n, i) => {
    const angle = (i / graph.nodes.length) * Math.PI * 2;
    const node = {
      id: String(n.objectid || ''),
      name: String(n.name || ''),
      severity: String(n.severity || 'info'),
      tier0: !!n.tier0,
      owned: !!n.owned,
      degree: Number(n.degree) || 0,
      // Deterministic ring start: two openings of the same report settle to
      // the same picture, so a screenshot in a ticket still matches.
      x: Math.cos(angle) * 180, y: Math.sin(angle) * 180, vx: 0, vy: 0,
    };
    index.set(node.id, node);
    return node;
  });
  const edges = (graph.edges || [])
    .map(e => ({ a: index.get(String(e.source)), b: index.get(String(e.target)),
                 severity: String(e.severity || 'info') }))
    .filter(e => e.a && e.b && e.a !== e.b);

  // --- Force layout ------------------------------------------------------
  const REPULSION = 5200, SPRING = 0.012, DAMPING = 0.82, CENTRING = 0.006;
  const tick = () => {
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j];
        let dx = a.x - b.x, dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = (i - j) || 1; dy = 1; d2 = 2; }
        const f = REPULSION / d2;
        const d = Math.sqrt(d2);
        a.vx += (dx / d) * f; a.vy += (dy / d) * f;
        b.vx -= (dx / d) * f; b.vy -= (dy / d) * f;
      }
    }
    edges.forEach(e => {
      const dx = e.b.x - e.a.x, dy = e.b.y - e.a.y;
      e.a.vx += dx * SPRING; e.a.vy += dy * SPRING;
      e.b.vx -= dx * SPRING; e.b.vy -= dy * SPRING;
    });
    nodes.forEach(n => {
      n.vx = (n.vx - n.x * CENTRING) * DAMPING;
      n.vy = (n.vy - n.y * CENTRING) * DAMPING;
      n.x += n.vx; n.y += n.vy;
    });
  };

  // --- Drawing -----------------------------------------------------------
  const ctx = canvas.getContext('2d');
  let scale = 1, offX = 0, offY = 0;
  const fit = () => {
    const w = wrap.clientWidth || 600, h = wrap.clientHeight || 400;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
    // Seeded from the first node, not from the unbounded numeric constants: this
    // file is inlined into the report, and a whole-document pin forbids that
    // spelling anywhere in it (bare, it is not valid JSON and breaks the
    // report's own Copy-JSON button).
    let minX = nodes[0].x, maxX = nodes[0].x, minY = nodes[0].y, maxY = nodes[0].y;
    nodes.forEach(n => {
      minX = Math.min(minX, n.x); maxX = Math.max(maxX, n.x);
      minY = Math.min(minY, n.y); maxY = Math.max(maxY, n.y);
    });
    const pad = 28;
    scale = Math.min((w - pad * 2) / Math.max(1, maxX - minX),
                     (h - pad * 2) / Math.max(1, maxY - minY), 2.4);
    offX = pad - minX * scale + (w - pad * 2 - (maxX - minX) * scale) / 2;
    offY = pad - minY * scale + (h - pad * 2 - (maxY - minY) * scale) / 2;
    if (ctx) { ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, w, h); }
    return { w, h };
  };
  const px = n => n.x * scale + offX;
  const py = n => n.y * scale + offY;

  const drawEdges = size => {
    if (!ctx) return;
    ctx.clearRect(0, 0, size.w, size.h);
    ctx.lineWidth = 1;
    edges.forEach(e => {
      ctx.strokeStyle = colorOf(e.severity);
      ctx.globalAlpha = focused && e.a.id !== focused && e.b.id !== focused ? 0.12 : 0.42;
      ctx.beginPath();
      ctx.moveTo(px(e.a), py(e.a));
      ctx.lineTo(px(e.b), py(e.b));
      ctx.stroke();
    });
    ctx.globalAlpha = 1;
  };

  const clear = el => { while (el.firstChild) el.removeChild(el.firstChild); };
  const el = (name, attrs) => {
    const node = document.createElementNS(SVGNS, name);
    Object.keys(attrs).forEach(k => node.setAttribute(k, String(attrs[k])));
    return node;
  };

  // Only the best-connected nodes are labelled: 400 overlapping names is not a
  // picture, and the full list is in the tables below.
  const LABELLED = 24;
  const labelled = new Set(
    nodes.slice().sort((a, b) => b.degree - a.degree).slice(0, LABELLED).map(n => n.id));

  const drawNodes = () => {
    clear(svg);
    nodes.forEach(n => {
      const r = Math.min(11, 4 + Math.sqrt(n.degree));
      const g = el('g', { class: 'node' + (focused && n.id !== focused ? ' dim' : '') });
      g.dataset.objectid = n.id;
      if (n.tier0) {
        g.appendChild(el('circle', { cx: px(n), cy: py(n), r: r + 4,
          fill: 'none', stroke: colorOf('critical'), 'stroke-width': 1.5 }));
      }
      if (n.owned) {
        g.appendChild(el('rect', { x: px(n) - r, y: py(n) - r, width: r * 2, height: r * 2,
          fill: colorOf(n.severity), stroke: 'none' }));
      } else {
        g.appendChild(el('circle', { cx: px(n), cy: py(n), r: r,
          fill: colorOf(n.severity), stroke: 'none' }));
      }
      const title = document.createElementNS(SVGNS, 'title');
      title.textContent = (n.name || n.id) + ' — ' + n.severity;
      g.appendChild(title);
      if (labelled.has(n.id)) {
        const text = el('text', { x: px(n) + r + 3, y: py(n) + 3 });
        text.textContent = n.name || n.id;
        g.appendChild(text);
      }
      svg.appendChild(g);
    });
  };

  // --- Row filtering ------------------------------------------------------
  const rows = document.querySelectorAll('section.panel.query tbody tr');
  let focused = '';
  const describe = n => {
    if (!detail) return;
    detail.textContent = n
      ? (n.name || n.id) + ' (' + n.id + ') — ' + n.severity + ', ' + n.degree
        + ' edge(s); the tables below now show only findings that name it.'
      : 'Click a node to show only the findings that name it.';
  };
  const focus = id => {
    focused = focused === id ? '' : (id || '');
    if (focused) { root.setAttribute('data-graph-focus', '1'); }
    else { root.removeAttribute('data-graph-focus'); }
    rows.forEach(tr => {
      const hit = !focused
        || tr.dataset.sourceId === focused || tr.dataset.targetId === focused;
      tr.classList.toggle('graph-hidden', !hit);
    });
    describe(focused ? index.get(focused) : null);
    // report.js owns the row counters and the Copy-JSON selection; both read
    // .graph-hidden, but neither re-runs on its own. Without this the badges
    // and #result-count kept quoting pre-click numbers.
    document.dispatchEvent(new CustomEvent('bha:graph-filter'));
    render();
  };

  svg.addEventListener('click', e => {
    const g = e.target.closest ? e.target.closest('g.node') : null;
    focus(g ? g.dataset.objectid : '');
  });
  svg.addEventListener('mouseover', e => {
    const g = e.target.closest ? e.target.closest('g.node') : null;
    if (g && !focused) describe(index.get(g.dataset.objectid));
  });
  document.getElementById('graph-reset')?.addEventListener('click', () => {
    if (focused) focus(focused);
  });

  // --- Run ---------------------------------------------------------------
  const render = () => { drawEdges(fit()); drawNodes(); };
  const reduced = window.matchMedia
    && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  // Total work is bounded either way; reduced motion just spends it before the
  // first paint instead of across frames.
  const TICKS = nodes.length > 150 ? 120 : 260;
  if (reduced) {
    for (let i = 0; i < TICKS; i++) tick();
    render();
  } else {
    let frame = 0;
    const step = () => {
      for (let i = 0; i < 4; i++) tick();
      frame += 4;
      render();
      if (frame < TICKS) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }
  window.addEventListener('resize', render);
})();
