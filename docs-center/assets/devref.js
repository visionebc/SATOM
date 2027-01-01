/* Developer reference (dev-*): diagrams, table filters, developer
   search (page + top bar), source viewer. Loaded only on dev pages. */
(function () {
  'use strict';
  var d = document;
  var $ = function (s, c) { return (c || d).querySelector(s); };
  var $$ = function (s, c) { return Array.prototype.slice.call((c || d).querySelectorAll(s)); };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };

  /* ---------------- diagrams ---------------- */
  function initMermaid() {
    $$('code.language-mermaid').forEach(function (c) {
      var pre = c.parentNode, p = d.createElement('pre');
      p.className = 'mermaid'; p.textContent = c.textContent; pre.parentNode.replaceChild(p, pre);
    });
    var blocks = $$('pre.mermaid');
    if (!blocks.length) return;
    blocks.forEach(function (b) {
      var wrap = d.createElement('div'); wrap.className = 'dv-mer';
      var tools = d.createElement('div'); tools.className = 'dv-mer-tools';
      tools.innerHTML = '<button type="button" data-full>⤢ Expand</button><button type="button" data-z="1.25">Zoom +</button><button type="button" data-z="0.8">Zoom −</button><button type="button" data-src>Source</button>';
      b.parentNode.insertBefore(wrap, b); wrap.appendChild(tools); wrap.appendChild(b);
      var src = b.textContent, scale = 1;
      tools.addEventListener('click', function (e) {
        var t = e.target; var svg = $('svg', wrap);
        if (t.hasAttribute('data-z') && svg) { scale *= parseFloat(t.getAttribute('data-z')); svg.style.maxWidth = 'none'; svg.style.width = Math.round(scale * 100) + '%'; }
        if (t.hasAttribute('data-full') && svg) openViewer(svg);
        if (t.hasAttribute('data-src')) { var pre = $('pre.dv-mer-src', wrap); if (pre) { pre.remove(); } else { pre = d.createElement('pre'); pre.className = 'dv-mer-src'; pre.textContent = src; wrap.appendChild(pre); } }
      });
      // a click on the diagram opens the viewer too, unless it lands on a node link
      b.addEventListener('click', function (e) { var svg = $('svg', b); if (svg && !e.target.closest('a')) openViewer(svg); });
    });
    var s = d.createElement('script');
    s.src = 'assets/mermaid-11.17.2.min.js';
    s.onload = function () {
      var dark = d.documentElement.getAttribute('data-theme') === 'abyss';
      window.mermaid.initialize({ startOnLoad: false, securityLevel: 'loose', theme: dark ? 'dark' : 'default', maxTextSize: 400000, maxEdges: 4000,
                                  flowchart: { useMaxWidth: true }, er: { useMaxWidth: true }, sequence: { useMaxWidth: true } });
      window.mermaid.run({ nodes: blocks }).catch(function (e) { console.error(e); });
    };
    d.head.appendChild(s);
  }

  /* full-size viewer: the diagram MOVES into a modal <dialog> (no duplicate ids or
     markers) and goes back on close; fit, zoom, drag or scroll to pan, Esc closes */
  var dlg = null, cur = null;
  function viewer() {
    if (dlg) return dlg;
    dlg = d.createElement('dialog'); dlg.className = 'dv-mer-dlg'; dlg.setAttribute('aria-label', 'Diagram');
    dlg.innerHTML = '<div class="dv-mer-tools"><button type="button" data-fit>Fit</button><button type="button" data-one>100%</button>'
      + '<button type="button" data-z="1.25">Zoom +</button><button type="button" data-z="0.8">Zoom −</button>'
      + '<span class="dv-mer-hint">Drag to pan · Ctrl + wheel to zoom · Esc to close</span><button type="button" data-close>✕ Close</button></div>'
      + '<div class="dv-mer-view"></div>';
    d.body.appendChild(dlg);
    var view = $('.dv-mer-view', dlg), drag = null;
    function size(s) { cur.s = Math.max(0.1, Math.min(8, s)); cur.svg.style.width = Math.round(cur.w * cur.s) + 'px'; }
    dlg.fit = function () { size(Math.min((view.clientWidth - 24) / cur.w, (view.clientHeight - 24) / cur.h)); };
    $('.dv-mer-tools', dlg).addEventListener('click', function (e) {
      var t = e.target.closest('button'); if (!t) return;
      if (t.hasAttribute('data-z')) size(cur.s * parseFloat(t.getAttribute('data-z')));
      if (t.hasAttribute('data-fit')) dlg.fit();
      if (t.hasAttribute('data-one')) size(1);
      if (t.hasAttribute('data-close')) dlg.close();
    });
    view.addEventListener('wheel', function (e) { if (e.ctrlKey || e.metaKey) { e.preventDefault(); size(cur.s * (e.deltaY < 0 ? 1.1 : 0.9)); } }, { passive: false });
    view.addEventListener('pointerdown', function (e) {
      if (e.pointerType === 'mouse' && e.button === 0) { drag = { x: e.clientX + view.scrollLeft, y: e.clientY + view.scrollTop }; view.classList.add('drag'); } });
    view.addEventListener('pointermove', function (e) { if (drag) { view.scrollLeft = drag.x - e.clientX; view.scrollTop = drag.y - e.clientY; } });
    d.addEventListener('pointerup', function () { drag = null; view.classList.remove('drag'); });
    dlg.addEventListener('close', function () { cur.svg.setAttribute('style', cur.style); cur.home.appendChild(cur.svg); cur = null; });
    return dlg;
  }
  function openViewer(svg) {
    var v = viewer(), box = svg.viewBox && svg.viewBox.baseVal, r = svg.getBoundingClientRect();
    cur = { svg: svg, home: svg.parentNode, style: svg.getAttribute('style') || '', s: 1,
            w: (box && box.width) || r.width, h: (box && box.height) || r.height };
    svg.style.maxWidth = 'none'; svg.style.height = 'auto';
    $('.dv-mer-view', v).appendChild(svg);
    v.showModal(); v.fit();
  }

  /* ---------------- table / section filters ---------------- */
  function initFilters() {
    $$('input.dv-filter').forEach(function (inp) {
      var sel = inp.getAttribute('data-target');
      var rows = inp.classList.contains('dv-filter-sec') ? $$(sel) : $$(sel + ' tbody tr');
      inp.addEventListener('input', function () {
        var q = inp.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
        rows.forEach(function (r) {
          var t = r.textContent.toLowerCase();
          r.style.display = q.every(function (w) { return t.indexOf(w) >= 0; }) ? '' : 'none';
        });
      });
    });
  }

  /* ---------------- developer search ---------------- */
  var IDX = null, idxP = null;
  function loadIdx() {
    if (!idxP) idxP = fetch('dev-search.json', { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (j) {
      j.docs.forEach(function (e) { e._n = (e.n || '').toLowerCase(); e._h = ((e.n || '') + ' ' + (e.p || '') + ' ' + (e.m || '') + ' ' + (e.x || '')).toLowerCase(); });
      IDX = j; return j;
    });
    return idxP;
  }
  function search(q, f) {
    if (!IDX) return [];
    f = f || {};
    var rx = null, words = [];
    q = (q || '').trim();
    if (q.indexOf('re:') === 0) { try { rx = new RegExp(q.slice(3), 'i'); } catch (e) { return []; } }
    else words = q.toLowerCase().split(/\s+/).filter(Boolean);
    var out = [];
    IDX.docs.forEach(function (e) {
      if (f.k && e.k !== f.k) return;
      if (f.m && e.m !== f.m) return;
      if (f.l && e.l !== f.l) return;
      if (f.ty && e.ty !== f.ty) return;
      if (f.s && e.s !== f.s) return;
      var score = 0;
      if (rx) { if (!rx.test(e.n + ' ' + (e.p || ''))) return; score = 1; }
      else if (words.length) {
        for (var i = 0; i < words.length; i++) if (e._h.indexOf(words[i]) < 0) return;
        var w = words.join(' ');
        score = e._n === w ? 100 : e._n.endsWith('.' + w) || e._n.endsWith(w) ? 60 : e._n.indexOf(w) === 0 ? 50 : e._n.indexOf(w) >= 0 ? 30 : 5;
      } else if (!(f.k || f.m || f.l || f.ty || f.s)) return;
      out.push([score, e]);
    });
    out.sort(function (a, b) { return b[0] - a[0] || a[1].n.length - b[1].n.length; });
    return out.map(function (x) { return x[1]; });
  }
  function item(e) {
    return '<li><span class="k">' + esc(e.k) + '</span><a href="' + esc(e.u) + '"><code>' + esc(e.n) + '</code></a>' +
      (e.s ? ' <span class="dv-badge dv-' + ({ Passed: 'ok', Failed: 'bad', Skipped: 'warn' }[e.s] || 'muted') + '">' + esc(e.s) + '</span>' : '') +
      (e.p ? '<span class="p">' + esc(e.p) + (e.m ? ' · ' + esc(e.m) : '') + '</span>' : '') + (e.x ? '<span class="x">' + esc(e.x) + '</span>' : '') + '</li>';
  }
  function initSearchPage() {
    var q = $('#dv-q'); if (!q) return;
    var sels = { k: $('#dv-k'), m: $('#dv-m'), l: $('#dv-l'), ty: $('#dv-ty'), s: $('#dv-s') };
    var params = new URLSearchParams(location.search);
    q.value = params.get('q') || '';
    loadIdx().then(function (j) {
      (j.groups || []).forEach(function (g) { sels.m.insertAdjacentHTML('beforeend', '<option>' + esc(g) + '</option>'); });
      (j.langs || []).forEach(function (g) { sels.l.insertAdjacentHTML('beforeend', '<option>' + esc(g) + '</option>'); });
      (j.types || []).forEach(function (g) { sels.ty.insertAdjacentHTML('beforeend', '<option>' + esc(g) + '</option>'); });
      Object.keys(sels).forEach(function (k) { if (params.get(k)) sels[k].value = params.get(k); });
      run();
    });
    function run() {
      var f = {}; Object.keys(sels).forEach(function (k) { f[k] = sels[k].value; });
      var res = search(q.value, f);
      $('#dv-count').textContent = IDX ? (res.length + ' result' + (res.length === 1 ? '' : 's') + (res.length > 300 ? ' (first 300 shown)' : '') + ' · ' + IDX.docs.length.toLocaleString() + ' entries indexed at ' + IDX.commit) : 'Loading…';
      $('#dv-res').innerHTML = res.slice(0, 300).map(item).join('');
      var u = new URLSearchParams(); if (q.value) u.set('q', q.value); Object.keys(f).forEach(function (k) { if (f[k]) u.set(k, f[k]); });
      history.replaceState(null, '', '?' + u.toString());
    }
    var t; q.addEventListener('input', function () { clearTimeout(t); t = setTimeout(run, 120); });
    Object.keys(sels).forEach(function (k) { sels[k].addEventListener('change', run); });
  }
  /* the top bar searches the developer index on these pages */
  function initBar() {
    var q = $('#dc-q'), box = $('#dc-results');
    if (!q || !box) return;
    q.placeholder = 'Search developer docs — functions, tests, endpoints, tables…';
    function render() {
      var v = q.value.trim();
      if (!v) { box.hidden = true; return; }
      loadIdx().then(function () {
        var res = search(v, {});
        box.innerHTML = '<ol class="dv-res">' + res.slice(0, 12).map(item).join('') + '</ol>' +
          '<a class="dc-r-all" href="dev-search.html?q=' + encodeURIComponent(v) + '">All ' + res.length + ' results →</a>';
        box.hidden = false;
      });
    }
    window.addEventListener('input', function (e) { if (e.target === q) { e.stopImmediatePropagation(); render(); } }, true);
    window.addEventListener('keydown', function (e) {
      if (e.target === q && e.key === 'Enter') { e.preventDefault(); e.stopImmediatePropagation(); location.href = 'dev-search.html?q=' + encodeURIComponent(q.value); }
      if (e.target === q && e.key === 'Escape') { box.hidden = true; }
    }, true);
    q.addEventListener('focus', function () { loadIdx(); }, { once: true });
    d.addEventListener('click', function (e) { if (!box.contains(e.target) && e.target !== q) box.hidden = true; });
  }

  /* ---------------- source viewer ---------------- */
  function slug(p) { return p.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '').toLowerCase(); }
  function initSource() {
    var pre = $('#dv-src'); if (!pre) return;
    var f = new URLSearchParams(location.search).get('f');
    if (!f || /(^|\/)\.\.(\/|$)/.test(f)) { pre.textContent = 'No file given.'; return; }
    $('#dv-src-title').textContent = f;
    d.title = f + ' — Source';
    if (/\.py$/.test(f)) {
      var base = f.split('/').pop();
      var page = 'dev-' + (/^tests\//.test(f) && /^test_/.test(base) ? 't' : 'f') + '-' + slug(f) + '.html';
      $('#dv-src-doc').innerHTML = '<a href="' + page + '">Documentation of this file →</a>';
    }
    fetch('dev-raw/' + f.split('/').map(encodeURIComponent).join('/') + '.txt', { credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.text(); })
      .then(function (t) {
        var lines = t.split('\n'), html = [];
        for (var i = 0; i < lines.length; i++) html.push('<span class="ln" id="L' + (i + 1) + '"><a href="#L' + (i + 1) + '">' + (i + 1) + '</a>' + esc(lines[i]) + '</span>');
        pre.innerHTML = html.join('');
        mark();
      }).catch(function (e) { pre.textContent = 'Could not load ' + f + ': ' + e.message; });
    function mark() {
      $$('.ln.hit', pre).forEach(function (x) { x.classList.remove('hit'); });
      var m = /^#L(\d+)/.exec(location.hash); if (!m) return;
      var el = d.getElementById('L' + m[1]); if (!el) return;
      el.classList.add('hit'); el.scrollIntoView({ block: 'center' });
    }
    window.addEventListener('hashchange', mark);
  }

  function start() { initMermaid(); initFilters(); initSearchPage(); initBar(); initSource(); }
  if (d.readyState === 'loading') d.addEventListener('DOMContentLoaded', start); else start();
})();
