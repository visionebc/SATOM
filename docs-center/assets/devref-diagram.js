/* Architecture diagram page (dev-diagram.html): render, pan/zoom, group
   drill-down, guided tour, exports (PNG, SVG, Mermaid) and a tour video recorded in
   the browser (canvas + MediaRecorder, no server involved). */
(function () {
  'use strict';
  var d = document, $ = function (s, c) { return (c || d).querySelector(s); };
  var data = JSON.parse($('#dg-data').textContent);
  var view = $('#dg-view'), canvas = $('#dg-canvas'), cap = $('#dg-cap');
  var st = { s: 1, x: 0, y: 0 }, svgText = '', tourT = null, tourI = -1;
  var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;

  function loadMermaid() {
    if (window.mermaid) return Promise.resolve(window.mermaid);
    return new Promise(function (ok, bad) {
      var s = d.createElement('script'); s.src = 'assets/mermaid-11.17.2.min.js';
      s.onload = function () { ok(window.mermaid); }; s.onerror = bad; d.head.appendChild(s);
    });
  }
  var seq = 0;
  function render(src, into) {
    return loadMermaid().then(function (m) {
      // htmlLabels off: plain SVG text, so the PNG/video export can draw it on a canvas
      m.initialize({ startOnLoad: false, securityLevel: 'loose', theme: 'default',
                     flowchart: { htmlLabels: false, useMaxWidth: false, curve: 'basis', nodeSpacing: 22, rankSpacing: 42, wrappingWidth: 150 } });
      return m.render('dg-svg-' + (seq++), src);
    }).then(function (r) {
      into.innerHTML = r.svg;
      if (r.bindFunctions) r.bindFunctions(into);
      return into.querySelector('svg');
    });
  }

  /* -------- pan / zoom -------- */
  function apply() { canvas.style.transform = 'translate(' + st.x + 'px,' + st.y + 'px) scale(' + st.s + ')'; }
  function fit() {
    var svg = $('svg', canvas); if (!svg) return;
    var w = svg.viewBox.baseVal.width || svg.getBoundingClientRect().width;
    // wide screens: readable first (at least 0.6, drag for the rest); phones: the whole width, then zoom in
    var fw = Math.min(1.5, (view.clientWidth - 16) / w);
    st.s = view.clientWidth >= 900 ? Math.max(fw, 0.6) : fw; st.x = 8; st.y = 8; apply();
    view.style.height = Math.min(window.innerHeight * 0.75, (svg.viewBox.baseVal.height || 600) * st.s + 24) + 'px';
  }
  function zoom(k) { st.s = Math.max(0.15, Math.min(4, st.s * k)); apply(); }
  var drag = null;
  // capture only once the pointer really moves: a plain click still reaches components and groups
  view.addEventListener('pointerdown', function (e) { drag = { x: e.clientX - st.x, y: e.clientY - st.y, x0: e.clientX, y0: e.clientY, on: false }; });
  view.addEventListener('pointermove', function (e) {
    if (!drag) return;
    if (!drag.on && Math.abs(e.clientX - drag.x0) + Math.abs(e.clientY - drag.y0) > 5) { drag.on = true; view.setPointerCapture(e.pointerId); }
    if (drag.on) { st.x = e.clientX - drag.x; st.y = e.clientY - drag.y; apply(); }
  });
  view.addEventListener('pointerup', function () { setTimeout(function () { drag = null; }, 0); });   // after the click it may cancel
  view.addEventListener('click', function (e) { if (drag && drag.on) e.preventDefault(); }, true);
  view.addEventListener('wheel', function (e) { if (e.ctrlKey || e.metaKey) { e.preventDefault(); zoom(e.deltaY < 0 ? 1.1 : 0.9); } }, { passive: false });
  view.addEventListener('keydown', function (e) { if (e.key === '+') zoom(1.2); if (e.key === '-') zoom(0.8); if (e.key === '0') fit(); });

  /* -------- highlight (tour) -------- */
  function nodeId(el) { var m = /^flowchart-(.+)-\d+$/.exec(el.id || ''); return m ? m[1] : null; }
  function highlight(svg, ids) {
    Array.prototype.forEach.call(svg.querySelectorAll('g.node'), function (g) {
      g.style.opacity = !ids || ids.indexOf(nodeId(g)) >= 0 ? '1' : '0.18';
    });
    Array.prototype.forEach.call(svg.querySelectorAll('.edgePaths path, .edgeLabels g.edgeLabel'), function (p) {
      p.style.opacity = ids ? '0.25' : '1';
    });
  }
  function step(i) {
    var svg = $('svg', canvas); if (!svg) return;
    tourI = i;
    if (i < 0 || i >= data.groups.length) { stopTour(); return; }
    var g = data.groups[i];
    highlight(svg, g.nodes);
    cap.hidden = false;
    cap.innerHTML = '<b>' + (i + 1) + '/' + data.groups.length + ' · ' + esc(g.label) + '</b> ' + esc(g.tour) +
      ' <span class="dg-cap-b"><button type="button" data-t="-1">◀ Prev</button><button type="button" data-t="1">Next ▶</button><button type="button" data-t="0">Stop</button></span>';
  }
  function stopTour() { clearInterval(tourT); tourT = null; tourI = -1; cap.hidden = true; var s = $('svg', canvas); if (s) highlight(s, null); $('[data-a=tour]').textContent = '▶ Guided tour'; }
  cap.addEventListener('click', function (e) {
    var t = e.target.getAttribute('data-t'); if (t === null) return;
    clearInterval(tourT); tourT = null; $('[data-a=tour]').textContent = '▶ Guided tour';
    if (t === '0') stopTour(); else step(tourI + parseInt(t, 10));
  });
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }

  /* -------- exports -------- */
  function serialize(svg) {
    var c = svg.cloneNode(true);
    c.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    var vb = svg.viewBox.baseVal; c.setAttribute('width', vb.width); c.setAttribute('height', vb.height);
    return new XMLSerializer().serializeToString(c);
  }
  function save(blob, name) {
    var a = d.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; d.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }
  function toImage(svg) {
    return new Promise(function (ok, bad) {
      var img = new Image();
      img.onload = function () { ok(img); }; img.onerror = bad;
      img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(serialize(svg));
    });
  }
  function png() {
    var svg = $('svg', canvas), vb = svg.viewBox.baseVal, k = 2;
    return toImage(svg).then(function (img) {
      var c = d.createElement('canvas'); c.width = vb.width * k; c.height = vb.height * k;
      var x = c.getContext('2d'); x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height); x.drawImage(img, 0, 0, c.width, c.height);
      return new Promise(function (ok) { c.toBlob(ok, 'image/png'); });
    });
  }

  /* -------- tour video: each step drawn on a canvas, captured with MediaRecorder -------- */
  function video() {
    var out = $('#dg-video'), svg = $('svg', canvas);
    if (!window.MediaRecorder || !HTMLCanvasElement.prototype.captureStream) { out.hidden = false; out.textContent = 'This browser cannot record video (no MediaRecorder).'; return Promise.resolve(null); }
    var vb = svg.viewBox.baseVal, W = 1280, H = Math.round(Math.min(1440, W * vb.height / vb.width) + 120);
    var c = d.createElement('canvas'); c.width = W; c.height = H;
    var x = c.getContext('2d');
    var type = ['video/webm;codecs=vp9', 'video/webm;codecs=vp8', 'video/webm'].filter(function (t) { return MediaRecorder.isTypeSupported(t); })[0];
    var rec = new MediaRecorder(c.captureStream(15), type ? { mimeType: type } : {}), parts = [];
    rec.ondataavailable = function (e) { if (e.data.size) parts.push(e.data); };
    var steps = [null].concat(data.groups), frames = [];
    out.hidden = false; out.textContent = 'Recording the tour (' + steps.length + ' steps, about ' + steps.length * 3 + ' s)…';
    // pre-render every step to an image, then play them into the recorder
    var chain = Promise.resolve();
    steps.forEach(function (g) {
      chain = chain.then(function () { highlight(svg, g ? g.nodes : null); return toImage(svg); }).then(function (img) { frames.push({ img: img, g: g }); });
    });
    return chain.then(function () {
      highlight(svg, null);
      return new Promise(function (done) {
        rec.onstop = function () { done(new Blob(parts, { type: 'video/webm' })); };
        rec.start(500);
        var i = 0, t0 = performance.now();
        function draw(now) {
          i = Math.floor((now - t0) / 3000);
          if (i >= frames.length) { rec.stop(); return; }
          var f = frames[i], h = H - 120, s = Math.min(W / vb.width, h / vb.height);
          x.fillStyle = '#fff'; x.fillRect(0, 0, W, H);
          x.drawImage(f.img, (W - vb.width * s) / 2, 0, vb.width * s, vb.height * s);
          x.fillStyle = '#0f172a'; x.fillRect(0, H - 120, W, 120);
          x.fillStyle = '#fff'; x.font = 'bold 22px sans-serif';
          x.fillText(f.g ? (f.g.label + '  (' + i + '/' + data.groups.length + ')') : data.title + ' — overview', 24, H - 84);
          x.font = '16px sans-serif'; wrap(x, f.g ? f.g.tour : 'Groups of components and the code relationships between them, commit ' + data.commit + '.', 24, H - 56, W - 48, 20);
          requestAnimationFrame(draw);
        }
        requestAnimationFrame(draw);
      });
    }).then(function (blob) {
      out.innerHTML = 'Tour video ready (' + Math.round(blob.size / 1024) + ' KB, WebM). ';
      var a = d.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'satom-architecture-tour.webm'; a.textContent = 'Download';
      out.appendChild(a); out.setAttribute('data-bytes', blob.size);
      return blob;
    });
  }
  function wrap(x, text, left, top, width, lh) {
    var words = text.split(' '), line = '', y = top;
    words.forEach(function (w) {
      var t = line ? line + ' ' + w : w;
      if (x.measureText(t).width > width && line) { x.fillText(line, left, y); line = w; y += lh; } else line = t;
    });
    if (line) x.fillText(line, left, y);
  }

  /* -------- drill-down -------- */
  function drill(id) {
    var g = data.groups.filter(function (x) { return x.id === id; })[0]; if (!g) return;
    var sec = $('#dg-drill'); sec.hidden = false; $('#drill').textContent = g.label + ' — modules';
    render(g.drill, $('#dg-drill-canvas')).then(function (svg) { svg.style.maxWidth = '100%'; svg.style.height = 'auto'; sec.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth' }); });
  }

  $('.dg-tools').addEventListener('click', function (e) {
    var a = e.target.getAttribute('data-a'), svg = $('svg', canvas); if (!a || !svg) return;
    if (a === 'zin') zoom(1.25); if (a === 'zout') zoom(0.8); if (a === 'fit') fit();
    if (a === 'tour') {
      if (tourT) { stopTour(); return; }
      step(0); e.target.textContent = '■ Stop tour';
      tourT = setInterval(function () { step(tourI + 1); }, 6000);
    }
    if (a === 'png') png().then(function (b) { save(b, 'satom-architecture.png'); });
    if (a === 'svg') save(new Blob([serialize(svg)], { type: 'image/svg+xml' }), 'satom-architecture.svg');
    if (a === 'copy') navigator.clipboard.writeText(data.main).then(function () { e.target.textContent = 'Copied ✓'; setTimeout(function () { e.target.textContent = 'Copy Mermaid'; }, 1500); });
    if (a === 'video') { e.target.disabled = true; video().then(function () { e.target.disabled = false; }); }
  });
  $('.dg-groups').addEventListener('click', function (e) { var g = e.target.getAttribute('data-g'); if (g) drill(g); });

  render(data.main, canvas).then(function (svg) {
    svgText = data.main; fit();
    Array.prototype.forEach.call(svg.querySelectorAll('g.cluster'), function (c) {
      var m = /G_([\w-]+)/.exec(c.id || ''); if (!m) return;
      c.style.cursor = 'zoom-in'; c.addEventListener('click', function (e) { if (!e.target.closest('g.node')) drill(m[1]); });
    });
    view.setAttribute('data-rendered', '1');
    // self-checks for headless verification: ?selftest=png|video
    var t = new URLSearchParams(location.search).get('selftest');
    if (t === 'png') png().then(function (b) { view.setAttribute('data-png', b.size); });
    if (t === 'video') video().then(function (b) { view.setAttribute('data-video', b ? b.size : 0); });
    if (t === 'drill') drill(data.groups[0].id);
    if (t === 'tour') step(1);
  }).catch(function (err) { canvas.innerHTML = '<p class="dv-bad-t">Diagram failed to render: ' + esc(err.message || err) + '</p>'; });
  window.addEventListener('resize', function () { if (!drag) fit(); });
})();
