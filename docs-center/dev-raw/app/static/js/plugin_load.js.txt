/* API Gateway > Plugins: find a plugin, the chart of one, what its FortiWeb stopped. */
(function () {
  'use strict';
  var find = document.getElementById('pg-find');
  if (find) find.addEventListener('input', function () {
    var q = find.value.trim().toLowerCase();
    document.querySelectorAll('#pg-table tbody tr').forEach(function (tr) {
      tr.hidden = tr.textContent.toLowerCase().indexOf(q) < 0;     // a hidden row is still sent
    });
  });
  if (find) find.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') ev.preventDefault(); });

  var box = document.getElementById('pg-blocked');
  if (box) box.querySelector('button').addEventListener('click', function () {
    var out = document.getElementById('pg-blocked-out'), btn = this;
    function say(text, bad) { var n = document.createElement('div'); n.className = bad ? 'alert alert-danger mb-0' : 'text-muted'; n.textContent = text; out.replaceChildren(n); }
    btn.disabled = true; say(box.dataset.wait);
    fetch(box.dataset.base.replace('/0?', '/' + box.querySelector('select').value + '?'), { credentials: 'same-origin' })
      .then(function (r) { return r.json(); }).then(function (r) {
        btn.disabled = false;
        if (!r.ok) { say(r.error || box.dataset.lost, true); return; }
        if (!r.rows.length) { say(box.dataset.none + (r.cut ? ' ' + box.dataset.cut : '')); return; }
        var wrap = document.createElement('div'), table = document.createElement('table');
        wrap.className = 'table-responsive'; table.className = 'table table-sm mb-0';
        var head = table.createTHead().insertRow(), body = table.createTBody();
        JSON.parse(box.dataset.heads).forEach(function (h) { var th = document.createElement('th'); th.textContent = h; head.appendChild(th); });
        r.rows.forEach(function (x) {
          var tr = body.insertRow();
          [x.time, x.source, x.what, x.action, x.message].forEach(function (v) { tr.insertCell().textContent = v; });
        });
        wrap.appendChild(table); out.replaceChildren(wrap);
        if (r.cut) { var n = document.createElement('div'); n.className = 'text-muted mt-2'; n.textContent = box.dataset.cut; out.appendChild(n); }
      }).catch(function () { btn.disabled = false; say(box.dataset.lost, true); });
  });

  var canvas = document.getElementById('pg-chart');
  if (!canvas || !window.Chart) return;
  var css = getComputedStyle(document.documentElement), pts = JSON.parse(canvas.dataset.points), daily = canvas.dataset.daily === '1';
  var text = css.getPropertyValue('--fw-text-secondary').trim(), grid = css.getPropertyValue('--fw-border-light').trim();
  function bar(key, label, color) { return { label: label, data: pts.map(function (p) { return p[key]; }), backgroundColor: color, stack: 'calls' }; }
  new Chart(canvas, {
    data: {
      labels: pts.map(function (p) { var d = new Date(p.t * 1000); return daily ? d.toLocaleDateString([], { month: '2-digit', day: '2-digit' }) : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); }),
      datasets: [
        Object.assign({ type: 'line', borderColor: '#B45309', borderWidth: 2, pointRadius: 2 }, bar('runs', canvas.dataset.runs, '#B45309'), { stack: 'runs' }),
        Object.assign({ type: 'bar' }, bar('ok', canvas.dataset.ok, css.getPropertyValue('--fw-accent').trim() || '#0A3F9F')),
        Object.assign({ type: 'bar' }, bar('bad', canvas.dataset.bad, '#B91C1C'))]
    },
    options: { responsive: true, maintainAspectRatio: false, animation: false, interaction: { mode: 'index', intersect: false },
      plugins: { legend: { labels: { color: text, boxWidth: 12 } } },
      scales: { x: { stacked: true, ticks: { color: text, maxRotation: 0, autoSkip: true }, grid: { display: false } },
        y: { stacked: true, beginAtZero: true, ticks: { color: text, precision: 0 }, grid: { color: grid } } } }
  });
})();
