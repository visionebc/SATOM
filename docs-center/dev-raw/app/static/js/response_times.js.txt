/* Monitoring › Response times: start a job, reload when it ends, one chart. */
(function () {
  'use strict';
  document.getElementById('rt-dev')?.addEventListener('change', function () {
    document.getElementById('rt-svc').value = '';     // the services of the other device
    this.form.submit();
  });
  document.querySelectorAll('form[data-rt-job]').forEach(function (form) {
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var err = form.querySelector('[role=alert]'), btn = form.querySelector('button');
      if (!btn) return;
      err.textContent = ''; btn.disabled = true;
      fetch(form.dataset.rtJob, {
        method: 'POST', body: new FormData(form), credentials: 'same-origin',
        headers: { 'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content, 'X-Requested-With': 'XMLHttpRequest' }
      }).then(function (r) { return r.json(); }).then(function (j) {
        if (!j.job_id) { btn.disabled = false; err.textContent = j.error || form.dataset.failed; return; }
        window.JobsUI.trackJob(j.job_id, form.dataset.title, function (done) {
          if (!done || done.status !== 'success') {
            btn.disabled = false; err.textContent = (done && (done.error || done.message)) || ''; return;
          }
          var u = new URL(location.href); u.searchParams.set('run', j.job_id); location.href = u;
        });
      }).catch(function (e) { btn.disabled = false; err.textContent = form.dataset.failed + ' ' + e; });
    });
  });

  var canvas = document.getElementById('rt-chart');
  if (!canvas) return;
  var css = getComputedStyle(document.documentElement);
  function color(name) { return css.getPropertyValue(name).trim(); }
  var pts = JSON.parse(canvas.dataset.points);
  function line(key, c) {
    return { label: key.toUpperCase(), borderColor: color(c), backgroundColor: color(c), borderWidth: 2, pointRadius: 2,
      data: pts.map(function (p) { return p[key]; }) };
  }
  new Chart(canvas, {
    type: 'line',
    data: { labels: pts.map(function (p) { return new Date(p.t * 1000).toLocaleString([], { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }); }),
      datasets: [line('p50', '--obs-accent'), line('p95', '--obs-gold')] },
    options: { responsive: true, maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
      plugins: { legend: { labels: { color: color('--obs-text-2'), boxWidth: 12 } },
        tooltip: { callbacks: { afterBody: function (i) { return 'n = ' + pts[i[0].dataIndex].n; } } } },
      scales: { x: { ticks: { color: color('--obs-text-2'), maxTicksLimit: 10, maxRotation: 0 }, grid: { color: color('--obs-border-light') } },
        y: { beginAtZero: true, title: { display: true, text: 'ms', color: color('--obs-text-2') }, ticks: { color: color('--obs-text-2') }, grid: { color: color('--obs-border-light') } } } }
  });
})();
