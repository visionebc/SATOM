/* Status page on a Linux server (settings/_status_page.html): starts the
   installer as a job and shows what it says. */
(function () {
  var form = document.getElementById('sp-form');
  if (!form) return;
  var cfg = JSON.parse(document.getElementById('sp-config').textContent);
  var out = document.getElementById('sp-out'), server = form.elements.server, cred = form.elements.credential;
  var buttons = form.querySelectorAll('[data-sp]');

  function creds() {
    var first = null;
    Array.prototype.forEach.call(cred.options, function (o) {
      var here = o.dataset.server === server.value;
      o.hidden = o.disabled = !here;
      if (here && !first) first = o;
    });
    cred.value = first ? first.value : '';
  }
  function busy(on) { buttons.forEach(function (b) { b.disabled = on; }); }
  function show(text) { out.hidden = false; out.textContent = text; }
  function json(r) { return r.json(); }
  function poll(url) {
    fetch(url, {credentials: 'same-origin'}).then(json).then(function (r) {
      if (r.status === 'running') { setTimeout(function () { poll(url); }, 2000); return; }
      show([r.stdout, r.stderr].filter(Boolean).join('\n').trim() || r.status);
      busy(false);
    }).catch(function () { show(cfg.lost); busy(false); });
  }
  function run(action) {
    var body = new FormData(form);
    body.append('action', action);
    busy(true); show(cfg.working);
    fetch(cfg.run, {method: 'POST', credentials: 'same-origin', body: body}).then(json).then(function (r) {
      if (!r.ok) { show(r.error || cfg.lost); busy(false); return; }
      poll(r.url);
    }).catch(function () { show(cfg.lost); busy(false); });
  }
  server.addEventListener('change', creds);
  form.addEventListener('submit', function (ev) { ev.preventDefault(); run('install'); });
  buttons.forEach(function (b) {
    if (b.type === 'submit') return;
    b.addEventListener('click', function () {
      if (b.dataset.sp === 'remove' && !window.confirm(cfg.sure)) return;
      run(b.dataset.sp);
    });
  });
  creds();
})();
