/* External user dialog (users/_wizard.html): one person, their services, one
   request (users.external_save). */
(function () {
  var cfgEl = document.getElementById('ux-config');
  if (!cfgEl) return;
  var cfg = JSON.parse(cfgEl.textContent);
  var $ = function (id) { return document.getElementById(id); };
  var boxes = function (sel) { return Array.prototype.slice.call($('ux-services').querySelectorAll(sel)); };

  function sync() {
    var isNew = !$('ux-user').value;
    $('ux-new').hidden = !isNew;
    $('ux-was').hidden = isNew;
    var n = boxes('input:checked').length;
    $('ux-n').textContent = n ? '(' + n + ' ' + cfg.chosen + ')' : '';
  }
  function filter() {
    var q = $('ux-q').value.trim().toLowerCase();
    boxes('.form-check').forEach(function (row) {
      row.hidden = !!q && row.textContent.toLowerCase().indexOf(q) < 0;
    });
  }
  function open(userId) {
    fetch(cfg.data, {credentials: 'same-origin'}).then(function (r) { return r.json(); }).then(function (d) {
      var sel = $('ux-user');
      sel.innerHTML = '';
      sel.add(new Option(cfg.new, ''));
      d.users.forEach(function (u) {
        sel.add(new Option(u.username + ' — ' + (u.pending ? cfg.pending : u.profile), u.id));
      });
      sel.value = userId || '';
      var box = $('ux-services');
      box.innerHTML = '';
      d.services.forEach(function (s, i) {
        var row = document.createElement('div'); row.className = 'form-check';
        var c = document.createElement('input'); c.type = 'checkbox'; c.className = 'form-check-input';
        c.value = s.value; c.id = 'ux-s-' + i;
        var l = document.createElement('label'); l.className = 'form-check-label'; l.htmlFor = c.id; l.textContent = s.label;
        row.appendChild(c); row.appendChild(l); box.appendChild(row);
      });
      ['ux-name', 'ux-pw', 'ux-pw2', 'ux-q', 'ux-email'].forEach(function (i) { $(i).value = ''; });
      $('ux-err').textContent = ''; $('ux-form').hidden = false; $('ux-done').hidden = true;
      $('ux-go').hidden = false; $('ux-go').disabled = false;
      sync();
      API.openModal('ux');
    });
  }
  function save() {
    var body = {services: boxes('input:checked').map(function (c) { return c.value; }), email: $('ux-email').value.trim()};
    if ($('ux-user').value) body.user_id = +$('ux-user').value;
    else body.user = {username: $('ux-name').value.trim(), password: $('ux-pw').value, confirm: $('ux-pw2').value};
    $('ux-go').disabled = true; $('ux-err').textContent = '';
    fetch(cfg.save, {method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json', 'X-CSRFToken': cfg.csrf}, body: JSON.stringify(body)})
      .then(function (r) { return r.json().catch(function () { return {ok: false, error: 'HTTP ' + r.status}; }); })
      .then(function (r) {
        if (!r.ok) { $('ux-err').textContent = r.error || 'Refused.'; $('ux-go').disabled = false; return; }
        document.querySelectorAll('#ux-done [data-ux]').forEach(function (e) {
          var v = r[e.dataset.ux];
          e.textContent = (Array.isArray(v) ? v.join(', ') : v) || '—';
        });
        $('ux-noapps').hidden = r.apps.length > 0;
        $('ux-others').hidden = !r.other_groups.length;
        $('ux-form').hidden = true; $('ux-done').hidden = false; $('ux-go').hidden = true;
      });
  }
  $('ux-user').addEventListener('change', sync);
  $('ux-services').addEventListener('change', sync);
  $('ux-q').addEventListener('input', filter);
  $('ux-go').addEventListener('click', save);
  document.addEventListener('click', function (ev) {
    var b = ev.target.closest('[data-ux-open]');
    if (!b) return;
    var id = b.dataset.uxOpen, appr = $('modalApprove');
    if (id && appr && window.bootstrap) { var m = window.bootstrap.Modal.getInstance(appr); if (m) m.hide(); }
    open(id);
  });
})();
