/* The API Gateway on a FortiWeb (settings/_gateway_apply.html): choose, check, apply, undo. */
(function () {
  var form = document.getElementById('ga-form');
  if (!form) return;
  var t = JSON.parse(document.getElementById('ga-config').textContent);
  function $(id) { return document.getElementById('ga-' + id); }
  var device = $('device'), policy = $('policy'), out = $('out'), token = '';

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function say(text, bad) { out.replaceChildren(el('div', bad ? 'alert alert-danger mb-0' : 'text-muted', text)); }
  function list(title, items, cls) {
    if (!items || !items.length) return;
    var box = el('div', cls || 'mt-2');
    box.appendChild(el('div', 'fw-semibold', title));
    var ul = el('ul', 'mb-0');
    items.forEach(function (x) { ul.appendChild(el('li', '', x)); });
    box.appendChild(ul);
    out.appendChild(box);
  }
  function busy(on) {
    [device, policy, $('check'), $('undo'), $('apply')].forEach(function (b) { b.disabled = on; });
    if (!on && !policy.options.length) policy.disabled = $('check').disabled = true;
  }
  function forget() { token = ''; $('go').hidden = true; }
  function url(what) { return t.base.replace(/0$/, device.value) + (what ? '/' + what : ''); }
  function ask(what, body) {
    return fetch(url(what), body ? {method: 'POST', credentials: 'same-origin', body: body} : {credentials: 'same-origin'})
      .then(function (r) { return r.json(); });
  }
  function fail(e) { say((e && e.error) || t.lost, true); busy(false); }

  function values(c) {
    return Object.keys(c.fields).filter(function (k) { return c.fields[k] !== ''; }).map(function (k) {
      return k + ' ' + c.fields[k] + (c.prev && c.prev[k] ? ' (' + t.was + ' ' + c.prev[k] + ')' : '');
    }).join(', ');
  }
  function show(p) {
    out.replaceChildren();
    if (p.blockers.length) list(t.blocked, p.blockers, 'alert alert-danger mb-2');
    else if (!p.changes.length) out.appendChild(el('div', 'alert alert-success mb-2', t.complete));
    else {
      var wrap = el('div', 'table-responsive'), table = el('table', 'table table-sm mb-2');
      var head = el('tr'), body = el('tbody'), thead = el('thead');
      [t.todo, t.object, t.values].forEach(function (x) { head.appendChild(el('th', '', x)); });
      thead.appendChild(head);
      p.changes.forEach(function (c) {
        var tr = el('tr');
        var verb = {create: t.create, 'add-row': t.add, 'delete-row': t.remove}[c.op] || t.change;
        tr.appendChild(el('td', c.op === 'delete-row' ? 'text-danger' : '', verb));
        tr.appendChild(el('td', 'font-monospace', c.coll + ' ' + c.name + (c.sub ? ' › ' + c.sub : '')));
        tr.appendChild(el('td', 'text-break', values(c)));
        body.appendChild(tr);
      });
      table.appendChild(thead); table.appendChild(body); wrap.appendChild(table); out.appendChild(wrap);
    }
    list(t.notes, p.notes);
    list(t.kept, p.kept);
    list(t.shared, p.shared, 'alert alert-warning mt-2 mb-0');
    var go = !p.blockers.length && p.changes.length > 0;
    token = go ? p.token : '';
    $('go').hidden = !go;
    $('shared').checked = false;
    $('shared-box').hidden = !p.shared.length;
  }
  function last(rec) { $('undo').hidden = !rec; if (rec) $('undo').title = [rec.policy, rec.by, rec.at].join(' · '); }
  function load(keep) {
    return ask('').then(function (r) {
      if (!r.ok) { policy.replaceChildren(); return Promise.reject(r); }
      var names = r.policies.slice();
      policy.replaceChildren();
      if (names.indexOf(t.own) < 0) policy.appendChild(new Option(t.make, t.own));
      names.forEach(function (n) { policy.appendChild(new Option(n, n)); });
      policy.value = keep && names.indexOf(keep) >= 0 ? keep : t.own;
      last(r.last);
      return r.copy;
    });
  }
  function poll(job, title) {
    fetch(job, {credentials: 'same-origin'}).then(function (r) { return r.json(); }).then(function (j) {
      if (['pending', 'running', 'paused'].indexOf(j.status) >= 0) {
        say(j.message || t.working);
        setTimeout(function () { poll(job, title); }, 1500);
        return;
      }
      return load(policy.value).then(function () {
        if (j.status !== 'success') { say(j.error || t.lost, true); }
        else { out.replaceChildren(); list(title, j.result.done, 'alert alert-success mb-0'); }
        busy(false);
      });
    }).catch(fail);
  }
  function start(what, title) {
    var body = new FormData(form);
    body.append('token', token);
    forget(); busy(true); say(t.working);
    ask(what, body).then(function (r) { if (!r.ok) { fail(r); return; } poll(r.job, title); }).catch(fail);
  }

  device.addEventListener('change', function () {
    forget(); policy.replaceChildren(); last(null); out.replaceChildren();
    if (!device.value) { busy(false); return; }
    busy(true);
    load().then(function (copy) { say(t.copy + ' ' + copy); busy(false); }).catch(fail);
  });
  policy.addEventListener('change', function () { forget(); out.replaceChildren(); });
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var body = new FormData(form);
    forget(); busy(true); say(t.reading);
    ask('check', body).then(function (r) { if (!r.ok) { fail(r); return; } show(r); busy(false); }).catch(fail);
  });
  $('apply').addEventListener('click', function () { if (window.confirm(t.sure)) start('apply', t.done); });
  $('undo').addEventListener('click', function () { if (window.confirm(t.sure_undo)) start('undo', t.undone); });
})();
