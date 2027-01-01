/* Web Server Manager (Linux ADOM). One client for every module page:
 *   - "Sign in as" (credential) and "Run as" (automatic / my account / root)
 *   - api(op, args): POST /webserver/<server>/api/<op>; a 401 "need" answer
 *     opens the authentication dialog and retries with what was typed. The
 *     typed secrets live in this page's memory only (and only if "remember
 *     in this tab" is ticked); SATOM uses them for that call and forgets them.
 *   - job(op, args): long operations (packages, scripts, certbot) run in the
 *     background with a progress bar.
 * Every decision -- may this user, this credential, as root, on this server
 * -- is made by the server (services/wsm.py); this file only asks.
 */
(function () {
  'use strict';
  var CFG = JSON.parse(document.getElementById('wsm-config').textContent);
  var CSRF = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';
  var PAGE = CFG.page;
  var KEY = 'satom.wsm.' + CFG.slug;
  var tabSecrets = {};
  var $ = function (s, r) { return (r || document).querySelector(s); };

  // ---------- small DOM helpers --------------------------------------------
  function h(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]; }); }
  function el(tag, attrs, kids) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k];
      if (v == null || v === false) return;
      if (k === 'text') e.textContent = v;
      else if (k === 'html') e.innerHTML = v;
      else if (k.slice(0, 2) === 'on') e.addEventListener(k.slice(2), v);
      else if (k === 'cls') e.className = v;
      else e.setAttribute(k, v === true ? '' : v);
    });
    (kids || []).forEach(function (c) { if (c != null) e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return e;
  }
  function btn(label, icon, cls, onclick, title) {
    return el('button', { type: 'button', cls: 'btn btn-sm ' + (cls || 'btn-fw-secondary'), onclick: onclick, title: title },
      [icon ? el('i', { cls: 'bi ' + icon + (label ? ' me-1' : '') }) : null, label || null]);
  }
  function input(attrs) { return el('input', Object.assign({ cls: 'form-control form-control-sm' }, attrs)); }
  function select(opts, value, attrs) {
    var s = el('select', Object.assign({ cls: 'form-select form-select-sm' }, attrs || {}));
    opts.forEach(function (o) { var v = Array.isArray(o) ? o[0] : o, t = Array.isArray(o) ? o[1] : o; var op = el('option', { value: v, text: t }); if (String(v) === String(value)) op.selected = true; s.appendChild(op); });
    return s;
  }
  function field(label, control, help) {
    var id = control.id || ('f' + Math.random().toString(36).slice(2, 8)); control.id = id;
    return el('div', { cls: 'mb-2' }, [el('label', { cls: 'fw-form-label', for: id, text: label }), control, help ? el('div', { cls: 'text-muted wsm-small', text: help }) : null]);
  }
  function check(label, checked, attrs) {
    var id = 'c' + Math.random().toString(36).slice(2, 8);
    var i = el('input', Object.assign({ type: 'checkbox', cls: 'form-check-input', id: id }, attrs || {})); i.checked = !!checked;
    var w = el('div', { cls: 'form-check' }, [i, el('label', { cls: 'form-check-label', for: id, text: label })]);
    w.input = i; return w;
  }
  // SI-0024: what the certificate of a new HTTPS site can be -- one made now
  // (by the internal CA when the user may sign, else self-signed) or one the
  // server already has.
  function certChoices(names) {
    var o = (CFG.can_sign ? (CFG.providers || []) : []).map(function (p) { return ['new:ca:' + p, 'Generate now, signed by Certificate Manager: ' + p]; });
    o.push(['new:self', 'Generate now, self-signed (internal sites; browsers warn until trusted)']);
    return o.concat(names.map(function (n) { return [n, 'Existing certificate: ' + n]; }));
  }
  // SATOM's badge set (.fw-badge-*); the wsm-* names are the meanings callers pass
  var BADGE = { 'wsm-ok': 'fw-badge-success', 'wsm-bad': 'fw-badge-danger', 'wsm-warn': 'fw-badge-warning', 'wsm-info': 'fw-badge-info', 'wsm-muted': 'fw-badge-secondary', 'wsm-root': 'fw-badge-primary' };
  function badge(text, kind, title) { return el('span', { cls: 'fw-badge ' + (BADGE[kind] || BADGE['wsm-muted']), text: text, title: title }); }
  function card(title, icon, kids, cls) { return el('div', { cls: 'fw-card p-3 ' + (cls || '') }, [title ? el('div', { cls: 'wsm-card-title' }, [icon ? el('i', { cls: 'bi ' + icon }) : null, title]) : null].concat(kids || [])); }
  function pre(text, light) { return el('pre', { cls: 'wsm-pre' + (light ? ' light' : ''), text: text || '' }); }
  function size(n) { n = +n || 0; if (n < 1024) return n + ' B'; var u = ['KB', 'MB', 'GB', 'TB'], i = -1; do { n /= 1024; i++; } while (n >= 1024 && i < 3); return n.toFixed(n < 10 ? 1 : 0) + ' ' + u[i]; }
  function when(ts) { if (!ts) return ''; var d = new Date(ts * 1000); return d.toISOString().slice(0, 16).replace('T', ' '); }
  var ALERT = { ok: 'fw-alert fw-alert-success', err: 'fw-alert fw-alert-danger', warn: 'fw-alert fw-alert-warning' };
  function flash(kind, text) {
    var box = $('#wsm-flash');
    var m = el('div', { cls: 'wsm-msg ' + ALERT[kind] }, [el('i', { cls: 'bi ' + (kind === 'ok' ? 'bi-check-circle' : kind === 'warn' ? 'bi-exclamation-triangle' : 'bi-x-octagon') }), el('div', { text: text }), el('button', { cls: 'x', type: 'button', 'aria-label': 'Close', onclick: function () { m.remove(); } }, [el('i', { cls: 'bi bi-x' })])]);
    box.prepend(m);
    if (kind === 'ok') setTimeout(function () { m.remove(); }, 6000);
    while (box.children.length > 4) box.lastChild.remove();
  }
  function table(cols, rows, opts) {
    opts = opts || {};
    var t = el('table', { cls: 'fw-table wsm-table' });
    t.appendChild(el('thead', {}, [el('tr', {}, cols.map(function (c) { return el('th', { text: c }); }))]));
    var tb = el('tbody'); t.appendChild(tb);
    if (!rows.length) tb.appendChild(el('tr', {}, [el('td', { colspan: cols.length, cls: 'text-muted p-3', text: opts.empty || 'Nothing here.' })]));
    rows.forEach(function (r) { tb.appendChild(el('tr', {}, r.map(function (c) { return c instanceof Node ? el('td', {}, [c]) : el('td', { text: c == null ? '' : String(c) }); }))); });
    return el('div', { cls: 'fw-table-wrapper' }, [t]);
  }
  function modal(id) { return bootstrap.Modal.getOrCreateInstance(document.getElementById(id)); }

  // ---------- confirm / dialog ----------------------------------------------
  function confirmBox(opts) {
    return new Promise(function (resolve) {
      $('#wsm-confirm-title').textContent = opts.title || 'Please confirm';
      var body = $('#wsm-confirm-body'); body.innerHTML = '';
      if (opts.node) body.appendChild(opts.node); else body.textContent = opts.text || '';
      var typed = $('#wsm-confirm-typed'), inp = $('#wsm-confirm-input');
      typed.classList.toggle('d-none', !opts.typed); inp.value = '';
      if (opts.typed) $('#wsm-confirm-typed-label').textContent = 'Type ' + opts.typed + ' to confirm';
      var ok = $('#wsm-confirm-ok');
      ok.className = 'btn ' + (opts.danger ? 'btn-fw-danger' : 'btn-fw-primary');
      ok.textContent = opts.ok || 'Confirm';
      var done = false, m = modal('wsm-confirm-modal');
      ok.onclick = function () { if (opts.typed && inp.value.trim() !== opts.typed) { inp.classList.add('is-invalid'); return; } done = true; m.hide(); resolve(true); };
      document.getElementById('wsm-confirm-modal').addEventListener('hidden.bs.modal', function f() { this.removeEventListener('hidden.bs.modal', f); if (!done) resolve(false); });
      m.show();
    });
  }
  function dialog(title, body, buttons, large) {
    $('#wsm-dialog-title').textContent = title;
    var b = $('#wsm-dialog-body'); b.innerHTML = ''; b.appendChild(body);
    var f = $('#wsm-dialog-foot'); f.innerHTML = '';
    (buttons || []).forEach(function (x) { f.appendChild(x); });
    f.appendChild(el('button', { type: 'button', cls: 'btn btn-fw-secondary', 'data-bs-dismiss': 'modal', text: 'Close' }));
    $('#wsm-dialog .modal-dialog').className = 'modal-dialog ' + (large === false ? '' : 'modal-xl');
    var m = modal('wsm-dialog'); m.show(); return m;
  }

  // ---------- acting-as bar --------------------------------------------------
  var credSel = $('#wsm-cred'), runSel = $('#wsm-runas');
  function creds() { return CFG.credentials || []; }
  function currentCred() { var id = +credSel.value; return creds().filter(function (c) { return c.id === id; })[0]; }
  function fillCreds() {
    var saved = localStorage.getItem(KEY + '.cred');
    credSel.innerHTML = '';
    var usable = creds().filter(function (c) { return c.usable; });
    if (!usable.length) credSel.appendChild(el('option', { value: '', text: '— add a credential on the Overview —' }));
    usable.forEach(function (c) {
      var t = c.name + ' (' + c.ssh_user + (c.auth_type === 'agent' ? ', restricted agent' : '') + ')';
      credSel.appendChild(el('option', { value: c.id, text: t }));
    });
    if (saved && usable.some(function (c) { return String(c.id) === saved; })) credSel.value = saved;
    runSel.value = localStorage.getItem(KEY + '.runas') || 'auto';
    describeActAs();
  }
  function describeActAs() {
    var c = currentCred(), who = $('#wsm-who'); who.innerHTML = '';
    if (!c) { who.appendChild(badge('no credential', 'wsm-bad')); return; }
    var canRoot = c.escalation !== 'none' && CFG.perms.root;
    Array.prototype.forEach.call(runSel.options, function (o) { o.disabled = o.value !== 'self' && !canRoot; });
    if (!canRoot && runSel.value !== 'self') runSel.value = 'self';
    var r = runSel.value;
    var via = c.escalation === 'sudo_login' ? 'sudo -i -u root' : 'sudo';
    if (r === 'root') who.append(badge('root', 'wsm-root'), ' every operation runs as root through ' + via + ' (as ' + c.ssh_user + ')');
    else if (r === 'auto') who.append(badge(c.ssh_user, 'wsm-info'), ' ' + via + ' only when the server refuses (' + (c.escalation === 'sudo_nopasswd' ? 'NOPASSWD rule' : c.sudo_password === 'same' && c.auth_type === 'password' ? 'with your password' : 'asks the sudo password') + ')');
    else who.append(badge(c.ssh_user, 'wsm-info'), canRoot ? ' never uses sudo' : ' this credential does not use sudo');
    if (!c.store_secret && c.auth_type !== 'agent') who.append(' ', badge('asks for its secret', 'wsm-warn'));
  }
  credSel.addEventListener('change', function () { localStorage.setItem(KEY + '.cred', credSel.value); describeActAs(); });
  runSel.addEventListener('change', function () { localStorage.setItem(KEY + '.runas', runSel.value); describeActAs(); });
  var adv = $('#wsm-advanced');
  adv.checked = localStorage.getItem('satom.wsm.advanced') === '1';
  document.body.classList.toggle('wsm-advanced', adv.checked);
  adv.addEventListener('change', function () { localStorage.setItem('satom.wsm.advanced', adv.checked ? '1' : '0'); document.body.classList.toggle('wsm-advanced', adv.checked); });

  // ---------- secrets dialog ---------------------------------------------------
  function askSecrets(need, why, cred) {
    return new Promise(function (resolve) {
      $('#wsm-secret-why').textContent = why || 'This operation needs your credentials.';
      var isKey = cred && cred.auth_type === 'key';
      ['secret', 'passphrase', 'sudo'].forEach(function (f) { $('#wsm-secret-f-' + f).classList.toggle('d-none', need.indexOf(f) < 0); });
      $('#wsm-secret-label').textContent = isKey ? 'Private key' : 'Password of ' + (cred ? cred.ssh_user : 'the account');
      $('#wsm-secret-secret').classList.toggle('d-none', isKey);
      $('#wsm-secret-key').classList.toggle('d-none', !isKey);
      ['secret', 'key', 'passphrase', 'sudo'].forEach(function (f) { $('#wsm-secret-' + f).value = ''; });
      var done = false, m = modal('wsm-secret-modal');
      $('#wsm-secret-ok').onclick = function () {
        done = true; m.hide();
        resolve({ secret: isKey ? $('#wsm-secret-key').value : $('#wsm-secret-secret').value,
          passphrase: $('#wsm-secret-passphrase').value, sudo: $('#wsm-secret-sudo').value,
          keep: $('#wsm-secret-keep').checked });
      };
      document.getElementById('wsm-secret-modal').addEventListener('hidden.bs.modal', function f() { this.removeEventListener('hidden.bs.modal', f); if (!done) resolve(null); });
      m.show();
      setTimeout(function () { var x = need[0] === 'sudo' ? $('#wsm-secret-sudo') : isKey ? $('#wsm-secret-key') : $('#wsm-secret-secret'); x.focus(); }, 300);
    });
  }

  // ---------- API -----------------------------------------------------------------
  function post(url, body) {
    return fetch(url, { method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': CSRF, 'X-CSRF-Token': CSRF, 'Accept': 'application/json', 'X-ADOM': 'linux' },
      body: JSON.stringify(body || {}) }).then(function (r) {
      return r.json().catch(function () { return { ok: false, error: 'HTTP ' + r.status }; }).then(function (d) { d._status = r.status; return d; });
    });
  }
  function trace(op, args, d) {
    var safe = JSON.parse(JSON.stringify(args || {}));
    ['content', 'content_b64', 'private_key', 'password', 'certificate'].forEach(function (k) { if (safe[k]) safe[k] = '<' + String(safe[k]).length + ' chars>'; });
    var res = d.result ? JSON.stringify(d.result, null, 1) : '';
    $('#wsm-trace-body').textContent = 'operation: ' + op + '\nrun as: ' + runSel.value + ' -> ' + (d.who ? d.who.user + ' (uid ' + d.who.uid + ')' : '?') + (d.sudo ? ' via sudo' : '') +
      '\narguments: ' + JSON.stringify(safe, null, 1) + '\n' + (d.ok ? 'result (' + d.ms + ' ms): ' + (res.length > 6000 ? res.slice(0, 6000) + '\n…' : res) : 'error: ' + (d.error || ''));
  }
  function call(url, op, args, opts) {
    opts = opts || {};
    var c = currentCred();
    if (!c) return Promise.reject(new Error('Pick a credential first (Overview > Credentials).'));
    var body = Object.assign({ cred: c.id, run_as: opts.runAs || runSel.value, args: args || {}, secrets: tabSecrets[c.id] || {} }, opts.extra || {});
    return post(url, body).then(function (d) {
      if (d._status === 401 && d.need) {
        return askSecrets(d.need, d.why, c).then(function (s) {
          if (!s) throw new Error('Cancelled.');
          var merged = Object.assign({}, tabSecrets[c.id] || {});
          ['secret', 'passphrase', 'sudo'].forEach(function (k) { if (s[k]) merged[k] = s[k]; });
          if (s.keep) tabSecrets[c.id] = merged;
          return post(url, Object.assign(body, { secrets: merged })).then(function (d2) {
            if (d2._status === 401) { delete tabSecrets[c.id]; throw new Error(d2.why || 'Still not authenticated.'); }
            return d2;
          });
        });
      }
      return d;
    }).then(function (d) {
      if (op) trace(op, args, d);
      if (!d.ok) {
        var e = new Error(d.error || ('HTTP ' + d._status)); e.data = d;
        if (d.code === 'sudo_password') delete (tabSecrets[c.id] || {}).sudo;
        if (d.code === 'auth') delete tabSecrets[c.id];
        throw e;
      }
      if (d.sudo) noteSudo();
      return d;
    });
  }
  function noteSudo() { var w = $('#wsm-who'); if (w && !w.querySelector('.wsm-sudo-used')) { var b = badge('last operation used sudo', 'wsm-root'); b.classList.add('wsm-sudo-used'); w.append(' ', b); } }
  function api(op, args, opts) { return call(CFG.api.replace('OP', op), op, args, opts).then(function (d) { return d.result; }); }
  function apiFull(op, args, opts) { return call(CFG.api.replace('OP', op), op, args, opts); }
  function job(op, args, opts) {
    opts = opts || {};
    var bar = opts.progress;
    return call(CFG.job.replace('OP', op), op, args, { extra: { title: opts.title || op } }).then(function (d) {
      return new Promise(function (resolve, reject) {
        function poll() {
          fetch(CFG.jobs.replace('JOB', d.job_id), { credentials: 'same-origin', headers: { Accept: 'application/json' } })
            .then(function (r) { return r.json(); }).then(function (j) {
              if (bar) { bar.querySelector('div').style.width = (j.percent || 10) + '%'; if (bar.nextSibling) bar.nextSibling.textContent = j.message || ''; }
              if (j.status === 'success') { if (bar) bar.querySelector('div').style.width = '100%'; trace(op, args, Object.assign({ ok: true }, j.result || {})); resolve(j.result || {}); }
              else if (j.status === 'error' || j.status === 'cancelled') reject(new Error(j.error || j.status));
              else setTimeout(poll, 1500);
            }).catch(function () { setTimeout(poll, 3000); });
        }
        poll();
      });
    });
  }
  function fail(e) { flash('err', e && e.message ? e.message : String(e)); }
  function progressBar() { var w = el('div', { cls: 'mb-2' }); var b = el('div', { cls: 'wsm-progress' }, [el('div')]); w.append(b, el('div', { cls: 'text-muted wsm-small' })); w.bar = b; return w; }
  function root() { return $('#wsm-page'); }
  function setPage(nodes) { var r = root(); r.innerHTML = ''; nodes.forEach(function (n) { if (n) r.appendChild(n); }); }
  function loading(text) { return el('div', { cls: 'text-muted p-3' }, [el('span', { cls: 'spinner-border spinner-border-sm me-2' }), text || 'Loading…']); }
  function download(name, data, b64, type) {
    var blob;
    if (b64) { var bin = atob(data), arr = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i); blob = new Blob([arr], { type: type || 'application/octet-stream' }); }
    else blob = new Blob([data], { type: type || 'text/plain' });
    var a = el('a', { href: URL.createObjectURL(blob), download: name }); document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }
  function needWrites() { if (!CFG.allow_writes) { flash('warn', 'This server is read-only in SATOM: turn on Allow changes on the Overview.'); return false; } return true; }

  // ---------- jobs with steps (agent, maintenance) -----------------------------
  function stepList(list) {
    return el('ol', { cls: 'wsm-small mb-0' }, (list || []).map(function (s) { return el('li', { cls: s.ok ? '' : 'text-danger', text: s.at.slice(11) + '  ' + s.label + (s.outcome ? ' · ' + s.outcome : '') }); }));
  }
  function followJob(jobId, box, done) {
    var bar = progressBar(); box.innerHTML = ''; box.append(bar);
    var list = el('div'); box.append(list);
    (function poll() {
      fetch(CFG.jobs.replace('JOB', jobId), { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) { return r.json(); }).then(function (j) {
        bar.bar.querySelector('div').style.width = (j.percent || 5) + '%'; bar.lastChild.textContent = j.message || '';
        list.innerHTML = ''; list.append(stepList(j.steps));
        if (j.status === 'success' || j.status === 'error' || j.status === 'cancelled') {
          if (j.status !== 'success') box.append(el('div', { cls: 'wsm-msg fw-alert fw-alert-danger mt-2' }, [el('i', { cls: 'bi bi-x-octagon' }), el('div', { text: j.error || j.status })]));
          else bar.bar.querySelector('div').style.width = '100%';
          if (done) done(j);
          return;
        }
        setTimeout(poll, 1500);
      }).catch(function () { setTimeout(poll, 3000); });
    })();
  }

  // ---------- the satom-webctl agent: install / reinstall / remove ----------------
  // SA-0023 installed it from here; SA-0028 adds Reinstall and Remove. Each is
  // a job with steps and a post-check; the server decides who may (services/
  // wsm.start_agent_job) and SATOM's key and nodes are never the page's.
  var TX = CFG.t || {};
  function tx(k, d) { return TX[k] || d; }
  var AGENT_BADGE = { installed: 'wsm-ok', unknown: 'wsm-info', none: 'wsm-muted', pending: 'wsm-warn', failed: 'wsm-bad', removed: 'wsm-muted', stale: 'wsm-bad' };
  function agentPanel(A, opts) {
    opts = opts || {};
    var box = el('div', { cls: 'wsm-agent' }), jobBox = el('div', { cls: 'mt-2' });
    var present = A.key && A.state !== 'none' && A.state !== 'removed';
    box.append(el('div', { cls: 'd-flex flex-wrap align-items-center gap-2' }, [
      el('strong', { cls: 'wsm-small', text: tx('agent_title', 'satom-webctl agent') }),
      badge(tx('state_' + A.state, A.state), AGENT_BADGE[A.state] || 'wsm-muted', A.detail || ''),
      A.version ? el('span', { cls: 'wsm-small text-muted', text: 'satom-webctl ' + A.version }) : null,
      A.account && present ? el('span', { cls: 'wsm-small text-muted', text: '· ' + A.account }) : null,
      A.at ? el('span', { cls: 'wsm-small text-muted', text: A.at.replace('T', ' ') + ' UTC · ' + A.by }) : null]));
    if (A.why && !opts.compact) box.append(el('div', { cls: 'wsm-small text-muted mt-1', text: A.why }));
    var acts = el('div', { cls: 'wsm-toolbar mt-2 mb-0' });
    if (!A.can) acts.append(el('span', { cls: 'wsm-small text-muted', text: tx('need_perm', 'Installing or removing the agent needs the permissions to manage the server and to run as root.') }));
    else if (!present) acts.append(btn(tx('install', 'Install agent'), 'bi-download', 'btn-fw-primary', function () { run('install'); }));
    else acts.append(btn(tx('reinstall', 'Reinstall agent'), 'bi-arrow-repeat', 'btn-fw-primary', function () { run('reinstall'); }),
      btn(tx('remove', 'Remove agent'), 'bi-trash', 'btn-outline-danger', function () { run('remove'); }));
    box.append(acts, jobBox);
    function run(action) {
      if (!needWrites()) return;
      var c = currentCred();
      if (!c || c.auth_type === 'agent' || c.escalation === 'none') { flash('warn', tx('need_root', 'Pick a credential that can become root in Sign in as (not the agent itself).')); return; }
      // SA-0029: a credential limited to some modules needs Health for this;
      // said before the job starts (the server refuses it the same way).
      if (c.modules && c.modules.length && c.modules.indexOf('health') < 0) { flash('warn', tx('need_health', 'Credential %s is limited to %m: tick health on it (Credentials > Edit) or pick another credential in Sign in as.').replace('%s', c.name).replace('%m', c.modules.join(', '))); return; }
      var purge = action === 'remove' ? check(tx('purge', 'Also delete the agent\'s backups, log and certificates'), false) : null;
      // SA-0031: where sshd lets only some users or groups in, the agent goes
      // on the credential's own account (the server checks the choice again)
      var acct = null;
      if (action !== 'remove') {
        var dflt = A.default_account || 'satom-mon', opts = [[dflt, tx('account_new', '%s (a new account the installer creates)').replace('%s', dflt)]];
        if (c.ssh_user && c.ssh_user !== 'root' && c.ssh_user !== dflt) opts.push([c.ssh_user, tx('account_cred', '%s (the account of this credential: sshd already lets it in)').replace('%s', c.ssh_user)]);
        if (A.account && A.account !== dflt && A.account !== c.ssh_user) opts.push([A.account, A.account]);
        acct = select(opts, A.account || dflt, { 'data-agent-account': '1' });
      }
      var node = el('div', {}, [el('p', { text: tx('confirm_' + action, '') }),
        acct ? field(tx('account', 'Agent account'), acct, tx('account_help', 'Pick the credential\'s account when the server only lets some users or groups in over SSH (AllowUsers / AllowGroups).')) : null,
        el('p', { cls: 'wsm-small text-muted mb-1', text: tx('as_cred', 'Signs in as %s and becomes root (sudo).').replace('%s', c.name + ' (' + c.ssh_user + ')') }), purge]);
      confirmBox({ title: tx('title_' + action, action), ok: tx(action, action), danger: action === 'remove', node: node }).then(function (ok) {
        if (!ok) return;
        call(A.url.replace('ACTION', action), 'agent.' + action, {}, { runAs: 'root', extra: { purge: !!(purge && purge.input.checked), account: acct ? acct.value : '' } }).then(function (d) {
          followJob(d.job_id, jobBox, function (j) {
            if (j.status !== 'success') { flash('err', tx('failed', 'The agent job failed:') + ' ' + (j.error || j.status)); return; }
            flash('ok', tx('done', 'Done.'));
            setTimeout(function () { location.reload(); }, 2500);
          });
        }).catch(fail);
      });
    }
    return box;
  }

  // ---------- the VEYRS client of this server (services/veyrs_servers.py) ---------
  var SEV = { critical: 'wsm-bad', high: 'wsm-bad', medium: 'wsm-warn', low: 'wsm-info' };
  function veyrsPanel(V, box) {
    var t = V.t, c = V.client, jobBox = el('div', { cls: 'mt-2' }), kv = el('div', { cls: 'wsm-kv' });
    var st = !c ? ['none', 'wsm-muted'] : c.status === 'disabled' ? ['disabled', 'wsm-bad'] : c.status === 'pending' ? ['pending', 'wsm-warn'] : c.status === 'offline' ? ['offline', 'wsm-bad'] : ['connected', 'wsm-ok'];
    function row(k, kids) { kv.append(el('div', { text: k }), el('div', {}, kids)); }
    box.innerHTML = '';
    if (V.error) box.append(el('div', { cls: 'wsm-msg fw-alert fw-alert-warning' }, [el('i', { cls: 'bi bi-exclamation-triangle' }), el('div', { text: V.error })]));
    if (!V.at) box.append(el('p', { cls: 'wsm-small text-muted', text: t.unread }));
    else if (V.release) {
      row(t.client, [badge(t[st[0]], st[1]), ' ', V.outdated ? badge(t.outdated, 'wsm-warn', V.release) : null, el('span', { cls: 'wsm-small text-muted', text: c && c.version ? ' ' + c.version : '' })]);
      if (c && c.last_report) row(t.report, [String(c.last_report.at || '').slice(0, 16).replace('T', ' ') + ' UTC · ' + t.packages.replace('%s', c.last_report.items)]);
      if (c && V.installed_at) row(t.installed, [V.installed_at + ' · ' + V.installed_by]);
      if (V.asset) {
        var sevs = ['critical', 'high', 'medium', 'low'].concat(Object.keys(V.findings).filter(function (k) { return !(k in SEV); })).filter(function (k) { return V.findings[k]; });
        row(t.findings, [el('div', { cls: 'd-flex flex-wrap align-items-center gap-1' }, (sevs.length ? sevs.map(function (k) { return badge(k + ' ' + V.findings[k], SEV[k]); }) : [t.no_findings])
          .concat([el('a', { cls: 'wsm-small ms-1', href: V.url + '/#/assets/' + V.asset.id, target: '_blank', rel: 'noopener', text: t.open })]))]);
        row(t.last_scan, [V.scan ? V.scan.state + ' · ' + V.scan.at.slice(0, 16).replace('T', ' ') + ' UTC' + (V.scan.error ? ' · ' + V.scan.error : '') : t.no_scan]);
      }
      box.append(kv);
    }
    var acts = el('div', { cls: 'wsm-toolbar mt-2 mb-0' });
    if (V.can && V.release) {
      acts.append(btn(!c ? t.install : V.outdated ? t.update : t.again, 'bi-download', !c || V.outdated ? 'btn-fw-primary' : null, function () { run('install'); }));
      if (c) acts.append(btn(t.remove, 'bi-trash', 'btn-outline-danger', function () { run('remove'); }));
    }
    if (V.can_scan && V.release) acts.append(btn(t.scan, 'bi-radar', null, function (e) {
      if (!V.scanner) { flash('warn', t.no_scanner); return; }
      ask('scan', e.currentTarget).then(function (d) { if (d) flash('ok', d.queued ? t.scan_asked : t.scan_same); });
    }));
    acts.append(btn(t.refresh, 'bi-arrow-repeat', null, function (e) { ask('refresh', e.currentTarget); }));
    box.append(acts, V.can ? '' : el('div', { cls: 'wsm-small text-muted mt-1', text: t.need_perm }), jobBox);
    function ask(action, b) {
      b.disabled = true;
      return post(V.act.replace('ACTION', action), {}).then(function (d) {
        b.disabled = false;
        if (!d.ok) { fail(new Error(d.error)); return null; }
        veyrsPanel(d.veyrs, box); return d;
      });
    }
    function run(action) {
      if (!needWrites()) return;
      var cr = currentCred();
      if (!cr || cr.auth_type === 'agent' || cr.escalation === 'none') { flash('warn', tx('need_root', 'Pick a credential that can become root in Sign in as.')); return; }
      var name = action === 'remove' ? t.remove : !c ? t.install : V.outdated ? t.update : t.again;
      confirmBox({ title: name + ': VEYRS', ok: name, danger: action === 'remove', node: el('div', {}, [el('p', { text: t['confirm_' + action] }),
        el('p', { cls: 'wsm-small text-muted mb-0', text: tx('as_cred', 'Signs in as %s and becomes root (sudo).').replace('%s', cr.name + ' (' + cr.ssh_user + ')') })]) }).then(function (ok) {
        if (!ok) return;
        call(V.act.replace('ACTION', action), 'veyrs.' + action, {}, { runAs: 'root' }).then(function (d) {
          followJob(d.job_id, jobBox, function (j) {
            if (j.status !== 'success') return;             // the reason stays in the card
            flash('ok', t.done);
            setTimeout(function () { ask('refresh', acts.lastChild); }, 2500);
          });
        }).catch(fail);
      });
    }
  }

  // ======================================================================
  //  OVERVIEW: identity check + credentials
  // ======================================================================
  function pageHome() {
    var list = $('#wsm-creds');
    function draw() {
      list.innerHTML = '';
      var rows = creds().map(function (c) {
        var st = { active: 'wsm-ok', expired: 'wsm-bad', revoked: 'wsm-bad', disabled: 'wsm-muted' }[c.state];
        var acts = el('div', { cls: 'd-flex gap-1 flex-nowrap' });
        if (c.manageable) {
          if (c.auth_type !== 'agent' && c.state !== 'revoked') acts.appendChild(btn('', 'bi-pencil', null, function () { credForm(c); }, 'Edit'));
          if (c.state === 'active') acts.appendChild(btn('', 'bi-pause-circle', null, function () { credStatus(c, 'disabled'); }, 'Disable'));
          else if (c.state !== 'revoked') acts.appendChild(btn('', 'bi-play-circle', null, function () { credStatus(c, 'active'); }, 'Enable'));
          if (c.state !== 'revoked' && c.auth_type !== 'agent') acts.appendChild(btn('', 'bi-x-octagon', 'btn-outline-danger', function () { credStatus(c, 'revoked'); }, 'Revoke now'));
          acts.appendChild(btn('', 'bi-trash', 'btn-outline-danger', function () { credStatus(c, null, true); }, 'Delete'));
        }
        if (c.public_key) acts.appendChild(btn('', 'bi-clipboard', null, function () { dialog('Public key of ' + c.name, el('div', {}, [el('p', { text: 'Add this line to ~' + c.ssh_user + '/.ssh/authorized_keys on the server:' }), pre(c.public_key, true)]), [], false); }, 'Public key'));
        var how = c.auth_type === 'agent' ? 'satom-webctl key (vhosts and certificates only)' : (c.auth_type === 'key' ? 'SSH key' : 'password') + (c.store_secret ? ', kept by SATOM' : ', asked every time');
        var esc = c.escalation === 'none' ? 'no sudo' : c.escalation === 'sudo_nopasswd' ? 'sudo (NOPASSWD rule)' : (c.escalation === 'sudo_login' ? 'sudo -i -u root' : 'sudo') + ' with ' + (c.sudo_password === 'same' && c.auth_type === 'password' ? 'the same password' : 'a password asked each time');
        return [el('div', {}, [el('strong', { text: c.name }), c.shared ? badge('shared', 'wsm-info') : badge('mine', 'wsm-muted'), el('div', { cls: 'text-muted wsm-small', text: c.description || '' })]),
          c.ssh_user, el('div', { cls: 'wsm-small' }, [how, el('br'), esc + ' · run as ' + c.run_as]),
          el('div', {}, [badge(c.state, st), c.expires_at ? el('div', { cls: 'text-muted wsm-small', text: 'expires ' + c.expires_at }) : null]),
          c.last_used_at || '—', acts];
      });
      list.appendChild(table(['Name', 'SSH user', 'How', 'State', 'Last used', ''], rows, { empty: 'No credential yet: add your SSH account.' }));
    }
    var agentBox = $('#wsm-agent-body');
    if (agentBox && CFG.agent) { agentBox.innerHTML = ''; agentBox.appendChild(agentPanel(CFG.agent)); }
    if (CFG.veyrs) veyrsPanel(CFG.veyrs, $('#wsm-veyrs-body'));
    // Compose projects at a glance; only with a credential that never asks for a secret
    var dk = $('#wsm-home-docker'), dc = currentCred();
    if (dk && dc && CFG.trusted && dc.state === 'active' && dc.store_secret && !(dc.sudo_password === 'ask' && /^sudo(_login)?$/.test(dc.escalation))) {
      call(CFG.api.replace('OP', 'compose.ls'), null, {}).then(function (d) {
        var ps = d.result.projects;
        if (!ps.length) return;
        var href = CFG.base + 'containers?view=projects';
        var hb = $('#wsm-home-docker-body'); hb.innerHTML = '';
        hb.appendChild(table(['Project', 'Status', 'Compose files'], ps.map(function (p) { return [el('a', { href: href, text: p.name }), p.status, el('div', {}, p.files.map(function (f) { return el('div', { cls: 'wsm-small wsm-mono', text: f }); }))]; })));
        dk.hidden = false;
      }).catch(function () { /* no Docker, no access: the card stays hidden */ });
    }
    function credStatus(c, status, del) {
      var txt = del ? 'Delete credential ' + c.name + '? Scheduled jobs using it will wait for authentication.' :
        status === 'revoked' ? 'Revoke ' + c.name + ' now? Its stored secret is erased at once and every scheduled job using it stops. This cannot be undone (add a new credential instead).' :
          (status === 'active' ? 'Enable ' : 'Disable ') + c.name + '?';
      confirmBox({ text: txt, danger: del || status === 'revoked', typed: status === 'revoked' ? c.name : null }).then(function (ok) {
        if (!ok) return;
        post(CFG.base + 'credentials/' + c.id + '/status', del ? { delete: true } : { status: status }).then(function (d) {
          if (!d.ok) return fail(new Error(d.error)); CFG.credentials = d.credentials; draw(); fillCreds(); flash('ok', 'Saved.');
        });
      });
    }
    function credForm(c) {
      c = c || { auth_type: 'password', escalation: 'sudo', sudo_password: 'same', run_as: 'auto', store_secret: true, modules: [] };
      var f = {};
      f.name = input({ value: c.name || '', maxlength: 64, placeholder: 'maria on web-01' });
      f.user = input({ value: c.ssh_user || '', maxlength: 32, placeholder: 'maria' });
      f.auth = select([['password', 'Password'], ['key', 'SSH private key']], c.auth_type);
      f.secret = input({ type: 'password', autocomplete: 'new-password', placeholder: c.id && c.has_secret ? '(unchanged — type to replace)' : '' });
      f.key = el('textarea', { cls: 'form-control form-control-sm wsm-mono', rows: 5, placeholder: c.id && c.has_secret ? '(unchanged — paste to replace)' : 'OpenSSH or PEM private key (BEGIN … PRIVATE KEY)' });
      f.gen = check('Generate a new key pair in SATOM (you add the public key to the server)', false);
      f.pass = input({ type: 'password', autocomplete: 'new-password', placeholder: 'only if the key has one' });
      f.store = check('SATOM keeps the secret (needed for scheduled jobs); untick to be asked at every operation', c.store_secret);
      f.esc = select([['none', 'Never use sudo'], ['sudo', 'sudo with a password'], ['sudo_login', 'sudo -i -u root with a password (root login shell)'], ['sudo_nopasswd', 'sudo without password (a NOPASSWD rule exists on the server)']], c.escalation);
      f.sudopw = select([['same', 'the same password as the SSH account'], ['ask', 'ask me every time']], c.sudo_password);
      f.runas = select([['auto', 'Automatic: my account, sudo when refused'], ['self', 'Always my account'], ['root', 'Always root (sudo)']], c.run_as);
      f.shared = check('Shared service credential (other operators of this server may use it)', c.shared, CFG.perms.credentials ? {} : { disabled: true });
      f.exp = input({ type: 'date', value: c.expires_at || '' });
      f.desc = input({ value: c.description || '', maxlength: 300 });
      var modsBox = el('div', { cls: 'd-flex flex-wrap gap-2' });
      // 'health' since SA-0029: it also covers installing / removing the agent
      var MODS = ['health', 'files', 'sites', 'certs', 'security', 'scripts', 'cron', 'packages', 'services', 'containers', 'logs', 'users', 'ssh'];
      var modChecks = MODS.map(function (m) { var x = check(m, c.modules.indexOf(m) >= 0); modsBox.appendChild(x); return [m, x.input]; });
      var secretWrap = el('div'), keyWrap = el('div');
      secretWrap.appendChild(field('Password', f.secret));
      keyWrap.append(field('Private key (OpenSSH or PEM)', f.key), f.gen, field('Key passphrase', f.pass));
      function sync() {
        var key = f.auth.value === 'key';
        secretWrap.classList.toggle('d-none', key || !f.store.input.checked);
        keyWrap.classList.toggle('d-none', !key || !f.store.input.checked);
        f.sudopw.parentNode.classList.toggle('d-none', (f.esc.value !== 'sudo' && f.esc.value !== 'sudo_login') || key);
        f.runas.disabled = f.esc.value === 'none'; if (f.esc.value === 'none') f.runas.value = 'self';
      }
      [f.auth, f.esc, f.store.input].forEach(function (x) { x.addEventListener('change', sync); });
      var body = el('div', {}, [
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-6' }, [field('Name', f.name)]), el('div', { cls: 'col-md-6' }, [field('SSH user on the server', f.user)])]),
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-6' }, [field('Sign in with', f.auth)]), el('div', { cls: 'col-md-6 pt-4' }, [f.store])]),
        secretWrap, keyWrap,
        el('hr'),
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-6' }, [field('When the account is not allowed', f.esc, 'SATOM never edits sudoers: it uses what the server already allows.')]), el('div', { cls: 'col-md-6' }, [field('sudo asks for', f.sudopw)])]),
        field('Run as', f.runas),
        el('hr'),
        f.shared, field('Expires on (optional)', f.exp), field('Description', f.desc),
        el('div', { cls: 'fw-form-label' }, ['Only for these modules (none ticked = all)']), modsBox
      ]);
      sync();
      var save = el('button', { type: 'button', cls: 'btn btn-fw-primary', text: 'Save', onclick: function () {
        var data = { name: f.name.value, ssh_user: f.user.value, auth_type: f.auth.value, escalation: f.esc.value,
          sudo_password: f.sudopw.value, run_as: f.runas.value, store_secret: f.store.input.checked ? '1' : '',
          shared: f.shared.input.checked ? '1' : '', expires_at: f.exp.value, description: f.desc.value,
          modules: modChecks.filter(function (m) { return m[1].checked; }).map(function (m) { return m[0]; }) };
        if (f.auth.value === 'key') { data.secret = f.key.value; data.passphrase = f.pass.value; data.generate_key = f.gen.input.checked ? '1' : ''; }
        else data.secret = f.secret.value;
        post(CFG.base + 'credentials' + (c.id ? '/' + c.id : ''), data).then(function (d) {
          if (!d.ok) return fail(new Error(d.error));
          CFG.credentials = d.credentials; modal('wsm-dialog').hide(); draw(); fillCreds();
          if (!c.id) { credSel.value = d.id; localStorage.setItem(KEY + '.cred', d.id); describeActAs(); }
          flash('ok', 'Credential saved.' + (d.public_key ? ' Add its public key to the server (key icon in the list).' : ''));
          if (d.public_key && data.generate_key) dialog('Public key', el('div', {}, [el('p', { text: 'Add this line to ~' + data.ssh_user + '/.ssh/authorized_keys on the server, then press Check access:' }), pre(d.public_key, true)]), [], false);
        });
      } });
      dialog(c.id ? 'Edit credential' : 'Add credential', body, [save], false);
    }
    $('#wsm-cred-new').addEventListener('click', function () { credForm(null); });
    $('#wsm-check').addEventListener('click', function () {
      var c = currentCred(), box = $('#wsm-identity');
      if (!c) return fail(new Error('Pick a credential first.'));
      box.innerHTML = ''; box.appendChild(loading('Signing in to ' + CFG.host + ' as ' + c.ssh_user + '…'));
      call(CFG.base + 'credentials/' + c.id + '/check', 'whoami', {}).then(function (d) {
        var s = d.self || {}, r = d.root || {};
        var kv = el('div', { cls: 'wsm-kv' });
        function row(k, v) { kv.append(el('div', { text: k }), v instanceof Node ? v : el('div', { text: v })); }
        row('Signed in as', el('div', {}, [badge(s.user + ' (uid ' + s.uid + ')', 'wsm-info')]));
        row('Groups', (s.groups || []).join(', '));
        row('Can become root', r.ok ? el('div', {}, [badge('yes, through sudo', 'wsm-root')]) : el('div', {}, [badge('no', 'wsm-muted'), ' ', r.error || r.why || '']));
        row('Server', s.hostname + ' — ' + (s.os || {}).name);
        row('Package manager', s.pkg_manager || '—');
        row('Web servers', Object.keys(s.web || {}).join(', ') || 'none found');
        row('PHP', ((s.php || {}).cli || '—') + ((s.php || {}).fpm || []).map(function (f) { return ' · FPM ' + f.version; }).join(''));
        row('Firewall', s.firewall || 'none');
        row('certbot', s.certbot ? 'installed' : 'not installed');
        row('Helper', 'satom-wsm ' + s.helper + ' on Python ' + s.python);
        if (s.sudo && s.sudo.rules) { var adv = el('div', { cls: 'wsm-advanced-only' }, [pre(s.sudo.rules, true)]); row('sudo rules', adv); }
        box.innerHTML = ''; box.appendChild(kv);
      }).catch(function (e) { box.innerHTML = ''; box.appendChild(el('div', { cls: 'wsm-msg fw-alert fw-alert-danger', text: e.message })); });
    });
    draw();
  }

  // ======================================================================
  //  FILE MANAGER
  // ======================================================================
  function pageFiles() {
    // SA-0026: open in the sign-in account's home folder (a site's Files
    // button still opens that site's folder), browsing as the credential's
    // setting, as the account or as root -- the operator picks.
    var goto = localStorage.getItem(KEY + '.goto'); localStorage.removeItem(KEY + '.goto');
    var state = { path: goto || '', hidden: false, sel: {} }, home = '', webRoot = '';
    // A site-scoped profile: start in (and stay under) the sites' roots.
    if (CFG.jail && CFG.jail.length && !CFG.jail.some(function (r) {
      return state.path === r || state.path.indexOf(r + '/') === 0; })) { state.path = CFG.jail[0]; }
    var asSel = select([['', 'As: the credential\'s setting'], ['self', 'As: my account'], ['root', 'As: root (sudo)']], localStorage.getItem(KEY + '.fsAs') || '');
    asSel.title = 'Which account reads and writes the files';
    function fopts(o) { o = Object.assign({}, o || {}); if (asSel.value && !o.runAs) o.runAs = asSel.value; return o; }
    function fapi(op, a, o) { return api(op, a, fopts(o)); }
    function fjob(op, a, o) { return job(op, a, fopts(o)); }
    var pathIn = input({ cls: 'form-control form-control-sm wsm-path wsm-mono', value: state.path });
    var hiddenBox = check('Show hidden files', false);
    var listBox = el('div'), info = el('div', { cls: 'text-muted wsm-small mb-1' });
    var drop = el('div', { cls: 'wsm-drop mb-2', html: '<i class="bi bi-cloud-upload"></i> Drop files here to upload into this folder, or <a href="#" class="wsm-up">choose files</a> (up to 8 MB each)' });
    var fileIn = el('input', { type: 'file', multiple: true, cls: 'd-none' });
    function go(p) { state.path = p; pathIn.value = p; localStorage.setItem(KEY + '.path', p); load(); }
    function selected() { return Object.keys(state.sel).filter(function (k) { return state.sel[k]; }); }
    function load() {
      listBox.innerHTML = ''; listBox.appendChild(loading());
      state.sel = {};
      fapi('fs.list', { path: state.path, hidden: hiddenBox.input.checked }).then(function (r) {
        info.textContent = r.entries.length + ' item(s)' + (r.skipped ? ', ' + r.skipped + ' skipped (unreadable or unsafe names)' : '') + (r.writable ? '' : ' · this folder is read-only for this account');
        var rows = [];
        if (r.parent) rows.push(['', el('span', { cls: 'wsm-name-link', text: '..', onclick: function () { go(r.parent); } }), '', '', '', '', '']);
        r.entries.forEach(function (e) {
          var full = (r.path === '/' ? '' : r.path) + '/' + e.name;
          var cb = el('input', { type: 'checkbox', cls: 'form-check-input', onchange: function () { state.sel[full] = cb.checked; } });
          var isDir = e.type === 'dir' || e.target_dir;
          var icon = el('i', { cls: 'bi ' + (isDir ? 'bi-folder-fill' : e.type === 'link' ? 'bi-link-45deg' : 'bi-file-earmark') });
          var name = el('span', { cls: 'wsm-name-link', text: e.name + (e.type === 'link' ? ' → ' + (e.target || '') : ''), onclick: function () { isDir ? go(full) : openFile(full); } });
          var acts = el('div', { cls: 'd-flex gap-1' }, [
            !isDir ? btn('', 'bi-pencil-square', null, function () { openFile(full); }, 'Open / edit') : null,
            !isDir ? btn('', 'bi-download', null, function () { dl(full, e.name); }, 'Download') : null,
            btn('', 'bi-input-cursor-text', null, function () { rename(full); }, 'Rename / move'),
            btn('', 'bi-shield-lock', null, function () { perms([full], e); }, 'Permissions and owner'),
            /\.(zip|tar|tgz|gz|tar\.gz|tar\.bz2|tar\.xz)$/i.test(e.name) ? btn('', 'bi-file-zip', null, function () { extract(full); }, 'Extract here') : null,
            btn('', 'bi-trash', 'btn-outline-danger', function () { del([full]); }, 'Delete')]);
          rows.push([cb, el('span', {}, [icon, ' ', name]), isDir ? '' : size(e.size), el('span', { cls: 'wsm-mono', text: e.mode }), e.owner + ':' + e.group, when(e.mtime), acts]);
        });
        listBox.innerHTML = ''; listBox.appendChild(table(['', 'Name', 'Size', 'Mode', 'Owner', 'Modified', ''], rows, { empty: 'Empty folder.' }));
      }).catch(function (e) {
        listBox.innerHTML = '';
        var msg = el('div', { cls: 'wsm-msg fw-alert fw-alert-danger' }, [el('div', { text: e.message })]);
        if (asSel.value !== 'root' && /permission|denied|not allowed/i.test(e.message)) msg.appendChild(btn('Open as root', 'bi-shield-lock', null, function () { asSel.value = 'root'; asSel.dispatchEvent(new Event('change')); }));
        listBox.appendChild(msg);
      });
    }
    function start() {
      if (state.path) return go(state.path);
      fapi('whoami', {}, { runAs: 'self' }).then(function (w) {
        home = w.home || '/';
        var ws = Object.keys(w.web || {}); webRoot = ws.length ? (w.web[ws[0]].docroot_base || '') : '';
        go(home);
      }).catch(function () { go('/'); });
    }
    function openFile(path) {
      fapi('fs.read', { path: path, text: true }).then(function (r) {
        var body = el('div');
        var lang = WsmEditor.langOf(path);
        var langSel = select(WsmEditor.langs, lang);
        var host = el('div');
        if (r.binary) {
          if (/\.(png|jpe?g|gif|webp|svg|ico)$/i.test(path)) body.appendChild(el('img', { src: 'data:image/' + (path.split('.').pop().replace('jpg', 'jpeg').replace('svg', 'svg+xml')) + ';base64,' + r.content_b64, style: 'max-width:100%;max-height:480px;' }));
          else body.appendChild(el('p', { text: 'Binary file (' + size(r.size) + '): download it to open it.' }));
          return dialog(path, body, [btn('Download', 'bi-download', 'btn-fw-primary', function () { download(path.split('/').pop(), r.content_b64, true); })]);
        }
        var bar = el('div', { cls: 'wsm-toolbar' }, [el('span', { cls: 'wsm-small text-muted', text: size(r.size) + ' · mode ' + r.mode }), langSel]);
        var preview = /\.(html?|svg)$/i.test(path) ? btn('Preview', 'bi-eye', null, function () {
          var fr = el('iframe', { cls: 'wsm-preview', sandbox: '' }); fr.srcdoc = ed.value();
          dialog('Preview (scripts disabled): ' + path, fr, [], true);
        }) : null;
        var hist = btn('History', 'bi-clock-history', null, function () { history(path); });
        bar.append(preview || '', hist);
        body.append(bar, host);
        var ed = WsmEditor.create(host, { text: r.content, lang: lang, onSave: function () { save.click(); } });
        langSel.addEventListener('change', function () { ed.setLang(langSel.value); });
        var save = btn('Save', 'bi-save', 'btn-fw-primary', function () {
          if (!needWrites()) return;
          fapi('fs.write', { path: path, content: ed.value(), base_sha256: r.sha256 }).then(function (w) {
            r.sha256 = w.sha256; flash('ok', 'Saved ' + path + (w.history ? ' (previous version kept in History)' : ''));
          }).catch(fail);
        });
        dialog(path, body, [save]);
        setTimeout(function () { ed.focus(); }, 300);
      }).catch(fail);
    }
    function history(path) {
      fapi('fs.history', { path: path }).then(function (r) {
        var rows = r.versions.map(function (v) {
          return [v.version, size(v.size), el('div', { cls: 'd-flex gap-1' }, [
            btn('View', 'bi-eye', null, function () { fapi('fs.version', { path: path, version: v.version }).then(function (x) { dialog(path + ' @ ' + v.version, pre(x.content || '(binary)', true), [], true); }).catch(fail); }),
            btn('Restore', 'bi-arrow-counterclockwise', 'btn-outline-danger', function () { confirmBox({ text: 'Restore ' + path + ' to ' + v.version + '? The current content is kept as a new version.' }).then(function (ok) { if (ok) fapi('fs.restore', { path: path, version: v.version }).then(function () { flash('ok', 'Restored.'); modal('wsm-dialog').hide(); }).catch(fail); }); })])];
        });
        dialog('History of ' + path, el('div', {}, [el('p', { cls: 'wsm-small text-muted', text: 'SATOM keeps the last 25 versions of a file it overwrites, on the server, readable only by the account that saved them.' }), table(['Version (UTC)', 'Size', ''], rows, { empty: 'No saved versions.' })]), [], true);
      }).catch(fail);
    }
    function dl(path, name) { fapi('fs.read', { path: path, text: false }).then(function (r) { download(name, r.content_b64, true); }).catch(fail); }
    function rename(path) {
      var to = input({ value: path, cls: 'form-control form-control-sm wsm-mono' });
      var copy = check('Copy instead of moving', false);
      dialog('Rename, move or copy', el('div', {}, [field('New path', to), copy]), [btn('Apply', 'bi-check', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        fapi(copy.input.checked ? 'fs.copy' : 'fs.move', { path: path, to: to.value }).then(function () { modal('wsm-dialog').hide(); flash('ok', 'Done.'); load(); }).catch(fail);
      })], false);
    }
    function perms(paths, e) {
      var mode = input({ value: e ? e.mode.slice(-3) : '644', cls: 'form-control form-control-sm wsm-mono', maxlength: 4 });
      var owner = input({ value: e ? e.owner : '' }), group = input({ value: e ? e.group : '' });
      var rec = check('Apply to everything inside (folders get the folder mode)', false);
      var dmode = input({ value: '755', cls: 'form-control form-control-sm wsm-mono', maxlength: 4 });
      var grid = el('div', { cls: 'row g-2' });
      [['r', 'Read'], ['w', 'Write'], ['x', 'Run / enter']].forEach(function () {});
      dialog('Permissions: ' + paths.join(', '), el('div', {}, [
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-4' }, [field('Mode (e.g. 644, 755)', mode)]), el('div', { cls: 'col-4' }, [field('Owner', owner)]), el('div', { cls: 'col-4' }, [field('Group', group)])]),
        el('p', { cls: 'wsm-small text-muted', text: '644 = owner reads and writes, everyone reads. 755 = also runnable / enterable. 600 = only the owner. Changing the owner needs administrator rights.' }),
        rec, field('Mode for folders when applying inside', dmode), grid]), [btn('Apply', 'bi-check', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        var p = fapi('fs.chmod', { paths: paths, mode: mode.value, recursive: rec.input.checked, dir_mode: rec.input.checked ? dmode.value : '' });
        if (e && (owner.value !== e.owner || group.value !== e.group)) p = p.then(function () { return fapi('fs.chown', { paths: paths, owner: owner.value, group: group.value, recursive: rec.input.checked }); });
        p.then(function () { modal('wsm-dialog').hide(); flash('ok', 'Permissions changed.'); load(); }).catch(fail);
      })], false);
    }
    function del(paths) {
      confirmBox({ title: 'Delete', text: 'Delete ' + paths.length + ' item(s)?\n' + paths.join('\n') + '\nItems up to 64 MB in total are kept in a backup on the server first.', danger: true, ok: 'Delete' }).then(function (ok) {
        if (!ok || !needWrites()) return;
        fapi('fs.delete', { paths: paths, recursive: true }).then(function (r) { flash('ok', 'Deleted.' + (r.backup ? ' Backup: ' + r.backup_dir + '/' + r.backup : ' No backup (too large).')); load(); }).catch(fail);
      });
    }
    function extract(path) {
      var dest = input({ value: state.path, cls: 'form-control form-control-sm wsm-mono' });
      dialog('Extract ' + path, field('Into folder', dest), [btn('Extract', 'bi-file-zip', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        fjob('fs.extract', { path: path, dest: dest.value }, { title: 'Extract ' + path }).then(function (r) { modal('wsm-dialog').hide(); flash('ok', 'Extracted ' + r.result.files + ' file(s).'); load(); }).catch(fail);
      })], false);
    }
    function upload(files) {
      if (!needWrites()) return;
      Array.prototype.forEach.call(files, function (f) {
        if (f.size > 8 * 1024 * 1024) return flash('err', f.name + ' is larger than 8 MB.');
        var rd = new FileReader();
        rd.onload = function () {
          var b64 = String(rd.result).split(',')[1] || '';
          fapi('fs.write', { path: (state.path === '/' ? '' : state.path) + '/' + f.name, content_b64: b64 }).then(function () { flash('ok', 'Uploaded ' + f.name); load(); }).catch(fail);
        };
        rd.readAsDataURL(f);
      });
    }
    drop.addEventListener('dragover', function (e) { e.preventDefault(); drop.classList.add('over'); });
    drop.addEventListener('dragleave', function () { drop.classList.remove('over'); });
    drop.addEventListener('drop', function (e) { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files); });
    drop.querySelector('.wsm-up').addEventListener('click', function (e) { e.preventDefault(); fileIn.click(); });
    fileIn.addEventListener('change', function () { upload(fileIn.files); fileIn.value = ''; });
    pathIn.addEventListener('keydown', function (e) { if (e.key === 'Enter') go(pathIn.value.trim() || '/'); });
    hiddenBox.input.addEventListener('change', load);
    asSel.addEventListener('change', function () { localStorage.setItem(KEY + '.fsAs', asSel.value); if (state.path) load(); else start(); });
    var tb = el('div', { cls: 'wsm-toolbar' }, [
      btn('', 'bi-arrow-up', null, function () { var p = state.path.replace(/\/[^/]*$/, '') || '/'; go(p); }, 'Up'),
      btn('', 'bi-house', null, function () { if (home) go(home); else { state.path = ''; start(); } }, 'Home folder of the account'),
      btn('', 'bi-globe2', null, function () { go(webRoot || '/var/www'); }, 'Web sites folder'),
      pathIn, btn('Go', 'bi-arrow-right', null, function () { go(pathIn.value.trim() || '/'); }),
      btn('', 'bi-arrow-repeat', null, load, 'Reload'), hiddenBox, asSel,
      btn('New file', 'bi-file-earmark-plus', null, function () {
        var n = input({ placeholder: 'index.html' });
        dialog('New file in ' + state.path, field('Name', n), [btn('Create', 'bi-check', 'btn-fw-primary', function () {
          if (!needWrites()) return; fapi('fs.write', { path: state.path.replace(/\/$/, '') + '/' + n.value, content: '', create_only: true }).then(function () { modal('wsm-dialog').hide(); load(); }).catch(fail);
        })], false);
      }),
      btn('New folder', 'bi-folder-plus', null, function () {
        var n = input({ placeholder: 'images' });
        dialog('New folder in ' + state.path, field('Name', n), [btn('Create', 'bi-check', 'btn-fw-primary', function () {
          if (!needWrites()) return; fapi('fs.mkdir', { path: state.path.replace(/\/$/, '') + '/' + n.value }).then(function () { modal('wsm-dialog').hide(); load(); }).catch(fail);
        })], false);
      }),
      btn('Compress', 'bi-file-zip', null, function () {
        var s = selected(); if (!s.length) return flash('warn', 'Tick the items to compress.');
        var d = input({ value: state.path.replace(/\/$/, '') + '/archive.zip', cls: 'form-control form-control-sm wsm-mono' });
        var fm = select([['zip', 'ZIP'], ['tar.gz', 'TAR.GZ']], 'zip');
        dialog('Compress ' + s.length + ' item(s)', el('div', {}, [field('Archive path', d), field('Format', fm)]), [btn('Compress', 'bi-file-zip', 'btn-fw-primary', function () {
          if (!needWrites()) return; fjob('fs.archive', { paths: s, dest: d.value, format: fm.value }, { title: 'Compress' }).then(function () { modal('wsm-dialog').hide(); flash('ok', 'Archive created.'); load(); }).catch(fail);
        })], false);
      }),
      btn('Permissions', 'bi-shield-lock', null, function () { var s = selected(); if (!s.length) return flash('warn', 'Tick items first.'); perms(s, null); }),
      btn('Delete', 'bi-trash', 'btn-outline-danger', function () { var s = selected(); if (!s.length) return flash('warn', 'Tick items first.'); del(s); }),
      btn('Search', 'bi-search', null, function () {
        var nm = input({ value: '*' }), ct = input({ placeholder: 'text inside the files (optional)' });
        var out = el('div');
        dialog('Search under ' + state.path, el('div', {}, [el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-6' }, [field('Name (wildcards * ?)', nm)]), el('div', { cls: 'col-6' }, [field('Containing', ct)])]), out]), [btn('Search', 'bi-search', 'btn-fw-primary', function () {
          out.innerHTML = ''; out.appendChild(loading('Searching…'));
          fjob('fs.search', { path: state.path, name: nm.value || '*', content: ct.value }, { title: 'Search' }).then(function (r) {
            var res = r.result; out.innerHTML = '';
            out.appendChild(table(['Path', 'Line'], res.hits.map(function (x) { return [el('span', { cls: 'wsm-name-link wsm-mono', text: x.path, onclick: function () { modal('wsm-dialog').hide(); x.type === 'dir' ? go(x.path) : openFile(x.path); } }), el('span', { cls: 'wsm-mono', text: x.line })]; }), { empty: 'Nothing found.' }));
            if (res.truncated) out.appendChild(el('div', { cls: 'wsm-small text-muted', text: 'More results exist: narrow the search.' }));
          }).catch(function (e) { out.innerHTML = ''; fail(e); });
        })]);
      })
    ]);
    setPage([tb, drop, fileIn, info, listBox]);
    start();
  }

  // ======================================================================
  //  DOMAINS & VHOSTS
  // ======================================================================
  function pageSites() {
    var listBox = el('div');
    var info = null;
    function load() {
      listBox.innerHTML = ''; listBox.appendChild(loading());
      Promise.all([api('info', {}), api('vhosts.list', {})]).then(function (x) {
        info = x[0];
        var rows = x[1].vhosts.map(function (v) {
          var acts = el('div', { cls: 'd-flex gap-1 flex-wrap' }, [
            btn('', 'bi-file-earmark-code', null, function () { edit(v); }, 'Edit configuration'),
            v.enabled ? btn('', 'bi-toggle-on', null, function () { toggle(v, false); }, 'Disable') : btn('', 'bi-toggle-off', null, function () { toggle(v, true); }, 'Enable'),
            v.docroots[0] ? el('a', { cls: 'btn btn-sm btn-outline-secondary', href: CFG.base + 'files', title: 'Files', onclick: function () { localStorage.setItem(KEY + '.goto', v.docroots[0]); } }, [el('i', { cls: 'bi bi-folder2-open' })]) : null,
            btn('', 'bi-sliders', null, function () { localStorage.setItem(KEY + '.htaccess', JSON.stringify(v)); location.href = CFG.base + 'htaccess'; }, '.htaccess / rules'),
            btn('', 'bi-activity', null, function () { checkSite(v); }, 'Check it responds'),
            btn('', 'bi-trash', 'btn-outline-danger', function () { remove(v); }, 'Delete')]);
          return [el('div', {}, [el('strong', { text: v.server_names[0] || v.name }), el('div', { cls: 'text-muted wsm-small', text: v.server_names.slice(1).join(' ') })]),
            v.server, el('span', { cls: 'wsm-mono', text: v.name }), el('span', { cls: 'wsm-mono', text: v.docroots.join(' ') }),
            el('div', {}, [v.enabled ? badge('on', 'wsm-ok') : badge('off', 'wsm-muted'), v.ssl ? badge('HTTPS', 'wsm-info') : null]), acts];
        });
        listBox.innerHTML = ''; listBox.appendChild(table(['Site', 'Server', 'File', 'Document root', 'State', ''], rows, { empty: 'No virtual host found.' }));
      }).catch(function (e) { listBox.innerHTML = ''; listBox.appendChild(el('div', { cls: 'wsm-msg fw-alert fw-alert-danger', text: e.message })); });
    }
    function result(r, what) {
      if (r.restored) { flash('err', what + ': the server\'s configuration test failed, the previous configuration was restored and nothing was reloaded.\n' + (r.test_output || '')); return false; }
      flash('ok', what + (r.applied ? ' — tested and reloaded.' : '.')); return true;
    }
    function edit(v) {
      apiFull('vhost.get', { server: v.server, name: v.name }).then(function (d) {
        var r = d.result, host = el('div');
        var ed = WsmEditor.create(host, { text: r.content, lang: v.server === 'nginx' ? 'nginx' : 'apache' });
        dialog(v.server + ' · ' + v.name, el('div', {}, [el('p', { cls: 'wsm-small text-muted', text: 'Saving backs the file up, runs the server\'s own test and reloads only if it passes; otherwise the previous file comes back.' }), host]), [
          btn('Test only', 'bi-check2-circle', null, function () { api('vhost.test', { server: v.server }).then(function (t) { flash(t.ok ? 'ok' : 'err', (t.ok ? 'Configuration test passed. ' : 'Test failed: ') + t.output); }).catch(fail); }),
          btn('Save and reload', 'bi-save', 'btn-fw-primary', function () {
            if (!needWrites()) return;
            api('vhost.put', { server: v.server, name: v.name, content: ed.value(), base_sha256: r.sha256 }).then(function (w) { if (result(w, 'Saved')) { modal('wsm-dialog').hide(); load(); } }).catch(fail);
          })]);
      }).catch(fail);
    }
    function toggle(v, on) { if (!needWrites()) return; api(on ? 'vhost.enable' : 'vhost.disable', { server: v.server, name: v.name }).then(function (r) { result(r, on ? 'Enabled' : 'Disabled'); load(); }).catch(fail); }
    function remove(v) {
      confirmBox({ title: 'Delete site', text: 'Delete the virtual host ' + v.name + '? A backup of the file is kept on the server; the website files are NOT deleted.', danger: true, typed: v.name, ok: 'Delete' }).then(function (ok) {
        if (ok && needWrites()) api('vhost.delete', { server: v.server, name: v.name }).then(function (r) { result(r, 'Deleted'); load(); }).catch(fail);
      });
    }
    function checkSite(v) {
      var h = v.server_names[0] || 'localhost';
      Promise.all([api('http.check', { host: h, port: 80 }), v.ssl ? api('http.check', { host: h, port: 443, scheme: 'https' }) : Promise.resolve(null)]).then(function (x) {
        var t = 'http://' + h + ' → ' + x[0].status + ' ' + x[0].reason + (x[0].location ? ' (→ ' + x[0].location + ')' : '') + ' in ' + x[0].ms + ' ms';
        if (x[1]) t += '\nhttps://' + h + ' → ' + x[1].status + ' ' + x[1].reason + ' in ' + x[1].ms + ' ms';
        flash(x[0].status && x[0].status < 500 ? 'ok' : 'err', t);
      }).catch(fail);
    }
    function create() {
      var servers = info ? Object.keys(info.servers) : ['nginx', 'apache'];
      var f = {
        server: select(servers, servers[0]), names: input({ placeholder: 'example.com www.example.com' }),
        kind: select([['static', 'Static website (HTML)'], ['php', 'PHP application'], ['proxy', 'Forward to an application (reverse proxy)']], 'static'),
        docroot: input({ placeholder: '/var/www/example.com/public', cls: 'form-control form-control-sm wsm-mono' }),
        proxy: input({ placeholder: 'http://127.0.0.1:3000' }), php: input({ placeholder: 'auto-detected PHP-FPM socket' }),
        index: input({ placeholder: 'index.php index.html' }),
        https: check('HTTPS', false), certName: select(certChoices([])),
        redirect: check('Send HTTP visitors to HTTPS', true), upload: input({ type: 'number', min: 0, max: 10240, placeholder: 'e.g. 64' }),
        timeout: input({ type: 'number', min: 0, max: 3600, placeholder: 'e.g. 60' }), secHeaders: check('Add security headers (nosniff, frame, referrer)', true),
        logs: check('Own log files for this site', true), htaccess: check('Apache: read .htaccess files (AllowOverride All)', true),
        owner: input({ placeholder: 'user' }), group: input({ placeholder: 'group' }),
        port: input({ type: 'number', min: 1, max: 65535, value: 80 }), sport: input({ type: 'number', min: 1, max: 65535, value: 443 })
      };
      // SA-0026: the document root follows the first domain until it is
      // edited, and a new folder belongs to the web server's account
      // (wwwrun:www on SUSE Apache, www-data on Debian, apache/nginx on RHEL).
      var who = null, autoRoot = true, autoOwner = true;
      function base() { var w = who && who.web && who.web[f.server.value]; return (w && w.docroot_base) || '/var/www'; }
      function fillRoot() { if (!autoRoot) return; var n = (f.names.value.split(/[\s,]+/).filter(Boolean)[0] || '').replace(/\*/g, 'wildcard'); f.docroot.value = n ? base() + '/' + n + '/public' : ''; f.docroot.placeholder = base() + '/example.com/public'; }
      function fillOwner() { if (!autoOwner) return; var w = who && who.web && who.web[f.server.value]; f.owner.value = (w && w.user) || ''; f.group.value = (w && w.group) || ''; }
      f.names.addEventListener('input', fillRoot);
      f.docroot.addEventListener('input', function () { autoRoot = !f.docroot.value; });
      f.owner.addEventListener('input', function () { autoOwner = false; }); f.group.addEventListener('input', function () { autoOwner = false; });
      f.server.addEventListener('change', function () { fillRoot(); fillOwner(); });
      api('whoami', {}, { runAs: 'self' }).then(function (w) { who = w; fillRoot(); fillOwner(); }).catch(function () { fillRoot(); });
      // SI-0024: HTTPS picks a certificate of the server or makes one here;
      // without HTTPS the site is plain HTTP and needs none.
      var certNames = [];
      api('certs.list', {}).then(function (r) {
        certNames = r.certs.filter(function (c) { return c.name && c.status !== 'requested' && c.status !== 'missing'; }).map(function (c) { return c.name; });
        var keep = f.certName.value; f.certName.innerHTML = '';
        certChoices(certNames).forEach(function (o) { f.certName.appendChild(el('option', { value: o[0], text: o[1] })); });
        if (keep) f.certName.value = keep;
      }).catch(function () {});
      function syncTls() { var on = f.https.input.checked; f.sport.closest('.col-md-3').classList.toggle('d-none', !on); f.certName.parentNode.classList.toggle('d-none', !on); f.redirect.classList.toggle('d-none', !on); }
      f.https.input.addEventListener('change', syncTls);
      function sync() { f.proxy.parentNode.classList.toggle('d-none', f.kind.value !== 'proxy'); f.php.parentNode.classList.toggle('d-none', f.kind.value !== 'php'); }
      f.kind.addEventListener('change', sync);
      var body = el('div', {}, [
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-4' }, [field('Web server', f.server)]), el('div', { cls: 'col-md-8' }, [field('Domains (first = main name)', f.names)])]),
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-3' }, [field('HTTP port', f.port)]), el('div', { cls: 'col-md-3' }, [field('HTTPS port', f.sport)])]),
        field('Type of site', f.kind), field('Document root', f.docroot, 'Filled in from the first domain; created if it does not exist, with a placeholder page.'),
        field('Application address', f.proxy), field('PHP-FPM socket (empty = detect)', f.php),
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-4' }, [field('Index files', f.index)]), el('div', { cls: 'col-md-4' }, [field('Upload limit (MB)', f.upload)]), el('div', { cls: 'col-md-4' }, [field('Time limit (s)', f.timeout)])]),
        f.https, field('Certificate', f.certName, 'Own certificate files (.crt/.key or .pfx): import them on SSL Certificates › Import, then pick them here.'), f.redirect, f.secHeaders, f.logs, f.htaccess,
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-6' }, [field('Owner of a new document root', f.owner, 'Default: the account the web server runs as.')]), el('div', { cls: 'col-md-6' }, [field('Group', f.group)])])]);
      sync(); syncTls();
      dialog('New website', body, [btn('Create', 'bi-plus-lg', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        var names = f.names.value.split(/[\s,]+/).filter(Boolean);
        var args = { server: f.server.value, name: (names[0] || '').replace(/\*/g, 'wildcard'), server_names: names, kind: f.kind.value,
          docroot: f.docroot.value || (base() + '/' + (names[0] || 'site') + '/public'), proxy_to: f.proxy.value, php_socket: f.php.value,
          port: +f.port.value || 80, https_port: +f.sport.value || 443, group: f.group.value,
          index: f.index.value, https: f.https.input.checked, cert_name: '', redirect_https: f.redirect.input.checked,
          upload_mb: +f.upload.value || 0, timeout_s: +f.timeout.value || 0, security_headers: f.secHeaders.input.checked,
          own_logs: f.logs.input.checked, htaccess: f.htaccess.input.checked, owner: f.owner.value };
        var pick = f.certName.value, certStep = Promise.resolve(pick);
        if (args.https && /^new:/.test(pick)) {
          var cn = (names[0] || '').replace(/\*/g, 'wildcard').toLowerCase(), cname = cn, n = 2;
          while (certNames.indexOf(cname) >= 0) cname = cn + '-' + n++;
          var cargs = { name: cname, common_name: names[0] || '', sans: names, key_type: 'ec256' };
          certStep = (pick === 'new:self' ? api('cert.selfsign', cargs, { runAs: 'root' })
            : call(CFG.base + 'certs/sign', 'cert.sign', Object.assign({ provider: pick.slice(7) }, cargs))).then(function () {
            // a failed site creation below keeps the certificate: a retry reuses it
            certNames.push(cname); f.certName.appendChild(el('option', { value: cname, text: 'Existing certificate: ' + cname })); f.certName.value = cname;
            return cname;
          });
        }
        certStep.then(function (c) { args.cert_name = args.https ? c : ''; return api('vhost.create', args); }).then(function (r) {
          var mods = r.modules_enabled && r.modules_enabled.length ? ' (Apache modules enabled: ' + r.modules_enabled.join(', ') + ')' : '';
          if (result(r, 'Site ' + names[0] + ' created' + mods + (r.listen_added && r.listen_added.length ? ' (Apache now also listens on ' + r.listen_added.join(', ') + '; open the port in the firewall if needed)' : ''))) { modal('wsm-dialog').hide(); load(); }
          if (r.content) $('#wsm-trace-body').textContent = r.content;
        }).catch(fail);
      })]);
    }
    setPage([el('div', { cls: 'wsm-toolbar' }, [btn('New website', 'bi-plus-lg', 'btn-fw-primary', create), btn('', 'bi-arrow-repeat', null, load, 'Reload'),
      btn('Test configuration', 'bi-check2-circle', null, function () { Object.keys((info || { servers: {} }).servers).forEach(function (s) { api('vhost.test', { server: s }).then(function (t) { flash(t.ok ? 'ok' : 'err', s + ': ' + (t.ok ? 'configuration test passed' : 'test failed') + '\n' + t.output); }).catch(fail); }); })]), listBox]);
    load();
  }

  // ======================================================================
  //  SSL CERTIFICATES
  // ======================================================================
  function pageCerts() {
    var listBox = el('div'), acmeBox = el('div');
    var vhosts = [];
    function load() {
      listBox.innerHTML = ''; listBox.appendChild(loading());
      Promise.all([api('certs.list', {}), api('vhosts.list', {}).catch(function () { return { vhosts: [] }; })]).then(function (x) {
        vhosts = x[1].vhosts;
        var rows = x[0].certs.map(function (c) {
          var st = { valid: 'wsm-ok', expiring: 'wsm-warn', expired: 'wsm-bad', requested: 'wsm-info', missing: 'wsm-bad', unreadable: 'wsm-muted' }[c.status];
          var acts = el('div', { cls: 'd-flex gap-1 flex-wrap' }, [
            c.managed && c.status !== 'requested' ? btn('', 'bi-link', null, function () { assign(c); }, 'Use on a site') : null,
            c.managed && c.pending ? btn('', 'bi-upload', null, function () { install(c); }, 'Install the signed certificate') : null,
            c.managed ? btn('', 'bi-arrow-repeat', null, function () { request(c); }, 'Renew') : null,
            btn('', 'bi-shield-check', null, function () { tls(c); }, 'Check TLS on a site'),
            c.managed && !c.used_by.length ? btn('', 'bi-trash', 'btn-outline-danger', function () { delCert(c); }, 'Delete') : null]);
          return [el('div', {}, [el('strong', { text: c.name || c.subject || c.path }), el('div', { cls: 'text-muted wsm-small wsm-mono', text: c.path })]),
            el('div', { cls: 'wsm-small', text: c.sans.slice(0, 6).join(', ') + (c.sans.length > 6 ? '…' : '') }), c.issuer,
            el('div', {}, [badge(c.status, st), c.not_after ? el('div', { cls: 'wsm-small', text: when(c.not_after).slice(0, 10) + ' (' + c.days_left + ' d)' }) : null]),
            el('div', { cls: 'wsm-small', text: c.used_by.map(function (u) { return u.server + '/' + u.vhost + (u.enabled ? '' : ' (off)'); }).join(', ') || '—' }), acts];
        });
        listBox.innerHTML = ''; listBox.appendChild(table(['Certificate', 'Names', 'Issuer', 'Expires', 'Used by', ''], rows, { empty: 'No certificate found.' }));
        var soon = x[0].certs.filter(function (c) { return c.status === 'expiring' || c.status === 'expired'; });
        if (soon.length) flash('warn', soon.length + ' certificate(s) expire soon or have expired: ' + soon.map(function (c) { return c.name || c.subject; }).join(', '));
      }).catch(function (e) { listBox.innerHTML = ''; listBox.appendChild(el('div', { cls: 'wsm-msg fw-alert fw-alert-danger', text: e.message })); });
      acmeBox.innerHTML = ''; acmeBox.appendChild(loading('Asking certbot…'));
      api('acme.status', {}).then(function (a) {
        acmeBox.innerHTML = '';
        if (!a.certbot) { acmeBox.append(el('p', { cls: 'wsm-small', text: 'certbot is not installed on this server.' }), el('a', { cls: 'btn btn-sm btn-outline-secondary', href: CFG.base + 'packages?q=certbot', text: 'Install certbot (Packages)' })); return; }
        acmeBox.append(el('div', { cls: 'wsm-small mb-1', text: a.certbot + ' · renewal timer: ' + (a.timer || 'none') }),
          table(['Name', 'Domains', 'Expiry'], a.certs.map(function (c) { return [c.name, (c.domains || []).join(' '), c.expiry]; }), { empty: 'No Let\'s Encrypt certificate (or not readable without root).' }),
          el('div', { cls: 'wsm-toolbar mt-2' }, [btn('Request', 'bi-plus-lg', 'btn-fw-primary', acmeIssue), btn('Renew all', 'bi-arrow-repeat', null, function () { acmeRenew(false); }), btn('Test renewal', 'bi-check2-circle', null, function () { acmeRenew(true); }),
            btn('Automatic renewal on', 'bi-alarm', null, function () { api('acme.autorenew', { enable: true }).then(function (r) { flash(r.ok ? 'ok' : 'err', r.timer + ': ' + (r.ok ? 'enabled' : r.output)); load(); }).catch(fail); })]));
      }).catch(function (e) { acmeBox.innerHTML = ''; acmeBox.appendChild(el('div', { cls: 'wsm-msg fw-alert fw-alert-danger', text: e.message })); });
    }
    function vhostOptions() { return vhosts.filter(function (v) { return v.ssl; }).map(function (v) { return [v.server + '|' + v.name, v.server + ' · ' + (v.server_names[0] || v.name)]; }); }
    function assign(c) {
      var opts = vhostOptions(); if (!opts.length) return flash('warn', 'No HTTPS site yet: create one with HTTPS on Domains & VHosts.');
      var s = select(opts, opts[0][0]);
      dialog('Use ' + c.name + ' on a site', field('Site', s), [btn('Apply', 'bi-link', 'btn-fw-primary', function () {
        if (!needWrites()) return; var p = s.value.split('|');
        api('cert.assign', { server: p[0], name: p[1], cert: c.name }).then(function (r) { if (r.restored) flash('err', 'Test failed, restored: ' + r.test_output); else { flash('ok', 'The site now uses ' + c.name + ' (tested and reloaded).'); modal('wsm-dialog').hide(); load(); } }).catch(fail);
      })], false);
    }
    function request(c) {
      var f = { name: input({ value: c ? c.name : '', placeholder: 'example-com' }), cn: input({ value: c ? (c.subject || '') : '', placeholder: 'example.com' }),
        sans: input({ value: c ? c.sans.join(' ') : '', placeholder: 'example.com www.example.com' }), kt: select([['ec256', 'ECDSA P-256'], ['ec384', 'ECDSA P-384'], ['rsa2048', 'RSA 2048'], ['rsa4096', 'RSA 4096']], 'ec256'),
        prov: select([['', 'Only make the request (I sign it elsewhere)']].concat((CFG.providers || []).map(function (p) { return [p, 'Sign with SATOM Certificate Manager: ' + p]; })), CFG.providers && CFG.providers[0] && CFG.can_sign ? CFG.providers[0] : '') };
      dialog(c ? 'Renew ' + c.name : 'New certificate request', el('div', {}, [el('p', { cls: 'wsm-small text-muted', text: 'The private key is generated ON the server and never leaves it. The request is signed by your internal CA (Certificate Manager) and installed, or you download the request.' }),
        field('Name', f.name), field('Common name', f.cn), field('All names (SAN)', f.sans), field('Key', f.kt), field('Signing', f.prov)]), [btn('Continue', 'bi-check', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        var args = { name: f.name.value, common_name: f.cn.value, sans: f.sans.value.split(/[\s,]+/).filter(Boolean), key_type: f.kt.value };
        if (f.prov.value) {
          call(CFG.base + 'certs/sign', 'cert.sign', Object.assign({ provider: f.prov.value }, args)).then(function (d) { modal('wsm-dialog').hide(); flash('ok', 'Signed and installed (' + d.result.days_left + ' days).'); load(); }).catch(fail);
        } else api('cert.csr', args).then(function (r) { modal('wsm-dialog').hide(); dialog('Certificate request for ' + r.name, el('div', {}, [el('p', { text: 'Have it signed, then press Install on the certificate row.' }), pre(r.csr, true)]), [btn('Download', 'bi-download', null, function () { download(r.name + '.csr', r.csr); })]); load(); }).catch(fail);
      })], false);
    }
    function install(c) {
      var t = el('textarea', { cls: 'form-control wsm-mono', rows: 10, placeholder: '-----BEGIN CERTIFICATE-----' });
      dialog('Install signed certificate for ' + c.name, field('Certificate and chain (PEM)', t), [btn('Install', 'bi-upload', 'btn-fw-primary', function () {
        if (!needWrites()) return; api('cert.install', { name: c.name, certificate: t.value }).then(function () { modal('wsm-dialog').hide(); flash('ok', 'Installed.'); load(); }).catch(fail);
      })], false);
    }
    function importCert() {
      var n = input({ placeholder: 'example-com' }), cert = el('textarea', { cls: 'form-control wsm-mono', rows: 6, placeholder: '-----BEGIN CERTIFICATE-----' }),
        key = el('textarea', { cls: 'form-control wsm-mono', rows: 5, placeholder: 'PEM private key (BEGIN … PRIVATE KEY)', autocomplete: 'off' }), chain = el('textarea', { cls: 'form-control wsm-mono', rows: 4, placeholder: 'intermediate CA certificates (optional)' });
      // SI-0024: the files as a CA hands them out -- PEM or DER .crt/.cer,
      // .key, or one .pfx/.p12 (certificate + key + chain, with its password).
      var p12 = '', p12Note = el('div', { cls: 'wsm-small' }), pw = input({ type: 'password', autocomplete: 'off', placeholder: 'password of the .pfx / .p12 (empty if none)' }), pwBox = field('PFX password', pw);
      pwBox.classList.add('d-none');
      var files = input({ type: 'file', multiple: true, accept: '.pem,.crt,.cer,.der,.key,.pfx,.p12' });
      function b64(bytes) { var s = ''; for (var i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192)); return btoa(s); }
      files.addEventListener('change', function () {
        [].forEach.call(files.files, function (file) {
          var r = new FileReader();
          r.onload = function () {
            var bytes = new Uint8Array(r.result), text = new TextDecoder().decode(bytes);
            if (/\.(pfx|p12)$/i.test(file.name)) { p12 = b64(bytes); p12Note.textContent = file.name + ': certificate, key and chain are read from it on the server.'; pwBox.classList.remove('d-none'); if (!n.value) n.value = file.name.replace(/\.(pfx|p12)$/i, '').toLowerCase().replace(/[^a-z0-9._-]+/g, '-'); return; }
            if (text.indexOf('-----BEGIN') < 0) text = '-----BEGIN CERTIFICATE-----\n' + b64(bytes).match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE-----\n';
            var k = text.match(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----/);
            if (k) key.value = k[0] + '\n';
            (text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || []).forEach(function (c) { if (!cert.value.trim()) cert.value = c + '\n'; else chain.value += c + '\n'; });
          };
          r.readAsArrayBuffer(file);
        });
      });
      dialog('Import an existing certificate', el('div', {}, [el('p', { cls: 'wsm-small text-muted', text: 'The private key goes straight to the server (0600, root only). SATOM checks it matches the certificate, never stores it, never logs it and never shows it again.' }),
        field('Name', n), field('Load from files', files, 'Or paste below. PEM or DER (.crt, .cer, .pem, .key), or one .pfx / .p12.'), p12Note, pwBox, field('Certificate', cert), field('Private key', key), field('CA chain', chain)]), [btn('Import', 'bi-upload', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        var a = p12 ? { name: n.value, pkcs12: p12, password: pw.value } : { name: n.value, certificate: cert.value, private_key: key.value, chain: chain.value };
        api('cert.import', a, { runAs: 'root' }).then(function (r) { key.value = ''; pw.value = ''; p12 = ''; modal('wsm-dialog').hide(); flash('ok', 'Imported ' + r.name + ' (' + r.days_left + ' days).'); load(); }).catch(fail);
      })], false);
    }
    function acmeIssue() {
      var d = input({ placeholder: 'example.com www.example.com' }), m = select([['webroot', 'Webroot (the site keeps running)'], ['nginx', 'nginx plugin'], ['apache', 'Apache plugin'], ['standalone', 'Standalone (port 80 must be free)']], 'webroot'),
        w = input({ placeholder: '/var/www/example.com/public', cls: 'form-control form-control-sm wsm-mono' }), e = input({ type: 'email', placeholder: 'admin@example.com' }), kt = select([['ecdsa', 'ECDSA'], ['rsa', 'RSA']], 'ecdsa'), st = check('Test (staging, not trusted by browsers)', false);
      var bar = progressBar();
      dialog('Let\'s Encrypt certificate', el('div', {}, [field('Domains', d), field('Method', m), field('Webroot', w), field('Email for expiry notices', e), field('Key type', kt), st, bar]), [btn('Request', 'bi-patch-check', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        job('acme.issue', { domains: d.value.split(/[\s,]+/).filter(Boolean), method: m.value, webroot: w.value, email: e.value, key_type: kt.value, staging: st.input.checked }, { title: 'Let\'s Encrypt ' + d.value, progress: bar.bar }).then(function (r) {
          var res = r.result; dialog(res.ok ? 'Certificate issued' : 'certbot failed', pre(res.output), [], true); if (res.ok) load();
        }).catch(fail);
      })], false);
    }
    function acmeRenew(dry) { job('acme.renew', { dry_run: dry }, { title: 'certbot renew' }).then(function (r) { dialog('certbot renew' + (dry ? ' (test)' : ''), pre(r.result.output), [], true); load(); }).catch(fail); }
    function tls(c) {
      var host = input({ value: (c.sans[0] || c.subject || '').replace('*.', 'www.') }), port = input({ value: '443', type: 'number' });
      var out = el('div');
      dialog('TLS check', el('div', {}, [el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-8' }, [field('Site name', host)]), el('div', { cls: 'col-4' }, [field('Port', port)])]), out]), [btn('Check', 'bi-shield-check', 'btn-fw-primary', function () {
        out.innerHTML = ''; out.appendChild(loading());
        api('tls.check', { host: host.value, port: +port.value }).then(function (r) {
          var kv = el('div', { cls: 'wsm-kv' });
          function row(k, v) { kv.append(el('div', { text: k }), v instanceof Node ? v : el('div', { text: v })); }
          row('Trusted chain', r.verify.trusted ? badge('yes', 'wsm-ok') : el('div', {}, [badge('no', 'wsm-bad'), ' ', r.verify.error]));
          row('Name matches', r.verify.hostname_ok ? badge('yes', 'wsm-ok') : badge('no', 'wsm-bad'));
          row('Expires', r.not_after ? when(r.not_after) + ' (' + r.days_left + ' days)' : '?');
          row('Names (SAN)', (r.sans || []).join(', '));
          Object.keys(r.protocols).forEach(function (p) { var v = r.protocols[p]; row(p, badge(v, v === 'accepted' ? (/1(\.1)?$/.test(p) && p !== 'TLSv1.2' && p !== 'TLSv1.3' ? 'wsm-bad' : 'wsm-ok') : 'wsm-muted')); });
          if (r.weak_protocols.length) row('Warning', badge('old TLS versions accepted: ' + r.weak_protocols.join(', '), 'wsm-warn'));
          out.innerHTML = ''; out.appendChild(kv);
        }).catch(function (e) { out.innerHTML = ''; fail(e); });
      })], false);
    }
    function delCert(c) { confirmBox({ text: 'Delete certificate ' + c.name + '? A backup is kept on the server.', danger: true, typed: c.name }).then(function (ok) { if (ok && needWrites()) api('cert.delete', { name: c.name }).then(function () { flash('ok', 'Deleted.'); load(); }).catch(fail); }); }
    setPage([el('div', { cls: 'wsm-toolbar' }, [btn('New request', 'bi-plus-lg', 'btn-fw-primary', function () { request(null); }), btn('Import', 'bi-upload', null, importCert), btn('', 'bi-arrow-repeat', null, load, 'Reload')]),
      listBox, card('Let\'s Encrypt (certbot)', 'bi-patch-check', [acmeBox], 'mt-3')]);
    load();
  }

  // ======================================================================
  //  SECURITY
  // ======================================================================
  function pageSecurity() {
    var out = el('div');
    function scan() {
      out.innerHTML = ''; var bar = progressBar(); out.append(el('p', { cls: 'wsm-small', text: 'Scanning document roots, web server and SSH configuration, ports, firewall and failed logins…' }), bar);
      job('security.scan', {}, { title: 'Security scan', progress: bar.bar }).then(function (r) {
        var s = r.result; out.innerHTML = '';
        var cls = s.score >= 80 ? 'good' : s.score >= 50 ? 'mid' : 'bad';
        var counts = {}; s.findings.forEach(function (f) { counts[f.severity] = (counts[f.severity] || 0) + 1; });
        out.appendChild(el('div', { cls: 'row g-3 mb-3' }, [
          el('div', { cls: 'col-md-3' }, [card('Security score', 'bi-speedometer', [el('div', { cls: 'wsm-score ' + cls, text: s.score }), el('div', { cls: 'wsm-small text-muted', text: s.complete ? 'complete scan' : 'partial: some checks need root (run as Administrator)' })])]),
          el('div', { cls: 'col-md-3' }, [card('Problems', 'bi-exclamation-triangle', ['critical', 'high', 'medium', 'low', 'info'].map(function (k) { return el('div', { cls: 'wsm-sev-' + k, text: k + ': ' + (counts[k] || 0) }); }))]),
          el('div', { cls: 'col-md-3' }, [card('Firewall', 'bi-bricks', [el('div', { text: (s.firewall.kind || 'none') + ' — ' + (s.firewall.active ? 'active' : s.firewall.active === false ? 'inactive' : 'unknown') }),
            s.firewall.kind ? el('div', { cls: 'mt-2 d-flex gap-1' }, [btn('Rules', 'bi-list', null, function () { fwDialog(s.firewall); })]) : null])]),
          el('div', { cls: 'col-md-3' }, [card('Failed SSH logins (24 h)', 'bi-person-x', [el('div', { cls: 'wsm-score ' + (s.failed_logins_24h > 50 ? 'bad' : 'good'), text: s.failed_logins_24h }), el('div', { cls: 'wsm-small', text: 'fail2ban: ' + (s.fail2ban.installed ? (s.fail2ban.jails.join(', ') || 'no jail') : 'not installed') }),
            s.fail2ban.installed ? btn('fail2ban', 'bi-shield', null, f2b) : null])])]));
        out.appendChild(table(['Severity', 'Problem', 'Details', 'What to do', ''], s.findings.map(function (f) {
          var fix = null;
          if (/World-writable/.test(f.title) && f.path) fix = btn('Fix', 'bi-wrench', null, function () { confirmBox({ text: 'Change ' + f.path + ' to 755 (folders) / 644 (files)?' }).then(function (ok) { if (ok && needWrites()) api('fs.chmod', { paths: [f.path], mode: '644', dir_mode: '755', recursive: true }).then(function () { flash('ok', 'Fixed.'); }).catch(fail); }); });
          if (/Sensitive file/.test(f.title) && f.path) fix = btn('Delete', 'bi-trash', 'btn-outline-danger', function () { confirmBox({ text: 'Delete ' + f.path + '? A backup is kept on the server.', danger: true }).then(function (ok) { if (ok && needWrites()) api('fs.delete', { paths: [f.path], recursive: true }).then(function () { flash('ok', 'Deleted.'); }).catch(fail); }); });
          return [el('span', { cls: 'wsm-sev-' + f.severity, text: f.severity }), f.title, el('span', { cls: 'wsm-small wsm-wrap', text: f.detail }), f.fix, fix];
        }), { empty: 'No problem found.' }));
        out.appendChild(card('Listening ports', 'bi-ethernet', [table(['Protocol', 'Address', 'Program'], s.ports.map(function (p) { return [p.proto, p.local, p.process]; }), { empty: 'Unknown (needs ss).' })], 'mt-3'));
        out.appendChild(el('div', { cls: 'wsm-advanced-only mt-3' }, [card('SSH server', 'bi-key', [pre(JSON.stringify(s.sshd, null, 1), true)])]));
      }).catch(function (e) { out.innerHTML = ''; fail(e); });
    }
    function fwDialog(fw) {
      var port = input({ placeholder: '443 or 8000-8100' }), proto = select(['tcp', 'udp'], 'tcp'), src = input({ placeholder: 'any, or 203.0.113.0/24' }), act = select([['allow', 'Allow'], ['deny', 'Block'], ['remove', 'Remove an allow rule']], 'allow');
      dialog('Firewall (' + fw.kind + ')', el('div', {}, [pre(fw.detail, true), el('hr'), el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-3' }, [field('Action', act)]), el('div', { cls: 'col-3' }, [field('Port', port)]), el('div', { cls: 'col-2' }, [field('Protocol', proto)]), el('div', { cls: 'col-4' }, [field('From', src)])])]), [
        btn(fw.active ? 'Turn firewall off' : 'Turn firewall on', 'bi-power', 'btn-outline-danger', function () {
          confirmBox({ title: 'Firewall', text: fw.active ? 'Turn the firewall OFF? Every listening port becomes reachable.' : 'Turn the firewall ON? SATOM allows SSH first so you keep access; every other port not allowed is closed.', danger: true, typed: fw.active ? 'OFF' : 'ON' }).then(function (ok) {
            if (ok && needWrites()) api('fw.enable', { enable: !fw.active }, { runAs: 'root' }).then(function (r) { flash(r.ok ? 'ok' : 'err', r.output); modal('wsm-dialog').hide(); }).catch(fail);
          });
        }),
        btn('Apply rule', 'bi-check', 'btn-fw-primary', function () {
          confirmBox({ title: 'Firewall rule', text: act.value + ' ' + port.value + '/' + proto.value + (src.value ? ' from ' + src.value : '') + ' — changing the firewall can cut access to services. Continue?', typed: 'APPLY' }).then(function (ok) {
            if (ok && needWrites()) api('fw.rule', { action: act.value, port: port.value, proto: proto.value, source: src.value }, { runAs: 'root' }).then(function (r) { flash(r.ok ? 'ok' : 'err', r.output || 'done'); }).catch(fail);
          });
        })]);
    }
    function f2b() {
      api('f2b.status', {}, { runAs: 'root' }).then(function (r) {
        var jail = input({ value: 'sshd' }), ip = input({ placeholder: '203.0.113.7' });
        dialog('fail2ban', el('div', {}, [pre(r.output, true), el('div', { cls: 'row g-2 mt-2' }, [el('div', { cls: 'col-6' }, [field('Jail', jail)]), el('div', { cls: 'col-6' }, [field('Unban address', ip)])])]), [btn('Unban', 'bi-unlock', 'btn-fw-primary', function () {
          api('f2b.unban', { jail: jail.value, ip: ip.value }, { runAs: 'root' }).then(function (x) { flash(x.ok ? 'ok' : 'err', x.output || 'done'); }).catch(fail);
        })], false);
      }).catch(fail);
    }
    setPage([el('div', { cls: 'wsm-toolbar' }, [btn('Run security scan', 'bi-shield-check', 'btn-fw-primary', scan), el('span', { cls: 'wsm-small text-muted', text: 'Read-only: nothing changes until you press a Fix or firewall button and confirm.' })]), out]);
  }

  // ======================================================================
  //  .HTACCESS
  // ======================================================================
  function pageHtaccess() {
    var preset = null; try { preset = JSON.parse(localStorage.getItem(KEY + '.htaccess') || 'null'); } catch (e) { preset = null; }
    var vh = el('div'), work = el('div'), rules = [], vhosts = [], cur = null, current = null;
    function load() {
      vh.innerHTML = ''; vh.appendChild(loading());
      api('vhosts.list', {}).then(function (r) {
        vhosts = r.vhosts.filter(function (v) { return v.docroots.length; });
        var list = el('div', { cls: 'wsm-list fw-card' });
        vhosts.forEach(function (v) {
          var it = el('div', { cls: 'item', onclick: function () { Array.prototype.forEach.call(list.children, function (x) { x.classList.remove('active'); }); it.classList.add('active'); pick(v); } }, [el('strong', { text: v.server_names[0] || v.name }), el('div', { cls: 'wsm-small text-muted', text: v.server + ' · ' + v.docroots[0] })]);
          list.appendChild(it);
          if (preset && preset.name === v.name && preset.server === v.server) setTimeout(function () { it.click(); }, 0);
        });
        if (!vhosts.length) list.appendChild(el('div', { cls: 'p-3 text-muted wsm-small', text: 'No website with a document root on this server yet. Create one in Domains & VHosts.' }));
        vh.innerHTML = ''; vh.appendChild(list);
        localStorage.removeItem(KEY + '.htaccess');
      }).catch(function (e) { vh.innerHTML = ''; fail(e); });
    }
    function pick(v) {
      cur = v; rules = []; work.innerHTML = ''; work.appendChild(loading());
      var path = v.docroots[0].replace(/\/$/, '') + '/.htaccess';
      Promise.all([api('fs.read', { path: path, text: true }).catch(function (e) { if (e.data && /not_found/.test(e.data.error)) return { content: '', sha256: '' }; throw e; }),
        v.server === 'apache' ? api('apache.override', { path: v.docroots[0] }).catch(function () { return null; }) : Promise.resolve(null)]).then(function (x) {
        current = x[0]; draw(path, x[1]);
      }).catch(function (e) { work.innerHTML = ''; fail(e); });
    }
    function draw(path, override) {
      work.innerHTML = '';
      var isNginx = cur.server === 'nginx';
      var head = el('div', { cls: 'mb-2' }, [el('strong', { text: path }), ' ', isNginx ? badge('nginx: .htaccess is NOT read', 'wsm-warn') : override ? (override.enabled ? badge('Apache reads .htaccess here (AllowOverride ' + override.allow_override + ')', 'wsm-ok') : badge('Apache IGNORES .htaccess here (AllowOverride ' + override.allow_override + ')', 'wsm-bad')) : null]);
      if (isNginx) head.appendChild(el('p', { cls: 'wsm-small mt-1', text: 'nginx never reads .htaccess. Build the rules below: SATOM converts what nginx can do and applies it to the site\'s configuration (tested, restored on failure). Rules with no nginx equivalent are listed and NOT applied.' }));
      var ruleType = select(Object.keys(CFG.rules).map(function (k) { return [k, CFG.rules[k]]; }), 'force_https');
      var params = el('div', { cls: 'mb-2' }), ruleList = el('div');
      function paramFields() {
        params.innerHTML = ''; var t = ruleType.value, f = {};
        if (t === 'redirect') { f.from = input({ placeholder: '/old-page' }); f.to = input({ placeholder: '/new-page or https://other.site/page' }); f.permanent = check('Permanent (301)', true); params.append(field('From', f.from), field('To', f.to), f.permanent); }
        if (t === 'redirect_domain') { f.to = input({ placeholder: 'new-domain.com' }); params.append(field('New domain', f.to)); }
        if (t === 'block_ip' || t === 'allow_only') { f.ips = input({ placeholder: '203.0.113.7, 198.51.100.0/24' }); params.append(field('Addresses', f.ips)); }
        if (t === 'protect_dir') { f.htpasswd = input({ value: '/etc/apache2/.htpasswd' }); f.realm = input({ value: 'Restricted area' }); params.append(field('Password file (htpasswd)', f.htpasswd), field('Title shown', f.realm)); }
        if (t === 'deny_files') { f.files = input({ value: '.env *.sql *.bak *.log .git* composer.* *.ini' }); params.append(field('File patterns', f.files)); }
        if (t === 'error_page') { f.code = select(['404', '403', '500', '503'], '404'); f.page = input({ value: '/404.html' }); params.append(field('Error', f.code), field('Page', f.page)); }
        if (t === 'block_bots') { f.agents = input({ value: 'AhrefsBot, SemrushBot, MJ12bot, DotBot' }); params.append(field('Bot names', f.agents)); }
        if (t === 'rewrite') { f.pattern = input({ placeholder: '^blog/(.*)$' }); f.target = input({ placeholder: '/news/$1' }); f.flags = input({ value: 'L,R=301' }); params.append(field('Pattern', f.pattern), field('Target', f.target), field('Flags', f.flags)); }
        params.fields = f;
      }
      ruleType.addEventListener('change', paramFields); paramFields();
      function drawRules() {
        ruleList.innerHTML = '';
        rules.forEach(function (r, i) { ruleList.appendChild(el('div', { cls: 'wsm-rule d-flex justify-content-between' }, [el('span', { text: CFG.rules[r.type] + (r.from ? ': ' + r.from + ' → ' + r.to : r.to ? ': ' + r.to : r.ips ? ': ' + r.ips : '') }), btn('', 'bi-x', null, function () { rules.splice(i, 1); drawRules(); preview(); })])); });
      }
      var editorHost = el('div'), conv = el('div', { cls: 'mt-2' });
      var ed = WsmEditor.create(editorHost, { text: current.content || '', lang: 'apache', height: '300px' });
      function preview() {
        post(CFG.base.replace(/[^/]+\/$/, '') + 'htaccess/render', { rules: rules, existing: ed.value() }).then(function (d) {
          if (!d.ok) return fail(new Error(d.error));
          if (rules.length) ed.setValue(d.text);
          showConv(d.nginx);
        });
      }
      function showConv(n) {
        conv.innerHTML = '';
        if (!isNginx) return;
        conv.append(el('div', { cls: 'wsm-card-title' }, ['nginx equivalent']), pre(n.nginx || '(nothing to apply)', true));
        if (n.skipped.length) conv.append(el('div', { cls: 'wsm-msg fw-alert fw-alert-warning mt-2' }, [el('div', {}, [el('strong', { text: 'Not converted — will NOT be applied on nginx:' }), el('ul', { cls: 'mb-0' }, n.skipped.map(function (s) { return el('li', {}, [el('code', { text: s.line }), ' — ' + s.why]); }))])]));
        conv.nginx = n;
      }
      ed.onChange(function () { if (isNginx) post(CFG.base.replace(/[^/]+\/$/, '') + 'htaccess/convert', { text: ed.value() }).then(function (d) { if (d.ok) showConv(d); }); });
      var tpl = select([['', 'Start from a template…']].concat(Object.keys(CFG.templates).map(function (k) { return [k, CFG.templates[k].label]; })), '');
      tpl.addEventListener('change', function () { if (tpl.value) { ed.setValue(CFG.templates[tpl.value].text); rules = []; drawRules(); preview(); } });
      var add = btn('Add rule', 'bi-plus', null, function () {
        var r = { type: ruleType.value }, f = params.fields || {};
        Object.keys(f).forEach(function (k) { r[k] = f[k].input ? f[k].input.checked : f[k].value; });
        rules.push(r); drawRules(); preview();
      });
      var apply = btn(isNginx ? 'Apply to the nginx site' : 'Save .htaccess', 'bi-save', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        if (isNginx) {
          var n = conv.nginx || { nginx: '' };
          confirmBox({ text: 'Apply ' + (n.converted || []).length + ' converted line(s) to ' + cur.name + '? The server configuration is tested and restored if it fails.' + ((n.skipped || []).length ? ' ' + n.skipped.length + ' line(s) cannot be converted and are NOT applied.' : '') }).then(function (ok) {
            if (ok) api('vhost.snippet', { server: 'nginx', name: cur.name, marker: 'htaccess', content: n.nginx || '' }).then(function (r) { if (r.restored) flash('err', 'nginx -t failed, restored: ' + r.test_output); else flash('ok', 'Applied to the nginx site (tested and reloaded).'); }).catch(fail);
          });
        } else {
          api('htaccess.apply', { path: path, content: ed.value(), host: cur.server_names[0] || '', port: 80 }).then(function (r) {
            if (r.restored) flash('err', 'The site answered ' + r.check.status + ' with the new rules: the previous .htaccess was restored.');
            else flash('ok', 'Saved.' + (r.check ? ' The site answers ' + r.check.status + '.' : '') + (override && !override.enabled ? ' Note: Apache ignores .htaccess in this folder (AllowOverride None).' : ''));
          }).catch(fail);
        }
      });
      work.append(head, el('div', { cls: 'row g-3' }, [
        el('div', { cls: 'col-lg-5' }, [card('Wizard', 'bi-magic', [field('Rule', ruleType), params, add, el('hr'), ruleList, field('Templates', tpl)])]),
        el('div', { cls: 'col-lg-7' }, [card(isNginx ? 'Rules (Apache syntax, converted for nginx)' : '.htaccess', 'bi-file-earmark-code', [editorHost, conv, el('div', { cls: 'mt-2' }, [apply])])])]));
      if (isNginx) ed.textarea.dispatchEvent(new Event('input'));
    }
    setPage([el('div', { cls: 'wsm-split' }, [vh, work])]);
    work.appendChild(el('div', { cls: 'text-muted p-3', text: 'Pick a site on the left.' }));
    load();
  }

  // ======================================================================
  //  SCRIPTS
  // ======================================================================
  function pageScripts() {
    var list = el('div', { cls: 'wsm-list fw-card' }), work = el('div'), runs = el('div');
    var scripts = CFG.scripts || [];
    function drawList() {
      list.innerHTML = '';
      list.appendChild(el('div', { cls: 'item', onclick: function () { edit(null); } }, [el('i', { cls: 'bi bi-plus-lg' }), ' New script']));
      scripts.forEach(function (s) { list.appendChild(el('div', { cls: 'item', onclick: function () { edit(s); } }, [el('strong', { text: s.name }), ' ', badge(s.interpreter), s.shared ? badge('template', 'wsm-info') : null, el('div', { cls: 'wsm-small text-muted', text: s.description })])); });
    }
    function edit(s) {
      s = s || { name: '', interpreter: 'bash', content: '#!/bin/bash\nset -eu\necho "Hello from $(whoami) on $(hostname)"\n', args: [], cwd: '', timeout: 300, shared: false, mine: true };
      work.innerHTML = '';
      var name = input({ value: s.name }), desc = input({ value: s.description || '' }), interp = select([['bash', 'Bash'], ['sh', 'sh'], ['python', 'Python 3'], ['php', 'PHP'], ['perl', 'Perl'], ['custom', 'Custom (#! line)']], s.interpreter);
      var args = el('textarea', { cls: 'form-control form-control-sm wsm-mono', rows: 2, placeholder: 'one argument per line' }); args.value = (s.args || []).join('\n');
      var cwd = input({ value: s.cwd || '', placeholder: 'home folder of the account' }), tmo = input({ type: 'number', value: s.timeout || 300, min: 1, max: 3600 }), shared = check('Template: other operators can see and run it', s.shared);
      var host = el('div'), up = el('input', { type: 'file', cls: 'd-none' });
      var ed = WsmEditor.create(host, { text: s.content, lang: { python: 'python', php: 'php', perl: 'perl' }[s.interpreter] || 'bash', height: '340px' });
      interp.addEventListener('change', function () { ed.setLang({ python: 'python', php: 'php', perl: 'perl' }[interp.value] || 'bash'); });
      up.addEventListener('change', function () { var f = up.files[0]; if (!f) return; var rd = new FileReader(); rd.onload = function () { ed.setValue(String(rd.result)); if (!name.value) name.value = f.name; if (/\.py$/.test(f.name)) interp.value = 'python'; else if (/\.php$/.test(f.name)) interp.value = 'php'; else if (/\.pl$/.test(f.name)) interp.value = 'perl'; interp.dispatchEvent(new Event('change')); }; rd.readAsText(f); });
      function data() { return { name: name.value, description: desc.value, interpreter: interp.value, content: ed.value(), args: args.value.split('\n').filter(function (x) { return x !== ''; }), cwd: cwd.value, timeout: +tmo.value || 300, shared: shared.input.checked }; }
      var out = el('div', { cls: 'mt-2' });
      var save = btn('Save to library', 'bi-save', null, function () {
        post(CFG.base.replace(/[^/]+\/$/, '') + 'scripts' + (s.id ? '/' + s.id : ''), data()).then(function (d) { if (!d.ok) return fail(new Error(d.error)); scripts = d.scripts; s = d.script; drawList(); flash('ok', 'Saved.'); });
      });
      var del = s.id && s.mine ? btn('Delete', 'bi-trash', 'btn-outline-danger', function () { confirmBox({ text: 'Delete script ' + s.name + '?', danger: true }).then(function (ok) { if (ok) post(CFG.base.replace(/[^/]+\/$/, '') + 'scripts/' + s.id, { delete: true }).then(function (d) { if (!d.ok) return fail(new Error(d.error)); scripts = scripts.filter(function (x) { return x.id !== s.id; }); drawList(); work.innerHTML = ''; }); }); }) : null;
      var run = btn('Run…', 'bi-play-fill', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        var c = currentCred(); if (!c) return fail(new Error('Pick a credential.'));
        var d = data(), r = runSel.value;
        var who = r === 'root' ? 'root (through sudo, as ' + c.ssh_user + ')' : r === 'auto' ? c.ssh_user + ' (sudo only if refused — scripts are not retried: pick Administrator to run as root)' : c.ssh_user;
        var kv = el('div', { cls: 'wsm-kv' });
        [['Server', CFG.name + ' (' + CFG.host + ')'], ['Signs in as', c.ssh_user + ' — credential ' + c.name], ['Runs as', who], ['Authentication', c.store_secret ? 'stored ' + c.auth_type : c.auth_type + ' asked now'],
          ['Working folder', d.cwd || 'home folder of ' + c.ssh_user], ['Command', ({ bash: 'bash', sh: 'sh', python: 'python3', php: 'php', perl: 'perl', custom: '(the #! line)' })[d.interpreter] + ' <script> ' + d.args.join(' ')], ['Parameters', d.args.length ? d.args.join(' | ') : 'none'], ['Time limit', d.timeout + ' s']].forEach(function (x) { kv.append(el('div', { text: x[0] }), el('div', { cls: 'wsm-mono', text: x[1] })); });
        confirmBox({ title: 'Run this script?', node: el('div', {}, [kv, el('div', { cls: 'mt-2' }, [el('div', { cls: 'fw-form-label', text: 'Script' }), pre(d.content.slice(0, 4000))])]), ok: 'Run', danger: r === 'root' }).then(function (ok) {
          if (!ok) return;
          out.innerHTML = ''; var bar = progressBar(); out.appendChild(bar);
          job('script.run', { interpreter: d.interpreter, content: d.content, args: d.args, cwd: d.cwd, timeout: d.timeout }, { title: 'Script ' + (d.name || 'ad hoc'), progress: bar.bar }).then(function (res) {
            var x = res.result; out.innerHTML = '';
            out.append(el('div', { cls: 'mb-1' }, [badge('exit ' + x.exit_code, x.exit_code === 0 ? 'wsm-ok' : 'wsm-bad'), ' ', badge('ran as ' + res.who.user, res.sudo ? 'wsm-root' : 'wsm-info'), ' ', el('span', { cls: 'wsm-small text-muted', text: x.seconds + ' s in ' + x.cwd + (x.timed_out ? ' — TIME LIMIT REACHED' : '') })]),
              el('div', { cls: 'fw-form-label', text: 'Output (STDOUT)' }), pre(x.stdout || '(empty)'), el('div', { cls: 'fw-form-label mt-2', text: 'Errors (STDERR)' }), pre(x.stderr || '(empty)'));
            loadRuns();
          }).catch(function (e) { out.innerHTML = ''; fail(e); });
        });
      });
      work.append(card(s.id ? s.name : 'New script', 'bi-terminal', [
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-5' }, [field('Name', name)]), el('div', { cls: 'col-md-3' }, [field('Language', interp)]), el('div', { cls: 'col-md-4' }, [field('Description', desc)])]),
        host, el('div', { cls: 'row g-2 mt-1' }, [el('div', { cls: 'col-md-5' }, [field('Arguments', args)]), el('div', { cls: 'col-md-4' }, [field('Working folder', cwd)]), el('div', { cls: 'col-md-3' }, [field('Time limit (s)', tmo)])]),
        shared, el('div', { cls: 'wsm-toolbar mt-2' }, [run, CFG.perms.system ? save : null, btn('Upload a file', 'bi-upload', null, function () { up.click(); }), del, up]), out]));
    }
    function loadRuns() {
      fetch(location.href, { credentials: 'same-origin' }).then(function () {});
      runs.innerHTML = '';
      var rows = (CFG.runs || []).map(function (r) { return [r.started, r.title, r.by, r.effective_user + (r.sudo ? ' (sudo)' : ''), badge(r.status + (r.exit_code != null ? ' ' + r.exit_code : ''), r.status === 'ok' ? 'wsm-ok' : r.status === 'running' ? 'wsm-info' : 'wsm-bad'), btn('', 'bi-eye', null, function () { fetch(CFG.base + 'runs/' + r.id, { credentials: 'same-origin' }).then(function (x) { return x.json(); }).then(function (d) { dialog(d.title, el('div', {}, [el('div', { cls: 'fw-form-label', text: 'STDOUT' }), pre(d.stdout || '(empty)'), el('div', { cls: 'fw-form-label mt-2', text: 'STDERR' }), pre(d.stderr || '(empty)')]), [], true); }); }, 'Output')]; });
      runs.appendChild(card('Run history (this server)', 'bi-clock-history', [table(['Started (UTC)', 'What', 'By', 'Ran as', 'Result', ''], rows, { empty: 'No runs yet.' }), el('div', { cls: 'wsm-small text-muted', text: 'Reload the page to see runs started since it opened.' })], 'mt-3'));
    }
    drawList(); edit(null); loadRuns();
    setPage([el('div', { cls: 'wsm-split' }, [list, work]), runs]);
  }

  // ======================================================================
  //  CRON
  // ======================================================================
  function pageCron() {
    var who = input({ placeholder: 'user name', style: 'width:200px;display:none' });
    var whoSel = select([['', 'Crontab of the sign-in account'], ['root', 'Crontab of root'], ['other', 'Crontab of another user…']], '', { style: 'width:auto' });
    whoSel.addEventListener('change', function () { var o = whoSel.value === 'other'; who.style.display = o ? '' : 'none'; if (o) { who.value = ''; who.focus(); } else { who.value = whoSel.value; load(); } });
    var box = el('div'), sched = el('div');
    var rows = [], sha = '', owner = '';
    function load() {
      box.innerHTML = ''; box.appendChild(loading());
      call(CFG.base + 'cron/load', 'cron.get', { user: who.value }).then(function (d) {
        rows = d.rows; sha = d.result.sha256; owner = d.result.user; draw(owner);
      }).catch(function (e) { box.innerHTML = ''; fail(e); });
    }
    function draw(user) {
      box.innerHTML = '';
      var jobs = rows.filter(function (r) { return r.kind === 'job'; });
      box.append(el('div', { cls: 'wsm-small mb-1' }, ['Crontab of ', el('strong', { text: user }), ' — these jobs run on the server as ' + user + ', even when SATOM is off.']),
        table(['On', 'When', 'Command', 'Comment', ''], jobs.map(function (j) {
          var on = el('input', { type: 'checkbox', cls: 'form-check-input', onchange: function () { j.enabled = on.checked; save(); } }); on.checked = j.enabled;
          return [on, el('div', {}, [el('div', { text: j.human }), el('code', { cls: 'wsm-advanced-only', text: j.schedule })]), el('code', { text: j.command }), j.comment || '',
            el('div', { cls: 'd-flex gap-1' }, [btn('', 'bi-pencil', null, function () { form(j); }, 'Edit'), btn('', 'bi-files', null, function () { var c = Object.assign({}, j, { id: null }); delete c.id; form(c, true); }, 'Duplicate'), btn('', 'bi-trash', 'btn-outline-danger', function () { confirmBox({ text: 'Delete this job?\n' + j.schedule + ' ' + j.command, danger: true }).then(function (ok) { if (ok) { rows.splice(rows.indexOf(j), 1); save(); } }); }, 'Delete')])];
        }), { empty: 'No scheduled job in this crontab.' }));
      var env = rows.filter(function (r) { return r.kind === 'env'; });
      if (env.length) box.appendChild(el('div', { cls: 'wsm-small mt-1' }, ['Variables: '].concat(env.map(function (e) { return el('span', { cls: 'wsm-chip', text: e.name + '=' + e.value }); }))));
    }
    function scheduleBuilder(initial) {
      var kind = select([['minute', 'Every minute'], ['5min', 'Every 5 minutes'], ['hourly', 'Every hour'], ['daily', 'Every day'], ['weekly', 'Every week'], ['monthly', 'Every month'], ['custom', 'Custom (cron expression)']], initial ? 'custom' : 'daily');
      var hour = input({ type: 'number', min: 0, max: 23, value: 2 }), minute = input({ type: 'number', min: 0, max: 59, value: 0 });
      var dow = select([[1, 'Monday'], [2, 'Tuesday'], [3, 'Wednesday'], [4, 'Thursday'], [5, 'Friday'], [6, 'Saturday'], [0, 'Sunday']], 1), dom = input({ type: 'number', min: 1, max: 31, value: 1 });
      var expr = input({ value: initial || '0 2 * * *', cls: 'form-control form-control-sm wsm-mono' }), human = el('div', { cls: 'wsm-small text-muted' });
      var w = el('div', {}, [field('Frequency', kind), el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-3' }, [field('Hour', hour)]), el('div', { cls: 'col-3' }, [field('Minute', minute)]), el('div', { cls: 'col-3' }, [field('Weekday', dow)]), el('div', { cls: 'col-3' }, [field('Day of month', dom)])]), field('Cron expression', expr), human]);
      function upd() {
        var k = kind.value; hour.parentNode.classList.toggle('d-none', ['daily', 'weekly', 'monthly'].indexOf(k) < 0); minute.parentNode.classList.toggle('d-none', ['daily', 'weekly', 'monthly'].indexOf(k) < 0);
        dow.parentNode.classList.toggle('d-none', k !== 'weekly'); dom.parentNode.classList.toggle('d-none', k !== 'monthly'); expr.readOnly = k !== 'custom';
        post(CFG.base.replace(/[^/]+\/$/, '') + 'cron/preset', { kind: k, hour: hour.value, minute: minute.value, dow: dow.value, dom: dom.value, expr: expr.value }).then(function (d) { if (d.ok) { expr.value = d.expr; human.textContent = d.human; } else human.textContent = d.error; });
      }
      [kind, hour, minute, dow, dom].forEach(function (x) { x.addEventListener('change', upd); }); expr.addEventListener('change', upd);
      upd(); w.value = function () { return expr.value; }; return w;
    }
    function form(j, dup) {
      var isNew = !j || dup; j = j || { kind: 'job', command: '', enabled: true, comment: '' };
      var sb = scheduleBuilder(j.schedule), cmd = input({ value: j.command || '', cls: 'form-control form-control-sm wsm-mono', placeholder: '/home/maria/scripts/backup.sh' }), cm = input({ value: j.comment || '' });
      var cwd = input({ placeholder: 'optional: run from this folder' }), outSel = select([['keep', 'Leave output as is (mailed to the user if mail works)'], ['log', 'Append output and errors to a log file'], ['quiet', 'Discard output, keep errors'], ['discard', 'Discard everything']], 'keep'), logf = input({ placeholder: '/home/maria/cron.log', cls: 'form-control form-control-sm wsm-mono' });
      var mailto = input({ placeholder: 'email for errors (MAILTO, optional)' });
      dialog(isNew ? 'New scheduled job' : 'Edit scheduled job', el('div', {}, [sb, field('Command or script', cmd), field('Working folder', cwd), field('Output', outSel), field('Log file', logf), field('Notify errors to', mailto, 'Sets MAILTO for this crontab (needs a mail system on the server).'), field('Comment', cm)]), [btn('Save', 'bi-save', 'btn-fw-primary', function () {
        var c = cmd.value.trim(); if (!c) return fail(new Error('A command is required.'));
        if (cwd.value && isNew) c = 'cd ' + cwd.value.replace(/[^A-Za-z0-9._\/-]/g, '') + ' && ' + c;
        if (outSel.value === 'log' && logf.value) c += ' >> ' + logf.value.replace(/[^A-Za-z0-9._\/-]/g, '') + ' 2>&1';
        if (outSel.value === 'quiet') c += ' > /dev/null';
        if (outSel.value === 'discard') c += ' > /dev/null 2>&1';
        if (mailto.value && !rows.some(function (r) { return r.kind === 'env' && r.name === 'MAILTO'; })) rows.unshift({ kind: 'env', name: 'MAILTO', value: mailto.value.replace(/[^A-Za-z0-9.@+_,-]/g, ''), enabled: true });
        var nj = Object.assign({}, j, { kind: 'job', schedule: sb.value(), command: c, comment: cm.value, enabled: j.enabled !== false });
        if (isNew) rows.push(nj); else rows[rows.indexOf(j)] = nj;
        save(function () { modal('wsm-dialog').hide(); });
      })], false);
    }
    function save(after) {
      if (!needWrites()) return;
      call(CFG.base + 'cron/save', 'cron.put', { user: owner, base_sha256: sha }, { extra: { rows: rows } }).then(function (d) { if (d.result && d.result.sha256) sha = d.result.sha256; flash('ok', 'Crontab saved.'); if (after) after(); load(); }).catch(function (e) { fail(e); load(); });
    }
    function drawSchedules() {
      sched.innerHTML = '';
      var list = CFG.schedules || [];
      var st = { ok: 'wsm-ok', failed: 'wsm-bad', pending_auth: 'wsm-warn', never: 'wsm-muted' };
      sched.appendChild(card('Scheduled by SATOM', 'bi-calendar-check', [
        el('p', { cls: 'wsm-small text-muted', text: 'SATOM runs a library script on this server with a stored service credential. Revoking or disabling the credential stops these jobs (they wait for authentication and the administrators are notified); the jobs themselves are kept.' }),
        table(['Name', 'When (UTC)', 'Script', 'Credential', 'Run as', 'State', 'Last run', ''], list.map(function (s) {
          return [s.name, s.human, s.script, s.credential, s.run_as, el('div', {}, [badge(s.state.replace('_', ' '), st[s.state]), s.problem ? el('div', { cls: 'wsm-small text-muted', text: s.problem }) : (s.detail ? el('div', { cls: 'wsm-small text-muted', text: s.detail }) : null)]), s.last_run + (s.last_exit != null ? ' (exit ' + s.last_exit + ')' : ''),
            el('div', { cls: 'd-flex gap-1' }, [btn('', s.enabled ? 'bi-pause-circle' : 'bi-play-circle', null, function () { post(CFG.base + 'schedules/' + s.id, { enabled: !s.enabled }).then(function (d) { if (d.ok) { Object.assign(s, d.schedule); drawSchedules(); } else fail(new Error(d.error)); }); }, s.enabled ? 'Pause' : 'Resume'),
              btn('', 'bi-pencil', null, function () { schedForm(s); }, 'Edit'),
              btn('', 'bi-trash', 'btn-outline-danger', function () { confirmBox({ text: 'Delete ' + s.name + '?', danger: true }).then(function (ok) { if (ok) post(CFG.base + 'schedules/' + s.id, { delete: true }).then(function () { CFG.schedules = list.filter(function (x) { return x.id !== s.id; }); drawSchedules(); }); }); }, 'Delete')])];
        }), { empty: 'Nothing scheduled by SATOM on this server.' }),
        CFG.perms.system ? btn('New', 'bi-plus-lg', 'btn-fw-primary', function () { schedForm(null); }) : null], 'mt-3'));
    }
    function schedForm(s) {
      s = s || {};
      var name = input({ value: s.name || '' }), sb = scheduleBuilder(s.cron), script = select((CFG.scripts || []).map(function (x) { return [x.id, x.name]; }), s.script_id);
      var cr = select(creds().filter(function (c) { return c.usable && c.auth_type !== 'agent'; }).map(function (c) { return [c.id, c.name + ' (' + c.ssh_user + (c.store_secret ? '' : ', asks every time — cannot run unattended') + ')']; }), s.credential_id);
      var ra = select([['self', 'The credential\'s account'], ['root', 'root (sudo)']], s.run_as || 'self');
      if (!(CFG.scripts || []).length) return flash('warn', 'Save a script in the Scripts library first.');
      dialog(s.id ? 'Edit SATOM schedule' : 'New SATOM schedule', el('div', {}, [field('Name', name), sb, field('Script', script), field('Service credential', cr), field('Run as', ra)]), [btn('Save', 'bi-save', 'btn-fw-primary', function () {
        post(CFG.base + 'schedules' + (s.id ? '/' + s.id : ''), { name: name.value, cron: sb.value(), script_id: script.value, credential_id: cr.value, run_as: ra.value, enabled: true }).then(function (d) {
          if (!d.ok) return fail(new Error(d.error));
          var l = CFG.schedules || []; var i = l.findIndex(function (x) { return x.id === d.schedule.id; }); if (i >= 0) l[i] = d.schedule; else l.push(d.schedule); CFG.schedules = l;
          modal('wsm-dialog').hide(); drawSchedules(); flash(d.warning ? 'warn' : 'ok', d.warning ? 'Saved, but it cannot run yet: ' + d.warning : 'Saved.');
        });
      })], false);
    }
    var logBtn = btn('Cron log', 'bi-journal-text', null, function () { api('cron.log', { lines: 300 }).then(function (r) { dialog('Cron log — ' + r.source, pre(r.lines.join('\n') || '(empty)'), [], true); }).catch(fail); });
    var usersBtn = btn('Users with a crontab', 'bi-people', null, function () { api('cron.users', {}, { runAs: 'root' }).then(function (r) { dialog('Crontabs on this server', el('div', {}, [el('p', { text: 'Users: ' + (r.users.join(', ') || 'none') }), el('p', { text: 'System files: ' + r.system_files.join(', ') })]), [], false); }).catch(fail); });
    who.addEventListener('keydown', function (e) { if (e.key === 'Enter') load(); });
    setPage([el('div', { cls: 'wsm-toolbar' }, [whoSel, who, btn('Open', 'bi-arrow-right', null, load), btn('New job', 'bi-plus-lg', 'btn-fw-primary', function () { form(null); }), logBtn, usersBtn,
      el('span', { cls: 'wsm-small text-muted', text: 'Another user\'s crontab needs administrator rights: with Run as auto, SATOM retries through sudo.' })]), box, sched]);
    load(); drawSchedules();
  }

  // ======================================================================
  //  PACKAGES
  // ======================================================================
  function pagePackages() {
    var q = input({ placeholder: 'search packages, e.g. nginx, php, certbot', value: new URLSearchParams(location.search).get('q') || '' });
    var out = el('div'), side = el('div');
    function search() {
      if (q.value.trim().length < 2) return;
      out.innerHTML = ''; out.appendChild(loading('Searching…'));
      api('pkg.search', { q: q.value.trim() }).then(function (r) {
        out.innerHTML = '';
        out.appendChild(table(['Package', 'Description', 'State', ''], r.results.map(function (p) {
          return [el('span', { cls: 'wsm-name-link', text: p.name, onclick: function () { show(p.name); } }), p.summary, p.installed ? badge('installed', 'wsm-ok') : '',
            el('div', { cls: 'd-flex gap-1' }, [p.installed ? btn('Remove', 'bi-dash-circle', 'btn-outline-danger', function () { change('remove', [p.name]); }) : btn('Install', 'bi-download', 'btn-fw-primary', function () { change('install', [p.name]); }),
              p.installed ? btn('Update', 'bi-arrow-up-circle', null, function () { change('upgrade', [p.name]); }) : null])];
        }), { empty: 'No package found.' }));
      }).catch(function (e) { out.innerHTML = ''; fail(e); });
    }
    function show(n) { api('pkg.show', { name: n }).then(function (r) { dialog(n, pre(r.text), [], true); }).catch(fail); }
    function change(action, names) {
      if (!needWrites()) return;
      var box = el('div', {}, [loading('Asking the package manager what would change…')]);
      var m = dialog((action === 'upgrade' ? 'Update ' : action === 'install' ? 'Install ' : 'Remove ') + (names.join(', ') || 'everything'), box, [], true);
      job('pkg.plan', { action: action, names: names }, { title: 'Plan ' + action }).then(function (res) {
        var r = res.result; box.innerHTML = '';
        var p = r.plan, total = p.install.length + p.upgrade.length + p.remove.length;
        box.append(el('p', {}, ['The ', el('strong', { text: r.manager }), ' package manager would:']));
        [['install', 'install', 'wsm-ok'], ['upgrade', 'upgrade', 'wsm-info'], ['remove', 'REMOVE', 'wsm-bad']].forEach(function (k) {
          if (p[k[0]].length) box.append(el('div', { cls: 'mb-2' }, [badge(k[1] + ' ' + p[k[0]].length, k[2]), ' '].concat(p[k[0]].map(function (x) { return el('span', { cls: 'wsm-chip', text: x.name + (x.version ? ' ' + x.version : '') }); }))));
        });
        if (!total) box.append(el('div', { cls: 'wsm-msg fw-alert fw-alert-warning', text: 'Nothing to do, or the plan could not be read (see the output).' }));
        if (p.remove.length && action !== 'remove') box.append(el('div', { cls: 'wsm-msg fw-alert fw-alert-danger', text: 'Careful: this also REMOVES packages other services may need.' }));
        box.append(el('details', { cls: 'wsm-advanced-only mt-2' }, [el('summary', { text: 'Package manager output' }), pre(r.output)]));
        box.append(el('p', { cls: 'wsm-small mt-2', text: 'Runs with administrator rights through sudo as ' + (currentCred() || {}).ssh_user + '. Services may restart.' }));
        var bar = progressBar(); box.append(bar);
        var go = btn('Confirm and ' + action, 'bi-check', action === 'remove' ? 'btn-fw-danger' : 'btn-fw-primary', function () {
          go.disabled = true;
          job('pkg.apply', { action: action, names: names }, { title: action + ' ' + names.join(' '), progress: bar.bar }).then(function (x) {
            var a = x.result; box.append(el('div', { cls: 'wsm-msg ' + ALERT[a.ok ? 'ok' : 'err'], text: a.ok ? 'Done (as ' + x.who.user + ').' : 'The package manager failed (exit ' + a.exit_code + ').' }), pre(a.output));
            if (a.ok) search();
          }).catch(function (e) { go.disabled = false; fail(e); });
        });
        $('#wsm-dialog-foot').prepend(go);
      }).catch(function (e) { box.innerHTML = ''; box.appendChild(el('div', { cls: 'wsm-msg fw-alert fw-alert-danger', text: e.message })); });
    }
    function installed() {
      side.innerHTML = ''; side.appendChild(loading());
      var f = input({ placeholder: 'filter' });
      api('pkg.installed', {}).then(function (r) {
        function draw() { var v = f.value.toLowerCase(); tb.innerHTML = ''; tb.appendChild(table(['Package', 'Version', 'Description'], r.packages.filter(function (p) { return !v || p.name.toLowerCase().indexOf(v) >= 0; }).slice(0, 500).map(function (p) { return [el('span', { cls: 'wsm-name-link', text: p.name, onclick: function () { show(p.name); } }), el('span', { cls: 'wsm-mono', text: p.version }), p.summary]; }))); }
        var tb = el('div'); f.addEventListener('input', draw);
        side.innerHTML = ''; side.append(el('div', { cls: 'wsm-toolbar' }, [el('strong', { text: r.total + ' installed (' + r.manager + ')' }), f]), tb); draw();
      }).catch(function (e) { side.innerHTML = ''; fail(e); });
    }
    function updates() {
      side.innerHTML = ''; side.appendChild(loading('Checking for updates…'));
      job('pkg.updates', {}, { title: 'Pending updates' }).then(function (x) {
        var r = x.result; side.innerHTML = '';
        side.append(el('div', { cls: 'wsm-toolbar' }, [el('strong', { text: r.total + ' update(s) pending' }), btn('Refresh package lists', 'bi-arrow-repeat', null, function () { job('pkg.refresh', {}, { title: 'Refresh lists' }).then(function (y) { flash(y.result.ok ? 'ok' : 'err', y.result.ok ? 'Lists refreshed.' : y.result.output); updates(); }).catch(fail); }),
          r.total ? btn('Update all', 'bi-arrow-up-circle', 'btn-fw-primary', function () { change('upgrade', []); }) : null]),
        table(['Package', 'Installed', 'New'], r.updates.map(function (u) { return [u.name, u.old || '—', u.new]; }), { empty: 'Everything is up to date (as of the last list refresh).' }));
      }).catch(function (e) { side.innerHTML = ''; fail(e); });
    }
    q.addEventListener('keydown', function (e) { if (e.key === 'Enter') search(); });
    setPage([el('div', { cls: 'wsm-toolbar' }, [q, btn('Search', 'bi-search', 'btn-fw-primary', search), btn('Installed', 'bi-box-seam', null, installed), btn('Updates', 'bi-arrow-up-circle', null, updates)]), out, el('div', { cls: 'mt-3' }, [side])]);
    if (q.value) search(); else updates();
  }

  // ======================================================================
  //  SERVICES
  // ======================================================================
  function pageServices() {
    var f = input({ placeholder: 'filter, e.g. nginx, php, mariadb' }), box = el('div'), all = [];
    var view = select([['running', 'Running'], ['web', 'Web-server services'], ['failed', 'Failed'], ['all', 'All']], 'running', { style: 'width:auto' });
    var common = /^(nginx|apache2|httpd|php.*fpm|mariadb|mysql|mysqld|postgresql.*|redis.*|certbot.*|cron|crond|sshd?|fail2ban|firewalld|ufw|docker|memcached|varnish|postfix)\.service$/;
    function load() {
      box.innerHTML = ''; box.appendChild(loading());
      api('svc.list', {}).then(function (r) { all = r.services; draw(); }).catch(function (e) { box.innerHTML = ''; fail(e); });
    }
    function draw() {
      var v = f.value.toLowerCase();
      var w = view.value, n = function (k) { return all.filter(function (s) { return k === 'running' ? s.active === 'active' : k === 'failed' ? s.active === 'failed' : k === 'web' ? common.test(s.name) : true; }).length; };
      var rows = all.filter(function (s) { return (!v || s.name.toLowerCase().indexOf(v) >= 0 || s.description.toLowerCase().indexOf(v) >= 0) && (w === 'all' || (w === 'running' && s.active === 'active') || (w === 'failed' && s.active === 'failed') || (w === 'web' && common.test(s.name))); });
      box.innerHTML = '';
      box.appendChild(el('div', { cls: 'wsm-small text-muted mb-1', text: n('running') + ' running, ' + n('failed') + ' failed, ' + all.length + ' services on this server.' }));
      box.appendChild(table(['Service', 'Description', 'State', 'At boot', ''], rows.map(function (s) {
        var st = s.active === 'active' ? 'wsm-ok' : s.active === 'failed' ? 'wsm-bad' : 'wsm-muted';
        return [el('span', { cls: 'wsm-name-link', text: s.name, onclick: function () { status(s.name); } }), s.description, badge(s.active + ' (' + s.sub + ')', st), s.enabled || '—',
          el('div', { cls: 'd-flex gap-1 flex-wrap' }, [s.active === 'active' ? btn('', 'bi-stop-circle', null, function () { act(s, 'stop'); }, 'Stop') : btn('', 'bi-play-circle', null, function () { act(s, 'start'); }, 'Start'),
            btn('', 'bi-arrow-clockwise', null, function () { act(s, 'restart'); }, 'Restart'), btn('', 'bi-arrow-repeat', null, function () { act(s, 'reload'); }, 'Reload'),
            s.enabled === 'enabled' ? btn('', 'bi-toggle-on', null, function () { act(s, 'disable'); }, 'Do not start at boot') : btn('', 'bi-toggle-off', null, function () { act(s, 'enable'); }, 'Start at boot'),
            btn('', 'bi-journal-text', null, function () { logs(s.name); }, 'Logs')])];
      }), { empty: 'No service matches.' }));
    }
    function act(s, a) {
      if (!needWrites()) return;
      var risky = /^sshd?\.service$/.test(s.name) && /stop|disable/.test(a);
      confirmBox({ text: a + ' ' + s.name + '?' + (risky ? ' Stopping SSH cuts SATOM\'s access to this server.' : ''), danger: /stop|disable/.test(a), typed: risky ? s.name : null }).then(function (ok) {
        if (ok) api('svc.action', { name: s.name, action: a }).then(function (r) { flash(r.ok ? 'ok' : 'err', s.name + ': ' + a + (r.ok ? ' done' : ' failed') + ' — now ' + r.active + ', boot ' + r.enabled + (r.output ? '\n' + r.output : '')); load(); }).catch(fail);
      });
    }
    function status(n) { Promise.all([api('svc.status', { name: n }), api('svc.deps', { name: n })]).then(function (x) { dialog(n, el('div', {}, [pre(x[0].status, true), el('details', { cls: 'mt-2' }, [el('summary', { text: 'Dependencies' }), el('div', { cls: 'row' }, [el('div', { cls: 'col-6' }, [el('strong', { text: 'Needs' }), pre(x[1].requires, true)]), el('div', { cls: 'col-6' }, [el('strong', { text: 'Needed by' }), pre(x[1].required_by, true)])])])]), [], true); }).catch(fail); }
    function logs(n) { api('svc.logs', { name: n, lines: 300 }).then(function (r) { dialog('Logs of ' + n, pre(r.lines.join('\n') || r.error || '(empty — reading the system journal may need administrator rights)'), [], true); }).catch(fail); }
    f.addEventListener('input', draw); view.addEventListener('change', draw);
    setPage([el('div', { cls: 'wsm-toolbar' }, [view, f, btn('', 'bi-arrow-repeat', null, load, 'Reload')]), box]);
    load();
  }

  // ======================================================================
  //  CONTAINERS -- Docker containers and Compose projects (hostctl ops
  //  docker.* / compose.*). No exec, no run: act on what is there by name.
  // ======================================================================
  function pageContainers() {
    // Portainer-like (operator, 2026-12-21: "algo estilo portainer"): Dashboard · Stacks · Containers ·
    // Images · Volumes · Networks, a page per container and per stack, full-page forms to add a container
    // or a stack. Where you are lives in the URL hash, so Back and bookmarks work.
    var S = { info: null, ps: [], stats: {}, at: 0, projects: null, images: null, volumes: null, networks: null };
    var timers = [];
    var TABS = [['dashboard', 'Dashboard', 'bi-speedometer2'], ['stacks', 'Stacks', 'bi-stack'], ['containers', 'Containers', 'bi-boxes'],
      ['images', 'Images', 'bi-layers'], ['volumes', 'Volumes', 'bi-hdd'], ['networks', 'Networks', 'bi-diagram-3']];
    var nav = el('ul', { cls: 'nav nav-tabs wsm-tabs wsm-ct-nav' }), body = el('div', { cls: 'wsm-ct-body' }), top = 'dashboard';
    var asked = new URLSearchParams(location.search).get('view');
    setPage([nav, body]);

    // ---- plumbing -----------------------------------------------------------
    function go(h) { location.hash = '#/' + h; }
    function stopTimers() { timers.forEach(clearInterval); timers = []; }
    function every(ms, fn) { timers.push(setInterval(function () { if (!document.body.contains(body)) return stopTimers(); fn(); }, ms)); }
    function show(nodes) { body.innerHTML = ''; nodes.forEach(function (n) { if (n) body.appendChild(n); }); drawNav(); }
    function guard(p) { return p.catch(function (e) { show([el('div', { cls: 'wsm-msg ' + ALERT.err, text: e.message })]); }); }
    function base(force) {
      if (!force && S.info && Date.now() - S.at < 15000) return Promise.resolve();
      return api('docker.info', {}).then(function (i) {
        S.info = i;
        if (!i.installed) return;
        return Promise.all([api('docker.ps', {}), api('docker.stats', {}).catch(function () { return { stats: [] }; })]).then(function (x) {
          S.ps = x[0].containers; S.stats = {}; S.stack = {}; S.at = Date.now();
          S.ps.forEach(function (c) { if (c.project) S.stack[c.name] = c.project; });
          x[1].stats.forEach(function (s) { S.stats[s.name] = s; });
        });
      });
    }
    function lazy(key, op) { return S[key] ? Promise.resolve(S[key]) : api(op, {}).then(function (r) { S[key] = r; return r; }); }
    function dirty() { S.at = 0; S.projects = S.images = S.volumes = S.networks = null; }
    function noDocker() { return el('div', { cls: 'wsm-msg ' + ALERT.warn, text: 'Docker is not installed on this server. Install docker and docker-compose in Package Manager, then start the docker service in Services.' }); }
    function crumb(parts) {
      return el('div', { cls: 'wsm-ct-crumb' }, parts.map(function (p, i) { return i < parts.length - 1 ? el('span', {}, [el('a', { href: '#/' + p[1], text: p[0] }), el('i', { cls: 'bi bi-chevron-right' })]) : el('strong', { text: p[0] }); }));
    }
    function count(k) {
      var v = { containers: S.info && S.info.installed ? S.ps.length : null, stacks: S.projects && S.projects.projects.length, images: S.images && S.images.images.length,
        volumes: S.volumes && S.volumes.volumes.length, networks: S.networks && S.networks.networks.length }[k];
      return v == null ? null : v;
    }
    function drawNav() {
      nav.innerHTML = '';
      TABS.forEach(function (t) {
        var n = count(t[0]);
        nav.appendChild(el('li', { cls: 'nav-item' }, [el('a', { cls: 'nav-link' + (t[0] === top ? ' active' : ''), href: '#/' + t[0] },
          [el('i', { cls: 'bi ' + t[2] }), t[1], n != null ? el('span', { cls: 'wsm-ct-count', text: String(n) }) : null])]));
      });
    }
    function route() {
      if (!document.body.contains(body)) return window.removeEventListener('hashchange', route);
      stopTimers();
      var h = decodeURIComponent((location.hash || '').replace(/^#\/?/, '')) || ({ projects: 'stacks', images: 'images', running: 'containers', stopped: 'containers' }[asked] || 'dashboard');
      var p = h.split('/'), rest = p.slice(1).join('/');
      top = { container: 'containers', 'add-container': 'containers', stack: 'stacks', 'add-stack': 'stacks' }[p[0]] || p[0];
      if (TABS.every(function (t) { return t[0] !== top; })) { top = 'dashboard'; p = ['dashboard']; }
      body.innerHTML = ''; body.appendChild(loading()); drawNav();
      ({ dashboard: viewDashboard, stacks: viewStacks, containers: viewContainers, images: viewImages, volumes: viewVolumes, networks: viewNetworks,
        container: viewContainer, stack: viewStack, 'add-container': viewAddContainer, 'add-stack': viewAddStack })[p[0]](rest);
    }
    window.addEventListener('hashchange', route);

    // ---- small pieces -------------------------------------------------------
    function health(c) { var m = /\((healthy|unhealthy|health: starting)\)/.exec(c.status || ''); return m ? (m[1] === 'health: starting' ? 'starting' : m[1]) : ''; }
    function pill(c) {
      var hl = health(c), st = c.state, kind = { running: 'wsm-ok', paused: 'wsm-warn', restarting: 'wsm-warn', created: 'wsm-muted', dead: 'wsm-bad', removing: 'wsm-warn' }[st] || 'wsm-muted';
      if (st === 'exited') kind = /Exited \(0\)/.test(c.status) ? 'wsm-muted' : 'wsm-bad';
      if (st === 'running' && hl) kind = hl === 'healthy' ? 'wsm-ok' : hl === 'unhealthy' ? 'wsm-bad' : 'wsm-warn';
      var b = badge(st === 'running' && hl ? hl : st, kind, c.status); b.classList.add('fw-badge-nowrap'); return b;
    }
    function published(ports) {
      var out = [], seen = {}, re = /(?:[\d.]+|\[[^\]]*\]):(\d+)->(\d+)\/(tcp|udp)/g, m;
      while ((m = re.exec(ports || ''))) if (!seen[m[1] + m[3]]) { seen[m[1] + m[3]] = 1; out.push(m); }
      if (!out.length) return el('span', { cls: 'text-muted', text: '—' });
      return el('div', { cls: 'd-flex flex-wrap gap-1' }, out.map(function (x) {
        return x[3] === 'tcp' ? el('a', { cls: 'wsm-ct-port', href: (x[2] === '443' || x[2] === '8443' ? 'https://' : 'http://') + CFG.host + ':' + x[1], target: '_blank', rel: 'noopener', title: 'Open ' + CFG.host + ':' + x[1] }, [el('i', { cls: 'bi bi-box-arrow-up-right' }), x[1] + ':' + x[2]])
          : el('span', { cls: 'wsm-ct-port', text: x[1] + ':' + x[2] + '/udp' });
      }));
    }
    function statusBadges(s) {   // compose ls "exited(1), running(5)"
      var parts = (s || '').split(',').map(function (x) { return x.trim(); }).filter(Boolean);
      return el('div', { cls: 'd-flex flex-wrap gap-1' }, parts.map(function (x) { var m = /^(\w+)\((\d+)\)$/.exec(x); return m ? badge(m[2] + ' ' + m[1], m[1] === 'running' ? 'wsm-ok' : m[1] === 'exited' ? 'wsm-muted' : 'wsm-warn') : badge(x, 'wsm-muted'); }));
    }
    function quick(icon, title, hash) { return el('a', { cls: 'wsm-ct-quick', href: '#/' + hash, title: title, 'aria-label': title }, [el('i', { cls: 'bi ' + icon })]); }
    function dtCard(icon, title, tools, content) {
      return el('div', { cls: 'fw-card wsm-ct-dt' }, [el('div', { cls: 'wsm-ct-dt-head' }, [el('div', { cls: 'wsm-ct-dt-title' }, [el('i', { cls: 'bi ' + icon }), title]), el('div', { cls: 'wsm-ct-dt-tools' }, tools)]), content]);
    }
    function searchBox(fn) { var q = input({ type: 'search', placeholder: 'Search…', 'aria-label': 'Search' }); q.classList.add('wsm-ct-search'); q.addEventListener('input', fn); return q; }
    function grid(cols, rows, empty) {
      var t = el('table', { cls: 'fw-table wsm-table wsm-ct-table' });
      t.appendChild(el('thead', {}, [el('tr', {}, cols.map(function (c) { return c instanceof Node ? el('th', { cls: 'wsm-ct-chk' }, [c]) : el('th', { text: c }); }))]));
      var tb = el('tbody');
      if (!rows.length) tb.appendChild(el('tr', {}, [el('td', { colspan: cols.length, cls: 'text-muted p-3', text: empty })]));
      rows.forEach(function (r) { tb.appendChild(el('tr', {}, r.map(function (c) { return c instanceof Node ? el('td', {}, [c]) : el('td', { text: c == null ? '' : String(c) }); }))); });
      t.appendChild(tb); return el('div', { cls: 'fw-table-wrapper' }, [t]);
    }
    function kv(rows) { return el('table', { cls: 'fw-table wsm-table wsm-ct-kv' }, [el('tbody', {}, rows.filter(Boolean).map(function (r) { return el('tr', {}, [el('th', { text: r[0] }), r[1] instanceof Node ? el('td', {}, [r[1]]) : el('td', { text: r[1] == null || r[1] === '' ? '—' : String(r[1]) })]); }))]); }
    var ACTS = { start: ['Start', 'bi-play-fill', 'go'], stop: ['Stop', 'bi-stop-fill', 'stop'], restart: ['Restart', 'bi-arrow-clockwise', 'info'],
      pause: ['Pause', 'bi-pause-fill', 'plain'], unpause: ['Resume', 'bi-play-circle', 'plain'], remove: ['Remove', 'bi-trash', 'stop'] };
    function actBtn(a, fn) { var d = ACTS[a]; return btn(d[0], d[1], 'btn-fw-secondary wsm-ct-' + d[2], fn); }
    function actOn(names, a, after) {
      if (!needWrites() || !names.length) return;
      var list = names.join(', ');
      confirmBox({ title: ACTS[a][0] + ' ' + (names.length === 1 ? 'container' : names.length + ' containers'), text: ACTS[a][0] + ' ' + list + '?' + (a === 'remove' ? ' Only stopped containers are removed, never forced; their named volumes stay.' : ''),
        danger: /stop|remove|pause/.test(a), ok: ACTS[a][0], typed: a === 'remove' && names.length === 1 ? names[0] : null }).then(function (ok) {
        if (!ok) return;
        var bad = [];
        names.reduce(function (p, n) { return p.then(function () { return api('docker.action', { name: n, action: a }).then(function (r) { if (!r.ok) bad.push(n + ': ' + (r.output || 'failed')); }).catch(function (e) { bad.push(n + ': ' + e.message); }); }); }, Promise.resolve())
          .then(function () { flash(bad.length ? 'err' : 'ok', bad.length ? bad.join('\n') : ACTS[a][0] + ': ' + list + ' — done.'); dirty(); (after || route)(); });
      });
    }
    function composeRun(n, a, out, after) {
      if (!needWrites()) return;
      confirmBox({ title: a + ' stack ' + n, text: { up: 'Start (create missing containers of) ', stop: 'Stop ', restart: 'Restart ', pull: 'Pull newer images for ', down: 'Delete the containers and networks of ' }[a] + n + '?' + (a === 'down' ? ' Named volumes and the compose file stay.' : ''),
        danger: a === 'down' || a === 'stop', ok: a === 'down' ? 'Delete' : 'Run', typed: a === 'down' ? n : null }).then(function (ok) {
        if (!ok) return;
        var bar = progressBar(); out.innerHTML = ''; out.appendChild(bar);
        job('compose.action', { name: n, action: a }, { title: 'compose ' + a + ' ' + n, progress: bar.bar }).then(function (x) {
          var r = x.result; out.innerHTML = '';
          out.append(el('div', { cls: 'wsm-msg ' + ALERT[r.ok ? 'ok' : 'err'], text: r.ok ? 'compose ' + a + ' done (as ' + x.who.user + ').' : 'docker compose failed (exit ' + r.exit_code + ').' }), el('pre', { cls: 'fw-code-block wsm-ct-out', text: r.output || '' }));
          dirty(); if (after) after();
        }).catch(function (e) { out.innerHTML = ''; out.append(el('div', { cls: 'wsm-msg ' + ALERT.err, text: e.message })); });
      });
    }
    function deployTo(args, title, out, done) {
      var bar = progressBar(); out.innerHTML = ''; out.appendChild(bar);
      job('compose.deploy', args, { title: title, progress: bar.bar }).then(function (x) {
        var r = x.result; out.innerHTML = '';
        out.append(el('div', { cls: 'wsm-msg ' + ALERT[r.ok ? 'ok' : 'err'], text: r.ok ? 'Deployed ' + r.name + ' (as ' + x.who.user + ')' + (r.history ? '. The previous file is kept in File Manager > History.' : '.') :
          r.stage === 'validate' ? 'The compose file is not valid: nothing changed on the server.' : 'docker compose up failed (exit ' + r.exit_code + '). The file is saved: fix it and deploy again.' }), el('pre', { cls: 'fw-code-block wsm-ct-out', text: r.output || '' }));
        dirty();
        if (r.ok && done) done(r);
      }).catch(function (e) { out.innerHTML = ''; out.append(el('div', { cls: 'wsm-msg ' + ALERT.err, text: e.message })); });
    }

    // ---- project tags (kept in SATOM, by container name) ----------------------
    var TAGS = CFG.container_tags || {}, UNTAGGED = '(none)';   // no tag can be spelled with parentheses
    function tagsFor(n) { return TAGS[n] || (S.stack[n] ? [S.stack[n]] : []); }   // no tag of its own: the stack's name
    function tagsIn(names) { var t = {}; names.forEach(function (n) { tagsFor(n).forEach(function (x) { t[x] = 1; }); }); return Object.keys(t).sort(); }
    function nameOf(c) { return c.name; }
    function tagHit(tags, v) { return !v || (v === UNTAGGED ? !tags.length : tags.indexOf(v) >= 0); }
    function tagLinks(tags, pick) {
      if (!tags.length) return el('span', { cls: 'text-muted', text: '—' });
      return el('div', { cls: 'd-flex flex-wrap gap-1' }, tags.map(function (t) {
        return el('a', { cls: 'wsm-ct-tag', href: '#/containers/' + encodeURIComponent(t), title: 'Show the containers tagged ' + t, onclick: pick && function (ev) { ev.preventDefault(); pick(t); } }, [el('i', { cls: 'bi bi-tag' }), t]);
      }));
    }
    function tagFilter(names, value, fn) {
      var s = select([], '', { style: 'width:auto', 'aria-label': 'Tag' });
      s.fill = function (v) {
        s.innerHTML = '';
        [['', 'All tags']].concat(tagsIn(names).map(function (t) { return [t, t]; }), [[UNTAGGED, 'Without a tag']]).forEach(function (o) { s.appendChild(el('option', { value: o[0], text: o[1] })); });
        s.value = v; if (s.selectedIndex < 0) s.value = '';
      };
      s.fill(value || ''); s.addEventListener('change', fn); return s;
    }
    function tagDialog(names, after) {
      if (!names.length) return;
      var boxes = tagsIn(S.ps.map(nameOf)).map(function (t) {
        var had = names.filter(function (n) { return tagsFor(n).indexOf(t) >= 0; }).length, w = check(t, had === names.length);
        w.input.indeterminate = had > 0 && had < names.length; w.tag = t; return w;
      });
      var add = input({ placeholder: 'e.g. veyrs, customer-a', maxlength: 200 }), msg = el('div'), m;
      function tagsOf(on) { return boxes.filter(function (w) { return !w.input.indeterminate && w.input.checked === on; }).map(function (w) { return w.tag; }); }
      var save = btn('Save tags', 'bi-check-lg', 'btn-fw-primary', function () {
        save.disabled = true;
        post(CFG.container_tags_url, { names: names, add: tagsOf(true).concat(add.value.split(',')), remove: tagsOf(false), stacks: S.stack }).then(function (d) {
          if (!d.ok) throw new Error(d.error || 'HTTP ' + d._status);
          TAGS = d.tags; m.hide(); after();
        }).catch(function (e) { save.disabled = false; msg.innerHTML = ''; msg.appendChild(el('div', { cls: 'wsm-msg ' + ALERT.err, text: e.message })); });
      });
      m = dialog('Tags of ' + (names.length === 1 ? names[0] : names.length + ' containers'), el('div', {}, [msg, names.length > 1 ? el('div', { cls: 'wsm-small text-muted mb-2', text: names.join(', ') }) : null,
        boxes.length ? el('div', { cls: 'mb-2' }, boxes) : null, field('New tags', add, 'Separate several with commas. A container without tags of its own shows its stack name. Tags are kept in SATOM: the containers are not touched or restarted.')]), [save], false);
    }
    function tagBtn(names, after) { return CFG.perms.system ? btn('Tags', 'bi-tags', 'btn-fw-secondary', function () { tagDialog(names(), after); }, 'Add or remove project tags') : null; }

    // ---- dashboard ----------------------------------------------------------
    function tile(icon, title, num, lines, hash) {
      return el('a', { cls: 'fw-card wsm-ct-tile', href: '#/' + hash }, [el('div', { cls: 'wsm-ct-tile-icon' }, [el('i', { cls: 'bi ' + icon })]),
        el('div', {}, [el('div', { cls: 'wsm-ct-tile-num', text: num == null ? '—' : String(num) }), el('div', { cls: 'wsm-ct-tile-title', text: title }), el('div', { cls: 'd-flex flex-wrap gap-1 mt-1' }, lines.filter(Boolean))])]);
    }
    function viewDashboard() {
      guard(base(true).then(function () {
        if (!S.info.installed) return show([noDocker()]);
        var soft = function (p) { return p.catch(function () { return null; }); };
        return Promise.all([soft(lazy('projects', 'compose.ls')), soft(lazy('images', 'docker.images')), soft(lazy('volumes', 'docker.volumes')), soft(lazy('networks', 'docker.networks'))]).then(function () {
          var i = S.info, run = S.ps.filter(function (c) { return c.state === 'running'; }).length;
          var hy = S.ps.filter(function (c) { return health(c) === 'healthy'; }).length, uh = S.ps.filter(function (c) { return health(c) === 'unhealthy'; }).length;
          var imgUsed = S.images ? S.images.images.filter(function (m) { return S.ps.some(function (c) { return c.image === m.repository + ':' + m.tag || (m.tag === 'latest' && c.image === m.repository); }); }).length : 0;
          show([
            el('div', { cls: 'fw-card wsm-ct-env' }, [el('div', { cls: 'wsm-ct-env-icon' }, [el('i', { cls: 'bi bi-hdd-rack' })]),
              el('div', { cls: 'flex-grow-1' }, [el('div', { cls: 'wsm-ct-env-name' }, [CFG.name, ' ', badge('up', 'wsm-ok'), ' ', badge('standalone', 'wsm-info')]),
                el('div', { cls: 'wsm-ct-env-facts' }, [el('span', {}, [el('i', { cls: 'bi bi-box' }), 'Docker ' + (i.version || '?')]), el('span', {}, [el('i', { cls: 'bi bi-stack' }), i.compose ? 'Compose ' + i.compose : 'no Compose plugin']),
                  el('span', {}, [el('i', { cls: 'bi bi-hdd' }), i.storage_driver || '—']), el('span', {}, [el('i', { cls: 'bi bi-folder2' }), i.root_dir || '—']), el('span', {}, [el('i', { cls: 'bi bi-pc-display' }), CFG.host])])]),
              btn('Add container', 'bi-plus-lg', 'btn-fw-primary', function () { go('add-container'); }), btn('Add stack', 'bi-plus-lg', null, function () { go('add-stack'); })]),
            el('div', { cls: 'wsm-ct-tiles' }, [
              tile('bi-stack', 'Stacks', S.projects ? S.projects.projects.length : null, [], 'stacks'),
              tile('bi-boxes', 'Containers', S.ps.length, [badge(run + ' running', 'wsm-ok'), badge((S.ps.length - run) + ' stopped', 'wsm-muted'), hy ? badge(hy + ' healthy', 'wsm-ok') : null, uh ? badge(uh + ' unhealthy', 'wsm-bad') : null], 'containers'),
              tile('bi-layers', 'Images', S.images ? S.images.images.length : null, S.images ? [badge(imgUsed + ' in use', 'wsm-info'), badge((S.images.images.length - imgUsed) + ' unused', 'wsm-muted')] : [], 'images'),
              tile('bi-hdd', 'Volumes', S.volumes ? S.volumes.volumes.length : null, [], 'volumes'),
              tile('bi-diagram-3', 'Networks', S.networks ? S.networks.networks.length : null, [], 'networks')])]);
        });
      }));
    }

    // ---- containers list ----------------------------------------------------
    function containersTable(list, opts) {
      opts = opts || {};
      var sel = {}, wrap = el('div'), q = searchBox(draw);
      var stateF = select([['', 'All states'], ['running', 'Running'], ['stopped', 'Stopped']], '', { style: 'width:auto', 'aria-label': 'State' });
      stateF.addEventListener('change', draw);
      var tagF = tagFilter(list.map(nameOf), opts.tag, tagPicked);
      function tagPicked() { if (opts.add) history.replaceState(null, '', '#/containers' + (tagF.value ? '/' + encodeURIComponent(tagF.value) : '')); draw(); }
      function pickTag(t) { tagF.value = t; tagPicked(); }
      var all = el('input', { type: 'checkbox', cls: 'form-check-input', 'aria-label': 'Select all' });
      var bar = el('div', { cls: 'wsm-ct-bulk' }, ['start', 'stop', 'restart', 'pause', 'unpause', 'remove'].map(function (a) { return actBtn(a, function () { actOn(Object.keys(sel), a, opts.after); }); }).concat([tagBtn(function () { return Object.keys(sel); }, function () { tagF.fill(tagF.value); tagPicked(); })]));
      function picked() { var n = Object.keys(sel).length; bar.querySelectorAll('button').forEach(function (b) { b.disabled = !n; }); }
      function draw() {
        var v = q.value.toLowerCase(), f = stateF.value;
        var rows = list.filter(function (c) { return (!v || (c.name + ' ' + c.image + ' ' + c.project + ' ' + tagsIn([c.name]).join(' ')).toLowerCase().indexOf(v) >= 0) && (!f || (f === 'running') === (c.state === 'running')) && tagHit(tagsIn([c.name]), tagF.value); });
        all.checked = false;
        all.onchange = function () { rows.forEach(function (c) { if (all.checked) sel[c.name] = 1; else delete sel[c.name]; }); draw(); };
        var g = grid([all, 'Name', 'State', 'Quick actions', 'Stack', 'Tags', 'Image', 'Created', 'Published ports', 'CPU', 'Memory'], rows.map(function (c) {
          var cb = el('input', { type: 'checkbox', cls: 'form-check-input', 'aria-label': 'Select ' + c.name }); cb.checked = !!sel[c.name];
          cb.addEventListener('change', function () { if (cb.checked) sel[c.name] = 1; else delete sel[c.name]; picked(); });
          var s = S.stats[c.name] || {}, run = c.state === 'running', n = encodeURIComponent(c.name);
          return [cb, el('a', { cls: 'wsm-ct-name', href: '#/container/' + n, text: c.name }), pill(c),
            el('div', { cls: 'd-flex gap-1' }, [quick('bi-file-earmark-text', 'Logs', 'container/' + n + '/logs'), quick('bi-info-circle', 'Inspect', 'container/' + n), run ? quick('bi-graph-up', 'Stats', 'container/' + n + '/stats') : null, run ? quick('bi-terminal', 'Console', 'container/' + n + '/console') : null]),
            c.project ? el('a', { href: '#/stack/' + encodeURIComponent(c.project), text: c.project }) : el('span', { cls: 'text-muted', text: '—' }), tagLinks(tagsIn([c.name]), pickTag),
            el('span', { cls: 'wsm-ct-img', text: c.image.replace(/@sha256:.*/, ''), title: c.image }), (c.created || '').slice(0, 16), published(c.ports), s.cpu || '—', s.mem ? s.mem.split(' / ')[0] : '—'];
        }), list.length ? 'No container matches the filter.' : opts.empty || 'No container on this server yet: Add container, or Add stack.');
        wrap.innerHTML = ''; wrap.appendChild(g); picked();
      }
      draw();
      return dtCard('bi-boxes', opts.title || 'Containers', [q, stateF, tagF, opts.add ? btn('Add container', 'bi-plus-lg', 'btn-fw-primary', function () { go('add-container'); }) : null, btn('', 'bi-arrow-repeat', null, function () { dirty(); route(); }, 'Reload')], el('div', {}, [bar, wrap]));
    }
    function viewContainers(tag) {   // #/containers/<tag>: the list already filtered
      guard(base(true).then(function () { show([S.info.installed ? containersTable(S.ps, { add: true, tag: tag }) : noDocker()]); }));
    }

    // ---- one container --------------------------------------------------------
    function viewContainer(rest) {
      var p = rest.split('/'), n = p[0], tab = p[1] || 'details';
      guard(base(false).then(function () { return api('docker.inspect', { name: n }); }).then(function (d) {
        var c = S.ps.filter(function (x) { return x.name === n; })[0] || { name: n, state: d.state.status, status: d.state.status, image: d.image, project: '' };
        var run = c.state === 'running', paused = c.state === 'paused', e = encodeURIComponent(n);
        var after = function () { route(); };
        var acts = [!run && !paused ? actBtn('start', function () { actOn([n], 'start', after); }) : null, run ? actBtn('stop', function () { actOn([n], 'stop', after); }) : null,
          run || paused ? actBtn('restart', function () { actOn([n], 'restart', after); }) : null, run ? actBtn('pause', function () { actOn([n], 'pause', after); }) : null,
          paused ? actBtn('unpause', function () { actOn([n], 'unpause', after); }) : null, !run && !paused ? actBtn('remove', function () { actOn([n], 'remove', function () { go('containers'); }); }) : null];
        var head = el('div', { cls: 'fw-card wsm-ct-head' }, [el('div', { cls: 'wsm-ct-head-icon' }, [el('i', { cls: 'bi bi-box' })]),
          el('div', { cls: 'flex-grow-1' }, [el('div', { cls: 'wsm-ct-head-name' }, [n, ' ', pill(c)]), el('div', { cls: 'text-muted wsm-small', text: d.image + (c.project ? ' · stack ' + c.project : '') + ' · ' + d.id }), tagsIn([n]).length ? el('div', { cls: 'mt-1' }, [tagLinks(tagsIn([n]))]) : null]),
          el('div', { cls: 'd-flex flex-wrap gap-1' }, acts.concat([tagBtn(function () { return [n]; }, after)]).filter(Boolean))]);
        var tabs = el('ul', { cls: 'nav nav-tabs wsm-tabs' }, [['details', 'Details', 'bi-info-circle'], ['logs', 'Logs', 'bi-file-earmark-text'], ['stats', 'Stats', 'bi-graph-up'], ['console', 'Console', 'bi-terminal']].map(function (t) {
          return el('li', { cls: 'nav-item' }, [el('a', { cls: 'nav-link' + (t[0] === tab ? ' active' : ''), href: '#/container/' + e + (t[0] === 'details' ? '' : '/' + t[0]) }, [el('i', { cls: 'bi ' + t[2] }), t[1]])]);
        }));
        var pane = ({ details: detailsPane, logs: logsPane, stats: statsPane, console: consolePane }[tab] || detailsPane)(n, d, c);
        show([crumb([['Containers', 'containers']].concat(c.project ? [[c.project, 'stack/' + encodeURIComponent(c.project)]] : []).concat([[n]])), head, tabs, pane]);
      }));
    }
    function detailsPane(n, d, c) {
      var st = d.state;
      return el('div', { cls: 'wsm-ct-cols' }, [
        card('Container status', 'bi-activity', [kv([['ID', d.id], ['Name', n], ['Status', pill(c)], ['Created', d.created.slice(0, 19).replace('T', ' ')], ['Started', st.started.slice(0, 19).replace('T', ' ')],
          ['Restarts', String(st.restarts)], ['Health', st.health || 'no health check'], st.exit_code ? ['Exit code', String(st.exit_code) + (st.oom_killed ? ' (out of memory)' : '')] : null])]),
        card('Container details', 'bi-box', [kv([['Image', d.image], ['Command', el('code', { text: d.command || '—' })], ['Restart policy', d.restart_policy || 'no'], ['Networks', d.networks.join(', ')],
          ['Ports', d.ports.length ? el('div', {}, d.ports.map(function (x) { return el('div', { cls: 'wsm-mono', text: x.container + (x.host ? '  →  ' + x.host : '  (not published)') }); })) : '—']])]),
        card('Environment', 'bi-list-ul', [el('div', { cls: 'wsm-small text-muted mb-1', text: 'Values are hidden except harmless ones (PATH, LANG, TZ…): images keep passwords and tokens here.' }),
          grid(['Variable', 'Value'], d.env.map(function (x) { return [el('span', { cls: 'wsm-mono', text: x.name }), el('span', { cls: 'wsm-mono', text: x.value })]; }), 'No variable.')]),
        card('Volumes', 'bi-hdd', [grid(['Type', 'Source', 'Destination', 'Mode'], d.mounts.map(function (m) { return [m.type, el('span', { cls: 'wsm-mono', text: m.source }), el('span', { cls: 'wsm-mono', text: m.destination }), m.rw ? 'read-write' : 'read-only']; }), 'No mount.')]),
        card('Labels', 'bi-tags', [grid(['Label', 'Value'], Object.keys(d.labels).map(function (k) { return [el('span', { cls: 'wsm-mono', text: k }), el('span', { cls: 'wsm-mono', text: d.labels[k] })]; }), 'No label.')], 'wsm-ct-span')]);
    }
    function logsPane(n) {
      var lines = select([['100', 'Last 100 lines'], ['500', 'Last 500'], ['1000', 'Last 1000'], ['5000', 'Last 5000']], '500', { style: 'width:auto', 'aria-label': 'Lines' });
      var auto = check('Auto-refresh (5 s)', false), q = searchBox(paint), out = el('pre', { cls: 'fw-code-block wsm-ct-logs' }), got = [];
      function paint() { var v = q.value.toLowerCase(); out.textContent = got.filter(function (l) { return !v || l.toLowerCase().indexOf(v) >= 0; }).join('\n') || '(no output)'; out.scrollTop = out.scrollHeight; }
      function read() { return api('docker.logs', { name: n, lines: +lines.value }).then(function (r) { got = r.lines; paint(); }).catch(function (e) { out.textContent = e.message; }); }
      lines.addEventListener('change', read);
      auto.input.addEventListener('change', function () { stopTimers(); if (auto.input.checked) every(5000, read); });
      read();
      return dtCard('bi-file-earmark-text', 'Logs', [q, lines, auto, btn('', 'bi-arrow-repeat', null, read, 'Read again')], out);
    }
    function spark(vals, max) {
      var w = 320, h = 70, ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h); svg.setAttribute('class', 'wsm-ct-spark');
      [0.25, 0.5, 0.75].forEach(function (f) { var g = document.createElementNS(ns, 'line'); g.setAttribute('x1', 0); g.setAttribute('x2', w); g.setAttribute('y1', h * f); g.setAttribute('y2', h * f); g.setAttribute('style', 'stroke:var(--fw-border-light);stroke-width:1'); svg.appendChild(g); });
      if (vals.length === 1) vals = [vals[0], vals[0]];   // one reading is still a (flat) line
      var m = Math.max(max || 0, 1), pts = vals.map(function (v, i) { return (i * w / Math.max(vals.length - 1, 1)).toFixed(1) + ',' + (h - 2 - (h - 4) * Math.min(v, m) / m).toFixed(1); });
      var pl = document.createElementNS(ns, 'polyline'); pl.setAttribute('points', pts.join(' ')); pl.setAttribute('style', 'fill:none;stroke:var(--fw-accent);stroke-width:2'); svg.appendChild(pl);
      return svg;
    }
    function statsPane(n) {
      var cpuH = [], memH = [], box = el('div', { cls: 'wsm-ct-stats' });
      function meter(title, valText, pct, hist, max) {
        return el('div', { cls: 'fw-card p-3' }, [el('div', { cls: 'wsm-card-title' }, [title]), el('div', { cls: 'wsm-ct-stat-num', text: valText }),
          pct != null ? el('div', { cls: 'wsm-progress mb-2' }, [el('div', { style: 'width:' + Math.min(100, pct).toFixed(1) + '%' })]) : null, hist ? spark(hist, max) : null]);
      }
      function read() {
        api('docker.stats', {}).then(function (r) {
          var s = r.stats.filter(function (x) { return x.name === n; })[0];
          box.innerHTML = '';
          if (!s) { box.appendChild(el('div', { cls: 'wsm-msg ' + ALERT.warn, text: 'No statistics: the container is not running.' })); return; }
          var cpu = parseFloat(s.cpu) || 0, mem = parseFloat(s.mem_pct) || 0;
          cpuH.push(cpu); memH.push(mem); if (cpuH.length > 60) { cpuH.shift(); memH.shift(); }
          box.append(meter('CPU', s.cpu, cpu, cpuH, Math.max(100, Math.max.apply(null, cpuH))), meter('Memory', s.mem + ' (' + s.mem_pct + ')', mem, memH, 100),
            meter('Network I/O (rx / tx)', s.net), meter('Block I/O (read / write)', s.block), meter('Processes', s.pids));
        }).catch(function (e) { box.innerHTML = ''; box.appendChild(el('div', { cls: 'wsm-msg ' + ALERT.err, text: e.message })); });
      }
      read(); every(5000, read);
      return el('div', {}, [el('div', { cls: 'wsm-small text-muted mb-2', text: 'Refreshed every 5 seconds while this tab is open (last 5 minutes drawn).' }), box]);
    }
    function consolePane(n) {
      var cwd = '', hist = [], hi = 0;
      var screen = el('pre', { cls: 'fw-code-block wsm-ct-console' });
      var cmd = input({ placeholder: 'ls -la   ·   df -h   ·   psql -U app -c "select 1"', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Command' });
      cmd.classList.add('wsm-mono');
      function q(s) { return "'" + s.replace(/'/g, "'\\''") + "'"; }
      function write(t, cls) { if (!t) return; screen.appendChild(el('span', { cls: cls || '', text: /\n$/.test(t) ? t : t + '\n' })); screen.scrollTop = screen.scrollHeight; }
      function runIt() {
        var c = cmd.value;
        if (!c.trim() || !needWrites()) return;
        hist.push(c); hi = hist.length; cmd.value = ''; cmd.disabled = true;
        write((cwd || '~') + ' $ ' + c, 'wsm-console-cmd');
        // each command is a new sh: cd is remembered here and replayed in front of the next one
        var cdm = /^\s*cd(?:\s+(.+))?\s*$/.exec(c);
        var real = (cwd ? 'cd ' + q(cwd) + ' && ' : '') + (cdm ? 'cd ' + (cdm[1] || '') + ' && pwd' : c);
        api('docker.exec', { name: n, command: real }).then(function (r) {
          if (cdm && r.exit_code === 0) cwd = r.stdout.trim().split('\n').pop();
          else write(r.stdout);
          write(r.stderr, 'wsm-console-err');
          if (r.exit_code) write('[exit ' + r.exit_code + (r.timed_out ? ': time limit reached' : '') + ']', 'wsm-console-err');
        }).catch(function (e) { write(e.message, 'wsm-console-err'); }).then(function () { cmd.disabled = false; cmd.focus(); });
      }
      cmd.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') { ev.preventDefault(); runIt(); }
        else if (ev.key === 'ArrowUp' && hi > 0) { ev.preventDefault(); cmd.value = hist[--hi]; }
        else if (ev.key === 'ArrowDown') { ev.preventDefault(); hi = Math.min(hist.length, hi + 1); cmd.value = hist[hi] || ''; }
      });
      write('Connected to ' + n + ' (sh). Each command runs with docker exec and is recorded in the Operations log; commands must finish on their own (no top, vi, less).', 'wsm-console-note');
      setTimeout(function () { cmd.focus(); }, 100);
      return dtCard('bi-terminal', 'Console', [btn('Clear', 'bi-eraser', null, function () { screen.innerHTML = ''; })],
        el('div', {}, [screen, el('div', { cls: 'input-group input-group-sm mt-2' }, [el('span', { cls: 'input-group-text wsm-mono', text: '$' }), cmd])]));
    }

    // ---- stacks ---------------------------------------------------------------
    function viewStacks() {
      guard(base(true).then(function () {
        if (!S.info.installed) return show([noDocker()]);
        return lazy('projects', 'compose.ls').then(function (r) {
          var wrap = el('div'), q = searchBox(draw), tagF = tagFilter(S.ps.filter(function (c) { return c.project; }).map(nameOf), '', draw);
          function members(p) { return S.ps.filter(function (c) { return c.project === p.name; }); }
          function stackTags(p) { return tagsIn(members(p).map(nameOf)); }   // a stack has the tags of its containers
          function draw() {
            var v = q.value.toLowerCase();
            wrap.innerHTML = '';
            wrap.appendChild(grid(['Name', 'Type', 'Status', 'Containers', 'Tags', 'Location', 'Quick actions'], r.projects.filter(function (p) { return (!v || p.name.indexOf(v) >= 0) && tagHit(stackTags(p), tagF.value); }).map(function (p) {
              var mine = members(p), up = mine.filter(function (c) { return c.state === 'running'; }).length, e = encodeURIComponent(p.name);
              return [el('a', { cls: 'wsm-ct-name', href: '#/stack/' + e, text: p.name }), badge('Compose', 'wsm-info'), statusBadges(p.status), up + ' / ' + mine.length + ' running', tagLinks(stackTags(p), function (t) { tagF.value = t; draw(); }),
                el('span', { cls: 'wsm-mono wsm-small', text: p.files.length ? p.files[0].replace(/\/[^/]*$/, '') : '—' }),
                el('div', { cls: 'd-flex gap-1' }, [quick('bi-pencil-square', 'Editor', 'stack/' + e + '/editor'), quick('bi-boxes', 'Containers', 'stack/' + e)])];
            }), r.projects.length ? 'No stack matches the filter.' : 'No stack yet: Add stack writes a compose file and starts it.'));
          }
          draw();
          show([dtCard('bi-stack', 'Stacks', [q, tagF, btn('Add stack', 'bi-plus-lg', 'btn-fw-primary', function () { go('add-stack'); }), btn('', 'bi-arrow-repeat', null, function () { dirty(); route(); }, 'Reload')], wrap)]);
        });
      }));
    }
    function viewStack(rest) {
      var p = rest.split('/'), n = p[0], tab = p[1] || 'containers', e = encodeURIComponent(n);
      guard(base(true).then(function () { return lazy('projects', 'compose.ls'); }).then(function (r) {
        var proj = r.projects.filter(function (x) { return x.name === n; })[0];
        if (!proj) return show([crumb([['Stacks', 'stacks'], [n]]), el('div', { cls: 'wsm-msg ' + ALERT.warn, text: 'No stack ' + n + ' on this server (any more).' })]);
        var out = el('div', { cls: 'mt-2' }), again = function () { route(); };
        var head = el('div', { cls: 'fw-card wsm-ct-head' }, [el('div', { cls: 'wsm-ct-head-icon' }, [el('i', { cls: 'bi bi-stack' })]),
          el('div', { cls: 'flex-grow-1' }, [el('div', { cls: 'wsm-ct-head-name' }, [n, ' ', badge('Compose', 'wsm-info')]), el('div', { cls: 'd-flex flex-wrap gap-1 align-items-center' }, [statusBadges(proj.status), el('span', { cls: 'text-muted wsm-small wsm-mono', text: proj.files.join(', ') })])]),
          el('div', { cls: 'd-flex flex-wrap gap-1' }, [actBtnC('up', 'Start', 'bi-play-fill', 'go'), actBtnC('stop', 'Stop', 'bi-stop-fill', 'stop'), actBtnC('restart', 'Restart', 'bi-arrow-clockwise', 'info'),
            actBtnC('pull', 'Pull images', 'bi-cloud-download', 'plain'), actBtnC('down', 'Delete', 'bi-trash', 'stop'),
            tagBtn(function () { return S.ps.filter(function (c) { return c.project === n; }).map(nameOf); }, again)])]);
        function actBtnC(a, label, icon, kind) { return btn(label, icon, 'btn-fw-secondary wsm-ct-' + kind, function () { composeRun(n, a, out, again); }); }
        var tabs = el('ul', { cls: 'nav nav-tabs wsm-tabs' }, [['containers', 'Containers', 'bi-boxes'], ['editor', 'Editor', 'bi-pencil-square']].map(function (t) {
          return el('li', { cls: 'nav-item' }, [el('a', { cls: 'nav-link' + (t[0] === tab ? ' active' : ''), href: '#/stack/' + e + (t[0] === 'containers' ? '' : '/' + t[0]) }, [el('i', { cls: 'bi ' + t[2] }), t[1]])]);
        }));
        var pane = tab === 'editor' ? editorPane(n) : containersTable(S.ps.filter(function (c) { return c.project === n; }), { title: 'Containers of ' + n, empty: 'This stack has no container: Start creates them.', after: again });
        show([crumb([['Stacks', 'stacks'], [n]]), head, out, tabs, pane]);
      }));
    }
    function editorPane(n) {
      var box = el('div', {}, [loading()]);
      api('compose.files', { name: n }).then(function (r) {
        var files = r.files.filter(function (x) { return x.content != null; });
        box.innerHTML = '';
        if (!files.length) return box.appendChild(el('div', { cls: 'wsm-msg ' + ALERT.err, text: 'SATOM cannot read the compose files of ' + n + ': ' + r.files.map(function (x) { return x.path + ' (' + x.error + ')'; }).join(', ') }));
        var cur = files[0], host = el('div'), out = el('div', { cls: 'mt-2' });
        var pick = select(files.map(function (x) { return [x.path, x.path]; }), cur.path, { style: 'width:auto', 'aria-label': 'Compose file' });
        var ed = WsmEditor.create(host, { text: cur.content, lang: 'yaml', height: '520px' });
        pick.addEventListener('change', function () { cur.content = ed.value(); cur = files.filter(function (x) { return x.path === pick.value; })[0]; ed.setValue(cur.content); });
        var upd = btn('Update the stack', 'bi-rocket-takeoff', 'btn-fw-primary', function () {
          if (!needWrites()) return;
          confirmBox({ title: 'Update the stack ' + n, text: 'Save ' + cur.path + ' and run docker compose up -d? SATOM checks the file with docker compose config first: if it is not valid, nothing changes.', ok: 'Update' }).then(function (ok) {
            if (ok) deployTo({ name: n, file: cur.path, content: ed.value(), base_sha256: cur.sha256 }, 'compose deploy ' + n, out, function (d) { cur.sha256 = d.sha256; cur.content = ed.value(); });
          });
        });
        box.appendChild(dtCard('bi-pencil-square', 'Web editor', [files.length > 1 ? pick : el('span', { cls: 'wsm-mono wsm-small text-muted', text: cur.path }), upd],
          el('div', {}, [el('div', { cls: 'wsm-small text-muted mb-2', text: 'Folder ' + r.folder + (r.env_file ? ' · its .env is used but not shown (it keeps secrets; edit it in File Manager)' : '') + '. The previous version of the file stays in File Manager > History.' }), host, out])));
      }).catch(function (e2) { box.innerHTML = ''; box.appendChild(el('div', { cls: 'wsm-msg ' + ALERT.err, text: e2.message })); });
      return box;
    }

    // ---- add container / add stack -------------------------------------------------
    function rows(spec, addLabel) {   // dynamic rows: spec = [[placeholder, width-class], ...] or a builder
      var list = el('div', { cls: 'wsm-ct-rows' }), items = [];
      function add(vals) {
        var cells = spec.map(function (s, i) { return s.build ? s.build(vals && vals[i]) : input({ placeholder: s[0], value: vals && vals[i] || '' }); });
        var r = el('div', { cls: 'wsm-ct-row' }, cells.concat([btn('', 'bi-x-lg', 'btn-fw-secondary wsm-ct-stop', function () { r.remove(); items = items.filter(function (x) { return x !== cells; }); list.dispatchEvent(new Event('input', { bubbles: true })); }, 'Remove')]));
        items.push(cells); list.appendChild(r); list.dispatchEvent(new Event('input', { bubbles: true }));
      }
      var w = el('div', {}, [list, btn(addLabel, 'bi-plus-lg', null, function () { add(); })]);
      w.values = function () { return items.map(function (c) { return c.map(function (x) { return x.type === 'checkbox' ? x.checked : (x.value || '').trim(); }); }); };
      w.add = add; return w;
    }
    function viewAddContainer() {
      if (!CFG.allow_writes) return show([crumb([['Containers', 'containers'], ['Add container']]), el('div', { cls: 'wsm-msg ' + ALERT.warn, text: 'This server is read-only in SATOM: turn on Allow changes on the Overview.' })]);
      var name = input({ placeholder: 'e.g. myapp', maxlength: 64 }), image = input({ placeholder: 'e.g. nginx:alpine or ghcr.io/org/app:1.2' });
      var ports = rows([['host port, e.g. 8081'], ['container port, e.g. 80'], { build: function (v) { return select([['tcp', 'TCP'], ['udp', 'UDP']], v || 'tcp', { 'aria-label': 'Protocol' }); } }], 'publish a new network port');
      var vols = rows([{ build: function (v) { return select([['volume', 'Volume'], ['bind', 'Bind (server folder)']], v || 'volume', { 'aria-label': 'Type' }); } }, ['volume name or /server/folder'], ['path in the container, e.g. /data'],
        { build: function () { var c = el('input', { type: 'checkbox', cls: 'form-check-input', title: 'Read-only', 'aria-label': 'Read-only' }); return c; } }], 'map additional volume');
      var envs = rows([['NAME'], ['value']], 'add an environment variable');
      var cmdIn = input({ placeholder: 'leave empty to use the image default' });
      var policy = 'unless-stopped', pol = el('div', { cls: 'btn-group btn-group-sm', role: 'group' });
      [['no', 'Never'], ['always', 'Always'], ['on-failure', 'On failure'], ['unless-stopped', 'Unless stopped']].forEach(function (x) {
        var b = btn(x[1], null, x[0] === policy ? 'btn-fw-primary' : 'btn-fw-secondary', function () { policy = x[0]; pol.querySelectorAll('button').forEach(function (y) { y.className = 'btn btn-sm ' + (y === b ? 'btn-fw-primary' : 'btn-fw-secondary'); }); upd(); });
        pol.appendChild(b);
      });
      var advTab = 'command', adv = el('div', { cls: 'wsm-ct-adv' }), advNav = el('ul', { cls: 'nav nav-tabs wsm-tabs' });
      var panes = { command: el('div', {}, [field('Command', cmdIn, 'Replaces the command of the image (one string, run by its entrypoint).')]), volumes: vols, env: el('div', {}, [envs, el('div', { cls: 'wsm-small text-muted mt-1', text: 'Saved in /opt/stacks/<name>/.env with mode 600, never in compose.yaml.' })]), restart: el('div', {}, [pol, el('div', { cls: 'wsm-small text-muted mt-2', text: 'Unless stopped: back after a reboot, unless you stopped it.' })]) };
      function drawAdv() {
        advNav.innerHTML = '';
        [['command', 'Command'], ['volumes', 'Volumes'], ['env', 'Env'], ['restart', 'Restart policy']].forEach(function (t) {
          var a = el('a', { cls: 'nav-link' + (t[0] === advTab ? ' active' : ''), href: '#/add-container' }, [t[1]]);
          a.addEventListener('click', function (ev) { ev.preventDefault(); advTab = t[0]; drawAdv(); });
          advNav.appendChild(el('li', { cls: 'nav-item' }, [a]));
        });
        adv.innerHTML = ''; adv.appendChild(panes[advTab]);
      }
      drawAdv();
      var preview = el('pre', { cls: 'fw-code-block wsm-ct-yaml' }), out = el('div', { cls: 'mt-2' });
      function q(s) { return JSON.stringify(s); }   // a JSON string is a valid YAML scalar: no injection
      function model() {
        return { n: name.value.trim(), img: image.value.trim(), cmd: cmdIn.value.trim(),
          ports: ports.values().filter(function (p) { return p[1]; }).map(function (p) { return (p[0] ? p[0] + ':' : '') + p[1] + (p[2] === 'udp' ? '/udp' : ''); }),
          vols: vols.values().filter(function (v) { return v[1] && v[2]; }), env: envs.values().filter(function (v) { return v[0]; }) };
      }
      function yaml(m) {
        var y = ['services:', '  app:', '    image: ' + q(m.img), '    container_name: ' + q(m.n), '    restart: ' + q(policy)], named = [];
        if (m.cmd) y.push('    command: ' + q(m.cmd));
        if (m.ports.length) { y.push('    ports:'); m.ports.forEach(function (p) { y.push('      - ' + q(p)); }); }
        if (m.env.length) y.push('    env_file: [.env]');
        if (m.vols.length) {
          y.push('    volumes:');
          m.vols.forEach(function (v) { y.push('      - ' + q(v[1] + ':' + v[2] + (v[3] ? ':ro' : ''))); if (v[0] === 'volume' && named.indexOf(v[1]) < 0) named.push(v[1]); });
        }
        if (named.length) { y.push('volumes:'); named.forEach(function (v) { y.push('  ' + v + ': {}'); }); }
        return y.join('\n') + '\n';
      }
      function problems(m) {
        var p = [];
        if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(m.n)) p.push('Name: lowercase letters, digits, - and _.');
        if (!/^[A-Za-z0-9][A-Za-z0-9._\/:@-]{0,254}$/.test(m.img)) p.push('Image: e.g. nginx:alpine or registry/org/app:tag.');
        ports.values().forEach(function (x) { if ((x[0] || x[1]) && !(/^\d{1,5}$/.test(x[1]) && (!x[0] || /^((\d{1,3}\.){3}\d{1,3}:)?\d{1,5}$/.test(x[0])))) p.push('Port ' + (x[0] || '?') + ' → ' + (x[1] || '?') + ': numbers, e.g. 8081 → 80.'); });
        m.vols.forEach(function (v) { if (v[2][0] !== '/' || (v[0] === 'bind' ? v[1][0] !== '/' : !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(v[1]))) p.push('Volume ' + v[1] + ': a volume name (or /server/folder for a bind) and an absolute container path.'); });
        m.env.forEach(function (v) { if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(v[0])) p.push('Variable ' + v[0] + ': letters, digits and _.'); });
        return p;
      }
      function upd() { preview.textContent = yaml(model()); }
      var form = el('div', { cls: 'fw-card p-3' }, [el('div', { cls: 'wsm-ct-dt-title mb-2' }, [el('i', { cls: 'bi bi-plus-square' }), 'Create container']),
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-6' }, [field('Name', name, 'Container and stack name; SATOM writes /opt/stacks/<name>/compose.yaml.')]), el('div', { cls: 'col-md-6' }, [field('Image', image, 'Pulled from its registry when the server does not have it yet.')])]),
        el('div', { cls: 'wsm-ct-section' }, ['Network ports configuration']), ports,
        el('div', { cls: 'wsm-ct-section' }, ['Advanced container settings']), advNav, adv]);
      form.addEventListener('input', upd); form.addEventListener('change', upd); upd();
      var deploy = btn('Deploy the container', 'bi-rocket-takeoff', 'btn-fw-primary', function () {
        var m = model(), p = problems(m);
        out.innerHTML = '';
        if (p.length) return out.appendChild(el('div', { cls: 'wsm-msg ' + ALERT.err, text: p.join('\n') }));
        deployTo({ name: m.n, new: true, content: yaml(m), env: m.env.length ? m.env.map(function (v) { return v[0] + '=' + v[1]; }).join('\n') + '\n' : '' }, 'deploy container ' + m.n, out,
          function () { flash('ok', m.n + ' is up.'); go('container/' + encodeURIComponent(m.n)); });
      });
      show([crumb([['Containers', 'containers'], ['Add container']]), el('div', { cls: 'wsm-ct-cols wsm-ct-cols-form' }, [
        el('div', {}, [form, el('div', { cls: 'fw-card p-3 mt-3' }, [el('div', { cls: 'wsm-ct-dt-title mb-2' }, [el('i', { cls: 'bi bi-check2-square' }), 'Actions']), deploy, out])]),
        el('div', {}, [el('div', { cls: 'fw-card p-3' }, [el('div', { cls: 'wsm-ct-dt-title mb-2' }, [el('i', { cls: 'bi bi-filetype-yml' }), 'compose.yaml SATOM writes']), el('div', { cls: 'wsm-small text-muted mb-2', text: 'Validated with docker compose config before anything starts. Change it later in Stacks › ' + 'Editor.' }), preview])])])]);
    }
    function viewAddStack() {
      if (!CFG.allow_writes) return show([crumb([['Stacks', 'stacks'], ['Add stack']]), el('div', { cls: 'wsm-msg ' + ALERT.warn, text: 'This server is read-only in SATOM: turn on Allow changes on the Overview.' })]);
      var name = input({ placeholder: 'e.g. myapp', maxlength: 64 }), folder = input({ placeholder: '/opt/stacks/myapp' }), host = el('div'), out = el('div', { cls: 'mt-2' });
      var envs = rows([['NAME'], ['value']], 'add an environment variable');
      name.addEventListener('input', function () { folder.placeholder = '/opt/stacks/' + (name.value.trim() || 'myapp'); });
      var ed = WsmEditor.create(host, { text: 'services:\n  web:\n    image: nginx:alpine\n    ports:\n      - "8081:80"\n    restart: unless-stopped\n', lang: 'yaml', height: '460px' });
      var deploy = btn('Deploy the stack', 'bi-rocket-takeoff', 'btn-fw-primary', function () {
        var n = name.value.trim(), env = envs.values().filter(function (v) { return v[0]; });
        out.innerHTML = '';
        if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(n)) return out.appendChild(el('div', { cls: 'wsm-msg ' + ALERT.err, text: 'Name: lowercase letters, digits, - and _.' }));
        var badVar = env.filter(function (v) { return !/^[A-Za-z_][A-Za-z0-9_]*$/.test(v[0]); })[0];
        if (badVar) return out.appendChild(el('div', { cls: 'wsm-msg ' + ALERT.err, text: 'Variable ' + badVar[0] + ': letters, digits and _.' }));
        deployTo({ name: n, new: true, folder: folder.value.trim(), content: ed.value(), env: env.length ? env.map(function (v) { return v[0] + '=' + v[1]; }).join('\n') + '\n' : '' }, 'deploy stack ' + n, out,
          function () { flash('ok', 'Stack ' + n + ' is up.'); go('stack/' + encodeURIComponent(n)); });
      });
      show([crumb([['Stacks', 'stacks'], ['Add stack']]), el('div', { cls: 'fw-card p-3' }, [el('div', { cls: 'wsm-ct-dt-title mb-2' }, [el('i', { cls: 'bi bi-plus-square' }), 'Create stack']),
        el('div', { cls: 'row g-2' }, [el('div', { cls: 'col-md-6' }, [field('Name', name, 'Lowercase letters, digits, - and _.')]), el('div', { cls: 'col-md-6' }, [field('Folder', folder, 'SATOM writes compose.yaml there (empty = /opt/stacks/<name>).')])]),
        el('div', { cls: 'wsm-ct-section' }, ['Web editor']), host,
        el('div', { cls: 'wsm-ct-section' }, ['Environment variables']), envs, el('div', { cls: 'wsm-small text-muted mt-1', text: 'Written to .env next to compose.yaml (mode 600); use them as ${NAME} in the file.' }),
        el('div', { cls: 'wsm-ct-section' }, ['Actions']), deploy, out])]);
    }

    // ---- images / volumes / networks ---------------------------------------------
    function simpleList(icon, title, key, op, cols, row, empty) {
      guard(base(true).then(function () {
        if (!S.info.installed) return show([noDocker()]);
        return lazy(key, op).then(function (r) {
          var wrap = el('div'), q = searchBox(draw), list = r[key];
          function draw() { var v = q.value.toLowerCase(); wrap.innerHTML = ''; wrap.appendChild(grid(cols, list.filter(function (x) { return !v || JSON.stringify(x).toLowerCase().indexOf(v) >= 0; }).map(row), empty)); }
          draw();
          show([dtCard(icon, title, [q, btn('', 'bi-arrow-repeat', null, function () { S[key] = null; route(); }, 'Reload')], wrap)]);
        });
      }));
    }
    function stackLink(p) { return p ? el('a', { href: '#/stack/' + encodeURIComponent(p), text: p }) : el('span', { cls: 'text-muted', text: '—' }); }
    function viewImages() {
      simpleList('bi-layers', 'Images', 'images', 'docker.images', ['Repository', 'Tag', 'ID', 'Size', 'Created', ''], function (m) {
        var inUse = S.ps.some(function (c) { return c.image === m.repository + ':' + m.tag || (m.tag === 'latest' && c.image === m.repository); });
        return [el('span', { cls: 'wsm-mono', text: m.repository }), m.tag, el('span', { cls: 'wsm-mono', text: m.id }), m.size, m.created, inUse ? badge('in use', 'wsm-info') : badge('unused', 'wsm-muted')];
      }, 'No image.');
    }
    function viewVolumes() {
      simpleList('bi-hdd', 'Volumes', 'volumes', 'docker.volumes', ['Name', 'Stack', 'Driver', 'Mount point', ''], function (v) {
        var inUse = S.ps.some(function (c) { return (',' + (c.mounts || '') + ',').indexOf(',' + v.name + ',') >= 0; });
        return [el('span', { cls: 'wsm-mono', text: v.name }), stackLink(v.project), v.driver, el('span', { cls: 'wsm-mono wsm-small', text: v.mountpoint }), inUse ? badge('in use', 'wsm-info') : badge('unused', 'wsm-muted')];
      }, 'No volume.');
    }
    function viewNetworks() {
      simpleList('bi-diagram-3', 'Networks', 'networks', 'docker.networks', ['Name', 'Stack', 'Driver', 'Scope', 'ID', 'Containers'], function (n) {
        var k = S.ps.filter(function (c) { return (',' + (c.networks || '') + ',').indexOf(',' + n.name + ',') >= 0; }).length;
        return [el('span', { cls: 'wsm-mono', text: n.name }), stackLink(n.project), n.driver, n.scope, el('span', { cls: 'wsm-mono', text: n.id }), String(k)];
      }, 'No network.');
    }

    route();
  }


  // ======================================================================
  //  LOGS
  // ======================================================================
  function pageLogs() {
    var srcSel = el('select', { cls: 'form-select form-select-sm' }), lines = input({ type: 'number', value: 200, min: 10, max: 5000, style: 'width:90px' }), grep = input({ placeholder: 'filter text' }),
      since = input({ placeholder: 'journal: e.g. 2 hours ago, 2026-11-06' }), prio = select([['', 'any severity'], ['err', 'errors'], ['warning', 'warnings+'], ['info', 'info+']], ''), unit = input({ placeholder: 'journal unit (optional)' }),
      live = check('Live (refresh every 5 s)', false), out = pre(''), timer = null, last = [];
    function read() {
      var v = srcSel.value; if (!v) return;
      var p = v === '__journal__' ? api('journal.read', { lines: +lines.value, grep: grep.value, since: since.value, priority: prio.value, unit: unit.value })
        : api('logs.read', { path: v, lines: +lines.value, grep: grep.value });
      p.then(function (r) { last = r.lines; out.innerHTML = ''; last.forEach(function (l) { var s = el('span', { text: l + '\n' }); if (/\b(error|crit|alert|emerg|fail(ed)?|denied)\b/i.test(l)) s.className = 'wsm-err-line'; out.appendChild(s); }); out.scrollTop = out.scrollHeight; if (r.error) flash('warn', r.error); })
        .catch(function (e) { out.textContent = e.message; });
    }
    live.input.addEventListener('change', function () { clearInterval(timer); if (live.input.checked) timer = setInterval(read, 5000); });
    srcSel.addEventListener('change', read);
    api('logs.sources', {}).then(function (r) {
      srcSel.appendChild(el('option', { value: '', text: 'Pick a log…' }));
      if (r.journal) srcSel.appendChild(el('option', { value: '__journal__', text: 'System journal (journalctl)' }));
      r.files.forEach(function (f) { srcSel.appendChild(el('option', { value: f.path, text: f.label + ' — ' + f.path + ' (' + size(f.size) + ')' + (f.readable ? '' : ' [needs root]') })); });
    }).catch(fail);
    setPage([el('div', { cls: 'wsm-toolbar' }, [srcSel, lines, grep, btn('Show', 'bi-eye', 'btn-fw-primary', read), live,
      btn('Download', 'bi-download', null, function () { download('log-' + (srcSel.value.split('/').pop() || 'journal') + '.txt', last.join('\n') + '\n'); })]),
      el('div', { cls: 'wsm-toolbar' }, [el('span', { cls: 'wsm-small text-muted', text: 'Journal filters:' }), since, prio, unit]), out,
      el('p', { cls: 'wsm-small text-muted mt-2' }, ['The log of what SATOM did on this server, with users and sudo: ', el('a', { href: CFG.base.replace(/[^/]+\/$/, '') + 'audit?slug=' + CFG.slug, text: 'Operations log' })])]);
  }

  // ======================================================================
  //  USERS & PERMISSIONS
  // ======================================================================
  function pageUsers() {
    var box = el('div'), all = check('Show system accounts', false), data = null;
    function load() {
      box.innerHTML = ''; box.appendChild(loading());
      api('users.list', { all: all.input.checked }).then(function (r) { data = r; draw(); }).catch(function (e) { box.innerHTML = ''; fail(e); });
    }
    function draw() {
      box.innerHTML = '';
      if (!data.complete) box.appendChild(el('div', { cls: 'wsm-msg fw-alert fw-alert-warning', text: 'Locked/unlocked state needs administrator rights (Run as: Administrator).' }));
      box.appendChild(table(['Account', 'UID', 'Groups', 'Shell', 'Home', 'State', ''], data.users.map(function (u) {
        return [el('div', {}, [el('strong', { text: u.name }), u.admin ? badge('admin', 'wsm-root') : null, el('div', { cls: 'wsm-small text-muted', text: u.comment })]), u.uid, el('span', { cls: 'wsm-small', text: [u.primary_group].concat(u.groups).join(', ') }), el('span', { cls: 'wsm-mono', text: u.shell }), el('span', { cls: 'wsm-mono', text: u.home }),
          u.locked == null ? '?' : u.locked ? badge('locked', 'wsm-bad') : badge('active', 'wsm-ok'),
          u.uid === 0 ? '' : el('div', { cls: 'd-flex gap-1' }, [btn('', 'bi-pencil', null, function () { edit(u); }, 'Edit'), btn('', 'bi-trash', 'btn-outline-danger', function () { delUser(u); }, 'Delete')])];
      })));
      box.appendChild(card('Groups', 'bi-collection', [table(['Group', 'GID', 'Members', ''], data.groups.map(function (g) { return [g.name, g.gid, g.members.join(', '), g.gid >= 1000 ? btn('', 'bi-trash', 'btn-outline-danger', function () { confirmBox({ text: 'Delete group ' + g.name + '?', danger: true, typed: g.name }).then(function (ok) { if (ok && needWrites()) api('group.del', { name: g.name }, { runAs: 'root' }).then(function () { flash('ok', 'Deleted.'); load(); }).catch(fail); }); }) : '']; })),
        btn('New group', 'bi-plus-lg', null, function () { var n = input({}); dialog('New group', field('Name', n), [btn('Create', 'bi-check', 'btn-fw-primary', function () { if (needWrites()) api('group.add', { name: n.value }, { runAs: 'root' }).then(function () { modal('wsm-dialog').hide(); load(); }).catch(fail); })], false); })], 'mt-3'));
    }
    function edit(u) {
      var isNew = !u; u = u || { name: '', shell: '/bin/bash', groups: [] };
      var name = input({ value: u.name, disabled: !isNew }), shell = select(data.shells.length ? data.shells : ['/bin/bash', '/bin/sh', '/usr/sbin/nologin'], u.shell), groups = input({ value: (u.groups || []).join(', '), placeholder: 'e.g. www-data, sudo' }),
        pw = input({ type: 'password', autocomplete: 'new-password', placeholder: isNew ? 'initial password (8+ characters)' : 'new password (leave empty to keep)' }), lock = select([['', 'leave as is'], ['1', 'lock (cannot sign in)'], ['0', 'unlock']], ''), comment = input({ value: u.comment || '' });
      dialog(isNew ? 'New account' : 'Account ' + u.name, el('div', {}, [field('Name', name), field('Full name / comment', comment), field('Shell', shell), field('Groups (comma-separated)', groups, 'sudo / wheel make the account an administrator.'), field('Password', pw), isNew ? null : field('Sign-in', lock)]), [btn('Save', 'bi-save', 'btn-fw-primary', function () {
        if (!needWrites()) return;
        var g = groups.value.split(/[\s,]+/).filter(Boolean), p;
        if (isNew) p = api('user.add', { name: name.value, shell: shell.value, groups: g, password: pw.value, comment: comment.value }, { runAs: 'root' });
        else p = api('user.mod', { name: u.name, shell: shell.value !== u.shell ? shell.value : '', add_groups: g.filter(function (x) { return u.groups.indexOf(x) < 0; }), remove_groups: u.groups.filter(function (x) { return g.indexOf(x) < 0; }), password: pw.value, lock: lock.value === '' ? null : lock.value === '1' }, { runAs: 'root' });
        p.then(function () { pw.value = ''; modal('wsm-dialog').hide(); flash('ok', 'Saved.'); load(); }).catch(fail);
      })], false);
    }
    function delUser(u) {
      var home = check('Also delete the home folder ' + u.home, false);
      confirmBox({ title: 'Delete account', node: el('div', {}, [el('p', { text: 'Delete the account ' + u.name + '?' }), home]), danger: true, typed: u.name }).then(function (ok) {
        if (ok && needWrites()) api('user.del', { name: u.name, remove_home: home.input.checked }, { runAs: 'root' }).then(function () { flash('ok', 'Deleted.'); load(); }).catch(fail);
      });
    }
    all.input.addEventListener('change', load);
    setPage([el('div', { cls: 'wsm-toolbar' }, [btn('New account', 'bi-person-plus', 'btn-fw-primary', function () { edit(null); }), all, btn('', 'bi-arrow-repeat', null, load, 'Reload'), el('span', { cls: 'wsm-small text-muted', text: 'Changes to accounts always run as root (sudo).' })]), box]);
    load();
  }

  // ======================================================================
  //  SSH CONFIGURATION
  // ======================================================================
  function pageSsh() {
    var box = el('div'), keysBox = el('div'), who = input({ placeholder: 'account (empty = the signed-in account)', style: 'width:320px' });
    var LABELS = { Port: 'Port', PermitRootLogin: 'Root can sign in', PasswordAuthentication: 'Passwords accepted', PubkeyAuthentication: 'Keys accepted', KbdInteractiveAuthentication: 'Keyboard-interactive', ChallengeResponseAuthentication: 'Challenge-response', MaxAuthTries: 'Attempts per connection', LoginGraceTime: 'Time to sign in', AllowUsers: 'Only these users', AllowGroups: 'Only these groups', DenyUsers: 'Never these users', DenyGroups: 'Never these groups', X11Forwarding: 'X11 forwarding', AllowTcpForwarding: 'TCP forwarding', ClientAliveInterval: 'Keep-alive (s)', ClientAliveCountMax: 'Keep-alive misses', PermitEmptyPasswords: 'Empty passwords', UsePAM: 'Use PAM', Banner: 'Banner file' };
    var CHOICES = { PermitRootLogin: ['yes', 'prohibit-password', 'without-password', 'forced-commands-only', 'no'], PasswordAuthentication: ['yes', 'no'], PubkeyAuthentication: ['yes', 'no'], KbdInteractiveAuthentication: ['yes', 'no'], ChallengeResponseAuthentication: ['yes', 'no'], X11Forwarding: ['yes', 'no'], AllowTcpForwarding: ['yes', 'no', 'local', 'remote'], PermitEmptyPasswords: ['no', 'yes'], UsePAM: ['yes', 'no'] };
    function load() {
      box.innerHTML = ''; box.appendChild(loading());
      api('sshd.get', {}, { runAs: 'root' }).then(function (r) {
        box.innerHTML = '';
        var ctrls = {};
        var grid = el('div', { cls: 'row g-2' });
        Object.keys(LABELS).forEach(function (k) {
          var v = r.effective[k] || ''; var c = CHOICES[k] ? select([['', '(default)']].concat(CHOICES[k]), v) : input({ value: v });
          ctrls[k] = [c, v]; grid.appendChild(el('div', { cls: 'col-md-4' }, [field(LABELS[k] + ' (' + k + ')', c)]));
        });
        box.append(card('SSH server (sshd)', 'bi-key', [el('p', { cls: 'wsm-small text-muted', text: 'Values shown are what sshd uses now. Saving backs up sshd_config, tests it with sshd -t, restores it if the test fails and reloads sshd (open sessions stay).' }), grid,
          el('details', { cls: 'wsm-advanced-only mt-2' }, [el('summary', { text: '/etc/ssh/sshd_config' }), pre(r.content, true)]),
          btn('Save', 'bi-save', 'btn-fw-primary', function () {
            var changes = {}; Object.keys(ctrls).forEach(function (k) { if (ctrls[k][0].value !== ctrls[k][1] && ctrls[k][0].value !== '') changes[k] = ctrls[k][0].value; });
            if (!Object.keys(changes).length) return flash('warn', 'Nothing changed.');
            var c = currentCred(), warn = '';
            if (changes.PasswordAuthentication === 'no' && c && c.auth_type === 'password') warn += ' Your credential signs in with a PASSWORD: after this, SATOM (and you) can no longer sign in with it. Add a key first.';
            if (changes.Port) warn += ' Changing the port: update the server port in SATOM and the firewall, or you lose access.';
            if (changes.AllowUsers && c && changes.AllowUsers.split(/\s+/).indexOf(c.ssh_user) < 0) warn += ' ' + c.ssh_user + ' is not in AllowUsers: you would lock yourself out.';
            confirmBox({ title: 'Change the SSH server', node: el('div', {}, [pre(JSON.stringify(changes, null, 1), true), warn ? el('div', { cls: 'wsm-msg fw-alert fw-alert-danger mt-2', text: warn }) : null]), danger: true, typed: 'SSH' }).then(function (ok) {
              if (ok && needWrites()) api('sshd.set', { settings: changes, base_sha256: r.sha256 }, { runAs: 'root' }).then(function (x) { if (x.restored) flash('err', 'sshd -t failed, restored: ' + x.test_output); else flash('ok', 'Saved, tested and sshd reloaded.'); load(); }).catch(fail);
            });
          })]));
      }).catch(function (e) { box.innerHTML = ''; box.appendChild(el('div', { cls: 'wsm-msg fw-alert fw-alert-danger', text: e.message })); });
    }
    function keys() {
      keysBox.innerHTML = ''; keysBox.appendChild(loading());
      api('authkeys.get', { user: who.value }).then(function (r) {
        var lines = r.keys.map(function (k) { return k.line; });
        keysBox.innerHTML = '';
        var add = el('textarea', { cls: 'form-control form-control-sm wsm-mono', rows: 2, placeholder: 'ssh-ed25519 AAAA... comment' });
        keysBox.append(card('Authorized keys of ' + r.user, 'bi-key-fill', [table(['Type', 'Fingerprint', 'Comment', ''], r.keys.map(function (k, i) { return [k.type, el('span', { cls: 'wsm-mono', text: k.fingerprint }), k.comment + (k.options ? ' (with options)' : ''), btn('', 'bi-trash', 'btn-outline-danger', function () { confirmBox({ text: 'Remove this key? If it is the key you sign in with, you lose access.', danger: true }).then(function (ok) { if (ok && needWrites()) { lines.splice(i, 1); api('authkeys.put', { user: r.user, keys: lines, base_sha256: r.sha256 }).then(function () { flash('ok', 'Removed.'); keys(); }).catch(fail); } }); })]; }), { empty: 'No key.' }),
          field('Add a public key', add), btn('Add', 'bi-plus-lg', 'btn-fw-primary', function () { if (!needWrites()) return; lines.push(add.value.trim()); api('authkeys.put', { user: r.user, keys: lines, base_sha256: r.sha256 }).then(function () { flash('ok', 'Added.'); keys(); }).catch(fail); })], 'mt-3'));
      }).catch(function (e) { keysBox.innerHTML = ''; fail(e); });
    }
    setPage([box, el('div', { cls: 'wsm-toolbar mt-3' }, [who, btn('Show keys', 'bi-arrow-right', null, keys)]), keysBox]);
    load(); keys();
  }

  // ======================================================================
  //  HEALTH -- stored readings (services/server_health.py); "Read now" is the
  //  one action that goes to the server. No credential is picked here: the
  //  server's Settings say how it is read (agent, shared SSH credential, off).
  // ======================================================================
  function pageHealth() {
    var H = CFG.health, chart = null, rng = '24h';
    var STATE = { ok: ['healthy', 'wsm-ok'], warning: ['warning', 'wsm-warn'], critical: ['critical', 'wsm-bad'], unreachable: ['unreachable', 'wsm-bad'] };
    var VIA = { agent: 'satom-webctl agent (installed on the server, no shell)', ssh: 'SSH with a shared credential (nothing installed)', off: 'switched off', none: 'not possible yet' };
    function pct(a, b) { return b ? 100 * a / b : 0; }
    function bar(p, warn, crit) {
      var col = p >= crit ? 'var(--fw-danger)' : p >= warn ? 'var(--fw-warning)' : 'var(--fw-success)';
      return el('div', { cls: 'd-flex align-items-center gap-2' }, [el('div', { cls: 'wsm-progress flex-grow-1', style: 'min-width:80px' }, [el('div', { style: 'width:' + Math.min(100, p).toFixed(1) + '%;background:' + col })]), el('span', { cls: 'wsm-small text-nowrap', text: p.toFixed(0) + ' %' })]);
    }
    function dur(s) { var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return (d ? d + ' d ' : '') + h + ' h ' + m + ' min'; }
    function kv(pairs) { var b = el('div', { cls: 'wsm-kv' }); pairs.forEach(function (p) { b.append(el('div', { text: p[0] }), p[1] instanceof Node ? el('div', {}, [p[1]]) : el('div', { text: p[1] == null ? '—' : String(p[1]) })); }); return b; }
    function globRe(pat) { return new RegExp('^' + pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'); }
    function draw() {
      var L = H.last || {}, d = L.data, c = H.conf, ch = H.channel, st = STATE[L.state] || ['never read', 'wsm-muted'];
      var head = card('', null, [el('div', { cls: 'd-flex flex-wrap gap-3 align-items-center justify-content-between' }, [
        el('div', {}, [el('div', { cls: 'd-flex gap-2 align-items-center' }, [el('strong', { text: 'State' }), badge(st[0], st[1])]),
          el('div', { cls: 'wsm-small text-muted mt-1', text: 'Read via: ' + (VIA[ch.via] || ch.via) + (ch.credential ? ' — ' + ch.credential : '') }),
          ch.why ? el('div', { cls: 'wsm-small text-danger', text: ch.why }) : null,
          el('div', { cls: 'wsm-small text-muted', text: L.at ? 'Last reading ' + L.at.replace('T', ' ') + ' UTC' + (L.ms != null ? ' (' + L.ms + ' ms)' : '') + ', every ' + c.interval_min + ' min' : 'Not read yet.' }),
          L.error ? el('div', { cls: 'wsm-small text-danger', text: 'Last reading failed: ' + L.error + (L.fails > 1 ? ' (' + L.fails + ' in a row)' : '') + (d ? '. The figures below are from the last good reading.' : '') }) : null,
          L.metrics_error ? el('div', { cls: 'wsm-small text-danger', text: 'Not written to the metrics store: ' + L.metrics_error }) : null]),
        btn('Read now', 'bi-arrow-repeat', 'btn-fw-primary', readNow, 'Read the server now (memory, disks, load, processes, services)')])]);
      var probs = L.problems || [];
      var nodes = [head];
      // SA-0028: an agent problem is said plainly, with Install / Reinstall right here
      var A = H.agent, agentBad = A && ['pending', 'failed', 'stale', 'removed'].indexOf(A.state) >= 0 && c.via !== 'ssh' && c.via !== 'off';
      if (A && (L.action === 'agent' || agentBad)) {
        var why = L.note ? tx('read_ssh', 'Read over SSH instead, because:') + ' ' + L.note : (A.why || L.error);
        nodes.push(el('div', { cls: 'wsm-msg fw-alert fw-alert-warning mt-3' }, [el('i', { cls: 'bi bi-plug' }), el('div', { cls: 'flex-grow-1' }, [
          el('div', { text: why }), el('div', { cls: 'wsm-small mt-2 mb-1', text: tx('fix', 'Fix it here:') }), agentPanel(A, { compact: true })])]));
      }
      if (probs.length) nodes.push(card('Problems', 'bi-exclamation-triangle', [el('ul', { cls: 'mb-0' }, probs.map(function (p) { return el('li', {}, [badge(p.severity, p.severity === 'warning' ? 'wsm-warn' : 'wsm-bad'), ' ', p.text]); }))], 'mt-3'));
      else if (L.ok) nodes.push(el('div', { cls: 'wsm-msg fw-alert fw-alert-success mt-3' }, [el('i', { cls: 'bi bi-check-circle' }), el('div', { text: 'No problem against this server\'s thresholds.' })]));
      if (d) {
        var m = d.memory, used = m.total_bytes - m.available_bytes;
        nodes.push(el('div', { cls: 'wsm-grid mt-3' }, [
          card('CPU and load', 'bi-cpu', [kv([['CPU busy', bar(d.cpu_pct, 80, 95)], ['CPUs', d.cpus], ['Load 1 / 5 / 15 min', d.load1.toFixed(2) + ' / ' + d.load5.toFixed(2) + ' / ' + d.load15.toFixed(2)], ['Load per CPU (5 min)', d.container ? 'not judged: in a container (' + d.container + ') the load is usually the host\'s' : (d.load5 / d.cpus).toFixed(2) + ' (warning at ' + c.load_warn + ')']])]),
          card('Memory', 'bi-memory', [kv([['Used', bar(pct(used, m.total_bytes), 100 - c.mem_warn, 100 - c.mem_crit)], ['Total', size(m.total_bytes)], ['Available', size(m.available_bytes)],
            ['Swap', m.swap_total_bytes ? size(m.swap_used_bytes || 0) + ' of ' + size(m.swap_total_bytes) : 'none']])]),
          card('System', 'bi-hdd-network', [kv([['Host name', d.hostname], ['Kernel', d.kernel], ['Up for', dur(d.uptime_s)], ['Processes', d.processes.counts.total + ' (' + d.processes.counts.running + ' running, ' + d.processes.counts.zombie + ' zombie)'],
            ['Services', d.systemd ? d.services_active + ' active of ' + d.services_total + ', ' + d.services.length + ' failed' : 'no systemd on this host']])])]));
        nodes.push(card('File systems', 'bi-device-hdd', [table(['Mount', 'Type', 'Size', 'Used', 'Use', 'Inodes'], d.filesystems.map(function (f) {
          return [el('span', { cls: 'wsm-mono', text: f.mount }), f.fstype, size(f.size_bytes), size(f.used_bytes), bar(pct(f.used_bytes, f.size_bytes), c.disk_warn, c.disk_crit), f.inodes_total ? pct(f.inodes_used || 0, f.inodes_total).toFixed(0) + ' %' : '—'];
        }), { empty: 'No file system reported.' })], 'mt-3'));
        if (d.systemd) nodes.push(card('Failed services', 'bi-gear-wide-connected', [table(['Service', 'State', 'Alerts'], d.services.map(function (u) {
          var ign = (c.ignore_units || '').split('\n').some(function (pat) { pat = pat.trim(); return pat && globRe(pat).test(u.unit); });
          return [el('span', { cls: 'wsm-mono', text: u.unit }), badge(u.active + ' (' + u.sub + ')', 'wsm-bad'), ign ? badge('ignored', 'wsm-muted') : badge('alerts', 'wsm-warn')];
        }), { empty: 'No failed service.' }), el('div', { cls: 'wsm-small text-muted mt-1' }, ['Start, stop or read their logs in ', el('a', { href: CFG.base + 'services', text: 'Services' }), ' (with a credential that may do it).'])], 'mt-3'));
        nodes.push(card('Top processes (by CPU and by memory)', 'bi-list-task', [table(['PID', 'User', 'Name', 'State', 'CPU', 'Memory'], d.processes.top.map(function (p) {
          return [p.pid, p.user, el('span', { cls: 'wsm-mono', text: p.name }), p.state, p.cpu_pct.toFixed(1) + ' %', size(p.rss_bytes)];
        })), d.proc_restricted ? el('div', { cls: 'wsm-small text-muted mt-1', text: '/proc is mounted with hidepid on this server: the reading account sees only its own processes.' }) : null], 'mt-3'));
      }
      var canvas = el('canvas', { height: 90 }), err = el('div', { cls: 'wsm-small text-danger' });
      var rsel = select([['6h', 'Last 6 hours'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days']], rng);
      rsel.addEventListener('change', function () { rng = rsel.value; series(canvas, err); });
      nodes.push(card('History', 'bi-graph-up', [el('div', { cls: 'wsm-toolbar' }, [rsel]), err, canvas], 'mt-3'));
      if (H.can_configure) nodes.push(settingsCard());
      setPage(nodes);
      series(canvas, err);
    }
    function series(canvas, err) {
      err.textContent = '';
      fetch(H.urls.series + '?range=' + encodeURIComponent(rng), { credentials: 'same-origin', headers: { 'Accept': 'application/json', 'X-ADOM': 'linux' } }).then(function (r) { return r.json(); }).then(function (s) {
        var names = Object.keys(s.errors || {});
        if (names.length) err.textContent = 'ERROR: the metrics store did not answer for ' + names.join(', ') + ': ' + s.errors[names[0]];
        if (typeof Chart === 'undefined') { err.textContent = 'Charts are not available on this page.'; return; }
        var accent = getComputedStyle(document.documentElement).getPropertyValue('--fw-accent').trim() || '#0A3F9F';
        var defs = [['cpu', 'CPU busy %', accent, 'y'], ['memory', 'Memory used %', '#4C2A85', 'y'], ['disk', 'Fullest disk %', '#15692A', 'y'], ['load', 'Load (1 min)', '#3D4550', 'y2']];
        var ds = defs.map(function (x) { return { label: x[1], data: ((s.series || {})[x[0]] || []).map(function (p) { return { x: p[0] * 1000, y: p[1] }; }), borderColor: x[2], backgroundColor: x[2], yAxisID: x[3], pointRadius: 0, borderWidth: 1.5, tension: 0.2 }; });
        if (!names.length && ds.every(function (x) { return !x.data.length; })) err.textContent = 'No reading stored for this range yet.';
        if (chart) chart.destroy();
        chart = new Chart(canvas, { type: 'line', data: { datasets: ds }, options: { animation: false, parsing: false, interaction: { mode: 'index', intersect: false },
          scales: { x: { type: 'linear', ticks: { callback: function (v) { return new Date(v).toISOString().slice(rng === '7d' ? 5 : 11, 16).replace('T', ' '); }, maxTicksLimit: 8 }, grid: { color: '#E3E8F0' } },
            y: { min: 0, max: 100, title: { display: true, text: '%' }, grid: { color: '#E3E8F0' } }, y2: { position: 'right', min: 0, title: { display: true, text: 'load' }, grid: { display: false } } } } });
      }).catch(function (e) { err.textContent = 'ERROR: history unavailable: ' + e.message; });
    }
    function readNow() {
      flash('ok', 'Reading ' + CFG.name + '…');
      post(H.urls.collect, {}).then(function (d) {
        if (d.health) H = CFG.health = d.health;
        if (!d.ok) flash('err', 'The reading failed: ' + (d.error || ('HTTP ' + d._status)));
        else flash('ok', 'Read.');
        draw();
      }).catch(fail);
    }
    function settingsCard() {
      var c = H.conf, f = {};
      var keys = ['interval_min', 'disk_warn', 'disk_crit', 'inode_warn', 'mem_warn', 'mem_crit', 'swap_warn', 'load_warn'];
      f.via = select([['auto', 'Automatic: the agent when installed, otherwise a shared SSH credential'], ['agent', 'The satom-webctl agent only'], ['ssh', 'SSH with a credential I pick (nothing installed)'], ['off', 'Do not read this server']], c.via);
      f.cred = select(H.eligible.length ? H.eligible.map(function (e) { return [e.id, e.name + ' (' + e.ssh_user + ')']; }) : [['', 'No eligible credential: mark one Shared and Keep the secret']], c.credential_id || '');
      var credRow = field('SSH credential', f.cred, 'Only shared credentials that keep their secret can read unattended. The reading never uses sudo.');
      function toggle() { credRow.style.display = f.via.value === 'ssh' ? '' : 'none'; }
      f.via.addEventListener('change', toggle);
      keys.forEach(function (k) { f[k] = input({ type: 'number', value: c[k], step: k === 'load_warn' ? '0.1' : '1', style: 'max-width:110px' }); });
      f.ignore = el('textarea', { cls: 'form-control form-control-sm wsm-mono', rows: 3, placeholder: 'one per line, * and ? allowed, e.g. apt-daily*.service' }); f.ignore.value = c.ignore_units || '';
      var agentNote = H.agent && H.agent.usable ? 'The agent must be satom-webctl 1.2.0 or newer to read health: reinstall it if it is older.' :
        'No working agent: health is read over SSH. To use the agent instead, install it below (or on the Overview).';
      setTimeout(toggle);
      return card('Settings', 'bi-sliders', [
        field('How SATOM reads this server', f.via, agentNote), H.agent ? el('div', { cls: 'wsm-rule mb-2' }, [agentPanel(H.agent)]) : null, credRow,
        el('div', { cls: 'd-flex flex-wrap gap-3' }, [field('Every (minutes)', f.interval_min), field('Disk warning %', f.disk_warn), field('Disk critical %', f.disk_crit), field('Inodes warning %', f.inode_warn),
          field('Free memory warning %', f.mem_warn), field('Free memory critical %', f.mem_crit), field('Swap warning %', f.swap_warn), field('Load per CPU warning', f.load_warn)]),
        field('Failed services that never alert', f.ignore),
        btn('Save', 'bi-check-lg', 'btn-fw-primary', function () {
          var body = { via: f.via.value, credential_id: f.cred.value, ignore_units: f.ignore.value };
          keys.forEach(function (k) { body[k] = f[k].value; });
          post(H.urls.settings, body).then(function (d) { if (!d.ok) return flash('err', d.error || ('HTTP ' + d._status)); H = CFG.health = d.health; flash('ok', 'Saved.'); draw(); }).catch(fail);
        })], 'mt-3');
    }
    draw();
  }

  // ======================================================================
  //  MAINTENANCE -- out of the FortiWeb / FortiADC pools, work, back in
  //  (services/server_maint.py). Every run is a job; its steps show here.
  // ======================================================================
  function pageMaintenance() {
    var M = CFG.maint;
    function refresh() { return fetch(M.urls.state, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) { return r.json(); }).then(function (d) { if (d.ok) M = CFG.maint = d.maint; draw(); }); }
    var follow = followJob;
    function draw() {
      var nodes = [], P = M.pending || {};
      if ((P.members || []).length) nodes.push(el('div', { cls: 'wsm-msg fw-alert fw-alert-warning' }, [el('i', { cls: 'bi bi-cone-striped' }), el('div', {}, [
        el('strong', { text: P.members.length + ' pool member(s) of this server are OUT of service' }), ' since ' + P.at.replace('T', ' ') + ' UTC (by ' + P.by + '): ',
        P.members.map(function (m) { return m.pool + '/' + m.member + ' (was ' + m.before + ')'; }).join(', '), ' ',
        M.can_apply ? btn('Return to service', 'bi-box-arrow-in-right', 'btn-fw-primary', back) : null])]));
      var linkRows = (M.links || []).map(function (l) { return [l.appliance, l.kind, l.pool, l.member, l.address + (l.port ? ':' + l.port : '')]; });
      var findBox = el('div', { cls: 'mt-2' });
      nodes.push(card('Pool members of this server', 'bi-diagram-3', [
        el('p', { cls: 'wsm-small text-muted', text: 'Members of FortiWeb server pools and FortiADC real-server pools whose address is this server\'s. Only these are drained by a maintenance run.' }),
        table(['Device', 'Product', 'Pool', 'Member', 'Address'], linkRows, { empty: 'No member linked yet.' }),
        M.can_link ? el('div', { cls: 'wsm-toolbar mt-2' }, [btn('Find pool members', 'bi-search', null, function () { discover(findBox); }, 'Ask every FortiWeb and FortiADC you reach (a read, as a job)')]) : null,
        findBox], 'mt-3'));
      if ((M.found.rows || []).length || (M.found.errors || []).length) findBox.append(foundCard());
      if (M.can_apply && (M.links || []).length && !(P.members || []).length) nodes.push(runCard());
      else if (!M.can_apply) nodes.push(el('div', { cls: 'wsm-msg fw-alert fw-alert-warning mt-3' }, [el('i', { cls: 'bi bi-lock' }), el('div', { text: 'Running a maintenance changes pool members on the devices: it needs the Apply network permission.' })]));
      nodes.push(el('div', { id: 'wsm-maint-job', cls: 'mt-3' }));
      setPage(nodes);
    }
    function foundCard() {
      var linked = {}; (M.links || []).forEach(function (l) { linked[l.appliance_id + '|' + l.pool + '|' + l.member] = 1; });
      var boxes = [];
      var rows = M.found.rows.map(function (f) {
        var k = f.appliance_id + '|' + f.pool + '|' + f.member, cb = el('input', { type: 'checkbox', cls: 'form-check-input' }); cb.checked = !!linked[k] || !(M.links || []).length; cb.dataset.key = k; boxes.push(cb);
        return [cb, f.appliance, f.kind, f.pool, f.member, f.address + (f.port ? ':' + f.port : ''), f.status];
      });
      return card('Found ' + (M.found.at ? 'at ' + M.found.at.replace('T', ' ') + ' UTC' : ''), 'bi-search', [
        el('div', { cls: 'wsm-small text-muted mb-1', text: 'This server is ' + ((M.found.addresses || []).join(', ') || 'an address that did not resolve') + '. Tick the members that are this server.' }),
        table(['', 'Device', 'Product', 'Pool', 'Member', 'Address', 'Status now'], rows, { empty: 'No pool member has this server\'s address.' }),
        (M.found.errors || []).length ? el('div', { cls: 'wsm-msg fw-alert fw-alert-danger mt-2' }, [el('i', { cls: 'bi bi-x-octagon' }), el('div', { text: 'ERROR — not read: ' + M.found.errors.join('; ') })]) : null,
        rows.length ? btn('Keep the ticked members', 'bi-check-lg', 'btn-fw-primary mt-2', function () {
          post(M.urls.links, { keys: boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.dataset.key; }) }).then(function (d) { if (!d.ok) return flash('err', d.error); M = CFG.maint = d.maint; flash('ok', 'Saved.'); draw(); }).catch(fail);
        }) : null], 'mt-2');
    }
    function discover(box) {
      post(M.urls.discover, {}).then(function (d) {
        if (!d.ok) return flash('err', d.error || ('HTTP ' + d._status));
        follow(d.job_id, box, function () { refresh(); });
      }).catch(fail);
    }
    function back() {
      confirmBox({ text: 'Put every drained member back to the status it had before the maintenance?' }).then(function (ok) {
        if (!ok) return;
        post(M.urls['return'], {}).then(function (d) { if (!d.ok) return flash('err', d.error); follow(d.job_id, $('#wsm-maint-job'), function () { refresh(); }); }).catch(fail);
      });
    }
    function runCard() {
      var f = {};
      f.action = select([['restart', 'Restart a service'], ['reload', 'Reload a service'], ['script', 'Run a script of the library'], ['hold', 'Only drain: I work, then Return to service']], 'restart');
      f.unit = input({ placeholder: 'nginx.service', value: 'nginx.service' });
      f.script = select((M.scripts || []).length ? M.scripts.map(function (s) { return [s.id, s.name]; }) : [['', 'No script in the library']], '');
      f.drain = select([['', 'Default: maintain (new connections stop, health checks pause)'], ['disable', 'disable']], '');
      f.wait = input({ type: 'number', value: 30, min: 0, max: 900, style: 'max-width:110px' });
      f.path = input({ value: '/', style: 'max-width:200px' });
      f.fail = select([['keep', 'Keep the members drained (safer)'], ['return', 'Return them anyway']], 'keep');
      f.last = check('Allow draining the last member in service of a pool (stops that service)', false);
      f.dry = check('Dry run: show what would change, change nothing', false);
      var unitRow = field('Service', f.unit), scriptRow = field('Script', f.script);
      function toggle() { unitRow.style.display = /restart|reload/.test(f.action.value) ? '' : 'none'; scriptRow.style.display = f.action.value === 'script' ? '' : 'none'; }
      f.action.addEventListener('change', toggle); setTimeout(toggle);
      return card('Run a maintenance', 'bi-cone-striped', [
        el('p', { cls: 'wsm-small text-muted', text: '1 pre-check · 2 the members\' status is kept · 3 drain (re-read from the device) · 4 wait · 5 the work, as the credential and run-as above · 6 health, service and HTTP check, then each member back to its ORIGINAL status (re-read).' }),
        field('What to do on the server', f.action), unitRow, scriptRow,
        el('div', { cls: 'd-flex flex-wrap gap-3' }, [field('Drain to', f.drain), field('Wait after draining (s)', f.wait), field('Check path', f.path), field('If the work or the check fails', f.fail)]),
        f.last, f.dry,
        btn('Run', 'bi-play-fill', 'btn-fw-primary mt-2', function () {
          var extra = { action: f.action.value, unit: f.unit.value, script_id: f.script.value, drain_status: f.drain.value, drain_wait: f.wait.value, path: f.path.value, on_failure: f.fail.value, allow_last: f.last.input.checked, dry_run: f.dry.input.checked };
          var txt = extra.dry_run ? 'Dry run of the maintenance (nothing changes)?' : 'Take ' + M.links.length + ' pool member(s) out of service on the devices, ' + (extra.action === 'hold' ? 'and leave them out until Return to service' : extra.action + ' on the server, then put them back') + '?';
          confirmBox({ text: txt, danger: !extra.dry_run }).then(function (ok) {
            if (!ok) return;
            call(M.urls.run, 'maintenance', {}, { extra: extra }).then(function (d) { follow(d.job_id, $('#wsm-maint-job'), function () { refresh(); }); }).catch(fail);
          });
        })], 'mt-3');
    }
    draw();
  }

  // ---------- boot -------------------------------------------------------------
  fillCreds();
  var PAGES = { home: pageHome, health: pageHealth, maintenance: pageMaintenance, files: pageFiles, sites: pageSites, certs: pageCerts, security: pageSecurity, htaccess: pageHtaccess, scripts: pageScripts, cron: pageCron, packages: pagePackages, services: pageServices, containers: pageContainers, logs: pageLogs, users: pageUsers, ssh: pageSsh };
  if (PAGE === 'health') pageHealth();
  else if (PAGES[PAGE]) {
    if (PAGE !== 'home' && !currentCred()) setPage([el('div', { cls: 'wsm-msg fw-alert fw-alert-warning' }, [el('div', {}, ['No credential to sign in with. ', el('a', { href: CFG.base, text: 'Add your SSH account on the Overview' }), '.'])])]);
    else if (PAGE !== 'home' && !CFG.trusted) setPage([el('div', { cls: 'wsm-msg fw-alert fw-alert-danger' }, [el('div', {}, ['SATOM has not trusted this server\'s host key yet. ', el('a', { href: CFG.base, text: 'Trust it on the Overview' }), '.'])])]);
    else PAGES[PAGE]();
  }
})();
