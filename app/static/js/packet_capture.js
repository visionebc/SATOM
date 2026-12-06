/* Monitoring › Packet capture (2026-12-06). One script for both pages:
   the start form (index) and the reader (view, #pc-config). No inline
   handlers (CSP); every node is built with createElement. */
(function () {
  'use strict';
  function csrf() {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.content : '';
  }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }

  // ---- index: start a capture -------------------------------------------
  var form = document.getElementById('pc-form');
  if (form && form.dataset.start) {
    var url = document.getElementById('pc-url');
    var connect = document.getElementById('pc-connect');
    var filter = document.getElementById('pc-filter');
    // A probe needs its own traffic in the capture: propose the filter for it.
    function proposeFilter() {
      if (filter.value.trim() || !url.value.trim()) return;
      var host = connect.value.trim(), port = '443';
      try { var u = new URL(url.value.trim()); host = host || u.hostname; port = u.port || '443'; } catch (e) { return; }
      if (host) filter.value = 'host ' + host + ' and port ' + port;
    }
    url.addEventListener('change', proposeFilter);
    connect.addEventListener('change', proposeFilter);
    // Examples fill their field; the method sets the packet limit.
    form.querySelectorAll('[data-fill]').forEach(function (b) {
      b.addEventListener('click', function () {
        var t = document.getElementById(b.dataset.fill);
        t.value = b.dataset.value; t.focus();
      });
    });
    var count = document.getElementById('pc-count');
    var iface = document.getElementById('pc-iface');
    function onMethod() {
      var m = form.querySelector('input[name=method]:checked').value;
      count.max = m === 'device' ? form.dataset.maxDevice : form.dataset.maxSniffer;
      if (+count.value > +count.max) count.value = count.max;
      if (m === 'device' && iface.value.trim() === 'any') iface.value = 'port1';
    }
    form.querySelectorAll('input[name=method]').forEach(function (r) { r.addEventListener('change', onMethod); });
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      proposeFilter();
      var err = document.getElementById('pc-error');
      err.textContent = '';
      var btn = form.querySelector('button[type=submit]');
      btn.disabled = true;
      fetch(form.dataset.start, {
        method: 'POST', body: new FormData(form), credentials: 'same-origin',
        headers: { 'X-CSRFToken': csrf(), 'X-Requested-With': 'XMLHttpRequest' }
      }).then(function (r) { return r.json().then(function (j) { return [r.ok, j]; }); })
        .then(function (res) {
          btn.disabled = false;
          if (!res[0] || !res[1].job_id) { err.textContent = res[1].error || form.dataset.failed; return; }
          var name = form.querySelector('#pc-dev option:checked').textContent;
          if (window.JobsUI && window.JobsUI.trackJob) {
            window.JobsUI.trackJob(res[1].job_id, form.dataset.title + ' — ' + name, function () { location.reload(); });
          } else {
            location.reload();
          }
        }).catch(function (e) { btn.disabled = false; err.textContent = String(e); });
    });
  }
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (ev) { if (!confirm(f.dataset.confirm)) ev.preventDefault(); });
  });

  // ---- view: read a capture ---------------------------------------------
  var cfgNode = document.getElementById('pc-config');
  if (!cfgNode) return;
  var cfg = JSON.parse(cfgNode.textContent);
  var T = cfg.t;
  var rowsBody = document.getElementById('pc-rows');
  var status = document.getElementById('pc-status');
  var dfilter = document.getElementById('pc-dfilter');
  var keySel = document.getElementById('pc-key');
  var detail = document.getElementById('pc-detail');
  var followBox = document.getElementById('pc-follow');
  var followBar = document.getElementById('pc-follow-bar');
  var hint = document.getElementById('pc-side-hint');
  var current = { stream: null, proto: 'tcp' };

  function q(path, params) {
    var p = new URLSearchParams(params || {});
    if (keySel && keySel.value) p.set('key', keySel.value);
    return fetch(cfg.base + path + '?' + p.toString(), { credentials: 'same-origin' })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || r.status); return j; }); });
  }
  function addrFilter(v) {
    if (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(v)) return 'eth.addr == ' + v;
    return (v.indexOf(':') >= 0 ? 'ipv6.addr == ' : 'ip.addr == ') + v;
  }
  function addFilter(f) {
    var cur = dfilter.value.trim();
    dfilter.value = cur ? '(' + cur + ') && ' + f : f;
    load();
  }
  function cell(tr, text, cls) { var td = el('td', cls || '', text); tr.appendChild(td); return td; }
  function addrCell(tr, v) {
    var td = el('td');
    if (v) {
      var b = el('button', 'pc-addr', v); b.type = 'button';
      b.addEventListener('click', function (ev) { ev.stopPropagation(); addFilter(addrFilter(v)); });
      td.appendChild(b);
    }
    tr.appendChild(td);
  }
  function renderTls(tls) {
    var box = document.getElementById('pc-tls');
    box.textContent = '';
    if (!tls.length) { box.textContent = T.tlsNone; return; }
    box.appendChild(el('span', '', T.tlsHead + ' '));
    tls.forEach(function (s) {
      var b = el('span', 'fw-badge me-1 ' + (s.rsa ? 'fw-badge-success' : 'fw-badge-warning'),
        '#' + s.stream + ' ' + s.suite + (s.tls13 ? ' TLS1.3' : ''));
      b.title = s.rsa ? T.rsa : T.pfs;
      box.appendChild(b);
    });
  }
  function load() {
    status.textContent = T.loading;
    dfilter.classList.remove('is-bad');
    return q('/packets', { f: dfilter.value.trim() }).then(function (j) {
      rowsBody.textContent = '';
      j.rows.forEach(function (r) {
        var tr = el('tr');
        tr.dataset.no = r.no;
        cell(tr, r.no); cell(tr, r.time);
        addrCell(tr, r.src); addrCell(tr, r.dst);
        cell(tr, r.proto); cell(tr, r.len); cell(tr, r.info, 'pc-info');
        var td = el('td');
        if (r.stream !== '') {
          var fb = el('button', 'btn btn-sm btn-outline-secondary py-0 text-nowrap', T.follow);
          fb.type = 'button';
          fb.addEventListener('click', function (ev) { ev.stopPropagation(); follow(r.stream, current.proto); });
          td.appendChild(fb);
        }
        tr.appendChild(td);
        tr.addEventListener('click', function () { showDetail(tr, r.no); });
        rowsBody.appendChild(tr);
      });
      status.textContent = T.shown.replace('{n}', j.rows.length);
      renderTls(j.tls);
    }).catch(function (e) {
      dfilter.classList.add('is-bad');
      status.textContent = e.message;
    });
  }
  function showDetail(tr, no) {
    rowsBody.querySelectorAll('tr.is-selected').forEach(function (x) { x.classList.remove('is-selected'); });
    tr.classList.add('is-selected');
    hint.hidden = true; followBar.hidden = true; followBox.textContent = '';
    detail.hidden = false; detail.textContent = T.loading;
    q('/frame/' + no).then(function (j) { detail.textContent = j.text; })
      .catch(function (e) { detail.textContent = e.message; });
  }
  function follow(stream, proto) {
    current.stream = stream; current.proto = proto;
    hint.hidden = true; detail.hidden = true; followBar.hidden = false;
    document.getElementById('pc-follow-title').textContent = T.stream.replace('{n}', stream);
    followBar.querySelectorAll('[data-proto]').forEach(function (b) {
      b.classList.toggle('active', b.dataset.proto === proto);
    });
    followBox.textContent = T.loading;
    q('/follow', { stream: stream, proto: proto }).then(function (j) {
      followBox.textContent = '';
      if (j.nodes.length === 2) {
        var lg = el('div', 'pc-legend small mb-2');
        lg.appendChild(el('span', 'side-0', '■ ' + T.client + ' ' + j.nodes[0]));
        lg.appendChild(document.createTextNode('  '));
        lg.appendChild(el('span', 'side-1', '■ ' + T.server + ' ' + j.nodes[1]));
        followBox.appendChild(lg);
      }
      if (!j.chunks.length) { followBox.appendChild(el('div', 'text-muted', T.empty)); return; }
      j.chunks.forEach(function (c) { followBox.appendChild(el('pre', 'pc-chunk side-' + c.side, c.text)); });
    }).catch(function (e) { followBox.textContent = e.message; });
  }

  document.getElementById('pc-filter-form').addEventListener('submit', function (ev) { ev.preventDefault(); load(); });
  document.getElementById('pc-clear').addEventListener('click', function () { dfilter.value = ''; load(); });
  document.querySelectorAll('button[data-filter]').forEach(function (b) {
    b.addEventListener('click', function () { dfilter.value = b.dataset.filter; load(); dfilter.focus(); });
  });
  followBar.querySelectorAll('[data-proto]').forEach(function (b) {
    b.addEventListener('click', function () { if (current.stream !== null) follow(current.stream, b.dataset.proto); });
  });
  document.getElementById('pc-only-stream').addEventListener('click', function () {
    if (current.stream !== null) { dfilter.value = 'tcp.stream eq ' + current.stream; load(); }
  });
  if (keySel) keySel.addEventListener('change', function () {
    load();
    if (current.stream !== null && !followBar.hidden) follow(current.stream, current.proto);
  });
  load();
})();
