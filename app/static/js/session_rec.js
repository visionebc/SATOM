/* session_rec.js — the browser half of Settings › System › Session analysis.
 *
 * Loaded in <head> ONLY while an administrator records this user
 * (base.html, services/session_rec.py), so a head script that runs once and
 * survives Turbo visits. Two modes, from the script tag's data attributes:
 *
 *  - timeline: pages (turbo:load), clicks, form submits, changed fields,
 *    script errors and requests that never reached the server;
 *  - replay:   rrweb records the page itself for playback in the console.
 *
 * Secrets never leave the browser: a password field, or a field whose name
 * says secret, is masked by rrweb and its value is not put in the timeline.
 * Batches go to the ingest route every few seconds; a 410 answer means the
 * recording ended, and everything stops.
 */
(function () {
  'use strict';
  if (window.__satomSessionRec) { return; }
  var tag = document.currentScript;
  if (!tag) { return; }
  var cfg = tag.dataset;
  var REC = cfg.rec, URL_ = cfg.ingest;
  var WANT_TIMELINE = cfg.timeline === '1', WANT_REPLAY = cfg.replay === '1';
  var SECRET = /pass|pwd|secret|token|key|psk|community|cookie|session|csrf|otp|totp|auth|private|credential|cert|pin\b/i;
  var state = { events: [], replay: [], stopped: false, timer: null, stopRrweb: null };
  window.__satomSessionRec = state;

  function csrf() {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.getAttribute('content') : '';
  }
  function now() { return Date.now(); }
  function label(el) {
    var t = (el.getAttribute('aria-label') || el.getAttribute('title') || el.innerText ||
             el.value || el.getAttribute('name') || el.id || '').trim().replace(/\s+/g, ' ');
    return t.slice(0, 80);
  }
  function isSecretField(el) {
    return !!el && ((el.type || '').toLowerCase() === 'password' ||
                    SECRET.test(el.name || '') || SECRET.test(el.id || '') ||
                    el.hasAttribute('data-private'));
  }
  function push(k, s, d) {
    if (state.stopped || !WANT_TIMELINE) { return; }
    state.events.push({ t: now(), k: k, s: String(s || '').slice(0, 500), d: d || {} });
    if (state.events.length > 200) { flush(); }
  }

  function send(body, final) {
    var json = JSON.stringify(body);
    // keepalive (the only way a request outlives the page) is capped at 64 KB.
    var opts = { method: 'POST', credentials: 'same-origin',
                 headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf() },
                 body: json, keepalive: !!final && json.length < 60000 };
    try {
      window.__satomFetch(URL_, opts).then(function (r) {
        if (r.status === 410) { stopAll(); }
      }, function () { /* offline: the next batch tries again */ });
    } catch (e) { /* never break the page */ }
  }

  function flush(final) {
    if (state.stopped || (!state.events.length && !state.replay.length)) { return; }
    if (final) {
      // Leaving the page (a full reload after a click, a form post): the
      // timeline goes on its own so it fits keepalive. Measured 2026-12-06:
      // sent together with the replay's last mutations it passed 64 KB, went
      // without keepalive, and the browser dropped the click that caused it.
      if (state.events.length) { send({ rec: REC, events: state.events.splice(0) }, true); }
      if (state.replay.length) { send({ rec: REC, replay: state.replay.splice(0) }, true); }
      return;
    }
    send({ rec: REC, events: state.events.splice(0), replay: state.replay.splice(0) }, false);
  }

  function stopAll() {
    state.stopped = true;
    if (state.timer) { clearInterval(state.timer); }
    if (state.stopRrweb) { try { state.stopRrweb(); } catch (e) { /* ignore */ } }
  }

  // The page's own fetch, kept before anything wraps it.
  window.__satomFetch = window.__satomFetch || window.fetch.bind(window);

  if (WANT_TIMELINE) {
    document.addEventListener('turbo:load', function () {
      push('page', location.pathname + location.search, { title: document.title.slice(0, 120) });
    });
    if (document.readyState !== 'loading') {
      push('page', location.pathname + location.search, { title: document.title.slice(0, 120) });
    }
    document.addEventListener('click', function (ev) {
      var el = ev.target && ev.target.closest &&
        ev.target.closest('button, a, summary, label, [role="button"], [role="tab"], [data-bs-toggle], input[type="checkbox"], input[type="radio"], input[type="submit"]');
      if (!el) { return; }
      var d = { tag: el.tagName.toLowerCase() };
      if (el.id) { d.id = el.id.slice(0, 80); }
      if (el.getAttribute('href')) { d.href = el.getAttribute('href').slice(0, 200); }
      push('click', label(el) || d.tag, d);
    }, true);
    document.addEventListener('submit', function (ev) {
      var f = ev.target, names = [];
      try { for (var i = 0; i < f.elements.length && names.length < 40; i++) {
        if (f.elements[i].name && f.elements[i].name !== 'csrf_token') { names.push(f.elements[i].name); } } } catch (e) { /* ignore */ }
      push('submit', (f.getAttribute('method') || 'get').toUpperCase() + ' ' + (f.getAttribute('action') || location.pathname),
           { fields: names.join(', ').slice(0, 500) });
    }, true);
    document.addEventListener('change', function (ev) {
      var el = ev.target;
      if (!el || !el.name || el.name === 'csrf_token') { return; }
      var d = { name: el.name.slice(0, 80), tag: el.tagName.toLowerCase() };
      if (isSecretField(el)) { d.value = '[secret]'; }
      else if (el.type === 'checkbox' || el.type === 'radio') { d.value = el.checked ? 'on' : 'off'; }
      else { d.value = String(el.value || '').slice(0, 200); }
      push('change', el.name, d);
    }, true);
    window.addEventListener('error', function (ev) {
      push('js_error', ev.message || 'Script error',
           { source: (ev.filename || '').slice(0, 200), line: ev.lineno || 0, col: ev.colno || 0,
             stack: ev.error && ev.error.stack ? String(ev.error.stack).slice(0, 2000) : '' });
    });
    window.addEventListener('unhandledrejection', function (ev) {
      var r = ev.reason;
      push('js_error', 'Unhandled promise rejection: ' + (r && r.message ? r.message : String(r)),
           { stack: r && r.stack ? String(r.stack).slice(0, 2000) : '' });
    });
    // A request the server never saw (network down, blocked) exists only here.
    var orig = window.fetch;
    window.fetch = function (input, init) {
      var url = typeof input === 'string' ? input : (input && input.url) || '';
      var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      return orig.apply(this, arguments).catch(function (err) {
        if (url.indexOf(URL_) === -1) {
          push('fetch_error', method + ' ' + url.slice(0, 200) + ' — ' + (err && err.message ? err.message : 'network error'), {});
        }
        throw err;
      });
    };
  }

  function startReplay() {
    if (!WANT_REPLAY || !window.rrweb || !window.rrweb.record) { return; }
    state.stopRrweb = window.rrweb.record({
      emit: function (e) {
        if (state.stopped) { return; }
        state.replay.push(e);
        // A full snapshot is large: send it on its own, right away.
        if (e.type === 2 || state.replay.length > 400) { flush(); }
      },
      maskInputOptions: { password: true },
      maskInputFn: function (text, el) { return isSecretField(el) ? '*'.repeat(Math.min((text || '').length, 12)) : text; },
      maskTextSelector: '[data-private]',
      blockSelector: '[data-rec-block]',
      inlineStylesheet: true,
      sampling: { mousemove: 100, scroll: 150, input: 'last' },
      checkoutEveryNms: 5 * 60 * 1000
    });
  }

  if (WANT_REPLAY) {
    if (window.rrweb) { startReplay(); }
    else {
      var s = document.createElement('script');
      s.src = cfg.rrweb;
      s.nonce = tag.nonce || '';
      s.onload = startReplay;
      document.head.appendChild(s);
    }
  }

  state.timer = setInterval(flush, 4000);
  window.addEventListener('pagehide', function () { flush(true); });
})();
