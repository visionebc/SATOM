/* error_report.js — a script error on a page gets an Error ID, like a server
 * failure (Settings › System › Errors, services/error_events.py).
 *
 * Before this, a broken button left nothing anywhere: the error lived in the
 * user's browser console and the report could only say "it does nothing".
 * Now the error, its file, line and stack go to SATOM's own server (never
 * anywhere else), and the user sees the reference to quote.
 *
 * Head script: runs once and persists across Turbo visits. Limits: five
 * reports per page load, each distinct message once; errors from browser
 * extensions and opaque cross-origin "Script error." are ignored.
 */
(function () {
  'use strict';
  if (window.__satomErrorReport) { return; }
  window.__satomErrorReport = true;
  var tag = document.currentScript;
  if (!tag) { return; }
  var URL_ = tag.dataset.url, MSG = tag.dataset.msg || 'Script error. Reference:';
  var sent = {}, count = 0;

  function report(message, source, line, col, stack) {
    message = String(message || '').slice(0, 2000);
    if (!message || message === 'Script error.' || /ResizeObserver loop/.test(message)) { return; }
    if (/^(chrome|moz|safari)(-web)?-extension:/.test(source || '') ||
        /(chrome|moz)-extension:\/\//.test(stack || '')) { return; }
    var key = message + '|' + (source || '') + '|' + (line || 0);
    if (sent[key] || count >= 5) { return; }
    sent[key] = true; count += 1;
    var meta = document.querySelector('meta[name="csrf-token"]');
    var f = window.__satomFetch || window.fetch;
    f.call(window, URL_, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': meta ? meta.content : '' },
      body: JSON.stringify({ message: message, source: source || '', line: line || 0, col: col || 0,
                             stack: String(stack || '').slice(0, 16000),
                             page: location.pathname + location.search })
    }).then(function (r) { return r.json(); }).then(function (j) {
      if (j && j.error_id && window.FW && window.FW.toast) {
        window.FW.toast(MSG + ' ' + j.error_id, 'warning');
      }
    }).catch(function () { /* reporting must never throw */ });
  }

  window.addEventListener('error', function (ev) {
    if (!ev || !ev.message) { return; }  // a failed <img>/<script> load, not a script error
    report(ev.message, ev.filename, ev.lineno, ev.colno, ev.error && ev.error.stack);
  });
  window.addEventListener('unhandledrejection', function (ev) {
    var r = ev && ev.reason;
    if (!r || r.name === 'AbortError') { return; }
    report('Unhandled promise rejection: ' + (r.message || String(r)), '', 0, 0, r.stack);
  });
})();
