/* How a Scout provider / agent signs in -- the form half of
   app/services/ai_signin.py, shared by Settings > AI > Providers (prefix
   "ai-p") and Agents ("sa-a"). Fields: templates/settings/_ai_signin_fields.html.
   Elements tagged data-auth="<modes>" data-auth-of="<prefix>" are shown only
   for those authentications; sign-in modes need an OpenAI-compatible kind. */
(function () {
  'use strict';
  var TOKEN_MODES = ['session', 'oauth2'];
  var LABEL = {
    api_key: 'API key', session: 'Sign-in (user)', oauth2: 'OAuth 2.0 client',
    connection: 'Plugin Studio connection'
  };

  function $(id) { return document.getElementById(id); }
  function scope(p) { return document.querySelectorAll('[data-auth-of="' + p + '"]'); }

  function sync(p, kindId) {
    var sel = $(p + '-auth'), kind = $(kindId);
    if (!sel) return;
    var tokenKind = kind && kind.value === 'openai';
    Array.prototype.forEach.call(sel.options, function (o) {
      o.disabled = o.value !== 'api_key' && !tokenKind;
    });
    if (!tokenKind && sel.value !== 'api_key') sel.value = 'api_key';
    Array.prototype.forEach.call(scope(p), function (el) {
      el.hidden = el.getAttribute('data-auth').split(' ').indexOf(sel.value) < 0;
    });
  }

  function bind(p, kindId) {
    var sel = $(p + '-auth'), kind = $(kindId);
    if (!sel || sel.__bound) return;
    sel.__bound = true;
    sel.addEventListener('change', function () { sync(p, kindId); });
    if (kind) kind.addEventListener('change', function () { sync(p, kindId); });
    sync(p, kindId);
  }

  function modeOf(row) {
    if (!row) return 'api_key';
    return row.auth || (row.connection ? 'connection' : 'api_key');
  }

  /* Put a saved row (or nothing, for a new one) into the form. Secrets are
     never sent to the page: their inputs always start empty. */
  function fill(p, kindId, row) {
    var cfg = (row && row.auth_config) || {};
    $(p + '-auth').value = modeOf(row);
    Array.prototype.forEach.call(scope(p), function (wrap) {
      wrap.querySelectorAll('[data-cfg]').forEach(function (inp) {
        var v = cfg[inp.getAttribute('data-cfg')];
        inp.value = v == null ? '' : String(v);
      });
      wrap.querySelectorAll('[data-secret]').forEach(function (inp) { inp.value = ''; });
    });
    sync(p, kindId);
  }

  /* {auth, auth_config, secret} of the form: only the chosen mode's keys. */
  function read(p) {
    var mode = $(p + '-auth').value, cfg = {}, secret = '';
    Array.prototype.forEach.call(scope(p), function (wrap) {
      if (wrap.getAttribute('data-auth').split(' ').indexOf(mode) < 0) return;
      wrap.querySelectorAll('[data-cfg]').forEach(function (inp) {
        var v = String(inp.value || '').trim();
        if (v !== '') cfg[inp.getAttribute('data-cfg')] = v;
      });
      wrap.querySelectorAll('[data-secret="' + mode + '"]').forEach(function (inp) {
        if (inp.value) secret = inp.value;
      });
    });
    return { auth: mode, auth_config: TOKEN_MODES.indexOf(mode) >= 0 ? cfg : {}, secret: secret };
  }

  /* One line for a list row: "Sign-in (user) · ai-gw.example.com". */
  function describe(row) {
    var mode = modeOf(row), out = LABEL[mode] || mode;
    if (mode === 'connection') return out + ': ' + (row.connection || '?');
    if (TOKEN_MODES.indexOf(mode) >= 0) {
      var url = (row.auth_config || {}).token_url || '', host = url;
      try { host = new URL(url).host; } catch (e) { /* keep as typed */ }
      var life = (row.auth_config || {}).lifetime_minutes;
      out += ' · ' + host + ' · lifetime ' + (life ? life + ' min max' : 'Auto');
    }
    return out;
  }

  window.SatomAiSignin = {
    TOKEN_MODES: TOKEN_MODES, bind: bind, sync: sync, fill: fill, read: read,
    describe: describe, modeOf: modeOf
  };
})();
