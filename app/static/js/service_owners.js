/* Administrator > Objects > Service owners, and Operations > Requests from
 * owners. Server side: app/views/service_owners.py. */
(function () {
  'use strict';
  var kind = document.getElementById('so-kind');
  function show() {
    document.querySelectorAll('[data-so]').forEach(function (el) {
      el.hidden = el.getAttribute('data-so') !== kind.value;
    });
  }
  if (kind) { kind.addEventListener('change', show); show(); }
  document.querySelectorAll('[data-so-pick]').forEach(function (b) {
    b.addEventListener('click', function () {
      document.getElementById('so-service').value = b.getAttribute('data-so-pick');
      document.getElementById('so-appid').value = '';
      document.getElementById('so-form').scrollIntoView({ block: 'center' });
      kind.focus();
    });
  });
  /* an approved new service: the app that creates it, already filled in */
  document.querySelectorAll('[data-sr-open]').forEach(function (b) {
    b.addEventListener('click', function () {
      window.AppRun.openApp(b.getAttribute('data-sr-open'), JSON.parse(b.getAttribute('data-sr-inputs')));
    });
  });
})();
