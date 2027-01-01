/* own_tab.js — "Back to SATOM" in Plugin Studio, Diagrams and Observability.
 *
 * A tab the console opened with rel="opener" (the user's choice, own_tab() in
 * factory/template_env.py) is closed, and the tab it came from is shown. With
 * no opener, or an opener that was closed or left SATOM, the link is a plain
 * link to the console. A page with unsaved work still asks before it closes. */
(function () {
  'use strict';
  if (window.__ownTabBooted) return;
  window.__ownTabBooted = true;

  function consoleTab() {
    try {
      var o = window.opener;
      return o && !o.closed && o.location.origin === location.origin ? o : null;
    } catch (e) { return null; }   // another site: not ours to return to
  }

  document.addEventListener('click', function (ev) {
    if (ev.button || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
    if (!ev.target.closest || !ev.target.closest('[data-own-tab-back]')) return;
    var back = consoleTab();
    if (!back) return;
    ev.preventDefault();
    back.focus();
    window.close();
  });
})();
