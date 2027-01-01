/* The "i" of the screen (partials/_page_help.html): puts it beside the page
 * title and shows the text of the open tab. Loads in <head>, so its listeners
 * are registered once and survive Turbo visits. */
(function () {
  'use strict';
  if (window.__fwPageHelpBooted) return;
  window.__fwPageHelpBooted = true;

  function box() { return document.getElementById('fwPageHelpBox'); }
  function button() { return document.getElementById('fwPageHelp'); }

  function close() {
    var b = box(), i = button();
    if (b) b.hidden = true;
    if (i) i.setAttribute('aria-expanded', 'false');
  }

  // The text of the open tab, or the one of the page.
  function choose() {
    var panes = box().querySelectorAll('[data-page-help-pane]'), pick = panes[0];
    panes.forEach(function (p) {
      var id = p.getAttribute('data-page-help-pane');
      var el = id && document.getElementById(id);
      if (el && el.classList.contains('active')) pick = p;
    });
    panes.forEach(function (p) { p.hidden = p !== pick; });
  }

  function place() {
    var i = button();
    if (!i || i.dataset.placed) return;
    i.dataset.placed = '1';
    var main = document.getElementById('fw-main') || document.getElementById('obs-main') || document.body;
    var shown = function (sel, not) {
      return Array.prototype.find.call(main.querySelectorAll(sel), function (h) {
        return h.getClientRects().length && !h.closest(not);
      });
    };
    // Older pages have their title in an h4; an h4 inside a card is not the title.
    var title = shown('h1, [data-page-title]', '.modal, .offcanvas')
      || shown('h2, h3, h4', '.modal, .offcanvas, .card, .accordion')
      || shown('.fw-breadcrumb', '.modal, .offcanvas');   // an app page draws its title in its own frame
    if (title) title.appendChild(i);
  }

  function open() {
    var b = box(), r = button().getBoundingClientRect();
    choose();
    b.hidden = false;
    button().setAttribute('aria-expanded', 'true');
    document.body.appendChild(b);
    var left = Math.min(r.left, document.documentElement.clientWidth - b.offsetWidth - 12);
    b.style.left = Math.max(12, left) + window.scrollX + 'px';
    b.style.top = r.bottom + 8 + window.scrollY + 'px';
  }

  document.addEventListener('click', function (e) {
    if (!box()) return;
    if (e.target.closest('#fwPageHelp')) { e.preventDefault(); if (box().hidden) open(); else close(); return; }
    if (e.target.closest('[data-page-help-close]') || !e.target.closest('#fwPageHelpBox')) close();
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && box() && !box().hidden) { close(); button().focus(); }
  });
  document.addEventListener('turbo:before-cache', close);
  document.addEventListener('turbo:load', place);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', place);
  else place();
})();
