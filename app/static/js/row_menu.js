// Right-click (or the menu key) on a row of a service list: the buttons of the
// toolbar that act on that row, as a menu at the pointer. The menu presses the
// button, so there is one copy of every action. Shift + right-click, a link or
// selected text keep the browser's own menu.
(function () {
  var pane = document.querySelector('[data-fwg-list]');
  var bar = pane && pane.querySelector('.fwg-sat-toolbar');
  if (!bar) return;
  var menu = null, back = null;
  function close(refocus) {
    if (!menu) return;
    menu.remove(); menu = null;
    if (refocus && back) back.focus();
  }
  // the row under the pointer is the target, unless it belongs to the ticked group
  function target(tr) {
    var box = tr.querySelector('input[type=checkbox]');
    if (box && box.checked) return;
    pane.querySelectorAll('tbody input[type=checkbox]:checked').forEach(function (b) {
      b.checked = false; b.dispatchEvent(new Event('change'));
    });
    tr.click();
  }
  function keys(e) {
    var step = { ArrowDown: 1, ArrowUp: -1, Escape: 0, Tab: 0 }[e.key];
    if (!menu || step === undefined) return;
    e.preventDefault(); e.stopPropagation();
    if (!step) { close(true); return; }
    var all = Array.prototype.slice.call(menu.children);
    all[(all.indexOf(document.activeElement) + step + all.length) % all.length].focus();
  }
  pane.addEventListener('contextmenu', function (e) {
    var tr = e.target.closest('tbody tr[tabindex]');
    if (!tr || e.shiftKey || e.target.closest('a') || String(window.getSelection())) return;
    e.preventDefault();
    close(); target(tr); back = tr;
    menu = document.createElement('div');
    menu.className = 'dropdown-menu show';
    menu.setAttribute('role', 'menu');
    menu.dataset.rowMenu = '';
    bar.querySelectorAll('[aria-disabled="false"]').forEach(function (src) {
      var it = document.createElement('button');
      it.type = 'button'; it.className = 'dropdown-item'; it.setAttribute('role', 'menuitem');
      var icon = src.querySelector('i');
      if (icon) { icon = icon.cloneNode(false); icon.classList.add('me-2'); it.appendChild(icon); }
      it.appendChild(document.createTextNode(src.textContent.trim()));
      it.addEventListener('click', function () { close(); src.click(); });
      menu.appendChild(it);
    });
    document.body.appendChild(menu);
    var r = tr.getBoundingClientRect(), key = !e.clientX && !e.clientY;
    var x = key ? r.left + 40 : e.clientX, y = key ? r.bottom : e.clientY;
    menu.style.position = 'fixed';
    menu.style.left = Math.max(4, Math.min(x, window.innerWidth - menu.offsetWidth - 4)) + 'px';
    menu.style.top = Math.max(4, Math.min(y, window.innerHeight - menu.offsetHeight - 4)) + 'px';
    if (menu.firstChild) menu.firstChild.focus();
  });
  // on window, before Bootstrap: its .dropdown-menu keys open a menu of the top bar
  window.addEventListener('keydown', keys, true);
  document.addEventListener('click', function (e) { if (menu && !menu.contains(e.target)) close(); });
  document.addEventListener('scroll', function () { close(); }, true);
})();
