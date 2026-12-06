/* diagram_studio_symbols.js — the symbol picker and symbol suggestions,
 * shared by the editor (Object Inspector) and the Review page.
 *
 * Picker: a Library selector (All, or one library by label and id; the last
 * choice is remembered), a search over label, category, keywords AND the
 * symbol id ("fortinet/fortigate"), and every icon shows its id under its
 * label. Suggestions: the classifier stores up to five per element in
 * metadata.symbol_suggestions ("lib/sym|score|source;..."); they are offered,
 * never applied without a click. apply() is the one way a chosen symbol is
 * written onto an element (inside the caller's undoable command).
 */
(function () {
  'use strict';
  var DS = window.DS, h = DS.h;
  var LIB_KEY = 'satom.ds.picker.lib';
  var SUG_RE = /^([a-z0-9][a-z0-9_\-]{0,47}\/[A-Za-z0-9_.\-]{1,96})\|(0(?:\.\d+)?|1(?:\.0+)?)\|([a-z_]{1,20})$/;
  var SOURCE_LABEL = { visio_master: 'Visio master', visio_name: 'Visio shape name', drawio: 'draw.io shape', label: 'label' };
  var SY = DS.symbols = { FIELD: 'symbol_suggestions' };

  function variantOf(lib) { return lib && (lib.variant === 'color' || lib.variant === 'iso3d') ? lib.variant : 'flat'; }
  SY.libLabel = function (lib) { return (lib.label || lib.id) + ' (' + lib.id + ')'; };

  /* {lib, sy} of "lib/sym" among the loaded libraries, or null. */
  SY.find = function (libraries, ref) {
    var p = DS.model.splitSymbol(ref);
    if (!p) return null;
    for (var i = 0; i < (libraries || []).length; i++) {
      var lib = libraries[i];
      if (lib.id !== p.lib) continue;
      for (var j = 0; j < (lib.symbols || []).length; j++) if (lib.symbols[j].id === p.sym) return { lib: lib, sy: lib.symbols[j] };
    }
    return null;
  };

  /* [{ref, score, source, lib, sy}] of an element: malformed parts and symbols
   * of libraries that are no longer loaded are dropped. */
  SY.suggestions = function (e, libraries) {
    var raw = String(((e && e.metadata) || {})[SY.FIELD] || '');
    var out = [];
    raw.split(';').slice(0, 5).forEach(function (part) {
      var m = SUG_RE.exec(part.trim());
      if (!m || m[1] === e.symbol) return;
      var hit = SY.find(libraries, m[1]);
      if (hit) out.push({ ref: m[1], score: Number(m[2]), source: m[3], lib: hit.lib, sy: hit.sy });
    });
    return out;
  };

  /* Write a chosen symbol onto element *o* (call inside a store command).
   * A placeholder box or a picture becomes the icon itself; a colour/3D icon is
   * drawn without the box behind it, as when dragged from the Symbols panel. */
  SY.apply = function (o, lib, sy) {
    o.symbol = lib.id + '/' + sy.id;
    if (!o.category) o.category = sy.category || '';
    o.confidence = 1;
    if (o.kind === 'image') { o.kind = 'shape'; o.image = ''; }
    if (o.kind === 'shape' && ['rect', 'round', 'symbol', 'path'].indexOf(o.shape) >= 0) {
      o.shape = 'symbol';
      o.path = '';
      o.ports = (sy.ports || []).map(function (p) { return { id: p.id, x: p.x, y: p.y }; });
      if (variantOf(lib) !== 'flat') { o.style = Object.assign({}, o.style || {}, { fill: 'none', stroke: 'none' }); }
    }
    if (o.metadata) delete o.metadata[SY.FIELD];
  };

  /* A row of suggestion buttons; onPick({ref, lib, sy}) applies one. */
  SY.row = function (e, libraries, api, onPick, disabled) {
    var list = SY.suggestions(e, libraries);
    if (!list.length) return null;
    var row = h('div', { class: 'ds-sug-row', role: 'group', 'aria-label': 'Suggested symbols' });
    list.forEach(function (x) {
      var pct = Math.round(x.score * 100) + ' %';
      var b = h('button', { type: 'button', class: 'ds-sug', title: x.sy.label + ' — ' + x.ref + ' · ' + pct + ' · matched the ' + (SOURCE_LABEL[x.source] || x.source),
        'aria-label': 'Use ' + x.sy.label + ' (' + x.ref + ', ' + pct + ')' }, [
        h('img', { src: api.symbolSvg(x.lib.id, x.sy.id), alt: '', width: 24, height: 24, loading: 'lazy' }),
        h('span', { class: 'ds-sug-label', text: x.sy.label }),
        h('span', { class: 'ds-sym-ref', text: x.ref }),
        h('span', { class: 'ds-sug-score', text: pct })
      ]);
      b.disabled = !!disabled;
      b.addEventListener('click', function () { onPick(x); });
      row.appendChild(b);
    });
    return row;
  };

  /* The "Choose a symbol" dialog. Resolves {ref, lib, sy}; {ref: ''} for
   * "No symbol" (only when opts.allowNone); null on cancel. */
  SY.picker = function (opts) {
    var libraries = opts.libraries || [], api = opts.api, current = opts.current || '';
    var remembered = '';
    try { remembered = localStorage.getItem(LIB_KEY) || ''; } catch (e) { /* private mode */ }
    var cur = DS.model.splitSymbol(current);
    var libSel = h('select', { class: 'form-select form-select-sm', 'aria-label': 'Library' }, [h('option', { value: '', text: 'All libraries' })].concat(
      libraries.map(function (lib) { return h('option', { value: lib.id, text: SY.libLabel(lib) + ' · ' + (lib.symbols || []).length }); })));
    libSel.value = cur && libraries.some(function (l) { return l.id === cur.lib; }) ? cur.lib : libraries.some(function (l) { return l.id === remembered; }) ? remembered : '';
    var q = h('input', { type: 'search', class: 'form-control form-control-sm', placeholder: 'Search by name or id (fortinet/fortigate)', 'aria-label': 'Search symbols' });
    var count = h('div', { class: 'small text-muted mb-1', role: 'status' });
    var grid = h('div', { class: 'ds-symbol-grid', role: 'listbox', 'aria-label': 'Symbols' });
    var chosen = current, byRef = {};
    if (opts.allowNone) {
      var none = h('button', { type: 'button', class: 'ds-sym-opt', role: 'option', 'data-ref': '', 'aria-selected': !current ? 'true' : 'false' }, [DS.icon('slash-circle'), h('span', { text: 'No symbol' })]);
      none.addEventListener('click', function () { chosen = ''; mark(); });
      grid.appendChild(none);
    }
    var all = [];
    libraries.forEach(function (lib) { (lib.symbols || []).forEach(function (sy) { all.push({ lib: lib, sy: sy, ref: lib.id + '/' + sy.id }); }); });
    var fam = (opts.family || '').trim();
    if (fam) all.sort(function (a, b) { return ((b.sy.category || '').indexOf(fam + '.') === 0) - ((a.sy.category || '').indexOf(fam + '.') === 0); });
    all.forEach(function (x) {
      byRef[x.ref] = x;
      var b = h('button', { type: 'button', class: 'ds-sym-opt', role: 'option', 'data-ref': x.ref, 'data-lib': x.lib.id, 'aria-selected': x.ref === current ? 'true' : 'false', title: x.sy.label + ' — ' + x.ref + ' (' + x.sy.category + ')' },
        [h('img', { src: api.symbolSvg(x.lib.id, x.sy.id), alt: '', width: 28, height: 28, loading: 'lazy' }), h('span', { text: x.sy.label }), h('span', { class: 'ds-sym-ref', text: x.ref })]);
      b.dataset.search = (x.sy.label + ' ' + x.sy.category + ' ' + x.ref + ' ' + (x.sy.keywords || []).join(' ')).toLowerCase();
      b.addEventListener('click', function () { chosen = x.ref; mark(); });
      b.addEventListener('dblclick', function () { chosen = x.ref; var p = DS.$('.modal.show [data-primary]'); if (p) p.click(); });
      grid.appendChild(b);
    });
    function mark() { DS.$$('.ds-sym-opt', grid).forEach(function (b) { b.setAttribute('aria-selected', (b.dataset.ref || '') === (chosen || '') ? 'true' : 'false'); }); }
    function filter() {
      var v = q.value.trim().toLowerCase(), lib = libSel.value, n = 0;
      DS.$$('.ds-sym-opt[data-lib]', grid).forEach(function (b) { var on = (!lib || b.dataset.lib === lib) && (!v || b.dataset.search.indexOf(v) >= 0); b.hidden = !on; if (on) n++; });
      count.textContent = n + ' symbol' + (n === 1 ? '' : 's');
    }
    libSel.addEventListener('change', function () { try { localStorage.setItem(LIB_KEY, libSel.value); } catch (e) { /* private mode */ } filter(); });
    q.addEventListener('input', filter);
    filter();
    var bar = h('div', { class: 'ds-picker-bar mb-2' }, [h('label', { class: 'visually-hidden', text: 'Library' }), libSel, q]);
    return DS.dialog({ title: opts.title || 'Choose a symbol', body: h('div', null, [bar, count, grid]), size: 'lg', scroll: true, buttons: [
      { label: 'Cancel', value: null },
      { label: 'Use symbol', primary: true, value: function () { if (!chosen) return opts.allowNone ? { ref: '' } : null; var x = byRef[chosen]; return x ? { ref: x.ref, lib: x.lib, sy: x.sy } : null; } }
    ] });
  };
})();
