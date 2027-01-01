/* Plugin Studio > Apps (studio/index.html): the Actions column -- enable /
 * disable, folder, clone, reset, delete -- the search box and the folder
 * filter. Server side: app/views/studio.py (app_enable, app_group,
 * app_clone, app_reset, app_delete) and app/services/studio_apps.py
 * (set_enabled, set_group, clone, reset, remove). Reset and Delete
 * cannot be undone, so they ask for the app's id typed back. A template
 * (from Examples) has no Delete button and the server refuses it anyway.
 */
(function () {
  'use strict';
  var cfgEl = document.getElementById('ap-config');
  if (!cfgEl) return;
  var CFG = JSON.parse(cfgEl.textContent);
  var meta = document.querySelector('meta[name="csrf-token"]');
  var CSRF = meta ? meta.getAttribute('content') : '';
  var box = document.getElementById('apMsg'), lastBtn = null;
  function msg(text, bad) {
    /* Plugin Studio > Code has its own message line (data-ap-msg) */
    var pane = lastBtn && lastBtn.closest('.tab-pane');
    var b = (pane && pane.querySelector('[data-ap-msg]')) || box;
    if (!b) return;
    b.textContent = text;
    b.className = 'small mb-2 ' + (bad ? 'text-danger' : 'text-success');
  }
  function post(url, body) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'X-CSRFToken': CSRF, 'Accept': 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {})
    }).then(function (r) {
      return r.json().catch(function () { return { error: 'HTTP ' + r.status }; }).then(function (d) {
        if (!r.ok || d.ok === false) throw new Error(d.error || ('HTTP ' + r.status));
        return d;
      });
    });
  }
  function typed(slug, what) {
    var got = window.prompt(what + '\n\nType the app id (' + slug + ') to confirm:');
    return got !== null && got.trim() === slug;
  }
  function list(xs) { return xs && xs.length ? xs.join(', ') : 'none'; }
  document.addEventListener('click', function (ev) {
    var b = ev.target.closest('[data-app-act]');
    if (!b) return;
    lastBtn = b;
    var tr = b.closest('tr[data-app]');
    var slug = tr.getAttribute('data-app');
    var act = b.getAttribute('data-app-act');
    var url, body = {}, done;
    if (act === 'group') { askGroup(slug, b.getAttribute('data-group') || ''); return; }
    if (act === 'clone') { askClone(slug); return; }
    if (act === 'enable' || act === 'disable') {
      url = CFG.enable; body = { enabled: act === 'enable' };
      done = function () { return (act === 'enable' ? 'Enabled ' : 'Disabled ') + slug + '.'; };
    } else if (act === 'reset') {
      if (!typed(slug, 'Reset deletes this app\'s data from the database: its run history and ' +
                 'every row of the data stores only it uses. Stores other apps use are kept. ' +
                 'Download the data first if you need it. This cannot be undone.')) return;
      url = CFG.reset;
      done = function (d) {
        return 'Reset ' + slug + ': ' + d.runs + ' run(s) and ' + d.rows + ' row(s) deleted' +
          ' (stores emptied: ' + list(d.stores) + '; shared, kept: ' + list(d.shared) + ').';
      };
    } else if (act === 'delete') {
      if (!typed(slug, 'Delete this app for good, with its runs and the data stores only it ' +
                 'uses (a script app: its code, versions, saved runs and credentials). ' +
                 'Connections and APIs are kept. This cannot be undone.')) return;
      url = CFG['delete'];
      done = function () { return 'Deleted ' + slug + '.'; };
    } else {
      return;
    }
    b.disabled = true;
    post(url.replace('SLUG', encodeURIComponent(slug)), body)
      .then(function (d) {
        msg(done(d));
        /* back to the pane the button is in (Apps, or Code) */
        var back = b.closest('#studio-pane-code') ? (CFG.back_code || CFG.back) : CFG.back;
        window.setTimeout(function () { window.location = back; }, 1200);
      })
      .catch(function (e) { b.disabled = false; msg(e.message, true); });
  });
  // Folder: a modal with a picker of the folders that exist (and + New
  // folder, js/studio_folder_select.js); "" takes the app out of its folder.
  var gModal = document.getElementById('apGroupModal');
  var gSlug = null;
  function askGroup(slug, current) {
    if (!gModal || !window.bootstrap) return;
    gSlug = slug;
    document.getElementById('apGroupSlug').textContent = slug;
    var inp = document.getElementById('apGroupInput');
    inp.value = current;
    window.bootstrap.Modal.getOrCreateInstance(gModal).show();
    window.setTimeout(function () { inp.focus(); }, 200);
  }
  var gSave = document.getElementById('apGroupSave');
  if (gSave) gSave.addEventListener('click', function () {
    if (!gSlug) return;
    gSave.disabled = true;
    post(CFG.group.replace('SLUG', encodeURIComponent(gSlug)),
         { group: document.getElementById('apGroupInput').value })
      .then(function (d) {
        window.bootstrap.Modal.getOrCreateInstance(gModal).hide();
        msg(d.group ? gSlug + ' is in folder ' + d.group + '.' : gSlug + ' has no folder now.');
        window.setTimeout(function () { window.location = CFG.back; }, 900);
      })
      .catch(function (e) { gSave.disabled = false; msg(e.message, true); });
  });
  // Clone: a dialog that asks for the new id and name and, for a flow app,
  // whether the copy takes everything (the rows of its data stores), only
  // the structure (the same stores, empty) or the same data (no copy: both
  // apps use the original's stores). No mode is preselected: the
  // operator chooses. The copy writes to its own stores
  // (studio_apps.clone); stores other apps use too stay shared unless ticked.
  var cModal = document.getElementById('apCloneModal');
  var cSrc = null, cKind = 'flow';
  var cGo = document.getElementById('apCloneGo');
  function stores(xs) {
    return xs.map(function (s) { return s.slug + ' (' + s.rows + ' row' + (s.rows === 1 ? '' : 's') + ')'; }).join(', ');
  }
  function cloneReady() {
    if (!cGo) return;
    var slugOk = /^[a-z0-9][a-z0-9_-]{1,47}$/.test(document.getElementById('apCloneSlug').value.trim());
    var mode = document.querySelector('input[name="apCloneMode"]:checked');
    // Same data: nothing is copied, so "copy the shared stores too" has no say
    var cs = document.getElementById('apCloneCopyShared');
    cs.disabled = !!(mode && mode.value === 'shared');
    if (cs.disabled) cs.checked = false;
    cGo.disabled = !(slugOk && (cKind === 'script' || mode));
  }
  function askClone(slug) {
    if (!cModal || !window.bootstrap) return;
    fetch(CFG.clone_plan.replace('SLUG', encodeURIComponent(slug)),
          { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (r) { return r.json(); })
      .then(function (p) {
        if (!p.ok) throw new Error(p.error || 'cannot read the app');
        cSrc = slug; cKind = p.kind;
        document.getElementById('apCloneSrc').textContent = slug;
        var base = (slug.slice(0, 43) + '-copy');
        document.getElementById('apCloneSlug').value = base;
        document.getElementById('apCloneName').value = (p.name + ' (copy)').slice(0, 120);
        document.querySelectorAll('input[name="apCloneMode"]').forEach(function (r) { r.checked = false; });
        document.getElementById('apCloneCopyShared').checked = false;
        document.getElementById('apCloneFlow').classList.toggle('d-none', p.kind === 'script');
        document.getElementById('apCloneScript').classList.toggle('d-none', p.kind !== 'script');
        document.getElementById('apCloneOwn').textContent = p.own.length
          ? 'Data stores only this app uses: ' + stores(p.own) + '.'
          : 'This app uses no data store of its own.';
        document.getElementById('apCloneSharedBox').classList.toggle('d-none', !p.shared.length);
        document.getElementById('apCloneShared').textContent = p.shared.length
          ? 'Shared with other apps: ' + stores(p.shared) + '.' : '';
        cloneReady();
        window.bootstrap.Modal.getOrCreateInstance(cModal).show();
      })
      .catch(function (e) { msg(e.message, true); });
  }
  if (cModal) {
    cModal.addEventListener('input', cloneReady);
    cModal.addEventListener('change', cloneReady);
  }
  if (cGo) cGo.addEventListener('click', function () {
    if (!cSrc) return;
    var mode = document.querySelector('input[name="apCloneMode"]:checked');
    cGo.disabled = true;
    post(CFG.clone.replace('SLUG', encodeURIComponent(cSrc)), {
      slug: document.getElementById('apCloneSlug').value.trim(),
      name: document.getElementById('apCloneName').value.trim(),
      mode: cKind === 'script' ? 'structure' : (mode ? mode.value : ''),
      copy_shared: document.getElementById('apCloneCopyShared').checked
    }).then(function (d) {
      window.bootstrap.Modal.getOrCreateInstance(cModal).hide();
      var copied = (d.stores || []).map(function (s) { return s.from + ' → ' + s.to + ' (' + s.rows + ' rows)'; });
      msg('Cloned ' + cSrc + ' as ' + d.slug + (copied.length ? ': ' + copied.join(', ') : '') +
          (d.shared && d.shared.length ? '; same data as the original: ' + d.shared.join(', ') : '') +
          '. Opening the copy…');
      window.setTimeout(function () { window.location = d.edit; }, 1200);
    }).catch(function (e) { cGo.disabled = false; msg(e.message, true); });
  });
  // Search + filters (folder, type, status, published, ADOM) and the sort:
  // a row shows when it matches every one. Remembered in this browser.
  var search = document.getElementById("apSearch");
  var tbody = document.querySelector("#apTable tbody");
  var FILTERS = {group: "apGroupFilter", kind: "apKindFilter", status: "apStatusFilter",
                 pub: "apPubFilter", adom: "apAdomFilter"};
  var sel = {};
  Object.keys(FILTERS).forEach(function (k) { sel[k] = document.getElementById(FILTERS[k]); });
  var clearBtn = document.getElementById("apFilterClear");
  var countEl = document.getElementById("apCount");
  var KEY = "satom.studio.apps.view";
  var sortBy = "", sortDir = 1;
  function rows() { return tbody ? Array.prototype.slice.call(tbody.querySelectorAll("tr[data-app]")) : []; }
  function val(k) { return sel[k] ? sel[k].value : "*"; }
  function save() {
    var st = {q: search ? search.value : "", sort: sortBy, dir: sortDir};
    Object.keys(sel).forEach(function (k) { st[k] = val(k); });
    try { localStorage.setItem(KEY, JSON.stringify(st)); } catch (e) { /* private mode */ }
  }
  function filterRows() {
    var q = search ? search.value.trim().toLowerCase() : "";
    var g = val("group"), kd = val("kind"), stv = val("status"), pb = val("pub"), ad = val("adom");
    var all = rows(), shown = 0;
    all.forEach(function (tr) {
      var adoms = (tr.getAttribute("data-adoms") || "").split(",");
      var ok = (!q || tr.textContent.toLowerCase().indexOf(q) >= 0)
        && (g === "*" || (tr.getAttribute("data-group") || "") === g)
        && (kd === "*" || tr.getAttribute("data-kind") === kd)
        && (stv === "*" || tr.getAttribute("data-status") === stv)
        && (pb === "*" || tr.getAttribute("data-pub") === pb)
        && (ad === "*" || adoms.indexOf(ad) >= 0 || adoms.indexOf("*") >= 0);
      tr.style.display = ok ? "" : "none";
      if (ok) shown += 1;
    });
    var active = !!q || !!sortBy || Object.keys(sel).some(function (k) { return val(k) !== "*"; });
    if (clearBtn) clearBtn.hidden = !active;
    if (countEl) countEl.textContent = all.length ? (shown === all.length ? all.length + " apps" : shown + " of " + all.length + " apps") : "";
    save();
  }
  // Sort: click a column title (again: the other way round).
  function ver(v) { return (v || "").split(".").map(function (x) { return ("0000" + (parseInt(x, 10) || 0)).slice(-5); }).join("."); }
  var KEYS = {
    name: function (tr) { return tr.getAttribute("data-name") || ""; },
    kind: function (tr) { return tr.getAttribute("data-kind") || ""; },
    group: function (tr) { return (tr.getAttribute("data-group") || "￿").toLowerCase(); },
    status: function (tr) { return tr.getAttribute("data-status") || ""; },
    version: function (tr) { return ver(tr.getAttribute("data-version")); },
    pub: function (tr) { return ("00000" + (tr.getAttribute("data-pubn") || "0")).slice(-6) + (tr.getAttribute("data-pub") || ""); },
    adoms: function (tr) { return tr.getAttribute("data-adoms") || ""; },
    updated: function (tr) { return tr.getAttribute("data-updated") || ""; }
  };
  var heads = Array.prototype.slice.call(document.querySelectorAll("#apTable th[data-ap-sort]"));
  var original = rows();
  function sortRows() {
    if (!tbody) return;
    var list = original.slice();
    if (sortBy && KEYS[sortBy]) {
      var f = KEYS[sortBy];
      list.sort(function (a, b) {
        var x = f(a), y = f(b);
        if (x < y) return -sortDir;
        if (x > y) return sortDir;
        return KEYS.name(a) < KEYS.name(b) ? -1 : 1;
      });
    }
    list.forEach(function (tr) { tbody.appendChild(tr); });
    heads.forEach(function (th) {
      var on = th.getAttribute("data-ap-sort") === sortBy;
      th.setAttribute("aria-sort", on ? (sortDir > 0 ? "ascending" : "descending") : "none");
      var ic = th.querySelector(".ap-sort-ic");
      if (ic) ic.className = "bi ap-sort-ic ms-1 " + (on ? (sortDir > 0 ? "bi-sort-down-alt" : "bi-sort-up") : "bi-arrow-down-up text-muted");
    });
  }
  heads.forEach(function (th) {
    th.style.cursor = "pointer";
    th.title = "Sort by this column (click again: reverse)";
    th.insertAdjacentHTML("beforeend", "<i class=\"bi ap-sort-ic ms-1 bi-arrow-down-up text-muted\" aria-hidden=\"true\"></i>");
    th.addEventListener("click", function () {
      var k = th.getAttribute("data-ap-sort");
      if (sortBy === k) sortDir = -sortDir; else { sortBy = k; sortDir = (k === "updated" || k === "pub") ? -1 : 1; }
      sortRows(); filterRows();
    });
  });
  // what this browser used last
  try {
    var st = JSON.parse(localStorage.getItem(KEY) || "null");
    if (st) {
      if (search && st.q) search.value = st.q;
      Object.keys(sel).forEach(function (k) {
        if (!sel[k] || st[k] == null) return;
        var have = Array.prototype.some.call(sel[k].options, function (o) { return o.value === String(st[k]); });
        if (have) sel[k].value = String(st[k]);
      });
      if (st.sort && KEYS[st.sort]) { sortBy = st.sort; sortDir = st.dir === -1 ? -1 : 1; }
    }
  } catch (e) { /* nothing remembered */ }
  if (clearBtn) clearBtn.addEventListener("click", function () {
    if (search) search.value = "";
    Object.keys(sel).forEach(function (k) { if (sel[k]) sel[k].value = "*"; });
    sortBy = ""; sortDir = 1;
    sortRows(); filterRows();
  });
  if (search) search.addEventListener("input", filterRows);
  Object.keys(sel).forEach(function (k) { if (sel[k]) sel[k].addEventListener("change", filterRows); });
  sortRows(); filterRows();
  // Plugin Studio > Code: search by name, id, the apps that use it, package.
  var cSearch = document.getElementById('codeSearch');
  if (cSearch) cSearch.addEventListener('input', function () {
    var q = cSearch.value.trim().toLowerCase();
    document.querySelectorAll('#codeTable tbody tr[data-code]').forEach(function (tr) {
      tr.style.display = !q || (tr.getAttribute('data-code-text') || '').indexOf(q) >= 0 ? '' : 'none';
    });
  });
  // Plugin Studio > Docs: search by title, id and app.
  var dSearch = document.getElementById('docSearch');
  if (dSearch) dSearch.addEventListener('input', function () {
    var q = dSearch.value.trim().toLowerCase();
    document.querySelectorAll('#docTable tbody tr[data-doc]').forEach(function (tr) {
      tr.style.display = !q || (tr.getAttribute('data-doc-text') || '').indexOf(q) >= 0 ? '' : 'none';
    });
  });
  // Import app package: the button is the label of a hidden file input;
  // choosing a file submits the form (layout sweep 2026-10-24).
  // Also Import a script (a .py with its SATOM block, views/script_library.py).
  document.querySelectorAll('input[data-ap-import]').forEach(function (imp) {
    imp.addEventListener('change', function () {
      if (!imp.files || !imp.files.length || !imp.form) return;
      if (imp.form.requestSubmit) imp.form.requestSubmit(); else imp.form.submit();
    });
  });
})();
