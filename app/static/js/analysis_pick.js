/* Analysis: choose which charts / tables are shown, and export what is shown (SI-0040).
 *
 * DOM-generic so the four Analysis pages (FortiWeb, FortiADC, FortiAnalyzer,
 * FortiAuthenticator) share it: a section is an `.ana-sec` heading and every
 * sibling up to the next one; an item is an `.ana-panel` in it holding a chart
 * (<canvas>), a table or a list. The choice is the HIDDEN set, kept per page in
 * localStorage, so a chart added later shows up by default.
 *
 * Export reads only what the page already holds -- the data came from the
 * page's own ADOM-scoped feed -- so it adds no route and widens no scope.
 */
(function () {
  "use strict";

  // CSV cell: quoted, and a leading = + - @ (or tab/CR) neutralised so a device
  // or policy name cannot run as a formula when the file is opened (CSV injection).
  function csvCell(v) {
    var s = v == null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s) && !/^-?\d+(\.\d+)?$/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  // [[title, rows]] -> one CSV text; each block: "# section › title", then its rows.
  function toCsv(blocks) {
    return blocks.map(function (b) {
      return [csvCell("# " + b[0])].concat(b[1].map(function (r) {
        return r.map(csvCell).join(",");
      })).join("\n");
    }).join("\n\n") + "\n";
  }

  if (typeof module !== "undefined" && module.exports) {   // node test harness
    module.exports = { csvCell: csvCell, toCsv: toCsv };
    return;
  }

  function txt(el) { return (el.textContent || "").replace(/\s+/g, " ").trim(); }
  function own(panel, sel) {           // matches whose nearest panel is THIS one
    return Array.prototype.filter.call(panel.querySelectorAll(sel), function (n) {
      return n.closest(".ana-panel") === panel;
    });
  }

  function chartRows(canvas) {
    var ch = window.Chart && Chart.getChart ? Chart.getChart(canvas) : null;
    if (!ch) return null;
    var ds = ch.data.datasets || [];
    var rows = [["Label"].concat(ds.map(function (d, i) { return d.label || ("Value" + (ds.length > 1 ? " " + (i + 1) : "")); }))];
    (ch.data.labels || []).forEach(function (l, i) {
      rows.push([Array.isArray(l) ? l.join(" ") : l].concat(ds.map(function (d) {
        var v = (d.data || [])[i];
        return v != null && typeof v === "object" ? (v.y != null ? v.y : v.x) : v;
      })));
    });
    return rows;
  }

  function tableRows(t) {
    var out = [];
    Array.prototype.forEach.call(t.rows, function (tr) {
      if (tr.offsetParent === null && tr.closest("tbody")) return;   // a row the table filter hid
      out.push(Array.prototype.map.call(tr.cells, txt));
    });
    return out;
  }

  function panelBlocks(item) {
    var p = item.el, blocks = [];
    own(p, "canvas").forEach(function (c, i) {
      var r = chartRows(c);
      if (r) blocks.push([item.title + (i ? " (" + (i + 1) + ")" : ""), r]);
    });
    own(p, "table").forEach(function (t) { blocks.push([item.title + " — table", tableRows(t)]); });
    if (!blocks.length) {
      var pills = own(p, ".ana-pill");
      if (pills.length) blocks.push([item.title, [["Value"]].concat(pills.map(function (x) { return [txt(x)]; }))]);
    }
    return blocks;
  }

  function discover() {
    var secs = [];
    Array.prototype.forEach.call(document.querySelectorAll(".ana-sec"), function (h, si) {
      var title = txt(h).replace(/\s*live$/i, "") || ("Section " + (si + 1));
      var sec = { key: "s" + si, title: title, heads: [h], items: [] };
      for (var n = h.nextElementSibling; n && !n.classList.contains("ana-sec") && n.id !== "anaModal"; n = n.nextElementSibling) {
        sec.heads.push(n);
        var panels = n.classList.contains("ana-panel") ? [n] : [];
        panels = panels.concat(Array.prototype.slice.call(n.querySelectorAll(".ana-panel")));
        panels.forEach(function (p) {
          if (!p.querySelector("canvas, table, .ana-pill, [id]")) return;
          var h3 = own(p, "h3")[0];
          var name = h3 ? txt(h3).replace(/\s+\d+(\s*\/\s*\d+)?$/, "") : sec.title;
          sec.items.push({ key: sec.key + ":" + (p.querySelector("canvas[id], table[id]") || {}).id + ":" + sec.items.length,
                           title: sec.title + " › " + name, label: name, el: p });
        });
      }
      secs.push(sec);
    });
    return secs;
  }

  document.addEventListener("DOMContentLoaded", function () {
    var box = document.getElementById("anaPick");
    var btn = document.getElementById("anaPickBtn");
    if (!box || !btn) return;
    var store = "satom.analysis.hidden." + (box.dataset.page || "page");
    var hidden = {};
    try { hidden = JSON.parse(localStorage.getItem(store) || "{}") || {}; } catch (e) { hidden = {}; }
    var secs = discover();
    if (!secs.some(function (s) { return s.items.length; })) {   // nothing to choose (no device yet)
      btn.parentElement.hidden = true;
      return;
    }

    function apply() {
      secs.forEach(function (s) {
        var anyShown = false;
        s.items.forEach(function (it) {
          var off = !!hidden[it.key];
          it.el.hidden = off;
          if (!off) anyShown = true;
        });
        // a section whose every item is hidden goes away whole (heading too)
        s.heads.forEach(function (n) {
          if (n.classList.contains("ana-panel") && s.items.some(function (it) { return it.el === n; })) return;
          n.hidden = s.items.length > 0 && !anyShown;
        });
      });
      try { localStorage.setItem(store, JSON.stringify(hidden)); } catch (e) { /* private mode */ }
      var n = Object.keys(hidden).filter(function (k) { return hidden[k]; }).length;
      document.getElementById("anaPickN").textContent = n ? n + " hidden" : "";
    }

    var list = document.getElementById("anaPickList");
    list.innerHTML = secs.filter(function (s) { return s.items.length; }).map(function (s) {
      return '<div class="ana-pick-sec"><label class="ana-pick-head"><input type="checkbox" data-sec="' + s.key + '"> ' +
        s.title.replace(/[&<>"]/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }) + "</label>" +
        s.items.map(function (it) {
          return '<label class="ana-pick-item"><input type="checkbox" data-item="' + it.key + '"> ' +
            it.label.replace(/[&<>"]/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }) + "</label>";
        }).join("") + "</div>";
    }).join("");

    function sync() {
      Array.prototype.forEach.call(list.querySelectorAll("[data-item]"), function (cb) { cb.checked = !hidden[cb.dataset.item]; });
      secs.forEach(function (s) {
        var cb = list.querySelector('[data-sec="' + s.key + '"]');
        if (!cb) return;
        var on = s.items.filter(function (it) { return !hidden[it.key]; }).length;
        cb.checked = on === s.items.length; cb.indeterminate = on > 0 && on < s.items.length;
      });
    }

    list.addEventListener("change", function (e) {
      var cb = e.target;
      if (cb.dataset.item) hidden[cb.dataset.item] = !cb.checked;
      if (cb.dataset.sec) secs.forEach(function (s) {
        if (s.key === cb.dataset.sec) s.items.forEach(function (it) { hidden[it.key] = !cb.checked; });
      });
      apply(); sync();
    });
    function all(on) {
      secs.forEach(function (s) { s.items.forEach(function (it) { hidden[it.key] = !on; }); });
      apply(); sync();
    }
    document.getElementById("anaPickAll").addEventListener("click", function () { all(true); });
    document.getElementById("anaPickNone").addEventListener("click", function () { all(false); });
    btn.addEventListener("click", function () { box.hidden = !box.hidden; });

    document.getElementById("anaPickCsv").addEventListener("click", function () {
      var blocks = [];
      var cards = Array.prototype.filter.call(document.querySelectorAll(".ana-cards .ana-card, .ana-cards > *"), function (c) {
        return c.offsetParent !== null;
      });
      if (cards.length) blocks.push(["Summary", [["Metric", "Value"]].concat(cards.map(function (c) {
        var k = c.querySelector(".k"), v = c.querySelector(".v");
        return k && v ? [txt(k), txt(v)] : [txt(c), ""];
      }))]);
      secs.forEach(function (s) {
        s.items.forEach(function (it) {
          if (hidden[it.key] || it.el.offsetParent === null) return;
          blocks = blocks.concat(panelBlocks(it));
        });
      });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob(["﻿" + toCsv(blocks)], { type: "text/csv;charset=utf-8" }));
      a.download = "satom-analysis-" + (box.dataset.page || "page") + "-" + new Date().toISOString().slice(0, 10) + ".csv";
      document.body.appendChild(a); a.click(); a.remove();
    });

    apply(); sync();
  });
})();
