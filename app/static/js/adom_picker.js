// Detect ADOMs (SI-0033). Asks SATOM, which asks the device (read-only), which
// ADOMs a FortiWeb has, and lists them as checkboxes named "adoms". An ADOM
// that already has a row on this console is shown, ticked off and disabled.
// Used by Add appliance and by the appliance page's "ADOMs…" dialog.
(function () {
  'use strict';
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  async function detect(opts) {
    const st = opts.status, list = opts.list;
    list.replaceChildren();
    st.className = 'small text-muted';
    st.textContent = 'Asking the device…';
    opts.button.disabled = true;
    let res;
    try {
      const r = await fetch(opts.url, { method: 'POST', body: opts.body(),
        credentials: 'same-origin', headers: { 'Accept': 'application/json' } });
      res = await r.json();
    } catch (e) {
      res = { ok: false, error: 'SATOM did not answer: ' + e };
    }
    opts.button.disabled = false;
    if (!res.ok) {
      st.className = 'small text-danger';
      st.textContent = res.error || 'The device did not answer.';
      if (opts.onList) opts.onList(null);
      return;
    }
    if (!res.enabled) {
      st.textContent = 'ADOMs are not enabled on this device: it is one row, as usual.';
      if (opts.onList) opts.onList(res);
      return;
    }
    const fresh = res.adoms.filter(function (a) { return !a.registered; }).length;
    st.textContent = res.adoms.length + ' ADOM(s) on this device. Each one ticked becomes a row of '
      + 'its own, named <name>@<adom> (root keeps the name).'
      + (fresh ? '' : ' Every ADOM already has a row here.');
    res.adoms.forEach(function (a, i) {
      const id = (opts.idPrefix || 'adom') + '-' + i;
      const wrap = el('div', 'form-check');
      const cb = el('input', 'form-check-input');
      cb.type = 'checkbox'; cb.name = 'adoms'; cb.value = a.name; cb.id = id;
      cb.checked = !a.registered; cb.disabled = !!a.registered;
      const lb = el('label', 'form-check-label', a.name);
      lb.htmlFor = id;
      if (a.registered) lb.appendChild(el('span', 'text-muted ms-1', '(already registered as ' + a.registered + ')'));
      wrap.append(cb, lb);
      list.appendChild(wrap);
    });
    if (opts.onList) opts.onList(res);
  }
  window.SatomAdoms = {
    mount: function (opts) {
      opts.button.addEventListener('click', function () { detect(opts); });
      return { clear: function () { opts.list.replaceChildren(); opts.status.textContent = opts.idle || '';
                                    opts.status.className = 'small text-muted'; if (opts.onList) opts.onList(null); } };
    },
    // ticked ADOMs in a list (disabled ones are already registered)
    ticked: function (list) {
      return Array.prototype.filter.call(list.querySelectorAll('input[name="adoms"]'),
        function (cb) { return cb.checked && !cb.disabled; }).length;
    },
  };
})();
