// Full tree of one service: SATOM's copy, or the device on request, as text or as code.
(function () {
  var root = document.querySelector('[data-service-tree]');
  if (!root) return;
  function $(n) { return root.querySelector('[data-st-' + n + ']'); }
  var got = null, form = 'tree';
  function text() {
    if (!got) return '';
    return $('full').checked ? (form === 'code' ? got.code_full : got.full) : (form === 'code' ? got.code : got.tree);
  }
  function show() {
    root.querySelectorAll('[data-st-form]').forEach(function (b) {
      var on = b.dataset.stForm === form;
      b.classList.toggle('active', on); b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    $('codenote').hidden = form !== 'code';
    $('out').textContent = text();
    $('out').hidden = !text();
    [$('copy'), $('save')].forEach(function (b) { b.disabled = !text(); });
  }
  function note(kind, msg) {
    var d = document.createElement('div');
    d.className = 'fw-alert fw-alert-' + kind; d.textContent = msg;
    $('notes').appendChild(d);
  }
  function load(live) {
    got = null; show();
    $('notes').textContent = ''; $('wait').hidden = false; $('again').disabled = true; $('meta').textContent = '';
    fetch(root.dataset.serviceTree + (live ? '&live=1' : ''), { headers: { Accept: 'application/json' } })
      .then(function (r) {
        return r.json().catch(function () { throw new Error(root.dataset.late + ' (HTTP ' + r.status + ')'); });
      })
      .then(function (j) {
        if (!j.ok) throw new Error(j.error);
        got = j;
        $('meta').textContent = j.objects + ' ' + root.dataset.objects + ' · ' + (j.stored ? root.dataset.stored : root.dataset.live) + ' ' + j.at;
        if (j.changed) note('warning', root.dataset.changed);
        j.notes.forEach(function (n) { note('warning', n); });
      })
      .catch(function (e) { note('danger', e.message); })
      .then(function () { $('wait').hidden = true; $('again').disabled = false; show(); });
  }
  root.querySelectorAll('[data-st-form]').forEach(function (b) {
    b.addEventListener('click', function () { form = b.dataset.stForm; show(); });
  });
  $('full').addEventListener('change', show);
  $('again').addEventListener('click', function () { load(true); });
  $('copy').addEventListener('click', function () {
    // without the clipboard (plain http) the text is selected, ready for Ctrl+C
    function select() { window.getSelection().selectAllChildren($('out')); }
    if (!navigator.clipboard) { select(); return; }
    navigator.clipboard.writeText(text()).then(function () {
      if (window.FW) FW.toast(root.dataset.copied, 'success');
    }, select);
  });
  $('save').addEventListener('click', function () {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text() + '\n'], { type: 'text/plain' }));
    a.download = root.dataset.file.replace(/[^\w.-]+/g, '_') + (form === 'code' ? '.conf' : '.txt');
    a.click();
    URL.revokeObjectURL(a.href);
  });
  load();
})();
