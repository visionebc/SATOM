/* SI-0038: New user / Delete user dialogs (users/_wizard.html).
   One step at a time; one request at the end (users.wizard_create /
   users.wizard_delete), so a refusal leaves nothing half made. */
(function () {
  var cfgEl = document.getElementById('uw-config');
  if (!cfgEl) return;
  var cfg = JSON.parse(cfgEl.textContent);
  var $ = function (id) { return document.getElementById(id); };
  var data = null;
  var STEPS = ['Profile', 'Groups', 'Account', 'Review'];
  var step = 0;

  function load() {
    return fetch(cfg.data, {credentials: 'same-origin'}).then(function (r) { return r.json(); })
      .then(function (d) { data = d; return d; });
  }
  function opt(sel, items, label, first) {
    sel.innerHTML = '';
    if (first) sel.add(new Option(first, ''));
    items.forEach(function (it) { sel.add(new Option(label(it), it.id)); });
  }
  function post(url, body) {
    return fetch(url, {method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json', 'X-CSRFToken': cfg.csrf},
      body: JSON.stringify(body)})
      .then(function (r) {
        return r.json().catch(function () { return {ok: false, error: 'HTTP ' + r.status}; });
      });
  }

  // ---- New user ---------------------------------------------------------
  function pmode() { var r = document.querySelector('input[name="uw-pmode"]:checked'); return r ? r.value : ''; }
  function show(n) {
    step = n;
    document.querySelectorAll('#uw-new [data-pane]').forEach(function (p) { p.hidden = +p.dataset.pane !== n; });
    document.querySelectorAll('#uw-steps [data-step]').forEach(function (li) {
      li.style.fontWeight = +li.dataset.step === n ? '700' : '';
      li.style.opacity = +li.dataset.step > n ? '.55' : '1';
    });
    $('uw-step-name').textContent = STEPS[n];
    $('uw-back').disabled = n === 0;
    $('uw-next').hidden = n === 3;
    $('uw-create').hidden = n !== 3;
    $('uw-err').textContent = '';
    if (n === 3) review();
  }
  function syncNewp() {
    var on = pmode() === 'new';
    $('uw-newp').querySelectorAll('input,select').forEach(function (e) { e.disabled = !on; });
    $('uw-profile').disabled = pmode() !== 'old';
  }
  function check(n) {
    if (n === 0) {
      if (!pmode()) return 'Choose an existing profile or create a new one.';
      if (pmode() === 'old' && !$('uw-profile').value) return 'Choose a profile.';
      if (pmode() === 'new' && !$('uw-np-name').value.trim()) return 'Give the new profile a name.';
    }
    if (n === 2) {
      if (!$('uw-username').value.trim()) return 'Enter a username.';
      if ($('uw-pw').value.length < 12) return 'The password needs at least 12 characters.';
      if ($('uw-pw').value !== $('uw-pw2').value) return 'Passwords do not match.';
    }
    return '';
  }
  function body() {
    var groups = Array.prototype.slice.call(document.querySelectorAll('#uw-groups input:checked')).map(function (c) { return +c.value; });
    return {
      profile: pmode() === 'new'
        ? {new: {name: $('uw-np-name').value.trim(), description: $('uw-np-desc').value.trim(),
                 base_id: $('uw-np-base').value, kind: $('uw-np-kind').value}}
        : {id: $('uw-profile').value},
      groups: {ids: groups, new: $('uw-newgroup').value.trim()},
      user: {username: $('uw-username').value.trim(), password: $('uw-pw').value, confirm: $('uw-pw2').value}
    };
  }
  function li(text) { var e = document.createElement('li'); e.textContent = text; return e; }
  function review() {
    var b = body(), ul = $('uw-review');
    ul.innerHTML = '';
    var pname = b.profile.new ? 'new profile “' + b.profile.new.name + '”' +
      (b.profile.new.base_id ? ', permissions copied from ' + $('uw-np-base').selectedOptions[0].text : ', no permissions yet')
      : $('uw-profile').selectedOptions[0].text;
    ul.appendChild(li('User: ' + b.user.username));
    ul.appendChild(li('Profile: ' + pname));
    var gn = Array.prototype.slice.call(document.querySelectorAll('#uw-groups input:checked')).map(function (c) { return c.dataset.name; });
    if (b.groups.new) gn.push('new group “' + b.groups.new + '”');
    ul.appendChild(li('Groups: ' + (gn.join(', ') || 'none')));
  }
  function openNew() {
    load().then(function (d) {
      opt($('uw-profile'), d.profiles, function (p) { return p.name + (p.system ? ' (system)' : ''); }, '—');
      opt($('uw-np-base'), d.profiles, function (p) { return p.name; }, 'Nothing (empty profile)');
      $('uw-pm-new-row').hidden = !d.can_profiles; $('uw-newp').hidden = !d.can_profiles;
      $('uw-noprof').hidden = d.can_profiles;
      var box = $('uw-groups'); box.innerHTML = '';
      if (!d.groups.length) box.textContent = 'No groups yet.';
      d.groups.forEach(function (g) {
        var w = document.createElement('div'); w.className = 'form-check';
        var c = document.createElement('input'); c.type = 'checkbox'; c.className = 'form-check-input';
        c.value = g.id; c.id = 'uw-g-' + g.id; c.dataset.name = g.name;
        var l = document.createElement('label'); l.className = 'form-check-label'; l.htmlFor = c.id; l.textContent = g.name;
        w.appendChild(c); w.appendChild(l); box.appendChild(w);
      });
      document.querySelectorAll('input[name="uw-pmode"]').forEach(function (r) { r.checked = false; });
      ['uw-np-name', 'uw-np-desc', 'uw-newgroup', 'uw-username', 'uw-pw', 'uw-pw2'].forEach(function (i) { $(i).value = ''; });
      $('uw-done').hidden = true; $('uw-create').disabled = false;
      syncNewp(); show(0);
      API.openModal('uw-new');
    });
  }
  document.querySelectorAll('input[name="uw-pmode"]').forEach(function (r) { r.addEventListener('change', syncNewp); });
  $('uw-next').addEventListener('click', function () {
    var e = check(step);
    if (e) { $('uw-err').textContent = e; return; }
    show(step + 1);
  });
  $('uw-back').addEventListener('click', function () { if (step > 0) show(step - 1); });
  $('uw-create').addEventListener('click', function () {
    var btn = this; btn.disabled = true;
    post(cfg.create, body()).then(function (r) {
      if (!r.ok) { $('uw-err').textContent = r.error || 'Refused.'; btn.disabled = false; return; }
      var done = $('uw-done'); done.hidden = false; done.textContent = 'User created. ';
      if (r.profile_url) {
        var a = document.createElement('a'); a.href = r.profile_url; a.textContent = 'Fine-tune the new profile\'s permissions';
        done.appendChild(a); done.appendChild(document.createTextNode(' · '));
      }
      var re = document.createElement('a'); re.href = window.location.href; re.textContent = 'Reload this page';
      done.appendChild(re);
    });
  });

  // ---- Delete user ------------------------------------------------------
  var plan = null;
  function showPlan() {
    var id = $('uw-del-user').value, box = $('uw-del-plan');
    plan = null; box.innerHTML = ''; $('uw-del-prow').hidden = true; $('uw-del-go').disabled = true; $('uw-del-err').textContent = '';
    if (!id) return;
    fetch(cfg.base + '/' + id + '/delete-plan', {credentials: 'same-origin'}).then(function (r) { return r.json(); }).then(function (p) {
      plan = p;
      var ul = document.createElement('ul'); ul.className = 'mb-0';
      ul.appendChild(li('Profile: ' + (p.profile ? p.profile.name + (p.profile.system ? ' (system)' : '') : 'none')));
      ul.appendChild(li('Groups it leaves: ' + (p.groups.join(', ') || 'none')));
      ul.appendChild(li('API tokens it owns, deleted with it: ' + p.tokens));
      ul.appendChild(li('App sign-in grants, deleted with it: ' + p.app_grants));
      box.appendChild(ul);
      if (p.blocked) { $('uw-del-err').textContent = p.blocked; return; }
      if (p.profile_removable) {
        $('uw-del-prow').hidden = false; $('uw-del-profile').checked = false;
        $('uw-del-plabel').textContent = 'Also delete its custom profile “' + p.profile.name + '” (no one else uses it)';
      }
      $('uw-del-go').disabled = false;
    });
  }
  function openDel() {
    load().then(function (d) {
      opt($('uw-del-user'), d.users, function (u) { return u.username + ' — ' + u.profile; }, '—');
      $('uw-del-plan').innerHTML = ''; $('uw-del-done').hidden = true; $('uw-del-prow').hidden = true;
      $('uw-del-go').disabled = true; $('uw-del-err').textContent = '';
      API.openModal('uw-del');
    });
  }
  $('uw-del-user').addEventListener('change', showPlan);
  $('uw-del-go').addEventListener('click', function () {
    if (!plan) return;
    var btn = this; btn.disabled = true;
    post(cfg.base + '/' + plan.id + '/wizard-delete', {delete_profile: $('uw-del-profile').checked}).then(function (r) {
      if (!r.ok) { $('uw-del-err').textContent = r.error || 'Refused.'; btn.disabled = false; return; }
      var done = $('uw-del-done'); done.hidden = false; done.textContent = 'User ' + plan.username + ' deleted. ';
      var re = document.createElement('a'); re.href = window.location.href; re.textContent = 'Reload this page';
      done.appendChild(re);
    });
  });

  document.querySelectorAll('[data-uw-open]').forEach(function (b) {
    b.addEventListener('click', function () { (this.dataset.uwOpen === 'new' ? openNew : openDel)(); });
  });
})();
