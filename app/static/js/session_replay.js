/* session_replay.js — plays a Session analysis screen recording (rrweb).
 *
 * Body script on settings/session_view.html: Turbo re-runs it on every visit
 * to that page, so it initialises whatever #sess-replay is on screen now.
 * The recorded page is rebuilt inside rrweb's own sandboxed iframe (no
 * scripts run there); the view's CSP allows its inline <style> elements.
 * Timeline rows with data-js="rp-jump" seek to their moment.
 */
(function () {
  'use strict';
  var box = document.getElementById('sess-replay');
  if (!box || box.dataset.ready) { return; }
  box.dataset.ready = '1';
  var q = function (s) { return box.querySelector('[data-js="' + s + '"]'); };
  var stage = q('rp-stage'), msg = q('rp-msg'), btn = q('rp-play'),
      seek = q('rp-seek'), speed = q('rp-speed'), clock = q('rp-time');
  var player = null, meta = null, playing = false, tick = null;

  function say(text) { msg.textContent = text; msg.classList.remove('d-none'); }
  function fmt(ms) {
    var s = Math.max(0, Math.floor(ms / 1000));
    return Math.floor(s / 60) + ':' + ('0' + (s % 60)).slice(-2);
  }
  function fit() {
    var wrap = stage.querySelector('.replayer-wrapper');
    var frame = stage.querySelector('iframe');
    if (!wrap || !frame) { return; }
    var w = parseInt(frame.getAttribute('width'), 10) || frame.offsetWidth || 1;
    var h = parseInt(frame.getAttribute('height'), 10) || frame.offsetHeight || 1;
    var scale = Math.min(1, stage.clientWidth / w);
    wrap.style.transformOrigin = 'top left';
    wrap.style.transform = 'scale(' + scale + ')';
    stage.style.height = Math.ceil(h * scale) + 'px';
  }
  function show() {
    var t = player.getCurrentTime();
    seek.value = String(Math.floor(t));
    clock.textContent = fmt(t) + ' / ' + fmt(meta.totalTime);
    if (t >= meta.totalTime && playing) { setPlaying(false); }
  }
  function setPlaying(on) {
    playing = on;
    btn.querySelector('i').className = on ? 'bi bi-pause-fill' : 'bi bi-play-fill';
    if (tick) { clearInterval(tick); tick = null; }
    if (on) { tick = setInterval(show, 250); }
  }
  function goTo(ms, play) {
    ms = Math.max(0, Math.min(meta.totalTime, ms));
    if (play) { player.play(ms); setPlaying(true); } else { player.pause(ms); setPlaying(false); }
    show();
  }

  fetch(box.dataset.src, { credentials: 'same-origin' }).then(function (r) {
    if (!r.ok) { throw new Error(r.status); }
    return r.json();
  }).then(function (events) {
    if (!events || events.length < 2) { say(box.dataset.lEmpty); return; }
    player = new window.rrweb.Replayer(events, {
      root: stage, skipInactive: true, showWarning: false, mouseTail: false,
      triggerFocus: false, UNSAFE_replayCanvas: false
    });
    meta = player.getMetaData();
    seek.max = String(meta.totalTime);
    btn.disabled = false;
    player.pause(0);
    setTimeout(fit, 50);
    window.addEventListener('resize', fit);
    show();
  }).catch(function () { say(box.dataset.lFailed); });

  btn.addEventListener('click', function () {
    if (!player) { return; }
    if (playing) { goTo(player.getCurrentTime(), false); }
    else { goTo(player.getCurrentTime() >= meta.totalTime ? 0 : player.getCurrentTime(), true); }
  });
  speed.addEventListener('change', function () {
    if (player) { player.setConfig({ speed: parseInt(speed.value, 10) || 1 }); }
  });
  seek.addEventListener('input', function () { if (player) { goTo(parseInt(seek.value, 10) || 0, playing); } });
  document.querySelectorAll('[data-js="rp-jump"]').forEach(function (a) {
    a.addEventListener('click', function (ev) {
      if (!player) { return; }
      ev.preventDefault();
      var at = Date.parse(a.dataset.at);
      goTo(at - meta.startTime, false);
      box.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  });
})();
