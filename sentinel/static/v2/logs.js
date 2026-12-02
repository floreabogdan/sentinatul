/* Sentinel UI v2: the project's Logs tab (plan 05). CSP-safe, no library, text nodes only (textContent, no HTML parsing).
   On load it asks the probe for a fresh tail (POST data-post, Accept: application/json -> {rid}), polls
   data-data?rid= every 2 s until the read is done, failed or expired (at most 60 polls), then shows the
   cleaned lines. With "Follow" checked and the tab visible it asks again 5 s later; a hidden tab stops. */
(function () {
  'use strict';
  var POLL_MS = 2000, FOLLOW_MS = 5000, MAX_POLLS = 60;
  var FINAL = { done: 1, failed: 1, expired: 1 };

  function start(box) {
    var form = box.querySelector('[data-logs-form]');
    var pre = box.querySelector('[data-test="logpre"]');
    var line = box.querySelector('[data-logs-state]');
    var follow = box.querySelector('[data-follow]');
    var timer = null, busy = false;
    if (!form || !pre) return;
    var wrap = follow && follow.closest('.js-only');
    if (wrap) wrap.hidden = false;

    function say(text) { if (line) line.textContent = text; }
    function wait(text) { pre.setAttribute('data-wait', text); }      // what the empty box says (CSS :empty)

    function render(st) {
      while (pre.firstChild) pre.removeChild(pre.firstChild);
      (st.lines || []).forEach(function (l, i) {
        if (i) pre.appendChild(document.createTextNode('\n'));
        var span = document.createElement('span');
        span.className = l.s === 'e' ? 'ln err' : 'ln';
        span.setAttribute('data-t', String(l.t || ''));
        span.textContent = String(l.m || '');
        pre.appendChild(span);
      });
      wait(st.state === 'done' ? 'The container wrote no lines.' : 'No log lines: the read ' + (st.state || 'failed') + '.');
      var bits = [st.state];
      if (st.at) bits.push(st.at);
      if (st.error) bits.push(st.error);
      if (st.hidden) bits.push(st.hidden + ' line' + (st.hidden === 1 ? '' : 's') + ' hidden');
      if (st.truncated) bits.push('cut');
      say(bits.join(' · '));
    }

    function later(fn, ms) {
      clearTimeout(timer);
      timer = setTimeout(fn, ms);
    }

    function again() {
      if (follow && follow.checked && document.visibilityState === 'visible') later(ask, FOLLOW_MS);
    }

    function poll(rid, n) {
      if (document.visibilityState !== 'visible') { busy = false; return; }
      fetch(box.dataset.data + '?rid=' + encodeURIComponent(rid), { credentials: 'same-origin',
                                                                   headers: { Accept: 'application/json' } })
        .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
        .then(function (st) {
          if (FINAL[st.state]) { busy = false; render(st); again(); return; }
          say((st.state || 'waiting') + ' · waiting for the probe');
          if (n + 1 >= MAX_POLLS) { busy = false; say('No answer from the probe yet. Press Refresh.'); wait('No answer from the probe yet.'); return; }
          later(function () { poll(rid, n + 1); }, POLL_MS);
        })
        .catch(function (e) { busy = false; say('Could not read the state: ' + e.message); wait('Could not read the log.'); });
    }

    function ask() {
      if (busy || document.visibilityState !== 'visible') return;
      busy = true;
      say('Asking the probe…');
      wait('Loading the log…');
      fetch(box.dataset.post, { method: 'POST', body: new FormData(form), credentials: 'same-origin',
                                headers: { Accept: 'application/json' } })
        .then(function (r) {
          return r.json().catch(function () { return {}; }).then(function (b) {
            if (!r.ok || !b.rid) throw new Error(b.error || b.detail || ('HTTP ' + r.status));
            return b.rid;
          });
        })
        .then(function (rid) { later(function () { poll(rid, 0); }, POLL_MS); })
        .catch(function (e) { busy = false; say('Could not ask the probe: ' + e.message); wait('Could not ask the probe.'); });
    }

    form.addEventListener('submit', function (ev) { ev.preventDefault(); busy = false; clearTimeout(timer); ask(); });
    if (follow) follow.addEventListener('change', function () { if (follow.checked && !busy) ask(); });
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState !== 'visible') { clearTimeout(timer); busy = false; }
      else if (follow && follow.checked) ask();
    });
    ask();
  }

  function init() {
    Array.prototype.forEach.call(document.querySelectorAll('[data-logs]'), start);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
