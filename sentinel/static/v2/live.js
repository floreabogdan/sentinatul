/* Sentinel UI v2: the live stream (next6 plan 06). No framework, CSP-safe (no inline code, no eval, text only).
   One EventSource on /live per signed-in page: `job` events move the bars and their texts, `alerts` events show
   the toast. After MAX_ERRORS errors in a row the stream is closed and /jobs.json is asked every POLL_MS instead
   (only on a page that has a bar). Hooks: progress[data-job], [data-job-count], [data-job-step],
   [data-job-state], [data-job-msg] (value: the job id), [data-jobs-page] with data-last, #toast (base.html). */
(function () {
  'use strict';
  var MAX_ERRORS = 3;           // errors in a row before the stream is given up
  var POLL_MS = 5000;           // then /jobs.json every 5 s; also the wait before a refused stream is opened again
  var TOAST_MS = 6000;          // an alert is read, not glanced at: longer than the 2.2 s of app.js
  var WORDS = {queued: 'Waiting', running: 'Running', done: 'Done', failed: 'Failed'};   // as jobs.html
  var TONES = {queued: '', running: ' info', done: ' good', failed: ' bad'};
  var es = null, errors = 0, alerts = 0, poller = null, toastTimer;

  var $$ = function (sel) { return Array.prototype.slice.call(document.querySelectorAll(sel)); };
  var parse = function (s) { try { return JSON.parse(s); } catch (e) { return null; } };

  function toast(text) {        // the toast of app.js (private there): the same #toast element and .show class
    var t = document.getElementById('toast');
    if (!t) return;
    t.textContent = text;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove('show'); }, TOAST_MS);
  }

  function show(j) {            // one job of jobs.visible: an `event: job` or one row of /jobs.json
    var id = parseInt(j && j.id, 10);
    if (!(id > 0)) return;
    var done = parseInt(j.done, 10) || 0, total = parseInt(j.total, 10) || 0;
    var at = function (hook) { return $$('[' + hook + '="' + id + '"]'); };
    at('data-job').forEach(function (p) { if (total > 0) { p.max = total; p.value = Math.min(done, total); } });
    at('data-job-count').forEach(function (el) { el.textContent = done + ' of ' + total; });
    at('data-job-step').forEach(function (el) { el.textContent = String(j.step || ''); });
    at('data-job-msg').forEach(function (el) { el.textContent = String(j.message || ''); });
    at('data-job-state').forEach(function (el) {
      el.textContent = WORDS[j.state] || String(j.state || '');
      el.className = 'chip' + (TONES[j.state] || '');
    });
    var page = document.querySelector('[data-jobs-page]');
    if (page && id > (parseInt(page.getAttribute('data-last'), 10) || 0)) {
      page.setAttribute('data-last', String(id));
      location.reload();        // a new job on /jobs: the server draws its row
    }
  }

  function poll() {
    fetch('/jobs.json', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (d && d.jobs) d.jobs.slice().reverse().forEach(show); })   // oldest first
      .catch(function () { /* offline, or signed out (the login page is not JSON): the next round asks again */ });
  }

  function fallBack() {         // the stream failed MAX_ERRORS times in a row: stop it, poll if there is a bar
    if (es) { es.close(); es = null; }
    if (poller === null && document.querySelector('[data-job], [data-jobs-page]')) {
      poll();
      poller = setInterval(poll, POLL_MS);
    }
  }

  function open() {
    es = new EventSource('/live');
    es.addEventListener('open', function () { errors = 0; alerts = 0; });   // a new stream counts alerts from 0
    es.addEventListener('job', function (e) { show(parse(e.data)); });
    es.addEventListener('alerts', function (e) {
      var d = parse(e.data), n = d ? parseInt(d['new'], 10) || 0 : 0;
      if (n <= alerts) return;
      toast(n - alerts === 1 ? '1 new event. See Activity.' : (n - alerts) + ' new events. See Activity.');
      alerts = n;
    });
    es.addEventListener('error', function () {
      errors += 1;
      if (errors >= MAX_ERRORS) { fallBack(); return; }
      if (es && es.readyState === EventSource.CLOSED) {   // 401 or 503: the browser does not try again by itself
        es.close();
        es = null;
        setTimeout(open, POLL_MS);
      }
    });
  }

  if (!window.EventSource) { fallBack(); return; }
  open();
})();
