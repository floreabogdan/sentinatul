/* Sentinel UI v2: behaviour of the server pages (loaded after app.js, CSP-safe, no inline code).
   [data-list]: client-side search ([data-q]), quick filters ([data-chip] against data-tags) and counters.
   [data-views]/[data-show]: sibling views of the same place. [data-expand]: open a detail row.
   [data-open]/[data-close]: side sheets. [data-mapmode]: map layers. Hash: view=<name>, open=<id>. */
(function () {
  'use strict';
  var $$ = function (sel, el) { return Array.prototype.slice.call((el || document).querySelectorAll(sel)); };

  function showView(name, from) {
    var target = document.querySelector('[data-view="' + name + '"]');
    if (!target) return;
    var box = target.closest('[data-views]');
    if (!box) return;
    $$('[data-view]', box).forEach(function (v) {
      if (v.closest('[data-views]') === box) v.classList.toggle('on', v === target);
    });
    $$('[data-show]', box).forEach(function (b) {
      if (b.closest('[data-views]') === box && b.closest('.seg, .subtabs')) b.classList.toggle('on', b.dataset.show === name);
    });
    if (from && !from.closest('.seg, .subtabs')) box.scrollIntoView({ block: 'start' });
  }

  function applyList(list) {
    if (!list) return;
    var q = (list.querySelector('[data-q]') || { value: '' }).value.trim().toLowerCase();
    var chip = (list.querySelector('[data-chip].on') || { dataset: {} }).dataset.chip || '';
    var shown = 0;
    $$('[data-item]', list).forEach(function (it) {
      var ok = (!chip || (' ' + (it.dataset.tags || '') + ' ').indexOf(' ' + chip + ' ') > -1) &&
        (!q || it.textContent.toLowerCase().indexOf(q) > -1);
      it.classList.toggle('hidden', !ok);
      if (ok && it.dataset.item !== 'quiet') shown++;
    });
    $$('[data-group]', list).forEach(function (g) { g.classList.toggle('hidden', !g.querySelector('[data-item]:not(.hidden)')); });
    $$('[data-count]', list).forEach(function (n) { n.textContent = shown; });
    $$('[data-empty]', list).forEach(function (e) { e.classList.toggle('on', shown === 0); });
    list.classList.toggle('filtered', !!(q || chip));
  }

  document.addEventListener('DOMContentLoaded', function () {
    var vm = /view=([a-z0-9-]+)/.exec(location.hash);
    if (vm) showView(vm[1]);
    var om = /open=([a-z0-9-]+)/.exec(location.hash);
    if (om) { var d = document.getElementById(om[1]); if (d) d.classList.add('on'); }
    $$('[data-list]').forEach(applyList);
  });
  window.addEventListener('hashchange', function () {
    var vm = /view=([a-z0-9-]+)/.exec(location.hash);
    if (vm) showView(vm[1]);
  });
  document.addEventListener('input', function (e) {
    if (e.target.matches && e.target.matches('[data-q]')) applyList(e.target.closest('[data-list]'));
  });
  document.addEventListener('click', function (e) {
    var el = e.target.closest('[data-show],[data-showall],[data-open],[data-close],[data-chip],[data-clear],[data-expand],[data-mapmode],[data-pick]');
    if (!el) return;
    if (el.dataset.showall !== undefined) { el.closest('[data-list]').classList.add('all'); return; }
    if (el.dataset.show) {
      showView(el.dataset.show, el);
    } else if (el.dataset.open) {
      var inner = e.target.closest('a, button, .pop');
      if (inner && inner !== el) return;
      var d = document.getElementById(el.dataset.open);
      if (d) d.classList.add('on');
    } else if (el.dataset.close !== undefined) {
      var box = el.closest('.sheet-wrap, .ai-box');
      if (box && (el.matches('.sheet-wrap') ? e.target === el : true)) box.classList.remove('on');
    } else if (el.dataset.chip !== undefined) {
      var list = el.closest('[data-list]');
      var was = el.classList.contains('on');
      $$('[data-chip]', list).forEach(function (c) { c.classList.remove('on'); });
      if (!was && el.dataset.chip) el.classList.add('on');
      if (!list.querySelector('[data-chip].on')) { var all = list.querySelector('[data-chip=""]'); if (all) all.classList.add('on'); }
      applyList(list);
    } else if (el.dataset.clear !== undefined) {
      var ls = el.closest('[data-list]');
      var inp = ls.querySelector('[data-q]');
      if (inp) inp.value = '';
      $$('[data-chip]', ls).forEach(function (c) { c.classList.toggle('on', c.dataset.chip === ''); });
      applyList(ls);
    } else if (el.dataset.expand) {
      if (e.target.closest('a')) return;
      var x = document.getElementById(el.dataset.expand);
      if (x) { x.classList.toggle('on'); el.classList.toggle('open'); el.setAttribute('aria-expanded', x.classList.contains('on')); }
    } else if (el.dataset.mapmode !== undefined) {
      var map = document.querySelector('.imap-wrap');
      if (map) map.dataset.mode = el.dataset.mapmode;
      $$('[data-mapmode]', el.parentNode).forEach(function (b) { b.classList.toggle('on', b === el); });
    } else if (el.dataset.pick !== undefined) {
      $$('[data-pick]', el.parentNode).forEach(function (b) { b.classList.toggle('on', b === el); });
    }
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') $$('.sheet-wrap.on').forEach(function (s) { s.classList.remove('on'); });
  });
})();
