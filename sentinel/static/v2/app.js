/* Sentinel UI v2: shell and component behaviour. No framework, CSP-safe (no inline code, no eval).
   Hooks: data-collapse, data-burger, data-pop="<id>", data-tabs/data-tab/data-panel, tr[data-href],
   data-copy="<text>", data-wizard/data-next/data-back, data-confirm-type="<text>", data-palette,
   data-filter (rows tr[data-sev]), data-seg, data-toggle, data-autosubmit (select/checkbox submits its form). */
(function () {
  'use strict';
  var PREFIX = (function () { var m = /^\/s\/([^/]+)/.exec(location.pathname); return m ? m[0] : ""; })();   // "/s/<slug>" on a server page
  // old project hashes (#tab=work, mails and bookmarks) -> the hub's path tabs
  var HUB_TABS = {overview: "", work: "containers", fix: "fix", vulns: "vulns", sites: "sites", people: "people"};
  var root = document.documentElement;
  var get = function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } };
  var set = function (k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } };
  if (get('sentinel.nav') === 'collapsed') root.classList.add('collapsed');

  var $$ = function (sel, el) { return Array.prototype.slice.call((el || document).querySelectorAll(sel)); };
  var toastTimer;
  function toast(text) {
    var t = document.getElementById('toast');
    if (!t) return;
    t.textContent = text;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove('show'); }, 2200);
  }
  var opener = null;
  function closePops(except) {
    $$('.pop.open, .scrim.open').forEach(function (p) { if (p !== except) p.classList.remove('open'); });
    $$('[data-pop][aria-expanded="true"]').forEach(function (b) { b.setAttribute('aria-expanded', 'false'); b.classList.remove('open'); });
    if (opener && !except) { try { opener.focus(); } catch (e) { /* gone */ } opener = null; }
  }
  function showStep(wiz, n) {
    var panels = $$('.step-panel', wiz);
    n = Math.max(1, Math.min(panels.length, n));
    wiz.dataset.step = n;
    panels.forEach(function (p, i) { p.classList.toggle('on', i + 1 === n); });
    $$('.stepper li', wiz).forEach(function (li, i) {
      li.classList.toggle('on', i + 1 === n);
      li.classList.toggle('done', i + 1 < n);
    });
    window.scrollTo(0, 0);
  }
  function stepValid(wiz) {
    var panel = $$('.step-panel', wiz)[+wiz.dataset.step - 1];
    var bad = panel && $$('input, select, textarea', panel).filter(function (f) { return !f.checkValidity(); })[0];
    if (bad) { bad.reportValidity(); return false; }
    return true;
  }
  // a tab row wider than the page: bring the open tab into view and fade the side that has more tabs
  function fitTabs() {
    $$('.tabs').forEach(function (t) {
      if (t.classList.contains('chips') || t.classList.contains('sub')) return;
      var mark = function () {
        t.classList.toggle('more-l', t.scrollLeft > 4);
        t.classList.toggle('more-r', t.scrollLeft + t.clientWidth < t.scrollWidth - 4);
      };
      // on a desktop a row that does not fit first drops its icons and tightens (app.css .tabs.tight)
      t.classList.remove('tight');
      if (window.innerWidth > 860 && t.scrollWidth > t.clientWidth + 4) t.classList.add('tight');
      var on = t.querySelector('.on');
      if (on && t.scrollWidth > t.clientWidth) t.scrollLeft = on.offsetLeft - (t.clientWidth - on.offsetWidth) / 2;
      mark();
      if (!t.dataset.fit) { t.dataset.fit = '1'; t.addEventListener('scroll', mark, { passive: true }); }
    });
  }
  function showTab(btn, push) {
    var box = btn.closest('[data-tabs]');
    if (!box) return;
    var name = btn.dataset.tab;
    $$('[data-tab]', box).forEach(function (b) {
      var on = b.dataset.tab === name;
      b.classList.toggle('on', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    $$('[data-panel]', box).forEach(function (p) { p.classList.toggle('on', p.dataset.panel === name); });
    // data-base="/s/x/settings/": the tab is part of the path, so a reload or a shared link opens it again
    if (push) history.replaceState(null, '', box.dataset.base ? box.dataset.base + name : '#tab=' + name);
  }
  function applyFilter(name) {
    var bar = document.getElementById('fpills');
    $$('[data-filter]').forEach(function (b) { b.classList.toggle('sel', b.dataset.filter === name); });
    $$('tr[data-sev]').forEach(function (tr) { tr.classList.toggle('hidden', !!name && tr.dataset.sev !== name); });
    if (bar) {
      bar.textContent = '';
      if (name) {
        var p = document.createElement('span');
        p.className = 'fpill';
        p.appendChild(document.createTextNode('Severity: '));
        var b = document.createElement('b'); b.textContent = name; p.appendChild(b);
        var x = document.createElement('button'); x.type = 'button'; x.textContent = '✕';
        x.setAttribute('data-filter-clear', ''); x.setAttribute('aria-label', 'Remove filter');
        p.appendChild(document.createTextNode(' ')); p.appendChild(x);
        bar.appendChild(p);
      }
    }
    var n = document.getElementById('fcount');
    if (n) n.textContent = $$('tr[data-sev]:not(.hidden)').length;
  }

  /* command palette: filters the jump list rendered by the shell; Enter opens the selected entry */
  function palette() { return document.getElementById('palette'); }
  function openPalette() {
    var k = palette();
    if (!k) return;
    closePops();
    k.classList.add('open');
    var q = k.querySelector('input');
    if (q) { q.value = ''; filterPalette(''); searchPalette(''); q.focus(); }
  }
  function filterPalette(text) {
    var k = palette();
    var words = text.toLowerCase().split(/\s+/).filter(Boolean);
    var first = null;
    $$('.pop-item', k).forEach(function (a) {
      var hay = (a.dataset.q || a.textContent).toLowerCase();
      var ok = words.every(function (w) { return hay.indexOf(w) > -1; });
      a.classList.toggle('hidden', !ok);
      a.classList.remove('sel');
      if (ok && !first) first = a;
    });
    $$('.pop-sec', k).forEach(function (s) {
      var n = s.nextElementSibling, any = false;
      while (n && n.classList.contains('pop-item')) { if (!n.classList.contains('hidden')) any = true; n = n.nextElementSibling; }
      s.classList.toggle('hidden', !any);
    });
    if (first) first.classList.add('sel');
  }
  /* data search: /search.json results rendered under the jump list, nodes built with textContent */
  var palTimer = null, palSeq = 0;
  var PAL_SEC = { project: 'Projects', server: 'Servers', page: 'Pages', cve: 'Vulnerabilities',
    package: 'Packages', ip: 'IP addresses', person: 'People', container: 'Containers', image: 'Images',
    domain: 'Sites', sshkey: 'SSH keys' };
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function searchPalette(text) {
    var box = palette() && palette().querySelector('[data-palette-data]');
    if (!box) return;
    clearTimeout(palTimer);
    var seq = ++palSeq, q = text.trim();
    if (q.length < 2) { box.replaceChildren(); return; }
    palTimer = setTimeout(function () {
      var url = '/search.json?q=' + encodeURIComponent(q) + (PREFIX ? '&on=' + encodeURIComponent(PREFIX.slice(3)) : '');
      fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
        .then(function (r) { return r.ok ? r.json() : { jump: [], data: [] }; })
        .then(function (res) { if (seq === palSeq) renderPalette(box, res); })
        .catch(function () {});
    }, 150);
  }
  function renderPalette(box, res) {
    var k = palette(), seen = {};
    $$('.pop-item:not(.hidden)', k).forEach(function (a) { if (!box.contains(a)) seen[a.getAttribute('href')] = 1; });
    var groups = [], by = {};
    (res.jump || []).concat(res.data || []).forEach(function (e) {
      if (seen[e.url]) return;                       // already shown by the static jump list
      seen[e.url] = 1;
      if (!by[e.kind]) { by[e.kind] = []; groups.push(e.kind); }
      by[e.kind].push(e);
    });
    var frag = document.createDocumentFragment();
    groups.forEach(function (kind) {
      frag.appendChild(el('div', 'pop-sec', PAL_SEC[kind] || kind));
      by[kind].forEach(function (e) {
        var a = el('a', 'pop-item'), d = el('div');
        a.href = e.url;
        a.appendChild(el('span', 'tile sm', kind === 'cve' ? 'CVE' : kind.charAt(0).toUpperCase()));
        d.appendChild(el('div', 't', e.title));
        d.appendChild(el('div', 's', e.sub || ''));
        a.appendChild(d);
        frag.appendChild(a);
      });
    });
    box.replaceChildren(frag);
    if (!k.querySelector('.pop-item.sel:not(.hidden)')) { var f = k.querySelector('.pop-item:not(.hidden)'); if (f) f.classList.add('sel'); }
  }
  function movePalette(d) {
    var items = $$('.pop-item:not(.hidden)', palette());
    var i = items.findIndex(function (a) { return a.classList.contains('sel'); });
    items.forEach(function (a) { a.classList.remove('sel'); });
    var n = items[(i + d + items.length) % items.length];
    if (n) { n.classList.add('sel'); n.scrollIntoView({ block: 'nearest' }); }
  }

  // #tab=<name>, or #<id> of a panel (or of something inside one): open that tab
  function tabFromHash() {
    var hub = document.querySelector('[data-hub-base]'), hm = /^tab=([a-z0-9-]+)$/.exec(location.hash.slice(1));
    if (hub && hm && Object.prototype.hasOwnProperty.call(HUB_TABS, hm[1])) {
      var t = HUB_TABS[hm[1]];
      location.replace(hub.dataset.hubBase + (t ? "/" + t : ""));
      return;
    }
    var h = location.hash.slice(1), m = /^tab=([a-z0-9-]+)$/.exec(h), b = null;
    if (m) b = document.querySelector('[data-tab="' + m[1] + '"]');
    else if (/^[A-Za-z][\w-]*$/.test(h)) {
      var el = document.getElementById(h), p = el && el.closest('[data-panel]');
      if (p) b = p.closest('[data-tabs]').querySelector('[data-tab="' + p.dataset.panel + '"]');
    }
    if (b) showTab(b);
  }

  document.addEventListener('DOMContentLoaded', function () {
    fitTabs(); window.addEventListener('resize', fitTabs);
    var st = /^step=(\d)$/.exec(location.hash.slice(1));      // #step=N: open a wizard on step N (links, review)
    $$('[data-wizard]').forEach(function (w) { showStep(w, st ? +st[1] : +(w.dataset.start || 1)); });
    tabFromHash();
    $$('[data-confirm-type]').forEach(function (inp) {
      var btn = inp.form && inp.form.querySelector('[type=submit]');
      var check = function () { if (btn) btn.disabled = inp.value.trim() !== inp.dataset.confirmType; };
      inp.addEventListener('input', check);
      check();
    });
    $$('[data-autosubmit]').forEach(function (el) {
      el.addEventListener('change', function () { if (el.form) el.form.requestSubmit ? el.form.requestSubmit() : el.form.submit(); });
    });
    var q = palette() && palette().querySelector('input');
    if (q) q.addEventListener('input', function () { filterPalette(q.value); searchPalette(q.value); });
  });

  document.addEventListener('click', function (e) {    // monthly report: "Print / save as PDF"
    if (e.target.closest && e.target.closest('[data-print]')) { e.preventDefault(); window.print(); }
  });

  document.addEventListener('click', function (e) {
    var el = e.target.closest('[data-collapse],[data-pop],[data-palette],[data-tab],[data-next],[data-back],[data-filter],[data-filter-clear],[data-toggle],[data-seg],[data-copy],[data-burger],[data-href],.scrim');
    if (!el) { if (!e.target.closest('.pop')) closePops(); return; }
    if (el.matches('.scrim')) { if (e.target === el) { closePops(); root.classList.remove('nav-open'); } return; }
    if (el.dataset.collapse !== undefined) {
      set('sentinel.nav', root.classList.toggle('collapsed') ? 'collapsed' : 'open');
    } else if (el.dataset.burger !== undefined) {
      root.classList.toggle('nav-open');
    } else if (el.dataset.palette !== undefined) {
      e.preventDefault();
      openPalette();
    } else if (el.dataset.pop) {
      var pop = document.getElementById(el.dataset.pop);
      if (!pop) return;
      var open = !pop.classList.contains('open');
      closePops(pop);
      pop.classList.toggle('open', open);
      el.setAttribute('aria-expanded', open ? 'true' : 'false');
      el.classList.toggle('open', open);
      opener = open ? el : null;
      if (open) { var f = pop.querySelector('a, button, input'); if (f) f.focus(); }
      e.stopPropagation();
    } else if (el.dataset.tab) {
      if (el.tagName === 'A' && el.getAttribute('href') && el.getAttribute('href').charAt(0) !== '#') return;
      e.preventDefault();
      showTab(el, true);
    } else if (el.dataset.next !== undefined || el.dataset.back !== undefined) {
      var wiz = el.closest('[data-wizard]');
      if (el.dataset.next !== undefined && !stepValid(wiz)) return;
      showStep(wiz, +wiz.dataset.step + (el.dataset.next !== undefined ? 1 : -1));
    } else if (el.dataset.filterClear !== undefined) {
      applyFilter('');
    } else if (el.dataset.filter) {
      applyFilter(el.classList.contains('sel') ? '' : el.dataset.filter);
    } else if (el.dataset.toggle !== undefined) {
      el.classList.toggle('on');
    } else if (el.dataset.seg !== undefined) {
      $$('button', el.parentNode).forEach(function (b) { b.classList.toggle('on', b === el); });
    } else if (el.dataset.copy !== undefined) {
      var cid = (el.dataset.copy || '').replace(/^#/, '');      // data-copy="id" or "#id": the text of that element
      var ref = cid && /^[a-z][\w-]*$/.test(cid) && document.getElementById(cid);
      var text = ref ? ref.textContent.trim() : el.dataset.copy || (el.closest('.codeblock') || el).textContent.trim();
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(function () { toast('Copied'); });
    } else if (el.dataset.href && !e.target.closest('a,button,input,select,label,textarea')) {
      if (e.ctrlKey || e.metaKey) window.open(el.dataset.href); else location.href = el.dataset.href;
    }
  });
  document.addEventListener('keydown', function (e) {
    var k = palette();
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      openPalette();
    } else if (e.key === 'Escape') {
      closePops();
      root.classList.remove('nav-open');
    } else if (k && k.classList.contains('open')) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); movePalette(e.key === 'ArrowDown' ? 1 : -1); }
      else if (e.key === 'Enter') {
        var s = k.querySelector('.pop-item.sel:not(.hidden)');
        if (s) { e.preventDefault(); location.href = s.getAttribute('href'); }
      }
    } else if (e.key === 'Enter' && e.target.matches && e.target.matches('tr[data-href]')) {
      location.href = e.target.dataset.href;
    }
  });
  window.addEventListener('hashchange', tabFromHash);
})();

/* data-confirm="<question>" on a form: ask before submitting. */
document.addEventListener("submit", function (e) {
  var msg = e.target.getAttribute && e.target.getAttribute("data-confirm");
  if (msg && !window.confirm(msg)) e.preventDefault();
});

/* AI boxes: ask for a text, then poll until the local model has written it.
   The HTML in `html` is escaped server-side (ai.render_md), only a tiny tag subset. */
(function () {
  var PREFIX = (function () { var m = /^\/s\/([^/]+)/.exec(location.pathname); return m ? m[0] : ""; })();   // "/s/<slug>" on a server page
  function state(v) {
    var how = (v.html ? "Updating" : "Being written") + " automatically, it shows up here by itself";
    if (v.status === "pending") return how + (v.queue ? " (about " + v.queue + " min, " + v.queue + " in line)" : "") + "…";
    if (v.status === "running") return how + " (about a minute)…";
    if (v.status === "error") return "Failed: " + v.error;
    if (v.status === "done") return "Written " + v.done_at.slice(0, 16).replace("T", " ") + " UTC" + (v.seconds ? " in " + Math.round(v.seconds) + " s" : "");
    return "Not written yet.";
  }
  function show(box, v) {
    box.dataset.aiStatus = v.status;
    var busy = v.status === "pending" || v.status === "running";
    box.querySelector("[data-ai-state]").textContent = state(v);
    var body = box.querySelector("[data-ai-body]");
    if (v.html) body.innerHTML = v.html;
    else if (busy) body.innerHTML = '<div class="aiwait"><i></i><i></i><i></i></div>';
    var meta = box.querySelector("[data-ai-meta]");
    if (meta && v.meta_html !== undefined) meta.innerHTML = v.meta_html;   /* escaped server-side (ai.meta_html) */
    var btn = box.querySelector("[data-ai-form] button");
    if (btn) {
      btn.hidden = busy; btn.disabled = false;
      if (v.status === "done") btn.textContent = "Write again"; else if (v.status === "error") btn.textContent = "Try again";
      box.querySelector("[data-ai-form] input[name=force]").value = busy ? "0" : "1";
    }
    if (busy) setTimeout(function () { poll(box); }, 4000);
    else if (v.status === "done" && box.dataset.aiReload === "done" && box.dataset.aiWas === "busy") location.reload();
    else if (v.status === "done" && v.choice && v.choice !== "none" && box.dataset.aiReload !== "no") location.reload();
    if (busy) box.dataset.aiWas = "busy";
  }
  function poll(box) {
    fetch(PREFIX + "/ai/note?key=" + encodeURIComponent(box.dataset.aiKey), { headers: { Accept: "application/json" } })
      .then(function (r) { return r.ok ? r.json() : Promise.reject(r.status); })
      .then(function (v) { show(box, v); })
      .catch(function () { setTimeout(function () { poll(box); }, 15000); });
  }
  document.addEventListener("submit", function (e) {
    var form = e.target.closest && e.target.closest("[data-ai-form]");
    if (!form || e.defaultPrevented) return;
    e.preventDefault();
    var box = form.closest("[data-ai-key]");
    form.querySelector("button").disabled = true;
    fetch(form.action, { method: "POST", body: new FormData(form), headers: { Accept: "application/json" } })
      .then(function (r) { return r.ok ? r.json() : r.status === 429 ? r.json().then(function (j) { return Promise.reject(j.error); }) : Promise.reject(r.status); })
      .then(function (v) { show(box, v); })
      .catch(function (err) {
        box.querySelector("[data-ai-state]").textContent = typeof err === "string" ? err : "Could not reach Sentinel, reload the page.";
        form.querySelector("button").disabled = false;
      });
  });
  document.querySelectorAll("[data-ai-key]").forEach(function (box) {
    if (box.dataset.aiStatus === "pending" || box.dataset.aiStatus === "running") setTimeout(function () { poll(box); }, 3000);
  });
})();

/* side panels (drawers): a link with data-drawer="<id>" opens the panel instead of leaving the page, so a
   half-filled form stays as it is; without JS the link opens its page. Esc, the backdrop or × close it. */
(function () {
  let last = null;
  function open(d) {
    last = document.activeElement; d.hidden = false;
    requestAnimationFrame(() => { d.classList.add('open'); const b = d.querySelector('.drawer-h [data-drawer-close]'); if (b) b.focus(); });
    document.body.classList.add('drawer-on');
  }
  function close(d) {
    if (!d || d.hidden) return;
    d.classList.remove('open'); document.body.classList.remove('drawer-on');
    setTimeout(() => { d.hidden = true; }, 220);
    if (last) last.focus();
  }
  document.addEventListener('click', (e) => {
    const a = e.target.closest('[data-drawer]');
    if (a) { const d = document.getElementById(a.dataset.drawer); if (d) { e.preventDefault(); open(d); } return; }
    const c = e.target.closest('[data-drawer-close]');
    if (c) close(c.closest('.drawer'));
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(document.querySelector('.drawer.open')); });
})();
