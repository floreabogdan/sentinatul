/* Sentinel presentation engine. No libraries; works from file:// with no network.
   Interface (plan Task 2): window.deck = { index, count, step, go(n), next(), prev(), openDetails(), closeDetails() }. */
(() => {
  "use strict";
  const W = 1920, H = 1080;
  const FLOW = [["servere", "Servere"], ["colectare", "Colectare"], ["imbogatire", "Îmbogățire"],
                ["prioritate", "Prioritate"], ["actiune", "Acțiune"]];
  const stage = document.getElementById("stage");
  const glossary = JSON.parse(document.getElementById("glossary").textContent || "{}");

  const slides = [...stage.querySelectorAll(":scope > .slide")];

  // A fragment without data-step appears one press after the previous fragment.
  const steps = slides.map((s) => {
    let last = 0;
    for (const f of s.querySelectorAll(".frag")) {
      const n = parseInt(f.dataset.step, 10);
      last = Number.isInteger(n) && n > 0 ? n : last + 1;
      f.dataset.step = String(last);
    }
    return Math.max(0, ...[...s.querySelectorAll(".frag")].map((f) => +f.dataset.step));
  });

  // prefers-reduced-motion (and check.mjs) get the final state at once: counters show their number, no tweens
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;

  // <div data-dots="12"> → 12 empty <i> (icons, dots); the count usually comes from a {{key}}
  for (const box of stage.querySelectorAll("[data-dots]")) {
    const n = Math.min(parseInt(box.dataset.dots.replace(/\D/g, ""), 10) || 0, 2000);
    const tag = box.querySelector(".hot-tag");   // data-hot="3": cell 3 is marked and carries the tag
    box.append(...Array.from({ length: n }, (_, i) => { const e = document.createElement("i"); e.style.setProperty("--i", i); return e; }));
    const hot = box.dataset.hot !== undefined && box.querySelectorAll("i")[parseInt(box.dataset.hot, 10)];
    if (hot) { hot.classList.add("hot"); if (tag) hot.append(tag); } else if (tag) tag.remove();
  }

  // <span data-count>15.475</span> counts up from 0 each time its slide is entered
  const fmt = (n) => (n >= 10000 ? n.toLocaleString("de-DE") : String(n));   // 15.475, as build.py writes it
  for (const c of stage.querySelectorAll("[data-count]")) c.dataset.count = c.textContent.replace(/\D/g, "");
  function countUp(slide) {
    for (const c of slide.querySelectorAll("[data-count]")) {
      const end = parseInt(c.dataset.count, 10) || 0;
      if (still) { c.textContent = fmt(end); continue; }
      const t0 = performance.now(), dur = Math.min(2200, 900 + end * 4);
      const tick = (t) => {
        const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3);
        c.textContent = fmt(Math.round(end * e));
        if (k < 1 && slides[deck.index] === slide) requestAnimationFrame(tick);
        else c.textContent = fmt(end);
      };
      requestAnimationFrame(tick);
    }
  }

  // ---------- chrome ----------
  const el = (tag, attrs = {}, html = "") => {
    const e = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => e.setAttribute(k, v));
    e.innerHTML = html;
    return e;
  };
  const flow = el("nav", { class: "flowmini", "aria-hidden": "true" },
    FLOW.map(([id, label]) => `<span data-flow="${id}">${label}</span>`).join("<i></i>"));
  const bar = el("footer", { id: "bar" },
    '<div class="progress"></div><span class="chapter"></span>' +
    '<button type="button" class="details-btn" hidden>Detalii · D</button><span class="count"></span>' +
    '<button type="button" class="nav-btn prev" title="Înapoi (←)" aria-label="Înapoi">←</button>' +
    '<button type="button" class="nav-btn next" title="Înainte (→)" aria-label="Înainte">→</button>');
  const details = el("aside", { id: "details", "aria-hidden": "true" },
    '<button type="button" class="close" title="Închide (Esc)">Esc ✕</button><div class="body"></div>');
  const tip = el("div", { id: "tip", role: "tooltip" });
  stage.append(flow, bar, details, tip);

  const deck = {
    index: 0, step: 0, count: slides.length,
    go, next, prev, openDetails, closeDetails,
  };
  window.deck = deck;

  function render() {
    const s = slides[deck.index];
    slides.forEach((x, i) => x.classList.toggle("active", i === deck.index));
    s.querySelectorAll(".frag").forEach((f) => f.classList.toggle("on", +f.dataset.step <= deck.step));
    const where = s.dataset.flow;
    flow.style.display = where ? "" : "none";
    flow.querySelectorAll("span").forEach((x) => x.classList.toggle("here", x.dataset.flow === where));
    bar.querySelector(".chapter").textContent = s.dataset.chapter || "";
    bar.querySelector(".count").textContent = `${deck.index + 1} / ${slides.length}`;
    bar.querySelector(".progress").style.width = `${((deck.index + 1) / slides.length) * 100}%`;
    bar.querySelector(".details-btn").hidden = !s.querySelector("aside.details");
    stage.classList.toggle("bare", s.hasAttribute("data-bare"));
    const hash = "#" + (deck.index + 1);
    if (location.hash !== hash) history.replaceState(null, "", hash);
  }

  let entered = -1;
  function go(n, step = 0) {
    n = Number.isInteger(n) ? n : 0;
    deck.index = Math.min(Math.max(n, 0), deck.count - 1);
    if (deck.index !== entered) { entered = deck.index; countUp(slides[deck.index]); }
    deck.step = Math.min(Math.max(step, 0), steps[deck.index]);
    closeDetails();
    hideTip();
    render();
  }
  // After the last step the details panel opens by itself; the next press leaves the slide.
  // Back with the panel open only closes it.
  function next() {
    const open = detailsOpen();
    if (open) closeDetails();
    if (deck.step < steps[deck.index]) { deck.step++; render(); }
    else if (!open && slides[deck.index].querySelector("aside.details")) openDetails();
    else if (deck.index < deck.count - 1) go(deck.index + 1);
  }
  function prev() {
    if (detailsOpen()) closeDetails();
    else if (deck.step > 0) { deck.step--; render(); }
    else if (deck.index > 0) go(deck.index - 1, steps[deck.index - 1]);
  }

  function openDetails() {
    const aside = slides[deck.index].querySelector("aside.details");
    if (!aside) return;
    details.querySelector(".body").innerHTML = aside.innerHTML;
    details.querySelectorAll("dfn[data-term]").forEach((d) => { d.tabIndex = 0; });
    details.scrollTop = 0;
    hideTip();
    details.classList.add("open");
    details.setAttribute("aria-hidden", "false");
  }
  function closeDetails() {
    hideTip();
    details.classList.remove("open");
    details.setAttribute("aria-hidden", "true");
  }
  const detailsOpen = () => details.classList.contains("open");

  // ---------- hash ----------
  // "#5" → slide 5; "#999" → last; "#0", "#abc", "" → first.
  function fromHash() {
    const m = /^#(\d+)$/.exec(location.hash);
    const n = m ? parseInt(m[1], 10) : 0;
    return n >= 1 ? n - 1 : 0;
  }
  window.addEventListener("hashchange", () => { if (fromHash() !== deck.index) go(fromHash()); });

  // ---------- input ----------
  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    switch (e.key) {
      case "ArrowRight": case " ": case "PageDown": case "ArrowDown":
        next(); break;
      case "ArrowLeft": case "PageUp": case "ArrowUp":
        prev(); break;
      case "Home": go(0); break;
      case "End": go(deck.count - 1); break;
      case "f": case "F":
        if (document.fullscreenElement) document.exitFullscreen();
        else document.documentElement.requestFullscreen?.().catch(() => {});
        break;
      case "d": case "D": detailsOpen() ? closeDetails() : openDetails(); break;
      case "Escape": closeDetails(); hideTip(); break;
      default: return;
    }
    e.preventDefault();
  });
  stage.addEventListener("click", (e) => {
    if (e.target.closest("a, button, dfn, #details, #bar, [data-noclick]")) return;
    next();
  });
  bar.querySelector(".details-btn").addEventListener("click", () => (detailsOpen() ? closeDetails() : openDetails()));
  bar.querySelector(".nav-btn.prev").addEventListener("click", prev);
  bar.querySelector(".nav-btn.next").addEventListener("click", next);
  details.querySelector(".close").addEventListener("click", closeDetails);

  // ---------- glossary tooltips ----------
  function showTip(target) {
    const g = glossary[target.dataset.term];
    if (!g) return;
    tip.innerHTML = "";
    const b = document.createElement("b"); b.textContent = g.label;
    tip.append(b, document.createTextNode(g.text));
    const scale = parseFloat(stage.style.getPropertyValue("--scale")) || 1;
    const sr = stage.getBoundingClientRect(), r = target.getBoundingClientRect();
    tip.classList.add("on");
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    let x = (r.left - sr.left) / scale, y = (r.bottom - sr.top) / scale + 14;
    if (y + th > H - 72) y = (r.top - sr.top) / scale - th - 14;
    x = Math.min(Math.max(x, 24), W - tw - 24);
    tip.style.left = `${x}px`;
    tip.style.top = `${Math.max(y, 24)}px`;
  }
  function hideTip() { tip.classList.remove("on"); }
  // Delegated, so the terms copied into the details panel work too.
  for (const d of stage.querySelectorAll("dfn[data-term]")) d.tabIndex = 0;
  const term = (e) => e.target.closest?.("dfn[data-term]");
  stage.addEventListener("mouseover", (e) => { const d = term(e); if (d) showTip(d); });
  stage.addEventListener("mouseout", (e) => { const d = term(e); if (d && !d.contains(e.relatedTarget)) hideTip(); });
  stage.addEventListener("focusin", (e) => { const d = term(e); if (d) showTip(d); });
  stage.addEventListener("focusout", (e) => { if (term(e)) hideTip(); });
  stage.addEventListener("click", (e) => { const d = term(e); if (d) showTip(d); });
  details.addEventListener("scroll", hideTip);

  // ---------- scaling: the 1920×1080 stage fits any window, letterboxed ----------
  function fit() { stage.style.setProperty("--scale", String(Math.min(innerWidth / W, innerHeight / H))); }
  window.addEventListener("resize", fit);
  fit();
  go(fromHash());
})();
