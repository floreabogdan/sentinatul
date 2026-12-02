// Sentinel landing page: scroll reveal, counters, the AI typing line, the nav's glass on scroll, the card glow.
// Loaded in <head> without defer so the "js" class is on <html> before the first paint (no flash of the
// hidden-until-revealed elements). No network, no storage; everything is decoration.
(function () {
  "use strict";
  var root = document.documentElement;
  root.classList.add("js");
  var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function count(el) {
    var end = parseInt(el.getAttribute("data-count"), 10) || 0;
    if (still) { el.textContent = end; return; }
    var t0 = null, dur = 1400;
    function tick(t) {
      if (t0 === null) t0 = t;
      var k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3);
      el.textContent = Math.round(end * e);
      if (k < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  function type(el) {
    var text = el.getAttribute("data-type") || "";
    if (still) { el.textContent = text; return; }
    var i = 0;
    el.classList.add("typing");
    (function next() {
      i += 1 + (Math.random() < 0.3 ? 1 : 0);
      el.textContent = text.slice(0, i);
      if (i < text.length) setTimeout(next, 18 + Math.random() * 30);
      else setTimeout(function () { el.classList.remove("typing"); }, 1800);
    })();
  }

  function reveal(el) {
    if (el.classList.contains("in")) return;
    el.classList.add("in");
    el.querySelectorAll("[data-count]").forEach(count);
    el.querySelectorAll("[data-type]").forEach(function (p) { setTimeout(function () { type(p); }, 500); });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var items = document.querySelectorAll(".rv");
    if (!("IntersectionObserver" in window)) { items.forEach(reveal); }
    else {
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) { if (e.isIntersecting) { reveal(e.target); io.unobserve(e.target); } });
      }, { rootMargin: "0px 0px -12% 0px", threshold: 0.12 });
      items.forEach(function (el) { io.observe(el); });
    }

    var nav = document.querySelector("[data-nav]");
    function onScroll() { if (nav) nav.classList.toggle("scrolled", window.scrollY > 24); }
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();

    if (!still) {
      document.querySelectorAll(".card").forEach(function (c) {
        c.addEventListener("pointermove", function (ev) {
          var r = c.getBoundingClientRect();
          c.style.setProperty("--mx", (ev.clientX - r.left) + "px");
          c.style.setProperty("--my", (ev.clientY - r.top) + "px");
        });
      });
    }
  });
})();
