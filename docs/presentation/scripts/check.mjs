// Render checks for the built presentation (plan Task 2):
//   node docs/presentation/scripts/check.mjs [build/sentinel-prezentare.html]
// 1. zero network requests; 2. at 1920×1080, 1366×768, 1024×768 nothing leaves the stage, no scroll,
// slide text ≥ 24 px; 3. navigation (#n, steps, prev, D/Esc); 4. mail HTML leaves the deck's style alone.
// Writes build/check/<w>x<h>/NN.png. Exit 0 = every check passed.
import { createRequire } from "node:module";
import { mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
function loadPlaywright() {
  const candidates = ["playwright-core",
    "/home/alix/.local/lib/node_modules/@playwright/cli/node_modules/playwright-core",
    ...(process.env.NODE_PATH || "").split(":").filter(Boolean).map((p) => join(p, "playwright-core"))];
  for (const c of candidates) { try { return require(c); } catch { /* next */ } }
  throw new Error("playwright-core not found; set NODE_PATH to the folder that contains it");
}
const { chromium } = loadPlaywright();

const HERE = dirname(fileURLToPath(import.meta.url));
const BUILD = resolve(HERE, "..", "build");
const file = resolve(process.argv[2] || join(BUILD, "sentinel-prezentare.html"));
const url = pathToFileURL(file).href;
const VIEWPORTS = [[1920, 1080], [1366, 768], [1024, 768]];
const failures = [];
const fail = (where, what) => failures.push(`${where}: ${what}`);
let blocked = 0;

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || "/usr/bin/chromium" });

async function open(width, height, hash = "#1") {
  const ctx = await browser.newContext({ viewport: { width, height }, reducedMotion: "reduce" });
  await ctx.route("**/*", (route) => {
    const u = route.request().url();
    if (u.startsWith("file:") || u.startsWith("data:")) return route.continue();
    blocked++;
    fail("network", u);
    return route.abort();
  });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fail(`${width}x${height} js`, e.message));
  page.on("console", (m) => { if (m.type() === "error") fail(`${width}x${height} console`, m.text()); });
  await page.goto(url + hash);
  await page.waitForFunction(() => window.deck && document.fonts.status === "loaded");
  return { ctx, page };
}

// ---------- 2. layout on every slide, every viewport, all steps shown ----------
let bodyBg = null;
for (const [w, h] of VIEWPORTS) {
  const { ctx, page } = await open(w, h);
  await page.addStyleTag({ content: "*,*::before,*::after{animation:none!important;transition:none!important}" });
  const count = await page.evaluate(() => deck.count);
  const dir = join(BUILD, "check", `${w}x${h}`);
  mkdirSync(dir, { recursive: true });
  for (let i = 0; i < count; i++) {
    const r = await page.evaluate((i) => {
      deck.go(i, 1e9);
      const stage = document.getElementById("stage").getBoundingClientRect();
      const slide = document.querySelectorAll("#stage > .slide")[i];
      const out = [], small = [];
      const name = (e) => e.tagName.toLowerCase() + (e.id ? "#" + e.id : "") +
        (e.className && typeof e.className === "string" ? "." + e.className.trim().split(/\s+/).join(".") : "") +
        ` "${(e.textContent || "").trim().slice(0, 40)}"`;
      for (const e of slide.querySelectorAll("*")) {
        if (e.closest("aside.details")) continue;
        const b = e.getBoundingClientRect();
        if (b.width === 0 && b.height === 0) continue;
        if (b.left < stage.left - 1 || b.top < stage.top - 1 || b.right > stage.right + 1 || b.bottom > stage.bottom + 1)
          out.push("outside the stage: " + name(e));
        // a box whose child boxes spill out of it (they then overlap whatever sits next to it); text lines are
        // not measured: tight line-heights make glyphs overhang by design
        if (b.height > 0 && e.children.length && !e.closest("svg, figure, .shot") && getComputedStyle(e).overflow === "visible") {
          for (const k of e.children) {
            const c = k.getBoundingClientRect();
            if (c.width && c.height && getComputedStyle(k).display !== "inline" && (c.top < b.top - 4 || c.bottom > b.bottom + 4 || c.left < b.left - 4 || c.right > b.right + 4)) {
              out.push(`${name(k)} spills out of ${name(e)}`);
              break;
            }
          }
        }
        const ownText = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
        if (ownText && !e.closest(".details, figure, .shot, cite") && parseFloat(getComputedStyle(e).fontSize) < 24)
          small.push(`${name(e)} ${getComputedStyle(e).fontSize}`);
      }
      return {
        out, small,
        scroll: document.scrollingElement.scrollHeight > innerHeight || document.scrollingElement.scrollWidth > innerWidth,
        hasMail: !!slide.querySelector("iframe.mail-frame"),
        bg: getComputedStyle(document.body).backgroundColor,
      };
    }, i);
    const where = `slide ${i + 1} @ ${w}x${h}`;
    r.out.forEach((e) => fail(where, e));
    if (w === 1920) r.small.forEach((e) => fail(where, `text under 24px: ${e}`));
    if (r.scroll) fail(where, "page scrolls");
    // ---------- 4. a mail's own CSS must not reach the deck ----------
    if (bodyBg === null) bodyBg = r.bg;
    if (r.hasMail && r.bg !== bodyBg) fail(where, `body background changed to ${r.bg} (was ${bodyBg})`);
    if (r.hasMail) await page.waitForTimeout(150);   // let the srcdoc paint before the screenshot
    await page.screenshot({ path: join(dir, `${String(i + 1).padStart(2, "0")}.png`) });
  }
  await ctx.close();
}

// ---------- 3. navigation ----------
async function indexAfterLoad(hash) {
  const { ctx, page } = await open(1920, 1080, hash);
  const r = await page.evaluate(() => ({ index: deck.index, count: deck.count }));
  await ctx.close();
  return r;
}
{
  const n2 = await indexAfterLoad("#2");
  if (n2.count >= 2 && n2.index !== 1) fail("nav #2", `index ${n2.index}, expected 1`);
  const n999 = await indexAfterLoad("#999");
  if (n999.index !== n999.count - 1) fail("nav #999", `index ${n999.index}, expected ${n999.count - 1}`);
  for (const h of ["#abc", "#0", ""]) {
    const r = await indexAfterLoad(h);
    if (r.index !== 0) fail(`nav ${h || "(no hash)"}`, `index ${r.index}, expected 0`);
  }

  const { ctx, page } = await open(1920, 1080);
  const s = await page.evaluate(() => {
    const slides = [...document.querySelectorAll("#stage > .slide")];
    const maxStep = (el) => Math.max(0, ...[...el.querySelectorAll(".frag")].map((f) => +f.dataset.step));
    return { stepped: slides.findIndex((x, i) => maxStep(x) >= 2 && x.querySelector("aside.details") && i < slides.length - 1),
             plain: slides.findIndex((x, i) => !x.querySelector("aside.details") && i < slides.length - 1),
             termInDetails: slides.findIndex((x) => x.querySelector("aside.details dfn[data-term]")),
             withDetails: slides.findIndex((x) => x.querySelector("aside.details")) };
  });
  if (s.stepped < 0) fail("nav", "no slide with 2 steps followed by another slide to test with");
  else {
    // every press first reveals the next step; after the last one the details panel opens by itself;
    // the next press changes the slide; prev() from the following slide comes back with every step shown
    // (panel closed); prev() with the panel open only closes it
    const r = await page.evaluate((i) => {
      const open = () => (document.getElementById("details").classList.contains("open") ? 1 : 0);
      deck.go(i);
      const max = Math.max(...[...document.querySelectorAll("#stage > .slide")[i].querySelectorAll(".frag")].map((f) => +f.dataset.step));
      const seen = [[deck.index, deck.step, open()]];
      for (let k = 0; k <= max + 1; k++) { deck.next(); seen.push([deck.index, deck.step, open()]); }
      deck.prev(); seen.push([deck.index, deck.step, open()]);
      deck.next(); seen.push([deck.index, deck.step, open()]);
      deck.prev(); seen.push([deck.index, deck.step, open()]);
      return { seen, max };
    }, s.stepped);
    const i = s.stepped;
    const want = [...Array.from({ length: r.max + 1 }, (_, k) => [i, k, 0]), [i, r.max, 1], [i + 1, 0, 0], [i, r.max, 0],
                  [i, r.max, 1], [i, r.max, 0]];
    if (JSON.stringify(r.seen) !== JSON.stringify(want)) fail("nav steps", `got ${JSON.stringify(r.seen)}, expected ${JSON.stringify(want)}`);
    const hash = await page.evaluate(() => location.hash);
    if (hash !== `#${i + 1}`) fail("nav hash", `location.hash ${hash}, expected #${i + 1}`);
  }
  if (s.withDetails < 0) fail("nav", "no slide with aside.details to test D with");
  else {
    await page.evaluate((i) => deck.go(i), s.withDetails);
    await page.keyboard.press("d");
    if (!await page.evaluate(() => document.getElementById("details").classList.contains("open"))) fail("nav D", "panel did not open");
    await page.keyboard.press("Escape");
    if (await page.evaluate(() => document.getElementById("details").classList.contains("open"))) fail("nav Esc", "panel did not close");
    await page.keyboard.press("d");
    await page.keyboard.press("ArrowRight");
    const after = await page.evaluate(() => ({ open: document.getElementById("details").classList.contains("open"), index: deck.index, step: deck.step }));
    if (after.open || (after.index === s.withDetails && after.step === 0)) fail("nav arrow", `→ with the panel open must close it and move on; got ${JSON.stringify(after)}`);
  }
  if (s.plain >= 0) {
    // a slide without a details panel goes straight to the next slide after its last step
    const r = await page.evaluate((i) => { deck.go(i, 99); deck.next(); return deck.index; }, s.plain);
    if (r !== s.plain + 1) fail("nav plain", `slide ${s.plain + 1} without details: next went to index ${r}`);
  }
  // on-screen arrows in the bar
  {
    await page.evaluate((i) => deck.go(i, 0), s.stepped);
    await page.click("#bar .nav-btn.next");
    const a = await page.evaluate(() => [deck.index, deck.step]);
    await page.click("#bar .nav-btn.prev");
    const b = await page.evaluate(() => [deck.index, deck.step]);
    if (a[1] !== 1 || b[1] !== 0 || a[0] !== s.stepped || b[0] !== s.stepped) fail("nav buttons", `→ gave ${a}, ← gave ${b}`);
  }
  // glossary tooltip also works on the terms inside the details panel
  if (s.termInDetails >= 0) {
    await page.evaluate((i) => { deck.go(i, 99); deck.openDetails(); }, s.termInDetails);
    await page.waitForTimeout(500);
    await page.hover("#details dfn[data-term]");
    const on = await page.evaluate(() => {
      const t = document.getElementById("tip"), z = (e) => +getComputedStyle(e).zIndex || 0;
      return t.classList.contains("on") && t.textContent.length > 0 && z(t) > z(document.getElementById("details"));
    });
    if (!on) fail("nav tooltip", "hovering a term in the details panel shows no visible tooltip");
  }
  await ctx.close();
}

await browser.close();
// ---------- 1. network ----------
console.log(`network requests outside file:/data: ${blocked}`);
if (failures.length) {
  console.log(`${failures.length} failure(s):`);
  failures.forEach((f) => console.log("  " + f));
  process.exit(1);
}
console.log(`ok: ${file}`);
