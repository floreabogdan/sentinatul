#!/usr/bin/env node
// Screenshots of the local Sentinel copy → docs/presentation/build/shots/<id>.webp
//
//   node docs/presentation/scripts/capture.mjs [--only id,id] [--png]
//
// Needs the local app on http://127.0.0.1:8191 (copy of the live database; see docs/presentation/README.md)
// and the user `demo` (admin, only in the copy). The TOTP secret is read from
// .superpowers/live-data/demo-totp.txt or build/auth/totp-secret; if `demo` still has to set up 2FA, the secret
// shown on the setup page is read and saved to build/auth/totp-secret. The session is kept in
// build/auth/state.json, so later runs skip the login.
//
// src/shots.json entries: { id, path, follow?, selector?, clip?, scroll?, hide?, mark?, wait? }
//   path      page to open (must answer 200)
//   follow    CSS selector of a link on `path` to open instead (keeps real IPs/ids out of git), or
//             { selector, pattern, to }: group 1 of `pattern` matched on the link's href replaces {} in `to`
//   selector  crop to this element (must exist)            clip  {x, y, width, height} in CSS px
//   scroll    selector to scroll to the top of the window before the shot
//   hide      selectors to hide (e.g. a toast)
//   mark      [{ selector | x,y,w,h , shape: "box"|"circle" }]: a red frame over what the slide talks about
// The window is 1600×1000 CSS px at deviceScaleFactor 2; PNG → WebP (0.92) happens in the same Chromium,
// because neither cwebp nor PIL is installed. --png also keeps build/shots/<id>.png for review.
import { createRequire } from "node:module";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const docs = resolve(here, "..");
const repo = resolve(docs, "../..");
const build = join(docs, "build");
const require = createRequire(import.meta.url);
let pw;
try { pw = require("playwright-core"); } catch {
  pw = require("/home/alix/.local/lib/node_modules/@playwright/cli/node_modules/playwright-core");
}

const BASE = process.env.SENTINEL_URL || "http://127.0.0.1:8191";
const USER = "demo", PASSWORD = "demo-prezentare-2026";
const args = process.argv.slice(2);
const only = args.includes("--only") ? args[args.indexOf("--only") + 1].split(",") : null;
const keepPng = args.includes("--png");

// ---------- TOTP (RFC 6238: SHA-1, 30 s, 6 digits) ----------
function base32(s) {
  const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "", out = [];
  for (const c of s.replace(/[\s=]/g, "").toUpperCase()) bits += abc.indexOf(c).toString(2).padStart(5, "0");
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function totp(secret, t = Date.now()) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = createHmac("sha1", base32(secret)).update(counter).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}
const secretFiles = [join(build, "auth/totp-secret"), join(repo, ".superpowers/live-data/demo-totp.txt")];
const readSecret = () => secretFiles.filter(existsSync).map((f) => readFileSync(f, "utf8").trim()).find(Boolean);

async function login(page) {
  await page.goto(BASE + "/login");
  await page.fill("input[name=username]", USER);
  await page.fill("input[name=password]", PASSWORD);
  await Promise.all([page.waitForLoadState("load"), page.click("button[type=submit]")]);
  if (page.url().includes("/2fa/setup")) {            // first login: read the secret the page shows
    const text = await page.locator("body").innerText();
    const m = text.match(/\b([A-Z2-7]{4}(?:\s?[A-Z2-7]{4}){3,})\b/);
    if (!m) throw new Error("2FA setup page: no secret found");
    mkdirSync(join(build, "auth"), { recursive: true });
    writeFileSync(secretFiles[0], m[1].replace(/\s/g, ""));
  }
  const secret = readSecret();
  if (!secret) throw new Error("no TOTP secret for demo (build/auth/totp-secret)");
  await page.fill("input[name=code]", totp(secret));
  await Promise.all([page.waitForLoadState("load"), page.click("button[type=submit]")]);
  if (page.url().includes("/login") || page.url().includes("/2fa")) throw new Error(`login failed, ended on ${page.url()}`);
}

// ---------- shots ----------
const shots = JSON.parse(readFileSync(join(docs, "src/shots.json"), "utf8")).filter((s) => !only || only.includes(s.id));
const browser = await pw.chromium.launch({ executablePath: process.env.CHROMIUM || "/usr/bin/chromium" });
const state = join(build, "auth/state.json");
const ctx = await browser.newContext({
  viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 2, reducedMotion: "reduce", bypassCSP: true,  // for the injected style and marks
  locale: "en-GB", timezoneId: "Europe/Bucharest", ...(existsSync(state) ? { storageState: state } : {}),
});
const page = await ctx.newPage();
const converter = await ctx.newPage();     // about:blank: no app CSP in the way of data: images and canvas
mkdirSync(join(build, "shots"), { recursive: true });

const probe = await page.goto(BASE + "/");
if (page.url().includes("/login") || page.url().includes("/2fa") || probe.status() !== 200) {
  await login(page);
  mkdirSync(join(build, "auth"), { recursive: true });
  await ctx.storageState({ path: state });
}

const errors = [];
for (const s of shots) {
  try {
    let res = await page.goto(BASE + s.path, { waitUntil: "networkidle" });
    if (res.status() !== 200) throw new Error(`${s.path} answered ${res.status()}`);
    if (s.follow) {
      const f = typeof s.follow === "string" ? { selector: s.follow } : s.follow;
      let href = await page.locator(f.selector).first().getAttribute("href", { timeout: 3000 }).catch(() => null);
      if (!href) throw new Error(`no link "${f.selector}" on ${s.path}`);
      if (f.pattern) {
        const m = href.match(new RegExp(f.pattern));
        if (!m) throw new Error(`link ${f.selector} does not match ${f.pattern}`);
        href = f.to.replace("{}", m[1]);
      }
      res = await page.goto(new URL(href, BASE + s.path).href, { waitUntil: "networkidle" });
      if (res.status() !== 200) throw new Error(`${href} answered ${res.status()}`);
    }
    await page.addStyleTag({ content: "*,*::before,*::after{animation:none!important;transition:none!important;caret-color:transparent!important}" });
    for (const h of s.hide || []) await page.locator(h).evaluateAll((els) => els.forEach((e) => (e.style.display = "none")));
    if (s.scroll) {
      if (!(await page.locator(s.scroll).count())) throw new Error(`no element "${s.scroll}"`);
      await page.locator(s.scroll).first().evaluate((e) => window.scrollTo(0, e.getBoundingClientRect().top + scrollY - 16));
    }
    if (s.mark) {
      const boxes = [];
      for (const m of s.mark) {
        if (m.selector) {
          const loc = page.locator(m.selector).first();
          if (!(await loc.count())) throw new Error(`mark: no element "${m.selector}"`);
          const b = await loc.evaluate((e) => { const r = e.getBoundingClientRect(); return { x: r.x + scrollX, y: r.y + scrollY, w: r.width, h: r.height }; });
          boxes.push({ ...b, shape: m.shape || "box" });
        } else boxes.push({ x: m.x, y: m.y, w: m.w, h: m.h, shape: m.shape || "box" });
      }
      await page.evaluate((boxes) => {
        for (const b of boxes) {
          const d = document.createElement("div"), pad = 8;
          Object.assign(d.style, {
            position: "absolute", left: b.x - pad + "px", top: b.y - pad + "px", width: b.w + 2 * pad + "px", height: b.h + 2 * pad + "px",
            border: "4px solid #ff5a5b", borderRadius: b.shape === "circle" ? "50%" : "14px", zIndex: 99999, pointerEvents: "none",
            boxShadow: "0 0 0 4px rgba(255,90,91,.25), 0 0 24px rgba(255,90,91,.6)",
          });
          document.body.appendChild(d);
        }
      }, boxes);
    }
    await page.waitForTimeout(s.wait || 150);
    let png;
    if (s.selector) {
      const loc = page.locator(s.selector).first();
      if (!(await loc.count())) throw new Error(`no element "${s.selector}"`);
      png = await loc.screenshot();
    } else png = await page.screenshot(s.clip ? { clip: s.clip, fullPage: true } : {}); // clip in page px
    const webp = await converter.evaluate(async (b64) => {
      const img = new Image();
      img.src = "data:image/png;base64," + b64;
      await img.decode();
      const c = document.createElement("canvas");
      c.width = img.naturalWidth; c.height = img.naturalHeight;
      c.getContext("2d").drawImage(img, 0, 0);
      return c.toDataURL("image/webp", 0.92).split(",")[1];
    }, png.toString("base64"));
    writeFileSync(join(build, "shots", `${s.id}.webp`), Buffer.from(webp, "base64"));
    if (keepPng) writeFileSync(join(build, "shots", `${s.id}.png`), png);
    console.log(`ok ${s.id}`);
  } catch (e) {
    errors.push(`${s.id}: ${e.message.split("\n")[0]}`);
  }
}
await browser.close();
if (errors.length) {
  console.error(`${errors.length} failure(s):\n  ` + errors.join("\n  "));
  process.exit(1);
}
console.log(`${shots.length} shot(s) → ${join(build, "shots")}`);
