# Prezentarea Sentinel: plan de construcție

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** o prezentare web într-un singur fișier HTML offline, cu 26 de slide-uri plus anexă, care explică Sentinel unui public mixt. Folosește capturi reale de pe redwood-staging și mailuri reale.

**Architecture:** în git intră doar sursele din `docs/presentation/`: câte un fragment HTML pe slide, un CSS, un JS fără dependențe, glosarul, manifestele pentru capturi și mailuri, plus scripturile. Datele reale se generează în `docs/presentation/build/`, care e ignorat de git: cifre din copia bazei, capturi făcute cu Playwright din aplicația locală, mailuri din mbox-ul Thunderbird. `build.py` le pune pe toate într-un singur fișier. Dacă îi lipsește ceva, se oprește și listează ce lipsește.

**Tech Stack:** Python 3 doar cu biblioteca standard (din `.venv`, pentru `sentinel.db` din teste), Node 26 + `playwright-core` (cel din `/home/alix/.local/lib/node_modules/@playwright/cli/node_modules`, cu `NODE_PATH`) și Chromium-ul sistemului `/usr/bin/chromium`. HTML/CSS/JS simplu, fără librării.

**Spec:** `docs/superpowers/specs/2026-11-27-prezentare-design.md`. Citește-l întreg înainte de primul task.

## Global Constraints

- Textele sunt în română, cu diacritice (ș ț ă î â). O idee pe slide, fără paragrafe. Fiecare termen tehnic e explicat la hover și în glosar.
- Paleta (`sentinel/static/v2/app.css:8-11`): `--bg #080c17`, `--bg2 #0b1120`, `--panel #0f1628`, `--line #1d2842`, `--text #e8edf6`, `--muted #8592ab`, `--brand #ed4142` / `#ff5a5b`, `--p1 #ff4d5e`, `--p2 #ff9a3c`, `--p3 #f2c94c`, `--p4 #5d7bb5`, `--ok #2dd4a7`. Fontul Inter vine din `sentinel/static/fonts/inter-var.woff2` și e inclus în fișier. Pentru ID-uri, IP-uri și comenzi se folosește un font mono.
- Scena e de 1920×1080, scalată cu `transform` și fără bare de derulare. Textul de pe slide are minim 24 px pe scenă. Panoul de detalii poate avea text mai mic.
- Traseul principal are **26 de slide-uri** (~22 min, ~50 s/slide), plus o anexă cu glosarul. Ce nu încape în slide-uri merge în panoul de detalii, nu în slide-uri noi.
- Serverul vedetă e **redwood-staging** (slug `redwood-staging`, nume afișat `aspen-preview-example`). Celelalte servere apar doar pe Fleet, „Urgent everywhere”, „Where do we run…” și pe hartă.
- Date reale (IP-uri, conținut de mail, numărători) **nu apar în fișierele din git**. Ele vin din `build/data.json`, `build/shots/` și `build/mails/`. În surse pot apărea doar ID-uri CVE, nume de servere și funcții, și reguli din cod.
- Fișierul final nu face nicio cerere de rețea. Nu se modifică nimic în aplicația Sentinel. Nu se adaugă dependențe în `requirements*.txt`.
- Când README-ul și codul spun lucruri diferite, câștigă codul. Fiecare regulă din panoul de detalii are sursa notată cu fișier și linie.
- Testele Python stau în `docs/presentation/tests/test_deck_*.py` și sunt ermetice: nu citesc `build/`, copia bazei sau Thunderbird. Pipeline-ul rulează `python -m pytest` din rădăcină și le colectează și pe ele (`ci-pipeline.yml:43`).

## Review Focus

1. **Ce lipsește se raportează, nu se ascunde.** Un `{{cheie}}` fără valoare, o captură, un mail sau un termen de glosar lipsă trebuie să oprească build-ul și să listeze toate lipsurile. Nu se acceptă un slide gol sau un text literal `{{p1_open}}` în fața managerului. Test: `test_build_reports_every_missing_reference` (Task 1).
2. **Prezentarea merge fără internet, pe laptopul de prezentare.** Nu pleacă nicio cerere spre CDN, fonturi externe sau imagini remote din mailuri. Test: `check.mjs` blochează rețeaua și numără cererile (Task 2). Pentru mailuri, `test_export_strips_remote_resources` (Task 6).
3. **Proiectorul are alt raport decât 16:9** (1024×768, 1366×768, fereastră redimensionată). Scena e încadrată cu benzi negre și nimic nu iese din ea. Test: viewport-urile din `check.mjs` (Task 2).
4. **Refresh pe `#n` ciudat.** `#5` duce la slide-ul 5. `#999` duce la ultimul slide, `#abc` și `#0` la primul. Înapoi de pe slide-ul N+1 ajungi pe N cu toți pașii afișați. Test: `check.mjs` (Task 2).
5. **HTML-ul unui mail nu strică pagina.** CSS-ul sau scripturile din mail nu ajung în deck, pentru că mailul e afișat într-un `iframe` cu `srcdoc` și `sandbox`. Imaginile `cid:` sunt incluse în fișier. Test: `test_export_inlines_cid_images` (Task 6) și o verificare în `check.mjs` că stilul deck-ului rămâne neschimbat pe slide-urile cu mail.

---

## Structura fișierelor

```
docs/presentation/
  README.md              cum se regenerează (comenzile din Task 12), ce nu intră în git
  inventory.md           funcție → slide/panou → sursă din cod (Task 5)
  src/
    index.html           scheletul: <main id="stage">, bara de progres, capitolul, panoul D, {{SLIDES}}
    deck.css             paletă, tipografie, layout-uri reutilizabile (.split, .big-number, .cards, .shot, .mail)
    deck.js              motorul: navigare, #n, fragmente, panou D, glosar, scalare, harta fluxului
    glossary.json        { "cve": {"label": "CVE", "text": "..."} , ... }
    shots.json           [{ "id", "path", "clip"?, "selector"?, "mark"?: [{x,y,w,h}] }]
    mails.json           [{ "id", "message_id", "folder" }]
    slides/NN-slug.html  câte o <section class="slide"> pe fișier, NN = 01..26, 99-glosar
  scripts/
    build.py             asamblează build/sentinel-prezentare.html
    extract_data.py      copia bazei → build/data.json
    export_mails.py      mbox Thunderbird → build/mails/<id>.html
    capture.mjs          aplicația locală → build/shots/<id>.webp
    check.mjs            verifică randarea, navigarea, rețeaua; PNG-uri în build/check/
  tests/test_deck_build.py, test_deck_extract.py, test_deck_mails.py
  build/                 (ignorat de git)
```

**Formatul unui slide** (pe el se bazează toate task-urile):

```html
<section class="slide" data-chapter="Ce e vulnerabil" data-flow="prioritate">
  <h2>…</h2>
  <p class="frag">apare la prima apăsare</p>
  <p class="frag" data-step="2">apare la a doua</p>
  <dfn data-term="kev">KEV</dfn> · {{p1_open_fleet}} · <img data-shot="vuln-list" alt="…">
  <figure data-mail="p1-alert"></figure>
  <aside class="details"><h3>Regula exactă</h3>… <cite>sentinel/rules.py:NN</cite></aside>
</section>
```

`data-flow` ia una din valorile `servere|colectare|imbogatire|prioritate|actiune`. Când există, colțul slide-ului arată harta mică a fluxului cu „ești aici”.

---

### Task 1: Asamblarea (`build.py`) și `.gitignore`

**Files:**
- Create: `docs/presentation/scripts/build.py`, `docs/presentation/tests/test_deck_build.py`, `docs/presentation/src/index.html` (schelet minim)
- Modify: `.gitignore` (adaugă `docs/presentation/build/`)

**Interfaces:**
- Produces:
  - `class BuildError(Exception)` cu atributul `missing: list[str]`, de forma `"placeholder:p1_open"`, `"shot:vuln-list"`, `"mail:p1-alert"`, `"term:kev"`.
  - `build(src: Path, build_dir: Path, out: Path) -> Path`:
    - citește `src/index.html`, `src/slides/*.html` (sortate după nume), `deck.css`, `deck.js`, `glossary.json`, fontul și logo-ul din `sentinel/static/`;
    - înlocuiește `{{cheie}}` din `build_dir/data.json` (escapat HTML);
    - transformă `<img data-shot="id">` în `src="data:image/webp;base64,…"` din `build_dir/shots/id.webp`;
    - transformă `<figure data-mail="id">` în `<iframe sandbox srcdoc="…">` din `build_dir/mails/id.html`;
    - verifică că fiecare `data-term` există în glosar;
    - pune glosarul ca JSON în pagină și scrie `out`.
  - CLI: `python docs/presentation/scripts/build.py`, cu valorile implicite `src=docs/presentation/src`, `build_dir=docs/presentation/build`, `out=build_dir/sentinel-prezentare.html`. Codul de ieșire 1 tipărește lista `missing`.

- [ ] **Step 1: Scrie testele, care trebuie să pice.** Fiecare test își creează în `tmp_path` un `src/` și un `build/` minime.
  - `test_build_inlines_everything`: un slide cu `{{n}}`, `data-shot="a"`, `data-mail="m"`, `data-term="cve"`, plus `data.json` `{"n": 12}`. Ieșirea conține `12`, `data:image/webp;base64,`, `<iframe` cu `sandbox` și `srcdoc`, nu conține `{{` și nu conține `http://` sau `https://` în atributele `src=` și `href=` ale deck-ului.
  - `test_build_reports_every_missing_reference`: lipsesc 2 placeholdere, o captură, un mail și un termen. Se ridică `BuildError`, iar `sorted(e.missing) == ["mail:m", "placeholder:a", "placeholder:b", "shot:s", "term:x"]`. Fișierul `out` nu se scrie.
  - `test_build_escapes_data_values`: `{"n": "<b>"}` apare ca `&lt;b&gt;`.
  - `test_build_orders_slides_by_filename`: `02-b.html` vine după `01-a.html`, chiar dacă au fost create în ordine inversă.
- [ ] **Step 2:** `.venv/bin/python -m pytest docs/presentation/tests/test_deck_build.py -q`. Rezultat așteptat: FAIL (modulul nu există).
- [ ] **Step 3:** Implementează `build.py` după interfața de mai sus. Folosește `re` și `html`, fără parser extern. Strânge toate lipsurile, apoi ridică eroarea o singură dată. Adaugă `docs/presentation/build/` în `.gitignore`.
- [ ] **Step 4:** Același test trebuie să treacă (PASS). Apoi `git check-ignore docs/presentation/build/x` trebuie să tipărească calea.
- [ ] **Step 5:** `git add .gitignore docs/presentation && git commit -m "presentation: single-file build with fail-loud missing references"`

### Task 2: Motorul (`deck.js`, `deck.css`) și verificarea (`check.mjs`)

**Files:**
- Create: `docs/presentation/src/deck.js`, `docs/presentation/src/deck.css`, `docs/presentation/scripts/check.mjs`; completează `src/index.html`
- Create temporar: `src/slides/01-demo.html` … `03-demo.html` (unul cu 2 fragmente, unul cu panou D, unul cu `data-flow`). Le șterge Task 4.

**Interfaces:**
- Consumes: `build()` din Task 1, care pune glosarul în `<script type="application/json" id="glossary">`.
- Produces:
  - `window.deck = { index, count, step, go(n), next(), prev(), openDetails(), closeDetails() }`. `index` începe de la 0 și e sincronizat cu `location.hash = "#" + (index + 1)`.
  - Taste: `→` / `Space` / `PageDown` / click pe scenă = `next` (întâi pașii, apoi slide-ul următor); `←` / `PageUp` = `prev`, care la slide-ul anterior arată toți pașii. `Home` / `End`. `F` = ecran complet, `D` = panoul de detalii, `Esc` = închide panoul. O săgeată apăsată cu panoul deschis îl închide și navighează.
  - Hash invalid → primul slide (`#0`, `#abc`, gol). Hash prea mare → ultimul slide.
  - Butonul „Detalii” apare doar pe slide-urile care au `aside.details`.
  - Glosarul: `dfn[data-term]` e subliniat punctat și la hover sau focus arată un tooltip cu `text`.
  - Bara de jos: progresul, `data-chapter` și `n / 26`. Harta fluxului mică se generează din `data-flow`.
  - `check.mjs`: `node docs/presentation/scripts/check.mjs [html]`, cu `NODE_PATH` setat ca în Tech Stack și `executablePath: "/usr/bin/chromium"`. Codul de ieșire 0 înseamnă că toate verificările au trecut. Scrie `build/check/<w>x<h>/NN.png`.

- [ ] **Step 1: Scrie verificările din `check.mjs`.** Fiecare eșec se tipărește cu slide-ul, viewport-ul și elementul vinovat.
  1. Rețea: `page.route('**', …)` permite doar `file:` și `data:` și numără restul. Totalul trebuie să fie 0.
  2. Pentru viewport-urile `1920×1080`, `1366×768`, `1024×768` și fiecare slide cu toți pașii afișați: niciun element din `.slide` (fără `aside.details`) nu iese din dreptunghiul scenei; `document.scrollingElement.scrollHeight <= innerHeight`; orice element cu text propriu din `.slide` (fără `.details`, `figure`, `.shot` sau `cite`) are `font-size` calculat ≥ 24 px pe scena de 1920.
  3. Navigarea: `#2` → `deck.index === 1`; `#999` → `index === count - 1`; `#abc` → `0`. `next()` pe un slide cu 2 pași crește `step` la 1, apoi la 2, și abia apoi `index`. `prev()` de pe slide-ul următor ajunge pe cel cu pași, cu `step === 2`. `D` deschide panoul, `Esc` îl închide.
  4. Pe slide-urile cu `iframe` de mail, `getComputedStyle(document.body).backgroundColor` rămâne cel din `--bg`.
- [ ] **Step 2:** `build.py`, apoi `check.mjs`. Rezultat așteptat: eșec, pentru că motorul nu există.
- [ ] **Step 3:** Implementează `deck.js` și `deck.css` după interfața de mai sus. Scalarea: `scale = min(innerWidth/1920, innerHeight/1080)`, scena centrată, fundalul `--bg`. Fragmentele folosesc o tranziție de opacitate și deplasare de 200–300 ms. Fără librării.
- [ ] **Step 4:** `build.py && check.mjs` → exit 0. Uită-te la PNG-urile din `build/check/1024x768/` și confirmă că apar benzile negre.
- [ ] **Step 5:** Commit: `presentation: deck engine (nav, #n, fragments, details, glossary, scaling) + render checks`

### Task 3: Cifrele din bază (`extract_data.py`)

**Files:**
- Create: `docs/presentation/scripts/extract_data.py`, `docs/presentation/tests/test_deck_extract.py`

**Interfaces:**
- Produces:
  - `extract(db: Path, repo: Path, now: datetime) -> dict[str, int | str]`.
  - CLI: scrie `build/data.json`. Implicit `db=.superpowers/live-data/sentinel.db`, `repo=.`, iar `now` e momentul copiei (mtime-ul bazei).
  - Cheile minime, pe care se bazează slide-urile:
    - `snapshot_date` („27 noiembrie 2026”), `servers_total`;
    - `vulns_open_fleet`, `p1_open_fleet`, `p2_open_fleet`;
    - `rs_name` (`aspen-preview-example`), `rs_vulns_open`, `rs_p1_open`, `rs_p2_open`, `rs_projects`, `rs_containers`, `rs_ssh_keys`, `rs_attack_ips_24h`;
    - `project_days`, `project_commits`, `python_lines`, `tests_count`.
  - Builderul poate adăuga chei. Fiecare cheie nouă primește un rând în docstring, cu sursa ei (tabel/view sau comandă).
  - Numărătorile de vulnerabilități folosesc aceleași view-uri și reguli ca pagina din aplicație, ca cifrele să bată cu capturile. Caută funcția din `sentinel/` care calculează contoarele de pe Overview și refolosește-o. Doar dacă nu poate fi importată, scrie SQL echivalent și notează de ce.
  - `tests_count` vine din `pytest --collect-only -q`, iar `project_*` și `python_lines` din `git log` și din numărarea liniilor din `sentinel/*.py`.

- [ ] **Step 1: Scrie testele, care trebuie să pice.** Baza de test se creează cu `sentinel.db.connect(tmp_path / "s.db")` (schema reală, `sentinel/db.py:404`). Se inserează 2 servere și câteva vulnerabilități cu prioritățile cunoscute.
  - `test_extract_counts_match_inserted_rows`: `servers_total == 2`, `p1_open_fleet` egal cu numărul inserat.
  - `test_extract_returns_every_documented_key`: toate cheile din lista de mai sus există. Comenzile git și pytest sunt înlocuite cu un parametru sau un monkeypatch, ca testul să rămână ermetic.
  - `test_snapshot_date_is_romanian`: `datetime(2026, 11, 27)` → `"27 noiembrie 2026"`.
- [ ] **Step 2:** Rulează și confirmă că pică: FAIL.
- [ ] **Step 3:** Implementează.
- [ ] **Step 4:** Testele trec (PASS). Apoi `python docs/presentation/scripts/extract_data.py` pe copia reală și compară `rs_p1_open` cu Overview-ul redwood-staging din aplicația locală. Valorile trebuie să fie egale.
- [ ] **Step 5:** Commit: `presentation: extract headline numbers from the DB copy`

### Task 4: Slide-urile 1–4 și primul punct de control cu Alix

**Files:**
- Create: `src/slides/01-coperta.html`, `02-deschidere.html`, `03-problema.html`, `04-sentinel.html`, `src/glossary.json` (primii termeni)
- Delete: slide-urile `*-demo.html` din Task 2

Conținutul fiecărui slide:
1. **Coperta:** logo-ul Sentinel (`sentinel/static/img/sentinel-lockup.svg`, inclus inline ca SVG ca să poată fi animat), mare, desenat din contur, cu o strălucire roșie la final. Dedesubt: „Prezentare internă · Redwood · noiembrie 2026”. Fără bara de jos.
2. **Deschiderea:** o singură cifră uriașă care numără animat de la 0, cu o frază sub ea. Cifra e `{{rs_attack_ips_24h}}` sau `{{p1_open_fleet}}`; o alegi pe cea mai impresionantă. Data copiei, `{{snapshot_date}}`, apare discret.
3. **Problema:** `{{servers_total}}` servere, zeci de proiecte, mii de pachete, desenate ca icoane care se înmulțesc. Mesajul: „nimeni nu are timp să le verifice zilnic, de mână”.
4. **Sentinel într-o frază,** plus cele 4 întrebări ca 4 carduri care apar pe rând: ce e vulnerabil, cine are acces, cine ne atacă, ce facem. Panoul D conține ce e Sentinel tehnic (self-hosted, gratuit, unde rulează), cu sursa `README.md`.

- [ ] **Step 1:** Scrie slide-urile și termenii lor de glosar.
- [ ] **Step 2:** `extract_data.py && build.py && check.mjs` → exit 0.
- [ ] **Step 3: PUNCT DE CONTROL.** Cererea lui Alix (2026-11-27): după primele 4 slide-uri vrea să le vadă și să spună ce nu-i place. Trimite-i calea `docs/presentation/build/sentinel-prezentare.html` (o deschide în browser) și cele 4 PNG-uri `build/check/1920x1080/01..04.png`, afișate în chat. **Oprește-te și așteaptă-i părerea.** Aplică schimbările lui. Dacă schimbă stilul general (paletă, tipografie, animații), schimbarea intră în `deck.css` / `deck.js`, ca să se aplice tuturor slide-urilor următoare. Repetă până spune că e ok.
- [ ] **Step 4:** Commit: `presentation: slides 1-4 (cover, opening, problem, Sentinel in one sentence)`

### Task 5: Inventarul funcțiilor

**Files:**
- Create: `docs/presentation/inventory.md`

- [ ] **Step 1:** Fă lista tuturor funcțiilor din:
  - `sentinel/menu.py` (meniuri);
  - `sentinel/routes/` (pagini);
  - `sentinel/mailkinds.py`, `sentinel/rules.py`, `sentinel/access.py`;
  - acțiunile;
  - `probe/`, `collector/`, `crowdsec/`;
  - `NEXT.md`, `docs/ideas/`.

  Lista trebuie să includă cel puțin funcțiile din spec §6.1: triage, Today / „Waiting for you”, nudges / escaladări, ferestre de mentenanță, mute-uri și reguli de mute, DNSBL, pachete malițioase, avertismente Magento, YARA / hash-uri web, cereri de acces, urmărirea deploy-urilor, release-uri și actualizări de probe, view-uri salvate, rapoarte.
- [ ] **Step 2:** Scrie un tabel `| Funcție | Ce face, pe înțeles | Slide (traseu) sau „panou NN” | Sursă (fișier:linie) |`. Leagă fiecare rând de unul dintre slide-urile 5–26 din tabelul de mai jos. Niciun rând nu rămâne nelegat.
- [ ] **Step 3:** Verifică: nicio celulă „Slide” goală (de ex. cu grep pe `| |`).
- [ ] **Step 4:** Commit: `presentation: feature inventory mapped to slides`

Planul slide-urilor 5–26 (fix 26 în traseu; tot ce nu încape merge în panouri):

| # | Slide | Captură principală (redwood-staging, dacă nu e scris altfel) |
|---|---|---|
| 5 | Fluxul complet, animat pas cu pas (Servere → Colectare → Îmbogățire → Prioritate → Acțiune) | — (desen) |
| 6 | Ce e un CVE (analogia: rechemarea oficială a mașinii) | pagina unui CVE |
| 7 | Cum aflăm ce rulează (Trivy) și cât e de periculos (KEV, EPSS, SSVC, exploit public) | Inventory / Vulnerabilities |
| 8 | Semaforul P1–P4, cu regula exactă din `sentinel/rules.py`; cazul openssh în panou | lista de vulnerabilități colorată |
| 9 | Planul de reparat; EOL, acceptate/ignorate și triage în panou | Fix plan |
| 10 | Cine are acces: chei, ultima folosire, root, sudo; aplicația doar ia chei, nu adaugă | Access |
| 11 | Ce e CrowdSec (camera de la intrare) și ce citește | Threats |
| 12 | Scenariile Magento, „doar detectează”, fișa unui IP | fișa unui IP |
| 13 | Hardening și ce se vede din internet | Hardening |
| 14 | Semne de compromitere și sănătate (OOM, containere în buclă) | Compromise |
| 15 | Probe-ul: Lite / Docker / Full, ce poate fiecare (cu root vs fără), release-uri semnate | Admin → Probe releases sau setări probe |
| 16 | Flota: Fleet, „Urgent everywhere”, „Where do we run…”, harta | Fleet (toate serverele) |
| 17 | AI local: ce scrie, de ce fără internet, texte capcană, limita de 5/oră | un text AI din aplicație |
| 18 | Acțiuni cu aprobare: propunere → cod 2FA nou → agentul root verifică → rezultat | pagina de acțiuni / desen |
| 19 | Tipurile de mail și cine primește ce (implicitele pentru developer) | setările de notificări |
| 20 | Mail real: alerta P1 `CVE-2025-38352 on aspen-preview-example` | mail |
| 21 | Mail real: digestul cu rezumatul AI în română (`[aspen-preview-example] 6 vulnerabilities became more dangerous`) | mail |
| 22 | Mail real: evenimente, 3 mini-mailuri (`[maplewood.example]` MySQL expus, `[juniper]` root prin SSH, `[elmwood]` container în buclă) | mailuri |
| 23 | Cine vede ce: roluri, invitații, 2FA obligatoriu, blocare, jurnal de audit | Roles & permissions / Audit log |
| 24 | Ce NU poate face Sentinel (siguranța lui însuși) | — |
| 25 | Cifrele proiectului: `{{project_days}}` zile, `{{project_commits}}` commit-uri, `{{python_lines}}` linii, `{{tests_count}}` teste, cost licențe 0 | — |
| 26 | Ce urmează (din `NEXT.md`), apoi „Întrebări?” | — |
| 99 | Anexă: glosar (generat din `glossary.json`) | — |

### Task 6: Mailurile (`export_mails.py`)

**Files:**
- Create: `docs/presentation/scripts/export_mails.py`, `docs/presentation/src/mails.json`, `docs/presentation/tests/test_deck_mails.py`

**Interfaces:**
- Produces:
  - `export(mbox_dir: Path, manifest: list[dict], out_dir: Path) -> list[str]` întoarce id-urile scrise. Pentru fiecare intrare `{id, message_id, folder}`, scrie `out_dir/<id>.html` din partea `text/html` a mailului.
    - Imaginile `cid:` din părțile `image/*` sunt înlocuite cu `data:`.
    - `<script>`, `<link>` și `src` sau `url()` remote sunt eliminate.
    - Sus se adaugă un antet de client de mail (De la, Subiect, Data în ora României), ca HTML separat de corpul mailului.
  - Un `message_id` negăsit ridică o eroare care numește id-ul.
  - Implicit, `mbox_dir` e `~/.config/thunderbird/9r4s47yw.default-release/Mail/graph.microsoft.com` (mbox-uri `Redwood`, `Fernhill`). 94 din 97 de mailuri Sentinel au `text/plain + text/html + 2× image/png`.
- `mails.json` conține id-urile `p1-alert`, `ai-digest`, `ev-mysql`, `ev-root-ssh`, `ev-container` cu Message-ID-urile:
  - `<179575119540.1.2335532502496126044@sentinel.preview.example>` (P1 pe aspen-preview-example);
  - `<179575116988.4199.14415003975513416249@sentinel.preview.example>` (digest AI aspen);
  - `<179574699356.1.11338366928548281415@sentinel.preview.example>` (maplewood, MySQL);
  - `<179573421176.1.9423624604706896843@sentinel.preview.example>` (juniper, root prin SSH);
  - `<179575229811.1.5455816815549330456@sentinel.preview.example>` (elmwood, container).

- [ ] **Step 1: Scrie testele, care trebuie să pice.** Construiesc în `tmp_path` un mbox cu `email.message.EmailMessage`: HTML care conține `<img src="cid:logo">`, `<img src="https://x/y.png">`, `<script>`, plus o parte `image/png` cu `Content-ID: <logo>`.
  - `test_export_inlines_cid_images`: în ieșire apare `data:image/png;base64,` și nu mai apare `cid:`.
  - `test_export_strips_remote_resources`: nu mai apar `https://x/y.png` și `<script`. Linkurile `<a href>` rămân.
  - `test_export_missing_message_id_names_it`: eroarea conține Message-ID-ul căutat.
- [ ] **Step 2:** Rulează și confirmă că pică: FAIL.
- [ ] **Step 3:** Implementează cu `mailbox` și `email`, plus `re` pentru curățare.
- [ ] **Step 4:** Testele trec (PASS). Apoi rulează pe mbox-ul real. Trebuie să apară 5 fișiere în `build/mails/`. Deschide unul în browser și verifică că logo-ul se vede.
- [ ] **Step 5:** Commit: `presentation: export real Sentinel mails from Thunderbird (cid inlined, remote stripped)`

### Task 7: Capturile (`capture.mjs`)

**Files:**
- Create: `docs/presentation/scripts/capture.mjs`, `docs/presentation/src/shots.json`

**Interfaces:**
- Consumes: aplicația locală pe `http://127.0.0.1:8191`, pornită pe copia bazei, fără SMTP, cu watcher-ul oprit, fără AI și fără CrowdSec. Comanda e în spec §8. Utilizatorul e `demo` cu parola `demo-prezentare-2026`, admin, doar în copie.
- Produces:
  - `node docs/presentation/scripts/capture.mjs [--only id,id]` scrie `build/shots/<id>.webp` pentru fiecare intrare din `shots.json`.
  - Viewport-ul e 1600×1000 cu `deviceScaleFactor: 2`. Captura e decupată pe `selector` sau `clip`. `mark` desenează un cerc sau un dreptunghi roșu (`#ff5a5b`) peste zona importantă, injectat în pagină înainte de captură.
  - Conversia PNG → WebP (calitate 0.92) se face în același Chromium, prin `canvas.toDataURL('image/webp', 0.92)`, pentru că nu există `cwebp` sau PIL.
  - Autentificarea: la prima rulare, `demo` trece prin configurarea 2FA. Scriptul citește secretul afișat pe pagină, calculează codul TOTP (RFC 6238, SHA-1, 30 s, 6 cifre, cu `node:crypto`) și îl salvează în `build/auth/totp-secret`. Starea sesiunii merge în `build/auth/state.json`, ca rulările următoare să nu mai treacă prin login.
  - Un URL care întoarce alt status decât 200 sau un `selector` negăsit e o eroare care numește `id`-ul.
- `shots.json`: câte o intrare pentru fiecare captură din tabelul Task 5. Căile sunt de forma `/s/redwood-staging/...`; ia-le din `sentinel/menu.py` și `sentinel/routes/`. Doar Fleet, „Urgent everywhere”, „Where do we run…” și harta arată toată flota.

- [ ] **Step 1:** Scrie `shots.json` pentru slide-urile 6–19 și 23.
- [ ] **Step 2:** Scrie `capture.mjs` și rulează-l. Trebuie să creeze câte un `.webp` pentru fiecare intrare și să întoarcă exit 0.
- [ ] **Step 3:** Uită-te la fiecare captură, cu `read_image` pe PNG-urile intermediare sau în build. Nu trebuie să apară pagini goale, mesaje „no data”, elemente tăiate sau date ale altui server decât redwood-staging, cu excepția capturilor de flotă. Dacă o pagină de pe redwood-staging e goală, spune-i lui Alix în loc să o înlocuiești pe ascuns cu alt server.
- [ ] **Step 4:** Commit: `presentation: automated screenshots from the local copy (redwood-staging)`

### Task 8: Slide-urile 5–9 (fluxul și „Ce e vulnerabil”)

**Files:** `src/slides/05-flux.html` … `09-plan.html`, plus termeni noi în `glossary.json`.

- [ ] **Step 1:** Scrie slide-urile după tabelul din Task 5. Fiecare noțiune nouă urmează tiparul analogie → captură cu marcaj (spec §5). Slide-ul 5 reia macheta aprobată (`.superpowers/brainstorm/2-1795753541/content/visual-style.html`, fluxul animat) în paleta aplicației, cu câte un fragment pe etapă.
- [ ] **Step 2:** Panourile D conțin regulile exacte cu sursa: P1–P4 copiate din `sentinel/rules.py` (cu SSVC), pragurile EPSS, sursele de date (KEV, EPSS, SSVC, exploit public, de unde vine fiecare și cât de des se actualizează), funcțiile mici din inventar legate de aceste slide-uri.
- [ ] **Step 3:** `build.py && check.mjs` → exit 0.
- [ ] **Step 4:** Commit: `presentation: slides 5-9 (flow, CVE, sources, P1-P4, fix plan)`

### Task 9: Slide-urile 10–16 (acces, atacuri, sănătate, flotă)

**Files:** `src/slides/10-acces.html` … `16-flota.html`.

- [ ] **Step 1:** Scrie slide-urile după tabel. Slide-ul 15 explică de ce unele servere arată mai puțin: probe fără root (Lite / Docker). Panourile D au regulile din cod: ce citește CrowdSec, scenariile Magento cu pragurile lor din `crowdsec/`, ce verifică hardening-ul, semnele de compromitere (YARA, hash-uri web), ce trimite probe-ul și cât de des, semnarea release-urilor.
- [ ] **Step 2:** `build.py && check.mjs` → exit 0.
- [ ] **Step 3:** Commit: `presentation: slides 10-16 (access, threats, hardening, compromise, probes, fleet)`

### Task 10: Slide-urile 17–22 (AI, acțiuni, mailuri)

**Files:** `src/slides/17-ai.html` … `22-mail-evenimente.html`.

- [ ] **Step 1:** Scrie slide-urile după tabel.
  - Slide-ul 18 desenează fluxul aprobării ca o secvență de pași care apar pe rând.
  - Panoul D al slide-ului 18 arată ce nu se blochează niciodată, cu sursa din cod.
  - Slide-ul 19 arată tabelul cu tipurile de mail și implicitele pentru un developer nou din `sentinel/mailkinds.py`: urgente da, alte alerte nu, digest săptămânal, aprobări nu. Aprobările așteaptă 4 h.
  - Slide-urile 20–22 au `figure data-mail` și 2–3 săgeți cu explicații lângă mail: ce înseamnă subiectul, linkul, rezumatul AI.
- [ ] **Step 2:** `build.py && check.mjs` → exit 0. Include verificarea 4 din Task 2 (stilul deck-ului neschimbat pe slide-urile cu mail).
- [ ] **Step 3:** Commit: `presentation: slides 17-22 (local AI, approvals, mail kinds, real mails)`

### Task 11: Slide-urile 23–26 și glosarul

**Files:** `src/slides/23-roluri.html` … `26-urmeaza.html`, `99-glosar.html`.

- [ ] **Step 1:** Scrie slide-urile după tabel.
  - Rolurile din `sentinel/access.py` sunt owner, manager, developer, viewer.
  - Slide-ul 24 listează lucrurile pe care aplicația nu le poate face. Fiecare are sursa în panou.
  - Slide-ul 99 e generat din `glossary.json`, în ordine alfabetică. Folosește două coloane și, dacă nu încape, mai multe slide-uri în anexă. Anexa nu intră în numărătoarea „n / 26”.
- [ ] **Step 2:** `build.py && check.mjs` → exit 0. Fiecare `dfn` are termen în glosar (build-ul o verifică deja).
- [ ] **Step 3:** Commit: `presentation: slides 23-26 + glossary appendix`

### Task 12: Verificarea faptelor și verificarea finală

**Files:**
- Create: `docs/presentation/README.md`
- Modify: slide-urile, unde verificarea găsește erori

- [ ] **Step 1: Verificarea faptelor, făcută de un al doilea agent.** Primește spec-ul, `inventory.md`, toate slide-urile și `build/data.json`. Pentru fiecare regulă, prag și afirmație, confirmă sursa citată (fișier:linie) și confirmă că inventarul nu are rânduri nelegate. Întoarce o listă de neconcordanțe. Corectează fiecare neconcordanță în slide.
- [ ] **Step 2:** Lanțul complet: `extract_data.py && export_mails.py && capture.mjs && build.py && check.mjs`. Rezultat așteptat: exit 0 și 26 de slide-uri plus anexa în `deck.count`.
- [ ] **Step 3:** Timpul: estimează durata traseului principal la 50 s pe slide, plus 15 s pe fiecare pas peste 3. Totalul trebuie să fie ≤ 22 min. Raportează cifra; repetiția cronometrată reală o face Alix.
- [ ] **Step 4:** Rulează `git status --porcelain`. Niciun fișier din `docs/presentation/build/`, nicio imagine și niciun `.html` de mail nu trebuie să apară. Rulează și `grep -rE '([0-9]{1,3}\.){3}[0-9]{1,3}' docs/presentation/src docs/presentation/inventory.md`: nu trebuie să găsească niciun IP real.
- [ ] **Step 5:** Scrie `docs/presentation/README.md` cu comenzile lanțului, pornirea aplicației locale (spec §8) și ce nu intră în git. Commit: `presentation: fact-checked, verified, regeneration README`
- [ ] **Step 6:** Arată-i lui Alix fișierul final și PNG-urile din `build/check/1920x1080/`.
