# Prezentarea Sentinel: design

Status: **aprobat de Alix (2026-11-27)**, după verificarea făcută de un „constructor” independent. Deciziile luate în conversație (2026-11-27) sunt marcate **(Alix)**;
cele luate de mine sunt marcate **(propunere)** și pot fi schimbate.

## 1. Scop și de ce

Alix prezintă Sentinel colegilor (developeri, devops, câțiva netehnici) și managerului de departament, într-o
ședință de **30 de minute: ~22 de minute prezentare + ~8 minute întrebări** **(Alix)**. Prezentarea trebuie să:

- **acopere tot ce face proiectul, cu fiecare regulă și decizie luată** **(Alix)**: fiecare funcție din cod apare
  undeva; cele mari în traseul principal, cele mici doar în panoul de detalii **(Alix)** (vezi §6.1);
- **explice fiecare noțiune de la zero**: ce e un CVE, ce e P1, ce e CrowdSec, cum e fluxul, cum colectăm, cum
  procesăm, din ce surse **(Alix)**;
- **țină atenția**: nu un bloc de text, ci slide-uri vizuale, cu exemple reale **(Alix)**.

Succes = la final un netehnic poate spune în două fraze ce face Sentinel și de ce contează, iar un developer știe
ce primește pe mail, ce are de reparat și ce reguli stau în spate.

## 2. Ce construim

O **prezentare web**: un singur fișier HTML care merge în browser, fără internet **(Alix: „pagina web de
prezentare”)**.

- Stilul vizual **A, „Centru de comandă”** **(Alix)**, cu paleta aplicației Sentinel, ca prezentarea și capturile
  să arate ca un tot **(propunere, acceptată fără obiecții)**: fundal `#080c17`/`#0b1120`, panouri `#0f1628`,
  linii `#1d2842`, text `#e8edf6`/`#8592ab`, roșu Redwood `#ed4142`/`#ff5a5b`, P1 `#ff4d5e`, P2 `#ff9a3c`,
  P3 `#f2c94c`, P4 `#5d7bb5`, ok `#2dd4a7` (`sentinel/static/v2/app.css:8-11`). Font Inter
  (`sentinel/static/fonts/inter-var.woff2`, inclus în fișier), mono pentru ID-uri CVE, IP-uri, comenzi.
- **Prima pagină: logo-ul Sentinel** **(Alix)**, `sentinel/static/img/sentinel-lockup.svg`, mare, animat
  (desenare + strălucire roșie), pe fundalul întunecat.
- **Demo-ul live intră în slide-uri** ca **capturi reale din aplicație** **(Alix)**, cu **date reale**, nemascate
  (colegii au acces la servere și știu problemele) **(Alix)**.
- **Exemple de mailuri primite** **(Alix)**.
- **Fără pagină de rezumat** separată **(Alix)**.

## 3. Non-scopuri și anti-scopuri

Non-scopuri: export PowerPoint/PDF; editor vizual; găzduire pe un server; modificări în aplicația Sentinel;
mascarea datelor.

Anti-scopuri (ar fi un eșec chiar dacă „merge”):
- slide-uri cu paragrafe pe care nu le citește nimeni; un slide = o idee;
- o regulă prezentată altfel decât face codul (fiecare regulă se verifică în cod, cu sursa notată);
- termeni tehnici lăsați neexplicați;
- traseul principal care nu încape în ~22 de minute (restul de 8 sunt pentru întrebări).

## 4. Abordări luate în calcul

| | Abordare | Ce câștigi | Ce pierzi |
|---|---|---|---|
| A | PowerPoint (.pptx) | se editează ușor, se trimite ușor | animații slabe, fluxul doar prin slide-uri repetate |
| **B** | **Pagină web (HTML) — aleasă de Alix** | animații fluide, flux animat, detalii la cerere, arată profesionist | se editează mai greu fără cod |
| C | HTML + export PPTX | ambele | dublu de muncă, cele două se despart |

Alix a ales B („pagina web de prezentare pare ceva ce putem face foarte profesional”).

## 5. Cum funcționează prezentarea

- **Scena 16:9**, scalată la orice ecran (proiector 1920×1080, laptop 1366×768), fără bare de derulare.
- **Navigare**: săgeți / spațiu / click; `F` ecran complet; `Home`/`End`; fiecare slide are adresa lui (`#12`),
  ca un refresh să nu te întoarcă la început. Bară de progres și numele capitolului curent.
- **Două niveluri** **(propunere, acceptată fără obiecții)**, ca „tot” să încapă în ~22 de minute:
  1. **traseul principal**: **~24–26 de slide-uri** **(Alix: 22 min + 8 min întrebări)**, o idee fiecare
     (~50 s/slide);
  2. **panoul de detalii** (`D` sau buton pe slide): toate regulile, pragurile și deciziile din spatele slide-ului,
     cu sursa (fișier din repo). Se deschide doar la întrebări.
- **Pașii care apar pe rând** (fragmente): pe un slide, elementele pot apărea la fiecare apăsare (ex. fluxul se
  aprinde pas cu pas, ca în macheta aprobată).
- **Glosar la hover**: termenii (CVE, KEV, EPSS, SSVC, CrowdSec, Trivy, probe, 2FA/TOTP, EOL, Lynis, nginx-proxy,
  lockfile…) sunt subliniați; la hover apare explicația pe înțeles. La final, un slide-glosar.
- **Harta fluxului** (Servere → Colectare → Îmbogățire → Prioritate → Acțiune) apare la început întreagă și
  revine mic la începutul fiecărui capitol, cu „ești aici”.
- **Fiecare noțiune nouă**: întâi o analogie din viața de zi cu zi (CVE = rechemare oficială de la producătorul
  mașinii; CrowdSec = camera de supraveghere de la intrare; probe = senzor trimis pe alt server), apoi captura
  din Sentinel care arată exact asta, cu un marcaj (cerc / săgeată) pe ce contează.

## 6. Povestea (traseul principal)

Ordinea e propunerea mea. Numărul de slide-uri pe capitol e orientativ, dar totalul traseului principal rămâne
~24–26: unde un capitol depășește, ce nu încape trece în panoul de detalii, nu în slide-uri noi.

0. **Copertă**: logo-ul Sentinel animat, titlu, „Redwood · noiembrie 2026”.
1. **Deschiderea**: o cifră reală din date (ex. câte IP-uri au atacat în ultimele 24 h / câte P1 sunt deschise azi
   pe 12 servere).
2. **Problema**: 12 servere, mii de pachete, zeci de proiecte; nimeni nu are timp să le verifice zilnic.
3. **Sentinel într-o frază** + cele **4 întrebări**: ce e vulnerabil, cine are acces, cine ne atacă, ce facem.
4. **Fluxul complet** (animat): surse → colectare → procesare → prioritate → panou / mail / acțiune.
5. **Capitolul „Ce e vulnerabil”** (~7): ce e un CVE; cum aflăm ce rulează (Trivy: pachete Debian/Ubuntu, kernel,
   imagini Docker, lockfile-uri composer/npm); de unde știm cât e de periculos (CISA KEV, EPSS, SSVC, exploit
   public); **semaforul P1–P4** cu regula exactă; cazul openssh (gravitate LOW, dar exploatat); planul de
   reparat (ce actualizare închide cele mai multe); end of life; acceptate / ignorate.
6. **Capitolul „Cine are acces”** (~3): chei SSH și ultima folosire, note pe chei, logări și root, sudo; eliminarea
   unei chei (aplicația doar ia chei, nu adaugă niciodată).
7. **Capitolul „Cine ne atacă”** (~4): ce e CrowdSec; ce citește (nginx-proxy, sshd, loguri de pe alte servere);
   scenariile Magento (brute force admin / token API, căutare de secrete, card testing); doar detectează; fișa
   unui IP.
8. **Capitolul „Sănătatea serverului”** (~4): hardening (porturi, firewall, actualizări, certificate, Lynis);
   ce se vede din internet (porturi deschise, TLS vechi); semne de compromitere (fișiere modificate, JS suspect);
   sănătate (OOM, containere în buclă); Composer.
9. **Capitolul „Mai multe servere”** (~3): probe-ul (Lite / Docker / Full), ce trimite și când, release-uri semnate,
   Fleet, „Where do we run…”, harta.
10. **Capitolul „AI local”** (~2): ce scrie, de ce rulează local fără internet, cum se ferește de texte capcană,
    limita de cereri.
11. **Capitolul „Acțiuni cu aprobare”** (~2): cele patru acțiuni (+ ștergerea unei chei); fluxul propunere → cod 2FA
    nou → agentul root verifică din nou → rezultat; ce nu se blochează niciodată.
12. **Capitolul „Mailuri”** (~4): tipurile (urgente, alte alerte, digest, aprobări în așteptare), cine primește ce,
    apoi mailuri reale (lista din §8).
13. **Capitolul „Cine vede ce”** (~2): roluri (owner, manager, developer, viewer), invitații, 2FA obligatoriu,
    blocare după parole greșite, jurnalul de audit.
14. **Siguranța lui Sentinel însuși** (1): ce NU poate face aplicația.
15. **Cifrele proiectului**: zile de lucru, commit-uri, linii de cod, teste, servere, cost licențe 0.
16. **Ce urmează** (din `NEXT.md` și `docs/ideas/`), apoi **Întrebări**.
17. Anexă: glosar.

### 6.1 Acoperirea completă (Alix: „toate, dar cele mici doar în panoul de detalii”)

Înainte de slide-uri, constructorul face **inventarul funcțiilor** din cod (modulele din `sentinel/`, meniurile
din `sentinel/menu.py`, rutele din `sentinel/routes/`, probe-ul, colectorii, regulile CrowdSec din `crowdsec/`) și
le leagă pe fiecare de un slide sau de panoul de detalii al unui slide. Exemple de funcții mici care intră în
panouri: triage, pagina Today și „Waiting for you”, nudges și escaladări, ferestre de mentenanță, mute-uri și
reguli de mute, DNSBL, pachete malițioase, avertismente Magento, YARA și hash-uri de fișiere web, cereri de acces,
urmărirea deploy-urilor, release-uri și actualizări de probe, view-uri salvate, rapoarte. Inventarul (funcție →
slide → sursa din cod) stă lângă surse și e lista pe care o folosește verificarea de fapte; nicio funcție nu rămâne
nelegată.

## 7. Sursa regulilor și a cifrelor

- Regulile se extrag din cod și README, nu din memorie; fiecare intrare din panoul de detalii are sursa
  (`sentinel/rules.py`, `sentinel/mailkinds.py`, `README.md` …). Un al doilea agent verifică fiecare regulă
  față de cod înainte de predare. **Când README-ul și codul diferă, codul câștigă** (ex. regula P1 din README nu
  pomenește SSVC, dar mailurile reale spun „CISA saw it exploited (SSVC: active)”; sursa e `sentinel/rules.py`).
- Cifrele (servere, CVE-uri, P1/P2, atacuri, mailuri) vin din copia bazei de date live, cu data copiei afișată
  discret („date din 27 noiembrie 2026”). Cifrele proiectului vin din git și pytest.

## 8. Capturi și mailuri

- **Date**: copie a bazei live de pe redwood-staging, făcută doar citire cu API-ul de backup SQLite
  (2026-11-27 06:36), plus `geo.db` și `data/host` (fără `requests`/`results`), în
  `.superpowers/live-data/` (exclus din git prin `.git/info/exclude`; conține parole hash-uite și secrete 2FA, nu
  pleacă din laptop). Copiile temporare de pe server au fost șterse.
- **Aplicația locală pentru capturi**: `python -m sentinel serve` pe copie, **fără SMTP** (nu pleacă niciun mail),
  watcher oprit (`SENTINEL_WATCH_SECONDS=0`), fără AI și fără CrowdSec live (textele AI și alertele deja salvate
  în bază apar oricum), cu un utilizator admin temporar creat doar în copie (`demo`; 2FA se configurează la prima
  logare, codurile se pot calcula cu `pyotp`, deja în `.venv`). Pornită de probă pe `127.0.0.1:8191` (8097 e ocupat
  de altă instanță Sentinel).
- **Serverul vedetă: redwood-staging** **(Alix)**. Aproape toate capturile și exemplele din traseul principal vin de
  pe redwood-staging (în aplicație: `aspen-preview-example`), pentru că acolo sunt cele mai multe date și probe-ul are
  root, deci se văd toate funcțiile (acces, hardening, compromise, threats…). Celelalte servere apar doar ca să
  arate că flota există: pagina Fleet, „Urgent everywhere”, harta. Pe ele se pot vedea doar funcțiile pe care le
  permite probe-ul lor (unele n-au root, adică Lite sau Docker) și nu se fac demonstrații detaliate pe ele.
  Diferența dintre probe-urile cu și fără root se explică în slide-ul despre probe-uri.
- **Capturi** automate cu browserul (Playwright), la rezoluție mare (2×), apoi decupate pe zona care contează.
- **Mailuri reale** din Thunderbird (folderele Redwood / Fernhill), randate ca HTML-ul primit, într-un „cadru de
  client de mail”, cu o explicație lângă. Mailurile vin de pe serverele care au exemplul cel mai clar; ele nu sunt
  demonstrații de aplicație, așa că regula cu redwood-staging nu li se aplică. Unde redwood-staging are un mail la fel
  de bun, îl alegem pe acela. Propunerea mea:
  1. alerta P1 `CVE-2025-38352 on elmwood (P1): CISA saw it exploited`;
  2. un digest cu rezumatul AI în română (ex. „[elmwood] 5 vulnerabilities became more dangerous”);
  3. `[maplewood.example] 17 security events, 1 high` (MySQL accesibil din internet);
  4. `[juniper] Root logged in over SSH from 66.77.77.30 (Redwood VPN)`;
  5. `[elmwood] Container unopim-unopim-q-1 is restarting` (163 reporniri).

## 9. Unde stă și cum se construiește

- **În git intră doar sursele și scripturile** **(Alix)**, în `docs/presentation/`: slide-urile, CSS, JS,
  inventarul funcțiilor, scriptul de capturi, scriptul de export al mailurilor și scriptul care asamblează
  fișierul final.
- **Nu intră în git** **(Alix)**: capturile, mailurile exportate, cifrele extrase din bază și fișierul final. Stau
  într-un folder ignorat (ex. `docs/presentation/build/`, adăugat în `.gitignore`) și se regenerează oricând din
  surse + copia bazei + Thunderbird.
- Ca sursele să nu conțină date reale **(propunere)**: cifrele și exemplele concrete (IP-uri, conținut de mail,
  numărători) vin dintr-un fișier de date generat în `build/`; în surse pot apărea doar lucruri publice sau
  generale (ID-uri CVE, nume de servere, nume de funcții, regulile din cod).
- Rezultatul final: un fișier, `docs/presentation/build/sentinel-prezentare.html`, cu imaginile și fontul incluse
  (merge offline). **Alix îl prezintă de pe laptop și apoi îl dă pe link/drive** **(Alix)**, deci nu există limită
  de mărime pentru mail: capturile rămân la calitate maximă (2×). Totuși, o compresie fără pierderi vizibile
  (ex. WebP de calitate mare) e binevenită ca fișierul să se deschidă repede.
- Fișierul conține date reale: e intern, nu se publică pe internet.
- Restul structurii (librării JS sau niciuna, cum se asamblează) e alegerea constructorului; nicio dependență nouă
  în aplicația Sentinel.

## 10. Verificare înainte de predare

- Fiecare slide randat la 1920×1080 și 1366×768: nimic tăiat, nimic suprapus, text lizibil de la distanță
  (minim ~24 px pe scena de 1920).
- Navigarea, fragmentele, panoul de detalii, glosarul, ecranul complet și adresele `#n` funcționează.
- Verificare de fapte: fiecare regulă și cifră confruntată cu codul și cu baza de date.
- Repetiție cronometrată: traseul principal citit la ritm normal ≤ 22 min.
- Fiecare funcție din inventar (§6.1) e legată de un slide sau de un panou de detalii.
- `git status` după construcție: nicio captură, niciun mail și niciun fișier din `build/` printre fișierele noi.

## 11. Lăsat constructorului

Structura internă a fișierelor, librăriile JS (sau niciuna), exact ce slide primește ce captură, formularea
textelor (scurtă, în română, pe înțelesul unui netehnic), animațiile, analogiile, decuparea capturilor.
