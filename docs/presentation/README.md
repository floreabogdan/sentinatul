# Prezentarea Sentinel

O prezentare web într-un singur fișier HTML, offline: 34 de slide-uri; ultimul e din nou logoul. Se deschide în orice browser, fără internet.

Rezultatul: `docs/presentation/build/sentinel-prezentare.html`.

## Cum se folosește

| Tastă | Ce face |
|---|---|
| → / Space / PageDown / click / săgeata → din bară | pasul următor; după ultimul pas se deschide singur panoul de detalii, apoi slide-ul următor |
| ← / PageUp / săgeata ← din bară | înapoi (închide întâi panoul; slide-ul anterior apare cu toți pașii) |
| Home / End | primul / ultimul slide |
| F | ecran complet |
| D | panoul de detalii: regulile exacte și sursa din cod (fișier:linie) |
| Esc | închide panoul |

Adresa `…/sentinel-prezentare.html#12` deschide direct slide-ul 12. Termenii subliniați cu puncte au o explicație la hover, și pe slide, și în panoul de detalii.

## Ce intră în git și ce nu

În git intră doar sursele: `src/` (un fragment HTML pe slide, `deck.css`, `deck.js`, `glossary.json`, manifestele `shots.json` și `mails.json`), `scripts/`, `tests/` și `inventory.md` (fiecare funcție din cod → slide-ul sau panoul în care apare → sursa).

Datele reale stau în `build/`, care e ignorat de git: cifrele (`data.json`), capturile, mailurile exportate, fișierul final și `facts.md`. Copia bazei live stă în `.superpowers/live-data/`, exclusă prin `.git/info/exclude`. Conține parole hash-uite și secrete 2FA, așa că nu pleacă de pe laptop.

## Regenerare

1. **Copia bazei** (doar citire, cu API-ul de backup SQLite) de pe redwood-staging, din `/var/www/utils/sentinel/data/`: `sentinel.db`, `geo.db` și `host/` (fără `requests/` și `results/`). Le pui în `.superpowers/live-data/`.

2. **Aplicația locală pe copie.** Pornește fără SMTP (nu pleacă niciun mail), cu watcher-ul oprit și fără CrowdSec. `SENTINEL_AI_URL` are o adresă inexistentă doar ca să apară textele AI deja salvate în bază:

   ```sh
   SENTINEL_DB=.superpowers/live-data/sentinel.db \
   SENTINEL_SECRET_KEY=prezentare-local-only-fixed-key-xxxxxxxxxxxxxxxxxxxxxxxx \
   SENTINEL_COOKIE_SECURE=0 SENTINEL_WATCH_SECONDS=0 \
   SENTINEL_AI_URL=http://127.0.0.1:9 SMTP_HOST= \
   .venv/bin/python -m sentinel serve --port 8191
   ```

   Utilizatorul pentru capturi există doar în copie: `.venv/bin/python -m sentinel adduser demo --role admin --password-stdin`. Parola pe care o folosește `capture.mjs` e `demo-prezentare-2026`. Secretul 2FA se salvează în `build/auth/totp-secret` la prima logare.

3. **Lanțul**, rulat din `docs/presentation/`:

   ```sh
   PY=../../.venv/bin/python
   $PY scripts/extract_data.py     # cifrele din copie → build/data.json
   $PY scripts/export_mails.py     # mailurile din mails.json, din mbox-ul Thunderbird → build/mails/
   node scripts/capture.mjs        # capturile din shots.json, din aplicația locală → build/shots/*.webp
   $PY scripts/build.py            # totul într-un singur fișier → build/sentinel-prezentare.html
   node scripts/check.mjs          # verificare în Chromium → build/check/<lățime>x<înălțime>/NN.png
   ```

   Dacă lipsește o cifră, o captură, un mail sau un termen de glosar, `build.py` se oprește și le listează pe toate. `check.mjs` verifică trei rezoluții (1920×1080, 1366×768, 1024×768): nimic ieșit din cadru, niciun scroll, text de cel puțin 24 px, zero cereri de rețea și navigarea (`#n`, pași, panou).

   Opțiuni: `capture.mjs --only id1,id2` refă doar câteva capturi. `--png` păstrează și PNG-ul, pentru verificat decupajul.

4. **Teste**: `.venv/bin/python -m pytest docs/presentation/tests -q`. Sunt ermetice și rulează și în CI.

## Publicare: un link de dat mai departe

Sentinel servește fără login orice fișier pus în `data/share/<nume>.html` la adresa `https://sentinel.preview.example/p/<nume>` (`sentinel/routes/share.py`). Numele e secretul: cel puțin 22 de caractere aleatoare, deci oricine are linkul vede prezentarea, cu capturile și mailurile reale din ea. Pagina are `noindex` și nu face nicio cerere în afară.

```sh
NUME=$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')
ssh -p 52723 dev@11.22.33.44 mkdir -p /var/www/utils/sentinel/data/share
scp -P 52723 build/sentinel-prezentare.html dev@11.22.33.44:/var/www/utils/sentinel/data/share/$NUME.html
echo "https://sentinel.preview.example/p/$NUME"     # + #12 deschide direct slide-ul 12
```

Altă versiune: copiezi peste același fișier (linkul rămâne) sau sub un nume nou. Retragi linkul ștergând fișierul.

## Unde schimbi ce

- Textul unui slide: `src/slides/NN-nume.html`. Panoul de detalii e `<aside class="details">`, iar pașii sunt elementele `.frag` (`data-step="n"` grupează mai multe pe același click).
- Cifrele: `{{cheie}}` în slide, cu valoarea din `extract_data.py`.
- O captură: `src/shots.json` (pagina, decupajul `clip`, elementele ascunse `hide`, marcajele `mark`), apoi `<img data-shot="id">` în slide.
- Un mail: `src/mails.json` (Message-ID și folderul din Thunderbird), apoi `<figure data-mail="id">`.
- Un termen nou: `src/glossary.json`, apoi `<dfn data-term="id">` în slide.
