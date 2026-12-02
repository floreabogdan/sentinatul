# Inventarul funcțiilor Sentinel

Toate funcțiile pe care le găsim în cod, explicate pe scurt și legate de slide-ul din prezentare unde apar (codul la 27.11.2026).

| Funcție | Ce face, pe înțeles | Slide (traseu) sau „panou NN” | Sursă (fișier:linie) |
|---|---|---|---|
| Fluxul complet de date | Ia datele de pe servere, le completează cu informații publice, le dă o prioritate și propune ce e de făcut. | 05 | sentinel/__main__.py:176 |
| Scanarea de noapte (Trivy) | În fiecare noapte verifică pachetele, imaginile Docker și dependențele proiectelor față de lista de vulnerabilități cunoscute. | 07 | deploy/sentinel-scan.timer:5 |
| Colectorul local | Pe serverul nostru de staging, un script care doar citește face inventarul programelor instalate. | panou 05 | collector/sentinel-collect.py:2 |
| Auditul de acces (agentul sentinel-audit) | Un agent care rulează ca root o dată pe oră și citește cine poate intra pe server; nu schimbă nimic singur. | 10 | collector/sentinel-audit.py:2 |
| Sincronizarea zilnică | După scanare, aduce listele publice, recalculează riscul și trimite rezumatul pe mail. | panou 05 | sentinel/__main__.py:274 |
| Pagina unei vulnerabilități (CVE) | Explică o singură vulnerabilitate: ce este, unde o avem, cât de periculoasă e și cum se repară. | 06 | sentinel/web.py:1061 |
| Lista de vulnerabilități | Toate problemele găsite pe un server, cu filtre și cu prioritatea fiecăreia. | 06 | sentinel/menu.py:109 |
| CISA KEV (exploatate deja) | Marchează vulnerabilitățile despre care guvernul SUA știe că sunt deja folosite de atacatori. | 07 | sentinel/enrich.py:15 |
| EPSS (șansa de atac) | Adaugă procentul estimat ca o vulnerabilitate să fie atacată în următoarele 30 de zile. | 07 | sentinel/enrich.py:18 |
| SSVC (evaluarea CISA) | Adaugă verdictul CISA: e exploatată activ, există doar o demonstrație sau atacul se poate automatiza. | 07 | sentinel/ssvc.py:20 |
| Exploit public | Arată dacă există cod de atac publicat (Metasploit, Nuclei, Exploit-DB, GitHub), fără să-l descarce. | 07 | sentinel/exploits.py:96 |
| Avertismente Magento | Prinde avertismentele de securitate pentru Magento pe care scanerul obișnuit nu le vede. | panou 07 | sentinel/magentoadv.py:34 |
| Pachete malițioase | Avertizează dacă un proiect folosește un pachet npm sau Composer raportat ca fiind rău intenționat. | panou 07 | sentinel/malpkg.py:27 |
| Bibliotecile din imaginile Docker | Citește ce biblioteci are fiecare imagine Docker, ca să fie verificate și ele. | panou 07 | probe/imagelibs.py:352 |
| Inventar | Lista cu tot ce verificăm pe un server: sistemul, containerele și proiectele. | panou 07 | sentinel/menu.py:112 |
| Semaforul P1–P4 | Pune fiecărei vulnerabilități o culoare, de la „rezolvă acum” (P1) la „poate aștepta” (P4), după o regulă fixă. | 08 | sentinel/db.py:260 |
| „Atacat chiar acum” | Dacă CrowdSec vede atacuri care țintesc o vulnerabilitate pe care o avem, ea devine automat P1. | panou 08 | sentinel/db.py:197 |
| „A devenit mai periculoasă” | Anunță când o vulnerabilitate deja cunoscută a ajuns în lista celor exploatate sau are acum un exploit public. | 20 | sentinel/escalate.py:29 |
| Scorul de risc | Un singur număr pe server, calculat din câte probleme P1, P2 și P3 are. | panou 08 | sentinel/insights.py:24 |
| Planul de reparații | Grupează problemele după reparația care le rezolvă, de exemplu „actualizează imaginea X” rezolvă 200 dintr-odată. | 09 | sentinel/web.py:966 |
| Instrucțiuni de reparație pentru proiect | Generează un text gata de dat unui asistent de programare ca să facă actualizările. | panou 09 | sentinel/projfix.py:16 |
| Reparate recent | Lista problemelor care au dispărut în ultimele 90 de zile. | panou 09 | sentinel/routes/triage.py:237 |
| Sfârșit de suport (End of life) | Arată ce sisteme și programe nu mai primesc actualizări de securitate sau ies curând din suport. | panou 09 | sentinel/web.py:1149 |
| Risc acceptat | Permite să spunem „știm, nu ne afectează” pentru o vulnerabilitate, cu motiv și dată de expirare. | panou 09 | sentinel/accepted.py:13 |
| Reguli de liniștire (mute) | Oprește temporar o verificare sau un tip de alertă care nu ne privește, cu motiv și termen. | panou 09 | sentinel/mutes.py:21 |
| Acceptate și liniștite | O singură pagină cu toate riscurile acceptate și alertele oprite, ca să nu rămână uitate. | panou 09 | sentinel/menu.py:87 |
| Triere (triage) | Fiecare alertă primește o stare: nouă, în lucru, rezolvată sau alarmă falsă, plus note. | panou 09 | sentinel/triage.py:18 |
| Cine are acces (chei SSH) | Arată toate cheile SSH de pe server, ale cui sunt și când au fost folosite ultima dată. | 10 | sentinel/web.py:1283 |
| Root și sudo | Arată cine poate intra ca root și cine are drepturi de administrator, inclusiv fără parolă. | 10 | collector/sentinel-audit.py:214 |
| Chei compromise | Compară cheile SSH cu o listă publică de chei știute ca furate. | panou 10 | sentinel/badkeys.py:22 |
| Proprietarul unei chei | Leagă fiecare cheie SSH de persoana din echipă căreia îi aparține. | panou 10 | sentinel/web.py:1341 |
| Ștergerea unei chei SSH | Se poate cere scoaterea unei chei; aplicația nu poate adăuga niciodată una. | panou 10 | collector/sentinel-audit.py:1392 |
| Blocări (fail2ban) | Arată adresele blocate pe server de fail2ban și de Sentinel. | 15 | sentinel/bans.py:15 |
| Amenințări (CrowdSec) | Citește jurnalele serverelor și recunoaște tiparele de atac, fără să blocheze nimic singur. | 11 | sentinel/web.py:1497 |
| Jurnale trimise de pe alte servere | Sonda trimite în fiecare minut jurnalele web și SSH, cu parolele și cookie-urile ascunse. | panou 11 | sentinel/routes/logs.py:24 |
| Liste publice de adrese rele | Etichetează o adresă dacă apare în liste publice (spam, botnet, Tor); doar etichetă, fără blocare. | panou 11 | sentinel/intel.py:288 |
| Detectarea scanărilor automate | Recunoaște roboții care încearcă multe pagini, inclusiv agenți AI de testare a securității. | panou 11 | sentinel/agentscan.py:30 |
| Scenarii Magento | Reguli scrise de noi pentru Magento: ghicirea parolei de admin, căutarea fișierelor sensibile, testarea cardurilor furate. | 12 | crowdsec/scenarios/magento-admin-bf.yaml:4 |
| Doar detectare | CrowdSec doar observă; o blocare se face numai prin propunere aprobată de un om. | 12 | docker-compose.yml:4 |
| Profilul unei adrese IP | Tot ce știm despre o adresă: țara, alertele, încercările SSH, listele publice și blocările. | 12 | sentinel/web.py:1540 |
| Țara unei adrese | Află țara unei adrese dintr-o bază de date locală, fără să întrebe pe internet. | panou 12 | sentinel/geo.py:29 |
| Securizare (Hardening) | O listă de verificări ale configurării: SSH, porturi, firewall, actualizări, certificate, Docker, Magento. | 13 | sentinel/web.py:1446 |
| Scorul de securizare | „Hardening x/y”: verificări trecute din cele care se aplică, pe 6 grupe (SSH, sistem, Docker, Magento, Composer, secrete), după lista noastră. | panou 13 | sentinel/posture.py:12 |
| Ce se vede din internet | Verifică noaptea, din afară, ce porturi și fișiere sensibile sunt accesibile oricui. | 13 | sentinel/routes/exposure.py:72 |
| Scripturile din magazin | Urmărește ce scripturi externe încarcă magazinul, ca să prindă furtul de carduri (Magecart). | panou 13 | sentinel/storefront.py:36 |
| Secrete în fișierele proiectelor | Caută parole și chei lăsate în fișiere; trimite doar locul, niciodată valoarea. | panou 13 | probe/probe.py:1817 |
| DNSBL (reputația adreselor noastre) | Verifică zilnic dacă adresele serverelor noastre apar pe listele Spamhaus de spam. | panou 13 | sentinel/dnsbl.py:25 |
| Semne de compromitere | Caută urme de spargere: fișiere PHP ascunse, procese ciudate, persistență, coduri de furt de carduri. | 14 | sentinel/menu.py:100 |
| Reguli YARA | Verifică fișierele suspecte cu reguli publice de recunoaștere a programelor rău intenționate. | panou 14 | sentinel/yarascan.py:25 |
| Amprentele fișierelor web | Ține minte amprenta fiecărui fișier web nou sau schimbat; unul marcat „rău” e căutat pe toate serverele. | panou 14 | sentinel/indicators.py:554 |
| Starea serverului (health) | Opt „becuri”: CrowdSec, bouncer, fail2ban, firewall, actualizări/repornire, indicatori, sănătate (disc, backup, ceas, containere), sonda. | 14 | sentinel/health.py:20 |
| Memorie epuizată și containere care repornesc | Anunță când un proces e oprit din lipsă de memorie sau când un container repornește întruna. | 14 | sentinel/health.py:243 |
| Urmărirea deploy-urilor | Alertele apărute în jurul unui deploy primesc eticheta „în timpul deploy-ului”. | panou 22 | sentinel/deploys.py:11 |
| Activitate (cronologie) | Tot ce s-a întâmplat pe un server, în ordinea timpului. | panou 22 | sentinel/web.py:1241 |
| Sonda (probe) | Un program mic instalat pe fiecare server, care trimite datele către Sentinel. | 15 | probe/probe.py:1 |
| Sonda cu root sau fără root | Ca root vede tot și poate executa acțiuni aprobate; fără root vede mai puțin și nu face nimic. | 15 | probe/probe.py:161 |
| Versiuni semnate ale sondei | Fiecare versiune nouă e semnată digital; serverul refuză orice versiune nesemnată. | 15 | probe/relsig.py:7 |
| Versiunile sondei (Probe releases) | Pagina de unde administratorul vede, retrage sau repune versiunile sondei. | 15 | sentinel/routes/servers.py:650 |
| Actualizarea sondei | Sonda se actualizează la cerere, cu test înainte și revenire automată dacă ceva nu merge. | panou 15 | sentinel/routes/servers.py:611 |
| Adăugarea unui server | Administratorul înregistrează un server nou și primește comanda de instalare a sondei. | panou 15 | sentinel/routes/servers.py:369 |
| Pauză, reluare și scoatere din uz | Un server poate fi pus pe pauză sau retras, iar sonda își șterge singură regulile. | panou 15 | sentinel/routes/fleet.py:112 |
| Scanează acum | Cere o scanare nouă imediat, cel mult o dată pe oră pe server. | panou 15 | sentinel/rescan.py:18 |
| Flota (Fleet) | Toate serverele pe o pagină, cel mai grav primul, cu evoluția pe 30 de zile. | 16 | sentinel/web.py:1191 |
| Urgent peste tot | O singură listă cu vulnerabilitățile P1 și P2 de pe toate serverele. | 16 | sentinel/web.py:1159 |
| Unde rulăm…? | Cauți un program sau o imagine și afli pe ce servere și proiecte rulează. | 16 | sentinel/web.py:1108 |
| Harta | Un desen cu drumul de la internet până la fiecare aplicație de pe server. | 16 | sentinel/web.py:754 |
| Proiectele mele | Fiecare om vede direct proiectele de care răspunde. | panou 23 | sentinel/menu.py:81 |
| Prezentare generală a serverului | Pagina de start a unui server, cu rezumatul problemelor. | panou 16 | sentinel/menu.py:106 |
| Căutare | Caută rapid un server, proiect, vulnerabilitate sau adresă IP. | panou 16 | sentinel/routes/search.py:121 |
| Vederi salvate | Salvează un set de filtre ca să-l redeschizi sau să-l dai colegilor. | panou 16 | sentinel/routes/views.py:23 |
| AI local | Un model de limbaj care rulează pe serverul nostru, fără internet, și scrie explicații. | 17 | docker-compose.yml:57 |
| Texte scrise de AI | Explicații de vulnerabilități, analiza adreselor care ne atacă, rezumatul zilei, porturi deschise. | 17 | sentinel/ai.py:429 |
| Protecție la texte capcană | Textul primit din afară e marcat ca nesigur, iar AI-ul e instruit să ignore orice cerere din el. | panou 17 | sentinel/ai.py:56 |
| Limita AI (5 pe oră) | Dezvoltatorii și cititorii pot cere 5 texte AI pe oră; managerii nu au limită. | 17 | sentinel/ai.py:620 |
| Starea AI-ului | Pagina de administrare care arată cât lucrează AI-ul și permite rescrierea unui text. | panou 17 | sentinel/routes/aistatus.py:17 |
| Acțiuni cu aprobare | Blocare IP, deblocare, repornire sau actualizare container: doar după propunere și aprobare cu 2FA. Scoaterea unei chei o cere direct un manager. | 18 | sentinel/servers.py:23 |
| Blocarea unei adrese IP | Blochează o adresă pe toate site-urile pentru 24 de ore, 7 zile, 30 de zile sau definitiv. | 18 | sentinel/actions.py:33 |
| Deblocarea unei adrese IP | Scoate o adresă din lista de blocare, tot cu aprobare. | panou 18 | sentinel/actions.py:27 |
| Repornirea unui container | Repornește un container care s-a blocat. | panou 18 | collector/sentinel-audit.py:1263 |
| Actualizarea unui container | Aduce imaginea nouă și repornește containerul. | panou 18 | collector/sentinel-audit.py:1273 |
| Aprobare cu cod 2FA proaspăt | Cine aprobă trebuie să introducă un cod nou din aplicația de autentificare. | 18 | sentinel/actions.py:262 |
| Adrese care nu se blochează niciodată | VPN-ul firmei, biroul, serverele noastre, rețelele private, Google și Stripe nu pot fi blocate. | 18 | sentinel/actions.py:70 |
| Reguli automate | Propun singure blocarea unei adrese care atacă des, dar tot un om trebuie să aprobe. | panou 18 | sentinel/rules.py:39 |
| Tipuri de mail | Fiecare om alege ce primește: alerte urgente, alte alerte, rezumat și aprobări în așteptare. | 19 | sentinel/mailkinds.py:14 |
| Setările de notificări | Fiecare își alege mailurile din profil, iar pe fiecare server există un tab de notificări. | 19 | sentinel/routes/members.py:318 |
| Implicit pentru dezvoltatori | Un dezvoltator nou primește doar alertele urgente și un rezumat pe săptămână. | 19 | sentinel/mailkinds.py:22 |
| Mementouri (nudges) | Dacă o aprobare așteaptă 4 ore, trimite memento; la 12 ore anunță proprietarul. | panou 19 | sentinel/nudges.py:27 |
| Ferestre de mentenanță | În timpul unei lucrări anunțate, de cel mult 24 de ore, alertele mai puțin grave nu se trimit pe mail. | panou 19 | sentinel/maintenance.py:18 |
| Azi / „Te așteaptă” | Pagina de start: ce s-a întâmplat și ce așteaptă o decizie de la tine. | panou 19 | sentinel/web.py:698 |
| Amânare în „Te așteaptă” | Poți amâna un lucru pentru o zi sau o săptămână ori îl poți marca drept rezolvat. | panou 19 | sentinel/inbox.py:18 |
| Mail de alertă P1 | Mail cu vulnerabilitățile noi urgente, marcate „exploatată” sau „folosită de ransomware”. | 20 | sentinel/mailer.py:169 |
| Rezumatul zilnic scris de AI | Mailul de dimineață începe cu 3–5 propoziții scrise de AI pentru un manager grăbit. | 21 | sentinel/ai.py:444 |
| Rezumatul (digest) zilnic sau săptămânal | Un mail cu ce e nou, ce a devenit mai periculos și ce riscuri acceptate au expirat. | 21 | sentinel/mailer.py:248 |
| Mail cu evenimente | Schimbările de pe server și atacurile adunate într-un singur mail, nu câte unul pentru fiecare. | 22 | sentinel/mailer.py:456 |
| Raport lunar | Un raport pentru client în fiecare lună, cu un paragraf scris de AI și marcat ca atare. | panou 21 | sentinel/routes/report.py:32 |
| Roluri și permisiuni | Pe fiecare server cineva e manager, dezvoltator sau cititor; proprietarul vede tot. | 23 | sentinel/routes/members.py:206 |
| Utilizatori | Lista oamenilor cu acces și ce rol are fiecare pe fiecare server. | panou 23 | sentinel/routes/members.py:168 |
| Invitații | Oamenii intră doar pe baza unui link de invitație, valabil 72 de ore și folosit o singură dată. | 23 | sentinel/invites.py:29 |
| Cereri de acces | Un coleg poate cere acces la alt server; managerul acelui server aprobă sau respinge. | panou 23 | sentinel/routes/members.py:586 |
| 2FA obligatoriu | După parolă, fiecare intrare cere și un cod din aplicația de autentificare. | 23 | sentinel/web.py:635 |
| Blocarea după încercări greșite | După 5 parole sau coduri greșite, contul se blochează 15 minute. | 23 | sentinel/auth.py:16 |
| Autentificare din locuri noi | La o intrare dintr-o rețea nouă primești mail cu butonul „Nu am fost eu” (valabil 7 zile), care închide sesiunile și blochează contul până la resetare. | panou 23 | sentinel/loginips.py:21 |
| Jurnalul de audit | Cine a făcut ce și când: intrări, aprobări, schimbări de setări. | 23 | sentinel/web.py:1891 |
| Starea Sentinel | Arată dacă scanările, sondele și listele publice sunt la zi. | panou 24 | sentinel/web.py:1927 |
| Setările serverului | Taburi pentru membri, ce colectăm, acțiuni permise, notificări și zona periculoasă. | panou 23 | sentinel/menu.py:132 |
| Ce nu poate face Sentinel | Aplicația nu are root, nu rulează comenzi libere, nu adaugă chei, iar AI-ul nu poate acționa. | 24 | collector/sentinel-audit.py:1343 |
| Aplicația fără root | Aplicația web rulează ca utilizator obișnuit, cu sistem de fișiere doar pentru citire. | panou 24 | Dockerfile:19 |
| Cifrele proiectului | Numărul de module, teste și versiuni ale sondei, luate din cod. | 25 | probe/releases.txt:2 |
| Lista de idei | Planul pe etape și ce am decis să nu facem niciodată. | panou 26 | docs/ideas/2026-11-24-improvement-roadmap.md:292 |
