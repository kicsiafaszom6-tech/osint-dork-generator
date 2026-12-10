# osint-dork-generator

**The OSINT Vault — Google Dork Generator (CLI)**

Terminálos Google-dork generátor és OSINT-segédlet. Csak a Python standard könyvtárát használja, nincs mit telepíteni.
Fut Termuxon (Android), Windowson, Linuxon és macOS-en, Python 3.7+ alatt.

## Indítás

```bash
python3 dork.py          # interaktív menü (Windowson: python dork.py)
python3 dork.py --help   # az összes kapcsoló
```

## Funkciók

| Kapcsoló | Mit csinál |
|---|---|
| `--list` | mind a 28 dork kategóriánként |
| `--category <Név\|1-6>` | egy kategória (Identity, Document, Infra, Exposure, Records, Cloud) |
| `--build` | interaktív dork-összerakó |
| `--search <dork>` | vágólapra másolja és megnyitja a Google-ben |
| `--copy <dork>` / `--open <dork>` | csak vágólap / csak böngésző |
| `--operators`, `--usecases`, `--workflow`, `--methodology`, `--examples` | referencia |
| `--tools`, `--mitre`, `--framework`, `--recs`, `--paper` | Stodelov & Miloslavskaya (2022) |
| `--ti`, `--tracking`, `--practical`, `--metadata`, `--ai`, `--socmint`, `--weblayers`, `--forensics`, `--legal`, `--book` | Khera, Prasad & Kwanoran (2024) |
| `--selftest` | ellenőrzi a Pythont, a platformot és a vágólapot |

### Új funkciók (v2.1–v3.3)

| Kapcsoló | Menü | Mit csinál |
|---|---|---|
| `--target <domain>` | 25 | mind a 28 dorkot egy domainre szabja; a `--list`, `--category` és `--export` mellé is megadható |
| `--recon <domain>` | 26 | 12 passzív recon-link (Wayback, crt.sh, Shodan, Censys, VirusTotal, WHOIS …) |
| `--username <név>` | 27 | profil-linkek 14 platformon (GitHub, X, Instagram, TikTok, Reddit …); nem ellenőrzi, hogy a profil létezik-e |
| `--userscan <név> [--cat k]` | – | **valódi ellenőrzés kb. 600 oldalon**: létezik-e a fiók (a WhatsMyName nyílt lista alapján, CC BY-SA 4.0); a webes felületen a Felhasználónév oldalon |
| `--sun <lat,lon> <dátum> [óó:pp]` | – | **Nap és árnyék** (Bellingcat-módszer): napkelte, napnyugta, arany óra, a nap iránya és magassága, árnyékhossz; a webes felületen tárgymagasság + árnyékhossz alapján visszaszámolja, hány órakor készülhetett a fotó. Külső szolgáltatás nélkül számol |
| `--find <szó>` | 28 | keresés a dorkok, leírások és operátorok között |
| `--export <fájl>` | 29 | mentés `.txt`, `.md`, `.csv` vagy `.json` fájlba (a CSV/JSON a kész keresési linket is tartalmazza) |
| `--engine <név>` | 30 | keresőmotor: `google` (alapértelmezett), `bing`, `ddg`, `yandex` |
| `--serve` | 31 | webes felület (lásd lent) |
| `--emails "<Keresztnév Vezetéknév>" <domain>` | 32 | 15 lehetséges céges e-mail-formátum (ékezetmentesítve) + kereső dorkok |
| `--decode <szöveg>` | 33 | Base64, Base64url, URL, hex, bináris, HTML-entitás, JWT, ROT13 felismerése és visszafejtése; hash-típus azonosítása (MD5, SHA-1/256/512, bcrypt, Argon2, shadow …) |
| `--encode <szöveg>` | 33 | kódolás az összes fenti formátumba |
| `--iocs <szöveg>` / `--iocs -` | 34 | IOC-k kinyerése szövegből vagy a standard bemenetről: URL, domain, IPv4/IPv6, e-mail, MD5/SHA-1/SHA-256/SHA-512, CVE; a defangolt bemenetet is felismeri |
| `--defang <szöveg>` / `--refang <szöveg>` | 34 | indikátorok hatástalanítása (`hxxps://evil[.]com`) és visszaállítása |
| `--ip <cím\|CIDR>` | 35 | cím típusa (publikus, privát, loopback …), hálózat-számítás (broadcast, maszk, hosztok száma), 8 recon-link publikus címhez |
| `--lint <dork>` | 36 | lekérdezés ellenőrzése: páratlan idézőjel/zárójel, szóköz az operátor után, megszűnt (`cache:`, `related:`) és nem Google-operátorok (`filename:`, `hostname:`), kisbetűs `or`, 32 szavas korlát; a Builder is mutatja |
| `--url <url>` | 37 | URL részekre bontása, paraméterek dekódolása, adathalászat-jelek (IP-cím hoszt, punycode/IDN, `@`, rövidítő, márkanév idegen domainen, átirányító paraméter …) és kockázati szint; a címet nem nyitja meg |
| `--hash <fájl\|szöveg\|->` | 38 | MD5, SHA-1, SHA-256, SHA-512; a weben a fájl nem töltődik fel, a böngésző számolja |
| `--typo <domain>` | 39 | elgépelt és megtévesztő domainváltozatok (kihagyott/dupla/felcserélt betű, szomszédos billentyű, hasonló karakter: `0/o`, `rn/m`, kötőjel, más TLD, `login-` előtag …) + márkavédelmi dorkok; semmit nem kérdez le |
| `--phone <szám>` | 40 | telefonszám (+országkód vagy 06): ország, magyar számnál típus és eredeti szolgáltató, az összes szokásos írásmód, kereső dorkok, WhatsApp/Telegram link |
| `--exif <kép>` | 41 | JPEG/TIFF metaadat: gyártó, típus, objektív, sorozatszám, dátum, expozíció, GPS + térképlinkek; a weben a kép nem töltődik fel |
| `--time <érték>` | 42 | Unix (s/ms/µs), Windows FILETIME, WebKit/Chrome, ISO 8601, EXIF-dátum, e-mail dátum vagy `most` → UTC, Budapest, New York (nyári időszámítással), hét napja, relatív idő |
| `--note <szöveg>` / `--notes` | 43 | nyomozási napló időbélyeggel, Markdown fájlba (`~/osint-naplo.md`, vagy `OSINT_VAULT_NOTES`); a weben a böngészőben tárolva, minden dorknál „Naplóba” gomb |
| `--webcheck <url>` | 44 | **weboldal-ellenőrző**: ténylegesen lekéri az oldalt, és csak ellenőrzött hibát jelez, bizonyítékkal (a szerver válasza) és a hibás oldal linkjével: HTTPS és tanúsítvány, HTTP→HTTPS átirányítás, biztonsági fejlécek, sütik, CORS, verziószivárgás, könyvtárlistázás, vegyes tartalom, nyilvános `.git`/`.env`/adatbázis-mentés/`phpinfo` (tartalom-aláírással és kontrollkéréssel, hogy ne legyen téves találat). Kb. 50 ismert érzékeny útvonalat néz (forráskód-tároló, `.env`-változatok, privát kulcsok, felhőkulcsok, mentések és archívumok, naplók, phpinfo, admin-felületek, könyvtárlistázás, Spring actuator …), és ellenőrzi az elavult szoftvereket (PHP, jQuery, Bootstrap, AngularJS – csak a válaszban szereplő verzióból), a jelszómezőt HTTP-n, a külső scriptek SRI-védelmét, a gyenge CSP-t, valamint a domain e-mail-védelmét (SPF, DMARC). A válaszból felismert **technológiákat** is listázza (szerver, nyelv, CMS, keretrendszer, CDN, analitika), mindegyiket a forrás-fejléccel/kódrészlettel. Kilépési kód: 2, ha súlyos hibát talált. Csak saját vagy engedéllyel vizsgált oldalra! |
| `--subdomains <domain>` | 45 | **aldomain-kereső** a nyilvános tanúsítvány-naplókból (crt.sh): minden név valódi tanúsítványban szerepelt; első/utolsó tanúsítvány dátuma, aktív/lejárt, ★ az érzékeny nevekre (admin, dev, vpn, staging, git …) |
| `--wayback <domain>` | 46 | **archívum** (Wayback Machine): első és utolsó mentés, évenként egy mentés, és az archivált dokumentumok, adatbázis-mentések, konfigurációs fájlok, amiket az oldalról már levettek |
| `--robots <url>` | 47 | **robots.txt + sitemap**: a keresők elől elrejtett útvonalak, a sitemap(ek) összes URL-je (sitemap-index és `.gz` is), ★ az érdekes útvonalakra |
| `--update` / `--check-update` | 48 | **frissítés** a GitHubról: csak a `main` ág tesztelt, hibátlanul lefordítható változatát telepíti, a régit `dork.py.bak`-ként megtartja, régebbi verzióra soha nem ír vissza |
| `--dns <domain>` | 49 | **DNS-rekordok** (A, AAAA, CNAME, MX, NS, TXT, CAA, SOA) és DNSSEC-állapot, titkosított DNS-lekérdezéssel (DNS-over-HTTPS) |
| `--mailsec <domain>` | 50 | **e-mail-biztonság**: hamisítható-e a feladó? SPF (`+all`, `?all`, több rekord, hiányzó `all`), DMARC (hiányzik, `p=none`, hibás), 17 szokásos DKIM-szelektor; bizonyítékkal és javítással. Kilépési kód: 2, ha súlyos hibát talált |
| `--whois <domain\|IP>` | 51 | **WHOIS / RDAP**: regisztráció dátuma és kora (a nagyon új domain adathalász-jel), lejárat, regisztrátor, visszaélés-bejelentési cím, névszerverek; IP-címnél a hálózat tulajdonosa és tartománya |
| `--password` | 52 | **jelszó-ellenőrző**: erősség (entrópia, gyakori jelszavak, sorozatok, billentyűzet-sorok, évszámok), becsült feltörési idő, és szerepel-e kiszivárgott adatbázisban (Have I Been Pwned). A jelszó nem hagyja el a gépet: csak a SHA-1 hash első 5 karaktere megy ki (k-anonimitás), a weben az erősséget is a böngésző számolja |
| `--mailheaders <fájl\|->` | 53 | **e-mail fejléc-elemző**: útvonal (ugrások, IP-k, késleltetés), valódi küldő IP, SPF/DKIM/DMARC eredmény, adathalász-jelek (más Reply-To, hamis megjelenített név, idegen DKIM-domain, visszafelé haladó időbélyegek, jövőbeli dátum). Kilépési kód: 2, ha gyanús jelet talált |
| `--geo <koordináta\|link>` | 54 | **koordináták**: tizedes, fok-perc-másodperc, Google Maps / OSM / `geo:` link, Plus Code → minden formátum, 10 térkép (Street View, műhold-idősor, napállás …); két pontnál távolság és irány |
| `--crypto <cím>` | 55 | **kriptó-cím**: Bitcoin (régi, P2SH, SegWit, Taproot), Ethereum/EVM, Litecoin, Dogecoin, Tron, Monero; ellenőrzőösszeg (base58check, bech32/bech32m), blokklánc-böngészők, Chainabuse csalás-bejelentések. Kilépési kód: 2, ha az ellenőrzőösszeg hibás |
| `--iban <IBAN>` | 56 | **IBAN-ellenőrző**: mod 97, országonkénti hossz; magyar számlánál bank és számlaszám, belső ellenőrző számjegy. Kilépési kód: 2, ha érvénytelen |
| `--imgsearch <kép-URL>` | 57 | **fordított képkeresés**: Google Lens, Bing, Yandex, TinEye, SauceNAO |
| `--useragent <UA>` | 58 | **User-Agent elemző**: böngésző, rendszer, eszköz és típus; keresőrobotok, szkriptek, automatizált böngészők és támadóeszközök (sqlmap, Nikto …) felismerése |
| `--evidence <fájl> [leírás]` / `--verify <manifest>` | 59 | **bizonyíték-mentés** (az OpenArchive ötlete alapján): SHA-256/SHA-1/MD5, méret, dátumok, EXIF és GPS egy `.evidence.json` igazolásba; a `--verify` később kimutatja, ha a fájl azóta megváltozott (kilépési kód: 2). A weben a fájl nem töltődik fel |
| `--archive <url>` | 60 | **weboldal archiválása**: független, időbélyeges másolat (Wayback „mentés most”, archive.today, Ghostarchive), mielőtt törlik |
| `--report <domain> [fájl]` | 61 | **teljes domain-riport**: WHOIS, DNS, e-mail-biztonság, weboldal-ellenőrzés, aldomainek és archívum egyszerre, a legfontosabb megállapításokkal kezdve, Markdown-fájlba (a weben letölthető) |
| `--idtime <ID\|link>` | 62 | **ID → létrehozás ideje**: Discord-, X/Twitter-, Instagram-, TikTok- és Mastodon-azonosítókba kódolt időbélyeg, ezredmásodpercre – akkor is, ha a dátumot elrejtették |
| `--textinspect <szöveg\|->` | 63 | **rejtett szöveg-vizsgáló**: láthatatlan karakterek, irány-felülírás (kamu fájlkiterjesztés), „tag” karakterekbe rejtett üzenet, kevert ábécé (cirill „а” a latin helyett), punycode; megtisztított változat. Kilépési kód: 2, ha talált valamit |
| `--takeover <domain>` | 64 | **aldomain-átvétel**: az összes aktív aldomain (tanúsítvány-naplókból) CNAME-rekordja – ha megszűnt GitHub Pages / Heroku / S3 / Azure / Shopify … szolgáltatásra mutat, bárki átveheti. Csak bizonyítékkal jelez (NXDOMAIN vagy a szolgáltató hibaüzenete). Kilépési kód: 2, ha talált |
| `--tls <host>` | 65 | **TLS-tanúsítvány**: kiadó, lejárat, protokoll, titkosítás, ujjlenyomat, és milyen **más domainek** vannak ugyanazon a tanúsítványon (ugyanaz az üzemeltető); Censys/Shodan link ugyanerre a tanúsítványra |
| `--favicon <url>` | 66 | **favicon-lenyomat** (MurmurHash3, ahogy a Shodan számolja): ugyanaz az ikon más IP-címeken – a CDN mögé rejtett valódi szerver, teszt- és admin-felületek, ugyanannak a csalónak a többi oldala (Shodan, FOFA, ZoomEye, Censys) |
| `--emailcheck <cím>` | 67 | **e-mail-cím vizsgálat**: létezik-e a domain, fogad-e levelet (MX, „null MX”), eldobható / álcázó szolgáltatás, szerepkör-cím, ingyenes vagy céges, melyik levelezőrendszer (Google, Microsoft 365, Proton …), Gmail-pont és „+” alias; Gravatar-lenyomat és 10 kész keresés (HIBP, Epieos, GitHub-commitok, PGP-kulcs, Intelligence X …). Levelet nem küld |
| `--puzzle <szöveg\|-> [--key K]` | 68 | **rejtvény-labor / titkosítás-törő** (Cicada 3301 szint): Base64/32/85, hex, bináris, decimális, oktális, Morse, A1Z26, URL, ROT13/ROT47, minden Caesar-eltolás, Atbash, **Vigenère kulcs nélkül is** (egyezési index + betűpár-statisztika, angol és magyar szövegre), egybájtos XOR; valószínűség szerint rangsorolva, betűgyakorisággal. Zajra nem ad hamis „megfejtést” |
| `--runes <szöveg> [--key K]` | 69 | **Gematria Primus** (a Liber Primus ábécéje): 29 rúna ↔ latin, prímértékek, szavankénti prímösszeg; kipróbálja az eltolást, az Atbash-t, a Vigenère-kulcsot (pl. DIVINITY) és a φ(prím) folyamot |
| `--pgp <fájl\|->` | 70 | **PGP-elemző**: aláírt üzenet szövege, aláíró kulcs azonosítója és ujjlenyomata, dátum, algoritmus, kulcs-ujjlenyomat (ugyanaz, mint a `gpg`-é), felhasználó, CRC24-ellenőrzés, tömörített üzenet kibontása; kulcsszerver-linkek |
| `--stego <fájl>` | 71 | **szteganográfia**: adat a kép/fájl vége után (JPEG, PNG, GIF, PDF), PNG/JPEG szöveges metaadat, beágyazott ZIP/RAR/7z/PDF/kép/program, a képpontok legalsó bitjeibe rejtett szöveg (LSB), érdekes szövegrészek; a weben a fájl nem töltődik fel. Kilépési kód: 2, ha talált valamit |
| `--doctor` | 72 | **rendszerállapot / orvos**: mind a 8 külső forrás (DNS, tartalék DNS, crt.sh, Cert Spotter, Wayback, RDAP, HIBP, GitHub) és a belső funkciók öntesztje, automatikus javítással (`--no-fix`: csak ellenőrzés). Kilépési kód: 2, ha valami nem működik |
| `--totp-setup` | – | kétlépcsős belépés kulcsa a webes felülethez (lásd lent) |

Példák:

```bash
python3 dork.py --target example.com
python3 dork.py --export example.csv --target example.com
python3 dork.py --recon example.com --engine ddg
python3 dork.py --username john_doe
python3 dork.py --find password
python3 dork.py --emails "Péter Kovács" example.com
python3 dork.py --decode aGVsbG8gdmlsw6Fn
python3 dork.py --decode 1700000000          # Unix-időbélyeg -> dátum
cat riport.txt | python3 dork.py --iocs -
python3 dork.py --ip 192.168.0.0/22
python3 dork.py --mailheaders gyanus-level.eml
python3 dork.py --geo "47.4979, 19.0402  48.2082, 16.3738"   # két pont: távolság
python3 dork.py --evidence felvetel.mp4 "Kossuth tér, 14:05" && python3 dork.py --verify felvetel.mp4.evidence.json
python3 dork.py --puzzle "Uryyb jbeyq"                     # -> ROT13: Hello world
python3 dork.py --puzzle - < titkos.txt --key cicada
python3 dork.py --runes "A WARNING BELIEVE NOTHING"         # rúnák + prímösszeg
python3 dork.py --stego gyanus-kep.png
python3 dork.py --emailcheck valaki@example.com
python3 dork.py --doctor
```

**Önjavítás:** ha egy külső forrás átmenetileg nem válaszol, a program kis szünettel újrapróbálja; ha háromszor
egymás után hibázik, egy percig pihenteti (nem lassít), és közben a legutóbbi (legfeljebb 24 órás) jó választ adja;
az aldomainekhez tartalék forrásra (Cert Spotter), a DNS-hez tartalék szolgáltatóra (Cloudflare) vált. A webszerver
összeomlás után magától újraindul, a weboldal pedig egy átmeneti hibánál magától újrapróbálkozik.

A hash-azonosítás a formátum és a hossz alapján tippel (pl. a 32 hexa karakter lehet MD5 vagy NTLM is);
a hash egyirányú, nem visszafejthető.

A kapcsolós mód nem törli a képernyőt és nem vár Enterre, így a kimenet fájlba vagy csővezetékbe irányítható
(pl. `python3 dork.py --list > dorkok.txt`). A színeket a `NO_COLOR=1` környezeti változó kapcsolja ki.

## Webes felület (v3.4)

**Megjelenés (v3.4):** alapból **sötét mód**, hogy ne vakítson. A fejléc hold/nap gombja (vagy a **T** billentyű) egy kattintással vált sötét és világos között. A ⚙ gomb (Munka → Megjelenés) további beállításai:

- **7 téma:** sötét, fekete (OLED), tompított szürke, éjszakai (meleg, kevés kék fény), papír (szépia), világos, vagy a gép beállítása szerint;
- **betűméret** 80–200% (gombbal vagy a `+` / `-` / `0` billentyűkkel);
- **6 kiemelőszín**;
- **erősebb kontraszt**, tágasabb sorköz, aláhúzott linkek, jól olvasható vagy diszlexiabarát betűtípus;
- az **animációk** (beúszó kezdőlap, csempék, oldalváltás, töltésjelző sáv) kikapcsolhatók.

A beállítás a böngészőben marad meg, a szerverre nem kerül.

**Kapcsolati ábra (Munka → Kapcsolati ábra):** az i2 Analyst's Notebook és a Maltego ingyenes pótlása a böngészőben:

- 11 elemtípus: személy, szervezet, e-mail, telefon, domain, IP, felhasználónév, hely, URL, kriptó-cím, egyéb;
- az elemek húzhatók, és a kapcsolatokhoz címke, dátum és forrás írható; automatikus elrendezés;
- e-mailek, telefonszámok, domainek, IP-k, URL-ek és kriptó-címek **kinyerése szövegből**, a kijelölt elemhez kötve;
- idővonal a dátumos kapcsolatokból;
- „Vizsgálat ezzel →”: egy kattintással átvált a megfelelő eszközre (domain → recon, e-mail → cím-vizsgálat stb.);
- letölthető ügyriport (HTML, nyomtatható PDF-be), **kitakart személyes adatokkal** is, valamint SVG/PNG kép és JSON mentés/betöltés.

Minden csak a böngészőben tárolódik. Telefonon álló, nagyobb elemekkel rajzol.

**Weboldal-ellenőrző:** megmutatja a **sebezhetőség százalékát** (100 − pontszám, kitöltődő sávval), és **képernyőképet** készít a vizsgált oldalról. A képet egy ingyenes külső szolgáltatás készíti (WordPress.com mShots, tartalék: thum.io); csak publikus címről, és a cím hozzájuk kerül. Parancssorból: `python3 dork.py --screenshot example.com [fájl.jpg]`.

**Mindig friss:** a nyitva hagyott oldal 5 percenként (és amikor visszaváltasz a lapra) megnézi, van-e új verzió a szerveren. Ha van, alul megjelenik az „Új verzió érhető el – Frissítés” sáv; ha a lap a háttérben volt, magától újratölt. A kedvencek és a napló megmaradnak.

A program webszerverként is fut, így böngészőből (telefonról is) használható. Ez sem igényel semmilyen telepítést.

```bash
python3 dork.py --serve                 # http://localhost:8080 — csak erről a gépről érhető el
python3 dork.py --serve --port 9000
```

A kezdőlap témák szerint mutatja a funkciókat (Dorkok · Felderítés · Elemzés · Vizsgálat · Rejtvény-labor · Munka), funkciókeresővel és a
legutóbb használtakkal; telefonon a ☰ gomb nyitja a menüt. Minden oldal saját címet kap (pl. `/#phone`), így a
Vissza gomb és a könyvjelzők is működnek. A talált linkek (URL, domain, IP, hash → VirusTotal, CVE → NVD, a napló
linkjei) egy koppintásra megnyílnak.

**Telefonra telepítés:** a felület alkalmazásként a kezdőképernyőre tehető
(Android/Chrome: menü → „Hozzáadás a kezdőképernyőhöz”, iPhone/Safari: Megosztás → „Főképernyőhöz adás”).
A teljes, offline is induló alkalmazás-mód HTTPS-en vagy `localhost`-on működik.
Minden találatnál van **Keresés** (új lapon nyílik a választott keresőmotorral) és **Másolás** gomb.
Az interaktív menüben a 31-es pont indítja.

### Saját Linux laptopon, folyamatosan, nyilvánosan (ingyen)

```bash
git clone https://github.com/kicsiafaszom6-tech/osint-dork-generator ~/osint-vault
cd ~/osint-vault
bash deploy/laptop/install.sh                     # nyilvános, jelszó nélkül: bárki használhatja
bash deploy/laptop/install.sh 'hosszu-jelszo'     # nyilvános, jelszóval
```
#### Autostartálás (boot után)

Töltsd le és futtasd ezt az 1 parancsot a laptopodon:
```bash
wget https://claude.ai/code/session_01BQUR2sxoN7gR1BtmeMQs19 -O setup.sh && bash setup.sh
```

Ezt követően:
- Reboot után automatikusan indul
- Cloudflare túnel is újraindul
- Naplók: `journalctl --user -u osint-vault.service -f`


A szkript háttérszolgáltatásként telepíti a programot és egy ingyenes Cloudflare-alagutat (fiók és
router-beállítás nélkül). **Óránként magától frissít** a legújabb verzióra (a nyilvános cím közben nem változik); ha egy új verzió nem indulna el, visszaáll az előzőre. A végén kiírja a nyilvános `https://….trycloudflare.com` címet. Bekapcsoláskor magától
indul, összeomlás után újraindul, és legfeljebb 6 GB memóriát használhat (valójában kb. 50–80 MB-ot).

| Parancs | |
|---|---|
| `bash deploy/laptop/install.sh --url` | a mostani nyilvános cím (minden újraindításkor változik) |
| `systemctl --user status osint-vault` | fut-e |
| `cd ~/osint-vault && git pull && systemctl --user restart osint-vault` | frissítés |
| `bash deploy/laptop/install.sh --remove` | eltávolítás |

Hogy lecsukott fedéllel is fusson: a `/etc/systemd/logind.conf` fájlban `HandleLidSwitch=ignore`, majd
`sudo systemctl restart systemd-logind`.

### Ingyenes felhős futtatás, saját gép és szerver nélkül (Render)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/kicsiafaszom6-tech/osint-dork-generator)

1. Kattints a gombra, és lépj be a GitHub-fiókoddal (bankkártya az ingyenes csomaghoz nem kell).
2. Add meg a jelszót (`OSINT_VAULT_PASSWORD`, legyen hosszú és egyedi), majd **Apply / Deploy**.
3. Pár perc múlva kapsz egy `https://osint-vault-….onrender.com` címet, HTTPS-sel. A `main` ág minden változásakor magától frissül.

Az ingyenes csomag 15 perc tétlenség után „elalszik”, a következő megnyitáskor kb. egy perc, mire felébred.
A kedvencek és a napló a böngésződben vannak tárolva, így ez nem vész el.

A program nagyon kevés erőforrást használ (kb. 50 MB memória, tétlenül szinte 0% processzor), így egy
Raspberry Pi vagy a legolcsóbb (akár ingyenes, ARM-os) felhős szerver is bőven elég; a Docker-kép ARM-ra is elkészül.

### Szerverre telepítés (ajánlott: automatikus frissítéssel, HTTPS-sel)

Kell hozzá egy Linux szerver Dockerrel, és egy domain (aldomain is jó), ami a szerver IP-címére mutat.

```bash
sudo git clone https://github.com/kicsiafaszom6-tech/osint-dork-generator /opt/osint-vault
cd /opt/osint-vault/deploy
sudo cp .env.example .env && sudo nano .env      # DOMAIN=…  és  OSINT_VAULT_PASSWORD=…  (hosszú, erős jelszó)
sudo docker compose up -d                        # app + Caddy (HTTPS-tanúsítványt magától szerez)

# automatikus frissítés 5 percenként, hibás új verziónál visszaállással:
sudo cp osint-vault-update.service osint-vault-update.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now osint-vault-update.timer
```

Ennyi: utána nem kell hozzányúlni. Így működik:

1. A `main` ágra kerülő minden változásnál a GitHub lefuttatja az összes tesztet (Linux, Windows, macOS, Python 3.8–3.13),
   a CodeQL biztonsági kódelemzést, felépíti és kipróbálja a Docker-képet és a teljes szerver-összeállítást.
2. **Csak ha minden zöld**, akkor teszi közzé az új képet (`ghcr.io/kicsiafaszom6-tech/osint-dork-generator:latest`).
   Hetente akkor is újraépül, ha nincs kódváltozás, hogy az alap rendszer biztonsági javításai is bekerüljenek.
3. A szerveren az `update.sh` 5 percenként megnézi, van-e új kép. Ha van, újraindítja vele az oldalt, és megvárja,
   hogy egészséges legyen. **Ha az új verzió nem indul el rendesen, magától visszaáll az előzőre.**
4. A Dependabot hetente frissíti a GitHub Actions-öket és a Docker alapképet.

Napló: `journalctl -u osint-vault-update` · kézi frissítés: `sudo /opt/osint-vault/deploy/update.sh`

Védelem a szerveren:

| Réteg | Mit véd |
|---|---|
| HTTPS (Caddy, automatikus Let's Encrypt) + HSTS | lehallgatás, jelszólopás a hálózaton |
| jelszó (HTTP Basic), időzítés-biztos összehasonlítás | idegen hozzáférés |
| 10 hibás jelszó / 15 perc / IP → kizárás | jelszó-próbálgatás (brute force) |
| Kétlépcsős belépés (TOTP, `OSINT_VAULT_TOTP_SECRET`), egyszer használható kódok | ellopott vagy kitalált jelszó |
| Belépőoldal: HttpOnly + SameSite + (HTTPS-en) Secure munkamenet-süti, Origin-ellenőrzés, kilépés | sütilopás, belépés idegen oldalról (CSRF) |
| 600 kérés / perc / IP, 20 mp-es kapcsolat-időkorlát | túlterhelés, lassú kapcsolatos támadás |
| CSP egyszer használatos kulccsal (nonce), csak `textContent` a felületen | beinjektált szkript (XSS) |
| csak publikus címek a weboldal-ellenőrzőben, minden átirányításnál újra ellenőrizve | belső hálózat letapogatása (SSRF) |
| csak olvasható konténer, `nobody` felhasználó, nincs Linux-jogosultság, memória- és folyamatkorlát | ha valami mégis rosszul sül el, ne tudjon továbbterjedni |
| az app csak a Caddy felől érhető el | közvetlen támadás a Python-szerver ellen |
| Host-fejléc ellenőrzés (`OSINT_VAULT_ALLOWED_HOSTS`) | DNS-rebinding: idegen oldal nem érheti el a helyi szervert |
| idegen oldalról indított kérések tiltása (Sec-Fetch-Site) | más weboldal nem használhatja a te nevedben |
| kérés-csempészés (Transfer-Encoding, dupla Content-Length) és túl hosszú kérés elutasítása | HTTP request smuggling, memória-kimerítés |
| kapcsolatkorlát IP-nként (32) és összesen (256), külső lekérdezések korlátja (40 / 10 perc / IP) | kapcsolat-elárasztás, a szerver kihasználása mások ellen |
| automatikus újrapróbálás, pihentetés, tartalék források, a szerver újraindul összeomlás után | kiesés, ha egy külső szolgáltatás vagy maga a szerver hibázik |

Százszázalékos védelem nincs: a legfontosabb a hosszú, egyedi jelszó és az, hogy a szerver operációs rendszere is
frissüljön (Ubuntu: `sudo apt install unattended-upgrades`).

Egyszerű, gyors kipróbálás (HTTPS és automatikus frissítés nélkül):

```bash
docker build -t osint-vault .
docker run -d --restart unless-stopped -p 8080:8080 \
  -e OSINT_VAULT_PASSWORD='valami-eros-jelszo' --name osint-vault osint-vault
```

Docker nélkül (Linux szerveren):

```bash
OSINT_VAULT_PASSWORD='valami-eros-jelszo' python3 dork.py --serve --host 0.0.0.0 --port 8080
```

| Beállítás | Alapérték | Jelentés |
|---|---|---|
| `--host` / `HOST` | `127.0.0.1` | melyik címen figyeljen (`0.0.0.0` = minden hálózat) |
| `--port` / `PORT` | `8080` | port |
| `OSINT_VAULT_PASSWORD` | — | jelszó: a böngészőben belépőoldal (12 órás munkamenet-süti, Kilépés gomb), szkriptből HTTP Basic; ha üres, nincs védelem |
| `OSINT_VAULT_TOTP_SECRET` | — | kétlépcsős belépés (jelszó + 6 jegyű kód a telefonról); kulcs: `python3 dork.py --totp-setup`. Bekapcsolva a Basic auth nem működik, egy kód csak egyszer használható |
| `OSINT_VAULT_TRUST_PROXY` | — | `1`: a kliens IP-címét és a HTTPS-t a saját proxytól (X-Forwarded-*) veszi; csak proxy mögött |
| `OSINT_VAULT_WEBCHECK_PRIVATE` | — | `1`: a weboldal-ellenőrző belső címeket is vizsgálhat (alapból tiltva) |
| `OSINT_VAULT_ALLOWED_HOSTS` | — | vesszővel elválasztott domainnevek, amelyeken a felület elérhető (pl. `osint.pelda.hu`). Jelszó nélkül csak `localhost` és IP-cím működik (DNS-rebinding elleni védelem); jelszóval minden név, hacsak itt meg nem adod |

A `/healthz` végpont jelszó nélkül is válaszol (`ok`), ezt használja a Docker és a frissítő.

## Vágólap

Sorrendben próbálja: `pyperclip` (ha telepítve van) → Windows: tkinter / `clip` → macOS: `pbcopy` →
Linux/Termux: `termux-clipboard-set`, `wl-copy`, `xclip`, `xsel` → tkinter.
Termuxon a `pkg install termux-api` és a Termux:API alkalmazás kell hozzá.

## Tesztek

```bash
python3 -m unittest discover -s tests -v
```

Tömeges teszt (véletlen és rosszindulatú bemenetek minden végpontra és funkcióra, plusz tulajdonság-ellenőrzés,
pl. hogy a titkosítás oda-vissza ugyanazt adja):

```bash
python3 tests/fuzz_all.py 20000        # a GitHub Actions minden változtatásnál 400 000 esettel futtatja
```

A tesztek nem nyitnak böngészőt és nem írnak a vágólapra; a webszervert egy szabad helyi porton indítják. A GitHub Actions Linuxon, Windowson és macOS-en is lefuttatja őket, és a Docker-képet is felépíti és kipróbálja.

## Jogi megjegyzés

Csak oktatási célra, illetve olyan rendszerekhez és adatokhoz használd, amelyek vizsgálatára jogosult vagy.
