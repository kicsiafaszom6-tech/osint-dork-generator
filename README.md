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

### Új funkciók (v2.1)

| Kapcsoló | Menü | Mit csinál |
|---|---|---|
| `--target <domain>` | 25 | mind a 28 dorkot egy domainre szabja; a `--list`, `--category` és `--export` mellé is megadható |
| `--recon <domain>` | 26 | 12 passzív recon-link (Wayback, crt.sh, Shodan, Censys, VirusTotal, WHOIS …) |
| `--username <név>` | 27 | profil-linkek 14 platformon (GitHub, X, Instagram, TikTok, Reddit …); nem ellenőrzi, hogy a profil létezik-e |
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
```

A hash-azonosítás a formátum és a hossz alapján tippel (pl. a 32 hexa karakter lehet MD5 vagy NTLM is);
a hash egyirányú, nem visszafejthető.

A kapcsolós mód nem törli a képernyőt és nem vár Enterre, így a kimenet fájlba vagy csővezetékbe irányítható
(pl. `python3 dork.py --list > dorkok.txt`). A színeket a `NO_COLOR=1` környezeti változó kapcsolja ki.

## Webes felület (v2.1)

A program webszerverként is fut, így böngészőből (telefonról is) használható. Ez sem igényel semmilyen telepítést.

```bash
python3 dork.py --serve                 # http://localhost:8080 — csak erről a gépről érhető el
python3 dork.py --serve --port 9000
```

Fülek: Dorkok (cél domain + szűrés), Builder (beépített ellenőrzővel), Kedvencek, Domain recon, Typosquatting,
Felhasználónév, E-mail, Telefonszám, IP / CIDR, IOC-kinyerő, URL-elemző, Hash, EXIF, Időbélyeg, Kódolás, Operátorok, Napló, Tudástár, Export. A **☆ Kedvenc** gombbal dorkokat menthetsz; ezek csak a böngésződben tárolódnak
(localStorage), és a Kedvencek fülön letölthetők.
A **Tudástár** a terminálos menü összes referencia-anyagát tartalmazza (eszközök, MITRE, Threat Intelligence,
tracking, forensics, jog, forráskönyv stb.), kereshetően.

**Telefonra telepítés:** a felület alkalmazásként a kezdőképernyőre tehető
(Android/Chrome: menü → „Hozzáadás a kezdőképernyőhöz”, iPhone/Safari: Megosztás → „Főképernyőhöz adás”).
A teljes, offline is induló alkalmazás-mód HTTPS-en vagy `localhost`-on működik.
Minden találatnál van **Keresés** (új lapon nyílik a választott keresőmotorral) és **Másolás** gomb.
Az interaktív menüben a 31-es pont indítja.

### Szerverre telepítés

Ha más gépekről (például a telefonodról vagy az internetről) is elérhetővé teszed, **mindig állíts be jelszót**.
A böngésző ilyenkor bejelentkezést kér: a felhasználónév bármi lehet, a jelszó az, amit megadtál.

Dockerrel:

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
| `OSINT_VAULT_PASSWORD` | — | jelszó (HTTP Basic); ha üres, nincs védelem |

A `/healthz` végpont jelszó nélkül is válaszol (`ok`), ezt használhatja a Docker vagy egy terheléselosztó.
A szerver csak linkeket és lekérdezéseket készít: a keresést a böngésződ végzi, a szerver maga nem kér le semmit a célokról.
Interneten érdemes HTTPS-t adó proxy (pl. Caddy vagy nginx) mögé tenni.

## Vágólap

Sorrendben próbálja: `pyperclip` (ha telepítve van) → Windows: tkinter / `clip` → macOS: `pbcopy` →
Linux/Termux: `termux-clipboard-set`, `wl-copy`, `xclip`, `xsel` → tkinter.
Termuxon a `pkg install termux-api` és a Termux:API alkalmazás kell hozzá.

## Tesztek

```bash
python3 -m unittest discover -s tests -v
```

A tesztek nem nyitnak böngészőt és nem írnak a vágólapra; a webszervert egy szabad helyi porton indítják. A GitHub Actions Linuxon, Windowson és macOS-en is lefuttatja őket, és a Docker-képet is felépíti és kipróbálja.

## Jogi megjegyzés

Csak oktatási célra, illetve olyan rendszerekhez és adatokhoz használd, amelyek vizsgálatára jogosult vagy.
