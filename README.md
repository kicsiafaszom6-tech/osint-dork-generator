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

Példák:

```bash
python3 dork.py --target example.com
python3 dork.py --export example.csv --target example.com
python3 dork.py --recon example.com --engine ddg
python3 dork.py --username john_doe
python3 dork.py --find password
```

A kapcsolós mód nem törli a képernyőt és nem vár Enterre, így a kimenet fájlba vagy csővezetékbe irányítható
(pl. `python3 dork.py --list > dorkok.txt`). A színeket a `NO_COLOR=1` környezeti változó kapcsolja ki.

## Vágólap

Sorrendben próbálja: `pyperclip` (ha telepítve van) → Windows: tkinter / `clip` → macOS: `pbcopy` →
Linux/Termux: `termux-clipboard-set`, `wl-copy`, `xclip`, `xsel` → tkinter.
Termuxon a `pkg install termux-api` és a Termux:API alkalmazás kell hozzá.

## Tesztek

```bash
python3 -m unittest discover -s tests -v
```

A tesztek nem nyitnak böngészőt és nem írnak a vágólapra. A GitHub Actions Linuxon, Windowson és macOS-en is lefuttatja őket.

## Jogi megjegyzés

Csak oktatási célra, illetve olyan rendszerekhez és adatokhoz használd, amelyek vizsgálatára jogosult vagy.
