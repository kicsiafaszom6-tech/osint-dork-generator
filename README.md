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
