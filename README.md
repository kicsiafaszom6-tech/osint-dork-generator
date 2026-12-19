# osint-dork-generator

**The OSINT Vault — Google Dork Generator (CLI)**

A terminal Google-dork generator and OSINT helper. It uses only the Python standard library, so there is nothing to install.
Runs on Termux (Android), Windows, Linux and macOS under Python 3.8+ (the photo time-zone clue needs 3.9+).

## Getting started

**Online, nothing to install:** https://kicsiafaszom6-tech.github.io/osint-dork-generator/
(see [Online edition](#online-edition) for what works there).

```bash
python3 dork.py          # interactive menu (on Windows: python dork.py)
python3 dork.py --help   # all options
```

## Online edition

The `docs/` folder is a static website (GitHub Pages) that runs this same `dork.py` inside the visitor's browser
tab, with [Pyodide](https://pyodide.org) (CPython compiled to WebAssembly). There is no server: what you type and
the files you open stay on your device. The first visit downloads about 7 MB (Python from the jsDelivr CDN, and
the toolkit) and starts in a few seconds; later visits start in about 2 seconds from the browser's cache.

- **Works there:** everything that runs offline (dorks, builder and linter, IOC extractor, decoders, hashes,
  cipher cracker, PE / LNK / PCAP / document / SQLite / registry / EVTX analyzers, the comment network, the YARA engine, timestamps,
  phone numbers, IBANs, the globe and the photo clue...), plus the online lookups whose services let web pages
  read them, checked in a real browser by CI on every change: DNS records, WHOIS / RDAP, email security, the email
  address check, typosquatting "find registered" (slower than the app: one question at a time), subdomains (from
  the sources that allow it), the password check, and the globe's earthquakes, internet outages and country
  regions. The browser makes those requests itself, and the Privacy & network page lists each one.
- **Needs the app on your computer:** web check, TLS certificate, robots.txt, favicon, screenshot, subdomain
  takeover, the full domain report, the username search and System status (they connect to the target site itself,
  which browsers do not allow), and the Archive and the ransomware claims layer (those services do not let web
  pages read them). In the online edition these tools answer with a short note and send nothing.

After a change to `dork.py`, rebuild the site (a unit test fails while `docs/` is stale):

```bash
python3 tools/build_web.py                      # writes docs/
python3 -m http.server 8000 --directory docs    # try it at http://127.0.0.1:8000/
node tools/web_edition/e2e.js http://127.0.0.1:8000/   # browser test (needs: npm install playwright)
```

GitHub Actions builds the site, checks that `docs/` matches, and tests it in Chromium with Python from the CDN,
like visitors get it. To publish it: Settings → Pages → Deploy from a branch → the branch, folder `/docs`.

## Features

| Option | What it does |
|---|---|
| `--list` | all 28 dorks by category |
| `--category <Name\|1-6>` | one category (Identity, Document, Infra, Exposure, Records, Cloud) |
| `--build` | interactive dork builder |
| `--search <dork>` | copies to clipboard and opens it in Google |
| `--copy <dork>` / `--open <dork>` | clipboard only / browser only |
| `--operators`, `--usecases`, `--workflow`, `--methodology`, `--examples` | reference |
| `--tools`, `--mitre`, `--framework`, `--recs`, `--paper` | Stodelov & Miloslavskaya (2022) |
| `--ti`, `--tracking`, `--practical`, `--metadata`, `--ai`, `--socmint`, `--weblayers`, `--forensics`, `--legal`, `--book` | Khera, Prasad & Kwanoran (2024) |
| `--selftest` | checks Python, the platform and the clipboard |

### New features (v2.1–v3.3)

| Option | Menu | What it does |
|---|---|---|
| `--target <domain>` | 25 | tailors all 28 dorks to one domain; can also be combined with `--list`, `--category` and `--export` |
| `--recon <domain>` | 26 | 12 passive recon links (Wayback, crt.sh, Shodan, Censys, VirusTotal, WHOIS …) |
| `--username <name>` | 27 | profile links on 14 platforms (GitHub, X, Instagram, TikTok, Reddit …); does not check whether the profile exists |
| `--userscan <name> [--cat k]` | – | **a real check across 500+ sites**: whether the account exists (based on the open WhatsMyName list, CC BY-SA 4.0); in the web UI on the Username page |
| `--sun <lat,lon> <date> [hh:mm]` | – | **Sun and shadow** (Bellingcat method): sunrise, sunset, golden hour, the sun's direction and elevation, shadow length; in the web UI it works backwards from object height + shadow length to estimate what time a photo was taken. Computes it with no external service |
| `--find <word>` | 28 | search across the dorks, descriptions and operators |
| `--export <file>` | 29 | save to a `.txt`, `.md`, `.csv` or `.json` file (CSV/JSON also include the ready search link) |
| `--engine <name>` | 30 | search engine: `google` (default), `bing`, `ddg`, `yandex` |
| `--serve` | 31 | web interface (see below) |
| `--emails "<First Last>" <domain>` | 32 | 15 likely corporate e-mail formats (accents stripped) + search dorks |
| `--decode <text>` | 33 | detects and decodes Base64, Base64url, URL, hex, binary, HTML entity, JWT, ROT13; identifies hash type (MD5, SHA-1/256/512, bcrypt, Argon2, shadow …) |
| `--encode <text>` | 33 | encodes into all of the formats above |
| `--iocs <text>` / `--iocs -` | 34 | extracts IOCs from text or standard input: URL, domain, IPv4/IPv6, e-mail, MD5/SHA-1/SHA-256/SHA-512, CVE; also recognizes defanged input |
| `--defang <text>` / `--refang <text>` | 34 | defangs indicators (`hxxps://evil[.]com`) and restores them |
| `--ip <address\|CIDR>` | 35 | address type (public, private, loopback …), network math (broadcast, mask, host count), 8 recon links for a public address |
| `--lint <dork>` | 36 | checks a query: unbalanced quotes/parentheses, space after the operator, removed (`cache:`, `related:`) and non-Google operators (`filename:`, `hostname:`), lowercase `or`, the 32-word limit; the Builder shows it too |
| `--url <url>` | 37 | splits a URL into parts, decodes parameters, phishing signals (IP-address host, punycode/IDN, `@`, shortener, brand name on a foreign domain, redirect parameter …) and a risk level; does not open the address |
| `--hash <file\|text\|->` | 38 | MD5, SHA-1, SHA-256, SHA-512; on the web the file is not uploaded, the browser computes it |
| `--typo <domain> [--check]` | 39 | mistyped and deceptive domain variants (dropped/doubled/swapped letter, adjacent key, look-alike character: `0/o`, `rn/m`, hyphen, other TLD, `login-` prefix …) + brand-protection dorks; the list itself queries nothing. `--check` asks DNS which variants are registered now, which have a website or a mail server, and which sit on the original's own servers or on a parking service |
| `--phone <number>` | 40 | phone number (+country code or 06): country, for a Hungarian number the type and original carrier, all the usual notations, search dorks, WhatsApp/Telegram link |
| `--exif <image>` | 41 | JPEG/TIFF metadata: make, model, lens, serial number, date, exposure, GPS + map links; the capture time in UTC (from the camera clock and the UTC offset it wrote, or from the GPS clock) and, for a photo without GPS, the countries whose clocks showed that offset; on the web the image is not uploaded |
| `--tzcountries <offset> [time]` | – | countries where a time zone had this UTC offset at that moment (`+02:00`, `-05:30`, `UTC+9` …), from the IANA tz database on your system (on Windows: `pip install tzdata`); a photo's offset narrows down where it was taken, it does not locate it |
| `--ocr <image> [--lang hun+eng]` | – | text in an image (OCR), read by Tesseract on this computer; optional: needs the Tesseract program and its language data (Linux: `apt-get install tesseract-ocr tesseract-ocr-hun`) and `pip install pytesseract pillow`. A missing language falls back to English with a note. The text goes to standard output (so it can go to a file), the languages and Tesseract's mean word confidence to standard error |
| `--reverse-image <image\|URL>` | – | reverse image search: for an image URL, the search links of Google Lens, Bing, Yandex and TinEye; for a file, their upload pages (a local image cannot travel in a link, and this tool does not send it anywhere) |
| `--time <value>` | 42 | Unix (s/ms/µs), Windows FILETIME, WebKit/Chrome, ISO 8601, EXIF date, e-mail date or `now` → UTC, Budapest, New York (with daylight saving), day of the week, relative time |
| `--note <text>` / `--notes` | 43 | investigation journal with a timestamp, to a Markdown file (`~/osint-journal.md`, or `OSINT_VAULT_NOTES`); on the web stored in the browser, with a "To journal" button on every dork |
| `--webcheck <url>` | 44 | **website checker**: actually fetches the page and reports only verified issues, with evidence (the server's response) and a link to the affected page: HTTPS and certificate, HTTP→HTTPS redirect, security headers, cookies, CORS, version leakage, directory listing, mixed content, public `.git`/`.env`/database backup/`phpinfo` (with content signatures and a control request, so there are no false positives). It checks around 50 known sensitive paths (source-code repository, `.env` variants, private keys, cloud keys, backups and archives, logs, phpinfo, admin panels, directory listings, Spring actuator …), and checks for outdated software (PHP, jQuery, Bootstrap, AngularJS — only from the version present in the response), a password field over HTTP, SRI protection on external scripts, a weak CSP, and the domain's e-mail protection (SPF, DMARC). It also lists the **technologies** detected from the response (server, language, CMS, framework, CDN, analytics), each with the source header/snippet. Exit code: 2 if it found a serious issue. For your own sites, or ones you have permission to test, only! |
| `--subdomains <domain> [--resolve]` | 45 | **subdomain finder** from six public sources at once — certificate logs (crt.sh, Cert Spotter), DNS records (HackerTarget, RapidDNS), page scans (urlscan.io), infostealer URL lists (Hudson Rock) — merged, each name with the sources that saw it, its certificate dates, the dates and addresses it was seen with; ★ for sensitive names (admin, dev, vpn, staging, git …). `--resolve` (a checkbox on the web) asks DNS which names exist now. Only observed names: sources that mix in generated guesses are not used. On the web: filter box and CSV download |
| `--wayback <domain>` | 46 | **archive** (Wayback Machine, urlscan.io): first and last snapshot, one snapshot per year, the archived documents, database backups and configuration files on the domain and its subdomains that have since been taken off the site, the pages that took parameters (with the parameter names worth a look: redirect, file path, secret, debug), archived addresses that kept a token or password (a finding), and urlscan.io scans with a screenshot |
| `--robots <url>` | 47 | **robots.txt + sitemap**: paths hidden from search engines, all URLs from the sitemap(s) (including sitemap index and `.gz`), ★ for interesting paths |
| `--update` / `--check-update` | 48 | **update** from GitHub: installs only the tested, cleanly compilable version of the `main` branch, keeps the old one as `dork.py.bak`, and never rolls back to an older version |
| `--dns <domain>` | 49 | **DNS records** (A, AAAA, CNAME, MX, NS, TXT, CAA, SOA) and DNSSEC status, using an encrypted DNS query (DNS-over-HTTPS) |
| `--mailsec <domain>` | 50 | **e-mail security**: can the sender be spoofed? SPF (`+all`, `?all`, multiple records, missing `all`), DMARC (missing, `p=none`, broken), 17 common DKIM selectors; with evidence and a fix. Exit code: 2 if it found a serious issue |
| `--transform <type> <transform> <value>` | – | **graph transform** (Maltego-style), the same as on the Relationship graph page: `domain dns\|whois\|subs\|cert\|site`, `ip ptr\|whois`, `email domain\|mx`, `url domain\|site`, `user accounts`; prints each entity with its relationship and the source |
| `--whois <domain\|IP>` | 51 | **WHOIS / RDAP**: registration date and age (a very new domain is a phishing signal), expiry, registrar, abuse-report address, name servers; for an IP address the network's owner and range |
| `--password` | 52 | **password checker**: strength (entropy, common passwords, sequences, keyboard rows, years), estimated cracking time, and whether it appears in a leaked database (Have I Been Pwned). The password never leaves the machine: only the first 5 characters of the SHA-1 hash go out (k-anonymity), and on the web the browser computes the strength too |
| `--mailheaders <file\|->` | 53 | **e-mail header analyzer**: the route (hops, IPs, delay), the real sending IP, SPF/DKIM/DMARC result, phishing signals (different Reply-To, fake display name, foreign DKIM domain, timestamps going backwards, a future date). Exit code: 2 if it found a suspicious signal |
| `--geo <coordinate\|link>` | 54 | **coordinates**: decimal, degrees-minutes-seconds, Google Maps / OSM / `geo:` link, Plus Code → every format, 10 maps (Street View, satellite timeline, sun position …); for two points the distance and bearing |
| `--crypto <address>` | 55 | **crypto address**: Bitcoin (legacy, P2SH, SegWit, Taproot), Ethereum/EVM, Litecoin, Dogecoin, Tron, Monero; checksum (base58check, bech32/bech32m), blockchain explorers, Chainabuse scam reports; for a valid Bitcoin or Ethereum address also the current balance (online, no key: blockchain.info / eth.blockscout.com; only the address is sent). Exit code: 2 if the checksum is invalid |
| `--iban <IBAN>` | 56 | **IBAN checker**: mod 97, per-country length; for a Hungarian account the bank and account number, internal check digit. Exit code: 2 if invalid |
| `--imgsearch <image-URL>` | 57 | **reverse image search**: Google Lens, Bing, Yandex, TinEye, SauceNAO |
| `--useragent <UA>` | 58 | **User-Agent analyzer**: browser, system, device and type; detects search crawlers, scripts, automated browsers and attack tools (sqlmap, Nikto …) |
| `--evidence <file> [description]` / `--verify <manifest>` | 59 | **evidence preservation** (inspired by OpenArchive): SHA-256/SHA-1/MD5, size, dates, EXIF and GPS into an `.evidence.json` attestation; `--verify` later shows if the file has changed since (exit code: 2). On the web the file is not uploaded |
| `--archive <url>` | 60 | **archive a website**: an independent, timestamped copy (Wayback "save now", archive.today, Ghostarchive) before it is taken down |
| `--report <domain> [file]` | 61 | **full domain report**: WHOIS, DNS, e-mail security, website check, TLS (versions, weak ciphers, JARM), subdomains and archive all at once, leading with the most important findings, into a Markdown file (downloadable on the web) |
| `--idtime <ID\|link>` | 62 | **ID → creation time**: the timestamp encoded into Discord, X/Twitter, Instagram, TikTok and Mastodon IDs, to the millisecond — even if the date was hidden |
| `--textinspect <text\|->` | 63 | **hidden-text inspector**: invisible characters, direction override (fake file extension), a message hidden in "tag" characters, mixed alphabets (Cyrillic "а" instead of Latin), punycode; a cleaned-up version. Exit code: 2 if it found something |
| `--takeover <domain>` | 64 | **subdomain takeover**: the CNAME record of the subdomains that may still be in use (a valid certificate, seen in DNS, or a certificate expired in the last two years) — if it points to a discontinued GitHub Pages / Heroku / S3 / Azure / Shopify … service, anyone can take it over. Reports only with evidence (NXDOMAIN or the provider's error message). Exit code: 2 if it found one |
| `--tls <host>` | 65 | **TLS check**: the certificate read in full even when it is untrusted or self-signed (subject, issuer, key, signature, DV/OV/EV, SCTs, chain as sent) and the **other domains** on it; one hello per TLS version (SSL 3.0 – TLS 1.3) and per weak cipher family (NULL, anonymous, EXPORT, RC4, 3DES, no forward secrecy), sent as raw ClientHellos so the result does not depend on the local OpenSSL; known default certificates (OpenSSL, Cobalt Strike, ingress-nginx, Traefik…); the **JARM** fingerprint (a port of Salesforce's reference, BSD-3-Clause) with Shodan/Censys pivots. About 20 short connections to the server |
| `--favicon <url>` | 66 | **favicon fingerprint** (MurmurHash3, the way Shodan computes it): the same icon on other IP addresses — the real server hidden behind a CDN, test and admin panels, the same scammer's other sites (Shodan, FOFA, ZoomEye, Censys) |
| `--emailcheck <address>` | 67 | **e-mail address check**: does the domain exist, does it accept mail (MX, "null MX"), disposable / masking service, role address, free or corporate, which mail system (Google, Microsoft 365, Proton …), Gmail dot and "+" alias; Gravatar fingerprint and 10 ready searches (HIBP, Epieos, GitHub commits, PGP key, Intelligence X …). Sends no mail |
| `--puzzle <text\|-> [--key K]` | 68 | **puzzle lab / cipher cracker** (Cicada 3301 level): Base64/32/85, hex, binary, decimal, octal, Morse, A1Z26, URL, ROT13/ROT47, every Caesar shift, Atbash, **Vigenère even without a key** (index of coincidence + letter-pair statistics, for English and Hungarian text), single-byte XOR; ranked by likelihood, with letter frequency. Gives no false "solution" for noise |
| `--runes <text> [--key K]` | 69 | **Gematria Primus** (the Liber Primus alphabet): 29 runes ↔ Latin, prime values, per-word prime sum; tries the shift, Atbash, a Vigenère key (e.g. DIVINITY) and the φ(prime) stream |
| `--pgp <file\|->` | 70 | **PGP analyzer**: the text of a signed message, the signing key's id and fingerprint, date, algorithm, key fingerprint (the same as `gpg`'s), user, CRC24 check, decompression of a compressed message; key-server links |
| `--stego <file>` | 71 | **steganography**: data appended after the end of an image/file (JPEG, PNG, GIF, PDF), PNG/JPEG text metadata, an embedded ZIP/RAR/7z/PDF/image/program, text hidden in the lowest bits of the pixels (LSB), interesting text fragments; on the web the file is not uploaded. Exit code: 2 if it found something |
| `--doctor` | 72 | **system health / doctor**: a self-test of all 8 external sources (DNS, fallback DNS, crt.sh, Cert Spotter, Wayback, RDAP, HIBP, GitHub) and the internal functions, with automatic repair (`--no-fix`: check only). Exit code: 2 if something is not working |
| `--totp-setup` | – | the two-factor login key for the web interface (see below) |


### Forensics (DFIR)

These read a file you give them; nothing is uploaded and none of them opens a network connection.

| Option | What it does |
|---|---|
| `--yara <rules.yar> <file> [-d name=value]` | **YARA scanner**, written from scratch in Python following libyara 4.5: text, hex and regex strings with every modifier (`nocase`, `wide`, `ascii`, `fullword`, `private`, `xor`, `base64`, `base64wide`), the whole condition language (counts, offsets, lengths, `at`/`in`, `N of`, `for … of`, loops, rule sets, undefined values), private and global rules, tags and meta, external variables (`-d`, like `yara -d`), and the `pe`, `elf`, `math`, `hash`, `string`, `time` and `console` modules. Errors name the rule and the line, warnings the rule. Checked against YARA's own test files: 862 of the 878 rule tests it can run (98%), all math and string tests, 72 of 77 pe tests, 30 of 31 elf tests. Not supported: the `dotnet`, `magic`, `cuckoo`, `macho`, `dex` and `lnk` modules, Authenticode signature fields, `elf.telfhash()`, `include`, and scanning process memory; regular expressions run on Python's `re`, so it is much slower than YARA itself. Exit code: 2 if a rule matched |
| `--pe <file>` | Windows EXE/DLL static analysis: headers, sections with entropy, imports, imphash, ASLR/DEP/CFG flags |
| `--lnk <file>` | Windows shortcut: target, arguments, timestamps, machine id, flags |
| `--pcap <file>` | pcap/pcapng capture: hosts, conversations, DNS answers, TLS (SNI, certificate, JA3/JA3S/JA4), HTTP downloads with their type and hash, service banners, DHCP, beaconing, scans, ARP. It does not dissect every protocol the way Wireshark does and does not carve files |
| `--doc <file>` | PDF and Office documents: macros, auto-run, JavaScript, DDE, external links |
| `--sqlite <file>` | SQLite: schema, browser history and cookie artifacts, row preview |
| `--regf <hive>` | Windows registry hive: decoded artifacts (USB devices, ShimCache, UserAssist, SAM, autostart …) and suspicious settings |
| `--evtx <file>` | Windows Event Log: decodes the EVTX records and flags notable security events |
| `--social <file>` | **Comment network**: who replies to whom and who mentions whom, from an export you saved yourself: a TikTok comment section recorded as a HAR file, a DiscordChatExporter JSON, a Reddit thread's `.json`, or a CSV / JSON list with author, reply-to, text and time columns. From a HAR it reads only the answers of TikTok's comment API; headers, cookies, tokens and query strings are never read, so they cannot reach the output (a HAR still holds your login cookies: don't share it). It ranks the most active accounts and the strongest pairs, finds clusters (label propagation), counts activity per hour (UTC) and per day, and flags patterns for a closer look, not proof: the same longer text from 3 or more accounts, 5 or more accounts replying to one account for the first time within 10 minutes, an account that sends 80% of 5 or more replies to one other. The web page draws the network and can add it to the link chart. It fetches nothing and looks nobody up, so it only knows what the file holds: a HAR has just the comments your browser loaded |
| `--psdeobf <text\|->` | PowerShell deobfuscation: Base64/`-enc`, Gzip, string concatenation, `[char]`, backticks |
| `--weblog <file>` | Apache/Nginx access log: attacks (SQLi, XSS, path traversal), busiest IPs |
| `--hunt <indicator>` | Sigma, KQL and SPL hunting queries for one indicator |

Examples:

```bash
python3 dork.py --target example.com
python3 dork.py --export example.csv --target example.com
python3 dork.py --recon example.com --engine ddg
python3 dork.py --username john_doe
python3 dork.py --find password
python3 dork.py --emails "John Smith" example.com
python3 dork.py --decode aGVsbG8gdmlsw6Fn
python3 dork.py --decode 1700000000          # Unix timestamp -> date
cat report.txt | python3 dork.py --iocs -
python3 dork.py --ip 192.168.0.0/22
python3 dork.py --mailheaders suspicious-mail.eml
python3 dork.py --geo "47.4979, 19.0402  48.2082, 16.3738"   # two points: distance
python3 dork.py --evidence recording.mp4 "Kossuth square, 14:05" && python3 dork.py --verify recording.mp4.evidence.json
python3 dork.py --puzzle "Uryyb jbeyq"                     # -> ROT13: Hello world
python3 dork.py --puzzle - < secret.txt --key cicada
python3 dork.py --runes "A WARNING BELIEVE NOTHING"         # runes + prime sum
python3 dork.py --stego suspicious-image.png
python3 dork.py --yara rules.yar sample.bin -d filename=sample.bin
python3 dork.py --social tiktok-comments.har               # who replies to whom (also Discord / Reddit exports, CSV)
python3 dork.py --emailcheck someone@example.com
python3 dork.py --doctor
```

**Self-healing:** if an external source does not respond for a moment, the program retries after a short pause; if it fails
three times in a row, it rests it for a minute (without slowing down) and meanwhile serves the most recent (at most 24-hour-old) good response;
subdomains come from six sources at once, so one that is down only lowers the count, and DNS switches to a fallback provider (Cloudflare). The web server
restarts by itself after a crash, and the web page retries by itself on a transient error.

Hash identification guesses from the format and length (e.g. 32 hex characters can be MD5 or NTLM);
a hash is one-way and cannot be reversed.

Option mode does not clear the screen and does not wait for Enter, so the output can be redirected to a file or a pipe
(e.g. `python3 dork.py --list > dorks.txt`). Colors are turned off with the `NO_COLOR=1` environment variable.

## Open source & privacy

- **Open source, MIT licence.** The whole tool is one readable Python file, `dork.py`. The web interface and every tool in it use only the Python standard library: there are no packages to install, no binaries and no minified code. Two optional command-line extras use extra packages if you have them: OCR (Tesseract/Pillow) and clipboard copy (pyperclip).
- **No telemetry.** There are no analytics, no accounts, no tracking and no "phone home". The server listens on `127.0.0.1` unless you choose otherwise, and your settings, notes, favourites and globe pins stay in your browser. Region maps you download for the globe are kept in `~/.osint-vault/maps` (or `$OSINT_VAULT_DIR`). It checks for updates only when you run `--check-update` or `--update`.
- **Locked down.** The page loads nothing from other sites: no CDN scripts, fonts, images or map tiles. A strict Content-Security-Policy (`connect-src 'self'`) makes the browser enforce that.
- **Every connection is logged.** A Python audit hook (PEP 578) on `socket.connect` records every outbound connection the server makes, with the tool that made it. You can see the log on **Workspace → Privacy & network**, which also lists each online tool, the service it contacts and what it sends. The log is kept in memory only.
- **Proven offline.** The test suite runs 37 tools (hashes, decoders, all the file-forensics analyzers, the comment network, the globe's map …) with real input and checks that each opens zero network connections.

## Globe

**Investigation → Globe** is an interactive 3D globe drawn in your browser with WebGL, and on a 2D canvas when WebGL is not available. No map service or API key is needed: the country borders (Natural Earth 1:50m) and 7,000+ named populated places (Natural Earth 1:10m), both public domain, are built into `dork.py`. To rebuild them, run `tools/build_globe_data.py`.

- **Day and night:** the real day/night line for the current minute, and the point where the sun is overhead. Hover anywhere to see how high the sun stands there right now (or which twilight it is).
- **City lights and names:** the night side lights up where people live, drawn from the Natural Earth place list (not a satellite photo). Zoom in and capitals and large cities are named first, then smaller towns as room allows; close up every place lights up as a point. Click one for its country, population estimate and the sun there.
- **A photo on the globe:** drop a JPEG/TIFF on the globe (or use its photo button, or **Show them on the globe** in the EXIF tool). The image is read in your browser and never uploaded.
  - With GPS, it is pinned with the nearest town, and the globe shows day and night as they were when it was taken, with the sun's elevation then to compare with the shadows in the picture.
  - Without GPS but with the UTC offset the camera wrote beside its clock (`OffsetTimeOriginal`), the countries that used that offset at that moment are shaded, from the IANA tz database. Only the offset and the time go to your own local server. It is a clue, not a location: phones take the offset from the network, cameras keep their owner's setting.
  - To search for the picture itself, the EXIF tool links the upload pages of Google Lens, Bing Visual Search, Yandex Images and TinEye: you drop the image there yourself.
- **A country's regions, on request:** click a country, then **Regions of …**. The server downloads that one country's first-level regions (counties, states, provinces …) from [geoBoundaries](https://www.geoboundaries.org/) (gbOpen, William & Mary geoLab), simplifies them and keeps them on your computer, so each country is downloaded once and then works offline. Only the three-letter country code goes out. The panel shows each file's source, year and licence (Hungary's, for example, is CC0); check it before you reuse the data. Hover or click a region for its name.
- **Time machine:** the clock button opens a timeline. Pick any moment, or play a window forward at 1 minute to 30 days per second, and the night side and the sun move as they were (or will be) then.
  - With **Earthquakes** chosen on the timeline, the server searches the USGS ComCat catalog for that window: worldwide when zoomed out, otherwise around the area in view. Only the window, the minimum magnitude and, for an area, its centre and radius go out. Each quake appears when it happened, sized by magnitude; a bar shows how many fell in each slice of the window, with M7+ marked. Click one for its time, depth, nearest town, tsunami flag and USGS event page.
  - When more than 5,000 quakes match, the strongest 5,000 are shown, and the catalog's total is given.
  - **Replays** of seven well-known sequences (Sumatra 2004, Maule 2010, Tōhoku 2011, Gorkha 2015, Ridgecrest 2019, Kahramanmaraş 2023, Kamchatka 2025) are only saved search settings: what you see is whatever the catalog returns. Small quakes are missing from older years and remote seas, because fewer stations recorded them.
- **Close up:** zoom in up to 24×. When you zoom in, the area in view is redrawn at screen resolution, so coastlines and borders stay sharp.
- **Full screen and PNG export:** save the current view as an image, stamped with the time and the sources of the layers shown.
- **Your pins:** add them from Coordinates, EXIF GPS, Sun & shadow, Phone number and IBAN with **Show on globe**, or add them by hand. You can export them as GeoJSON.
- **Live layers:** off until you switch them on, and each one is a single request made by the server:
  - **Earthquakes** from USGS (M2.5+ in the last 24 hours, M4.5+ in the last 7 days, or significant ones in the last 30 days);
  - **Internet outages** by country from IODA (Georgia Tech);
  - **Ransomware claims** from RansomLook. These are clearly marked as **unverified** claims, and they are placed on the map only from what the post itself says: a Country or Location field, a country-code domain (`.de` → Germany), or wording such as "a Swiss company". Each placed claim shows which of these it relied on; everything else is listed, not placed. In practice only a small share of posts can be placed this way.
- **Interaction:** drag, scroll or pinch to zoom, use the keyboard, hover over a country, and click anything for its details.

## Web interface (v3.4)

**Appearance (v3.4):** **dark mode** by default, so it does not dazzle you. The moon/sun button in the header (or the **T** key) switches between dark and light with one click. The ⚙ button (Workspace → Appearance) has further settings:

- **7 themes:** dark, black (OLED), muted grey, night (warm, low blue light), paper (sepia), light, or follow the system setting;
- **font size** 80–200% (with a button or the `+` / `-` / `0` keys);
- **6 accent colors**;
- **stronger contrast**, wider line spacing, underlined links, a highly legible or dyslexia-friendly font;
- the **animations** (the home page sliding in, tiles, page transitions, the loading bar) can be turned off.

The setting stays in the browser and is not sent to the server.

**Relationship graph (Workspace → Relationship graph):** a small, free link-analysis graph in the browser, in the spirit of i2 Analyst's Notebook and Maltego (with far fewer transforms and data sources than Maltego):

- 11 entity types: person, organization, e-mail, phone, domain, IP, username, place, URL, crypto address, other;
- entities can be dragged, and links can carry a label, date and source; automatic layout;
- **extract** e-mails, phone numbers, domains, IPs, URLs and crypto addresses **from text**, linked to the selected entity;
- **transforms**, as in Maltego, on the selected entity: a domain's DNS records, registration (RDAP), subdomains, TLS certificate (server address, other domains on it) and home page (e-mails, phone links, social profiles, Google Analytics / Tag Manager / AdSense / Meta pixel IDs); an IP address's reverse DNS and network owner; an e-mail's domain and mail servers; a URL's host and page; a username's accounts on about 560 sites. Each result becomes a linked entity with the date and source on the link; only what a lookup returned is added. Also on the command line: `--transform <type> <transform> <value>`;
- a timeline from the dated links;
- "Investigate with →": switch to the right tool with one click (domain → recon, e-mail → address check, etc.);
- a downloadable case report (HTML, printable to PDF), with **redacted personal data** too, plus an SVG/PNG image and JSON save/load.

Everything is stored only in the browser. On a phone it draws in portrait with larger entities.

**Website checker:** it shows the **vulnerability percentage** (100 − score, with a filling bar) and takes a **screenshot** of the checked page. The screenshot is made by a free external service (WordPress.com mShots, fallback: thum.io); only for a public address, and the address is sent to them. From the command line: `python3 dork.py --screenshot example.com [file.jpg]`.

**Always fresh:** a page left open checks every 5 minutes (and whenever you switch back to the tab) whether there is a new version on the server. If there is, an "A new version is available — Update" bar appears at the bottom; if the page was in the background, it reloads by itself. The favorites and the journal are preserved.

The program also runs as a web server, so it can be used from a browser (from a phone too). This too needs no installation of any kind.

```bash
python3 dork.py --serve                 # http://localhost:8080 — reachable only from this machine
python3 dork.py --serve --port 9000
```

The home page shows the features by theme (Dorks · Reconnaissance · Analysis · Investigation · Puzzle lab · Workspace), with a feature search and
the most recently used ones; on a phone the ☰ button opens the menu. Every page gets its own address (e.g. `/#phone`), so the
Back button and bookmarks work too. Found links (URL, domain, IP, hash → VirusTotal, CVE → NVD, the journal's
links) open with a single tap.

**Install on a phone:** the interface can be put on the home screen as an app
(Android/Chrome: menu → "Add to Home screen", iPhone/Safari: Share → "Add to Home Screen").
The full, offline-capable app mode works over HTTPS or on `localhost`.
Every result has a **Search** button (opens in a new tab with the chosen search engine) and a **Copy** button.
In the interactive menu, item 31 starts it.

### On your own Linux laptop, continuously, publicly (free)

```bash
git clone https://github.com/kicsiafaszom6-tech/osint-dork-generator ~/osint-vault
cd ~/osint-vault
bash deploy/laptop/install.sh                     # public, without a password: anyone can use it
bash deploy/laptop/install.sh 'long-password'     # public, with a password
```

The script installs the program as a background service together with a free Cloudflare tunnel (no account and no
router setup). It **updates itself hourly** to the latest version (the public address does not change meanwhile); if a new version would not start, it rolls back to the previous one. At the end it prints the public `https://….trycloudflare.com` address. It starts by itself on boot,
restarts after a crash, and may use at most 6 GB of memory (in practice about 50–80 MB). It survives a reboot, and the Cloudflare tunnel restarts too. Logs: `journalctl --user -u osint-vault.service -f`.

| Command | |
|---|---|
| `bash deploy/laptop/install.sh --url` | the current public address (changes on every restart) |
| `systemctl --user status osint-vault` | is it running |
| `cd ~/osint-vault && git pull && systemctl --user restart osint-vault` | update |
| `bash deploy/laptop/install.sh --remove` | remove |

So that it keeps running with the lid closed: set `HandleLidSwitch=ignore` in `/etc/systemd/logind.conf`, then
`sudo systemctl restart systemd-logind`.

### Free cloud hosting, without your own machine or server (Render)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/kicsiafaszom6-tech/osint-dork-generator)

1. Click the button and sign in with your GitHub account (no credit card is needed for the free plan).
2. Set the password (`OSINT_VAULT_PASSWORD`, make it long and unique), then **Apply / Deploy**.
3. In a few minutes you get a `https://osint-vault-….onrender.com` address, with HTTPS. It updates by itself on every change to the `main` branch.

The free plan "goes to sleep" after 15 minutes of inactivity, and takes about a minute to wake up on the next open.
The favorites and the journal are stored in your browser, so they are not lost.

The program uses very few resources (about 50 MB of memory, nearly 0% CPU when idle), so a
Raspberry Pi or the cheapest (even free, ARM-based) cloud server is more than enough; the Docker image is built for ARM too.

### Server install (recommended: with automatic updates and HTTPS)

You need a Linux server with Docker, and a domain (a subdomain is fine too) pointing to the server's IP address.

```bash
sudo git clone https://github.com/kicsiafaszom6-tech/osint-dork-generator /opt/osint-vault
cd /opt/osint-vault/deploy
sudo cp .env.example .env && sudo nano .env      # DOMAIN=…  and  OSINT_VAULT_PASSWORD=…  (long, strong password)
sudo docker compose up -d                        # app + Caddy (obtains an HTTPS certificate automatically)

# automatic update every 5 minutes, with rollback on a broken new version:
sudo cp osint-vault-update.service osint-vault-update.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now osint-vault-update.timer
```

That's it: you don't have to touch it afterwards. Here is how it works:

1. On every change pushed to the `main` branch, GitHub runs all the tests (Linux, Windows, macOS, Python 3.8–3.13),
   the CodeQL security code analysis, and builds and tries the Docker image and the full server stack.
2. **Only if everything is green** does it publish the new image (`ghcr.io/kicsiafaszom6-tech/osint-dork-generator:latest`).
   It is also rebuilt weekly even without a code change, so the base system's security fixes are picked up too.
3. On the server, `update.sh` checks every 5 minutes whether there is a new image. If there is, it restarts the site with it and waits
   until it is healthy. **If the new version does not start properly, it rolls back to the previous one by itself.**
4. Dependabot updates the GitHub Actions and the Docker base image weekly.

Log: `journalctl -u osint-vault-update` · manual update: `sudo /opt/osint-vault/deploy/update.sh`

Protection on the server:

| Layer | What it protects against |
|---|---|
| HTTPS (Caddy, automatic Let's Encrypt) + HSTS | eavesdropping, password theft on the network |
| password (HTTP Basic), timing-safe comparison | unauthorized access |
| 10 wrong passwords / 15 minutes / IP → lockout | password guessing (brute force) |
| Two-factor login (TOTP, `OSINT_VAULT_TOTP_SECRET`), one-time codes | a stolen or guessed password |
| Login page: HttpOnly + SameSite + (over HTTPS) Secure session cookie, Origin check, logout | cookie theft, login from a foreign site (CSRF) |
| 600 requests / minute / IP, 20-second connection timeout | overload, slow-connection attack |
| CSP with a one-time key (nonce), only `textContent` in the UI | injected script (XSS) |
| only public addresses in the website checker, re-checked on every redirect | scanning of the internal network (SSRF) |
| read-only container, `nobody` user, no Linux privileges, memory and process limits | if something does go wrong, it cannot spread further |
| the app is reachable only via Caddy | a direct attack against the Python server |
| Host-header check (`OSINT_VAULT_ALLOWED_HOSTS`) | DNS rebinding: a foreign site cannot reach the local server |
| blocking requests started from a foreign site (Sec-Fetch-Site) | another website cannot use it in your name |
| rejecting request smuggling (Transfer-Encoding, double Content-Length) and overly long requests | HTTP request smuggling, memory exhaustion |
| connection limit per IP (32) and in total (256), a limit on external queries (40 / 10 minutes / IP) | connection flooding, abuse of the server against others |
| automatic retry, resting, fallback sources, the server restarts after a crash | downtime if an external service or the server itself fails |

There is no 100% protection: the most important things are a long, unique password and keeping the server's operating system
updated too (Ubuntu: `sudo apt install unattended-upgrades`).

A simple, quick try (without HTTPS and automatic updates):

```bash
docker build -t osint-vault .
docker run -d --restart unless-stopped -p 8080:8080 \
  -e OSINT_VAULT_PASSWORD='some-strong-password' --name osint-vault osint-vault
```

Without Docker (on a Linux server):

```bash
OSINT_VAULT_PASSWORD='some-strong-password' python3 dork.py --serve --host 0.0.0.0 --port 8080
```

| Setting | Default | Meaning |
|---|---|---|
| `--host` / `HOST` | `127.0.0.1` | which address to listen on (`0.0.0.0` = every network) |
| `--port` / `PORT` | `8080` | port |
| `OSINT_VAULT_PASSWORD` | — | password: a login page in the browser (12-hour session cookie, Logout button), HTTP Basic from a script; if empty, there is no protection |
| `OSINT_VAULT_TOTP_SECRET` | — | two-factor login (password + a 6-digit code from the phone); key: `python3 dork.py --totp-setup`. When on, Basic auth does not work, and a code can be used only once |
| `OSINT_VAULT_TRUST_PROXY` | — | `1`: take the client IP address and HTTPS from your own proxy (X-Forwarded-*); only behind a proxy |
| `OSINT_VAULT_WEBCHECK_PRIVATE` | — | `1`: the website checker may check internal addresses too (blocked by default) |
| `OSINT_VAULT_ALLOWED_HOSTS` | — | comma-separated domain names on which the interface is reachable (e.g. `osint.example.com`). Without a password only `localhost` and an IP address work (DNS-rebinding protection); with a password every name, unless you set it here |

The `/healthz` endpoint answers without a password too (`ok`); this is used by Docker and the updater.

## Clipboard

It tries in order: `pyperclip` (if installed) → Windows: tkinter / `clip` → macOS: `pbcopy` →
Linux/Termux: `termux-clipboard-set`, `wl-copy`, `xclip`, `xsel` → tkinter.
On Termux it needs `pkg install termux-api` and the Termux:API app.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Bulk test (random and malicious inputs for every endpoint and function, plus property checks,
e.g. that encryption round-trips to the same value):

```bash
python3 tests/fuzz_all.py 20000        # GitHub Actions runs it with 400,000 cases on every change
```

The tests do not open a browser and do not write to the clipboard; they start the web server on a free local port. GitHub Actions runs them on Linux, Windows and macOS, builds and tries the Docker image, and tests the online edition in Chromium.

## Legal note

Use it only for educational purposes, and only against systems and data that you are authorized to inspect.
