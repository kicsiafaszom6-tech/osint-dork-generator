#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
The OSINT Vault — Google Dork Generator (CLI/TUI) v2.0
Cross-platform: Termux (Android), Windows, Linux, macOS
No external dependencies — only Python 3.7+ stdlib.

Sources:
  • Stodelov, D. & Miloslavskaya, N. (2022). Open Source INTeLLigence Tools.
    Procedia Computer Science 213, 83-88.
  • Khera, V., Prasad, A. R., & Kwanoran, S. (2024).
    Open Source Intelligence (OSINT) - A Practical Introduction: A Field Manual.
    River Publishers.
  • OSINT Vault (Nicole Hurey) — dork methodology.
"""
import sys, os, re, csv, json, platform, shutil, subprocess, webbrowser, urllib.parse
from typing import List, Optional, Tuple

try:
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
except Exception:
    pass
if os.name == 'nt':
    os.system('')


# ── Colors ─────────────────────────────────────────────
class C:
    RESET = '\033[0m'; BOLD = '\033[1m'; DIM = '\033[2m'
    CYAN = '\033[96m'; BLUE = '\033[94m'; GREEN = '\033[92m'
    YELLOW = '\033[93m'; RED = '\033[91m'; GRAY = '\033[90m'


def _colors_ok():
    if os.environ.get('NO_COLOR'): return False
    if not sys.stdout.isatty(): return False
    if os.name == 'nt':
        try:
            if sys.getwindowsversion().major < 10: return False
        except Exception:
            return False
    return True


if not _colors_ok():
    for k in list(dir(C)):
        if not k.startswith('_'):
            setattr(C, k, '')


# ══════════════════════════════════════════════════════
# DATA: Dork Library (OSINT Vault)
# ══════════════════════════════════════════════════════
CATEGORIES = [
    ("Identity", "Személyazonosság", [
        ('site:facebook.com "email address"', "E-mail címek keresése Facebookon"),
        ('site:linkedin.com intitle:"at [Company Name]"', "Cégnévhez kötődő LinkedIn-profilok"),
        ('site:twitter.com "contact me at" email', "Kapcsolatfelvételi e-mail címek Twitteren"),
    ]),
    ("Document", "Dokumentumok", [
        ('filetype:pdf "confidential"', "Bizalmas PDF-ek"),
        ('site:.gov filetype:xlsx "internal use only"', "Kormányzati belső használatú Excel"),
        ('filetype:docx "draft" "do not distribute"', "Piszkozat Word-dokumentumok"),
        ('filetype:pptx intitle:"Q4 report" site:.com', "Negyedéves jelentések"),
        ('filetype:csv "employee" "salary"', "Alkalmazotti fizetési adatok"),
    ]),
    ("Infra", "Infrastruktúra", [
        ('intitle:"index of" "backup" site:example.com', "Biztonsági mentések"),
        ('inurl:admin intitle:"login" -site:google.com', "Admin bejelentkező panelek"),
        ('inurl:wp-config.php filetype:txt', "WordPress konfigurációk"),
        ('intitle:"phpMyAdmin" inurl:phpmyadmin', "phpMyAdmin felületek"),
        ('inurl:"/wp-content/uploads/" filetype:log', "WP feltöltési naplók"),
        ('intitle:"dashboard" inurl:8080 OR inurl:8443', "Irányítópultok"),
    ]),
    ("Exposure", "Kitettség / Kiszivárgás", [
        ('site:pastebin.com "password" "username"', "Jelszavak Pastebinen"),
        ('site:github.com ".env" "api_key" OR "secret_key"', "API-kulcsok GitHubon"),
        ('filetype:sql "INSERT INTO" "password"', "SQL-dumpok"),
        ('intext:"BEGIN RSA PRIVATE KEY" filetype:txt', "RSA privát kulcsok"),
        ('site:trello.com "password" OR "token" "private"', "Trello-táblák"),
        ('site:.gov filetype:pdf "court order"', "Bírósági végzések"),
    ]),
    ("Records", "Nyilvántartások", [
        ('site:.gov "property tax" filetype:csv', "Ingatlanadó-adatok"),
        ('site:.edu "staff directory" filetype:pdf', "Egyetemi névsorok"),
        ('site:.gov "annual report" filetype:pdf 2024', "Éves jelentések"),
    ]),
    ("Cloud", "Felhő", [
        ('site:s3.amazonaws.com filetype:pdf OR filetype:xlsx', "Nyilvános S3 bucketek"),
        ('site:storage.googleapis.com "backup"', "Google Cloud mentések"),
        ('site:blob.core.windows.net filetype:docx', "Azure Blob"),
        ('inurl:s3.amazonaws.com "AllUsers" OR "public"', "Nyilvános S3"),
        ('site:digitaloceanspaces.com intitle:"index of"', "DigitalOcean Spaces"),
    ]),
]

OPERATORS = [
    ("site:", 'site:example.com', "Domainre/aldomainre korlátoz"),
    ("filetype:", 'filetype:pdf "confidential"', "Fájltípusra szűr"),
    ("intitle:", 'intitle:"index of"', "Címben keres"),
    ("inurl:", 'inurl:admin', "URL-ben keres"),
    ('"exact phrase"', '"internal use only"', "Pontos kifejezés"),
    ("-", 'password -reset', "Kizárás"),
    ("OR / |", 'intitle:password OR inurl:login', "VAGY kapcsolat"),
    ("before: / after:", 'site:example.com after:2024-01-01', "Dátum szerinti szűrés (a cache: és related: megszűnt)"),
    ("intext:", 'intext:"confidential"', "Szövegtörzsben keres"),
    ("*", '"the * most wanted"', "Helyettesítő karakter"),
]

USECASES = [
    "Kitett dokumentumok és fájltárak felderítése.",
    "Admin panelek, bejelentkező portálok megtalálása.",
    "Infrastruktúra feltérképezése (aldomainek, staging).",
    "Nyilvános hivatkozások harmadik féltől származó domaineken.",
    "Kitett hitelesítő adatok paste oldalakon, repókban.",
    "Törölt/módosított oldalak archivált verziói (Wayback Machine).",
    "Személyzeti hivatkozások, alkalmazotti névsorok.",
    "Felhőtárhely-konfigurációs hibák felfedezése.",
]

WORKFLOW = [
    ("Precíz lekérdezés a Generatorral", "Válaszd ki a célt, az eszköz kezeli a szintaxist."),
    ("Futtatás a Google-ben", "Illeszd be a generált lekérdezést."),
    ("Továbbítás Multi-Search Launcherrel", "theosintvault.io/multi-search-launcher.html"),
    ("Bizonyíték rögzítése Bookmarklet Library-vel", "theosintvault.io/osint-bookmarklet-library.html"),
    ("Dokumentálás Report Composerben", "theosintvault.io/report-composer.html"),
]

METHODOLOGY = [
    ("01 · SOURCING", "Forrásolás", "Saját, valós munkában használt, vagy megbízható gyakorló által ajánlott eszközök. Nincs tömeges import."),
    ("02 · TESTING", "Tesztelés", "Ismert teszt-célon futtatás: visszaadja-e amit állít, nincs-e rejtett fizetés, nem gyűjti-e a lekérdezést."),
    ("03 · OMERTÀ", "Verdiktek", "Confirmed = pozitív egyezés. Uncertain = valós jelzés, nem elég. Manual = kézi ellenőrzés."),
    ("04 · OSINT GRID", "Hivatalos források", "Kormányzati és köznyilvántartási források, működő URL ellenőrzéssel."),
    ("05 · MONEY", "Pénz", "Nincs szponzorált elhelyezés. A rangsor nem eladó."),
    ("06 · PRIVACY", "Adatvédelem", "Nincs harmadik féltől származó analitika. Minden kliensoldalon fut."),
    ("07 · CORRECTIONS", "Javítások", "Hibás link/állítás jelezhető. Ellenőrzött javítás a következő körben."),
]

# ══════════════════════════════════════════════════════
# DATA: Stodelov & Miloslavskaya (2022)
# ══════════════════════════════════════════════════════
PAPER_CITATION = ("Stodelov, D., Miloslavskaya, N. (2022). Open Source INTeLLigence Tools. "
    "Procedia Computer Science 213, 83-88. (BICA 2022, MEPhI Moscow)")
PAPER_URL = "https://www.sciencedirect.com/science/article/pii/S187705092201732X"

MITRE_RECON = [
    ("Active scanning", ["IP addresses blocks' scanning", "Vulnerability search"]),
    ("Attacked hosts' information collection", ["Hardware", "Software", "Firmware", "Hosts' configuration"]),
    ("Attacked users' information collection", ["Credentials", "Emails", "Employers' names"]),
    ("Network infrastructure information collection",
        ["Domain properties", "DNS", "Trusted networks", "Network topology", "IP addresses", "Network security tools"]),
    ("Organization's information collection",
        ["Physical location", "Counterparties", "Production cycle", "Employers' business roles"]),
    ("Spear phishing", ["via third-party services", "with an attachment", "with a link"]),
    ("Information collection from closed sources", ["Threat Intelligence", "Purchase of technical data"]),
    ("Information collection from open sources",
        ["DNS records", "WHOIS", "Digital certificates", "Content delivery networks", "Open databases with search results"]),
    ("Search in open web sites/domains", ["Social networks", "Search engines"]),
    ("Web site search", []),
]

OSINT_FRAMEWORK = [
    "Username", "Email Address", "Domain Name", "IP Address", "Images / Videos / Docs",
    "Social Networks", "Instant Messaging", "People Search Engines", "Dating",
    "Telephone Numbers", "Public Records", "Business Records", "Transportation",
    "Geolocation Tools / Maps", "Search Engines", "Forums / Blogs / IRC", "Archives",
    "Language Translation", "Metadata", "Mobile Emulation", "Terrorism", "Dark Web",
    "Digital Currency", "Classifieds", "Encoding / Decoding", "Tools",
    "Malicious File Analysis", "Exploits & Advisories", "Threat Intelligence", "OpSec",
    "Documentation", "Training",
]

OSINT_TOOLS = [
    ("Shodan Search Engine", "https://www.shodan.io", "Infra / Recon",
        "Domain, IP, port, device és IT-infrastruktúra részletek."),
    ("DomainTools WHOIS", "https://whois.domaintools.com", "Infra / Recon",
        "Domain és IP részletes adatok (WHOIS, DNS)."),
    ("ZoomEye", "https://www.zoomeye.org", "Infra / Recon",
        "Kívülről elérhető eszközök, OS + verzió, geolokáció."),
    ("Have I Been Pwned", "https://haveibeenpwned.com", "Credentials",
        "Fiókok, jelszavak, telefonszámok ellenőrzése."),
    ("Dehashed", "https://www.dehashed.com", "Credentials",
        "Fiókok, jelszavak, jelszó-hashek."),
    ("MaxMind", "https://www.maxmind.com", "Reputation",
        "E-mail reputáció, IP geolokáció, VPN/proxy."),
    ("Abuse.ch", "https://abuse.ch", "Threat Intel",
        "Botnet-interakció, kompromittálódási azonosítók."),
    ("AlienVault OTX", "https://otx.alienvault.com", "Threat Intel",
        "Kompromittálódási azonosítók, botnet-kapcsolatok."),
    ("GreyNoise", "https://www.greynoise.io", "Threat Intel",
        "Intranet-eszközök botnet-interakciójának detektálása."),
    ("Wigle", "https://wigle.net", "Wireless",
        "Vezeték nélküli hálózatok keresése és lokalizálása."),
    ("Hunter", "https://hunter.io", "Identity / Email",
        "Erőforrások céges e-mail regisztrációval."),
    ("Master Name", "https://www.mastername.ru", "Domain Defense",
        "A célhoz hasonló szabad/foglalt domainek."),
    ("Website Informer", "https://website.informer.com", "Infra / Recon",
        "Webhely-részletek: kapcsolattartók, IP-címek."),
    ("Cert Spotter", "https://sslmate.com/certspotter", "Certificates",
        "Tanúsítvány-ellenőrzés: helyettesítés, visszavonás."),
    ("VirusTotal", "https://www.virustotal.com", "File / Link",
        "Adathalász linkek és fájlok ellenőrzése."),
    ("SpiderFoot", "https://www.spiderfoot.net", "Automation",
        "Cél-domain/IP keresése: szolgáltatások, szoftververziók."),
    ("Maltego", "https://www.maltego.com", "Automation",
        "Automatizált OSINT-gráf építés."),
    ("theHarvester", "https://www.kali.org/tools/theharvester", "Automation",
        "E-mailek, subdomainek, hostok, alkalmazotti nevek."),
]

PAPER_RECS = [
    "IDPS, firewall, SIEM beállítása intranet-szkennelés detektálására.",
    "Rendszeres intranet sebezhetőség-szkennelés.",
    "Intranet-topológia és IT-infrastruktúra rendszeres elemzése.",
    "Többfaktoros hitelesítés (MFA) + jelszókísérletek korlátozása.",
    "E-mail biztonság + URL-validáció (rövidített linkek is).",
    "Kívülről elérhető információ minimalizálása.",
    "Megtévesztő rendszer üzemeltetése.",
    "Social media feltöltések kontrollja/szűrése.",
    "A sajáthoz hasonló domainek lefoglalása.",
    "Internet-erőforrások reputációjának figyelése.",
    "Folyamatos munkatárs-képzés social engineering ellen.",
]

# ══════════════════════════════════════════════════════
# DATA: Khera, Prasad & Kwanoran (2024)
# ══════════════════════════════════════════════════════
BOOK_INFO = {
    "title": "Open Source Intelligence (OSINT) – A Practical Introduction: A Field Manual",
    "authors": "Varin Khera, Anand R. Prasad, Suksit Kwanoran",
    "publisher": "River Publishers (Routledge/Taylor & Francis)",
    "year": 2024,
    "isbn": "978-87-7004-717-3 (pb) · 978-87-7004-719-7 (online) · 978-87-7004-718-0 (ebook)",
    "chapters": 12,
}
BOOK_CHAPTERS = [
    "1. Introduction to Threat",
    "2. Introduction to Open Source Intelligence (OSINT)",
    "3. Online Tracking and Behavioral Profiling",
    "4. Hiding Your Traces When Conducting Online Investigations",
    "5. Open Source Intelligence (OSINT): A Practical Example",
    "6. Using AI in OSINT Research",
    "7. Social Media Intelligence (SOCMINT)",
    "8. The Web Layers: Introduction to Surface, Deep and Darknet",
    "9. Darkweb and Internet Anonymity: Exploring the Hidden Internet",
    "10. Introduction to Digital Forensics",
    "11. OSINT for Digital Forensics Investigations",
    "12. Data Protection and Cybersecurity Laws for the Asia Pacific Region",
]

TI_TYPES = [
    ("Strategic", "Board / felső vezetés", "Hosszú távú: fenyegetések, geopolitika, megfelelés (HIPAA, PCI DSS)."),
    ("Tactical", "Architect / admin", "TTP-k, malware-családok, phishing, exploit-kitek."),
    ("Operational", "Defenders", "Konkrét támadás: támadóprofil, motiváció, idővonal."),
    ("Technical", "SOC / IR", "IOC-k: rosszindulatú IP-k, hash-ek, domainek."),
]

TI_LIFECYCLE = [
    ("1. Planning", "Intelligence requirements, risk profile, védendő assetek."),
    ("2. Collection", "Logok, ingyenes TI feedek (OTX, Phishtank), kereskedelmi platformok, OSINT, darknet."),
    ("3. Processing", "Nyers adat → strukturált információ."),
    ("4. Analysis", "Malware-elemzés, IOC-elemzés, emberi interpretáció."),
    ("5. Dissemination", "Jelentés stakeholdereknek."),
    ("6. Feedback", "Hiányosságok azonosítása, következő kör javítása."),
]

PYRAMID_OF_PAIN = [
    ("Hash value", "Könnyen módosítható — legalacsonyabb érték."),
    ("IP address", "Geolokáció — VPN/TOR mögé rejthető."),
    ("Domain name", "C2 / phishing infrastruktúra."),
    ("Network/host artifacts", "Logok, forgalmi minták, konfig."),
    ("Tools", "Exploit-kitek, Mimikatz."),
    ("TTP", "Legnehezebb megkerülni."),
]

KILL_CHAIN = ["Reconnaissance", "Weaponization", "Delivery", "Exploitation",
    "Installation", "Command and Control", "Action on Objectives"]

TI_SHARING = [
    ("STIX", "Structured Threat Information Expression — fenyegetés-adatok strukturált leírása."),
    ("CybOX", "Cyber Observable Expression — megfigyelhető kiber-adatok leírása."),
    ("TAXII", "Trusted Automated Exchange of Indicator Information — biztonságos IOC-csere."),
]

TI_FREE_SOURCES = [
    ("AlienVault OTX", "https://otx.alienvault.com", "Nyílt fenyegetés-csere platform."),
    ("Phishtank", "https://www.phishtank.com", "Adathalász URL-ek gyűjteménye."),
    ("OpenCTI", "https://github.com/OpenCTI-Platform/opencti", "TI-vizualizáció (open source)."),
    ("AbuseIPDB", "https://www.abuseipdb.com", "Rosszindulatú IP-k jelentése."),
    ("Binary Defense Artillery", "https://www.binarydefense.com/banlist.txt", "Ingyenes TI feed."),
    ("Mimikatz", "https://github.com/gentilkiwi/mimikatz", "Hitelesítő adat kinyerése (támadói eszköz)."),
]

TRACKING_METHODS = [
    ("IP Address", "Geolokáció, szolgáltató, szervezeti hovatartozás."),
    ("Cookies", "Session-, tracking- és third-party cookie-k."),
    ("ETag", "Cache-alapú követés — cookie-törlés után is működik."),
    ("Browser Fingerprinting", "User-agent, képernyő, fontok, pluginok, canvas."),
]

TRACKING_COUNTERMEASURES = [
    ("OS védelem", "Frissítés, full-disk encryption, elkülönített VM."),
    ("Biztonságos böngészés", "HTTPS-only, privát mód, NoScript, uBlock, DoH."),
    ("Anti-tracking", "Cookie-törlés, Privacy Badger, Canvas Blocker, UA-switcher."),
    ("Anonimitás", "TOR Browser, VPN+TOR, Tails / Whonix."),
]

PRACTICAL_STEPS = [
    ("Technical Investigation", "WHOIS, DNS, IP, headerek, robots.txt, sitemap.xml."),
    ("Analytics and Tracking", "Google Analytics ID-k, Facebook Pixel (Bellingcat-módszer)."),
    ("Website History", "Wayback Machine, archive.today (a Google cache 2024-ben megszűnt)."),
    ("Subdomain Discovery", "crt.sh, SecurityTrails, Sublist3r, Amass."),
    ("Infrastructure Types & Versions", "Shodan, Censys, ZoomEye."),
    ("Harvest Digital Files", "site:+filetype: dorkok, wget-mirror."),
    ("File Metadata", "EXIF, PDF, Office-metaadat."),
    ("Metadata Tools", "ExifTool, FOCA, Metagoofil, PDFinfo, mat2, Metadata2Go."),
]

METADATA_TOOLS = [
    ("ExifTool", "https://exiftool.org", "Legteljesebb metadata-kinyerő."),
    ("FOCA", "https://github.com/ElevenPaths/FOCA", "Metadata + hálózati topológia."),
    ("Metagoofil", "https://github.com/laramies/metagoofil", "Domain-ről dokumentum-metaadat."),
    ("PDFinfo", "https://poppler.freedesktop.org", "PDF-metaadat (poppler-utils)."),
    ("mat2", "https://0xacab.org/jvoisin/mat2", "Metadata eltávolítása (anonimizálás)."),
    ("Metadata2Go", "https://www.metadata2go.com", "Online metadata-viewer."),
]

AI_OSINT = [
    ("Data Collection & Scraping", "Automatizált adatgyűjtés weboldalakról, API-król."),
    ("Unstructured Text Analysis", "NLP: entitás-kinyerés, kapcsolatok."),
    ("Multimedia Analysis", "Kép/videóelemzés, AI-generált tartalom detektálása."),
    ("Content Summarization", "Hosszú szövegek automatikus összefoglalása."),
    ("Social Network Analysis", "Gráf-alapú kapcsolatfeltárás."),
]

SOCMINT = [
    ("Privacy issues", "Személyes adatok, GDPR-megfelelés, etikai korlátok."),
    ("OSINT roadmap", "Platform-specifikus lépések: FB, X, LinkedIn, Instagram, TikTok."),
    ("Eszközök", "Maltego, Sociallinks, Twint (archivált), Instaloader, Sherlock."),
]

WEB_LAYERS = [
    ("Surface Web", "Indexelt, keresőmotorokkal elérhető."),
    ("Deep Web", "Nem indexelt: adatbázisok, portálok, paywall-ok."),
    ("Darknet", "Csak speciális szoftverrel (TOR, I2P, Freenet)."),
]

TOR_SEARCH_ENGINES = [
    ("Ahmia", "https://ahmia.fi"),
    ("Torch", "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion"),
    ("Haystack", "https://haystack.deepnet.id"),
    ("OnionLand", "https://onionlandsearchengine.com"),
]

FORENSICS_PROCESS = [
    ("1. Identification", "Digitális bizonyíték azonosítása."),
    ("2. Preservation", "Bizonyíték megőrzése — hash, write-blocker, chain of custody."),
    ("3. Analysis", "Adatok elemzése, idővonal, artefaktumok."),
    ("4. Reporting", "Szakértői jelentés, bírósági felhasználhatóság."),
]

OSINT_FOR_FORENSICS = [
    ("Individual Intelligence", "Személyek nyilvános adatainak gyűjtése."),
    ("Social Networking Sites", "Profilok, kapcsolatok, posztok, geolokáció."),
    ("File Metadata", "EXIF, PDF, Office — idő, hely, szerző, eszköz."),
    ("Darknet Credentials", "Szivárgott hitelesítő adatok keresése."),
]

LEGAL_APAC = [
    ("Singapore", "PDPA — Personal Data Protection Act (2012)."),
    ("Japan", "APPI — Act on Protection of Personal Information."),
    ("Vietnam", "Cybersecurity Law (2018) + Personal Data Protection Decree."),
    ("China", "PIPL — Personal Information Protection Law (2021)."),
    ("Thailand", "PDPA — Personal Data Protection Act (2019)."),
]

LEGAL_INTL = [
    ("APEC Privacy Framework", "https://www.apec.org/Publications/2017/08/APEC-Privacy-Framework-(2015)"),
    ("GDPR (EU)", "https://gdpr-info.eu"),
    ("UNCTAD adatvédelem", "https://unctad.org/page/data-protection-and-privacy-legislation-worldwide"),
]


# ══════════════════════════════════════════════════════
# CLIPBOARD
# ══════════════════════════════════════════════════════
def copy_to_clipboard(text: str) -> bool:
    try:
        import pyperclip
        pyperclip.copy(text)
        return True
    except Exception:
        pass
    s = platform.system()
    try:
        if s == "Windows":
            try:
                import tkinter as tk
                r = tk.Tk(); r.withdraw()
                r.clipboard_clear(); r.clipboard_append(text); r.update()
                r.destroy()
                return True
            except Exception:
                pass
            # clip.exe expects UTF-16 (with BOM) — UTF-8 would garble accented chars
            p = subprocess.run("clip", input=text.encode("utf-16"), shell=True, timeout=5)
            if p.returncode == 0: return True
        elif s == "Darwin":
            if subprocess.run("pbcopy", input=text.encode("utf-8"), timeout=5).returncode == 0:
                return True
        else:
            for cmd in (["termux-clipboard-set"], ["wl-copy"],
                        ["xclip", "-selection", "clipboard"],
                        ["xsel", "--clipboard", "--input"]):
                if shutil.which(cmd[0]):
                    try:
                        if subprocess.run(cmd, input=text.encode("utf-8"),
                                          stdout=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL,
                                          timeout=5).returncode == 0:
                            return True
                    except Exception:
                        pass
    except Exception:
        pass
    try:
        import tkinter as tk
        r = tk.Tk(); r.withdraw()
        r.clipboard_clear(); r.clipboard_append(text); r.update()
        r.destroy()
        return True
    except Exception:
        return False


def clipboard_available() -> bool:
    try:
        import pyperclip  # noqa: F401
        return True
    except Exception:
        pass
    s = platform.system()
    if s == "Windows": return True
    if s == "Darwin": return shutil.which("pbcopy") is not None
    for c in ("termux-clipboard-set", "wl-copy", "xclip", "xsel"):
        if shutil.which(c): return True
    return False


# ══════════════════════════════════════════════════════
# GOOGLE
# ══════════════════════════════════════════════════════
SEARCH_ENGINES = {
    "google": ("Google", "https://www.google.com/search?q="),
    "bing": ("Bing", "https://www.bing.com/search?q="),
    "ddg": ("DuckDuckGo", "https://duckduckgo.com/?q="),
    "yandex": ("Yandex", "https://yandex.com/search/?text="),
}
ENGINE = "google"


def engine_name() -> str:
    return SEARCH_ENGINES[ENGINE][0]


def search_url(query: str, engine: Optional[str] = None) -> str:
    return SEARCH_ENGINES[engine or ENGINE][1] + urllib.parse.quote_plus(query.strip())


def is_url(text: str) -> bool:
    t = text.strip()
    return t.lower().startswith(("http://", "https://")) and " " not in t


def open_google(query: str) -> bool:
    """Open a URL directly, or search anything else with the selected engine
    (a dork that merely contains "://", e.g. inurl:"http://...", is searched)."""
    q = query.strip()
    url = q if is_url(q) else search_url(q)
    if shutil.which("termux-open-url"):
        try:
            if subprocess.run(["termux-open-url", url], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=10).returncode == 0:
                return True
        except Exception:
            pass
    try:
        return webbrowser.open(url, new=2)
    except Exception:
        return False


# ══════════════════════════════════════════════════════
# UI
# ══════════════════════════════════════════════════════
def clear_screen():
    if sys.stdout.isatty():
        os.system('cls' if os.name == 'nt' else 'clear')
def hr(c='─', w=62, color=None): print(f"{C.GRAY if color is None else color}{c*w}{C.RESET}")


# True when run with a CLI flag: no screen clearing, no "Enter..." pauses,
# no follow-up questions, so the output can be piped or scripted.
CLI_MODE = False


def header():
    if not CLI_MODE:
        clear_screen()
    hr('═', color=C.CYAN)
    print(f"{C.BOLD}{C.CYAN}  THE OSINT VAULT {C.RESET}{C.GRAY}—{C.RESET} {C.BOLD}Google Dork Generator v2.1{C.RESET}")
    print(f"  {C.GRAY}CLI · Helyi futtatás · Khera 2024 + Stodelov 2022 · Kereső: {engine_name()}{C.RESET}")
    hr('═', color=C.CYAN)


_INPUT_CLOSED = False


def prompt(msg: str) -> str:
    """Read a line. On Ctrl+C / end of input it returns "0" (= back / exit)."""
    global _INPUT_CLOSED
    if _INPUT_CLOSED:
        return "0"
    try:
        return input(f"{C.YELLOW}▸ {msg}{C.RESET} ").strip()
    except EOFError:
        _INPUT_CLOSED = True
        print()
        return "0"
    except KeyboardInterrupt:
        print()
        return "0"


def pause(msg: str = "Enter..."):
    if not CLI_MODE:
        prompt(msg)


def invalid(m="Érvénytelen választás."):
    warn(m)
    pause()


def ok(m): print(f"{C.GREEN}[✓]{C.RESET} {m}")
def warn(m): print(f"{C.YELLOW}[!]{C.RESET} {m}")
def err(m): print(f"{C.RED}[✗]{C.RESET} {m}")


# ══════════════════════════════════════════════════════
# ACTIONS — Dork library
# ══════════════════════════════════════════════════════
def handle_dork(dork: str, desc: str = ""):
    print(f"\n{C.BOLD}Dork:{C.RESET} {C.CYAN}{dork}{C.RESET}")
    if desc: print(f"{C.GRAY}{desc}{C.RESET}")
    print()
    if copy_to_clipboard(dork): ok("Vágólapra másolva.")
    else: warn("Vágólap nem elérhető — másold kézzel.")
    if prompt(f"Megnyitod: {engine_name()}? (i/n):").lower() in ("i", "igen", "y", "yes"):
        if open_google(dork): ok("Böngésző megnyitva.")
        else: warn("Nem sikerült böngészőt nyitni.")
    pause("Enter a folytatáshoz...")


def action_dork_library():
    while True:
        header()
        total = sum(len(c[2]) for c in CATEGORIES)
        print(f"{C.BOLD}  DORK LIBRARY — {total} példa{C.RESET}\n")
        for i, (n, hu, items) in enumerate(CATEGORIES, 1):
            print(f"  {C.YELLOW}[{i}]{C.RESET} {C.BOLD}{n}{C.RESET} {C.GRAY}({hu}){C.RESET} — {len(items)}")
        print(f"\n  {C.GRAY}[0]{C.RESET} Vissza")
        hr()
        ch = prompt("Kategória:")
        if ch == "0": return
        try:
            i = int(ch) - 1
        except ValueError:
            invalid(); continue
        if 0 <= i < len(CATEGORIES): action_category(CATEGORIES[i])
        else: invalid()


def action_category(cat):
    name, hu, items = cat
    while True:
        header()
        print(f"{C.BOLD}  {name}{C.RESET} {C.GRAY}— {hu}{C.RESET}\n")
        for i, (dork, desc) in enumerate(items, 1):
            print(f"  {C.YELLOW}[{i}]{C.RESET} {C.CYAN}{dork}{C.RESET}")
            print(f"      {C.GRAY}{desc}{C.RESET}\n")
        print(f"  {C.GRAY}[0]{C.RESET} Vissza")
        hr()
        ch = prompt(f"Dork (0-{len(items)}):")
        if ch == "0": return
        try:
            i = int(ch) - 1
        except ValueError:
            invalid(); continue
        if 0 <= i < len(items): handle_dork(items[i][0], items[i][1])
        else: invalid()


def clean_site(v: str) -> str:
    """'https://www.Example.com/path' -> 'www.example.com'"""
    v = v.strip()
    if "://" in v: v = v.split("://", 1)[1]
    return v.split("/", 1)[0].lower()


def action_builder():
    header()
    print(f"{C.BOLD}  CUSTOM DORK BUILDER{C.RESET}")
    print(f"  {C.GRAY}Enter (vagy 0) = mező kihagyása.{C.RESET}\n")
    parts: List[str] = []

    def ask(label, prefix="", placeholder="", quote=False, clean=None):
        v = prompt(f"{label}" + (f" ({placeholder})" if placeholder else "") + ":").strip()
        if _INPUT_CLOSED or v == "0": v = ""
        if clean: v = clean(v)
        if not v: return
        if quote and " " in v and not (v.startswith('"') and v.endswith('"')):
            v = f'"{v}"'
        parts.append(f"{prefix}{v}" if prefix else v)

    ask("site: domain/aldomain", "site:", "example.com", clean=clean_site)
    ask("filetype: (pdf/xlsx/docx/sql/env/log/txt/pptx/csv)", "filetype:", "pdf",
        clean=lambda v: v.lstrip(".").lower())
    ask("intitle: címben keresett szó", "intitle:", "index of", quote=True)
    ask("inurl: URL-ben keresett szó", "inurl:", "admin", quote=True)
    ask('"pontos kifejezés" (idézőjel nélkül)', clean=lambda v: f'"{v.strip(chr(34))}"' if v.strip('"') else "")
    ask("OR alternatíva", "OR " if parts else "")
    exc = prompt("kizárandó szavak (-szó, vesszővel):").strip()
    if exc and exc != "0" and not _INPUT_CLOSED:
        for w in exc.split(","):
            w = w.strip()
            if w: parts.append(w if w.startswith("-") else f"-{w}")
    ask("extra szabad szöveg")
    if _INPUT_CLOSED and not parts:
        return
    if not parts:
        warn("Üres lekérdezés."); pause("Enter..."); return
    q = " ".join(parts)
    print()
    hr()
    print(f"{C.BOLD}Eredmény:{C.RESET}\n  {C.CYAN}{q}{C.RESET}")
    hr()
    handle_dork(q)


def action_operators():
    header()
    print(f"{C.BOLD}  OPERÁTOR-REFERENCIA{C.RESET}\n")
    for op, ex, desc in OPERATORS:
        print(f"  {C.YELLOW}{op:<22}{C.RESET} {C.GRAY}{desc}{C.RESET}")
        print(f"  {C.CYAN}{ex}{C.RESET}\n")
    pause("Enter...")


def action_usecases():
    header()
    print(f"{C.BOLD}  HIGH-VALUE USE CASES{C.RESET}\n")
    for i, u in enumerate(USECASES, 1):
        print(f"  {C.YELLOW}[{i:02d}]{C.RESET} {u}\n")
    pause("Enter...")


def action_workflow():
    header()
    print(f"{C.BOLD}  NYOMOZÁSI LÁNC{C.RESET}\n")
    for i, (t, d) in enumerate(WORKFLOW, 1):
        print(f"  {C.CYAN}({i}){C.RESET} {C.BOLD}{t}{C.RESET}")
        print(f"      {C.GRAY}{d}{C.RESET}\n")
    pause("Enter...")


def action_methodology():
    header()
    print(f"{C.BOLD}  METODOLÓGIA — „vetted”{C.RESET}\n")
    for n, t, d in METHODOLOGY:
        print(f"  {C.CYAN}{n}{C.RESET} {C.BOLD}{t}{C.RESET}")
        print(f"      {C.GRAY}{d}{C.RESET}\n")
    print(f"  {C.BOLD}Nicole Hurey{C.RESET} {C.GRAY}— Licensed Investigator · OSINT Researcher{C.RESET}")
    print(f"  {C.CYAN}nicole@paradoxindex.com{C.RESET} · {C.CYAN}theosintvault@gmail.com{C.RESET}")
    pause("\nEnter...")


def action_help():
    header()
    print(f"{C.BOLD}  SÚGÓ{C.RESET}\n")
    b = os.path.basename(sys.argv[0])
    py = "python" if os.name == "nt" else "python3"
    print(f"{C.CYAN}▸ Interaktív:{C.RESET} {py} {b}\n")
    print(f"{C.CYAN}▸ CLI flagek:{C.RESET}")
    rows = [
        ("--list", "28 dork listázása"),
        ("--category <Név|1-6>", "egy kategória (Identity/Document/Infra/Exposure/Records/Cloud)"),
        ("--build", "interaktív dork builder"),
        ("--search <dork>", "vágólapra másol + Google megnyit"),
        ("--copy <dork>", "csak vágólap"),
        ("--open <dork>", "csak böngésző"),
        ("--operators", "operátor-referencia"),
        ("--usecases", "high-value use case-ek"),
        ("--workflow", "nyomozási lánc"),
        ("--methodology", "metodológia & szerző"),
        ("--examples", "példák"),
        ("--selftest", "környezet-ellenőrzés"),
        ("--tools", "18 OSINT eszköz (Stodelov)"),
        ("--mitre", "MITRE ATT&CK Recon (10)"),
        ("--framework", "OSINT Framework (32)"),
        ("--recs", "11 ajánlás"),
        ("--paper", "Stodelov 2022 info"),
        ("--ti", "Threat Intelligence (Khera)"),
        ("--tracking", "Online tracking + counter"),
        ("--practical", "8 gyakorlati OSINT lépés"),
        ("--metadata", "6 metadata tool"),
        ("--ai", "AI in OSINT"),
        ("--socmint", "SOCMINT"),
        ("--weblayers", "Surface/Deep/Dark + TOR"),
        ("--forensics", "Digital Forensics"),
        ("--legal", "Legal APAC"),
        ("--book", "Khera 2024 info"),
        ("--target <domain>", "célzott dork-csomag (--list/--category/--export mellé is)"),
        ("--recon <domain>", "passzív domain-recon linkek"),
        ("--username <név>", "profil-linkek 14 platformon"),
        ("--find <szó>", "keresés a dorkok és operátorok között"),
        ("--export <fájl>", "mentés .txt/.md/.csv/.json fájlba"),
        ("--engine <név>", "google / bing / ddg / yandex"),
        ("--version", "verzió"),
        ("-h, --help", "ez a súgó"),
    ]
    for flag, desc in rows:
        print(f"  {C.YELLOW}{flag:<22}{C.RESET} {C.GRAY}{desc}{C.RESET}")
    print(f"\n{C.CYAN}▸ Platform:{C.RESET} {platform.system()} {platform.release()}")
    print(f"{C.CYAN}▸ Python:{C.RESET} {sys.version.split()[0]}")
    print(f"{C.CYAN}▸ Vágólap:{C.RESET} {'elérhető' if clipboard_available() else 'NEM'}")
    pause("\nEnter...")


def action_examples():
    header()
    print(f"{C.BOLD}  PÉLDÁK{C.RESET}\n")
    ex = [
        ("Összes dork", "python dork.py --list"),
        ("Exposure kategória", "python dork.py --category Exposure"),
        ("Keresés + másolás", "python dork.py --search 'site:example.com filetype:pdf intitle:confidential'"),
        ("Builder", "python dork.py --build"),
        ("Önteszt", "python dork.py --selftest"),
        ("OSINT tools", "python dork.py --tools"),
        ("TI (Khera)", "python dork.py --ti"),
        ("Forensics", "python dork.py --forensics"),
    ]
    for t, cmd in ex:
        print(f"  {C.BOLD}{t}{C.RESET}")
        print(f"  {C.CYAN}{cmd}{C.RESET}\n")
    pause("Enter...")


def action_selftest():
    header()
    print(f"{C.BOLD}  ÖNTESZT{C.RESET}\n")
    print(f"  {C.GRAY}Python:{C.RESET} {sys.version.split()[0]}", end=" ")
    print("(OK)" if sys.version_info >= (3, 7) else "(3.7+ kell)")
    print(f"  {C.GRAY}Platform:{C.RESET} {platform.system()} {platform.release()}")
    print(f"  {C.GRAY}Vágólap:{C.RESET} ", end="")
    if clipboard_available(): ok("elérhető")
    else: warn("NEM elérhető")
    print(f"  {C.GRAY}Vágólap teszt:{C.RESET} ", end="")
    if copy_to_clipboard("osint_selftest"): ok("működik")
    else: warn("nem működik")
    pause("\nEnter...")


# ══════════════════════════════════════════════════════
# ACTIONS — Stodelov 2022
# ══════════════════════════════════════════════════════
def action_tools():
    header()
    print(f"{C.BOLD}  OSINT TOOLSET{C.RESET} {C.GRAY}(Stodelov & Miloslavskaya, 2022){C.RESET}\n")
    for i, (name, url, cat, desc) in enumerate(OSINT_TOOLS, 1):
        print(f"  {C.YELLOW}[{i:02d}]{C.RESET} {C.BOLD}{name}{C.RESET} {C.GRAY}— {cat}{C.RESET}")
        print(f"       {C.CYAN}{url}{C.RESET}")
        print(f"       {C.GRAY}{desc}{C.RESET}\n")
    if CLI_MODE: return
    print(f"  {C.GRAY}[0]{C.RESET} Vissza")
    hr()
    ch = prompt(f"Eszköz megnyitása (0-{len(OSINT_TOOLS)}):")
    if ch in ("", "0"): return
    try:
        i = int(ch) - 1
    except ValueError:
        invalid(); return
    if not 0 <= i < len(OSINT_TOOLS):
        invalid(); return
    _, url, _, _ = OSINT_TOOLS[i]
    if copy_to_clipboard(url): ok("URL vágólapra.")
    if open_google(url): ok("Megnyitva.")
    else: warn("Nem sikerült böngészőt nyitni.")
    pause("Enter...")


def action_mitre():
    header()
    print(f"{C.BOLD}  MITRE ATT&CK RECONNAISSANCE{C.RESET} {C.GRAY}(TA0043){C.RESET}\n")
    for i, (tactic, items) in enumerate(MITRE_RECON, 1):
        print(f"  {C.YELLOW}[{i:02d}]{C.RESET} {C.BOLD}{tactic}{C.RESET}")
        for it in items:
            print(f"       {C.GRAY}• {it}{C.RESET}")
        print()
    pause("Enter...")


def action_framework():
    header()
    print(f"{C.BOLD}  OSINT FRAMEWORK — 32 objektum{C.RESET}\n")
    for i, name in enumerate(OSINT_FRAMEWORK, 1):
        print(f"  {C.YELLOW}[{i:02d}]{C.RESET} {name}")
    print(f"\n  {C.GRAY}Forrás: osintframework.com{C.RESET}")
    pause("Enter...")


def action_recs():
    header()
    print(f"{C.BOLD}  11 AJÁNLÁS — KISZIVÁRGÁS ELLEN{C.RESET}\n")
    for i, r in enumerate(PAPER_RECS, 1):
        print(f"  {C.YELLOW}[{i:02d}]{C.RESET} {r}\n")
    pause("Enter...")


def action_paper():
    header()
    print(f"{C.BOLD}  FORRÁS TANULMÁNY{C.RESET}\n")
    print(f"  {C.CYAN}{PAPER_CITATION}{C.RESET}\n")
    print(f"  {C.GRAY}URL: {PAPER_URL}{C.RESET}")
    print(f"  {C.GRAY}Open Access — CC BY-NC-ND 4.0 · BICA 2022{C.RESET}\n")
    if not CLI_MODE and prompt("Megnyitás? (i/n):").lower() in ("i", "igen", "y", "yes"):
        if open_google(PAPER_URL): ok("Megnyitva.")
    pause("Enter...")


# ══════════════════════════════════════════════════════
# ACTIONS — Khera 2024
# ══════════════════════════════════════════════════════
def action_ti():
    header()
    print(f"{C.BOLD}  THREAT INTELLIGENCE{C.RESET} {C.GRAY}(Khera–Prasad–Kwanoran 2024, 1. fej.){C.RESET}\n")
    print(f"{C.BOLD}TI típusok:{C.RESET}")
    for n, who, d in TI_TYPES:
        print(f"  {C.YELLOW}{n:<12}{C.RESET} {C.GRAY}({who}){C.RESET}")
        print(f"      {d}\n")
    print(f"{C.BOLD}Életciklus:{C.RESET}")
    for n, d in TI_LIFECYCLE: print(f"  {C.CYAN}{n}{C.RESET} — {d}")
    print(f"\n{C.BOLD}Pyramid of Pain:{C.RESET}")
    for n, d in PYRAMID_OF_PAIN: print(f"  {C.YELLOW}{n:<24}{C.RESET} {C.GRAY}{d}{C.RESET}")
    print(f"\n{C.BOLD}Kill Chain:{C.RESET} " + f" {C.GRAY}→{C.RESET} ".join(KILL_CHAIN))
    print(f"\n{C.BOLD}IOC-csere:{C.RESET}")
    for n, d in TI_SHARING: print(f"  {C.CYAN}{n:<8}{C.RESET} {d}")
    print(f"\n{C.BOLD}Ingyenes TI források:{C.RESET}")
    for n, url, d in TI_FREE_SOURCES:
        print(f"  {C.YELLOW}•{C.RESET} {C.BOLD}{n}{C.RESET} — {C.CYAN}{url}{C.RESET}")
        print(f"      {C.GRAY}{d}{C.RESET}")
    pause("\nEnter...")


def action_tracking():
    header()
    print(f"{C.BOLD}  ONLINE TRACKING & COUNTERMEASURES{C.RESET} {C.GRAY}(3–4. fej.){C.RESET}\n")
    print(f"{C.BOLD}Követési módszerek:{C.RESET}")
    for n, d in TRACKING_METHODS: print(f"  {C.YELLOW}{n:<22}{C.RESET} {C.GRAY}{d}{C.RESET}")
    print(f"\n{C.BOLD}Ellenintézkedések:{C.RESET}")
    for n, d in TRACKING_COUNTERMEASURES: print(f"  {C.CYAN}{n:<18}{C.RESET} {d}")
    pause("\nEnter...")


def action_practical():
    header()
    print(f"{C.BOLD}  GYAKORLATI OSINT-LÉPÉSEK{C.RESET} {C.GRAY}(5. fej.){C.RESET}\n")
    for i, (step, d) in enumerate(PRACTICAL_STEPS, 1):
        print(f"  {C.YELLOW}[{i}]{C.RESET} {C.BOLD}{step}{C.RESET}")
        print(f"      {C.GRAY}{d}{C.RESET}\n")
    pause("Enter...")


def action_metadata():
    header()
    print(f"{C.BOLD}  METADATA TOOLS{C.RESET} {C.GRAY}(5.8){C.RESET}\n")
    for n, url, d in METADATA_TOOLS:
        print(f"  {C.BOLD}{n}{C.RESET}")
        print(f"      {C.CYAN}{url}{C.RESET}")
        print(f"      {C.GRAY}{d}{C.RESET}\n")
    pause("Enter...")


def action_ai():
    header()
    print(f"{C.BOLD}  AI AZ OSINT-BAN{C.RESET} {C.GRAY}(6. fej.){C.RESET}\n")
    for n, d in AI_OSINT:
        print(f"  {C.YELLOW}{n}{C.RESET}")
        print(f"      {C.GRAY}{d}{C.RESET}\n")
    pause("Enter...")


def action_socmint():
    header()
    print(f"{C.BOLD}  SOCMINT{C.RESET} {C.GRAY}(7. fej.){C.RESET}\n")
    for n, d in SOCMINT:
        print(f"  {C.YELLOW}{n}{C.RESET}")
        print(f"      {C.GRAY}{d}{C.RESET}\n")
    pause("Enter...")


def action_weblayers():
    header()
    print(f"{C.BOLD}  WEB LAYERS + TOR{C.RESET} {C.GRAY}(8–9. fej.){C.RESET}\n")
    for n, d in WEB_LAYERS:
        print(f"  {C.YELLOW}{n:<18}{C.RESET} {C.GRAY}{d}{C.RESET}\n")
    print(f"{C.BOLD}TOR keresők:{C.RESET}")
    for n, url in TOR_SEARCH_ENGINES:
        print(f"  {C.CYAN}• {n}{C.RESET} — {url}")
    print(f"\n  {C.GRAY}TOR Browser: https://www.torproject.org{C.RESET}")
    pause("\nEnter...")


def action_forensics():
    header()
    print(f"{C.BOLD}  DIGITAL FORENSICS{C.RESET} {C.GRAY}(10–11. fej.){C.RESET}\n")
    print(f"{C.BOLD}Folyamat:{C.RESET}")
    for n, d in FORENSICS_PROCESS: print(f"  {C.YELLOW}{n}{C.RESET} — {d}")
    print(f"\n{C.BOLD}OSINT forensics-hez:{C.RESET}")
    for n, d in OSINT_FOR_FORENSICS:
        print(f"  {C.CYAN}{n}{C.RESET}")
        print(f"      {C.GRAY}{d}{C.RESET}\n")
    pause("Enter...")


def action_legal():
    header()
    print(f"{C.BOLD}  LEGAL — APAC{C.RESET} {C.GRAY}(12. fej.){C.RESET}\n")
    for n, d in LEGAL_APAC: print(f"  {C.YELLOW}{n:<12}{C.RESET} {d}")
    print(f"\n{C.BOLD}Nemzetközi keretek:{C.RESET}")
    for n, url in LEGAL_INTL:
        print(f"  {C.CYAN}{n}{C.RESET}")
        print(f"      {C.GRAY}{url}{C.RESET}")
    pause("\nEnter...")


def action_book():
    header()
    print(f"{C.BOLD}  FORRÁSKÖNYV{C.RESET}\n")
    b = BOOK_INFO
    print(f"  {C.CYAN}{b['title']}{C.RESET}")
    print(f"  {C.BOLD}{b['authors']}{C.RESET}")
    print(f"  {C.GRAY}{b['publisher']}, {b['year']}{C.RESET}")
    print(f"  {C.GRAY}ISBN: {b['isbn']}{C.RESET}")
    print(f"  {C.GRAY}Fejezetek: {b['chapters']}{C.RESET}\n")
    print(f"  {C.BOLD}Fejezetek:{C.RESET}")
    for ch in BOOK_CHAPTERS: print(f"    {C.GRAY}• {ch}{C.RESET}")
    pause("\nEnter...")


# ══════════════════════════════════════════════════════
# EXTENSIONS — target pack, recon, username, find, export
# ══════════════════════════════════════════════════════
# Hosts that are third-party platforms: a dork scoped to them gets the target
# as a keyword instead of having its site: replaced.
THIRD_PARTY = ("facebook.com", "linkedin.com", "twitter.com", "x.com", "pastebin.com",
               "github.com", "trello.com", "amazonaws.com", "googleapis.com",
               "windows.net", "digitaloceanspaces.com")

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_SITE_RE = re.compile(r"(?<![\w-])site:(\S+)")


def normalize_domain(text: str) -> Optional[str]:
    """'https://www.Example.com/x' -> 'example.com'; None if not a domain."""
    d = clean_site(text or "").rstrip(".")
    if ":" in d: d = d.split(":", 1)[0]
    if d.startswith("www.") and d.count(".") >= 2: d = d[4:]  # site: covers subdomains
    return d if _DOMAIN_RE.match(d) else None


def company_of(domain: str) -> str:
    labels = [l for l in domain.split(".") if l != "www"]
    return labels[0] if labels else domain


def personalize(dork: str, domain: str) -> str:
    """Adapt a library dork to one target domain."""
    q = dork.replace("example.com", domain)
    named = "[Company Name]" in q
    q = q.replace("[Company Name]", company_of(domain))
    if domain in q or named:
        return q
    if any(h in q for h in THIRD_PARTY):
        return f'{q} "{domain}"'
    if _SITE_RE.search(q):
        return _SITE_RE.sub(f"site:{domain}", q)
    return f"site:{domain} {q}"


def all_dorks(domain: Optional[str] = None) -> List[Tuple[str, str, str]]:
    """[(category, dork, description)], optionally personalized."""
    return [(n, personalize(d, domain) if domain else d, desc)
            for n, _, items in CATEGORIES for d, desc in items]


def find_dorks(term: str) -> List[Tuple[str, str, str]]:
    t = term.strip().casefold()
    if not t: return []
    hits = [r for r in all_dorks() if any(t in x.casefold() for x in r)]
    hits += [("Operator", ex, f"{op} — {desc}") for op, ex, desc in OPERATORS
             if any(t in x.casefold() for x in (op, ex, desc))]
    return hits


def recon_links(domain: str) -> List[Tuple[str, str]]:
    d = domain
    q = urllib.parse.quote
    return [
        ("Wayback Machine", f"https://web.archive.org/web/*/{d}/*"),
        ("archive.today", f"https://archive.ph/{d}"),
        ("crt.sh (tanúsítványok, aldomainek)", f"https://crt.sh/?q={q('%.' + d)}"),
        ("Shodan", f"https://www.shodan.io/search?query={q('hostname:' + d)}"),
        ("Censys", f"https://search.censys.io/search?resource=hosts&q={q(d)}"),
        ("VirusTotal", f"https://www.virustotal.com/gui/domain/{d}"),
        ("SecurityTrails DNS", f"https://securitytrails.com/domain/{d}/dns"),
        ("DomainTools WHOIS", f"https://whois.domaintools.com/{d}"),
        ("urlscan.io", f"https://urlscan.io/search/#domain:{d}"),
        ("BuiltWith (technológiák)", f"https://builtwith.com/{d}"),
        (f"{engine_name()}: aldomainek", search_url(f"site:*.{d} -site:www.{d}")),
        (f"{engine_name()}: dokumentumok", search_url(f"site:{d} filetype:pdf OR filetype:docx OR filetype:xlsx")),
    ]


USERNAME_SITES = [
    ("GitHub", "https://github.com/{}"),
    ("GitLab", "https://gitlab.com/{}"),
    ("X / Twitter", "https://x.com/{}"),
    ("Instagram", "https://www.instagram.com/{}/"),
    ("TikTok", "https://www.tiktok.com/@{}"),
    ("Facebook", "https://www.facebook.com/{}"),
    ("Reddit", "https://www.reddit.com/user/{}"),
    ("YouTube", "https://www.youtube.com/@{}"),
    ("Telegram", "https://t.me/{}"),
    ("Medium", "https://medium.com/@{}"),
    ("Pinterest", "https://www.pinterest.com/{}/"),
    ("Twitch", "https://www.twitch.tv/{}"),
    ("Keybase", "https://keybase.io/{}"),
    ("Hacker News", "https://news.ycombinator.com/user?id={}"),
]


def valid_username(u: str) -> bool:
    return bool(_USER_RE.match((u or "").strip().lstrip("@")))


def username_links(user: str) -> List[Tuple[str, str]]:
    u = user.strip().lstrip("@")
    links = [(n, t.format(urllib.parse.quote(u))) for n, t in USERNAME_SITES]
    links.append((f"{engine_name()}: \"{u}\"", search_url(f'"{u}"')))
    return links


EXPORT_FORMATS = (".txt", ".md", ".csv", ".json")


def export_dorks(path: str, domain: Optional[str] = None) -> int:
    """Write the dork library (personalized if domain) to path; format by extension.
    Returns the number of dorks written. Raises ValueError on unknown extension."""
    ext = os.path.splitext(path)[1].lower()
    if ext not in EXPORT_FORMATS:
        raise ValueError(f"Ismeretlen formátum: {ext or '(nincs)'} — {', '.join(EXPORT_FORMATS)}")
    rows = all_dorks(domain)
    title = f"OSINT Vault dorkok — {domain}" if domain else "OSINT Vault dorkok"
    with open(path, "w", encoding="utf-8", newline="") as f:
        if ext == ".txt":
            f.write(f"# {title}\n")
            last = None
            for cat, d, desc in rows:
                if cat != last:
                    f.write(f"\n# {cat}\n"); last = cat
                f.write(f"{d}\n")
        elif ext == ".md":
            f.write(f"# {title}\n\n| Kategória | Dork | Leírás |\n|---|---|---|\n")
            for cat, d, desc in rows:
                f.write(f"| {cat} | `{d}` | {desc.replace('|', '/')} |\n")
        elif ext == ".csv":
            w = csv.writer(f)
            w.writerow(["category", "dork", "description", "search_url"])
            for cat, d, desc in rows:
                w.writerow([cat, d, desc, search_url(d)])
        else:
            json.dump([{"category": c, "dork": d, "description": x, "search_url": search_url(d)}
                       for c, d, x in rows], f, ensure_ascii=False, indent=2)
            f.write("\n")
    return len(rows)


def print_links(links):
    for i, (n, url) in enumerate(links, 1):
        print(f"  {C.YELLOW}[{i:02d}]{C.RESET} {C.BOLD}{n}{C.RESET}")
        print(f"       {C.CYAN}{url}{C.RESET}")


def pick_links(links):
    """Interactive: open one link by number, or all with 'a'."""
    while True:
        ch = prompt(f"Megnyitás (1-{len(links)}, a = mind, 0 = vissza):").lower()
        if ch in ("0", ""): return
        if ch == "a":
            opened = sum(1 for _, u in links if open_google(u))
            ok(f"{opened}/{len(links)} megnyitva.")
            continue
        try:
            i = int(ch) - 1
        except ValueError:
            warn("Érvénytelen."); continue
        if 0 <= i < len(links):
            url = links[i][1]
            if copy_to_clipboard(url): ok("URL vágólapra.")
            if open_google(url): ok("Megnyitva.")
            else: warn("Nem sikerült böngészőt nyitni.")
        else:
            warn("Érvénytelen.")


def ask_domain() -> Optional[str]:
    while True:
        v = prompt("Cél domain (pl. example.com, 0 = vissza):")
        if v in ("0", ""): return None
        d = normalize_domain(v)
        if d: return d
        warn("Érvénytelen domain.")


def print_dork_rows(rows):
    last = None
    for i, (cat, d, desc) in enumerate(rows, 1):
        if cat != last:
            print(f"\n  {C.BOLD}{cat}{C.RESET}"); last = cat
        print(f"  {C.YELLOW}[{i:02d}]{C.RESET} {C.CYAN}{d}{C.RESET}")
        print(f"       {C.GRAY}{desc}{C.RESET}")


def pick_dork(rows):
    while True:
        ch = prompt(f"Dork (1-{len(rows)}, 0 = vissza):")
        if ch in ("0", ""): return
        try:
            i = int(ch) - 1
        except ValueError:
            warn("Érvénytelen."); continue
        if 0 <= i < len(rows): handle_dork(rows[i][1], rows[i][2])
        else: warn("Érvénytelen.")


def action_target(domain: Optional[str] = None):
    header()
    print(f"{C.BOLD}  CÉLZOTT DORK-CSOMAG{C.RESET} {C.GRAY}— a 28 dork egy domainre szabva{C.RESET}\n")
    domain = domain or ask_domain()
    if not domain: return
    rows = all_dorks(domain)
    print(f"  {C.GRAY}Cél:{C.RESET} {C.BOLD}{domain}{C.RESET}")
    print_dork_rows(rows)
    print()
    if not CLI_MODE: pick_dork(rows)


def action_recon(domain: Optional[str] = None):
    header()
    print(f"{C.BOLD}  DOMAIN RECON LINKEK{C.RESET} {C.GRAY}— passzív források, a célt nem éri forgalom{C.RESET}\n")
    domain = domain or ask_domain()
    if not domain: return
    print(f"  {C.GRAY}Cél:{C.RESET} {C.BOLD}{domain}{C.RESET}\n")
    links = recon_links(domain)
    print_links(links)
    print()
    if not CLI_MODE: pick_links(links)


def action_username(user: Optional[str] = None):
    header()
    print(f"{C.BOLD}  FELHASZNÁLÓNÉV-KERESÉS{C.RESET} {C.GRAY}— profil-linkek, nem ellenőrzi, létezik-e{C.RESET}\n")
    while not user:
        v = prompt("Felhasználónév (0 = vissza):")
        if v in ("0", ""): return
        if valid_username(v): user = v
        else: warn("Csak betű, szám, pont, kötőjel és aláhúzás (max. 40).")
    links = username_links(user)
    print_links(links)
    print(f"\n  {C.GRAY}Automatikus ellenőrzéshez: Sherlock / Maigret.{C.RESET}\n")
    if not CLI_MODE: pick_links(links)


def action_find(term: Optional[str] = None):
    header()
    print(f"{C.BOLD}  KERESÉS A DORKOK KÖZÖTT{C.RESET}\n")
    if term is None:
        term = prompt("Keresett szó (pl. password, pdf, S3):")
        if term in ("0", ""): return
    rows = find_dorks(term)
    if not rows:
        warn(f"Nincs találat: {term}"); pause(); return
    print(f"  {C.GRAY}{len(rows)} találat erre: {C.RESET}{C.BOLD}{term}{C.RESET}")
    print_dork_rows(rows)
    print()
    if not CLI_MODE: pick_dork(rows)


def action_export():
    header()
    print(f"{C.BOLD}  EXPORTÁLÁS{C.RESET} {C.GRAY}— {' / '.join(EXPORT_FORMATS)}{C.RESET}\n")
    path = prompt("Fájlnév (pl. dorkok.csv, 0 = vissza):")
    if path in ("0", ""): return
    domain = None
    v = prompt("Célzott csomag? Domain vagy Enter = általános:")
    if v and v != "0":
        domain = normalize_domain(v)
        if not domain:
            warn("Érvénytelen domain."); pause(); return
    try:
        n = export_dorks(path, domain)
        ok(f"{n} dork kiírva: {os.path.abspath(path)}")
    except (ValueError, OSError) as e:
        err(str(e))
    pause()


def action_engine():
    global ENGINE
    header()
    print(f"{C.BOLD}  KERESŐMOTOR{C.RESET} {C.GRAY}— jelenleg: {engine_name()}{C.RESET}\n")
    keys = list(SEARCH_ENGINES)
    for i, k in enumerate(keys, 1):
        mark = " ◂" if k == ENGINE else ""
        print(f"  {C.YELLOW}[{i}]{C.RESET} {SEARCH_ENGINES[k][0]}{C.GREEN}{mark}{C.RESET}")
    print(f"\n  {C.GRAY}A dork-operátorokat a Google támogatja a legjobban.{C.RESET}\n")
    ch = prompt(f"Válassz (1-{len(keys)}, 0 = vissza):")
    try:
        i = int(ch) - 1
    except ValueError:
        invalid(); return
    if 0 <= i < len(keys):
        ENGINE = keys[i]; ok(f"Keresőmotor: {engine_name()}"); pause()
    elif ch != "0":
        invalid()


# ══════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════
def find_category(name: str):
    name = name.strip().lower()
    if name.isdigit() and 1 <= int(name) <= len(CATEGORIES):
        return CATEGORIES[int(name) - 1]
    for c in CATEGORIES:
        if name == c[0].lower() or name == c[1].lower(): return c
    return None


ACTIONS = {
    "--operators": action_operators, "--build": action_builder,
    "--examples": action_examples, "--selftest": action_selftest,
    "--usecases": action_usecases, "--workflow": action_workflow,
    "--methodology": action_methodology,
    "--tools": action_tools, "--mitre": action_mitre,
    "--framework": action_framework, "--recs": action_recs,
    "--paper": action_paper, "--ti": action_ti,
    "--tracking": action_tracking, "--practical": action_practical,
    "--metadata": action_metadata, "--ai": action_ai,
    "--socmint": action_socmint, "--weblayers": action_weblayers,
    "--tor": action_weblayers, "--forensics": action_forensics,
    "--legal": action_legal, "--book": action_book,
}


def _take_option(args: List[str], name: str):
    """Remove '--name value' from args. Returns (value, error)."""
    if name not in args: return None, None
    i = args.index(name)
    if i + 1 >= len(args) or args[i + 1].startswith("--"):
        return None, f"A(z) {name} kapcsolóhoz érték kell. Használd: --help"
    v = args[i + 1]
    del args[i:i + 2]
    return v, None


def cli_main():
    global CLI_MODE, ENGINE
    args = sys.argv[1:]
    if not args: return None
    engine, e1 = _take_option(args, "--engine")
    target, e2 = _take_option(args, "--target")
    if e1 or e2:
        err(e1 or e2); return 1
    if engine is not None:
        if engine.lower() not in SEARCH_ENGINES:
            err(f"Ismeretlen keresőmotor: {engine} ({'/'.join(SEARCH_ENGINES)})"); return 1
        ENGINE = engine.lower()
    if target is not None:
        domain = normalize_domain(target)
        if not domain: err(f"Érvénytelen domain: {target}"); return 1
    else:
        domain = None
    if not args:
        if domain is None: return None   # only --engine: interactive with that engine
        args = ["--target-pack"]
    CLI_MODE = args[0] != "--build"
    cmd = args[0]
    if cmd == "--target-pack":
        action_target(domain); return 0
    if cmd == "--export":
        if len(args) < 2: err("A(z) --export kapcsolóhoz fájlnév kell."); return 1
        try:
            n = export_dorks(args[1], domain)
        except (ValueError, OSError) as e:
            err(str(e)); return 1
        ok(f"{n} dork kiírva: {args[1]}"); return 0
    if cmd in ("--recon", "--username", "--find"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz érték kell. Használd: --help"); return 1
        val = " ".join(args[1:])
        if cmd == "--recon":
            d = normalize_domain(val)
            if not d: err(f"Érvénytelen domain: {val}"); return 1
            action_recon(d); return 0
        if cmd == "--username":
            if not valid_username(val): err(f"Érvénytelen felhasználónév: {val}"); return 1
            action_username(val); return 0
        if not find_dorks(val):
            warn(f"Nincs találat: {val}"); return 1
        action_find(val); return 0
    if cmd in ("-h", "--help"): action_help(); return 0
    if cmd == "--version":
        print("The OSINT Vault — Google Dork Generator v2.1 (CLI)"); return 0
    if cmd == "--list":
        for n, hu, items in CATEGORIES:
            print(f"\n{C.BOLD}{n}{C.RESET} {C.GRAY}({hu}){C.RESET}")
            for d, desc in items:
                if domain: d = personalize(d, domain)
                print(f"  {C.CYAN}{d}{C.RESET}\n    {C.GRAY}{desc}{C.RESET}")
        return 0
    if cmd == "--category" and len(args) > 1:
        cat = find_category(args[1])
        if not cat: err(f"Nincs ilyen: {args[1]}"); return 1
        print(f"\n{C.BOLD}{cat[0]}{C.RESET} {C.GRAY}({cat[1]}){C.RESET}")
        for d, desc in cat[2]:
            if domain: d = personalize(d, domain)
            print(f"  {C.CYAN}{d}{C.RESET}\n    {C.GRAY}{desc}{C.RESET}")
        return 0
    if cmd in ("--copy", "--open", "--search") and len(args) > 1:
        dork = " ".join(args[1:])
        if cmd in ("--copy", "--search"):
            if copy_to_clipboard(dork): ok("Vágólapra másolva.")
            else: warn("Vágólap nem elérhető.")
        if cmd in ("--open", "--search"):
            if open_google(dork): ok("Megnyitva.")
            else: warn("Nem sikerült.")
        return 0
    if cmd in ACTIONS:
        ACTIONS[cmd](); return 0
    if cmd in ("--category", "--copy", "--open", "--search"):
        err(f"A(z) {cmd} kapcsolóhoz érték kell. Használd: --help")
        return 1
    err(f"Ismeretlen parancs: {cmd}. Használd: --help")
    return 1


# ══════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════
MENU = [
    ("1", C.YELLOW, "Dork Library (28)", action_dork_library),
    ("2", C.YELLOW, "Custom Dork Builder", action_builder),
    ("3", C.YELLOW, "Operator Reference", action_operators),
    ("4", C.YELLOW, "Use Cases", action_usecases),
    ("5", C.YELLOW, "Workflow", action_workflow),
    ("6", C.YELLOW, "Methodology & Author", action_methodology),
    ("7", C.YELLOW, "Súgó", action_help),
    ("8", C.YELLOW, "Példák", action_examples),
    ("9", C.YELLOW, "Önteszt", action_selftest),
    None,
    ("10", C.CYAN, "OSINT Toolset (Stodelov, 18)", action_tools),
    ("11", C.CYAN, "MITRE ATT&CK Recon", action_mitre),
    ("12", C.CYAN, "OSINT Framework (32)", action_framework),
    ("13", C.CYAN, "11 Recommendations", action_recs),
    ("14", C.CYAN, "Paper info (Stodelov)", action_paper),
    None,
    ("15", C.GREEN, "Threat Intelligence (Khera)", action_ti),
    ("16", C.GREEN, "Tracking + Counter", action_tracking),
    ("17", C.GREEN, "Practical OSINT Steps", action_practical),
    ("18", C.GREEN, "Metadata Tools", action_metadata),
    ("19", C.GREEN, "AI in OSINT", action_ai),
    ("20", C.GREEN, "SOCMINT", action_socmint),
    ("21", C.GREEN, "Web Layers + TOR", action_weblayers),
    ("22", C.GREEN, "Digital Forensics", action_forensics),
    ("23", C.GREEN, "Legal (APAC)", action_legal),
    ("24", C.GREEN, "Book info (Khera)", action_book),
    None,
    ("25", C.BLUE, "Célzott dork-csomag (domain)", action_target),
    ("26", C.BLUE, "Domain recon linkek", action_recon),
    ("27", C.BLUE, "Felhasználónév-keresés", action_username),
    ("28", C.BLUE, "Keresés a dorkok között", action_find),
    ("29", C.BLUE, "Exportálás (txt/md/csv/json)", action_export),
    ("30", C.BLUE, "Keresőmotor váltása", action_engine),
]


def main():
    r = cli_main()
    if r is not None: sys.exit(r)
    handlers = {m[0]: m[3] for m in MENU if m}
    while True:
        header()
        for m in MENU:
            if m is None:
                hr('-', 40)
                continue
            key, color, label, _ = m
            print(f"  {color}[{key}]{C.RESET} {label}")
        print(f"  {C.GRAY}[0]{C.RESET} Kilépés")
        hr()
        ch = prompt("Válassz:")
        if ch == "0":
            print(f"\n{C.CYAN}The OSINT Vault{C.RESET} {C.GRAY}— nyomozás, nem találgatás.{C.RESET}\n")
            return
        fn = handlers.get(ch)
        if fn: fn()
        else: invalid()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{C.GRAY}Kilépés.{C.RESET}")
        sys.exit(0)
