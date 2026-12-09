#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
The OSINT Vault — Google Dork Generator (CLI/TUI) v2.1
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
import sys, os, io, re, csv, json, platform, shutil, subprocess, webbrowser, urllib.parse, urllib.request, urllib.error
import http.client
from typing import List, Optional, Tuple

try:
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
except Exception:
    pass
if os.name == 'nt':
    os.system('')


VERSION = "3.2"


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


def engine_name(engine: Optional[str] = None) -> str:
    return SEARCH_ENGINES[engine or ENGINE][0]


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
    print(f"{C.BOLD}{C.CYAN}  THE OSINT VAULT {C.RESET}{C.GRAY}—{C.RESET} {C.BOLD}Google Dork Generator v{VERSION}{C.RESET}")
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
def info(m): print(f"{C.GRAY}[i]{C.RESET} {m}")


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


def _quote_if_space(v: str) -> str:
    if " " in v and not (v.startswith('"') and v.endswith('"')):
        return f'"{v}"'
    return v


def build_query(site: str = "", filetype: str = "", intitle: str = "", inurl: str = "",
                phrase: str = "", or_: str = "", exclude: str = "", extra: str = "") -> str:
    """Assemble a dork from builder fields (empty / "0" fields are skipped)."""
    f = {k: ("" if (v or "").strip() == "0" else (v or "").strip()) for k, v in dict(
        site=site, filetype=filetype, intitle=intitle, inurl=inurl, phrase=phrase,
        or_=or_, exclude=exclude, extra=extra).items()}
    parts: List[str] = []
    if clean_site(f["site"]): parts.append("site:" + clean_site(f["site"]))
    ft = f["filetype"].lstrip(".").lower()
    if ft: parts.append("filetype:" + ft)
    if f["intitle"]: parts.append("intitle:" + _quote_if_space(f["intitle"]))
    if f["inurl"]: parts.append("inurl:" + _quote_if_space(f["inurl"]))
    ph = f["phrase"].strip('"')
    if ph: parts.append(f'"{ph}"')
    if f["or_"]: parts.append(("OR " if parts else "") + f["or_"])
    for w in f["exclude"].split(","):
        w = w.strip()
        if w: parts.append(w if w.startswith("-") else f"-{w}")
    if f["extra"]: parts.append(f["extra"])
    return " ".join(parts)


def action_builder():
    header()
    print(f"{C.BOLD}  CUSTOM DORK BUILDER{C.RESET}")
    print(f"  {C.GRAY}Enter (vagy 0) = mező kihagyása.{C.RESET}\n")
    fields = {}
    for key, label in (("site", "site: domain/aldomain (example.com)"),
                       ("filetype", "filetype: (pdf/xlsx/docx/sql/env/log/txt/pptx/csv)"),
                       ("intitle", "intitle: címben keresett szó (index of)"),
                       ("inurl", "inurl: URL-ben keresett szó (admin)"),
                       ("phrase", '"pontos kifejezés" (idézőjel nélkül)'),
                       ("or_", "OR alternatíva"),
                       ("exclude", "kizárandó szavak (-szó, vesszővel)"),
                       ("extra", "extra szabad szöveg")):
        v = prompt(label + ":")
        fields[key] = "" if _INPUT_CLOSED else v
    q = build_query(**fields)
    if _INPUT_CLOSED and not q:
        return
    if not q:
        warn("Üres lekérdezés."); pause("Enter..."); return
    print()
    hr()
    print(f"{C.BOLD}Eredmény:{C.RESET}\n  {C.CYAN}{q}{C.RESET}")
    for level, msg in lint_dork(q):
        (err if level == "error" else warn if level == "warn" else info)(msg)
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
        ("--emails <név> <domain>", "lehetséges e-mail-címek + kereső dorkok"),
        ("--decode <szöveg>", "Base64/URL/hex/bináris/HTML/JWT/ROT13 + hash-típus"),
        ("--encode <szöveg>", "kódolás az összes formátumba"),
        ("--iocs <szöveg|->", "IOC-k kinyerése (IP, domain, URL, e-mail, hash, CVE)"),
        ("--defang / --refang", "indikátorok hatástalanítása / visszaállítása"),
        ("--ip <cím|CIDR>", "IP típusa, hálózat-számítás, recon-linkek"),
        ("--lint <dork>", "lekérdezés ellenőrzése (szintaxis, megszűnt operátorok)"),
        ("--url <url>", "URL részekre bontása + adathalászat-jelek"),
        ("--hash <fájl|szöveg|->", "MD5 / SHA-1 / SHA-256 / SHA-512"),
        ("--typo <domain>", "elgépelt / megtévesztő domainváltozatok (typosquatting)"),
        ("--phone <szám>", "telefonszám: formátumok, ország, dorkok"),
        ("--exif <kép>", "EXIF: kamera, dátum, GPS + térképlinkek"),
        ("--time <érték>", "időbélyeg: Unix, FILETIME, WebKit, ISO, e-mail dátum, most"),
        ("--note <szöveg>", "bejegyzés a nyomozási naplóba (--notes: kiírja)"),
        ("--webcheck <url>", "weboldal biztonsági ellenőrzése: csak ellenőrzött hibák, bizonyítékkal"),
        ("--subdomains <domain>", "aldomainek tanúsítvány-naplókból (crt.sh)"),
        ("--wayback <domain>", "Wayback Machine: első/utolsó mentés, évek, elfelejtett fájlok"),
        ("--robots <url>", "robots.txt szabályok + sitemap URL-ek, érdekes útvonalak"),
        ("--dns <domain>", "DNS-rekordok (A, AAAA, MX, NS, TXT, CAA, SOA) + DNSSEC"),
        ("--mailsec <domain>", "e-mail-biztonság: SPF, DMARC, DKIM – hamisítható-e a feladó"),
        ("--whois <domain|IP>", "regisztrációs adatok (RDAP): kor, lejárat, regisztrátor, IP-tulajdonos"),
        ("--password", "jelszó erőssége + kiszivárgott-e (k-anonim HIBP-ellenőrzés)"),
        ("--mailheaders <fájl|->", "e-mail fejléc: útvonal, küldő IP, SPF/DKIM/DMARC, adathalász-jelek"),
        ("--geo <koordináta|link>", "koordináta-formátumok, Plus Code, 10 térkép, távolság"),
        ("--crypto <cím>", "kriptó-cím: lánc, típus, ellenőrzőösszeg, böngészők"),
        ("--iban <IBAN>", "IBAN-ellenőrzés, magyar bank és számlaszám"),
        ("--imgsearch <kép-URL>", "fordított képkeresés 5 keresőben"),
        ("--useragent <UA>", "User-Agent: böngésző, rendszer, eszköz, bot"),
        ("--evidence <fájl> [leírás]", "bizonyíték-mentés: hash + metaadat manifest (.evidence.json)"),
        ("--verify <manifest>", "ellenőrzi, hogy a fájl azóta nem változott"),
        ("--archive <url>", "weboldal archiválása (Wayback, archive.today)"),
        ("--report <domain> [fájl]", "teljes domain-riport Markdownban (WHOIS, DNS, e-mail, web, aldomainek, archívum)"),
        ("--idtime <ID|link>", "létrehozás ideje Discord / X / Instagram / TikTok azonosítóból"),
        ("--textinspect <szöveg|->", "láthatatlan karakterek, hasonmás betűk, rejtett szöveg, punycode"),
        ("--update", "frissítés a legújabb tesztelt verzióra (--check-update: csak ellenőrzés)"),
        ("--totp-setup", "kétlépcsős belépés kulcsának létrehozása a webes felülethez"),
        ("--serve", "webes felület (--host, --port; jelszó: OSINT_VAULT_PASSWORD)"),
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


def recon_links(domain: str, engine: Optional[str] = None) -> List[Tuple[str, str]]:
    d = domain
    en = engine_name(engine)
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
        (f"{en}: aldomainek", search_url(f"site:*.{d} -site:www.{d}", engine)),
        (f"{en}: dokumentumok", search_url(f"site:{d} filetype:pdf OR filetype:docx OR filetype:xlsx", engine)),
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


def username_links(user: str, engine: Optional[str] = None) -> List[Tuple[str, str]]:
    u = user.strip().lstrip("@")
    links = [(n, t.format(urllib.parse.quote(u))) for n, t in USERNAME_SITES]
    links.append((f"{engine_name(engine)}: \"{u}\"", search_url(f'"{u}"', engine)))
    return links


EXPORT_FORMATS = (".txt", ".md", ".csv", ".json")


def export_dorks(path: str, domain: Optional[str] = None) -> int:
    """Write the dork library (personalized if domain) to path; format by extension.
    Returns the number of dorks written. Raises ValueError on unknown extension."""
    ext = os.path.splitext(path)[1].lower()
    if ext not in EXPORT_FORMATS:
        raise ValueError(f"Ismeretlen formátum: {ext or '(nincs)'} — {', '.join(EXPORT_FORMATS)}")
    text = render_export(ext, domain)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    return len(all_dorks())


def render_export(ext: str, domain: Optional[str] = None, engine: Optional[str] = None) -> str:
    """Return the dork library as .txt/.md/.csv/.json text."""
    ext = ext.lower() if ext.startswith(".") else "." + ext.lower()
    if ext not in EXPORT_FORMATS:
        raise ValueError(f"Ismeretlen formátum: {ext} — {', '.join(EXPORT_FORMATS)}")
    rows = all_dorks(domain)
    title = f"OSINT Vault dorkok — {domain}" if domain else "OSINT Vault dorkok"
    f = io.StringIO(newline="")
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
            w.writerow([cat, d, desc, search_url(d, engine)])
    else:
        json.dump([{"category": c, "dork": d, "description": x, "search_url": search_url(d, engine)}
                   for c, d, x in rows], f, ensure_ascii=False, indent=2)
        f.write("\n")
    return f.getvalue()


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
# EXTENSIONS — e-mail formats, decoder / encoder, hash identification
# ══════════════════════════════════════════════════════
def ascii_slug(text: str) -> str:
    """'Kovács-Nagy Péter' -> 'kovacsnagypeter' (accents removed, a-z0-9 only)."""
    import unicodedata
    t = unicodedata.normalize("NFKD", text or "")
    t = "".join(ch for ch in t if not unicodedata.combining(ch)).lower()
    return re.sub(r"[^a-z0-9]", "", t)


def email_candidates(full_name: str, domain: str) -> List[str]:
    """Common corporate address formats for 'Firstname Lastname' at domain.
    Order matters: the first word is taken as the first name, the last word as the family name."""
    tokens = [ascii_slug(t) for t in re.split(r"[\s,]+", full_name or "")]
    tokens = [t for t in tokens if t]
    if not tokens: return []
    f = tokens[0]
    if len(tokens) == 1:
        locals_ = [f]
    else:
        l = tokens[-1]
        locals_ = [f"{f}.{l}", f"{f}{l}", f"{f[0]}.{l}", f"{f[0]}{l}", f"{f}_{l}", f"{f}-{l}",
                   f"{f}", f"{l}", f"{l}.{f}", f"{l}{f}", f"{l}.{f[0]}", f"{l}{f[0]}",
                   f"{f}.{l[0]}", f"{f}{l[0]}", f"{f[0]}{l[0]}"]
    seen, out = set(), []
    for lp in locals_:
        if lp not in seen:
            seen.add(lp); out.append(f"{lp}@{domain}")
    return out


def email_dorks(full_name: str, domain: str) -> List[Tuple[str, str]]:
    name = " ".join((full_name or "").split())
    rows = [(f'"@{domain}"', "Bármely nyilvános cím ezen a domainen"),
            (f'"@{domain}" filetype:pdf OR filetype:docx OR filetype:xlsx', "Címek dokumentumokban"),
            (f'site:{domain} "mailto:"', "mailto-linkek a domainen"),
            (f'site:linkedin.com "{company_of(domain)}"', "Munkatársak a LinkedInen")]
    if name:
        rows.insert(0, (f'"{name}" "@{domain}"', "A személy címe"))
    return rows


_PRINTABLE_EXTRA = set("\t\n\r")


def _readable(b: bytes) -> Optional[str]:
    """Decode bytes as UTF-8 only if the result is clearly text."""
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not t.strip(): return None
    if any(not ch.isprintable() and ch not in _PRINTABLE_EXTRA for ch in t): return None
    return t


def _b64(text: str, urlsafe: bool) -> Optional[str]:
    import base64, binascii
    s = re.sub(r"\s+", "", text)
    alphabet = r"A-Za-z0-9\-_" if urlsafe else r"A-Za-z0-9+/"
    if len(s) < 2 or not re.fullmatch(rf"[{alphabet}]+={{0,2}}", s): return None
    if not urlsafe and len(s) % 4: return None
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.urlsafe_b64decode(s) if urlsafe else base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _readable(raw)


def _jwt(text: str) -> Optional[str]:
    parts = text.strip().split(".")
    if len(parts) != 3 or not all(parts[:2]): return None
    out = []
    for name, seg in zip(("header", "payload"), parts[:2]):
        dec = _b64(seg, urlsafe=True)
        if dec is None: return None
        try:
            obj = json.loads(dec)
        except ValueError:
            return None
        out.append(f"{name}: {json.dumps(obj, ensure_ascii=False)}")
    return "\n".join(out) + "\n(az aláírást nem ellenőrzi)"


def unix_time(text: str) -> Optional[str]:
    """'1700000000' / '1700000000123' (ms) / '1700000000.5' -> UTC date, if between 1990 and 2100."""
    import datetime
    t = (text or "").strip()
    m = re.fullmatch(r"(\d{9,16})(?:\.(\d{1,9}))?", t)
    if not m: return None
    whole = int(m.group(1))
    for div, unit in ((1, "s"), (1000, "ms"), (1000000, "µs")):
        sec = whole / div
        if 631152000 <= sec <= 4102444800:          # 1990-01-01 .. 2100-01-01
            if m.group(2) and div == 1: sec += float("0." + m.group(2))
            d = datetime.datetime.fromtimestamp(sec, tz=datetime.timezone.utc)
            return d.strftime("%Y-%m-%d %H:%M:%S UTC") + f" ({unit})"
    return None


def decode_all(text: str) -> List[Tuple[str, str]]:
    """Try every supported decoding; return [(method, result)] for the readable ones."""
    import codecs, html
    t = (text or "").strip()
    if not t: return []
    res: List[Tuple[str, str]] = []
    jwt = _jwt(t)
    if jwt: res.append(("JWT", jwt))
    if "%" in t or "+" in t:
        u = urllib.parse.unquote_plus(t)
        if u != t: res.append(("URL", u))
    if "&" in t and ";" in t:
        h = html.unescape(t)
        if h != t: res.append(("HTML-entitás", h))
    if not jwt:
        for name, safe in (("Base64", False), ("Base64url", True)):
            d = _b64(t, safe)
            if d is not None and (name, d) not in res and all(d != r for _, r in res):
                res.append((name, d))
    hx = re.sub(r"^0x|[\s:]", "", t, flags=re.I)
    if len(hx) >= 2 and len(hx) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hx):
        d = _readable(bytes.fromhex(hx))
        if d is not None: res.append(("Hex", d))
    bits = re.sub(r"\s", "", t)
    if len(bits) >= 8 and len(bits) % 8 == 0 and re.fullmatch(r"[01]+", bits):
        d = _readable(int(bits, 2).to_bytes(len(bits) // 8, "big"))
        if d is not None: res.append(("Bináris", d))
    ts = unix_time(t)
    if ts: res.append(("Unix-időbélyeg", ts))
    # ROT13 always "succeeds", so it is offered only when nothing else matched
    if not res and not identify_hash(t) and re.search(r"[A-Za-z]", t):
        res.append(("ROT13", codecs.encode(t, "rot_13")))
    return res


def encode_all(text: str) -> List[Tuple[str, str]]:
    import base64, codecs, html
    t = text or ""
    if not t: return []
    b = t.encode("utf-8")
    return [("Base64", base64.b64encode(b).decode()),
            ("Base64url", base64.urlsafe_b64encode(b).decode().rstrip("=")),
            ("URL", urllib.parse.quote(t, safe="")),
            ("Hex", b.hex()),
            ("Bináris", " ".join(f"{x:08b}" for x in b)),
            ("HTML-entitás", html.escape(t, quote=True)),
            ("ROT13", codecs.encode(t, "rot_13"))]


_HASH_HEX = {32: "MD5 / NTLM / MD4", 40: "SHA-1 / RIPEMD-160", 56: "SHA-224 / SHA3-224",
             64: "SHA-256 / SHA3-256 / BLAKE2s", 96: "SHA-384 / SHA3-384",
             128: "SHA-512 / SHA3-512 / BLAKE2b / Whirlpool"}
_HASH_FORMATS = [
    (r"\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}", "bcrypt"),
    (r"\$argon2(id|i|d)\$.+", "Argon2"),
    (r"\$6\$[^$]+\$[./A-Za-z0-9]{86}", "SHA-512 crypt (Linux /etc/shadow)"),
    (r"\$5\$[^$]+\$[./A-Za-z0-9]{43}", "SHA-256 crypt"),
    (r"\$1\$[^$]{0,8}\$[./A-Za-z0-9]{22}", "MD5 crypt"),
    (r"\$y\$.+", "yescrypt"),
    (r"pbkdf2_sha256\$\d+\$.+", "PBKDF2-SHA256 (Django)"),
    (r"\{SSHA\}.+", "Salted SHA-1 (LDAP)"),
]


def identify_hash(text: str) -> List[str]:
    """Likely hash types by format/length. Length alone cannot be certain."""
    t = (text or "").strip()
    for rx, name in _HASH_FORMATS:
        if re.fullmatch(rx, t): return [name]
    if re.fullmatch(r"[0-9a-fA-F]+", t) and len(t) in _HASH_HEX:
        return [_HASH_HEX[len(t)]]
    return []


def action_emails(name: Optional[str] = None, domain: Optional[str] = None):
    header()
    print(f"{C.BOLD}  E-MAIL FORMÁTUMOK{C.RESET} {C.GRAY}— lehetséges címek, nem ellenőrzi, hogy léteznek-e{C.RESET}\n")
    if name is None:
        name = prompt("Név (Keresztnév Vezetéknév, 0 = vissza):")
        if name in ("0", "") or not ascii_slug(name): return
    if domain is None:
        domain = ask_domain()
        if not domain: return
    emails = email_candidates(name, domain)
    for e in emails:
        print(f"  {C.CYAN}{e}{C.RESET}")
    print(f"\n{C.BOLD}Kereső dorkok:{C.RESET}")
    rows = [("E-mail", d, desc) for d, desc in email_dorks(name, domain)]
    print_dork_rows(rows)
    print()
    if not CLI_MODE:
        if copy_to_clipboard("\n".join(emails)): ok("A címlista a vágólapra került.")
        pick_dork(rows)


def print_codec(results, empty_msg):
    if not results:
        warn(empty_msg); return
    for name, val in results:
        print(f"  {C.YELLOW}{name}{C.RESET}")
        for line in val.splitlines() or [""]:
            print(f"    {C.CYAN}{line}{C.RESET}")


def action_codec(mode: Optional[str] = None, text: Optional[str] = None):
    header()
    print(f"{C.BOLD}  DEKÓDOLÓ / KÓDOLÓ{C.RESET} {C.GRAY}— Base64, URL, hex, bináris, HTML, ROT13, JWT, hash{C.RESET}\n")
    if mode is None:
        mode = prompt("[1] Dekódolás  [2] Kódolás  [0] Vissza:")
        if mode not in ("1", "2"):
            if mode != "0": invalid()
            return
        mode = "decode" if mode == "1" else "encode"
    if text is None:
        text = prompt("Szöveg:")
        if text in ("0", ""): return
    if mode == "decode":
        hashes = identify_hash(text)
        if hashes:
            print(f"  {C.BOLD}Lehetséges hash:{C.RESET} {C.GREEN}{', '.join(hashes)}{C.RESET}")
            print(f"  {C.GRAY}A hash egyirányú: nem dekódolható, csak összevethető.{C.RESET}\n")
        results = decode_all(text)
        if results or not hashes:
            print_codec(results, "Nem találtam olvasható dekódolást.")
    else:
        print_codec(encode_all(text), "Üres szöveg.")
    pause()


# ══════════════════════════════════════════════════════
# EXTENSIONS — IOC extraction, defang / refang, IP & CIDR
# ══════════════════════════════════════════════════════
# File extensions that look like TLDs in running text ("report.pdf", "dork.py").
_NOT_TLD = {"txt", "py", "exe", "dll", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv",
            "json", "xml", "yml", "yaml", "js", "ts", "css", "png", "jpg", "jpeg", "gif", "svg",
            "log", "bat", "ps1", "sh", "bin", "dat", "tmp", "ini", "cfg", "conf", "md", "html",
            "htm", "php", "asp", "aspx", "jsp", "rar", "gz", "tar", "7z", "msi", "iso", "img",
            "lnk", "vbs", "hta", "sys", "db", "sql", "bak", "old", "eml", "msg"}

_RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`]+", re.I)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}\b")   # local part ≤ 64: linear time
_RE_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
_RE_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
_RE_DOMAIN_AT = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\w-])")
_RE_HOSTRUN = re.compile(r"[A-Za-z0-9.-]+")


def _iter_domains(t: str, before: str = "@"):
    """Domain matches in t, linear time: a domain can only start where a maximal [A-Za-z0-9.-] run starts,
    so the pattern is tried once per run (anchored) instead of at every position. `before`: characters
    that may not precede a domain, besides word characters, '.' and '-'."""
    for run in _RE_HOSTRUN.finditer(t):
        i = run.start()
        if i and (t[i - 1].isalnum() or t[i - 1] == "_" or t[i - 1] in before):
            continue
        m = _RE_DOMAIN_AT.match(t, i)
        if m:
            yield m


def _sub_domains(t: str, fn, before: str = "@") -> str:
    out, last = [], 0
    for m in _iter_domains(t, before):
        out.append(t[last:m.start()]); out.append(fn(m)); last = m.end()
    out.append(t[last:])
    return "".join(out)
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_RE_HASH = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{128}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")

IOC_TYPES = [("url", "URL-ek"), ("domain", "Domainek"), ("ipv4", "IPv4-címek"), ("ipv6", "IPv6-címek"),
             ("email", "E-mail-címek"), ("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256"),
             ("sha512", "SHA-512"), ("cve", "CVE-k")]


def refang(text: str) -> str:
    """'hxxps://evil[.]com' -> 'https://evil.com' (undo common defanging)."""
    t = text or ""
    t = re.sub(r"\bh(?:xx|\*\*|XX)p(s?)\b", r"http\1", t)
    t = re.sub(r"\bfxp\b", "ftp", t, flags=re.I)
    t = re.sub(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\}", ".", t, flags=re.I)
    t = re.sub(r"\[(?::)\]", ":", t)
    t = re.sub(r"\[(?:@|at)\]|\((?:@|at)\)", "@", t, flags=re.I)
    t = t.replace("[://]", "://").replace("[/]", "/")
    return t


def defang(text: str) -> str:
    """Make indicators non-clickable: http -> hxxp, '.' -> '[.]' in hosts, '@' -> '[@]'."""
    t = refang(text)
    t = re.sub(r"\bhttp(s?)://", r"hxxp\1://", t, flags=re.I)
    t = re.sub(r"\bftp://", "fxp://", t, flags=re.I)
    t = _RE_EMAIL.sub(lambda m: m.group(0).replace("@", "[@]").replace(".", "[.]"), t)

    def host(m):
        return m.group(0).replace(".", "[.]")
    t = _RE_IPV4.sub(host, t)
    t = _sub_domains(t, lambda m: m.group(0) if m.group(0).rsplit(".", 1)[1].lower() in _NOT_TLD else host(m),
                     before="@[")
    return t


def extract_iocs(text: str) -> dict:
    """Indicators of compromise in free text (defanged input is refanged first).
    Returns {type: [values]} in IOC_TYPES order, duplicates removed, order kept."""
    import ipaddress
    t = refang(text or "")
    out = {k: [] for k, _ in IOC_TYPES}

    def add(kind, value):
        if value not in out[kind]: out[kind].append(value)

    hosts_from_urls = []
    for m in _RE_URL.finditer(t):
        u = m.group(0).rstrip(".,;:!?)]}'\"")
        add("url", u)
        try:
            h = urllib.parse.urlsplit(u).hostname
        except ValueError:      # e.g. "http://[" -- still a URL indicator, just no host
            h = None
        if h: hosts_from_urls.append(h)
    for m in _RE_EMAIL.finditer(t):
        add("email", m.group(0))
    for m in _RE_IPV4.finditer(t):
        try:
            add("ipv4", str(ipaddress.IPv4Address(m.group(0))))
        except ValueError:
            pass
    for m in _RE_IPV6.finditer(t):
        v = m.group(0)
        if v.count(":") < 2 or len(v) < 3: continue
        try:
            add("ipv6", str(ipaddress.IPv6Address(v)))
        except ValueError:
            pass
    for h in hosts_from_urls:
        try:
            ipaddress.ip_address(h)
        except ValueError:
            add("domain", h.lower())
    for m in _iter_domains(t):
        d = m.group(0).lower()
        if d.rsplit(".", 1)[1] in _NOT_TLD: continue
        add("domain", d)
    for m in _RE_HASH.finditer(t):
        v = m.group(0).lower()
        add({32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}[len(v)], v)
    for m in _RE_CVE.finditer(t):
        add("cve", m.group(0).upper())
    return out


def ip_info(text: str) -> Optional[dict]:
    """Facts about an IP address or a CIDR network; None if not parseable."""
    import ipaddress
    t = (text or "").strip()
    try:
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            if net.num_addresses == 1:
                t = str(net.network_address)
            else:
                v4 = net.version == 4
                hosts = net.num_addresses - (2 if v4 and net.prefixlen < 31 else 0)
                first = net.network_address + (1 if v4 and net.prefixlen < 31 else 0)
                last = net.broadcast_address - (1 if v4 and net.prefixlen < 31 else 0)
                facts = [("Hálózat", str(net)), ("Verzió", f"IPv{net.version}"),
                         ("Hálózati cím", str(net.network_address))]
                if v4:
                    facts += [("Broadcast", str(net.broadcast_address)), ("Netmaszk", str(net.netmask)),
                              ("Wildcard", str(net.hostmask))]
                facts += [("Címek száma", f"{net.num_addresses:,}".replace(",", " ")),
                          ("Kiosztható hosztok", f"{hosts:,}".replace(",", " ")),
                          ("Tartomány", f"{first} – {last}"),
                          ("Típus", _ip_kind(net.network_address))]
                links = [("Shodan: net", "https://www.shodan.io/search?query=" + urllib.parse.quote(f"net:{net}")),
                         ("Censys", "https://search.censys.io/search?resource=hosts&q=" + urllib.parse.quote(f"ip:{net}"))]
                return {"input": text.strip(), "kind": "network", "facts": facts,
                        "links": links if net.is_global else []}
        ip = ipaddress.ip_address(t)
    except ValueError:
        return None
    facts = [("Cím", str(ip)), ("Verzió", f"IPv{ip.version}"), ("Típus", _ip_kind(ip)),
             ("Reverse DNS név", ip.reverse_pointer)]
    if ip.version == 6 and ip.ipv4_mapped:
        facts.append(("IPv4-leképezés", str(ip.ipv4_mapped)))
    q = urllib.parse.quote(str(ip))
    links = [("Shodan", f"https://www.shodan.io/host/{q}"),
             ("Censys", f"https://search.censys.io/hosts/{q}"),
             ("AbuseIPDB", f"https://www.abuseipdb.com/check/{q}"),
             ("VirusTotal", f"https://www.virustotal.com/gui/ip-address/{q}"),
             ("GreyNoise", f"https://viz.greynoise.io/ip/{q}"),
             ("AlienVault OTX", f"https://otx.alienvault.com/indicator/ip/{q}"),
             ("ipinfo.io", f"https://ipinfo.io/{q}"),
             ("Cisco Talos", f"https://talosintelligence.com/reputation_center/lookup?search={q}")]
    return {"input": text.strip(), "kind": "address", "facts": facts,
            "links": links if ip.is_global else []}


def _ip_kind(ip) -> str:
    for attr, name in (("is_loopback", "loopback"), ("is_link_local", "link-local"),
                       ("is_multicast", "multicast"), ("is_unspecified", "meghatározatlan"),
                       ("is_reserved", "fenntartott"), ("is_private", "privát (nem publikus)")):
        if getattr(ip, attr): return name
    return "publikus" if ip.is_global else "speciális célú"


def action_iocs(text: Optional[str] = None):
    header()
    print(f"{C.BOLD}  IOC-KINYERŐ{C.RESET} {C.GRAY}— IP, domain, URL, e-mail, hash, CVE (defangolt bemenet is){C.RESET}\n")
    if text is None:
        print(f"  {C.GRAY}Illeszd be a szöveget; üres sor = vége.{C.RESET}")
        lines = []
        while True:
            line = prompt("")
            if line in ("", "0") or _INPUT_CLOSED: break
            lines.append(line)
        text = "\n".join(lines)
        if not text: return
    found = extract_iocs(text)
    total = sum(len(v) for v in found.values())
    if not total:
        warn("Nem találtam indikátort."); pause(); return
    for key, label in IOC_TYPES:
        if found[key]:
            print(f"\n  {C.BOLD}{label}{C.RESET} {C.GRAY}({len(found[key])}){C.RESET}")
            for v in found[key]:
                print(f"    {C.CYAN}{defang(v) if key in ('url', 'domain', 'ipv4', 'email') else v}{C.RESET}")
    print(f"\n  {C.GRAY}{total} indikátor · a hálózati IOC-k defangolva jelennek meg.{C.RESET}")
    pause()


def action_ip(text: Optional[str] = None):
    header()
    print(f"{C.BOLD}  IP / CIDR{C.RESET} {C.GRAY}— cím típusa, hálózat-számítás, recon-linkek{C.RESET}\n")
    while text is None:
        v = prompt("IP-cím vagy hálózat (pl. 8.8.8.8, 10.0.0.0/24, 0 = vissza):")
        if v in ("0", ""): return
        if ip_info(v): text = v
        else: warn("Érvénytelen IP-cím vagy hálózat.")
    info = ip_info(text)
    for k, v in info["facts"]:
        print(f"  {C.GRAY}{k + ':':<20}{C.RESET} {C.BOLD}{v}{C.RESET}")
    print()
    if info["links"]:
        print_links(info["links"])
        print()
        if not CLI_MODE: pick_links(info["links"])
    else:
        print(f"  {C.GRAY}Nem publikus cím: külső recon-linkek nem relevánsak.{C.RESET}\n")
        pause()


# ══════════════════════════════════════════════════════
# EXTENSIONS — dork linter, URL analyser, hash calculator
# ══════════════════════════════════════════════════════
KNOWN_OPERATORS = {"site", "filetype", "ext", "intitle", "allintitle", "inurl", "allinurl", "intext",
                   "allintext", "inanchor", "before", "after", "define", "source", "loc", "location",
                   "map", "movie", "weather", "stocks", "info", "AROUND"}
DEAD_OPERATORS = {"cache": "a Google 2024-ben megszüntette",
                  "related": "a Google 2023-ban megszüntette",
                  "link": "a Google 2017-ben megszüntette",
                  "inpostauthor": "megszűnt (Blogger-keresés)",
                  "phonebook": "régen megszűnt",
                  "daterange": "nem megbízható; használd a before:/after: operátort"}
NOT_GOOGLE = {"filename": "GitHub-keresés operátora, a Google figyelmen kívül hagyja",
              "path": "GitHub-keresés operátora, a Google figyelmen kívül hagyja",
              "language": "GitHub-keresés operátora, a Google figyelmen kívül hagyja",
              "hostname": "Shodan-operátor, a Google nem ismeri",
              "port": "Shodan-operátor, a Google nem ismeri",
              "net": "Shodan-operátor, a Google nem ismeri",
              "org": "Shodan-operátor, a Google nem ismeri",
              "domain": "Bing-operátor (a Google-ben használd a site:-ot)",
              "ip": "Bing-operátor, a Google nem ismeri",
              "contains": "Bing-operátor, a Google nem ismeri",
              "instreamset": "Bing-operátor, a Google nem ismeri"}


def lint_dork(q: str) -> List[Tuple[str, str]]:
    """Common mistakes in a search query: [(level, message)], level = 'error' | 'warn' | 'info'."""
    out: List[Tuple[str, str]] = []
    s = (q or "").strip()
    if not s:
        return [("error", "Üres lekérdezés.")]
    if s.count('"') % 2:
        out.append(("error", "Páratlan számú idézőjel: a pontos kifejezés nincs lezárva."))
    if s.count("(") != s.count(")"):
        out.append(("error", "A zárójelek nincsenek párban."))
    # operators outside quoted phrases
    outside = re.sub(r'"[^"]*"', "\x01", s)   # placeholder: not a letter, not a space -> operator:"phrase" stays adjacent
    for w in re.finditer(r"[A-Za-z]+", outside):     # linear: whole letter runs, never a run's tail
        b, e = w.span()
        if e >= len(outside) or outside[e] != ":": continue
        p = b - 1 if b and outside[b - 1] == "-" else b
        if p and (outside[p - 1].isalnum() or outside[p - 1] in "_:/.-"): continue
        op = w.group(0)
        sp = re.compile(r"\s*").match(outside, e + 1).end()
        space, nxt = outside[e + 1:sp], outside[sp:sp + 1].strip()
        low = op.lower()
        if low in ("http", "https", "ftp"): continue
        if low in DEAD_OPERATORS:
            out.append(("error", f"{op}: — {DEAD_OPERATORS[low]}."))
        elif low in NOT_GOOGLE:
            out.append(("warn", f"{op}: — {NOT_GOOGLE[low]}."))
        elif low not in {o.lower() for o in KNOWN_OPERATORS}:
            out.append(("warn", f"{op}: — ismeretlen operátor, a Google sima szövegként kezeli."))
        elif space or not nxt:
            out.append(("error", f"{op}: után nem lehet szóköz (helyesen: {op}:érték)."))
        if low == "site" and nxt and re.match(r"https?", outside[sp:], re.I):
            out.append(("warn", "site: után ne legyen http(s):// — csak a domain kell."))
    if re.search(r"(?<!\w)or(?!\w)", outside):
        out.append(("warn", "A kisbetűs „or” sima szó; a VAGY kapcsolathoz nagybetű kell: OR."))
    if re.search(r"(?<!\w)and(?!\w)", outside, re.I):
        out.append(("info", "Az AND fölösleges: a Google alapból minden szót megkövetel."))
    if re.search(r"(?:^|\s)-\s", s):
        out.append(("error", "A kizáró - után nem lehet szóköz (helyesen: -szó)."))
    if re.search(r"(?:^|\s)OR\s*$|^\s*OR\s", s):
        out.append(("error", "Az OR nem állhat a lekérdezés elején vagy végén."))
    words = len(re.findall(r"\S+", outside))
    if words > 32:
        out.append(("warn", f"{words} kifejezés: a Google csak az első 32-t veszi figyelembe."))
    if len(s) > 2048:
        out.append(("warn", "Nagyon hosszú lekérdezés (2048 karakter fölött)."))
    if re.search(r"filetype:\.", s, re.I):
        out.append(("warn", "filetype: után nem kell pont (helyesen: filetype:pdf)."))
    return out


URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
                  "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "lnkd.in", "bl.ink"}
_SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga",
                    "work", "support", "loan", "rest", "cam", "icu"}
_BRANDS = ("paypal", "microsoft", "office365", "outlook", "apple", "icloud", "google", "facebook",
           "instagram", "netflix", "amazon", "dhl", "fedex", "otpbank", "revolut", "binance", "coinbase")


def analyze_url(raw: str) -> Optional[dict]:
    """Break a URL into parts and flag phishing indicators. Never fetches anything."""
    import ipaddress
    u = refang((raw or "").strip())
    if not u or re.search(r"\s", u): return None
    had_scheme = "://" in u
    if not had_scheme: u = "http://" + u
    try:
        p = urllib.parse.urlsplit(u)
        port = p.port
    except ValueError:
        return None
    host = (p.hostname or "").rstrip(".")
    if not host or p.scheme.lower() not in ("http", "https", "ftp"): return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[^\s/\\:@?#]+", host) or ("." not in host and host != "localhost"):
            return None
    flags: List[Tuple[str, str]] = []
    try:
        ipaddress.ip_address(host)
        flags.append(("warn", "IP-cím áll a domain helyén."))
        is_ip = True
    except ValueError:
        is_ip = False
    if not is_ip and not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        try:
            puny = host.encode("idna").decode("ascii")
        except UnicodeError:
            puny = host
        flags.append(("warn", f"Nem ASCII karakterek a domainben (IDN), lehetséges hasonló-karakteres csalás: {puny}"))
    if "xn--" in host:
        try:
            shown = host.encode("ascii").decode("idna")
        except UnicodeError:
            shown = host
        flags.append(("warn", f"Punycode domain; így jelenik meg: {shown}"))
    if p.username or p.password or "@" in p.netloc:
        flags.append(("warn", "„@” az URL-ben: a böngésző az utána lévő részt tekinti valódi címnek."))
    if port and port not in (80, 443):
        flags.append(("info", f"Nem szabványos port: {port}."))
    if had_scheme and p.scheme.lower() == "http":
        flags.append(("info", "Titkosítatlan HTTP-kapcsolat."))
    labels = host.split(".")
    if not is_ip and len(labels) > 4:
        flags.append(("warn", f"Sok aldomain ({len(labels) - 2}): gyakori trükk a valódi domain elrejtésére."))
    if host.lower() in URL_SHORTENERS:
        flags.append(("warn", "URL-rövidítő: a valódi cél nem látszik."))
    tld = labels[-1].lower() if labels else ""
    if not is_ip and tld in _SUSPICIOUS_TLDS:
        flags.append(("info", f".{tld} TLD: gyakran használják visszaélésre."))
    reg = ".".join(labels[-2:]).lower() if len(labels) >= 2 else host.lower()
    for b in _BRANDS:
        if b in host.lower() and not reg.startswith(b + "."):
            flags.append(("warn", f"A(z) „{b}” név szerepel, de a regisztrált domain {reg}."))
            break
    if len(u) > 200:
        flags.append(("info", f"Nagyon hosszú URL ({len(u)} karakter)."))
    if re.search(r"%[0-9A-Fa-f]{2}", p.netloc):
        flags.append(("warn", "Kódolt karakterek a hosztnévben."))
    params = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    for k, v in params:
        if re.fullmatch(r"https?://\S+", v) or re.fullmatch(r"https?%3A%2F%2F\S+", v, re.I):
            flags.append(("warn", f"Átirányító paraméter: {k} → {v[:80]}"))
            break
    parts = [("Séma", p.scheme), ("Hoszt", host), ("Regisztrált domain (becslés)", reg if not is_ip else "—"),
             ("Port", str(port) if port else "alapértelmezett"), ("Útvonal", urllib.parse.unquote(p.path) or "/"),
             ("Fragment", p.fragment or "—")]
    return {"url": u, "parts": parts, "params": params, "flags": flags,
            "risk": "magas" if sum(1 for l, _ in flags if l == "warn") >= 2
            else "közepes" if any(l == "warn" for l, _ in flags) else "alacsony"}


HASH_ALGOS = ("md5", "sha1", "sha256", "sha512")


def hash_bytes(data: bytes) -> List[Tuple[str, str]]:
    import hashlib
    return [(a.upper().replace("SHA", "SHA-"), hashlib.new(a, data).hexdigest()) for a in HASH_ALGOS]


def hash_file(path: str) -> List[Tuple[str, str]]:
    import hashlib
    hs = [hashlib.new(a) for a in HASH_ALGOS]
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            for h in hs: h.update(chunk)
    return [(a.upper().replace("SHA", "SHA-"), h.hexdigest()) for a, h in zip(HASH_ALGOS, hs)]


def print_lint(issues):
    if not issues:
        ok("Nem találtam hibát a lekérdezésben."); return
    for level, msg in issues:
        (err if level == "error" else warn if level == "warn" else info)(msg)


def action_lint(q: Optional[str] = None):
    header()
    print(f"{C.BOLD}  DORK-ELLENŐRZŐ{C.RESET} {C.GRAY}— gyakori szintaktikai hibák és megszűnt operátorok{C.RESET}\n")
    if q is None:
        q = prompt("Lekérdezés (0 = vissza):")
        if q in ("0", ""): return
    print(f"  {C.CYAN}{q}{C.RESET}\n")
    print_lint(lint_dork(q))
    pause()


def action_url(raw: Optional[str] = None):
    header()
    print(f"{C.BOLD}  URL-ELEMZŐ{C.RESET} {C.GRAY}— részek, paraméterek, adathalászat-jelek (nem nyitja meg){C.RESET}\n")
    while raw is None:
        v = prompt("URL (defangolt is lehet, 0 = vissza):")
        if v in ("0", ""): return
        if analyze_url(v): raw = v
        else: warn("Érvénytelen URL.")
    a = analyze_url(raw)
    for k, v in a["parts"]:
        print(f"  {C.GRAY}{k + ':':<30}{C.RESET} {C.BOLD}{v}{C.RESET}")
    if a["params"]:
        print(f"\n  {C.BOLD}Paraméterek:{C.RESET}")
        for k, v in a["params"]:
            print(f"    {C.YELLOW}{k}{C.RESET} = {C.CYAN}{v}{C.RESET}")
    print(f"\n  {C.BOLD}Kockázat:{C.RESET} {a['risk']}")
    for level, msg in a["flags"]:
        (warn if level == "warn" else info)(msg)
    if not a["flags"]:
        ok("Nem találtam gyanús jelet. (Ez nem garancia arra, hogy biztonságos.)")
    pause()


def action_hash(target: Optional[str] = None):
    header()
    print(f"{C.BOLD}  HASH-SZÁMÍTÓ{C.RESET} {C.GRAY}— MD5, SHA-1, SHA-256, SHA-512 fájlra vagy szövegre{C.RESET}\n")
    if target is None:
        target = prompt("Fájl elérési útja vagy szöveg (0 = vissza):")
        if target in ("0", ""): return
    if os.path.isfile(target):
        try:
            rows = hash_file(target)
        except OSError as e:
            err(str(e)); pause(); return
        print(f"  {C.GRAY}Fájl:{C.RESET} {os.path.abspath(target)} ({os.path.getsize(target)} bájt)\n")
    else:
        rows = hash_bytes(target.encode("utf-8"))
        print(f"  {C.GRAY}Szöveg (UTF-8), {len(target.encode('utf-8'))} bájt{C.RESET}\n")
    for name, h in rows:
        print(f"  {C.YELLOW}{name:<8}{C.RESET} {C.CYAN}{h}{C.RESET}")
    print()
    pause()


# ══════════════════════════════════════════════════════
# EXTENSIONS — typosquatting domains, phone numbers
# ══════════════════════════════════════════════════════
_QWERTY = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
_HOMOGLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"], "e": ["3"],
               "a": ["4"], "s": ["5"], "b": ["6"], "g": ["q", "9"], "q": ["g"], "m": ["rn", "nn"],
               "w": ["vv"], "d": ["cl"], "u": ["v"], "v": ["u"], "n": ["m"], "c": ["e"]}
_ALT_TLDS = ("com", "net", "org", "hu", "eu", "io", "co", "info", "biz", "online", "xyz", "top", "app")
TYPO_KINDS = [("omission", "Kihagyott betű"), ("repetition", "Dupla betű"), ("transposition", "Felcserélt betűk"),
              ("replacement", "Szomszédos billentyű"), ("insertion", "Beszúrt szomszéd billentyű"),
              ("homoglyph", "Hasonló karakter"), ("hyphen", "Kötőjel"), ("subdomain", "Hiányzó pont"),
              ("tld", "Más TLD"), ("prefix", "Megtévesztő előtag/utótag")]


def _neighbours(ch: str) -> str:
    for r, row in enumerate(_QWERTY):
        c = row.find(ch)
        if c < 0: continue
        out = ""
        for dr in (-1, 0, 1):
            rr = r + dr
            if 0 <= rr < len(_QWERTY):
                for dc in (-1, 0, 1):
                    cc = c + dc
                    if (dr or dc) and 0 <= cc < len(_QWERTY[rr]): out += _QWERTY[rr][cc]
        return out
    return ""


def _valid_label(s: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)) and "--" not in s[2:4]


def _split_domain(d: str) -> Tuple[str, str, str]:
    """'mail.google.co.uk' -> ('mail.', 'google', 'co.uk') — public-suffix guess without a list."""
    labels = d.split(".")
    if len(labels) >= 3 and labels[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") and len(labels[-1]) == 2:
        name, suffix = ".".join(labels[:-2]), ".".join(labels[-2:])
    else:
        name, suffix = ".".join(labels[:-1]), labels[-1]
    pre, _, base = name.rpartition(".")
    return (pre + "." if pre else ""), base, suffix


def typo_domains(domain: str, limit: int = 400) -> List[Tuple[str, str]]:
    """Lookalike (typosquatting) variants of a domain: [(kind, domain)], deduplicated, original excluded."""
    d = normalize_domain(domain)
    if not d or "." not in d: return []
    pre, base, suffix = _split_domain(d)
    seen = {d}
    out: List[Tuple[str, str]] = []

    def add(kind, label, sfx=suffix):
        if not _valid_label(label) or len(out) >= limit: return
        cand = f"{pre}{label}.{sfx}"
        if cand not in seen:
            seen.add(cand); out.append((kind, cand))

    n = len(base)
    for i in range(n):
        if n > 1: add("omission", base[:i] + base[i + 1:])
    for i in range(n):
        add("repetition", base[:i + 1] + base[i] + base[i + 1:])
    for i in range(n - 1):
        if base[i] != base[i + 1]: add("transposition", base[:i] + base[i + 1] + base[i] + base[i + 2:])
    for i, ch in enumerate(base):
        for k in _neighbours(ch): add("replacement", base[:i] + k + base[i + 1:])
    for i, ch in enumerate(base):
        for k in _neighbours(ch):
            add("insertion", base[:i] + k + base[i:]); add("insertion", base[:i + 1] + k + base[i + 1:])
    for i, ch in enumerate(base):
        for g in _HOMOGLYPHS.get(ch, []): add("homoglyph", base[:i] + g + base[i + 1:])
    if "rn" in base: add("homoglyph", base.replace("rn", "m", 1))
    if "vv" in base: add("homoglyph", base.replace("vv", "w", 1))
    for i in range(1, n):
        add("hyphen", base[:i] + "-" + base[i:])
    if "-" in base: add("hyphen", base.replace("-", ""))
    if not pre: add("subdomain", "www" + base)
    for t in _ALT_TLDS:
        if t != suffix: add("tld", base, t)
    for w in ("login", "secure", "my", "account", "support"):
        add("prefix", f"{w}-{base}")
    for w in ("login", "online", "support", "secure", "app"):
        add("prefix", f"{base}-{w}")
    return out


def typo_dorks(domain: str) -> List[Tuple[str, str]]:
    d = normalize_domain(domain)
    if not d: return []
    if "." not in d: return []
    _, base, suffix = _split_domain(d)
    reg = f"{base}.{suffix}"
    return [(f'"{base}" -site:{reg}', "Ki említi a nevet a hivatalos oldalon kívül"),
            (f'intitle:"{base}" inurl:login -site:{reg}', "Bejelentkezőoldalak a márkanévvel, idegen domainen"),
            (f'inurl:{base} -site:{reg}', "A név más domainek URL-jében")]


PHONE_CC = {"1": "USA / Kanada", "7": "Oroszország / Kazahsztán", "20": "Egyiptom", "27": "Dél-Afrika",
            "30": "Görögország", "31": "Hollandia", "32": "Belgium", "33": "Franciaország", "34": "Spanyolország",
            "36": "Magyarország", "39": "Olaszország", "40": "Románia", "41": "Svájc", "43": "Ausztria",
            "44": "Egyesült Királyság", "45": "Dánia", "46": "Svédország", "47": "Norvégia", "48": "Lengyelország",
            "49": "Németország", "52": "Mexikó", "55": "Brazília", "61": "Ausztrália", "62": "Indonézia",
            "63": "Fülöp-szigetek", "65": "Szingapúr", "66": "Thaiföld", "81": "Japán", "82": "Dél-Korea",
            "84": "Vietnám", "86": "Kína", "90": "Törökország", "91": "India", "92": "Pakisztán",
            "351": "Portugália", "353": "Írország", "358": "Finnország", "370": "Litvánia", "371": "Lettország",
            "372": "Észtország", "380": "Ukrajna", "381": "Szerbia", "385": "Horvátország", "386": "Szlovénia",
            "420": "Csehország", "421": "Szlovákia", "971": "Egyesült Arab Emírségek", "972": "Izrael"}
HU_MOBILE = {"20": "Yettel", "30": "Telekom", "31": "One (MVNO)", "50": "One / Digi", "70": "One"}


def phone_info(raw: str) -> Optional[dict]:
    """Parse a phone number (E.164 or Hungarian 06 format) into formats, carrier hint and search dorks."""
    s = (raw or "").strip()
    if not s or len(s) > 40 or not re.fullmatch(r"[+()\d\s./-]+", s): return None
    digits = re.sub(r"\D", "", s)
    if s.startswith("+"): intl = digits
    elif digits.startswith("00"): intl = digits[2:]
    elif digits.startswith("06"): intl = "36" + digits[2:]
    else: return None
    cc = next((intl[:k] for k in (3, 2, 1) if intl[:k] in PHONE_CC), None)
    if not cc: return None
    nat = intl[len(cc):]
    if not 6 <= len(nat) <= 12 or nat.startswith("0"): return None
    facts = [("Ország", f"{PHONE_CC[cc]} (+{cc})"), ("E.164", "+" + intl)]
    variants = ["+" + intl, intl, "00" + intl]
    pretty = f"+{cc} {nat}"
    if cc == "36":
        area = nat[:2] if nat[:1] != "1" else "1"
        rest = nat[len(area):]
        if len(nat) != (9 if area in HU_MOBILE else 8):
            return None
        if area in HU_MOBILE:
            kind, extra = "mobil", HU_MOBILE[area] + " (eredeti hálózat; a szám hordozható)"
        elif area == "1":
            kind, extra = "vezetékes", "Budapest"
        elif area == "80":
            kind, extra = "zöld szám", "ingyenesen hívható"
        elif area in ("90", "91"):
            kind, extra = "emelt díjas", "emelt díjas szolgáltatás"
        else:
            kind, extra = "vezetékes", f"körzetszám: {area}"
        grp = f"{rest[:3]} {rest[3:]}"
        pretty = f"+36 {area} {grp}"
        variants += [f"06{nat}", f"+36 {area} {grp}", f"06 {area} {grp}", f"06-{area}-{rest[:3]}-{rest[3:]}",
                     f"06/{area}/{rest}", f"({area}) {grp}", f"{area}/{rest[:3]}-{rest[3:]}"]
        facts += [("Típus", kind), ("Megjegyzés", extra), ("Belföldi formátum", f"06 {area} {grp}")]
    elif cc == "1" and len(nat) == 10:
        pretty = f"+1 ({nat[:3]}) {nat[3:6]}-{nat[6:]}"
        variants += [f"({nat[:3]}) {nat[3:6]}-{nat[6:]}", f"{nat[:3]}-{nat[3:6]}-{nat[6:]}", f"{nat[:3]}.{nat[3:6]}.{nat[6:]}"]
    facts.insert(2, ("Nemzetközi formátum", pretty))
    variants = list(dict.fromkeys(variants))
    quoted = [f'"{v}"' for v in variants[:8]]
    dorks = [(" OR ".join(quoted), "A szám többféle írásmódban"),
             (f'({" OR ".join(quoted[:4])}) (site:facebook.com OR site:linkedin.com OR site:instagram.com)',
              "Közösségi profilok, ahol a szám szerepel"),
             (f'({" OR ".join(quoted[:4])}) (filetype:pdf OR filetype:xlsx OR filetype:docx)', "Dokumentumokban")]
    if cc == "36":
        dorks.append((f'("06{nat}" OR "+36{nat}") (site:jofogas.hu OR site:hasznaltauto.hu OR site:ingatlan.com)',
                      "Magyar hirdetési oldalakon"))
    links = [("WhatsApp", f"https://wa.me/{intl}"), ("Telegram", f"https://t.me/+{intl}")]
    return {"input": s, "e164": "+" + intl, "country": PHONE_CC[cc], "facts": facts, "variants": variants,
            "dorks": dorks, "links": links}


def action_typo(domain: Optional[str] = None):
    header()
    print(f"{C.BOLD}  TYPOSQUATTING{C.RESET} {C.GRAY}— a domain megtévesztő, elgépelt változatai (nem kérdez le semmit){C.RESET}\n")
    while domain is None:
        v = prompt("Domain (pl. example.com, 0 = vissza):")
        if v in ("0", ""): return
        if typo_domains(v): domain = v
        else: warn("Érvénytelen domain.")
    rows = typo_domains(domain)
    labels = dict(TYPO_KINDS)
    for kind, _ in TYPO_KINDS:
        items = [c for k, c in rows if k == kind]
        if not items: continue
        print(f"  {C.BOLD}{labels[kind]}{C.RESET} {C.GRAY}({len(items)}){C.RESET}")
        print("    " + f"{C.CYAN}, {C.RESET}".join(f"{C.CYAN}{c}" for c in items) + C.RESET)
    print(f"\n  {C.GRAY}Összesen {len(rows)} változat. Regisztrációt a whois / DNS ellenőrzi, ez az eszköz nem.{C.RESET}\n")
    for q, desc in typo_dorks(domain):
        print(f"  {C.CYAN}{q}{C.RESET}\n    {C.GRAY}{desc}{C.RESET}")
    print()
    pause()


def action_phone(raw: Optional[str] = None):
    header()
    print(f"{C.BOLD}  TELEFONSZÁM{C.RESET} {C.GRAY}— formátumok, ország, szolgáltató-tipp, kereső dorkok{C.RESET}\n")
    while raw is None:
        v = prompt("Telefonszám (+36 30 123 4567 vagy 06301234567, 0 = vissza):")
        if v in ("0", ""): return
        if phone_info(v): raw = v
        else: warn("Érvénytelen szám (nemzetközi + előhívóval vagy 06-tal add meg).")
    p = phone_info(raw)
    for k, v in p["facts"]:
        print(f"  {C.GRAY}{k + ':':<22}{C.RESET} {C.BOLD}{v}{C.RESET}")
    print(f"\n  {C.BOLD}Írásmódok:{C.RESET} " + ", ".join(p["variants"]))
    print(f"\n  {C.BOLD}Dorkok:{C.RESET}")
    for q, desc in p["dorks"]:
        print(f"  {C.CYAN}{q}{C.RESET}\n    {C.GRAY}{desc}{C.RESET}")
    print()
    links = [(f"Keresés: {d}", search_url(q)) for q, d in p["dorks"]] + p["links"]
    print_links(links)
    print()
    if not CLI_MODE: pick_links(links)


# ══════════════════════════════════════════════════════
# EXTENSIONS — EXIF metadata, time converter, case notes
# ══════════════════════════════════════════════════════
_EXIF_TAGS = {0x010E: "Leírás", 0x010F: "Gyártó", 0x0110: "Típus", 0x0112: "Tájolás", 0x0131: "Szoftver",
              0x0132: "Módosítva", 0x013B: "Szerző", 0x8298: "Szerzői jog", 0x9003: "Készült",
              0x9004: "Digitalizálva", 0x9010: "Időzóna", 0x9011: "Időzóna (készítés)",
              0x829A: "Expozíció", 0x829D: "Rekesz", 0x8827: "ISO", 0x920A: "Gyújtótávolság",
              0xA002: "Szélesség (px)", 0xA003: "Magasság (px)", 0xA420: "Kép azonosító",
              0xA430: "Tulajdonos", 0xA431: "Váz sorozatszám", 0xA433: "Objektív gyártó", 0xA434: "Objektív"}
_EXIF_ORDER = list(_EXIF_TAGS)
_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def _tiff_ifd(t: bytes, off: int, le: bool):
    """Read one IFD -> {tag: value}. Raises (IndexError, ValueError, struct.error) on malformed data."""
    import struct
    e = "<" if le else ">"
    n = struct.unpack_from(e + "H", t, off)[0]
    if n > 512: raise ValueError("too many entries")
    out = {}
    for i in range(n):
        tag, typ, cnt, raw = struct.unpack_from(e + "HHI4s", t, off + 2 + i * 12)
        size = _TYPE_SIZE.get(typ)
        if not size or cnt > 1 << 16: continue
        if size * cnt <= 4:
            data = raw[:size * cnt]
        else:
            p = struct.unpack(e + "I", raw)[0]
            if p + size * cnt > len(t): continue
            data = t[p:p + size * cnt]
        if typ == 2:
            v = data.split(b"\0", 1)[0].decode("utf-8", "replace").strip(_WS)
        elif typ in (1, 7):
            v = data
        elif typ in (3, 4, 9):
            f = {3: "H", 4: "I", 9: "i"}[typ]
            v = list(struct.unpack(e + f * cnt, data))
        else:
            f = "I" if typ == 5 else "i"
            nums = struct.unpack(e + f * (2 * cnt), data)
            v = [(nums[k], nums[k + 1]) for k in range(0, len(nums), 2)]
        out[tag] = (typ, v)
    return out


def _rat(r) -> float:
    return r[0] / r[1] if r[1] else 0.0


# number formatting shared, rule for rule, with parseExif() in the web page (half-up rounding, %g)
def _half_up(x: float, k: int) -> float:
    import math
    return math.floor(x * 10 ** k + 0.5) / 10 ** k



_fixed = lambda x, k: (f"{_half_up(x, k):.{k}f}".rstrip("0").rstrip(".") if k else str(int(_half_up(x, 0))))
_WS = " \t\r\n\x0b\x0c"


def parse_exif(data: bytes) -> Optional[dict]:
    """EXIF from JPEG (APP1) or raw TIFF bytes: {'fields': [(name, value)], 'gps': (lat, lon) | None}.
    None when there is no EXIF block. Never raises on malformed input."""
    import struct
    t = None
    if data[:2] == b"\xff\xd8":
        i = 2
        while i + 4 <= len(data) and data[i] == 0xFF:
            marker, ln = data[i + 1], struct.unpack_from(">H", data, i + 2)[0]
            if marker == 0xE1 and data[i + 4:i + 10] == b"Exif\0\0":
                t = data[i + 10:i + 2 + ln]; break
            if marker in (0xDA, 0xD9) or ln < 2: break
            i += 2 + ln
    elif data[:4] in (b"II*\0", b"MM\0*"):
        t = data
    if not t or t[:2] not in (b"II", b"MM"): return None
    le = t[:2] == b"II"
    try:
        ifd0 = _tiff_ifd(t, struct.unpack_from("<I" if le else ">I", t, 4)[0], le)
    except (IndexError, ValueError, struct.error):
        return None
    tags = dict(ifd0)
    gps_raw = {}
    for ptr, target in ((0x8769, tags), (0x8825, gps_raw)):
        if ptr in ifd0 and ifd0[ptr][0] == 4:
            try:
                target.update(_tiff_ifd(t, ifd0[ptr][1][0], le))
            except (IndexError, ValueError, struct.error):
                pass
    fields: List[Tuple[str, str]] = []
    for tag in _EXIF_ORDER:
        if tag not in tags: continue
        typ, v = tags[tag]
        if typ == 2:
            s = v
        elif typ in (5, 10) and v:
            x = _rat(v[0])
            s = (f"1/{_fixed(1 / x, 0)} s" if 0 < x < 1 else f"{x:g} s") if tag == 0x829A else \
                f"f/{_half_up(x, 1):.1f}" if tag == 0x829D else f"{x:g} mm" if tag == 0x920A else f"{x:g}"
        elif typ in (3, 4, 9) and v:
            s = str(v[0])
        else:
            continue
        if s: fields.append((_EXIF_TAGS[tag], s))
    gps = None
    try:
        if gps_raw.get(2, (0,))[0] == 5 and gps_raw.get(4, (0,))[0] == 5:
            dms = lambda v: _rat(v[0]) + _rat(v[1]) / 60 + _rat(v[2]) / 3600
            lat, lon = dms(gps_raw[2][1]), dms(gps_raw[4][1])
            ref = lambda k, d: gps_raw[k][1].upper() if gps_raw.get(k, (0,))[0] == 2 else d
            if ref(1, "N").startswith("S"): lat = -lat
            if ref(3, "E").startswith("W"): lon = -lon
            if -90 <= lat <= 90 and -180 <= lon <= 180 and (lat or lon):
                gps = (_half_up(lat, 6), _half_up(lon, 6))
                fields.append(("GPS", f"{_fixed(lat, 6)}, {_fixed(lon, 6)}"))
                if gps_raw.get(6, (0,))[0] == 5 and gps_raw[6][1]:
                    below = gps_raw.get(5, (0,))[0] in (1, 7) and gps_raw[5][1][:1] == b"\1"
                    alt = _rat(gps_raw[6][1][0]) * (-1 if below else 1)
                    fields.append(("Magasság", f"{alt:g} m"))
    except (IndexError, TypeError, ZeroDivisionError):
        gps = None
    return {"fields": fields, "gps": gps}


def gps_links(lat: float, lon: float) -> List[Tuple[str, str]]:
    return [("Google Maps", f"https://www.google.com/maps?q={lat},{lon}"),
            ("OpenStreetMap", f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}"),
            ("Google Street View", f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat},{lon}")]


def action_exif(path: Optional[str] = None):
    header()
    print(f"{C.BOLD}  EXIF-OLVASÓ{C.RESET} {C.GRAY}— kamera, dátum, GPS egy JPEG/TIFF fájlból{C.RESET}\n")
    while path is None:
        v = prompt("Kép elérési útja (0 = vissza):").strip('"\'')
        if v in ("0", ""): return
        if os.path.isfile(v): path = v
        else: warn("Nincs ilyen fájl.")
    try:
        with open(path, "rb") as f:
            data = f.read(64 * 1024 * 1024)
    except OSError as e:
        err(str(e)); pause(); return
    ex = parse_exif(data)
    if not ex or not ex["fields"]:
        warn("Nincs EXIF-metaadat a fájlban (vagy nem JPEG/TIFF; a közösségi oldalak általában törlik)."); pause(); return
    for k, v in ex["fields"]:
        print(f"  {C.GRAY}{k + ':':<20}{C.RESET} {C.BOLD}{v}{C.RESET}")
    print()
    if ex["gps"]:
        links = gps_links(*ex["gps"])
        print_links(links); print()
        if not CLI_MODE: pick_links(links)
    else:
        info("Nincs GPS-koordináta a képen."); pause()


def _last_sunday(year: int, month: int) -> int:
    import calendar
    last = calendar.monthrange(year, month)[1]
    return last - (calendar.weekday(year, month, last) + 1) % 7


def _nth_sunday(year: int, month: int, n: int) -> int:
    import calendar
    first = (6 - calendar.weekday(year, month, 1)) % 7 + 1
    return first + 7 * (n - 1)


def _zone_offset(zone: str, utc) -> Tuple[int, str]:
    """Hours offset and abbreviation by the EU (since 1996) / US (since 1987) daylight-saving rules,
    so no tz database is needed (Windows Python ships none)."""
    import datetime
    y = utc.year
    if zone == "eu":
        start = datetime.datetime(y, 3, _last_sunday(y, 3), 1, tzinfo=datetime.timezone.utc)
        end = datetime.datetime(y, 10, _last_sunday(y, 10), 1, tzinfo=datetime.timezone.utc)
        return (2, "CEST") if start <= utc < end else (1, "CET")
    if zone == "us":   # New York: 2:00 local on the 2nd Sunday of March .. 2:00 local on the 1st Sunday of Nov
        if y >= 2007:
            start = datetime.datetime(y, 3, _nth_sunday(y, 3, 2), 7, tzinfo=datetime.timezone.utc)
            end = datetime.datetime(y, 11, _nth_sunday(y, 11, 1), 6, tzinfo=datetime.timezone.utc)
        else:      # 1987-2006: 1st Sunday of April .. last Sunday of October
            start = datetime.datetime(y, 4, _nth_sunday(y, 4, 1), 7, tzinfo=datetime.timezone.utc)
            end = datetime.datetime(y, 10, _last_sunday(y, 10), 6, tzinfo=datetime.timezone.utc)
        return (-4, "EDT") if start <= utc < end else (-5, "EST")
    return 0, "UTC"


def _ago(seconds: float) -> str:
    s = abs(seconds)
    for unit, n in (("éve", 365.25 * 86400), ("napja", 86400), ("órája", 3600), ("perce", 60)):
        if s >= n:
            v = int(s // n)
            return f"{v} {unit}" if seconds >= 0 else f"{v} {unit.replace('éve', 'év').replace('napja', 'nap').replace('órája', 'óra').replace('perce', 'perc')} múlva"
    return "most"


_DAYS_HU = ("hétfő", "kedd", "szerda", "csütörtök", "péntek", "szombat", "vasárnap")


def parse_time(text: str, now=None) -> Optional[dict]:
    """Unix s/ms/µs, Windows FILETIME, WebKit/Chrome time, ISO 8601, 'YYYY-MM-DD HH:MM[:SS]', EXIF
    'YYYY:MM:DD HH:MM:SS' or 'most'/'now' -> the moment in many formats. Naive local times are Budapest time."""
    import datetime
    import email.utils
    utc = datetime.timezone.utc
    now = now or datetime.datetime.now(utc)
    s = (text or "").strip()
    if not s or len(s) > 64: return None
    source = None
    epoch1601 = datetime.datetime(1601, 1, 1, tzinfo=utc)
    lo, hi = datetime.datetime(1970, 1, 1, tzinfo=utc), datetime.datetime(2200, 1, 1, tzinfo=utc)
    try:
        if s.lower() in ("most", "now"):
            dt, source = now, "most"
        elif re.fullmatch(r"-?\d{1,19}(\.\d+)?", s):
            n = float(s) if "." in s else int(s)
            digits = len(s.lstrip("-").split(".")[0])
            if digits <= 11: dt, source = datetime.datetime.fromtimestamp(n, utc), "Unix-idő (másodperc)"
            elif digits <= 14: dt, source = datetime.datetime.fromtimestamp(n / 1000, utc), "Unix-idő (ezredmásodperc)"
            elif digits <= 16:
                cand = datetime.datetime.fromtimestamp(n / 1e6, utc)
                if lo <= cand < hi: dt, source = cand, "Unix-idő (mikroszekundum)"
                else: dt, source = epoch1601 + datetime.timedelta(microseconds=n), "WebKit / Chrome idő (µs 1601 óta)"
            elif digits == 17:
                dt, source = epoch1601 + datetime.timedelta(microseconds=n), "WebKit / Chrome idő (µs 1601 óta)"
            else:
                dt, source = epoch1601 + datetime.timedelta(microseconds=n / 10), "Windows FILETIME (100 ns 1601 óta)"
        else:
            m = re.fullmatch(r"(\d{4})[-:.](\d{2})[-:.](\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,6}))?)?)?"
                             r"\s*(Z|UTC|[+-]\d{2}:?\d{2})?", s, re.I)
            if m:
                y, mo, d, hh, mi, ss, frac, tz = m.groups()
                naive = datetime.datetime(int(y), int(mo), int(d), int(hh or 0), int(mi or 0), int(ss or 0),
                                          int((frac or "0").ljust(6, "0")))
                if tz:
                    if tz.upper() in ("Z", "UTC"): off = 0
                    else:
                        t2 = tz.replace(":", "")
                        off = (int(t2[1:3]) * 60 + int(t2[3:5])) * (1 if t2[0] == "+" else -1)
                    dt = (naive - datetime.timedelta(minutes=off)).replace(tzinfo=utc)
                    source = "dátum időzónával"
                else:   # Budapest local time: try both offsets, keep the consistent one
                    dt = (naive - datetime.timedelta(hours=1)).replace(tzinfo=utc)
                    if _zone_offset("eu", (naive - datetime.timedelta(hours=2)).replace(tzinfo=utc))[0] == 2:
                        dt = (naive - datetime.timedelta(hours=2)).replace(tzinfo=utc)
                    source = "dátum (budapesti idő)"
            else:
                p = email.utils.parsedate_tz(s)
                if not p or p[9] is None: return None
                dt = datetime.datetime.fromtimestamp(email.utils.mktime_tz(p), utc)
                source = "RFC 2822 (e-mail fejléc)"
    except (ValueError, OverflowError, OSError):
        return None
    if not datetime.datetime(1601, 1, 1, tzinfo=utc) <= dt < datetime.datetime(9999, 1, 1, tzinfo=utc): return None
    rows = [("Felismerve", source), ("UTC", dt.strftime("%Y-%m-%d %H:%M:%S") + " UTC")]
    for zone, label in (("eu", "Budapest"), ("us", "New York")):
        h, abbr = _zone_offset(zone, dt)
        rows.append((label, (dt + datetime.timedelta(hours=h)).strftime("%Y-%m-%d %H:%M:%S") + f" {abbr} (UTC{h:+d})"))
    secs = (dt - lo).total_seconds()
    ft = int((dt - epoch1601).total_seconds() * 10 ** 7)
    iso = dt.isocalendar()
    rows += [("ISO 8601", dt.isoformat().replace("+00:00", "Z")),
             ("RFC 2822", email.utils.format_datetime(dt)),
             ("Unix (s)", str(int(secs // 1))), ("Unix (ms)", str(int(secs * 1000 // 1))),
             ("Windows FILETIME", str(ft)), ("WebKit / Chrome", str(ft // 10)),
             ("Nap", f"{_DAYS_HU[dt.weekday()]}, {iso[1]}. hét, az év {dt.timetuple().tm_yday}. napja"),
             ("Relatív", _ago((now - dt).total_seconds()))]
    return {"input": s, "utc": dt, "rows": rows}


def action_time(text: Optional[str] = None):
    header()
    print(f"{C.BOLD}  IDŐBÉLYEG-ÁTVÁLTÓ{C.RESET} {C.GRAY}— Unix, FILETIME, WebKit, ISO, e-mail dátum, időzónák{C.RESET}\n")
    while text is None:
        v = prompt("Időbélyeg vagy dátum (pl. 1700000000, 2024-03-31 02:30, most; 0 = vissza):")
        if v in ("0", ""): return
        if parse_time(v): text = v
        else: warn("Nem ismerem fel ezt a formátumot.")
    for k, v in parse_time(text)["rows"]:
        print(f"  {C.GRAY}{k + ':':<18}{C.RESET} {C.BOLD}{v}{C.RESET}")
    print()
    pause()


def notes_path() -> str:
    return os.environ.get("OSINT_VAULT_NOTES") or os.path.join(os.path.expanduser("~"), "osint-naplo.md")


def add_note(text: str, path: Optional[str] = None) -> str:
    """Append a timestamped line to the Markdown case log; returns the line written."""
    import datetime
    text = " ".join((text or "").split())
    if not text: raise ValueError("Üres bejegyzés.")
    path = path or notes_path()
    line = f"- **{datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}** {text}"
    new = not os.path.exists(path) or os.path.getsize(path) == 0
    with open(path, "a", encoding="utf-8") as f:
        if new: f.write("# OSINT nyomozási napló\n\n")
        f.write(line + "\n")
    return line


def read_notes(path: Optional[str] = None) -> List[str]:
    path = path or notes_path()
    if not os.path.exists(path): return []
    with open(path, encoding="utf-8") as f:
        return [l.rstrip("\n") for l in f if l.startswith("- ")]


def action_notes(text: Optional[str] = None):
    header()
    print(f"{C.BOLD}  NYOMOZÁSI NAPLÓ{C.RESET} {C.GRAY}— {notes_path()}{C.RESET}\n")
    if text is not None:
        try:
            ok("Mentve: " + add_note(text))
        except (ValueError, OSError) as e:
            err(str(e))
        return
    while True:
        rows = read_notes()
        for l in rows[-15:]: print("  " + l)
        if not rows: print(f"  {C.GRAY}(még üres){C.RESET}")
        print()
        v = prompt("Új bejegyzés (0 = vissza):")
        if v in ("0", ""): return
        try:
            ok("Mentve: " + add_note(v))
        except OSError as e:
            err(str(e)); pause(); return


# ══════════════════════════════════════════════════════
# EXTENSIONS — website security check (verified findings only)
# ══════════════════════════════════════════════════════
_NOT_HTML = lambda b: not re.match(rb"\s*(<!doctype|<html|<head|<body|<meta|<title|<div|<p\b)", b[:200], re.I)
_SQL_DUMP = lambda b, c: _NOT_HTML(b) and bool(
    re.search(rb"(-- MySQL dump|-- PostgreSQL database dump|CREATE TABLE|INSERT INTO)", b[:20000]))
_ENV_FILE = lambda b, c: b"<" not in b[:2000] and len(re.findall(rb"(?m)^[A-Z][A-Z0-9_]{1,60}=", b[:20000])) >= 2
_PRIVATE_KEY = lambda b, c: re.match(rb"\s*-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----", b[:100]) is not None
_PHP_SECRETS = lambda b, c: b[:100].lstrip().startswith(b"<?php") and re.search(
    rb"(?i)(password|passwd|db_pass|\$pass)", b[:30000]) is not None
_PHP_LOG = lambda b, c: _NOT_HTML(b) and re.search(rb"PHP (Warning|Fatal error|Notice|Parse error|Deprecated):", b[:20000]) is not None
_PHPINFO = lambda b, c: b"<title>phpinfo()</title>" in b[:5000] and b"PHP Version" in b
_DIR_LISTING = lambda b, c: re.search(rb"<title>\s*Index of /", b[:2000], re.I) is not None
# (path, level, title, verifier(body, content_type) -> bool, fix). A finding needs HTTP 200, content matching the
# file's own format, AND a control request (the same name under a random folder) that does NOT match — so
# catch-all pages, "soft 404" responses and pages that echo the path never count.
WEBCHECK_PROBES = [
    ("/.git/HEAD", "magas", "A .git mappa nyilvános: a teljes forráskód letölthető",
     lambda b, c: re.fullmatch(rb"(ref: refs/[\w./-]+|[0-9a-f]{40})\s*", b[:200]) is not None,
     "Tiltsd le a rejtett mappák (/.git) elérését a webszerveren, vagy ne telepíts .git mappát."),
    ("/.env", "magas", "A .env fájl nyilvános (jelszavak, API-kulcsok)",
     lambda b, c: b"<" not in b[:2000] and len(re.findall(rb"(?m)^[A-Z][A-Z0-9_]{1,60}=", b[:20000])) >= 2,
     "Vedd ki a webgyökérből, és cseréld le az összes benne lévő titkot."),
    ("/.htpasswd", "magas", "A .htpasswd nyilvános (jelszó-hash-ek)",
     lambda b, c: re.match(rb"[^:\s<]{1,64}:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[56]\$)", b[:300]) is not None,
     "Tiltsd le a .ht* fájlok kiszolgálását."),
    ("/backup.sql", "magas", "Adatbázis-mentés nyilvános (backup.sql)", _SQL_DUMP, "Töröld a webgyökérből."),
    ("/dump.sql", "magas", "Adatbázis-mentés nyilvános (dump.sql)", _SQL_DUMP, "Töröld a webgyökérből."),
    ("/db.sql", "magas", "Adatbázis-mentés nyilvános (db.sql)", _SQL_DUMP, "Töröld a webgyökérből."),
    ("/wp-config.php.bak", "magas", "WordPress-konfiguráció mentése nyilvános (adatbázis-jelszó)",
     lambda b, c: b[:100].lstrip().startswith(b"<?php") and b"define(" in b and b"DB_PASSWORD" in b[:20000], "Töröld a .bak fájlt, és cseréld le az adatbázis-jelszót."),
    ("/phpinfo.php", "közepes", "phpinfo() oldal nyilvános (teljes szerverkonfiguráció)",
     lambda b, c: b"<title>phpinfo()</title>" in b[:5000] and b"PHP Version" in b, "Töröld a fájlt."),
    ("/server-status", "közepes", "Az Apache server-status oldal nyilvános (látogatók IP-címei, kérések)",
     lambda b, c: b"<title>Apache Status</title>" in b[:2000] and b"Apache Server Status for" in b, "Korlátozd helyi elérésre (Require local)."),
    ("/.DS_Store", "alacsony", "A .DS_Store fájl nyilvános (a mappa fájlneveit elárulja)",
     lambda b, c: b[:8] == b"\x00\x00\x00\x01Bud1", "Töröld, és tiltsd le a rejtett fájlok kiszolgálását."),
    # ── source control, secrets, keys ──
    ("/.git/config", "magas", "A .git/config nyilvános (a tároló címe, néha hozzáférési tokennel)",
     lambda b, c: _NOT_HTML(b) and re.match(rb"\s*\[core\]", b[:200]) is not None, "Tiltsd le a /.git elérését."),
    ("/.svn/wc.db", "magas", "A .svn mappa nyilvános: a forráskód letölthető",
     lambda b, c: b[:16] == b"SQLite format 3\x00", "Tiltsd le a /.svn elérését."),
    ("/.env.local", "magas", "A .env.local fájl nyilvános (jelszavak, API-kulcsok)", _ENV_FILE, "Vedd ki a webgyökérből, cseréld le a titkokat."),
    ("/.env.production", "magas", "A .env.production fájl nyilvános (éles jelszavak)", _ENV_FILE, "Vedd ki a webgyökérből, cseréld le a titkokat."),
    ("/.env.backup", "magas", "A .env.backup fájl nyilvános (jelszavak)", _ENV_FILE, "Töröld, és cseréld le a titkokat."),
    ("/.aws/credentials", "magas", "AWS-hozzáférési kulcs nyilvános",
     lambda b, c: _NOT_HTML(b) and re.search(rb"(?im)^\s*aws_access_key_id\s*=", b[:5000]) is not None,
     "Azonnal tiltsd le a kulcsot az AWS-konzolban, és vedd ki a webgyökérből."),
    ("/.ssh/id_rsa", "magas", "Privát SSH-kulcs nyilvános", _PRIVATE_KEY, "Azonnal cseréld le a kulcsot mindenhol, és töröld a webgyökérből."),
    ("/id_rsa", "magas", "Privát SSH-kulcs nyilvános", _PRIVATE_KEY, "Azonnal cseréld le a kulcsot mindenhol, és töröld."),
    ("/.npmrc", "magas", "Az .npmrc nyilvános (npm hozzáférési token)",
     lambda b, c: _NOT_HTML(b) and b"_authToken=" in b[:5000], "Vond vissza a tokent az npm-en, és töröld a fájlt."),
    ("/.vscode/sftp.json", "magas", "A szerkesztő SFTP-beállítása nyilvános (szerver, felhasználó, jelszó)",
     lambda b, c: b.lstrip()[:1] == b"{" and b'"host"' in b[:5000] and (b'"password"' in b[:5000] or b'"privateKeyPath"' in b[:5000]),
     "Töröld a webgyökérből, és cseréld le a jelszót."),
    # ── config backups ──
    ("/config.php.bak", "magas", "Konfiguráció-mentés nyilvános (config.php.bak)", _PHP_SECRETS, "Töröld, és cseréld le a benne lévő jelszavakat."),
    ("/configuration.php.bak", "magas", "Joomla-konfiguráció mentése nyilvános", _PHP_SECRETS, "Töröld, és cseréld le a jelszavakat."),
    ("/settings.php.bak", "magas", "Drupal-beállítások mentése nyilvános", _PHP_SECRETS, "Töröld, és cseréld le a jelszavakat."),
    ("/wp-config.php.old", "magas", "WordPress-konfiguráció mentése nyilvános (wp-config.php.old)", _PHP_SECRETS,
     "Töröld, és cseréld le az adatbázis-jelszót."),
    ("/web.config", "közepes", "Az IIS web.config nyilvános (beállítások, kapcsolati adatok)",
     lambda b, c: re.match(rb"\s*(<\?xml[^>]{0,100}>\s*)?<configuration", b[:300]) is not None and b"<system." in b[:20000],
     "Tiltsd le a web.config kiszolgálását."),
    ("/docker-compose.yml", "közepes", "A docker-compose.yml nyilvános (infrastruktúra, néha jelszavak)",
     lambda b, c: _NOT_HTML(b) and re.search(rb"(?m)^services:\s*$", b[:20000]) is not None, "Vedd ki a webgyökérből."),
    # ── archives ──
    ("/backup.zip", "magas", "Teljes mentés letölthető (backup.zip)", lambda b, c: b[:4] == b"PK\x03\x04", "Töröld a webgyökérből."),
    ("/site.zip", "magas", "Teljes mentés letölthető (site.zip)", lambda b, c: b[:4] == b"PK\x03\x04", "Töröld a webgyökérből."),
    ("/backup.tar.gz", "magas", "Teljes mentés letölthető (backup.tar.gz)", lambda b, c: b[:3] == b"\x1f\x8b\x08", "Töröld a webgyökérből."),
    ("/database.sql", "magas", "Adatbázis-mentés nyilvános (database.sql)", _SQL_DUMP, "Töröld a webgyökérből."),
    # ── logs, debug, admin ──
    ("/storage/logs/laravel.log", "magas", "A Laravel naplója nyilvános (hibák, gyakran titkok)",
     lambda b, c: re.match(rb"\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \w+\.(ERROR|INFO|DEBUG|WARNING)", b[:200]) is not None,
     "Tiltsd le a /storage elérését (a webgyökér a /public legyen)."),
    ("/error_log", "közepes", "PHP-hibanapló nyilvános (fájlútvonalak, belső hibák)", _PHP_LOG, "Töröld, és ne a webgyökérbe naplózz."),
    ("/php_errors.log", "közepes", "PHP-hibanapló nyilvános", _PHP_LOG, "Töröld, és ne a webgyökérbe naplózz."),
    ("/info.php", "közepes", "phpinfo() oldal nyilvános (info.php)", _PHPINFO, "Töröld a fájlt."),
    ("/test.php", "közepes", "phpinfo() oldal nyilvános (test.php)", _PHPINFO, "Töröld a fájlt."),
    ("/server-info", "közepes", "Az Apache server-info oldal nyilvános (teljes konfiguráció)",
     lambda b, c: b"Apache Server Information" in b[:5000], "Korlátozd helyi elérésre (Require local)."),
    ("/actuator/env", "magas", "A Spring Boot /actuator/env nyilvános (környezeti változók, titkok)",
     lambda b, c: b.lstrip()[:1] == b"{" and b'"propertySources"' in b[:50000], "Kapcsold ki vagy védd jelszóval az actuator végpontokat."),
    ("/elmah.axd", "közepes", "Az ELMAH hibanapló nyilvános (kérések, sütik)",
     lambda b, c: b"Error Log for" in b[:5000] and b"ELMAH" in b[:20000], "Korlátozd helyi elérésre (allowRemoteAccess=0)."),
    ("/_profiler/", "közepes", "A Symfony profiler nyilvános (kérések, beállítások)",
     lambda b, c: b"Symfony Profiler" in b[:5000], "Éles környezetben kapcsold ki (APP_ENV=prod)."),
    ("/phpmyadmin/", "közepes", "A phpMyAdmin belépőoldala az internetről elérhető",
     lambda b, c: re.search(rb"<title>[^<]{0,40}phpMyAdmin", b[:5000], re.I) is not None,
     "Tedd IP-szűrés vagy VPN mögé, vagy töröld."),
    ("/adminer.php", "közepes", "Az Adminer adatbázis-kezelő az internetről elérhető",
     lambda b, c: b"Adminer" in b[:5000] and b"<form" in b[:20000] and b"auth[" in b[:20000],
     "Töröld, vagy tedd IP-szűrés mögé."),
    # ── information leaks ──
    ("/wp-json/wp/v2/users", "alacsony", "A WordPress kiadja a felhasználóneveket (REST API)",
     lambda b, c: b.lstrip()[:1] == b"[" and b'"slug":' in b[:20000], "Korlátozd a /wp-json/wp/v2/users végpontot (biztonsági bővítmény)."),
    ("/xmlrpc.php", "alacsony", "A WordPress xmlrpc.php elérhető (jelszó-próbálgatásra használják)",
     lambda b, c: b"XML-RPC server accepts POST requests only" in b[:500], "Tiltsd le, ha nem használod."),
    ("/uploads/", "közepes", "Könyvtárlistázás: /uploads/", _DIR_LISTING, "Kapcsold ki a könyvtárlistázást (autoindex off / Options -Indexes)."),
    ("/backup/", "közepes", "Könyvtárlistázás: /backup/", _DIR_LISTING, "Kapcsold ki a könyvtárlistázást, és ne tárolj mentést a webgyökérben."),
    ("/files/", "közepes", "Könyvtárlistázás: /files/", _DIR_LISTING, "Kapcsold ki a könyvtárlistázást."),
    ("/crossdomain.xml", "alacsony", "A crossdomain.xml bármely oldalnak engedélyt ad (Flash/PDF-kliensek)",
     lambda b, c: b"<cross-domain-policy" in b[:2000] and re.search(rb'allow-access-from\s+domain="\*"', b[:5000]) is not None,
     "Szűkítsd a saját domainjeidre, vagy töröld."),
]
_WC_ORIGIN = "https://osint-vault-check.invalid"
_WC_LEVELS = {"magas": 30, "közepes": 12, "alacsony": 4}


_LOADED_LINK_RELS = {"stylesheet", "icon", "shortcut", "apple-touch-icon", "preload", "modulepreload", "manifest", "prefetch"}


def _page_scan(html_text: str, page_host: str = "") -> dict:
    """One pass over the page with the stdlib HTML parser (linear time; a regex could be made to backtrack for
    minutes by a hostile page). Only resources the browser really loads count: <link rel=canonical> does not.
    -> {"mixed": (tag, url) | None, "no_sri": [external script URLs without integrity],
        "password": bool, "http_form": action | None}"""
    from html.parser import HTMLParser
    out = {"mixed": None, "no_sri": [], "password": False, "http_form": None}

    class P(HTMLParser):
        def handle_starttag(self, tag, attrs):
            a = {k: (v or "").strip() for k, v in attrs}
            if tag == "link":
                rels = set(a.get("rel", "").lower().split())
                url = a.get("href", "") if rels & _LOADED_LINK_RELS else ""
            elif tag in ("script", "iframe", "img", "audio", "video", "source", "embed"):
                url = a.get("src", "")
            else:
                url = ""
            if url.lower().startswith("http://") and not out["mixed"]:
                out["mixed"] = (tag, url)
            if tag == "script" and url.lower().startswith(("http://", "https://", "//")) and "integrity" not in a:
                host = urllib.parse.urlsplit(url if not url.startswith("//") else "https:" + url).hostname or ""
                if host and page_host and host != page_host and not host.endswith("." + page_host) \
                        and len(out["no_sri"]) < 5 and url not in out["no_sri"]:
                    out["no_sri"].append(url[:200])
            if tag == "input" and a.get("type", "").lower() == "password":
                out["password"] = True
            if tag == "form" and a.get("action", "").lower().startswith("http://") and not out["http_form"]:
                out["http_form"] = a["action"][:200]
    try:
        P(convert_charrefs=True).feed(html_text)
    except Exception:
        pass
    return out


def _mixed_content(html_text: str) -> Optional[Tuple[str, str]]:
    """First resource the page really loads over http:// (see _page_scan)."""
    return _page_scan(html_text)["mixed"]


def _wc_check_host(host: str) -> Tuple[List[str], Optional[str]]:
    """Resolve once -> (addresses to connect to, None) or ([], reason). Every resolved address must be public."""
    import ipaddress
    import socket
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return [], f"A domain nem oldható fel: {host}"
    ips: List[str] = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            return [], f"Nem publikus cím ({ip}): biztonsági okból ezt nem ellenőrzöm."
        if str(ip) not in ips:
            ips.append(str(ip))
    return (ips, None) if ips else ([], f"A domain nem oldható fel: {host}")


def _wc_public_ip(host: str, allow_private: bool) -> Optional[str]:
    """None if the host may be contacted, else the reason."""
    return None if allow_private else _wc_check_host(host)[1]


def _wc_tls(verify: bool = True):
    import ssl
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _pinned_socket(host: str, port: int, timeout):
    """Connect only to addresses that passed the check (no second DNS lookup -> no DNS rebinding).
    Tries each in turn, like the OS would: an IPv6 answer on an IPv4-only network must not end the check."""
    import socket
    ips, why = _wc_check_host(host)
    if why: raise OSError(why)
    errs: List[str] = []
    for ip in ips:
        try:
            return socket.create_connection((ip, port), timeout)
        except OSError as e:
            errs.append(f"{ip}: {e.strerror or e}")
    if len(errs) == 1: raise OSError(errs[0])
    raise OSError("egyik cím sem válaszolt (" + "; ".join(errs[:4]) + ")")


class _PinnedHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = _pinned_socket(self.host, self.port, self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def connect(self):
        self.sock = self._context.wrap_socket(_pinned_socket(self.host, self.port, self.timeout),
                                              server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTP, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPS, req, context=self._context)


def _wc_fetch(url: str, allow_private: bool, timeout: float, verify: bool = True, origin: bool = False,
              limit: int = 200000):
    """One GET without following redirects -> (status, headers, body, error). Never raises."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return None, None, b"", "Érvénytelen cím."
    why = _wc_public_ip(host, allow_private)
    if why: return None, None, b"", why
    ctx = _wc_tls(verify)
    local = host in ("localhost",) or re.fullmatch(r"127\.\d+\.\d+\.\d+|::1", host)
    proxied = not local and bool(urllib.request.getproxies().get(parts.scheme)) and not urllib.request.proxy_bypass(host)
    if allow_private or proxied:    # through an HTTP proxy the address cannot be pinned; the check above still ran
        handlers = [urllib.request.HTTPSHandler(context=ctx), urllib.request.ProxyHandler(None if proxied else {})]
    else:
        handlers = [_PinnedHTTPHandler(), _PinnedHTTPSHandler(context=ctx), urllib.request.ProxyHandler({})]
    opener = urllib.request.build_opener(_NoRedirect, *handlers)
    hdrs = {"User-Agent": f"OSINT-Vault-webcheck/{VERSION}", "Accept": "text/html,*/*;q=0.8"}
    if origin: hdrs["Origin"] = _WC_ORIGIN
    try:
        r = opener.open(urllib.request.Request(url, headers=hdrs), timeout=timeout)
        return r.status, r.headers, r.read(limit), None
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit)
        except Exception:
            body = b""
        return e.code, e.headers, body, None
    except urllib.error.URLError as e:
        return None, None, b"", str(e.reason)
    except Exception as e:   # timeouts, resets, bad status lines …
        return None, None, b"", f"{type(e).__name__}: {e}"


def _wc_follow(url: str, allow_private: bool, timeout: float, verify: bool = True):
    """Follow up to 6 redirects, checking every hop -> (chain, (status, headers, body), final_url, error)."""
    chain = []
    for _ in range(7):
        st, h, body, e = _wc_fetch(url, allow_private, timeout, verify, origin=True)
        if e: return chain, None, url, e
        chain.append((st, url))
        loc = h.get("Location") if st in (301, 302, 303, 307, 308) else None
        if not loc: return chain, (st, h, body), url, None
        try:
            nxt = urllib.parse.urljoin(url, loc)
            scheme = urllib.parse.urlsplit(nxt).scheme
        except ValueError:
            return chain, None, url, f"Érvénytelen átirányítás: {loc[:200]}"
        if scheme not in ("http", "https"):
            return chain, (st, h, body), url, None
        url = nxt
    return chain, None, url, "Túl sok átirányítás."


def _wc_cert(host: str, port: int, timeout: float, allow_private: bool = False):
    """Direct TLS handshake -> ('ok', days_left, not_after, version) | ('invalid', message) | ('unknown', why)."""
    import socket
    import ssl
    import datetime
    try:
        raw = socket.create_connection((host, port), timeout=timeout) if allow_private else \
            _pinned_socket(host, port, timeout)
        with raw as sock:
            with _wc_tls().wrap_socket(sock, server_hostname=host) as s:
                cert, ver = s.getpeercert(), s.version()
    except ssl.SSLCertVerificationError as e:
        return ("invalid", e.verify_message or str(e))
    except (OSError, ssl.SSLError) as e:
        return ("unknown", str(e) or type(e).__name__)
    end = datetime.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), datetime.timezone.utc)
    days = (end - datetime.datetime.now(datetime.timezone.utc)).days
    return ("ok", days, end.strftime("%Y-%m-%d"), ver)


def web_check(raw: str, allow_private: bool = False, timeout: float = 8.0) -> dict:
    """Check a website with a few ordinary GET requests. Every finding carries the server's own answer as
    evidence; what could not be checked is listed separately instead of being guessed."""
    import concurrent.futures
    u = refang((raw or "").strip())
    if not u or re.search(r"\s", u) or len(u) > 2000: return {"error": "Érvénytelen cím."}
    explicit = re.match(r"(?i)https?://", u) is not None
    if not explicit: u = "https://" + u
    try:
        p = urllib.parse.urlsplit(u)
        port = p.port
    except ValueError:
        return {"error": "Érvénytelen cím vagy port."}
    host = (p.hostname or "").rstrip(".")
    if not host or ("." not in host and host != "localhost" and ":" not in host):
        return {"error": "Érvénytelen cím."}
    findings, passed, unknown = [], [], []
    add = lambda level, title, evidence, fix, url: findings.append(
        {"level": level, "title": title, "evidence": evidence, "fix": fix, "url": url})

    chain, resp, final, e = _wc_follow(u, allow_private, timeout)
    cert_bad = None
    if e and u.startswith("https://") and re.search(r"CERTIFICATE_VERIFY_FAILED|certificate verify failed", e):
        cert_bad = e
        chain, resp, final, e = _wc_follow(u, allow_private, timeout, verify=False)
    if e and not explicit:
        plain = "http://" + u[len("https://"):]
        chain2, resp2, final2, e2 = _wc_follow(plain, allow_private, timeout)
        if not e2:
            add("magas", "Nincs működő HTTPS", f"GET {u} → {e}", "Telepíts érvényes tanúsítványt "
                "(pl. ingyenes Let's Encrypt), és irányítsd át a HTTP-t HTTPS-re.", plain)
            chain, resp, final, e = chain2, resp2, final2, None
    if e or resp is None:
        return {"error": f"Nem érhető el: {e}"}
    status, headers, body = resp
    fp = urllib.parse.urlsplit(final)
    origin = f"{fp.scheme}://{fp.netloc}"
    is_https = fp.scheme == "https"
    ctype = (headers.get("Content-Type") or "").lower()
    html = "html" in ctype or body[:400].lstrip().lower().startswith((b"<!doctype html", b"<html"))
    hv = lambda name: headers.get(name)

    # ── transport ──
    if cert_bad:
        add("magas", "Érvénytelen TLS-tanúsítvány", cert_bad, "Cserélj érvényes, a domainre kiállított tanúsítványra.", u)
    if is_https and not cert_bad:
        c = _wc_cert(fp.hostname, fp.port or 443, timeout, allow_private)
        if c[0] == "invalid":
            add("magas", "Érvénytelen TLS-tanúsítvány", c[1], "Cserélj érvényes, a domainre kiállított tanúsítványra.", final)
        elif c[0] == "ok":
            if c[1] <= 14:
                add("közepes", f"A tanúsítvány {c[1]} nap múlva lejár", f"notAfter: {c[2]}",
                    "Újítsd meg (vagy kapcsold be az automatikus megújítást).", final)
            else:
                passed.append(f"Érvényes TLS-tanúsítvány ({c[3]}), lejár: {c[2]} ({c[1]} nap)")
        else:
            unknown.append(f"Tanúsítvány lejárata: közvetlen TLS-kapcsolat nem sikerült ({c[1]})")
    if is_https and (fp.port in (None, 443)):
        st, h, _, e2 = _wc_fetch(f"http://{fp.hostname}/", allow_private, timeout)
        if e2:
            unknown.append(f"HTTP → HTTPS átirányítás: a 80-as port nem válaszolt ({e2})")
        elif st in (301, 302, 307, 308) and (h.get("Location") or "").lower().startswith("https://"):
            passed.append(f"A HTTP átirányít HTTPS-re ({st})")
        elif st and st < 400:
            add("közepes", "HTTP-n titkosítatlanul is kiszolgál, nem irányít át HTTPS-re",
                f"GET http://{fp.hostname}/ → {st}" + (f", Location: {h.get('Location')}" if h.get("Location") else ""),
                "Állíts be 301-es átirányítást minden HTTP-kérésre HTTPS-re.", f"http://{fp.hostname}/")
        else:
            passed.append(f"A titkosítatlan HTTP nem szolgál ki tartalmat ({st})")
    elif not is_https and not findings:
        add("magas", "Az oldal titkosítatlan HTTP-n fut", f"Végső cím: {final}", "Állíts be HTTPS-t.", final)

    # ── headers ──
    if is_https:
        hsts = hv("Strict-Transport-Security")
        if not hsts:
            add("közepes", "Hiányzik a HSTS fejléc", "Strict-Transport-Security: (nincs)",
                "Strict-Transport-Security: max-age=31536000; includeSubDomains", final)
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if not m or int(m.group(1)) < 15552000:
                add("alacsony", "Túl rövid HSTS-idő", f"Strict-Transport-Security: {hsts}", "max-age legyen legalább 15552000 (180 nap).", final)
            else:
                passed.append("HSTS bekapcsolva")
    csp = hv("Content-Security-Policy") or ""
    if html:
        if not csp:
            add("közepes", "Hiányzik a Content-Security-Policy", "Content-Security-Policy: (nincs)",
                "Adj meg CSP-t (legalább default-src 'self'), ez a fő védelem az XSS ellen.", final)
        else:
            passed.append("Van Content-Security-Policy")
        xfo = (hv("X-Frame-Options") or "").upper()
        if xfo in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp:
            passed.append("Clickjacking ellen védett (X-Frame-Options / frame-ancestors)")
        else:
            add("közepes", "Kattintáseltérítés (clickjacking) ellen nem védett",
                f"X-Frame-Options: {hv('X-Frame-Options') or '(nincs)'}; CSP frame-ancestors: (nincs)",
                "X-Frame-Options: DENY vagy CSP: frame-ancestors 'self'", final)
    if (hv("X-Content-Type-Options") or "").lower() != "nosniff":
        add("alacsony", "Hiányzik az X-Content-Type-Options: nosniff",
            f"X-Content-Type-Options: {hv('X-Content-Type-Options') or '(nincs)'}", "X-Content-Type-Options: nosniff", final)
    else:
        passed.append("X-Content-Type-Options: nosniff")
    if not hv("Referrer-Policy"):
        add("alacsony", "Hiányzik a Referrer-Policy", "Referrer-Policy: (nincs)", "Referrer-Policy: strict-origin-when-cross-origin", final)
    server, powered = hv("Server") or "", hv("X-Powered-By") or ""
    if re.search(r"\d", server):
        add("alacsony", "A szerver elárulja a pontos verzióját", f"Server: {server}",
            "Kapcsold ki a verziót (nginx: server_tokens off; Apache: ServerTokens Prod).", final)
    if powered:
        add("alacsony", "Az X-Powered-By elárulja a technológiát", f"X-Powered-By: {powered}", "Távolítsd el a fejlécet.", final)
    acao, acac = hv("Access-Control-Allow-Origin") or "", (hv("Access-Control-Allow-Credentials") or "").lower()
    if acao == _WC_ORIGIN and acac == "true":
        add("magas", "CORS: bármely idegen oldal bejelentkezett felhasználó nevében olvashatja a válaszokat",
            f"Origin: {_WC_ORIGIN} → Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: true",
            "Csak a megbízható originokat engedd (fix lista), ne tükrözd vissza a kérés Origin fejlécét.", final)
    elif acao == _WC_ORIGIN:
        add("alacsony", "CORS: a szerver bármely Origin-t visszatükröz",
            f"Origin: {_WC_ORIGIN} → Access-Control-Allow-Origin: {acao}", "Használj fix engedélyezési listát.", final)
    for ck in headers.get_all("Set-Cookie") or []:
        name = ck.split("=", 1)[0].strip()
        low = [a.strip().lower() for a in ck.split(";")[1:]]
        miss = [f for f, ok_ in (("Secure", "secure" in low or not is_https), ("HttpOnly", "httponly" in low),
                                 ("SameSite", any(a.startswith("samesite") for a in low))) if not ok_]
        if miss:
            add("közepes" if "Secure" in miss or "HttpOnly" in miss else "alacsony",
                f"A(z) „{name}” süti védőjelzők nélkül: {', '.join(miss)}", f"Set-Cookie: {ck[:200]}",
                "Állítsd be: Secure; HttpOnly; SameSite=Lax", final)

    # ── page content ──
    text = body.decode("utf-8", "replace")
    if re.search(r"<title>\s*Index of /", text, re.I):
        add("közepes", "Könyvtárlistázás be van kapcsolva", "<title>Index of /…</title>",
            "Kapcsold ki (nginx: autoindex off; Apache: Options -Indexes).", final)
    scan = _page_scan(text, (fp.hostname or "").lower()) if html else {"mixed": None, "no_sri": [], "password": False, "http_form": None}
    if is_https and scan["mixed"]:
        m = scan["mixed"]
        add("alacsony", "Vegyes tartalom: HTTPS-oldal titkosítatlan HTTP-erőforrást tölt be",
            f"<{m[0]} … {m[1][:150]}>", "Az összes erőforrást https://-sel töltsd be.", final)
    if not is_https and scan["password"]:
        add("magas", "Jelszómező titkosítatlan (HTTP) oldalon: a jelszó lehallgatható", '<input type="password"> — ' + final,
            "Csak HTTPS-en kérj jelszót.", final)
    if is_https and scan["http_form"]:
        add("közepes", "Űrlap titkosítatlan HTTP-címre küld adatot", f'<form action="{scan["http_form"]}">',
            "Az action https:// legyen.", final)
    if scan["no_sri"]:
        add("alacsony", f"Külső script integritás-ellenőrzés (SRI) nélkül ({len(scan['no_sri'])})",
            " | ".join(scan["no_sri"][:3]),
            "Adj integrity=\"sha384-…\" és crossorigin attribútumot a külső scriptekhez (ha a CDN feltörik, ez véd).", final)
    if csp and html:
        src = re.search(r"(?i)(?:^|;)\s*script-src\s+([^;]*)", csp) or re.search(r"(?i)(?:^|;)\s*default-src\s+([^;]*)", csp)
        val = src.group(1).lower() if src else ""
        if "'unsafe-inline'" in val and "'nonce-" not in val and "'sha" not in val and "'strict-dynamic'" not in val:
            add("alacsony", "A CSP engedi az inline scripteket ('unsafe-inline'): XSS ellen alig véd",
                f"Content-Security-Policy: {csp[:200]}", "Használj nonce-t vagy hash-t az 'unsafe-inline' helyett.", final)
    for level, title, ev, fix in outdated_software(headers, body):
        add(level, title, ev, fix, final)

    # ── e-mail spoofing protection (DNS, in the background while the files are probed) ──
    import ipaddress as _ip
    mail_host = (fp.hostname or "").lower()
    if mail_host.startswith("www."): mail_host = mail_host[4:]
    try:
        _ip.ip_address(mail_host); mail_host = ""
    except ValueError:
        pass
    mail_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    mail_job = mail_pool.submit(mail_security, mail_host) if "." in mail_host and not allow_private else None

    # ── exposed files (in parallel) ──
    import secrets
    control_dir = "/" + secrets.token_hex(6)

    def probe(item):
        path, level, title, verify, fix = item
        st, h, b, e3 = _wc_fetch(origin + path, allow_private, timeout, verify=not cert_bad, limit=65536)
        ct = (h.get("Content-Type") or "").lower() if h else ""
        if e3 or st != 200 or not verify(b, ct): return item, st, b, e3, False
        cst, ch, cb, ce = _wc_fetch(origin + control_dir + path, allow_private, timeout, verify=not cert_bad, limit=65536)
        if ce: return item, st, b, "kontrollkérés sikertelen: " + ce, False
        fake = cst == 200 and (cb == b or verify(cb, (ch.get("Content-Type") or "").lower() if ch else ""))
        return item, st, b, None, not fake
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(probe, WEBCHECK_PROBES))
    errors = hits = 0
    for (path, level, title, verify, fix), st, b, e3, confirmed in results:
        if e3: errors += 1; continue
        if confirmed:
            hits += 1
            snippet = re.sub(r"[^\x20-\x7e]", "·", b[:120].decode("latin-1")).strip()
            add(level, title, f"GET {path} → 200, tartalom: {snippet} (kontroll: {control_dir}{path} → nem ilyen)",
                fix, origin + path)
    if errors:
        unknown.append(f"Nyilvános fájlok: {errors}/{len(WEBCHECK_PROBES)} kérés nem kapott választ")
    if not hits:
        passed.append(f"Nincs nyilvános érzékeny fájl ({len(WEBCHECK_PROBES) - errors} útvonal ellenőrizve)")
    if mail_job is not None:
        ms = mail_job.result()
        if "error" in ms:
            unknown.append("E-mail-védelem (SPF/DMARC): " + ms["error"])
        else:
            for f in ms["findings"]: add(f["level"], f["title"], f["evidence"], f["fix"], f["url"])
            passed.extend(ms["passed"]); unknown.extend("E-mail-védelem: " + x for x in ms["unknown"])
    mail_pool.shutdown(wait=False)
    st, h, b, e4 = _wc_fetch(origin + "/.well-known/security.txt", allow_private, timeout, verify=not cert_bad, limit=20000)
    if not e4 and st == 200 and re.search(rb"(?im)^Contact:", b):
        passed.append("Van security.txt (hibabejelentési kapcsolat)")

    order = {"magas": 0, "közepes": 1, "alacsony": 2}
    findings.sort(key=lambda f: order[f["level"]])
    score = max(0, 100 - sum(_WC_LEVELS[f["level"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    if any(f["level"] == "magas" for f in findings) and grade in ("A", "B", "C"): grade = "D"
    return {"input": raw, "final_url": final, "status": status, "chain": chain, "grade": grade, "score": score,
            "findings": findings, "passed": passed, "unknown": unknown,
            "server": server or None, "tech": detect_tech(headers, body)}


def action_webcheck(raw: Optional[str] = None, result: Optional[dict] = None):
    header()
    print(f"{C.BOLD}  WEBOLDAL-ELLENŐRZŐ{C.RESET} {C.GRAY}— csak ellenőrzött tények, bizonyítékkal{C.RESET}\n")
    print(f"  {C.GRAY}Csak saját vagy engedéllyel vizsgált oldalt ellenőrizz. Néhány szokásos GET-kérést küld, támadást nem.{C.RESET}\n")
    if raw is None:
        raw = prompt("Weboldal (pl. example.com, 0 = vissza):")
        if raw in ("0", ""): return
    if result is None: print(f"  {C.GRAY}Ellenőrzés…{C.RESET}\n")
    r = result or web_check(raw, allow_private=True)
    if "error" in r:
        err(r["error"]); pause(); return
    hops = " → ".join(f"{u} ({s})" for s, u in r["chain"])
    print(f"  {C.GRAY}Lánc:{C.RESET} {hops}")
    print(f"  {C.BOLD}Értékelés: {r['grade']}{C.RESET} {C.GRAY}({r['score']}/100){C.RESET}\n")
    color = {"magas": C.RED, "közepes": C.YELLOW, "alacsony": C.CYAN}
    for f in r["findings"]:
        print(f"  {color[f['level']]}[{f['level'].upper()}]{C.RESET} {C.BOLD}{f['title']}{C.RESET}")
        print(f"      {C.GRAY}Bizonyíték:{C.RESET} {f['evidence']}")
        print(f"      {C.GRAY}Javítás:{C.RESET} {f['fix']}")
        print(f"      {C.GRAY}Hol:{C.RESET} {f['url']}")
    if not r["findings"]:
        ok("Nem találtam ellenőrzött hibát.")
    print()
    for x in r["passed"]: ok(x)
    for x in r["unknown"]: info("Nem ellenőrizhető: " + x)
    if r.get("tech"):
        print(f"\n  {C.BOLD}Technológiák{C.RESET} {C.GRAY}(amit a válasz maga elárul){C.RESET}")
        for t in r["tech"]: print(f"    {C.CYAN}{t['name']:<26}{C.RESET} {C.GRAY}{t['evidence']}{C.RESET}")
    print()
    links = [(f"{f['title']}", f["url"]) for f in r["findings"]]
    if links and not CLI_MODE:
        print_links(links); print(); pick_links(links)
    else:
        pause()


# ── technology fingerprint (headers + page source; every hit names its evidence) ──
_TECH_HEADERS = (   # header, regex on value, name, keep version
    ("Server", r"(?i)^nginx(?:/([\d.]{1,20}))?", "nginx"), ("Server", r"(?i)^apache(?:/([\d.]{1,20}))?", "Apache"),
    ("Server", r"(?i)^microsoft-iis(?:/([\d.]{1,20}))?", "Microsoft IIS"), ("Server", r"(?i)^litespeed", "LiteSpeed"),
    ("Server", r"(?i)^openresty(?:/([\d.]{1,20}))?", "OpenResty"), ("Server", r"(?i)^caddy", "Caddy"),
    ("Server", r"(?i)^cloudflare", "Cloudflare"), ("Server", r"(?i)^gws", "Google Web Server"),
    ("Server", r"(?i)^github\.com", "GitHub Pages"), ("Server", r"(?i)^vercel", "Vercel"),
    ("Server", r"(?i)^netlify", "Netlify"), ("Server", r"(?i)^amazons3", "Amazon S3"),
    ("X-Powered-By", r"(?i)php(?:/([\d.]{1,20}))?", "PHP"), ("X-Powered-By", r"(?i)express", "Express (Node.js)"),
    ("X-Powered-By", r"(?i)asp\.net", "ASP.NET"), ("X-Powered-By", r"(?i)next\.js(?: ([\d.]{1,20}))?", "Next.js"),
    ("X-AspNet-Version", r"([\d.]{1,20})", "ASP.NET"), ("X-Drupal-Cache", r".", "Drupal"),
    ("X-Shopify-Stage", r".", "Shopify"), ("X-Vercel-Id", r".", "Vercel"), ("X-Amz-Cf-Id", r".", "Amazon CloudFront"),
    ("CF-Ray", r".", "Cloudflare"), ("X-GitHub-Request-Id", r".", "GitHub Pages"), ("X-Fastly-Request-Id", r".", "Fastly"),
    ("X-Wix-Request-Id", r".", "Wix"), ("X-Litespeed-Cache", r".", "LiteSpeed Cache"),
)
_TECH_COOKIES = (("PHPSESSID", "PHP"), ("JSESSIONID", "Java (servlet)"), ("ASP.NET_SessionId", "ASP.NET"),
                 ("laravel_session", "Laravel"), ("wordpress_", "WordPress"), ("wp-settings", "WordPress"),
                 ("_shopify", "Shopify"), ("ci_session", "CodeIgniter"), ("symfony", "Symfony"), ("django", "Django"))
_TECH_BODY = ((b"/wp-content/", "WordPress"), (b"/wp-includes/", "WordPress"), (b"/_next/static/", "Next.js"),
              (b"window.__NUXT__", "Nuxt"), (b"/_nuxt/", "Nuxt"), (b"ng-version=", "Angular"),
              (b"data-reactroot", "React"), (b"cdn.shopify.com", "Shopify"), (b"static.wixstatic.com", "Wix"),
              (b"squarespace.com", "Squarespace"), (b"/sites/default/files/", "Drupal"), (b"/media/jui/", "Joomla"),
              (b"googletagmanager.com/gtm.js", "Google Tag Manager"), (b"googletagmanager.com/gtag/js", "Google Analytics"),
              (b"google-analytics.com/analytics.js", "Google Analytics"), (b"connect.facebook.net", "Meta Pixel"),
              (b"static.hotjar.com", "Hotjar"), (b"challenges.cloudflare.com", "Cloudflare Turnstile"),
              (b"www.google.com/recaptcha", "reCAPTCHA"), (b"js.stripe.com", "Stripe"), (b"cdn.jsdelivr.net", "jsDelivr CDN"),
              (b"/gatsby-", "Gatsby"), (b"data-turbo", "Hotwire Turbo"), (b"__sveltekit", "SvelteKit"),
              (b"astro-island", "Astro"), (b"/typo3conf/", "TYPO3"), (b"Powered by Ghost", "Ghost"))


def detect_tech(headers, body: bytes) -> List[dict]:
    """Technologies the response itself reveals -> [{"name", "evidence"}]. No guessing: every entry quotes
    the header, cookie or page fragment it came from."""
    out: List[dict] = []
    seen = set()

    def add(name, evidence):
        if name not in seen:
            seen.add(name); out.append({"name": name, "evidence": evidence[:160]})
    if headers is not None:
        for hname, rx, name in _TECH_HEADERS:
            v = headers.get(hname)
            if not v: continue
            m = re.match(rx, v.strip()[:200])
            if m:
                ver = m.group(1) if m.groups() and m.group(1) else ""
                add(name + (f" {ver}" if ver else ""), f"{hname}: {v.strip()[:120]}")
        for ck in headers.get_all("Set-Cookie") or []:
            cname = ck.split("=", 1)[0].strip()
            for prefix, name in _TECH_COOKIES:
                if cname.lower().startswith(prefix.lower()):
                    add(name, f"Set-Cookie: {cname}=…")
    b = body[:300000] if body else b""
    low = b.lower()
    i = low.find(b'name="generator"')
    if i < 0: i = low.find(b"name='generator'")
    if i >= 0:
        start = max(0, low.rfind(b"<meta", 0, i))
        end = low.find(b">", i)
        tag = b[start:end + 1 if end >= 0 else i + 300][:400].decode("utf-8", "replace")
        m = re.search(r"content=[\"']([^\"'<>]{1,80})[\"']", tag, re.I)
        if m:
            gen = m.group(1).strip()
            add(gen.split(" ")[0] if not re.match(r"(?i)wordpress", gen) else "WordPress", f"<meta name=\"generator\" content=\"{gen}\">")
    for needle, name in _TECH_BODY:
        j = low.find(needle.lower())
        if j >= 0:
            add(name, "Forrásban: …" + b[max(0, j - 20):j + len(needle) + 30].decode("utf-8", "replace").replace("\n", " ") + "…")
    m = re.search(rb"jquery[.-]?(\d{1,2}\.\d{1,2}\.\d{1,2})(?:\.min)?\.js", low)
    if m: add(f"jQuery {m.group(1).decode()}", f"Forrásban: {m.group(0).decode()}")
    return out


# ── external OSINT sources: fixed public services, the user's input is only a query parameter ──
import threading as _threading
_EXT_SLOTS = _threading.BoundedSemaphore(4)    # at most 4 outgoing lookups at a time
_EXT_CACHE: dict = {}                            # url -> (time, body); 10 minutes, kind to the free services
_EXT_TTL = 600


def _http_get(url: str, timeout: float = 25.0, limit: int = 8000000, cache: bool = True, headers: Optional[dict] = None):
    """GET a fixed public HTTPS service -> (body, None) or (None, reason). Never raises."""
    import time
    hit = _EXT_CACHE.get(url) if cache else None
    if hit and time.time() - hit[0] < _EXT_TTL: return hit[1], None
    try:
        req = urllib.request.Request(url, headers=dict({"User-Agent": f"OSINT-Vault/{VERSION}",
                                                        "Accept": "application/json, text/plain, */*"}, **(headers or {})))
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_wc_tls()))
        with opener.open(req, timeout=timeout) as r:
            body = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        return None, f"A szolgáltatás hibát adott (HTTP {e.code}). Próbáld újra később."
    except urllib.error.URLError as e:
        return None, f"A szolgáltatás nem érhető el: {e.reason}"
    except Exception as e:      # timeouts, resets
        return None, f"A szolgáltatás nem érhető el: {type(e).__name__}: {e}"
    if len(body) > limit: return None, "Túl nagy válasz (nagyon sok adat): próbálj egy szűkebb domaint."
    if cache:
        if len(_EXT_CACHE) > 200: _EXT_CACHE.clear()
        _EXT_CACHE[url] = (time.time(), body)
    return body, None


# ── outdated software: only versions the response itself states, compared with published end-of-life dates ──
PHP_EOL = {"5": "2018-12-31", "7.0": "2019-01-10", "7.1": "2019-12-01", "7.2": "2020-11-30", "7.3": "2021-12-06",
           "7.4": "2022-11-28", "8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-31", "8.3": "2027-12-31",
           "8.4": "2028-12-31"}


def _vt(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in v.split(".") if x.isdigit())


def outdated_software(headers, body: bytes, today: Optional[str] = None) -> List[Tuple[str, str, str, str]]:
    """[(level, title, evidence, fix)] for software whose version is stated in the response and is past its
    end of life or has a published vulnerability fixed in a later version."""
    import datetime
    today = today or datetime.date.today().isoformat()
    out = []
    powered = (headers.get("X-Powered-By") or "") if headers is not None else ""
    m = re.search(r"(?i)php/(\d{1,2})\.(\d{1,2})", powered[:200])
    if m:
        key = m.group(1) if m.group(1) == "5" else f"{m.group(1)}.{m.group(2)}"
        eol = PHP_EOL.get(key) or ("2018-12-31" if int(m.group(1)) < 5 else None)
        if eol and eol < today:
            out.append(("közepes", f"Elavult PHP {m.group(1)}.{m.group(2)}: már nem kap biztonsági javítást (vége: {eol})",
                        f"X-Powered-By: {powered[:100]}", "Frissíts támogatott PHP-verzióra (php.net/supported-versions)."))
    low = (body or b"")[:300000].lower()
    for rx, name, vulnerable, why, fix in (
        (rb"jquery[.-]?(\d{1,2}\.\d{1,2}\.\d{1,2})(?:\.slim)?(?:\.min)?\.js", "jQuery", lambda v: v < (3, 5, 0),
         "ismert XSS-hibák (CVE-2020-11022, CVE-2020-11023)", "Frissíts jQuery 3.5.0 vagy újabbra."),
        (rb"jquery@(\d{1,2}\.\d{1,2}\.\d{1,2})", "jQuery", lambda v: v < (3, 5, 0),
         "ismert XSS-hibák (CVE-2020-11022, CVE-2020-11023)", "Frissíts jQuery 3.5.0 vagy újabbra."),
        (rb"bootstrap[@/-](\d\.\d{1,2}\.\d{1,2})", "Bootstrap", lambda v: v < (3, 4, 1) or (4, 0, 0) <= v < (4, 3, 1),
         "ismert XSS-hiba (CVE-2019-8331)", "Frissíts Bootstrap 3.4.1 / 4.3.1 vagy újabbra."),
        (rb"angular(?:js)?[@/.-](1\.\d{1,2}\.\d{1,2})", "AngularJS", lambda v: v[0] == 1,
         "az AngularJS 1.x támogatása 2021 végén megszűnt, ismert hibái javítatlanok", "Válts támogatott keretrendszerre."),
    ):
        mm = re.search(rx, low)
        if not mm: continue
        ver = mm.group(1).decode()
        if vulnerable(_vt(ver)):
            out.append(("közepes", f"Elavult {name} {ver}: {why}", f"Forrásban: {mm.group(0).decode()}", fix))
    return out


# ── DNS over HTTPS (fixed public resolvers; nothing to install, works on every OS) ──
_DOH = ("https://dns.google/resolve?name={n}&type={t}",
        "https://cloudflare-dns.com/dns-query?name={n}&type={t}&ct=application/dns-json")
DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def _txt(data: str) -> str:
    """'"v=spf1 " "-all"' (quoted, split) -> 'v=spf1 -all'."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    return "".join(p.replace('\\"', '"') for p in parts) if parts else data


def dns_query(name: str, rtype: str) -> dict:
    """-> {"answers": [...], "ad": DNSSEC-validated, "nx": no such name} or {"error"}."""
    q = urllib.parse.quote(name.rstrip("."), safe=".-_")
    last = None
    for tpl in _DOH:
        body, e = _http_get(tpl.format(n=q, t=rtype), timeout=10, limit=300000)
        if e: last = e; continue
        try:
            d = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            last = "hibás DNS-válasz"; continue
        if not isinstance(d, dict) or d.get("Status") not in (0, 3):
            last = f"DNS-hiba (kód: {d.get('Status') if isinstance(d, dict) else '?'})"; continue
        code = DNS_TYPES[rtype]
        ans = [str(a.get("data", "")) for a in d.get("Answer") or [] if isinstance(a, dict) and a.get("type") == code]
        if rtype == "TXT": ans = [_txt(x) for x in ans]
        return {"answers": ans, "ad": bool(d.get("AD")), "nx": d.get("Status") == 3}
    return {"error": last or "A DNS nem elérhető."}


def _pool(jobs: dict) -> dict:
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(jobs) or 1)) as ex:
        futs = {k: ex.submit(f, *a) for k, (f, *a) in jobs.items()}
        return {k: f.result() for k, f in futs.items()}


def dns_records(domain: str) -> dict:
    r = _pool({t: (dns_query, domain, t) for t in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA")})
    errors = [f"{t}: {v['error']}" for t, v in r.items() if "error" in v]
    if len(errors) == len(r): return {"error": errors[0].split(": ", 1)[1]}
    return {"domain": domain, "records": {t: v.get("answers", []) for t, v in r.items()},
            "dnssec": any(v.get("ad") for v in r.values()), "exists": not all(v.get("nx") for v in r.values() if "nx" in v),
            "errors": errors}


DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "smtp", "mx",
                  "everlytickey1", "mandrill", "zoho", "protonmail", "fm1")


def mail_security(domain: str, dkim: bool = False) -> dict:
    """SPF and DMARC as published in DNS: can someone send e-mail in this domain's name?"""
    pre, base, suffix = _split_domain(domain)
    org = f"{base}.{suffix}"
    jobs = {"mx": (dns_query, domain, "MX"), "txt": (dns_query, domain, "TXT"), "dmarc": (dns_query, "_dmarc." + domain, "TXT")}
    if org != domain: jobs["dmarc_org"] = (dns_query, "_dmarc." + org, "TXT")
    if dkim:
        for sel in DKIM_SELECTORS: jobs["dkim:" + sel] = (dns_query, f"{sel}._domainkey.{domain}", "TXT")
    r = _pool(jobs)
    if all("error" in r[k] for k in ("mx", "txt", "dmarc")): return {"error": r["mx"]["error"]}
    findings, passed, unknown = [], [], []
    add = lambda level, title, ev, fix: findings.append({"level": level, "title": title, "evidence": ev, "fix": fix,
                                                          "url": f"https://dns.google/query?name={domain}"})
    mx = sorted({a.split()[-1].rstrip(".").lower() for a in r["mx"].get("answers", []) if a.split()})
    null_mx = mx in ([""], ["."]) or mx == []
    accepts = bool(mx) and not (len(mx) == 1 and mx[0] in ("", "."))
    if "error" in r["mx"]: unknown.append("MX: " + r["mx"]["error"])
    spf = [t for t in r["txt"].get("answers", []) if t.lower().startswith("v=spf1")]
    if "error" in r["txt"]:
        unknown.append("SPF: " + r["txt"]["error"])
    elif not spf:
        if accepts:
            add("közepes", "Nincs SPF-rekord: bárki küldhet e-mailt a domain nevében", f"TXT {domain}: nincs v=spf1 rekord",
                "Adj meg SPF-et a valódi levelezőidre, pl.: v=spf1 include:_spf.google.com -all")
        else:
            add("alacsony", "Nincs SPF-rekord (a domain nem fogad levelet, mégis hamisítható a feladó)",
                f"TXT {domain}: nincs v=spf1 rekord", "Levelet nem küldő domainre: v=spf1 -all")
    elif len(spf) > 1:
        add("közepes", "Több SPF-rekord: érvénytelen, a levelezők figyelmen kívül hagyják", " | ".join(x[:150] for x in spf),
            "Vond össze egyetlen v=spf1 rekordba.")
    else:
        rec = spf[0]
        m = re.search(r"(?i)(?:^|\s)([+?~-]?)all(?:\s|$)", rec)
        q = (m.group(1) or "+") if m else None
        if q == "+":
            add("magas", "SPF „+all”: kifejezetten bárkinek engedi a levélküldést a domain nevében", rec[:200], "Cseréld -all-ra.")
        elif q == "?":
            add("közepes", "SPF „?all”: semleges, nem véd a hamisítás ellen", rec[:200], "Használj ~all-t vagy -all-t.")
        elif q in ("~", "-"):
            passed.append(f"SPF rendben ({q}all): {rec[:120]}")
        elif "redirect=" in rec.lower():
            passed.append(f"SPF (átirányítva): {rec[:120]}")
        else:
            add("alacsony", "Az SPF nem zárul „all” szabállyal (nem mondja meg, mi legyen a többi feladóval)", rec[:200],
                "Tedd a végére: -all (vagy ~all).")
    dm = [t for t in r["dmarc"].get("answers", []) if t.lower().startswith("v=dmarc1")]
    where = "_dmarc." + domain
    if not dm and "dmarc_org" in r:
        dm = [t for t in r["dmarc_org"].get("answers", []) if t.lower().startswith("v=dmarc1")]
        where = "_dmarc." + org
    if "error" in r["dmarc"]:
        unknown.append("DMARC: " + r["dmarc"]["error"])
    elif not dm:
        add("közepes" if accepts or spf else "alacsony",
            "Nincs DMARC-rekord: a hamis feladójú leveleket a címzettek nem utasítják el",
            f"TXT _dmarc.{domain}: nincs v=DMARC1 rekord",
            f"Kezdd így: v=DMARC1; p=none; rua=mailto:dmarc@{org} — majd szigoríts p=quarantine / p=reject-re.")
    else:
        rec = dm[0]
        pm = re.search(r"(?i)(?:^|;)\s*p\s*=\s*(\w+)", rec)
        pol = pm.group(1).lower() if pm else None
        if pol in ("quarantine", "reject"):
            passed.append(f"DMARC rendben (p={pol}, {where})")
        elif pol == "none":
            add("alacsony", "A DMARC csak megfigyel (p=none): a hamis leveleket nem szűri", f"{where}: {rec[:200]}",
                "Ha a jelentések rendben vannak: p=quarantine, majd p=reject.")
        else:
            add("közepes", "Hibás DMARC-rekord (hiányzik a p= szabály)", f"{where}: {rec[:200]}", "Adj meg p=none/quarantine/reject értéket.")
    dkim_found = []
    if dkim:
        for sel in DKIM_SELECTORS:
            v = r.get("dkim:" + sel, {})
            rec = next((t for t in v.get("answers", []) if "p=" in t), None)
            if rec: dkim_found.append({"selector": sel, "record": rec[:300]})
    if any(v.get("ad") for v in r.values() if isinstance(v, dict)):
        passed.append("DNSSEC: a zóna aláírt, a válaszok hitelesítettek")
    return {"domain": domain, "mx": [x for x in mx if x not in ("", ".")], "null_mx": null_mx and not accepts,
            "spf": spf, "dmarc": dm, "dmarc_at": where if dm else None, "dkim": dkim_found,
            "dkim_checked": list(DKIM_SELECTORS) if dkim else [], "findings": findings, "passed": passed, "unknown": unknown}


def _vcard(entity: dict) -> dict:
    out = {}
    try:
        for item in entity.get("vcardArray", [None, []])[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "email", "tel", "adr", "org"):
                v = item[3]
                if isinstance(v, list): v = ", ".join(str(x) for x in v if x)
                out.setdefault(item[0], str(v)[:200])
    except (TypeError, AttributeError, IndexError):
        pass
    return out


def rdap_lookup(q: str) -> dict:
    """Registration data (RDAP, the successor of WHOIS) for a domain or an IP address."""
    import ipaddress, datetime
    q = (q or "").strip()
    try:
        ip = str(ipaddress.ip_address(q)); kind = "ip"
    except ValueError:
        ip = None; kind = "domain"
        q = normalize_domain(q) or ""
        if not q: return {"error": "Érvénytelen domain vagy IP-cím."}
    target = ip or q
    body, e = _http_get(f"https://rdap.org/{kind}/{urllib.parse.quote(target)}", timeout=25, limit=2000000)
    if e:
        if "HTTP 404" in e:
            return {"error": "Ehhez nincs nyilvános RDAP-adat (például a .hu nem támogatja). Próbáld a regisztrátor WHOIS-oldalát.",
                    "links": {"who.is": f"https://who.is/whois/{target}", "ICANN Lookup": f"https://lookup.icann.org/en/lookup?name={target}"}}
        return {"error": e}
    try:
        d = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return {"error": "Hibás RDAP-válasz."}
    if not isinstance(d, dict): return {"error": "Hibás RDAP-válasz."}
    events = {}
    for ev in d.get("events") or []:
        if isinstance(ev, dict) and isinstance(ev.get("eventAction"), str) and isinstance(ev.get("eventDate"), str):
            events.setdefault(ev["eventAction"], ev["eventDate"][:10])
    roles = {}

    def walk(ents, depth=0):
        for en in ents or []:
            if not isinstance(en, dict) or depth > 3: continue
            for role in en.get("roles") or []:
                if isinstance(role, str) and role not in roles:
                    v = _vcard(en)
                    if v: roles[role] = v
            walk(en.get("entities"), depth + 1)
    walk(d.get("entities"))
    today = datetime.date.today()

    def days(s):
        try:
            return (datetime.date.fromisoformat(s) - today).days
        except (TypeError, ValueError):
            return None
    out = {"kind": kind, "query": target, "handle": d.get("handle"), "name": d.get("ldhName") or d.get("name"),
           "status": [x for x in d.get("status") or [] if isinstance(x, str)], "events": events,
           "registrar": roles.get("registrar", {}).get("fn"), "abuse": roles.get("abuse", {}).get("email"),
           "registrant": roles.get("registrant", {}).get("fn") or roles.get("registrant", {}).get("org"),
           "nameservers": sorted({str(n.get("ldhName", "")).lower() for n in d.get("nameservers") or []
                                  if isinstance(n, dict) and n.get("ldhName")}),
           "notes": [], "source": f"https://rdap.org/{kind}/{target}"}
    reg, exp = events.get("registration"), events.get("expiration")
    if reg and days(reg) is not None:
        age = -days(reg)
        out["age_days"] = age
        if kind == "domain" and age < 90:
            out["notes"].append(("warn", f"Nagyon új domain ({age} napos): az adathalász oldalak jellemzően frissen regisztráltak."))
    if exp and days(exp) is not None:
        left = days(exp)
        out["expires_in"] = left
        if 0 <= left < 30: out["notes"].append(("warn", f"{left} nap múlva lejár: ha nem újítják meg, bárki megszerezheti."))
        elif left < 0: out["notes"].append(("warn", "A regisztráció lejárt."))
    if kind == "ip":
        out["range"] = f"{d.get('startAddress', '')} – {d.get('endAddress', '')}".strip(" –")
        out["country"] = d.get("country")
        cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in d.get("cidr0_cidrs") or []
                 if isinstance(c, dict) and (c.get("v4prefix") or c.get("v6prefix"))]
        out["cidrs"] = cidrs
    return out


_INTERESTING = re.compile(r"(?:^|[^a-z])(admin|administrator|dev|develop|test|testing|staging|stage|uat|qa|preprod|vpn|"
                          r"git|gitlab|jenkins|jira|confluence|internal|intranet|backup|old|beta|sso|auth|login|remote|"
                          r"citrix|owa|grafana|kibana|phpmyadmin|private|secret|config|debug|upload|db|sql|api)(?:[^a-z]|$)")


def subdomains(domain: str) -> dict:
    """Subdomains from certificate transparency logs (crt.sh): every name was in a real, public certificate."""
    import datetime
    body, e = _http_get(f"https://crt.sh/?q={urllib.parse.quote('%.' + domain)}&output=json", timeout=40, limit=25000000)
    if e: return {"error": e}
    try:
        rows = json.loads(body.decode("utf-8", "replace") or "[]")
    except ValueError:
        return {"error": "A crt.sh hibás választ adott (gyakran túlterhelt). Próbáld újra egy perc múlva."}
    if not isinstance(rows, list): return {"error": "A crt.sh váratlan választ adott."}
    names: dict = {}
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("name_value"), str): continue
        nb, na = str(r.get("not_before") or "")[:10], str(r.get("not_after") or "")[:10]
        for n in r["name_value"].split("\n"):
            n = n.strip().lower().rstrip(".")
            wild = n.startswith("*.")
            if wild: n = n[2:]
            if len(n) > 253 or not (n == domain or n.endswith("." + domain)): continue
            if not re.fullmatch(r"[a-z0-9._-]+", n): continue
            d = names.setdefault(n, {"name": n, "first": nb, "last": na, "certs": 0, "wildcard": False})
            d["certs"] += 1
            d["wildcard"] = d["wildcard"] or wild
            if nb and (not d["first"] or nb < d["first"]): d["first"] = nb
            if na > d["last"]: d["last"] = na
    today = datetime.date.today().isoformat()
    subs = sorted(names.values(), key=lambda d: list(reversed(d["name"].split("."))))
    for d in subs:
        d["active"] = d["last"] >= today
        m = _INTERESTING.search(d["name"][:-len(domain)] if d["name"] != domain else "")
        d["interesting"] = m.group(1) if m else None
    return {"domain": domain, "total": len(subs), "active": sum(d["active"] for d in subs),
            "interesting": sum(bool(d["interesting"]) for d in subs), "subdomains": subs,
            "source": f"https://crt.sh/?q=%25.{domain}"}


def _cdx(params: str):
    body, e = _http_get("https://web.archive.org/cdx/search/cdx?" + params, timeout=40, limit=3000000)
    if e: return None, e
    try:
        rows = json.loads(body.decode("utf-8", "replace") or "[]")
    except ValueError:
        return None, "Az archive.org hibás választ adott."
    if not isinstance(rows, list): return None, "Az archive.org váratlan választ adott."
    return [r for r in rows[1:] if isinstance(r, list) and r and all(isinstance(x, str) for x in r)], None


def _ts_date(ts: str) -> str:
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 and ts[:8].isdigit() else ts


_ARCHIVE_FILES = r"original:.*\.(pdf|docx?|xlsx?|pptx?|csv|txt|sql|bak|zip|rar|7z|tar|gz|env|log|conf|cfg|ini|xml|json|old|backup)$"


def wayback(domain: str) -> dict:
    """What the Internet Archive kept of a domain: first/last capture, one capture per year, archived files."""
    q = urllib.parse.quote(domain)
    snap = lambda ts, url: f"https://web.archive.org/web/{ts}/{url}"
    base = f"url={q}&output=json&fl=timestamp,original,statuscode"
    first, e1 = _cdx(base + "&limit=1")
    last, e2 = _cdx(base + "&limit=-1")
    years, e3 = _cdx(base + "&collapse=timestamp:4")
    files, e4 = _cdx(f"url={q}/*&matchType=prefix&output=json&fl=timestamp,original,mimetype&collapse=urlkey&limit=300"
                     f"&filter=statuscode:200&filter={urllib.parse.quote(_ARCHIVE_FILES)}")
    if e1 and e2 and e3 and e4: return {"error": e1}
    out = {"domain": domain, "first": None, "last": None, "years": [], "files": [], "unknown": [],
           "links": {"Naptár (archive.org)": f"https://web.archive.org/web/*/{domain}",
                     "Összes archivált URL": f"https://web.archive.org/web/*/{domain}/*",
                     "archive.today": f"https://archive.ph/{domain}"}}
    if first: out["first"] = {"date": _ts_date(first[0][0]), "url": snap(first[0][0], first[0][1])}
    if last: out["last"] = {"date": _ts_date(last[-1][0]), "url": snap(last[-1][0], last[-1][1])}
    for r in years or []:
        if len(r) >= 2: out["years"].append({"year": r[0][:4], "date": _ts_date(r[0]), "url": snap(r[0], r[1])})
    for r in files or []:
        if len(r) >= 3:
            out["files"].append({"name": r[1], "date": _ts_date(r[0]), "type": r[2], "url": snap(r[0], r[1])})
    for e, what in ((e1 or e2, "első/utolsó mentés"), (e3, "évenkénti mentések"), (e4, "archivált fájlok")):
        if e: out["unknown"].append(f"{what}: {e}")
    return out


_SITEMAP_LOC = re.compile(rb"<loc>\s*([^<\s]+)\s*</loc>", re.I)


def _origin_of(raw: str) -> Tuple[Optional[str], Optional[str], bool]:
    u = refang((raw or "").strip())
    if not u or re.search(r"\s", u) or len(u) > 2000: return None, "Érvénytelen cím.", False
    explicit = re.match(r"(?i)https?://", u) is not None
    if not explicit: u = "https://" + u
    try:
        p = urllib.parse.urlsplit(u)
        _ = p.port
    except ValueError:
        return None, "Érvénytelen cím vagy port.", False
    host = (p.hostname or "").rstrip(".")
    if not host or ("." not in host and host != "localhost" and ":" not in host): return None, "Érvénytelen cím.", False
    return f"{p.scheme.lower()}://{p.netloc}", None, explicit


def robots_check(raw: str, allow_private: bool = False, timeout: float = 8.0) -> dict:
    """robots.txt rules and sitemap URLs: what the site lists, but would rather not have crawled."""
    import gzip
    origin, e, explicit = _origin_of(raw)
    if e: return {"error": e}
    st, h, b, e = _wc_fetch(origin + "/robots.txt", allow_private, timeout, limit=500000)
    if e and not explicit and origin.startswith("https://"):
        origin = "http://" + origin[8:]
        st, h, b, e = _wc_fetch(origin + "/robots.txt", allow_private, timeout, limit=500000)
    if e: return {"error": f"Nem érhető el: {e}"}
    out = {"origin": origin, "robots_url": origin + "/robots.txt", "robots_status": st, "rules": [],
           "sitemaps": [], "urls": [], "total_urls": 0, "interesting_urls": [], "unknown": []}
    text = b.decode("utf-8", "replace") if st == 200 else ""
    if text.lstrip()[:15].lower().startswith(("<!doctype", "<html")): text = ""   # an HTML page, not robots.txt
    agents: List[str] = []
    sitemaps: List[str] = []
    last_was_agent = False
    for line in text.splitlines()[:5000]:
        line = line.split("#", 1)[0].strip()
        key, sep, val = line.partition(":")
        if not sep: continue
        key, val = key.strip().lower(), val.strip()
        if key == "user-agent":
            agents = agents + [val] if last_was_agent else [val]
            last_was_agent = True
            continue
        last_was_agent = False
        if key == "sitemap" and val:
            if val not in sitemaps: sitemaps.append(val)
        elif key in ("disallow", "allow") and val:
            path = val if val.startswith("/") else "/" + val
            link = origin + path.split("*", 1)[0].rstrip("$")
            m = _INTERESTING.search(path.lower())
            out["rules"].append({"agent": ", ".join(agents) or "*", "type": key, "path": path, "url": link,
                                 "interesting": m.group(1) if m else None})
    if st != 200: out["unknown"].append(f"robots.txt: HTTP {st}")
    if not sitemaps: sitemaps = [origin + "/sitemap.xml"]
    queue, seen = list(sitemaps), set()
    while queue and len(seen) < 6:
        sm = urllib.parse.urljoin(origin + "/", queue.pop(0))
        if sm in seen or not sm.lower().startswith(("http://", "https://")): continue
        seen.add(sm)
        st2, _, b2, e2 = _wc_fetch(sm, allow_private, timeout, limit=5000000)
        if e2 or st2 != 200:
            out["sitemaps"].append({"url": sm, "status": st2, "count": 0, "error": e2}); continue
        if b2[:2] == b"\x1f\x8b":
            try:
                b2 = gzip.GzipFile(fileobj=io.BytesIO(b2)).read(20000000)
            except (OSError, EOFError):
                out["sitemaps"].append({"url": sm, "status": st2, "count": 0, "error": "hibás gzip"}); continue
        locs = [m.group(1).decode("utf-8", "replace") for m in _SITEMAP_LOC.finditer(b2[:20000000])]
        if b"<sitemapindex" in b2[:2000].lower():
            queue.extend(locs[:20])
            out["sitemaps"].append({"url": sm, "status": st2, "count": len(locs), "index": True}); continue
        out["sitemaps"].append({"url": sm, "status": st2, "count": len(locs)})
        for loc in locs:
            out["total_urls"] += 1
            if len(out["urls"]) < 500: out["urls"].append(loc)
            m = _INTERESTING.search(urllib.parse.urlsplit(loc).path.lower()) if len(loc) < 2000 else None
            if m and len(out["interesting_urls"]) < 200: out["interesting_urls"].append({"url": loc, "why": m.group(1)})
    return out


def action_subdomains(domain: Optional[str] = None):
    header()
    print(f"{C.BOLD}  ALDOMAIN-KERESŐ{C.RESET} {C.GRAY}— tanúsítvány-naplókból (crt.sh), csak valódi adat{C.RESET}\n")
    if domain is None:
        raw = prompt("Domain (pl. example.com, 0 = vissza):")
        if raw in ("0", ""): return
        domain = normalize_domain(raw)
        if not domain: err("Érvénytelen domain."); pause(); return
    print(f"  {C.GRAY}Lekérdezés: crt.sh … (10–40 másodperc){C.RESET}\n")
    r = subdomains(domain)
    if "error" in r: err(r["error"]); pause(); return
    print(f"  {C.BOLD}{r['total']} név{C.RESET}, {r['active']} érvényes tanúsítvánnyal, {r['interesting']} érdekes\n")
    for d in r["subdomains"]:
        mark = f"{C.YELLOW}★ {d['interesting']}{C.RESET} " if d["interesting"] else ""
        act = f"{C.GREEN}aktív{C.RESET}" if d["active"] else f"{C.GRAY}lejárt{C.RESET}"
        print(f"  {d['name']:<45} {act} {C.GRAY}{d['first']} → {d['last']}{' *' if d['wildcard'] else ''}{C.RESET} {mark}")
    print()
    links = [(d["name"], "https://" + d["name"]) for d in r["subdomains"] if d["interesting"]][:30]
    if links and not CLI_MODE:
        print_links(links); print(); pick_links(links)
    elif not CLI_MODE:
        pause()


def action_wayback(domain: Optional[str] = None):
    header()
    print(f"{C.BOLD}  ARCHÍVUM{C.RESET} {C.GRAY}— Wayback Machine: régi verziók, elfelejtett fájlok{C.RESET}\n")
    if domain is None:
        raw = prompt("Domain (pl. example.com, 0 = vissza):")
        if raw in ("0", ""): return
        domain = normalize_domain(raw)
        if not domain: err("Érvénytelen domain."); pause(); return
    print(f"  {C.GRAY}Lekérdezés: web.archive.org …{C.RESET}\n")
    r = wayback(domain)
    if "error" in r: err(r["error"]); pause(); return
    if r["first"]: print(f"  {C.CYAN}Első mentés:{C.RESET} {r['first']['date']}  {r['first']['url']}")
    if r["last"]: print(f"  {C.CYAN}Utolsó mentés:{C.RESET} {r['last']['date']}  {r['last']['url']}")
    if not (r["first"] or r["last"]): info("Nincs mentés erről a címről.")
    if r["years"]:
        print(f"\n  {C.BOLD}Évenként{C.RESET}")
        for y in r["years"]: print(f"    {y['year']}  {y['url']}")
    print(f"\n  {C.BOLD}Archivált fájlok ({len(r['files'])}){C.RESET}")
    for f in r["files"][:100]: print(f"    {f['date']}  {f['name']}  {C.GRAY}{f['url']}{C.RESET}")
    for x in r["unknown"]: info("Nem sikerült: " + x)
    print()
    links = list(r["links"].items()) + [(f["name"], f["url"]) for f in r["files"][:20]]
    if not CLI_MODE:
        print_links(links); print(); pick_links(links)


def action_robots(raw: Optional[str] = None):
    header()
    print(f"{C.BOLD}  ROBOTS.TXT + SITEMAP{C.RESET} {C.GRAY}— amit az oldal maga listáz, de nem szeretné, ha keresnék{C.RESET}\n")
    if raw is None:
        raw = prompt("Weboldal (pl. example.com, 0 = vissza):")
        if raw in ("0", ""): return
    r = robots_check(raw, allow_private=True)
    if "error" in r: err(r["error"]); pause(); return
    print(f"  {C.GRAY}{r['robots_url']} → HTTP {r['robots_status']}{C.RESET}\n")
    for x in r["rules"]:
        mark = f" {C.YELLOW}★ {x['interesting']}{C.RESET}" if x["interesting"] else ""
        print(f"  {x['type']:<9} {x['path']:<40} {C.GRAY}({x['agent'][:30]}){C.RESET}{mark}")
    if not r["rules"]: info("Nincs Disallow/Allow szabály.")
    print()
    for s in r["sitemaps"]:
        print(f"  {C.CYAN}Sitemap:{C.RESET} {s['url']} → {s.get('status')}, {s['count']} {'sitemap' if s.get('index') else 'URL'}")
    if r["interesting_urls"]:
        print(f"\n  {C.BOLD}Érdekes URL-ek a sitemapben{C.RESET}")
        for x in r["interesting_urls"][:50]: print(f"    ★ {x['why']:<10} {x['url']}")
    print()
    links = [(x["path"], x["url"]) for x in r["rules"] if x["interesting"]][:20] + \
            [(x["url"], x["url"]) for x in r["interesting_urls"][:10]]
    if links and not CLI_MODE:
        print_links(links); print(); pick_links(links)
    elif not CLI_MODE:
        pause()


def action_dns(domain: Optional[str] = None):
    header()
    print(f"{C.BOLD}  DNS-REKORDOK{C.RESET} {C.GRAY}— A, AAAA, MX, NS, TXT, CAA, SOA (DNS-over-HTTPS){C.RESET}\n")
    if domain is None:
        raw = prompt("Domain (pl. example.com, 0 = vissza):")
        if raw in ("0", ""): return
        domain = normalize_domain(raw)
        if not domain: err("Érvénytelen domain."); pause(); return
    r = dns_records(domain)
    if "error" in r: err(r["error"]); pause(); return
    if not r["exists"]: warn("Ilyen név nincs a DNS-ben (NXDOMAIN).")
    for t, vals in r["records"].items():
        for v in vals: print(f"  {C.CYAN}{t:<6}{C.RESET} {v}")
    print()
    (ok if r["dnssec"] else info)("DNSSEC: " + ("aláírt zóna, hitelesített válasz" if r["dnssec"] else "nincs (vagy nem hitelesített)"))
    for x in r["errors"]: info("Nem sikerült: " + x)
    pause()


def action_mailsec(domain: Optional[str] = None):
    header()
    print(f"{C.BOLD}  E-MAIL-BIZTONSÁG{C.RESET} {C.GRAY}— SPF, DMARC, DKIM: hamisítható-e a domain nevében küldött levél{C.RESET}\n")
    if domain is None:
        raw = prompt("Domain (pl. example.com, 0 = vissza):")
        if raw in ("0", ""): return
        domain = normalize_domain(raw)
        if not domain: err("Érvénytelen domain."); pause(); return
    r = mail_security(domain, dkim=True)
    if "error" in r: err(r["error"]); pause(); return
    print(f"  {C.CYAN}MX:{C.RESET}    {', '.join(r['mx']) or '(nincs: nem fogad levelet)'}")
    print(f"  {C.CYAN}SPF:{C.RESET}   {' | '.join(r['spf']) or '(nincs)'}")
    print(f"  {C.CYAN}DMARC:{C.RESET} {' | '.join(r['dmarc']) or '(nincs)'}" + (f" {C.GRAY}({r['dmarc_at']}){C.RESET}" if r["dmarc_at"] else ""))
    print(f"  {C.CYAN}DKIM:{C.RESET}  " + (", ".join(d["selector"] for d in r["dkim"]) or f"{C.GRAY}nem találtam a {len(r['dkim_checked'])} szokásos szelektorral (ettől még lehet){C.RESET}"))
    print()
    color = {"magas": C.RED, "közepes": C.YELLOW, "alacsony": C.CYAN}
    for f in r["findings"]:
        print(f"  {color[f['level']]}[{f['level'].upper()}]{C.RESET} {C.BOLD}{f['title']}{C.RESET}")
        print(f"      {C.GRAY}Bizonyíték:{C.RESET} {f['evidence']}\n      {C.GRAY}Javítás:{C.RESET} {f['fix']}")
    for x in r["passed"]: ok(x)
    for x in r["unknown"]: info("Nem sikerült: " + x)
    pause()


def action_whois(q: Optional[str] = None):
    header()
    print(f"{C.BOLD}  WHOIS / RDAP{C.RESET} {C.GRAY}— regisztráció, lejárat, regisztrátor, névszerverek, IP-tulajdonos{C.RESET}\n")
    if q is None:
        q = prompt("Domain vagy IP-cím (0 = vissza):")
        if q in ("0", ""): return
    r = rdap_lookup(q)
    if "error" in r:
        err(r["error"])
        for k, v in (r.get("links") or {}).items(): print(f"  {C.GRAY}{k}:{C.RESET} {v}")
        pause(); return
    rows = [("Név", r.get("name")), ("Azonosító", r.get("handle")), ("Regisztrátor", r.get("registrar")),
            ("Tulajdonos", r.get("registrant")), ("Visszaélés-bejelentés", r.get("abuse")),
            ("Regisztrálva", r["events"].get("registration")), ("Utolsó módosítás", r["events"].get("last changed")),
            ("Lejár", r["events"].get("expiration")), ("Tartomány", r.get("range")), ("Ország", r.get("country")),
            ("CIDR", ", ".join(r.get("cidrs") or [])), ("Névszerverek", ", ".join(r["nameservers"])),
            ("Állapot", ", ".join(r["status"]))]
    for k, v in rows:
        if v: print(f"  {C.CYAN}{k + ':':<22}{C.RESET} {v}")
    if r.get("age_days") is not None: print(f"  {C.CYAN}{'Kor:':<22}{C.RESET} {r['age_days']} nap")
    print()
    for kind, msg in r["notes"]: warn(msg)
    print(f"  {C.GRAY}Forrás: {r['source']}{C.RESET}")
    pause()


# ══════════════════════════════════════════════════════
# MORE ANALYSIS TOOLS (offline unless stated)
# ══════════════════════════════════════════════════════

# ── password strength + breach check (k-anonymity: only 5 hex chars of the SHA-1 ever leave the machine) ──
COMMON_PASSWORDS = (
    "123456 password 123456789 12345678 12345 qwerty 1234567 111111 1234567890 123123 abc123 1234 password1 iloveyou "
    "1q2w3e4r 000000 qwerty123 zaq12wsx dragon sunshine princess letmein 654321 monkey 27653 1qaz2wsx 123321 qwertyuiop "
    "superman asdfghjkl 666666 football baseball welcome login admin master hello freedom whatever qazwsx trustno1 "
    "passw0rd starwars shadow michael jennifer 121212 696969 mustang access batman charlie donald solo ninja azerty "
    "qwertz qwertzuiop jelszo jelszó titok szeretlek asdasd asd123 aaaaaa 112233 159753 987654321 changeme secret "
    "default root toor administrator guest summer winter spring autumn liverpool chelsea arsenal barcelona google "
    "computer internet samsung pokemon minecraft killer hunter2 cheese test test123 temp temp123 1qazxsw2 a1b2c3 "
    "budapest magyar magyarorszag ferencvaros szerelem kutya cica macska elefant").split()
_KEYBOARD_ROWS = ("qwertyuiop", "qwertzuiop", "asdfghjkl", "yxcvbnm", "zxcvbnm", "1234567890", "azertyuiop")


def password_strength(pw: str) -> dict:
    """Entropy estimate with penalties for what attackers try first. The same rules run in the web page (JS)."""
    import math
    if not pw: return {"bits": 0.0, "score": 0, "label": "üres", "crack": "azonnal", "notes": []}
    low = pw.lower()
    pool = (26 if re.search(r"[a-z]", pw) else 0) + (26 if re.search(r"[A-Z]", pw) else 0) + \
        (10 if re.search(r"[0-9]", pw) else 0) + (33 if re.search(r"[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]", pw) else 0) + \
        (100 if re.search(r"[^\x00-\x7f]", pw) else 0)
    per = math.log2(max(pool, 2))
    bits = len(pw) * per
    notes = []
    if low in COMMON_PASSWORDS:
        return {"bits": 1.0, "score": 0, "label": "nagyon gyenge", "crack": "azonnal",
                "notes": ["A leggyakoribb jelszavak egyike: a támadók ezzel kezdik."]}
    for w in sorted({w for w in COMMON_PASSWORDS if len(w) >= 4 and w in low}, key=len, reverse=True)[:1]:
        bits -= len(w) * per - math.log2(len(COMMON_PASSWORDS))
        notes.append(f"Gyakori jelszót / szót tartalmaz: „{w}”.")
    seq = 0
    for i in range(2, len(low)):
        a, b, c = ord(low[i - 2]), ord(low[i - 1]), ord(low[i])
        if (b - a == c - b and abs(c - b) == 1) or a == b == c: seq += 1
    for row in _KEYBOARD_ROWS:
        for i in range(len(row) - 2):
            if row[i:i + 3] in low or row[i:i + 3][::-1] in low: seq += 1
    if seq:
        bits -= seq * per
        notes.append("Sorozatot vagy ismétlést tartalmaz (abc, 123, qwe, aaa).")
    if re.search(r"(19|20)\d\d", pw):
        bits -= 4 * per - math.log2(150)
        notes.append("Évszámot tartalmaz (könnyen kitalálható, pl. születési év).")
    if len(pw) < 12: notes.append("12 karakternél rövidebb.")
    if pool <= 36 and len(pw) < 16: notes.append("Kevés karaktertípus: keverj kis- és nagybetűt, számot, jelet – vagy legyen hosszabb.")
    bits = max(bits, 1.0)
    score = 0 if bits < 28 else 1 if bits < 36 else 2 if bits < 60 else 3 if bits < 80 else 4
    secs = 2.0 ** min(bits, 200) / 2 / 1e10  # offline attack, 10 billion guesses per second
    return {"bits": round(bits, 1), "score": score, "label": ("nagyon gyenge", "gyenge", "közepes", "erős", "nagyon erős")[score],
            "crack": _duration(secs), "notes": notes}


def _duration(secs: float) -> str:
    for limit, div, unit in ((1, 0, "azonnal"), (60, 1, "másodperc"), (3600, 60, "perc"), (86400, 3600, "óra"),
                             (86400 * 365, 86400, "nap"), (86400 * 365 * 1000, 86400 * 365, "év")):
        if secs < limit: return unit if not div else f"{secs / div:.0f} {unit}"
    return "több mint ezer év"


def pwned_range(prefix: str) -> dict:
    """Have I Been Pwned range query: {suffix: count} for one 5-hex SHA-1 prefix (padding on)."""
    if not re.fullmatch(r"[0-9A-Fa-f]{5}", prefix or ""): return {"error": "Érvénytelen előtag."}
    body, e = _http_get(f"https://api.pwnedpasswords.com/range/{prefix.upper()}", timeout=15, limit=2000000,
                        headers={"Add-Padding": "true"})
    if e: return {"error": e}
    out = {}
    for line in body.decode("ascii", "replace").splitlines():
        suf, _, cnt = line.strip().partition(":")
        if re.fullmatch(r"[0-9A-F]{35}", suf) and cnt.isdigit() and int(cnt) > 0: out[suf] = int(cnt)
    return {"prefix": prefix.upper(), "suffixes": out}


def password_check(pw: str) -> dict:
    import hashlib
    r = password_strength(pw)
    h = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    pr = pwned_range(h[:5])
    r["pwned"] = None if "error" in pr else pr["suffixes"].get(h[5:], 0)
    r["pwned_error"] = pr.get("error")
    return r


_LAST_PW: dict = {}


def action_password():
    import getpass
    header()
    print(f"{C.BOLD}  JELSZÓ-ELLENŐRZŐ{C.RESET} {C.GRAY}— erősség + kiszivárgott-e (a jelszó nem hagyja el a gépet){C.RESET}\n")
    try:
        if sys.stdin.isatty():
            pw = getpass.getpass("  Jelszó (nem jelenik meg, Enter = vissza): ")
        else:                                   # piped: echo "..." | dork.py --password
            pw = sys.stdin.readline().rstrip("\r\n")
    except (EOFError, KeyboardInterrupt):
        return
    if not pw: return
    r = password_check(pw)
    _LAST_PW.clear(); _LAST_PW.update(r)
    color = (C.RED, C.RED, C.YELLOW, C.GREEN, C.GREEN)[r["score"]]
    print(f"\n  Erősség: {color}{C.BOLD}{r['label']}{C.RESET}  {C.GRAY}({r['bits']} bit, feltörés: {r['crack']}){C.RESET}")
    for n in r["notes"]: info(n)
    if r["pwned"]:
        err(f"Ez a jelszó {r['pwned']:,} alkalommal szerepel kiszivárgott adatbázisokban. Ne használd!".replace(",", " "))
    elif r["pwned"] == 0:
        ok("Nem szerepel ismert adatszivárgásban (Have I Been Pwned).")
    else:
        warn("A szivárgás-ellenőrzés nem sikerült: " + (r["pwned_error"] or ""))
    print(f"\n  {C.GRAY}Csak a jelszó SHA-1 hash-ének első 5 karaktere ment ki (k-anonimitás).{C.RESET}")
    pause()


# ── e-mail header analysis: route, sender IP, authentication, phishing signs ──
_RX_IP_IN_RECEIVED = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]{3,45})\]")


def _addr_domain(v: str) -> str:
    from email.utils import parseaddr
    return parseaddr(v or "")[1].rpartition("@")[2].lower().strip(">").strip()


def parse_email_headers(raw: str) -> Optional[dict]:
    """Raw message headers -> route (first hop first), sender IP, SPF/DKIM/DMARC results and warnings."""
    import email, ipaddress
    from email import policy
    from email.utils import parseaddr, parsedate_to_datetime
    raw = (raw or "").replace("\r\n", "\n").lstrip("\n")[:200000]
    head = raw.split("\n\n", 1)[0] + "\n\n"
    try:
        msg = email.message_from_string(head, policy=policy.compat32)
    except Exception:
        return None
    if not msg.keys(): return None
    g = lambda k: " ".join(str(msg.get(k, "")).split())
    hops = []
    for rec in reversed(msg.get_all("Received") or []):
        rec = " ".join(str(rec).split())
        body, _, date = rec.rpartition(";")
        frm = re.search(r"\bfrom\s+(\S{1,255})", body)
        by = re.search(r"\bby\s+(\S{1,255})", body)
        ips = _RX_IP_IN_RECEIVED.findall(body)
        ip = None
        for c in ips:
            try:
                ip = str(ipaddress.ip_address(c)); break
            except ValueError:
                pass
        when = None
        try:
            when = parsedate_to_datetime(date.strip()) if date.strip() else None
        except (TypeError, ValueError, IndexError):
            pass
        hops.append({"from": frm.group(1) if frm else None, "by": by.group(1) if by else None, "ip": ip,
                     "date": when.isoformat() if when else None, "_dt": when, "raw": rec[:400]})
    warnings = []
    for i, h in enumerate(hops):
        if i and h["_dt"] and hops[i - 1]["_dt"]:
            try:
                d = (h["_dt"] - hops[i - 1]["_dt"]).total_seconds()
            except TypeError:
                d = None
            h["delay"] = d
            if d is not None and d < -300:
                warnings.append(f"A(z) {i + 1}. ugrás időpontja korábbi, mint az előzőé ({int(d)} s): hamisított Received sor vagy rossz óra.")
        else:
            h["delay"] = None
    for h in hops: h.pop("_dt", None)
    sender_ip = None
    for h in hops:
        try:
            if h["ip"] and ipaddress.ip_address(h["ip"]).is_global:
                sender_ip = h["ip"]; break
        except ValueError:
            pass
    xoip = re.sub(r"[\[\]\s]", "", g("X-Originating-IP"))
    if not sender_ip and xoip:
        try:
            sender_ip = str(ipaddress.ip_address(xoip))
        except ValueError:
            pass
    auth = " ".join(" ".join(str(v).split()) for v in (msg.get_all("Authentication-Results") or []))
    res = {}
    for k in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{k}=(\w+)", auth, re.I)
        res[k] = m.group(1).lower() if m else None
    if not res["spf"]:
        m = re.match(r"\s*(\w+)", g("Received-SPF"))
        if m: res["spf"] = m.group(1).lower()
    dkim_sig = g("DKIM-Signature")
    dkim_d = re.search(r"\bd=([^;\s]+)", dkim_sig)
    from_name, from_addr = parseaddr(g("From"))
    fd, rp, rt = _addr_domain(g("From")), _addr_domain(g("Return-Path")), _addr_domain(g("Reply-To"))
    if res["dmarc"] in ("fail", "permerror"): warnings.append("DMARC: FAIL – a feladó domainje nem hitelesítette a levelet.")
    if res["spf"] in ("fail", "softfail"): warnings.append(f"SPF: {res['spf']} – a küldő szerver nem jogosult a domain nevében küldeni.")
    if res["dkim"] in ("fail", "permerror", "neutral"): warnings.append(f"DKIM: {res['dkim']} – az aláírás nem érvényes.")
    if fd and rp and fd != rp and not rp.endswith("." + fd) and not fd.endswith("." + rp):
        warnings.append(f"A Return-Path domainje ({rp}) eltér a feladóétól ({fd}) – hírlevélküldőknél normális, máskor gyanús.")
    if fd and rt and rt != fd and not rt.endswith("." + fd):
        warnings.append(f"A válasz más domainre megy (Reply-To: {rt}, feladó: {fd}) – tipikus adathalász-jel.")
    m = re.search(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+", from_name or "")
    if m and m.group(0).lower() != from_addr.lower():
        warnings.append(f"A megjelenített név egy másik címet mutat („{m.group(0)}”), mint a valódi feladó ({from_addr}).")
    if dkim_d and fd and not (fd == dkim_d.group(1).lower() or fd.endswith("." + dkim_d.group(1).lower())):
        warnings.append(f"A DKIM-aláírás más domainé (d={dkim_d.group(1)}), mint a feladó ({fd}).")
    try:
        sent = parsedate_to_datetime(g("Date")) if g("Date") else None
        import datetime
        if sent and sent.tzinfo and sent > datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1):
            warnings.append("A levél dátuma a jövőben van.")
    except (TypeError, ValueError, IndexError):
        pass
    return {"from": g("From"), "from_domain": fd, "to": g("To"), "subject": g("Subject"), "date": g("Date"),
            "message_id": g("Message-ID"), "return_path": g("Return-Path"), "reply_to": g("Reply-To"),
            "mailer": g("X-Mailer") or g("User-Agent"), "hops": hops, "sender_ip": sender_ip,
            "auth": res, "dkim_domain": dkim_d.group(1) if dkim_d else None, "warnings": warnings}


def action_mailheaders(raw: Optional[str] = None):
    header()
    print(f"{C.BOLD}  E-MAIL FEJLÉC-ELEMZŐ{C.RESET} {C.GRAY}— honnan jött valójában, hitelesített-e, adathalász-jelek{C.RESET}\n")
    if raw is None:
        print(f"  {C.GRAY}Illeszd be a levél fejlécét (Gmail: ⋮ → Eredeti megjelenítése), a végén egy üres sor + Ctrl+D (Windows: Ctrl+Z, Enter):{C.RESET}")
        try:
            raw = sys.stdin.read()
        except KeyboardInterrupt:
            return
    r = parse_email_headers(raw)
    if not r: err("Nem találtam e-mail fejlécet."); pause(); return
    for k, v in (("Feladó", r["from"]), ("Címzett", r["to"]), ("Tárgy", r["subject"]), ("Dátum", r["date"]),
                 ("Return-Path", r["return_path"]), ("Reply-To", r["reply_to"]), ("Message-ID", r["message_id"]),
                 ("Levelezőprogram", r["mailer"])):
        if v: print(f"  {C.CYAN}{k + ':':<16}{C.RESET} {v}")
    a = r["auth"]
    print(f"\n  {C.BOLD}Hitelesítés:{C.RESET} SPF={a['spf'] or '?'}  DKIM={a['dkim'] or '?'}  DMARC={a['dmarc'] or '?'}")
    print(f"  {C.BOLD}Küldő IP:{C.RESET} {r['sender_ip'] or '(nem található)'}\n")
    print(f"  {C.BOLD}Útvonal ({len(r['hops'])} ugrás, az elsőtől){C.RESET}")
    for i, h in enumerate(r["hops"], 1):
        d = f" +{int(h['delay'])} s" if h.get("delay") is not None else ""
        print(f"   {i}. {h['from'] or '?'} → {h['by'] or '?'}  {C.GRAY}{h['ip'] or ''} {h['date'] or ''}{d}{C.RESET}")
    print()
    for w in r["warnings"]: warn(w)
    if not r["warnings"]: ok("Nem találtam adathalászatra utaló jelet a fejlécben.")
    pause()


# ── coordinates: formats, Plus Code, map links, distance ──
_PLUS_ALPHA = "23456789CFGHJMPQRVWX"


def plus_code(lat: float, lon: float) -> str:
    """Open Location Code (Google Plus Code), 10 digits (~14 m)."""
    lat = min(max(lat, -90.0), 90.0 - 1e-10) + 90
    lon = ((lon + 180) % 360)
    code, res = "", 20.0
    for _ in range(5):
        dl, dn = int(lat // res), int(lon // res)
        code += _PLUS_ALPHA[dl] + _PLUS_ALPHA[dn]
        lat -= dl * res; lon -= dn * res; res /= 20
    return code[:8] + "+" + code[8:]


def plus_decode(code: str) -> Optional[Tuple[float, float]]:
    c = code.upper().replace("+", "")
    if not re.fullmatch(f"[{_PLUS_ALPHA}]{{8,10}}", c) or len(c) % 2: return None
    lat = lon = 0.0
    res = 20.0
    for i in range(0, len(c), 2):
        lat += _PLUS_ALPHA.index(c[i]) * res; lon += _PLUS_ALPHA.index(c[i + 1]) * res
        if i + 2 < len(c): res /= 20
    return round(lat - 90 + res / 2, 6), round(lon - 180 + res / 2, 6)


def _dms(v: float, pos: str, neg: str) -> str:
    h = pos if v >= 0 else neg
    v = abs(v); d = int(v); m = int((v - d) * 60); s = (v - d - m / 60) * 3600
    if round(s, 1) >= 60: s = 0; m += 1
    if m >= 60: m = 0; d += 1
    return f"{d}°{m:02d}'{s:04.1f}\"{h}"


_COORD_NUM = r"[-+]?\d{1,3}(?:[.,]\d{1,12})?"


def parse_coords(text: str) -> List[Tuple[float, float]]:
    """Every coordinate pair in the text: decimal, DMS, map URLs (@lat,lon / q= / ll= / #map=z/lat/lon), geo:, Plus Code."""
    t = (text or "")[:2000]
    found: List[Tuple[float, float]] = []

    def add(lat, lon):
        if -90 <= lat <= 90 and -180 <= lon <= 180 and (round(lat, 6), round(lon, 6)) not in found:
            found.append((round(lat, 6), round(lon, 6)))
    sec = r"(?:(\d{1,2}(?:[.,]\d{1,6})?)\s*(?:\"|″|''|”)\s*)?"
    for m in re.finditer(r"(\d{1,3})\s*[°º]\s*(\d{1,2})\s*['′’]\s*" + sec + r"([NSÉDnsé])[\s,;]*"
                         r"(\d{1,3})\s*[°º]\s*(\d{1,2})\s*['′’]\s*" + sec + r"([EWKewk]|N[yY]|n[yY])", t):
        def dec(d, mi, s, h):
            v = int(d) + int(mi) / 60 + float((s or "0").replace(",", ".")) / 3600
            return -v if h.upper() in ("S", "D", "W", "NY") else v
        add(dec(*m.group(1, 2, 3, 4)), dec(*m.group(5, 6, 7, 8)))
    for m in re.finditer(r"#map=\d{1,2}/(" + _COORD_NUM + r")/(" + _COORD_NUM + ")", t):
        add(float(m.group(1)), float(m.group(2)))
    # decimal pairs: numbers (with an optional hemisphere letter) are found one by one, then neighbours paired up
    toks = list(re.finditer(r"(?<![\d.])([-+]?\d{1,3}(?:\.\d{1,12})?)(?![\d.])(?: ?°)? ?(N[yY]|n[yY]|[NSÉDEWKnsédewk](?![A-Za-z]))?", t))
    k = 0
    while k + 1 < len(toks):
        a, b = toks[k], toks[k + 1]
        if re.fullmatch(r"[\s,;]{0,6}", t[a.end():b.start()]) and t[a.end(1):b.start(1)] and ("." in a.group(1) or "." in b.group(1)):
            lat, lon = float(a.group(1)), float(b.group(1))
            ha, hb = (a.group(2) or "").upper(), (b.group(2) or "").upper()
            if ha in ("S", "D"): lat = -abs(lat)
            if hb in ("W", "NY"): lon = -abs(lon)
            before = len(found)
            add(lat, lon)
            if len(found) > before or (-90 <= lat <= 90 and -180 <= lon <= 180):
                k += 2; continue
        k += 1
    for m in re.finditer(f"(?<![0-9A-Za-z])([{_PLUS_ALPHA}]{{8}}\\+[{_PLUS_ALPHA}]{{2}})(?![0-9A-Za-z])", t.upper()):
        p = plus_decode(m.group(1))
        if p: add(*p)
    return found


def coord_info(lat: float, lon: float) -> dict:
    ll = f"{lat},{lon}"
    return {"lat": lat, "lon": lon, "decimal": f"{lat:.6f}, {lon:.6f}", "dms": f"{_dms(lat, 'N', 'S')} {_dms(lon, 'E', 'W')}",
            "plus": plus_code(lat, lon),
            "links": [("Google Maps", f"https://www.google.com/maps?q={ll}"),
                      ("Google Street View", f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={ll}"),
                      ("OpenStreetMap", f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}"),
                      ("Bing Maps", f"https://www.bing.com/maps?cp={lat}~{lon}&lvl=17&style=h"),
                      ("Apple Maps", f"https://maps.apple.com/?ll={ll}&q={ll}"),
                      ("Yandex Maps", f"https://yandex.com/maps/?pt={lon},{lat}&z=17&l=sat"),
                      ("Google Earth", f"https://earth.google.com/web/@{lat},{lon},500a,1000d,35y,0h,0t,0r"),
                      ("Mapillary (utcakép)", f"https://www.mapillary.com/app/?lat={lat}&lng={lon}&z=17"),
                      ("Sentinel (műhold-idősor)", f"https://apps.sentinel-hub.com/eo-browser/?zoom=15&lat={lat}&lng={lon}"),
                      ("SunCalc (napállás, árnyék)", f"https://www.suncalc.org/#/{lat},{lon},17/null/null/null/null")]}


def geo_distance(a: Tuple[float, float], b: Tuple[float, float]) -> dict:
    import math
    la1, lo1, la2, lo2 = map(math.radians, (*a, *b))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    km = 2 * 6371.0088 * math.asin(min(1.0, math.sqrt(h)))
    y = math.sin(lo2 - lo1) * math.cos(la2)
    x = math.cos(la1) * math.sin(la2) - math.sin(la1) * math.cos(la2) * math.cos(lo2 - lo1)
    brg = (math.degrees(math.atan2(y, x)) + 360) % 360
    dirs = ("É", "ÉK", "K", "DK", "D", "DNy", "Ny", "ÉNy")
    return {"km": round(km, 3), "bearing": round(brg, 1), "direction": dirs[int((brg + 22.5) // 45) % 8]}


def action_geo(text: Optional[str] = None):
    header()
    print(f"{C.BOLD}  KOORDINÁTÁK{C.RESET} {C.GRAY}— formátumok, Plus Code, 10 térkép, távolság{C.RESET}\n")
    if text is None:
        text = prompt("Koordináta, térkép-link vagy Plus Code (kettő = távolság; 0 = vissza):")
        if text in ("0", ""): return
    pts = parse_coords(text)
    if not pts: err("Nem találtam koordinátát."); pause(); return
    for lat, lon in pts[:2]:
        c = coord_info(lat, lon)
        print(f"  {C.BOLD}{c['decimal']}{C.RESET}   {c['dms']}   Plus Code: {c['plus']}")
        for n, u in c["links"]: print(f"    {C.GRAY}{n:<28}{C.RESET} {u}")
        print()
    if len(pts) >= 2:
        d = geo_distance(pts[0], pts[1])
        ok(f"Távolság: {d['km']} km (légvonalban), irány: {d['bearing']}° ({d['direction']})")
    pause()


# ── crypto addresses: type, checksum, explorers ──
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58decode(s: str) -> Optional[bytes]:
    n = 0
    for ch in s:
        i = _B58.find(ch)
        if i < 0: return None
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + raw


def _bech32_verify(addr: str) -> Optional[Tuple[str, int]]:
    """-> (hrp, witness version) when the bech32/bech32m checksum is right."""
    cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    if addr.lower() != addr and addr.upper() != addr: return None
    a = addr.lower()
    pos = a.rfind("1")
    if pos < 1 or pos + 7 > len(a) or len(a) > 90: return None
    hrp, data = a[:pos], a[pos + 1:]
    if any(c not in cs for c in data): return None
    vals = [cs.index(c) for c in data]

    def polymod(values):
        gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
        chk = 1
        for v in values:
            b = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ v
            for i in range(5): chk ^= gen[i] if (b >> i) & 1 else 0
        return chk
    pm = polymod([ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + vals)
    ver = vals[0]
    if (ver == 0 and pm == 1) or (ver > 0 and pm == 0x2bc830a3): return hrp, ver
    return None


def crypto_address(s: str) -> Optional[dict]:
    import hashlib
    a = (s or "").strip()
    if not a or len(a) > 120 or re.search(r"\s", a): return None
    links = lambda *pairs: [list(p) for p in pairs]
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", a):
        mixed = a[2:] != a[2:].lower() and a[2:] != a[2:].upper()
        return {"address": a, "chain": "Ethereum / EVM (ETH, BSC, Polygon, Arbitrum …)", "type": "EOA vagy szerződés",
                "valid": True, "checksum": "nem vizsgált (vegyes kis/nagybetű)" if mixed else "nincs (csupa kis- vagy nagybetű)",
                "links": links(("Etherscan", f"https://etherscan.io/address/{a}"), ("BscScan", f"https://bscscan.com/address/{a}"),
                               ("Polygonscan", f"https://polygonscan.com/address/{a}"), ("Blockchair", f"https://blockchair.com/ethereum/address/{a}"),
                               ("Chainabuse (bejelentések)", f"https://www.chainabuse.com/address/{a}"))}
    b = _bech32_verify(a)
    if b:
        hrp, ver = b
        chain = {"bc": "Bitcoin", "tb": "Bitcoin testnet", "ltc": "Litecoin"}.get(hrp)
        if chain:
            kind = {0: "SegWit (P2WPKH/P2WSH)", 1: "Taproot (P2TR)"}.get(ver, f"SegWit v{ver}")
            ex = "bitcoin" if hrp == "bc" else "litecoin" if hrp == "ltc" else "bitcoin/testnet"
            return {"address": a, "chain": chain, "type": kind, "valid": True, "checksum": "érvényes (bech32" + ("m" if ver else "") + ")",
                    "links": links(("mempool.space", f"https://mempool.space/{'testnet/' if hrp == 'tb' else ''}address/{a}") if hrp != "ltc" else
                                   ("litecoinspace", f"https://litecoinspace.org/address/{a}"),
                                   ("Blockchair", f"https://blockchair.com/{ex}/address/{a}"),
                                   ("Chainabuse (bejelentések)", f"https://www.chainabuse.com/address/{a}"))}
    if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{25,35}", a):
        raw = _b58decode(a)
        if raw and len(raw) == 25:
            ok_ = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]
            ver = raw[0]
            kinds = {0x00: ("Bitcoin", "P2PKH (régi, 1…)", "bitcoin"), 0x05: ("Bitcoin", "P2SH (3…)", "bitcoin"),
                     0x30: ("Litecoin", "P2PKH (L…)", "litecoin"), 0x32: ("Litecoin", "P2SH (M…)", "litecoin"),
                     0x1e: ("Dogecoin", "P2PKH (D…)", "dogecoin"), 0x16: ("Dogecoin", "P2SH (9/A…)", "dogecoin"),
                     0x41: ("Tron", "TRX / TRC-20 (T…)", None)}
            if ver in kinds:
                chain, kind, ex = kinds[ver]
                if ex:
                    lk = links(("Blockchair", f"https://blockchair.com/{ex}/address/{a}"))
                    if ex == "bitcoin": lk.insert(0, ["mempool.space", f"https://mempool.space/address/{a}"])
                else:
                    lk = links(("Tronscan", f"https://tronscan.org/#/address/{a}"))
                lk.append(["Chainabuse (bejelentések)", f"https://www.chainabuse.com/address/{a}"])
                return {"address": a, "chain": chain, "type": kind, "valid": ok_,
                        "checksum": "érvényes" if ok_ else "HIBÁS – elírt vagy hamis cím", "links": lk}
    if re.fullmatch(r"[48][1-9A-HJ-NP-Za-km-z]{94}|4[1-9A-HJ-NP-Za-km-z]{105}", a):
        return {"address": a, "chain": "Monero", "type": "integrált" if len(a) == 106 else ("alcím" if a[0] == "8" else "fő cím"),
                "valid": True, "checksum": "nem vizsgált (Keccak kellene)",
                "links": links(("Chainabuse (bejelentések)", f"https://www.chainabuse.com/address/{a}"))}
    return None


def action_crypto(addr: Optional[str] = None):
    header()
    print(f"{C.BOLD}  KRIPTÓ-CÍM ELEMZŐ{C.RESET} {C.GRAY}— lánc, típus, ellenőrzőösszeg, blokklánc-böngészők{C.RESET}\n")
    if addr is None:
        addr = prompt("Cím (0 = vissza):")
        if addr in ("0", ""): return
    r = crypto_address(addr)
    if not r: err("Nem ismert kriptó-címformátum (BTC, ETH/EVM, LTC, DOGE, TRX, XMR)."); pause(); return
    for k, v in (("Cím", r["address"]), ("Lánc", r["chain"]), ("Típus", r["type"]), ("Ellenőrzőösszeg", r["checksum"])):
        print(f"  {C.CYAN}{k + ':':<17}{C.RESET} {v}")
    print()
    if not r["valid"]: err("Az ellenőrzőösszeg hibás: erre a címre küldött pénz elveszhet.")
    links = [tuple(x) for x in r["links"]]
    print_links(links); print()
    if not CLI_MODE: pick_links(links)


# ── IBAN ──
IBAN_LENGTHS = {"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29, "CH": 21,
                "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27,
                "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IS": 26, "IT": 27,
                "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22,
                "MK": 19, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24,
                "RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TN": 24, "TR": 26, "UA": 29, "VG": 24, "XK": 20}
HU_BANKS = {"100": "Magyar Államkincstár", "101": "Budapest Bank (MBH)", "103": "MKB Bank (MBH)", "104": "K&H Bank",
            "107": "CIB Bank", "109": "UniCredit Bank", "116": "Erste Bank", "117": "OTP Bank", "120": "Raiffeisen Bank"}


def _hu_giro_ok(digits: str) -> bool:
    """Hungarian account number: every 8-digit block (and the 16-digit tail) ends in a 9-7-3-1 weighted check digit."""
    def block(b):
        w = (9, 7, 3, 1)
        return sum(int(c) * w[i % 4] for i, c in enumerate(b)) % 10 == 0
    return block(digits[:8]) and (block(digits[8:]) if len(digits) == 24 else True)


def iban_check(s: str) -> Optional[dict]:
    raw = re.sub(r"[\s-]", "", (s or "").upper())
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{8,30}", raw): return None
    cc = raw[:2]
    expected = IBAN_LENGTHS.get(cc)
    num = "".join(str(int(ch, 36)) for ch in raw[4:] + raw[:4])
    mod_ok = int(num) % 97 == 1
    out = {"iban": raw, "pretty": " ".join(raw[i:i + 4] for i in range(0, len(raw), 4)), "country": cc,
           "length_ok": expected == len(raw) if expected else None, "expected_length": expected,
           "checksum_ok": mod_ok, "bank": None, "account": None, "notes": []}
    if cc == "HU" and len(raw) == 28:
        acct = raw[4:]
        out["bank"] = HU_BANKS.get(acct[:3], f"bankkód: {acct[:3]}")
        out["account"] = f"{acct[:8]}-{acct[8:16]}" + (f"-{acct[16:]}" if acct[16:] != "00000000" else "")
        out["giro_ok"] = _hu_giro_ok(acct if acct[16:] != "00000000" else acct[:16])
        if not out["giro_ok"]: out["notes"].append("A magyar számlaszám belső ellenőrző számjegye hibás.")
    if expected is None: out["notes"].append("Ezt az országkódot nem ismerem (a hosszt nem tudom ellenőrizni).")
    elif not out["length_ok"]: out["notes"].append(f"Rossz hossz: {cc} IBAN {expected} karakter, ez {len(raw)}.")
    if not mod_ok: out["notes"].append("Az IBAN ellenőrzőösszege (mod 97) hibás: elírás vagy hamis szám.")
    out["valid"] = mod_ok and out["length_ok"] is not False and out.get("giro_ok", True)
    return out


def action_iban(s: Optional[str] = None):
    header()
    print(f"{C.BOLD}  IBAN-ELLENŐRZŐ{C.RESET} {C.GRAY}— ellenőrzőösszeg, ország, magyar bank és számlaszám{C.RESET}\n")
    if s is None:
        s = prompt("IBAN (0 = vissza):")
        if s in ("0", ""): return
    r = iban_check(s)
    if not r: err("Nem IBAN formátum (pl. HU42 1177 3016 1111 1018 0000 0000)."); pause(); return
    print(f"  {C.CYAN}IBAN:{C.RESET}     {r['pretty']}\n  {C.CYAN}Ország:{C.RESET}   {r['country']}")
    if r["bank"]: print(f"  {C.CYAN}Bank:{C.RESET}     {r['bank']}\n  {C.CYAN}Számla:{C.RESET}   {r['account']}")
    print()
    (ok if r["valid"] else err)("Érvényes IBAN." if r["valid"] else "ÉRVÉNYTELEN IBAN.")
    for n in r["notes"]: warn(n)
    pause()


# ── reverse image search ──
def _http_url_ok(u: str, need_path: bool = False) -> bool:
    """http(s) URL with a dotted host and no whitespace (no regex: linear on any input)."""
    if len(u) > 2000 or any(c.isspace() for c in u) or not u.lower().startswith(("http://", "https://")): return False
    try:
        p = urllib.parse.urlsplit(u)
    except ValueError:
        return False
    host = p.netloc.rpartition("@")[2]
    return "." in host.strip(".") and "/" not in host and (not need_path or len(p.path) > 1)

def reverse_image_links(url: str) -> Optional[List[Tuple[str, str]]]:
    u = refang((url or "").strip())
    if not _http_url_ok(u, need_path=True): return None
    q = urllib.parse.quote(u, safe="", errors="replace")
    return [("Google Lens", f"https://lens.google.com/uploadbyurl?url={q}"),
            ("Bing Vizuális keresés", f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{q}"),
            ("Yandex Képek (arcokra a legjobb)", f"https://yandex.com/images/search?rpt=imageview&url={q}"),
            ("TinEye (legrégebbi előfordulás)", f"https://tineye.com/search?url={q}"),
            ("SauceNAO (rajzok, anime)", f"https://saucenao.com/search.php?url={q}")]


def action_imgsearch(url: Optional[str] = None):
    header()
    print(f"{C.BOLD}  FORDÍTOTT KÉPKERESÉS{C.RESET} {C.GRAY}— egy kép URL-je 5 keresőben{C.RESET}\n")
    if url is None:
        url = prompt("Kép URL-je (0 = vissza):")
        if url in ("0", ""): return
    links = reverse_image_links(url)
    if not links: err("Adj meg egy http(s) kép-URL-t."); pause(); return
    print_links(links); print()
    if not CLI_MODE: pick_links(links)


# ── User-Agent ──
def parse_user_agent(ua: str) -> Optional[dict]:
    ua = " ".join((ua or "").split())[:1000]
    if not ua: return None
    low = ua.lower()
    bots = (("googlebot", "Googlebot (Google keresőrobot)"), ("bingbot", "Bingbot (Microsoft keresőrobot)"),
            ("yandexbot", "YandexBot"), ("duckduckbot", "DuckDuckBot"), ("baiduspider", "Baiduspider"),
            ("facebookexternalhit", "Facebook linkelőnézet"), ("twitterbot", "X/Twitter linkelőnézet"),
            ("gptbot", "GPTBot (OpenAI)"), ("claudebot", "ClaudeBot (Anthropic)"), ("ahrefsbot", "AhrefsBot (SEO)"),
            ("semrushbot", "SemrushBot (SEO)"), ("curl/", "curl (parancssor)"), ("wget/", "Wget (parancssor)"),
            ("python-requests", "Python requests (szkript)"), ("python-urllib", "Python urllib (szkript)"),
            ("go-http-client", "Go HTTP kliens (szkript)"), ("okhttp", "OkHttp (Android/Java kliens)"),
            ("sqlmap", "sqlmap (SQL-injection támadóeszköz!)"), ("nikto", "Nikto (sebezhetőség-szkenner!)"),
            ("nmap", "Nmap (szkenner!)"), ("masscan", "masscan (szkenner!)"), ("zgrab", "zgrab (internet-szkenner)"),
            ("headlesschrome", "Headless Chrome (automatizált böngésző)"), ("phantomjs", "PhantomJS (automatizált)"),
            ("selenium", "Selenium (automatizált)"), ("playwright", "Playwright (automatizált)"))
    bot = next((n for k, n in bots if k in low), None)
    browser = None
    for rx, name in ((r"Edg(?:e|A|iOS)?/(\d+)", "Microsoft Edge"), (r"OPR/(\d+)", "Opera"), (r"SamsungBrowser/(\d+)", "Samsung Internet"),
                     (r"YaBrowser/(\d+)", "Yandex Browser"), (r"Vivaldi/(\d+)", "Vivaldi"), (r"Firefox/(\d+)", "Firefox"),
                     (r"FxiOS/(\d+)", "Firefox (iOS)"), (r"CriOS/(\d+)", "Chrome (iOS)"), (r"Chrome/(\d+)", "Chrome"),
                     (r"Version/(\d+)[.\d]* (?:Mobile/\S+ )?Safari/", "Safari"), (r"MSIE (\d+)", "Internet Explorer"),
                     (r"Trident/.*rv:(\d+)", "Internet Explorer")):
        m = re.search(rx, ua)
        if m: browser = f"{name} {m.group(1)}"; break
    os_ = None
    for rx, fn in ((r"Windows NT 10\.0", lambda m: "Windows 10/11"), (r"Windows NT 6\.3", lambda m: "Windows 8.1"),
                   (r"Windows NT 6\.1", lambda m: "Windows 7"), (r"Windows NT (\d+\.\d+)", lambda m: f"Windows NT {m.group(1)}"),
                   (r"iPhone OS (\d+)_(\d+)", lambda m: f"iOS {m.group(1)}.{m.group(2)}"), (r"CPU OS (\d+)_(\d+)", lambda m: f"iPadOS {m.group(1)}.{m.group(2)}"),
                   (r"Android (\d+(?:\.\d+)?)", lambda m: f"Android {m.group(1)}"), (r"Mac OS X (\d+)[_.](\d+)", lambda m: f"macOS {m.group(1)}.{m.group(2)}"),
                   (r"CrOS", lambda m: "ChromeOS"), (r"Linux", lambda m: "Linux")):
        m = re.search(rx, ua)
        if m: os_ = fn(m); break
    android, mobile = "Android" in ua, "Mobile" in ua
    device = "telefon" if (android and mobile) or any(k in ua for k in ("iPhone", "Mobile Safari", "Windows Phone")) else \
        "tablet" if android or "iPad" in ua or "Tablet" in ua else ("asztali gép" if os_ else None)
    model = None
    m = re.search(r"Android [\d.]+; (?:[a-z]{2}[-_][A-Za-z]{2}; )?([^;)]{2,40}?)(?: Build/[^;)]*)?\)", ua)
    if m and m.group(1).strip() not in ("K", "wv", "Mobile"): model = m.group(1).strip()
    notes = []
    if bot: notes.append(f"Nem ember: {bot}.")
    if "Macintosh" in ua and "Mac OS X 10_15_7" in ua: notes.append("A macOS-verzió 10.15.7-re van rögzítve (a böngészők elrejtik a valódit).")
    if "Android 10; K)" in ua: notes.append("Csökkentett User-Agent: az Android-verzió és a típus el van rejtve.")
    if browser and "Internet Explorer" in browser: notes.append("Internet Explorer: 2022 óta nem támogatott.")
    return {"ua": ua, "browser": browser, "os": os_, "device": device, "model": model, "bot": bot, "notes": notes}


def action_useragent(ua: Optional[str] = None):
    header()
    print(f"{C.BOLD}  USER-AGENT ELEMZŐ{C.RESET} {C.GRAY}— böngésző, rendszer, eszköz, bot / szkenner{C.RESET}\n")
    if ua is None:
        ua = prompt("User-Agent szöveg (0 = vissza):")
        if ua in ("0", ""): return
    r = parse_user_agent(ua)
    if not r: err("Üres."); pause(); return
    for k, v in (("Böngésző", r["browser"]), ("Rendszer", r["os"]), ("Eszköz", r["device"]), ("Típus", r["model"]), ("Bot", r["bot"])):
        if v: print(f"  {C.CYAN}{k + ':':<10}{C.RESET} {v}")
    print()
    for n in r["notes"]: info(n)
    pause()


# ── evidence preservation (OpenArchive-style): hashes + metadata manifest, later re-verification, web archiving ──
EVIDENCE_SUFFIX = ".evidence.json"


def evidence_manifest(path: str, note: str = "", collector: str = "") -> dict:
    """SHA-256/SHA-1/MD5 + size, timestamps, EXIF and GPS of a file, as a JSON-able record of what was collected and when."""
    import datetime, hashlib
    st = os.stat(path)
    hs = {a: hashlib.new(a) for a in ("sha256", "sha1", "md5")}
    head = b""
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            if len(head) < 1 << 20: head += chunk[:(1 << 20) - len(head)]
            for h in hs.values(): h.update(chunk)
    ex = None
    if head[:2] == b"\xff\xd8" or head[:4] in (b"II*\0", b"MM\0*"):
        with open(path, "rb") as f:
            ex = parse_exif(f.read(64 * 1024 * 1024))
    iso = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat(timespec="seconds")
    return {"tool": f"The OSINT Vault v{VERSION}", "manifest_version": 1,
            "collected_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "collector": collector[:200], "note": note[:2000],
            "file": {"name": os.path.basename(path), "size": st.st_size, "modified_utc": iso(st.st_mtime)},
            "hashes": {k: h.hexdigest() for k, h in hs.items()},
            "exif": [list(x) for x in ex["fields"]] if ex else [],
            "gps": list(ex["gps"]) if ex and ex["gps"] else None}


def write_evidence(path: str, note: str = "", collector: str = "") -> Tuple[str, dict]:
    m = evidence_manifest(path, note, collector)
    out = path + EVIDENCE_SUFFIX
    with open(out, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=2)
    return out, m


def verify_evidence(manifest_path: str, file_path: Optional[str] = None) -> dict:
    """Re-hash the file a manifest describes: has it changed since it was collected?"""
    import hashlib
    try:
        with open(manifest_path, encoding="utf-8") as f:
            m = json.load(f)
        want = m["hashes"]["sha256"].lower()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        return {"error": f"Nem olvasható manifest: {e}"}
    if file_path is None:
        file_path = manifest_path[:-len(EVIDENCE_SUFFIX)] if manifest_path.endswith(EVIDENCE_SUFFIX) else \
            os.path.join(os.path.dirname(manifest_path), str(m.get("file", {}).get("name", "")))
    if not os.path.isfile(file_path): return {"error": f"Nincs meg a fájl: {file_path}"}
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return {"file": file_path, "intact": h.hexdigest() == want, "expected": want, "actual": h.hexdigest(),
            "collected_utc": m.get("collected_utc"), "note": m.get("note", "")}


def archive_links(url: str) -> Optional[List[Tuple[str, str]]]:
    """Where to make (and look for) an independent, timestamped copy of a web page."""
    u = refang((url or "").strip())
    if not _http_url_ok(u): return None
    q = urllib.parse.quote(u, safe="", errors="replace")
    return [("Wayback Machine – mentés MOST", f"https://web.archive.org/save/{u}"),
            ("Wayback Machine – korábbi mentések", f"https://web.archive.org/web/*/{u}"),
            ("archive.today – mentés", f"https://archive.ph/?url={q}"),
            ("archive.today – korábbi mentések", f"https://archive.ph/{u}"),
            ("Ghostarchive (videók is)", f"https://ghostarchive.org/search?term={q}"),
            ("Google cache-helyettesítő (Bing cache)", f"https://www.bing.com/search?q=url:{q}"),
            ("Perma.cc (jogi hivatkozásokhoz)", "https://perma.cc/")]


def action_evidence(path: Optional[str] = None, note: Optional[str] = None):
    header()
    print(f"{C.BOLD}  BIZONYÍTÉK-MENTÉS{C.RESET} {C.GRAY}— hash + metaadat manifest, hogy később igazolható legyen: nem változott{C.RESET}\n")
    while path is None:
        v = prompt("Fájl (kép, videó, PDF, hang…) elérési útja (0 = vissza):").strip('"\'')
        if v in ("0", ""): return
        if os.path.isfile(v): path = v
        else: warn("Nincs ilyen fájl.")
    if note is None and not CLI_MODE:
        note = prompt("Rövid leírás (mi ez, hol készült; Enter = kihagy):")
    try:
        out, m = write_evidence(path, note or "")
    except OSError as e:
        err(str(e)); pause(); return
    print(f"  {C.CYAN}Fájl:{C.RESET}      {m['file']['name']} ({m['file']['size']:,} bájt)".replace(",", " "))
    print(f"  {C.CYAN}Gyűjtve:{C.RESET}   {m['collected_utc']} (UTC)")
    for k, v in m["hashes"].items(): print(f"  {C.CYAN}{k.upper() + ':':<10}{C.RESET} {v}")
    if m["gps"]: print(f"  {C.CYAN}GPS:{C.RESET}       {m['gps'][0]}, {m['gps'][1]}")
    if m["exif"]: print(f"  {C.CYAN}EXIF:{C.RESET}      {len(m['exif'])} mező mentve")
    print()
    ok(f"Manifest mentve: {out}")
    info(f"Ellenőrzés később: python dork.py --verify {out}")
    info("Tipp: a SHA-256-ot küldd el magadnak e-mailben vagy tedd fel nyilvánosan – így a dátum is igazolható.")
    pause()


def action_archive(url: Optional[str] = None):
    header()
    print(f"{C.BOLD}  WEBOLDAL ARCHIVÁLÁSA{C.RESET} {C.GRAY}— független, időbélyeges másolat, mielőtt törlik{C.RESET}\n")
    if url is None:
        url = prompt("Oldal URL-je (0 = vissza):")
        if url in ("0", ""): return
    links = archive_links(url)
    if not links: err("Adj meg egy http(s) URL-t."); pause(); return
    print_links(links); print()
    info("A mentés után másold ki az archív linket a nyomozási naplóba (--note).")
    if not CLI_MODE: pick_links(links)


# ── full domain report: every passive check at once, one Markdown document ──
def domain_report(domain: str, allow_private: bool = False) -> dict:
    import datetime
    r = _pool({"dns": (dns_records, domain), "mail": (mail_security, domain), "whois": (rdap_lookup, domain),
               "subs": (subdomains, domain), "wayback": (wayback, domain), "web": (web_check, "https://" + domain, allow_private)})
    sev = {"magas": 0, "közepes": 1, "alacsony": 2}
    key = []
    for part in ("web", "mail"):
        for f in r[part].get("findings", []) if "error" not in r[part] else []:
            if any(k["title"] == f["title"] for k in key): continue          # the website check repeats the DMARC finding
            key.append({"level": f["level"], "title": f["title"], "source": "weboldal" if part == "web" else "e-mail"})
    w = r["whois"]
    if "error" not in w:
        for kind, msg in w.get("notes", []):
            key.append({"level": "közepes", "title": msg, "source": "WHOIS"})
    s = r["subs"]
    if "error" not in s and s.get("interesting"):
        names = [x["name"] for x in s["subdomains"] if x["interesting"]][:8]
        key.append({"level": "alacsony", "title": f"{s['interesting']} érzékeny nevű aldomain: " + ", ".join(names), "source": "aldomainek"})
    wb = r["wayback"]
    if "error" not in wb and wb.get("files"):
        key.append({"level": "közepes", "title": f"{len(wb['files'])} archivált dokumentum / mentés / konfigurációs fájl a Wayback Machine-ben",
                    "source": "archívum"})
    key.sort(key=lambda f: sev.get(f["level"], 3))
    return {"domain": domain, "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "tool": f"The OSINT Vault v{VERSION}", "key_findings": key, "parts": r,
            "errors": {k: v["error"] for k, v in r.items() if isinstance(v, dict) and "error" in v}}


def report_markdown(rep: dict) -> str:
    """Readable report; every value is escaped so nothing from the target can inject Markdown/HTML."""
    esc = lambda v: re.sub(r"([\\`*_{}\[\]<>()#+!|])", r"\\\1", " ".join(str(v).split()))
    d, P = rep["domain"], rep["parts"]
    L = [f"# Domain-riport: {esc(d)}", "", f"Készült: {rep['generated_utc']} (UTC) · {esc(rep['tool'])} · csak nyilvános, passzív források", ""]
    L += ["## Legfontosabb megállapítások", ""]
    for f in rep["key_findings"]:
        L.append(f"- **{f['level'].upper()}** ({esc(f['source'])}): {esc(f['title'])}")
    if not rep["key_findings"]: L.append("- Nem találtam ellenőrzött hibát.")
    w = P["whois"]
    L += ["", "## Regisztráció (RDAP)", ""]
    if "error" in w: L.append(f"_Nem sikerült: {esc(w['error'])}_")
    else:
        for k, v in (("Regisztrátor", w.get("registrar")), ("Tulajdonos", w.get("registrant")), ("Regisztrálva", w["events"].get("registration")),
                     ("Kor (nap)", w.get("age_days")), ("Lejár", w["events"].get("expiration")), ("Visszaélés-bejelentés", w.get("abuse")),
                     ("Névszerverek", ", ".join(w["nameservers"]))):
            if v not in (None, ""): L.append(f"- {k}: {esc(v)}")
    dn = P["dns"]
    L += ["", "## DNS", ""]
    if "error" in dn: L.append(f"_Nem sikerült: {esc(dn['error'])}_")
    else:
        L.append(f"- DNSSEC: {'igen' if dn['dnssec'] else 'nem'}")
        for t, vals in dn["records"].items():
            if vals: L.append(f"- {t}: " + "; ".join(esc(v) for v in vals[:12]))
    m = P["mail"]
    L += ["", "## E-mail-biztonság", ""]
    if "error" in m: L.append(f"_Nem sikerült: {esc(m['error'])}_")
    else:
        L.append(f"- MX: {esc(', '.join(m['mx']) or '–')}")
        L.append(f"- SPF: `{esc(m['spf'] or 'nincs')}`"); L.append(f"- DMARC: `{esc(m['dmarc'] or 'nincs')}`")
        for f in m["findings"]: L.append(f"- **{f['level'].upper()}**: {esc(f['title'])} — javítás: {esc(f['fix'])}")
    wc = P["web"]
    L += ["", "## Weboldal", ""]
    if "error" in wc: L.append(f"_Nem sikerült: {esc(wc['error'])}_")
    else:
        L.append(f"- Végső cím: {esc(wc['final_url'])} (HTTP {wc['status']}), értékelés: **{esc(wc['grade'])}** ({wc['score']}/100)")
        if wc.get("tech"): L.append("- Technológiák: " + ", ".join(esc(t["name"] if isinstance(t, dict) else t[0]) for t in wc["tech"]))
        for f in wc["findings"]:
            L.append(f"- **{f['level'].upper()}**: {esc(f['title'])}")
            L.append(f"  - bizonyíték: `{esc(f['evidence'])[:300]}`"); L.append(f"  - javítás: {esc(f['fix'])}")
        for p in wc["passed"]: L.append(f"- rendben: {esc(p)}")
    s = P["subs"]
    L += ["", "## Aldomainek (tanúsítvány-naplók)", ""]
    if "error" in s: L.append(f"_Nem sikerült: {esc(s['error'])}_")
    else:
        L.append(f"- Összesen {s['total']}, érvényes tanúsítvánnyal {s['active']}, érdekes {s['interesting']}")
        for x in s["subdomains"][:60]:
            L.append(f"- {'★ ' if x['interesting'] else ''}{esc(x['name'])}{'' if x['active'] else ' (lejárt)'}")
        if s["total"] > 60: L.append(f"- … és még {s['total'] - 60}")
    a = P["wayback"]
    L += ["", "## Archívum (Wayback Machine)", ""]
    if "error" in a: L.append(f"_Nem sikerült: {esc(a['error'])}_")
    else:
        if a.get("first"): L.append(f"- Első mentés: {a['first']['date']} – <{a['first']['url']}>")
        if a.get("last"): L.append(f"- Utolsó mentés: {a['last']['date']} – <{a['last']['url']}>")
        for f in a["files"][:40]: L.append(f"- {esc(f['date'])}: {esc(f['name'])} – <{f['url']}>")
    L += ["", "---", "_A riport kizárólag nyilvános forrásokból készült. Aktív vizsgálat csak saját vagy engedéllyel vizsgált rendszeren!_", ""]
    return "\n".join(L)


def action_report(domain: Optional[str] = None, out: Optional[str] = None):
    import datetime
    header()
    print(f"{C.BOLD}  TELJES DOMAIN-RIPORT{C.RESET} {C.GRAY}— WHOIS, DNS, e-mail, weboldal, aldomainek, archívum egyszerre{C.RESET}\n")
    if domain is None:
        v = prompt("Domain (0 = vissza):")
        if v in ("0", ""): return
        domain = normalize_domain(v)
        if not domain: err("Érvénytelen domain."); pause(); return
    info("Lekérdezés… (fél perc is lehet)")
    rep = domain_report(domain)
    md = report_markdown(rep)
    out = out or f"riport-{domain}-{datetime.date.today().isoformat()}.md"
    try:
        with open(out, "w", encoding="utf-8") as f: f.write(md)
    except OSError as e:
        err(str(e)); pause(); return
    print()
    for f in rep["key_findings"][:15]:
        (err if f["level"] == "magas" else warn if f["level"] == "közepes" else info)(f"[{f['source']}] {f['title']}")
    if not rep["key_findings"]: ok("Nem találtam ellenőrzött hibát.")
    for k, e in rep["errors"].items(): warn(f"{k}: nem sikerült ({e})")
    print(); ok(f"Riport mentve: {out}")
    pause()


# ── ID decoder: creation time hidden in platform IDs (snowflakes) ──
_ID_EPOCHS = (("Discord (felhasználó / üzenet / szerver)", 22, 1420070400000), ("X / Twitter (poszt, 2010 után regisztrált fiók)", 22, 1288834974657),
              ("Instagram (poszt / média)", 23, 1314220021721), ("TikTok (videó / fiók)", 32, None), ("Mastodon (poszt)", 16, 0))
_IG_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def decode_id(text: str) -> Optional[dict]:
    """Numeric IDs (or links that contain them) -> when they were created, per platform that uses time-based IDs."""
    import datetime
    t = (text or "").strip()[:500]
    hint, num = None, None
    m = re.search(r"(?:twitter|x)\.com/[^/\s]+/status(?:es)?/(\d{6,25})", t)
    if m: hint, num = "X / Twitter", int(m.group(1))
    m = m or None
    if num is None:
        m2 = re.search(r"tiktok\.com/@[^/\s]+/(?:video|photo)/(\d{6,25})", t)
        if m2: hint, num = "TikTok", int(m2.group(1))
    if num is None:
        m2 = re.search(r"discord(?:app)?\.com/channels/(?:\d+|@me)/(\d{6,25})(?:/(\d{6,25}))?", t)
        if m2: hint, num = "Discord", int(m2.group(2) or m2.group(1))
    if num is None:
        m2 = re.search(r"instagram\.com/(?:[^/\s]+/)?(?:p|reel|tv)/([A-Za-z0-9_-]{5,20})", t)
        if m2:
            n = 0
            for ch in m2.group(1)[:11]: n = n * 64 + _IG_ALPHA.index(ch)
            hint, num = "Instagram", n
    if num is None:
        if not re.fullmatch(r"\d{6,25}", t): return None
        num = int(t)
    if num >= 1 << 64: return None
    now = datetime.datetime.now(datetime.timezone.utc)
    rows = []
    for name, shift, epoch in _ID_EPOCHS:
        ms = (num >> shift) * 1000 if epoch is None else (num >> shift) + epoch
        try:
            dt = datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc)
        except (OverflowError, OSError, ValueError):
            continue
        if not (datetime.datetime(2006, 1, 1, tzinfo=datetime.timezone.utc) <= dt <= now + datetime.timedelta(days=1)): continue
        rows.append({"platform": name, "utc": dt.isoformat(timespec="milliseconds"), "match": bool(hint and name.startswith(hint))})
    rows.sort(key=lambda r: not r["match"])
    return {"id": str(num), "hint": hint, "rows": rows}


def action_idtime(text: Optional[str] = None):
    header()
    print(f"{C.BOLD}  ID → LÉTREHOZÁS IDEJE{C.RESET} {C.GRAY}— Discord, X/Twitter, Instagram, TikTok, Mastodon azonosítókból{C.RESET}\n")
    if text is None:
        text = prompt("Azonosító vagy link (0 = vissza):")
        if text in ("0", ""): return
    r = decode_id(text)
    if not r: err("Nem találtam idő-alapú azonosítót."); pause(); return
    print(f"  {C.CYAN}Azonosító:{C.RESET} {r['id']}" + (f"   {C.GRAY}(link alapján: {r['hint']}){C.RESET}" if r["hint"] else ""))
    for x in r["rows"]:
        print(f"  {C.GREEN if x['match'] else C.GRAY}{x['platform']:<48}{C.RESET} {x['utc']}")
    if not r["rows"]: warn("Egyik platform időformátumába sem illik (lehet sorszám-alapú azonosító).")
    elif not r["hint"]: info("A szám önmagában nem mondja meg a platformot: azt a sort nézd, ahonnan az azonosító származik.")
    pause()


# ── hidden text: invisible characters, look-alike letters, punycode ──
_INVISIBLE = {0x00AD: "lágy kötőjel", 0x034F: "kombináló elválasztó", 0x061C: "arab irányjel", 0x115F: "hangul kitöltő", 0x1160: "hangul kitöltő",
              0x17B4: "khmer magánhangzó", 0x17B5: "khmer magánhangzó", 0x180E: "mongol magánhangzó-elválasztó", 0x200B: "nulla szélességű szóköz",
              0x200C: "nulla szélességű nem-összekötő", 0x200D: "nulla szélességű összekötő", 0x200E: "balról-jobbra jel", 0x200F: "jobbról-balra jel",
              0x202A: "irány-beágyazás", 0x202B: "irány-beágyazás", 0x202C: "irány vége", 0x202D: "irány-felülírás", 0x202E: "JOBBRÓL-BALRA FELÜLÍRÁS",
              0x2060: "szóösszekötő", 0x2061: "láthatatlan függvény", 0x2062: "láthatatlan szorzás", 0x2063: "láthatatlan elválasztó",
              0x2064: "láthatatlan összeadás", 0x2066: "irány-elkülönítés", 0x2067: "irány-elkülönítés", 0x2068: "irány-elkülönítés",
              0x2069: "elkülönítés vége", 0x3164: "hangul kitöltő", 0xFEFF: "BOM / nulla szélességű", 0xFFA0: "hangul kitöltő"}
_CONFUSABLE = dict(zip("аеорсухіјѕԁԛԝАВЕКМНОРСТХІЈЅοΑΒΕΖΗΙΚΜΝΟΡΤΥΧνɑ０１２３４５６７８９",
                       "aeopcyxijsdqwABEKMHOPCTXIJSoABEZHIKMNOPTYXvα0123456789".replace("α", "a")))


def _script(ch: str) -> Optional[str]:
    import unicodedata
    if not ch.isalpha(): return None
    n = unicodedata.name(ch, "")
    for s in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC", "CJK", "HIRAGANA", "KATAKANA", "HANGUL", "THAI", "DEVANAGARI"):
        if n.startswith(s) or f" {s} " in f" {n} ": return s
    return "egyéb"


def inspect_text(text: str) -> dict:
    """Invisible / direction-override characters, hidden 'tag' text, mixed-script words, look-alikes and punycode."""
    import unicodedata
    t = (text or "")[:20000]
    invisible, tags = [], []
    for i, ch in enumerate(t):
        o = ord(ch)
        if 0xE0000 <= o <= 0xE007F:
            tags.append(chr(o - 0xE0000) if 0xE0020 <= o <= 0xE007E else "")
        elif o in _INVISIBLE or (unicodedata.category(ch) in ("Cf", "Co") and ch not in "\n\t\r"):
            invisible.append({"pos": i, "code": f"U+{o:04X}", "name": _INVISIBLE.get(o) or unicodedata.name(ch, "formázó karakter").lower()})
    mixed = []
    for m in re.finditer(r"\w{2,60}", t):
        w = m.group(0)
        scripts = {s for s in map(_script, w) if s}
        if len(scripts) > 1 and len(mixed) < 50:
            mixed.append({"word": w, "scripts": sorted(scripts), "looks_like": "".join(_CONFUSABLE.get(c, c) for c in w)})
    puny = []
    for m in re.finditer(r"[^\s/@:<>\"'(),;]{1,253}\.[^\s/@:<>\"'(),;]{2,63}", t):
        host = m.group(0).strip(".").lower()
        try:
            if "xn--" in host:
                puny.append({"ascii": host, "unicode": host.encode("ascii").decode("idna")})
            elif any(ord(c) > 127 for c in host):
                puny.append({"ascii": host.encode("idna").decode("ascii"), "unicode": host})
        except (UnicodeError, ValueError):
            pass
        if len(puny) >= 30: break
    clean = "".join(c for c in t if not (ord(c) in _INVISIBLE or 0xE0000 <= ord(c) <= 0xE007F or
                                       (unicodedata.category(c) in ("Cf", "Co") and c not in "\n\t\r")))
    warnings = []
    if any(x["code"] in ("U+202E", "U+202D") for x in invisible):
        warnings.append("Irány-felülírás (RLO): a szöveg / fájlnév másképp jelenik meg, mint ami valójában (pl. „kep[RLO]gpj.exe” kep-exe.jpg-nek látszik).")
    if tags: warnings.append("Rejtett „tag” karakterekkel elrejtett szöveg (ASCII-csempészés, pl. AI-promptok elrejtésére): " + "".join(tags)[:500])
    if mixed: warnings.append(f"{len(mixed)} szóban keveredik több ábécé (pl. cirill „а” a latin „a” helyett) – tipikus adathalász trükk.")
    if invisible and not tags: warnings.append(f"{len(invisible)} láthatatlan karakter (vízjel, nyomkövetés vagy szűrők kijátszása lehet).")
    return {"length": len(t), "invisible": invisible[:200], "invisible_total": len(invisible), "hidden_tag_text": "".join(tags),
            "mixed": mixed, "punycode": puny, "clean": clean if clean != t else None, "warnings": warnings}


def action_textinspect(text: Optional[str] = None):
    header()
    print(f"{C.BOLD}  REJTETT SZÖVEG-VIZSGÁLÓ{C.RESET} {C.GRAY}— láthatatlan karakterek, hasonmás betűk, punycode{C.RESET}\n")
    if text is None:
        text = prompt("Szöveg, név vagy domain (0 = vissza):")
        if text in ("0", ""): return
    r = inspect_text(text)
    for w in r["warnings"]: warn(w)
    for x in r["invisible"][:30]: print(f"  {C.GRAY}{x['pos']:>5}.{C.RESET} {x['code']}  {x['name']}")
    for x in r["mixed"][:20]: print(f"  {C.YELLOW}{x['word']}{C.RESET} → {', '.join(x['scripts'])}  {C.GRAY}(úgy néz ki, mint: {x['looks_like']}){C.RESET}")
    for x in r["punycode"]: print(f"  {C.CYAN}{x['unicode']}{C.RESET} = {x['ascii']}")
    if r["clean"] is not None: print(f"\n  {C.BOLD}Megtisztítva:{C.RESET} {r['clean']}")
    if not (r["warnings"] or r["punycode"]): ok("Nincs benne rejtett vagy megtévesztő karakter.")
    pause()


# ── self-update (terminal use; the Docker image is updated by deploy/update.sh) ──
UPDATE_URL = "https://raw.githubusercontent.com/kicsiafaszom6-tech/osint-dork-generator/main/dork.py"


def _ver(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def check_update() -> dict:
    """Fetch the newest dork.py from main and validate it -> {"local", "remote", "status", "code"} or {"error"}.
    status: "same" | "newer" | "older"."""
    body, e = _http_get(UPDATE_URL, timeout=20, limit=3000000, cache=False)
    if e: return {"error": e}
    try:
        src = body.decode("utf-8")
        compile(src, "dork.py", "exec")
    except (UnicodeDecodeError, SyntaxError, ValueError):
        return {"error": "A letöltött fájl hibás, nem telepítem."}
    m = re.search(r'^VERSION = "([0-9][0-9.]{0,19})"\r?$', src, re.M)
    if not m or "def main(" not in src: return {"error": "A letöltött fájl nem az OSINT Vault, nem telepítem."}
    try:
        with open(os.path.abspath(__file__), "rb") as f:
            same = f.read().replace(b"\r\n", b"\n") == body.replace(b"\r\n", b"\n")   # git on Windows: CRLF
    except OSError:
        same = False
    status = "same" if same else "newer" if _ver(m.group(1)) >= _ver(VERSION) else "older"
    return {"local": VERSION, "remote": m.group(1), "status": status, "code": body}


def self_update(path: Optional[str] = None) -> Tuple[bool, str]:
    r = check_update()
    if "error" in r: return False, r["error"]
    if r["status"] == "same": return True, f"Naprakész (v{VERSION})."
    if r["status"] == "older": return False, f"A GitHubon lévő v{r['remote']} régebbi, mint a tiéd (v{VERSION}): nem írom felül."
    path = path or os.path.abspath(__file__)
    try:
        shutil.copy2(path, path + ".bak")
        tmp = path + ".new"
        with open(tmp, "wb") as f: f.write(r["code"])
        os.replace(tmp, path)
    except OSError as e:
        return False, f"Nem tudom felülírni ({e.strerror or e}). Dockerben a szerver magától frissül."
    return True, f"Frissítve: v{VERSION} → v{r['remote']}. Indítsd újra a programot. (Előző verzió: {os.path.basename(path)}.bak)"


def action_update():
    header()
    print(f"{C.BOLD}  FRISSÍTÉS{C.RESET} {C.GRAY}— a legújabb, minden tesztet teljesítő verzió a GitHubról{C.RESET}\n")
    print(f"  {C.GRAY}Ellenőrzés…{C.RESET}")
    r = check_update()
    if "error" in r: err(r["error"]); pause(); return
    if r["status"] == "same": ok(f"Naprakész (v{VERSION})."); pause(); return
    if r["status"] == "older": info(f"A GitHubon v{r['remote']} van, a tiéd v{VERSION}: nincs mit frissíteni."); pause(); return
    info(f"Új verzió érhető el: v{VERSION} → v{r['remote']}")
    if CLI_MODE or prompt("Telepítsem? (i/n):").lower().startswith("i"):
        done, msg = self_update()
        (ok if done else err)(msg)
    pause()


# ══════════════════════════════════════════════════════
# WEB — built-in web interface (python dork.py --serve)
# ══════════════════════════════════════════════════════
WEB_PAGE = r"""<!DOCTYPE html>
<html lang="hu">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>The OSINT Vault — Dork Generator</title>
<meta name="theme-color" content="#0b1017" media="(prefers-color-scheme: dark)">
<meta name="theme-color" content="#f6f8fb" media="(prefers-color-scheme: light)">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" type="image/png" href="/icon-192.png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<style>
:root{
  --bg:#0b1017;--surface:#111821;--surface-2:#16202c;--code-bg:#0d141c;
  --line:#213041;--line-strong:#2d4157;--text:#e6edf5;--mute:#8a9bb0;--faint:#5d6e82;
  --accent:#38bdf8;--accent-ink:#04121c;--accent-soft:rgba(56,189,248,.12);
  --ok:#4ade80;--warn:#fbbf24;--err:#f87171;
  --radius:12px;--shadow:0 1px 0 rgba(255,255,255,.03) inset,0 8px 24px -16px rgba(0,0,0,.6);
  --mono:ui-monospace,"SF Mono","JetBrains Mono",Consolas,"Liberation Mono",monospace;
  color-scheme:dark;
}
@media (prefers-color-scheme: light){
  :root{
    --bg:#f6f8fb;--surface:#ffffff;--surface-2:#f0f4f8;--code-bg:#f3f7fb;
    --line:#dde5ee;--line-strong:#c7d3e0;--text:#0f1a26;--mute:#566577;--faint:#8494a6;
    --accent:#0284c7;--accent-ink:#ffffff;--accent-soft:rgba(2,132,199,.10);
    --ok:#15803d;--warn:#b45309;--err:#b91c1c;
    --shadow:0 1px 2px rgba(15,26,38,.06),0 8px 24px -18px rgba(15,26,38,.25);
    color-scheme:light;
  }
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;
  background:var(--bg);color:var(--text);min-height:100vh}
svg.i{width:18px;height:18px;flex:none;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:8px}
[hidden]{display:none!important}

/* ── top bar ── */
.top{position:sticky;top:0;z-index:20;
  padding:12px 20px;padding-top:max(12px,env(safe-area-inset-top));
  background:var(--bg);background:color-mix(in srgb,var(--bg) 86%,transparent);backdrop-filter:blur(10px);
  border-bottom:1px solid var(--line)}
.top-in{display:flex;align-items:center;gap:14px;max-width:1140px;margin:0 auto}
.brand{display:flex;align-items:center;gap:10px;min-width:0}
.logo{width:34px;height:34px;border-radius:10px;display:grid;place-items:center;
  background:var(--accent-soft);color:var(--accent);flex:none}
.logo svg{width:20px;height:20px;stroke-width:2.2}
.brand b{display:block;font-size:15px;letter-spacing:.06em;white-space:nowrap}
.brand small{display:block;color:var(--mute);font-size:12px;white-space:nowrap}
.engine{margin-left:auto;display:flex;align-items:center;gap:8px;color:var(--mute);font-size:13px}
.engine select{width:auto;min-width:132px;padding:7px 30px 7px 10px}

/* ── layout ── */
.layout{display:grid;grid-template-columns:220px minmax(0,1fr);max-width:1180px;margin:0 auto;padding:0 20px}
nav.side{position:sticky;top:59px;align-self:start;height:calc(100vh - 59px);overflow-y:auto;
  padding:18px 12px 24px 0;border-right:1px solid var(--line)}
.nav-group{color:var(--faint);font-size:11px;font-weight:600;letter-spacing:.09em;text-transform:uppercase;
  margin:16px 10px 6px}
.nav-group:first-child{margin-top:2px}
nav.side button{display:flex;align-items:center;gap:10px;width:100%;margin:1px 0;padding:8px 10px;
  border:0;border-radius:9px;background:transparent;color:var(--mute);font:inherit;font-size:14px;
  text-align:left;cursor:pointer}
nav.side button:hover{background:var(--surface-2);color:var(--text)}
nav.side button[aria-selected=true]{background:var(--accent-soft);color:var(--accent);font-weight:600}
main{padding:22px 28px 48px;min-width:0}
.menu-btn{display:none}
.scrim{display:none}

/* ── breadcrumb ── */
.crumb{display:flex;align-items:center;gap:6px;flex-wrap:wrap;color:var(--faint);font-size:13px;margin:0 0 10px}
.crumb button{border:0;background:none;padding:0;font:inherit;color:var(--mute);cursor:pointer}
.crumb button:hover{color:var(--accent);text-decoration:underline}
.crumb .sep{opacity:.6}
.crumb b{color:var(--mute);font-weight:500}

/* ── home ── */
.hero{padding:6px 0 8px;max-width:760px}
.hero h1{margin:0;font-size:28px;line-height:1.2;letter-spacing:-.02em}
.hero p{margin:8px 0 18px;color:var(--mute);max-width:64ch}
.home-search{position:relative;max-width:520px}
.home-search svg{position:absolute;left:12px;top:50%;width:18px;height:18px;transform:translateY(-50%);color:var(--faint)}
.home-search input{padding-left:40px;height:46px;font-size:15px;border-radius:12px}
.group{margin:28px 0 0}
.group-head{display:flex;align-items:baseline;gap:10px;margin:0 0 12px;flex-wrap:wrap}
.group-head h2{margin:0;font-size:17px}
.group-head span{color:var(--mute);font-size:13.5px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px}
.tile{display:flex;gap:12px;align-items:flex-start;text-align:left;width:100%;padding:14px;border-radius:var(--radius);
  background:var(--surface);border:1px solid var(--line);box-shadow:var(--shadow);color:var(--text);font:inherit;cursor:pointer;
  transition:border-color .15s,transform .15s}
.tile:hover{border-color:var(--accent);transform:translateY(-1px)}
.tile:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.tile .ic{width:38px;height:38px;flex:none;border-radius:10px;display:grid;place-items:center;background:var(--accent-soft);color:var(--accent)}
.tile .ic svg{width:20px;height:20px}
.tile b{display:block;font-size:14.5px;font-weight:600}
.tile small{display:block;color:var(--mute);font-size:13px;margin-top:2px;line-height:1.4}
.chips{display:flex;gap:8px;flex-wrap:wrap}
.chip{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border-radius:99px;border:1px solid var(--line-strong);
  background:var(--surface);color:var(--text);font:inherit;font-size:13.5px;cursor:pointer}
.chip svg{width:15px;height:15px;color:var(--accent)}
.chip:hover{border-color:var(--accent);color:var(--accent)}

/* ── website check ── */
.inline{display:flex;gap:8px}
.inline input{flex:1;min-width:0}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
.btn.primary:hover{filter:brightness(1.08);color:var(--accent-ink)}
.btn[disabled]{opacity:.6;cursor:wait}
.grade{display:flex;align-items:center;gap:14px}
.grade .g{width:54px;height:54px;flex:none;border-radius:14px;display:grid;place-items:center;font-size:28px;font-weight:700}
.grade .g.A,.grade .g.B{background:color-mix(in srgb,var(--ok) 18%,transparent);color:var(--ok)}
.grade .g.C,.grade .g.D{background:color-mix(in srgb,var(--warn) 18%,transparent);color:var(--warn)}
.grade .g.F{background:color-mix(in srgb,var(--err) 18%,transparent);color:var(--err)}
.finding{border-left:4px solid var(--mute)}
.finding.magas{border-left-color:var(--err)}.finding.közepes{border-left-color:var(--warn)}.finding.alacsony{border-left-color:var(--accent)}
.lvl{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11.5px;font-weight:700;letter-spacing:.04em;margin-right:6px;vertical-align:1px}
.lvl.magas{background:color-mix(in srgb,var(--err) 18%,transparent);color:var(--err)}
.lvl.közepes{background:color-mix(in srgb,var(--warn) 18%,transparent);color:var(--warn)}
.lvl.alacsony{background:var(--accent-soft);color:var(--accent)}

nav.side a.logout{display:flex;align-items:center;gap:10px;margin-top:14px;padding:9px 12px;border-radius:10px;color:var(--mute);text-decoration:none;font-size:14.5px}
nav.side a.logout[hidden]{display:none}
nav.side a.logout:hover{background:var(--accent-soft);color:var(--accent)}
.tag{display:inline-block;padding:1px 7px;border-radius:99px;font:600 11px/1.6 var(--sans,system-ui);margin-left:6px;white-space:nowrap;
  background:var(--accent-soft);color:var(--accent)}
.tag.warn{background:color-mix(in srgb,var(--warn) 18%,transparent);color:var(--warn)}
pre.report{max-height:60vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
.meter{height:8px;border-radius:4px;background:var(--line);overflow:hidden;margin:4px 0 12px}
.meter span{display:block;height:100%;width:20%;background:var(--err);transition:width .2s}
.meter[data-score="1"] span{width:40%}.meter[data-score="2"] span{width:60%;background:var(--warn)}
.meter[data-score="3"] span{width:80%;background:var(--ok,#22c55e)}.meter[data-score="4"] span{width:100%;background:var(--ok,#22c55e)}
.tag.ok{background:color-mix(in srgb,var(--ok,#22c55e) 18%,transparent);color:var(--ok,#22c55e)}
.tag.dim{background:transparent;color:var(--faint);border:1px solid var(--line)}
.links > .lrow{flex-wrap:wrap}
.links > .lrow a{color:var(--accent);text-decoration:none}
.links > .lrow a::after{margin-left:6px}
.links > .lrow .meta{margin-left:auto;color:var(--faint);font-size:12px}
.stats{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}
.stat{flex:1 1 120px;border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:var(--panel,transparent)}
.stat b{display:block;font-size:22px;color:var(--text)}
.stat span{color:var(--mute);font-size:12.5px}
.update-bar{position:fixed;left:50%;bottom:16px;transform:translateX(-50%);z-index:60;display:flex;gap:12px;align-items:center;
  padding:10px 14px;border-radius:12px;background:var(--accent);color:var(--accent-ink);box-shadow:0 8px 30px rgba(0,0,0,.35);
  font-weight:600;max-width:calc(100vw - 24px)}
.update-bar button{border:0;border-radius:8px;padding:7px 12px;font:inherit;cursor:pointer;background:var(--accent-ink);color:var(--accent)}

/* ── tappable result links ── */
.links{display:flex;flex-direction:column;margin:6px 0 0;border:1px solid var(--line);border-radius:8px;background:var(--code-bg);overflow:hidden}
.links > *{display:flex;align-items:center;gap:8px;padding:9px 10px;font:13.5px/1.4 var(--mono);color:var(--text);
  overflow-wrap:anywhere;border-top:1px solid var(--line);text-decoration:none}
.links > *:first-child{border-top:0}
.links a{color:var(--accent)}
.links a::after{content:"↗";margin-left:auto;padding-left:8px;color:var(--faint)}
.links a:hover,.links a:focus-visible{background:var(--accent-soft)}
.links a:visited{color:color-mix(in srgb,var(--accent) 65%,var(--mute))}
a.inl{color:var(--accent);overflow-wrap:anywhere}
.caution{display:flex;gap:6px;align-items:flex-start;color:var(--mute);font-size:13px;margin:6px 0 10px}
.caution::before{content:"!";flex:none;width:16px;height:16px;margin-top:1px;border-radius:50%;display:grid;place-items:center;
  background:color-mix(in srgb,var(--warn) 22%,transparent);color:var(--warn);font-size:11px;font-weight:700}

/* ── section header ── */
.sec-head{margin:0 0 18px}
.sec-head h2{margin:0;font-size:22px;line-height:1.25;letter-spacing:-.01em}
.sec-head p{margin:4px 0 0;color:var(--mute);max-width:62ch}

/* ── form controls ── */
label{display:block;color:var(--mute);font-size:12.5px;font-weight:500;margin:0 0 5px}
input,select,textarea{width:100%;background:var(--surface);color:var(--text);border:1px solid var(--line-strong);
  border-radius:10px;padding:10px 12px;font:inherit;transition:border-color .15s,box-shadow .15s}
textarea{font:14px/1.5 var(--mono);resize:vertical;min-height:96px}
input::placeholder,textarea::placeholder{color:var(--faint)}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
select{appearance:none;-webkit-appearance:none;cursor:pointer;
  background-image:linear-gradient(45deg,transparent 50%,var(--mute) 50%),linear-gradient(135deg,var(--mute) 50%,transparent 50%);
  background-position:calc(100% - 15px) 50%,calc(100% - 10px) 50%;background-size:5px 5px;background-repeat:no-repeat}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px 14px}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:16px;box-shadow:var(--shadow);margin-bottom:14px}
.seg{display:inline-flex;padding:3px;background:var(--surface-2);border:1px solid var(--line);border-radius:10px;margin:12px 0 2px}
.seg label{margin:0;display:flex;align-items:center;gap:6px;padding:6px 14px;border-radius:8px;color:var(--mute);
  font-size:14px;cursor:pointer}
.seg input{position:absolute;opacity:0;width:1px;height:1px}
.seg label:has(input:checked){background:var(--surface);color:var(--text);box-shadow:var(--shadow)}
.seg label:has(input:focus-visible){outline:2px solid var(--accent)}

/* ── buttons ── */
.btn{display:inline-flex;align-items:center;gap:6px;padding:8px 14px;border-radius:9px;border:1px solid var(--line-strong);
  background:var(--surface);color:var(--text);font:inherit;font-size:14px;font-weight:500;text-decoration:none;cursor:pointer;
  transition:background .15s,border-color .15s,color .15s}
.btn:hover{border-color:var(--accent);color:var(--accent)}
.btn.small{padding:5px 11px;font-size:13px;border-radius:8px}
.acts .btn:first-child.small{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
.acts .btn:first-child.small:hover{filter:brightness(1.08);color:var(--accent-ink)}
.btn[aria-pressed=true]{color:var(--warn);border-color:color-mix(in srgb,var(--warn) 50%,var(--line-strong))}
.acts{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}

/* ── cards ── */
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:12px 14px;margin:0 0 10px;
  box-shadow:var(--shadow);transition:border-color .15s}
.card:hover{border-color:var(--line-strong)}
.card > div:first-child:not(.desc){font-weight:600}
code{display:block;font:13.5px/1.5 var(--mono);color:var(--accent);background:var(--code-bg);border:1px solid var(--line);
  border-radius:8px;padding:8px 10px;margin:4px 0 2px;overflow-wrap:anywhere}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:6px 0 0;font:13px/1.55 var(--mono);color:var(--accent);
  background:var(--code-bg);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.desc{color:var(--mute);font-size:13.5px;margin-top:4px}
.issues{list-style:none;margin:8px 0 0;padding:0}
.issues li{font-size:13.5px;padding:3px 0 3px 22px;position:relative}
.issues li::before{content:"";position:absolute;left:4px;top:9px;width:8px;height:8px;border-radius:50%;background:var(--mute)}
.issues li.error::before{background:var(--err)}.issues li.warn::before{background:var(--warn)}.issues li.ok::before{background:var(--ok)}
.risk{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12.5px;font-weight:600;margin-left:8px;vertical-align:2px}
.risk.alacsony{background:color-mix(in srgb,var(--ok) 18%,transparent);color:var(--ok)}
.risk.közepes{background:color-mix(in srgb,var(--warn) 18%,transparent);color:var(--warn)}
.risk.magas{background:color-mix(in srgb,var(--err) 18%,transparent);color:var(--err)}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px;align-items:baseline}
.kv .k{color:var(--mute);font-size:13px;font-weight:400}
.kv .v{font:13.5px/1.5 var(--mono);overflow-wrap:anywhere}
.cat{display:flex;align-items:center;gap:8px;color:var(--text);font-weight:600;font-size:13px;letter-spacing:.04em;
  text-transform:uppercase;margin:22px 0 10px}
.cat::after{content:"";flex:1;height:1px;background:var(--line)}
.list{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:0 12px;align-items:start}
.list > .cat{grid-column:1/-1}

/* ── messages ── */
.msg{min-height:1.4em;margin:12px 0 4px;font-size:13.5px;color:var(--warn);overflow-wrap:anywhere}
.msg:empty{min-height:0;margin:6px 0 0}
.msg.okmsg{color:var(--mute)}
.note{color:var(--mute);font-size:13px;margin:10px 0 0;display:flex;gap:6px;align-items:flex-start}
.note svg{width:15px;height:15px;margin-top:2px;color:var(--faint)}

/* ── knowledge base ── */
details{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);margin:0 0 10px;box-shadow:var(--shadow);overflow:hidden}
summary{cursor:pointer;padding:12px 14px;font-weight:600;list-style:none;display:flex;gap:10px;align-items:baseline}
summary::-webkit-details-marker{display:none}
summary::before{content:"";width:7px;height:7px;flex:none;border-right:2px solid var(--mute);border-bottom:2px solid var(--mute);
  transform:rotate(-45deg);transition:transform .15s;align-self:center}
details[open] > summary::before{transform:rotate(45deg)}
summary small{color:var(--mute);font-weight:400;font-size:12.5px;margin-left:auto;text-align:right}
details .item{padding:10px 14px 10px 31px;border-top:1px solid var(--line)}
details .item a{color:var(--accent);font-size:13px;overflow-wrap:anywhere;text-decoration:none}
details .item a:hover{text-decoration:underline}

footer{color:var(--faint);font-size:12px;margin-top:36px;padding-top:16px;border-top:1px solid var(--line)}

/* ── phones ── */
@media (max-width: 820px){
  .top{padding:10px 14px;padding-top:max(10px,env(safe-area-inset-top))}
  .brand small{display:none}
  .engine > span{display:none}
  .engine select{min-width:0}
  .layout{display:block;padding:0}
  .menu-btn{display:inline-flex;align-items:center;justify-content:center;flex:none;width:40px;height:40px;padding:0;border-radius:10px;
    border:1px solid var(--line-strong);background:var(--surface);color:var(--text);font:inherit;font-size:14px;font-weight:500;cursor:pointer}
  .menu-btn svg{width:18px;height:18px}
  .top-in{gap:10px}
  .brand{min-width:0;flex:1}
  .brand > div{min-width:0}
  .brand b{overflow:hidden;text-overflow:ellipsis}
  .logo{display:none}
  nav.side{position:fixed;z-index:40;top:0;left:0;width:min(86vw,320px);height:100vh;height:100dvh;
    align-self:auto;overscroll-behavior:contain;
    padding:max(16px,env(safe-area-inset-top)) 12px 24px;background:var(--bg);border-right:1px solid var(--line);
    box-shadow:0 0 40px rgba(0,0,0,.25);transform:translateX(-105%);transition:transform .2s ease;visibility:hidden}
  body.menu-open nav.side{transform:none;visibility:visible}
  .scrim{display:block;position:fixed;inset:0;z-index:30;background:rgba(0,0,0,.45)}
  .scrim[hidden]{display:none}
  body.menu-open{overflow:hidden}
  nav.side button{font-size:15px;padding:10px 10px}
  .hero h1{font-size:23px}
  .tiles{grid-template-columns:1fr}
  main{padding:18px 14px 40px}
  .sec-head h2{font-size:20px}
  .list{grid-template-columns:1fr}
}
@media (prefers-reduced-motion: reduce){*{transition:none!important}}
</style>
</head>
<body>
<svg width="0" height="0" style="position:absolute" aria-hidden="true">
  <symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></symbol>
  <symbol id="i-build" viewBox="0 0 24 24"><path d="M4 6h16M4 12h10M4 18h6"/><path d="m16 16 2 2 4-4"/></symbol>
  <symbol id="i-star" viewBox="0 0 24 24"><path d="m12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1-4.4-4.3 6.1-.9z"/></symbol>
  <symbol id="i-globe" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/></symbol>
  <symbol id="i-user" viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21c1.2-4 4.2-6 8-6s6.8 2 8 6"/></symbol>
  <symbol id="i-mail" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></symbol>
  <symbol id="i-code" viewBox="0 0 24 24"><path d="m8 7-5 5 5 5M16 7l5 5-5 5M14 4l-4 16"/></symbol>
  <symbol id="i-ops" viewBox="0 0 24 24"><path d="M5 4h4M7 4v16M5 20h4M14 8h6M14 12h6M14 16h4"/></symbol>
  <symbol id="i-book" viewBox="0 0 24 24"><path d="M4 5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2z"/><path d="M4 19V5M9 7h6"/></symbol>
  <symbol id="i-down" viewBox="0 0 24 24"><path d="M12 4v11M7 10l5 5 5-5M5 20h14"/></symbol>
  <symbol id="i-net" viewBox="0 0 24 24"><rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-2h12v2"/></symbol>
  <symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 3 4 6v6c0 4.5 3.4 8 8 9 4.6-1 8-4.5 8-9V6z"/><path d="m9 12 2 2 4-4"/></symbol>
  <symbol id="i-link" viewBox="0 0 24 24"><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/></symbol>
  <symbol id="i-hash" viewBox="0 0 24 24"><path d="M5 9h14M5 15h14M10 4 8 20M16 4l-2 16"/></symbol>
  <symbol id="i-phone" viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/></symbol>
  <symbol id="i-typo" viewBox="0 0 24 24"><path d="M4 18 9 5l5 13M6 13h6"/><path d="M15 15c1.5-2 3-2 4.5 0s3 2 4.5 0" transform="translate(-3 2)"/></symbol>
  <symbol id="i-image" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="m21 17-5-5-9 8"/></symbol>
  <symbol id="i-clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></symbol>
  <symbol id="i-note" viewBox="0 0 24 24"><path d="M5 3h10l4 4v14H5z"/><path d="M14 3v5h5M8 12h8M8 16h6"/></symbol>
  <symbol id="i-home" viewBox="0 0 24 24"><path d="m3 11 9-7 9 7"/><path d="M5 10v10h14V10M10 20v-6h4v6"/></symbol>
  <symbol id="i-menu" viewBox="0 0 24 24"><path d="M4 7h16M4 12h16M4 17h16"/></symbol>
  <symbol id="i-arrow" viewBox="0 0 24 24"><path d="M5 12h14M13 6l6 6-6 6"/></symbol>
  <symbol id="i-scan" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="14" rx="2"/><path d="M3 8h18"/><circle cx="11" cy="13" r="2.5"/><path d="m13 15 2 2"/></symbol>
  <symbol id="i-tree" viewBox="0 0 24 24"><circle cx="12" cy="4.5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="12" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 6.5V17M12 11H5v6M12 11h7v6"/></symbol>
  <symbol id="i-archive" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="4" rx="1"/><path d="M5 8v11h14V8M10 12h4"/></symbol>
  <symbol id="i-robot" viewBox="0 0 24 24"><rect x="5" y="8" width="14" height="11" rx="2"/><path d="M12 4v4M9 13h.01M15 13h.01M9 16h6M3 12v3M21 12v3"/></symbol>
  <symbol id="i-dns" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01M11 7h6M11 17h6"/></symbol>
  <symbol id="i-mailsec" viewBox="0 0 24 24"><rect x="2" y="5" width="14" height="11" rx="2"/><path d="m2 7 7 5 7-5"/><path d="M19 11l3 1.2v2.6c0 2-1.3 3.6-3 4.2-1.7-.6-3-2.2-3-4.2v-2.6z"/></symbol>
  <symbol id="i-id" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2.2"/><path d="M5.5 16c.6-1.6 1.9-2.4 3.5-2.4s2.9.8 3.5 2.4M15 10h3M15 13h3"/></symbol>
  <symbol id="i-key" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3M18 5l2 2"/></symbol>
  <symbol id="i-pin" viewBox="0 0 24 24"><path d="M12 21s-7-6.2-7-11.5a7 7 0 0 1 14 0C19 14.8 12 21 12 21z"/><circle cx="12" cy="9.5" r="2.5"/></symbol>
  <symbol id="i-coin" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M9.5 8h4a2 2 0 0 1 0 4h-4m0 0h4.5a2 2 0 0 1 0 4H9.5zM9.5 8v8M11 6v2M11 16v2"/></symbol>
  <symbol id="i-bank" viewBox="0 0 24 24"><path d="M3 9 12 4l9 5M4 9h16M6 9v8M10 9v8M14 9v8M18 9v8M3 20h18"/></symbol>
  <symbol id="i-eye" viewBox="0 0 24 24"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></symbol>
  <symbol id="i-device" viewBox="0 0 24 24"><rect x="3" y="4" width="13" height="10" rx="1.5"/><rect x="17" y="8" width="5" height="12" rx="1"/><path d="M7 18h6M10 14v4"/></symbol>
  <symbol id="i-seal" viewBox="0 0 24 24"><path d="M12 3 5 6v5c0 4.5 3 8.3 7 10 4-1.7 7-5.5 7-10V6z"/><path d="m9 12 2 2 4-4"/></symbol>
  <symbol id="i-info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/></symbol>
</svg>

<header class="top"><div class="top-in">
  <button type="button" class="menu-btn" id="menu-btn" aria-controls="side" aria-expanded="false" aria-label="Menü"><svg class="i"><use href="#i-menu"/></svg></button>
  <div class="brand">
    <div class="logo"><svg class="i"><use href="#i-search"/></svg></div>
    <div><b>THE OSINT VAULT</b><small>Dork Generator · helyi futtatás</small></div>
  </div>
  <label class="engine"><span>Kereső</span><select id="engine" aria-label="Keresőmotor"></select></label>
</div></header>

<div class="layout">
<nav class="side" id="side" role="tablist" aria-label="Funkciók">
  <button data-tab="home" aria-selected="true" data-desc="Minden funkció egy helyen"><svg class="i"><use href="#i-home"/></svg>Áttekintés</button>
  <div class="nav-group" data-desc="Kész és saját keresések">Dorkok</div>
  <button data-tab="dorks" data-desc="28 kész Google-dork, egy domainre szabva"><svg class="i"><use href="#i-search"/></svg>Dork-könyvtár</button>
  <button data-tab="build" data-desc="Saját lekérdezés összerakása, hibák jelzése"><svg class="i"><use href="#i-build"/></svg>Builder és ellenőrző</button>
  <button data-tab="fav" data-desc="Az elmentett dorkjaid"><svg class="i"><use href="#i-star"/></svg>Kedvencek</button>
  <button data-tab="ops" data-desc="Mit tud a site:, filetype:, intitle: …"><svg class="i"><use href="#i-ops"/></svg>Operátorok</button>
  <div class="nav-group" data-desc="Egy célpontról: domain, személy, szám">Felderítés</div>
  <button data-tab="recon" data-desc="whois, DNS, tanúsítványok, archívum egy kattintással"><svg class="i"><use href="#i-globe"/></svg>Domain recon</button>
  <button data-tab="subs" data-desc="Aldomainek valódi tanúsítványokból (crt.sh)"><svg class="i"><use href="#i-tree"/></svg>Aldomainek</button>
  <button data-tab="archive" data-desc="Régi verziók és elfelejtett fájlok (Wayback)"><svg class="i"><use href="#i-archive"/></svg>Archívum</button>
  <button data-tab="robots" data-desc="Rejtett útvonalak a robots.txt-ből és a sitemapből"><svg class="i"><use href="#i-robot"/></svg>robots.txt + sitemap</button>
  <button data-tab="whois" data-desc="Ki regisztrálta, mikor, meddig – domain és IP"><svg class="i"><use href="#i-id"/></svg>WHOIS / RDAP</button>
  <button data-tab="dns" data-desc="A, MX, NS, TXT, CAA rekordok, DNSSEC"><svg class="i"><use href="#i-dns"/></svg>DNS-rekordok</button>
  <button data-tab="mailsec" data-desc="Hamisítható-e a feladó? SPF, DMARC, DKIM"><svg class="i"><use href="#i-mailsec"/></svg>E-mail-biztonság</button>
  <button data-tab="typo" data-desc="Megtévesztő, elgépelt domainváltozatok"><svg class="i"><use href="#i-typo"/></svg>Typosquatting</button>
  <button data-tab="user" data-desc="Ugyanaz a név 15 platformon"><svg class="i"><use href="#i-user"/></svg>Felhasználónév</button>
  <button data-tab="email" data-desc="Céges címformátumok egy névből"><svg class="i"><use href="#i-mail"/></svg>E-mail</button>
  <button data-tab="phone" data-desc="Ország, szolgáltató, írásmódok, keresések"><svg class="i"><use href="#i-phone"/></svg>Telefonszám</button>
  <button data-tab="ip" data-desc="Címtípus, hálózat-számítás, recon-linkek"><svg class="i"><use href="#i-net"/></svg>IP / CIDR</button>
  <div class="nav-group" data-desc="Amit már megtaláltál: linkek, fájlok, adatok">Elemzés</div>
  <button data-tab="webcheck" data-desc="Valódi hibák egy weboldalon, bizonyítékkal"><svg class="i"><use href="#i-scan"/></svg>Weboldal-ellenőrző</button>
  <button data-tab="ioc" data-desc="IP-k, domainek, hash-ek, CVE-k egy szövegből"><svg class="i"><use href="#i-shield"/></svg>IOC-kinyerő</button>
  <button data-tab="url" data-desc="Gyanús link? Adathalászat-jelek, kockázat"><svg class="i"><use href="#i-link"/></svg>URL-elemző</button>
  <button data-tab="exif" data-desc="Kép metaadatai: kamera, dátum, GPS"><svg class="i"><use href="#i-image"/></svg>EXIF</button>
  <button data-tab="hash" data-desc="MD5 / SHA fájlra vagy szövegre"><svg class="i"><use href="#i-hash"/></svg>Hash</button>
  <button data-tab="codec" data-desc="Base64, URL, hex, JWT dekódolása"><svg class="i"><use href="#i-code"/></svg>Kódolás</button>
  <button data-tab="time" data-desc="Unix, FILETIME, dátumok, időzónák"><svg class="i"><use href="#i-clock"/></svg>Időbélyeg</button>
  <div class="nav-group" data-desc="Ellenőrzés és bizonyítékok">Vizsgálat</div>
  <button data-tab="report" data-desc="Minden ellenőrzés egy domainre, letölthető riport"><svg class="i"><use href="#i-book"/></svg>Teljes domain-riport</button>
  <button data-tab="pw" data-desc="Erős-e, és kiszivárgott-e már valahol"><svg class="i"><use href="#i-key"/></svg>Jelszó-ellenőrző</button>
  <button data-tab="mh" data-desc="Honnan jött a levél valójában? Adathalász-jelek"><svg class="i"><use href="#i-mailsec"/></svg>E-mail fejléc</button>
  <button data-tab="geo" data-desc="Koordináta → 10 térkép, Plus Code, távolság"><svg class="i"><use href="#i-pin"/></svg>Koordináták</button>
  <button data-tab="crypto" data-desc="BTC, ETH, TRX … cím: érvényes-e, hol nézd meg"><svg class="i"><use href="#i-coin"/></svg>Kriptó-cím</button>
  <button data-tab="iban" data-desc="Bankszámlaszám ellenőrzése, magyar bank"><svg class="i"><use href="#i-bank"/></svg>IBAN</button>
  <button data-tab="img" data-desc="Hol szerepel még ez a kép? 5 kereső"><svg class="i"><use href="#i-eye"/></svg>Fordított képkeresés</button>
  <button data-tab="ua" data-desc="Böngésző, rendszer, eszköz – ember vagy bot?"><svg class="i"><use href="#i-device"/></svg>User-Agent</button>
  <button data-tab="idt" data-desc="Mikor készült a poszt / fiók? Discord, X, TikTok"><svg class="i"><use href="#i-clock"/></svg>ID → időpont</button>
  <button data-tab="txt" data-desc="Láthatatlan karakterek, cirill „a”, rejtett üzenet"><svg class="i"><use href="#i-eye"/></svg>Rejtett szöveg</button>
  <button data-tab="evid" data-desc="Hash + metaadat igazolás, oldal archiválása"><svg class="i"><use href="#i-seal"/></svg>Bizonyíték-mentés</button>
  <div class="nav-group" data-desc="Jegyzetek, háttértudás, mentés">Munka</div>
  <button data-tab="notes" data-desc="Időbélyeges nyomozási jegyzetek"><svg class="i"><use href="#i-note"/></svg>Napló</button>
  <button data-tab="ref" data-desc="Módszertan, eszközök, jogi háttér"><svg class="i"><use href="#i-book"/></svg>Tudástár</button>
  <button data-tab="export" data-desc="Dorkok letöltése txt / md / csv / json"><svg class="i"><use href="#i-down"/></svg>Export</button>
  <a class="logout" id="logout" href="/logout" hidden><svg class="i"><use href="#i-arrow"/></svg>Kilépés</a>
</nav>
<div class="scrim" id="scrim" hidden></div>

<main>
<div class="crumb" id="crumb" hidden></div>
<section id="tab-home">
  <div class="hero">
    <h1>Mit szeretnél kideríteni?</h1>
    <p>Nyílt forrású felderítés (OSINT) egy helyen: kész keresések, célpont-felderítés és elemző eszközök. Minden a te gépeden fut; a kereséseket a választott keresőben nyitja meg.</p>
    <div class="home-search"><svg class="i"><use href="#i-search"/></svg><input id="home-q" type="search" placeholder="Funkció keresése: telefonszám, kép, link, hash…" autocomplete="off" aria-label="Funkció keresése"></div>
  </div>
  <div id="recent"></div>
  <div id="home-groups"></div>
  <p class="msg" id="home-msg"></p>
</section>

<section id="tab-dorks" hidden>
  <div class="sec-head"><h2>Dork-könyvtár</h2>
    <p>28 válogatott Google-dork hat kategóriában. Adj meg egy domaint, és mindegyiket rászabja.</p></div>
  <div class="panel row">
    <div><label for="target">Cél domain (opcionális)</label><input id="target" placeholder="example.com" autocomplete="off" inputmode="url"></div>
    <div><label for="q">Szűrés</label><input id="q" type="search" placeholder="password, pdf, S3…" autocomplete="off"></div>
  </div>
  <p class="msg" id="dorks-msg"></p>
  <div class="list" id="dorks-list"></div>
</section>

<section id="tab-build" hidden>
  <div class="sec-head"><h2>Dork builder</h2>
    <p>Töltsd ki, amire szükséged van; a lekérdezés gépelés közben áll össze.</p></div>
  <form id="build-form" class="panel row" autocomplete="off">
    <div><label>site:</label><input name="site" placeholder="example.com"></div>
    <div><label>filetype:</label><input name="filetype" placeholder="pdf"></div>
    <div><label>intitle:</label><input name="intitle" placeholder="index of"></div>
    <div><label>inurl:</label><input name="inurl" placeholder="admin"></div>
    <div><label>"pontos kifejezés"</label><input name="phrase"></div>
    <div><label>OR alternatíva</label><input name="or_"></div>
    <div><label>kizárandó szavak (vesszővel)</label><input name="exclude"></div>
    <div><label>extra szöveg</label><input name="extra"></div>
  </form>
  <div class="card"><div class="desc">Eredmény</div><code id="build-out">—</code>
    <ul class="issues" id="build-issues"></ul>
    <div class="acts" id="build-acts" hidden></div></div>
  <div class="panel" style="margin-top:14px"><label for="lint-q">Meglévő lekérdezés ellenőrzése</label>
    <input id="lint-q" placeholder='pl. site: example.com cache:example.com "nyitott' autocomplete="off" spellcheck="false">
    <ul class="issues" id="lint-out"></ul></div>
</section>

<section id="tab-recon" hidden>
  <div class="sec-head"><h2>Domain recon</h2>
    <p>Passzív források egy domainhez: archívumok, tanúsítványok, DNS, technológiák. A célt nem éri forgalom.</p></div>
  <div class="panel"><label for="recon-domain">Domain</label><input id="recon-domain" placeholder="example.com" autocomplete="off" inputmode="url"></div>
  <p class="msg" id="recon-msg"></p><div class="list" id="recon-list"></div>
</section>

<section id="tab-user" hidden>
  <div class="sec-head"><h2>Felhasználónév</h2>
    <p>Profil-linkek 14 platformon. Csak linkeket készít, nem ellenőrzi, hogy a profil létezik-e.</p></div>
  <div class="panel"><label for="uname">Felhasználónév</label><input id="uname" placeholder="john_doe" autocomplete="off" autocapitalize="off"></div>
  <p class="msg" id="user-msg"></p><div class="list" id="user-list"></div>
</section>

<section id="tab-ops" hidden>
  <div class="sec-head"><h2>Operátorok</h2><p>A leggyakoribb keresőoperátorok példákkal.</p></div>
  <div class="list" id="ops-list"></div>
</section>

<section id="tab-email" hidden>
  <div class="sec-head"><h2>E-mail formátumok</h2>
    <p>Lehetséges céges címek egy névből (ékezetmentesítve), kereső dorkokkal. Nem ellenőrzi, hogy léteznek-e.</p></div>
  <div class="panel row">
    <div><label for="em-name">Név (Keresztnév Vezetéknév)</label><input id="em-name" placeholder="Péter Kovács" autocomplete="off"></div>
    <div><label for="em-domain">Domain</label><input id="em-domain" placeholder="example.com" autocomplete="off" inputmode="url"></div>
  </div>
  <p class="msg" id="em-msg"></p>
  <div id="em-out"></div>
</section>

<section id="tab-whois" hidden>
  <div class="sec-head"><h2>WHOIS / RDAP</h2>
    <p>Regisztrációs adatok a hivatalos RDAP-szolgáltatásokból: mikor regisztrálták (a nagyon új domain adathalász-jel), mikor jár le, ki a regisztrátor, hová lehet visszaélést bejelenteni. IP-címnél: a hálózat tulajdonosa és tartománya.</p></div>
  <form class="panel" id="whois-form"><label for="whois-q">Domain vagy IP-cím</label>
    <div class="inline"><input id="whois-q" placeholder="example.com · 8.8.8.8" autocomplete="off" spellcheck="false" inputmode="url">
      <button type="submit" class="btn primary" id="whois-go">Lekérdezés</button></div></form>
  <p class="msg" id="whois-msg"></p>
  <div id="whois-out"></div>
</section>

<section id="tab-dns" hidden>
  <div class="sec-head"><h2>DNS-rekordok</h2>
    <p>A domain összes fontos rekordja (A, AAAA, CNAME, MX, NS, TXT, CAA, SOA) és a DNSSEC-állapot, titkosított DNS-lekérdezéssel (DNS-over-HTTPS).</p></div>
  <form class="panel" id="dns-form"><label for="dns-q">Domain</label>
    <div class="inline"><input id="dns-q" placeholder="example.com" autocomplete="off" spellcheck="false" inputmode="url">
      <button type="submit" class="btn primary" id="dns-go">Lekérdezés</button></div></form>
  <p class="msg" id="dns-msg"></p>
  <div id="dns-out"></div>
</section>

<section id="tab-mailsec" hidden>
  <div class="sec-head"><h2>E-mail-biztonság</h2>
    <p>Küldhet-e bárki levelet a domain nevében? Az SPF, a DMARC és a szokásos DKIM-kulcsok ellenőrzése a DNS-ből, bizonyítékkal és javítási javaslattal.</p></div>
  <form class="panel" id="mailsec-form"><label for="mailsec-q">Domain</label>
    <div class="inline"><input id="mailsec-q" placeholder="example.com" autocomplete="off" spellcheck="false" inputmode="url">
      <button type="submit" class="btn primary" id="mailsec-go">Ellenőrzés</button></div></form>
  <p class="msg" id="mailsec-msg"></p>
  <div id="mailsec-out"></div>
</section>

<section id="tab-subs" hidden>
  <div class="sec-head"><h2>Aldomain-kereső</h2>
    <p>Minden aldomain, amelyre valaha nyilvános TLS-tanúsítványt adtak ki (certificate transparency, crt.sh). Valódi adat, nem találgatás: a ★ jelöli a gyakran érzékeny neveket (admin, dev, vpn, staging…).</p></div>
  <form class="panel" id="subs-form"><label for="subs-q">Domain</label>
    <div class="inline"><input id="subs-q" placeholder="example.com" autocomplete="off" spellcheck="false" inputmode="url">
      <button type="submit" class="btn primary" id="subs-go">Keresés</button></div></form>
  <p class="msg" id="subs-msg"></p>
  <div id="subs-out"></div>
</section>

<section id="tab-archive" hidden>
  <div class="sec-head"><h2>Archívum (Wayback Machine)</h2>
    <p>Mikor mentették először és utoljára, évenként egy mentés, és az archivált dokumentumok, mentések, konfigurációs fájlok – amiket az oldalról már levettek, de az archívum megőrzött.</p></div>
  <form class="panel" id="arch-form"><label for="arch-q">Domain</label>
    <div class="inline"><input id="arch-q" placeholder="example.com" autocomplete="off" spellcheck="false" inputmode="url">
      <button type="submit" class="btn primary" id="arch-go">Keresés</button></div></form>
  <p class="msg" id="arch-msg"></p>
  <div id="arch-out"></div>
</section>

<section id="tab-robots" hidden>
  <div class="sec-head"><h2>robots.txt + sitemap</h2>
    <p>Amit az oldal maga sorol fel: a keresők elől elrejtett útvonalak (Disallow) és a sitemap összes URL-je. A ★ az érdekes útvonalakat jelöli (admin, backup, config, api…).</p></div>
  <form class="panel" id="rob-form"><label for="rob-q">Weboldal</label>
    <div class="inline"><input id="rob-q" placeholder="example.com" autocomplete="off" spellcheck="false" inputmode="url">
      <button type="submit" class="btn primary" id="rob-go">Elemzés</button></div></form>
  <p class="msg" id="rob-msg"></p>
  <div id="rob-out"></div>
</section>

<section id="tab-typo" hidden>
  <div class="sec-head"><h2>Typosquatting</h2>
    <p>Egy domain elgépelt és megtévesztő változatai (kihagyott vagy felcserélt betű, hasonló karakter, más TLD …) adathalász-oldalak felderítéséhez. Nem kérdez le semmit: a regisztrációt whois / DNS ellenőrzi.</p></div>
  <div class="panel"><label for="typo-domain">Domain</label><input id="typo-domain" placeholder="example.com" autocomplete="off" spellcheck="false" inputmode="url"></div>
  <p class="msg" id="typo-msg"></p>
  <div class="acts" id="typo-acts"></div>
  <div id="typo-out"></div>
</section>

<section id="tab-phone" hidden>
  <div class="sec-head"><h2>Telefonszám</h2>
    <p>Ország, típus és szolgáltató-tipp (magyar számoknál), az összes szokásos írásmód és kereső dorkok. Nemzetközi (+36…) vagy 06-os formátum.</p></div>
  <div class="panel"><label for="phone-q">Telefonszám</label><input id="phone-q" placeholder="+36 30 123 4567 · 06-1-234-5678" autocomplete="off" spellcheck="false" inputmode="tel"></div>
  <p class="msg" id="phone-msg"></p>
  <div id="phone-out"></div>
</section>

<section id="tab-ip" hidden>
  <div class="sec-head"><h2>IP / CIDR</h2>
    <p>Cím típusa (publikus, privát, loopback…), hálózat-számítás és recon-linkek publikus címekhez.</p></div>
  <div class="panel"><label for="ip-q">IP-cím vagy hálózat</label><input id="ip-q" placeholder="8.8.8.8 · 10.0.0.0/24 · 2001:db8::/48" autocomplete="off" spellcheck="false"></div>
  <p class="msg" id="ip-msg"></p>
  <div id="ip-facts"></div>
  <div class="list" id="ip-links"></div>
</section>

<section id="tab-ioc" hidden>
  <div class="sec-head"><h2>IOC-kinyerő</h2>
    <p>Illessz be egy riportot, e-mailt vagy logot: kigyűjti az IP-címeket, domaineket, URL-eket, e-mail-címeket, hash-eket és CVE-ket. A defangolt bemenetet (hxxp, [.]) is felismeri.</p></div>
  <div class="panel">
    <label for="ioc-text">Szöveg</label>
    <textarea id="ioc-text" rows="6" placeholder="C2: hxxps://evil[.]com, 185.220.101.4, CVE-2023-4863 …" spellcheck="false"></textarea>
  </div>
  <p class="msg" id="ioc-msg"></p>
  <div class="acts" id="ioc-acts"></div>
  <div id="ioc-out"></div>
</section>

<section id="tab-url" hidden>
  <div class="sec-head"><h2>URL-elemző</h2>
    <p>Részekre bontja a linket, és jelzi az adathalászatra utaló jeleket. Nem nyitja meg a címet. Defangolt URL is lehet.</p></div>
  <div class="panel"><label for="url-q">URL</label><input id="url-q" placeholder="hxxps://login-paypal[.]secure-update.xyz/?next=…" autocomplete="off" spellcheck="false" inputmode="url"></div>
  <p class="msg" id="url-msg"></p>
  <div id="url-out"></div>
</section>

<section id="tab-hash" hidden>
  <div class="sec-head"><h2>Hash-számító</h2>
    <p>MD5, SHA-1, SHA-256, SHA-512. A fájl nem töltődik fel: a hash-t a böngésződ számolja ki.</p></div>
  <div class="panel row">
    <div><label for="hash-text">Szöveg</label><input id="hash-text" placeholder="hello" autocomplete="off" spellcheck="false"></div>
    <div><label for="hash-file">vagy fájl</label><input id="hash-file" type="file"></div>
  </div>
  <p class="msg" id="hash-msg"></p>
  <div id="hash-out"></div>
</section>

<section id="tab-webcheck" hidden>
  <div class="sec-head"><h2>Weboldal-ellenőrző</h2>
    <p>Ténylegesen lekéri az oldalt, és csak azt jelzi, amit ellenőrzött: minden hiba mellett ott a szerver válasza bizonyítékként, és egy koppintással megnyílik az érintett oldal. Amit nem tudott ellenőrizni, azt külön írja, nem találgat.</p></div>
  <form class="panel" id="wc-form">
    <label for="wc-q">Weboldal</label>
    <div class="inline"><input id="wc-q" placeholder="example.com" autocomplete="off" spellcheck="false" inputmode="url">
      <button type="submit" class="btn primary" id="wc-go">Ellenőrzés</button></div>
    <p class="note">Csak saját vagy engedéllyel vizsgált oldalt ellenőrizz. Kb. 100 szokásos GET-kérést küld (fejlécek, tanúsítvány, ~50 ismert érzékeny útvonal kontrollkéréssel, SPF/DMARC a DNS-ből), támadást nem.</p>
  </form>
  <p class="msg" id="wc-msg"></p>
  <div id="wc-out"></div>
</section>

<section id="tab-exif" hidden>
  <div class="sec-head"><h2>EXIF-olvasó</h2>
    <p>Kamera, objektív, dátum és GPS-koordináta JPEG/TIFF képekből. A kép nem töltődik fel: a böngésződ olvassa ki. A közösségi oldalak a feltöltött képekből általában törlik ezeket.</p></div>
  <div class="panel"><label for="exif-file">Kép</label><input id="exif-file" type="file" accept="image/jpeg,image/tiff,.jpg,.jpeg,.tif,.tiff"></div>
  <p class="msg" id="exif-msg"></p>
  <div id="exif-out"></div>
</section>

<section id="tab-report" hidden>
  <div class="sec-head"><h2>Teljes domain-riport</h2>
    <p>Egy domainre egyszerre lefut a WHOIS, a DNS, az e-mail-biztonság, a weboldal-ellenőrzés, az aldomain-keresés és az archívum. Az eredmény a legfontosabb megállapításokkal kezdődik, és Markdown-riportként letölthető. Csak nyilvános, passzív források.</p></div>
  <form class="panel" id="report-form"><label for="report-q">Domain</label>
    <div class="inline"><input id="report-q" placeholder="example.com" autocomplete="off" spellcheck="false" inputmode="url">
      <button type="submit" class="btn primary" id="report-go">Riport készítése</button></div></form>
  <p class="msg" id="report-msg"></p>
  <div id="report-out"></div>
</section>

<section id="tab-pw" hidden>
  <div class="sec-head"><h2>Jelszó-ellenőrző</h2>
    <p>Az erősséget a böngésződ számolja, a jelszó nem megy el sehova. A szivárgás-ellenőrzésnél is csak a jelszó SHA-1 hash-ének első 5 karaktere megy ki (k-anonimitás, Have I Been Pwned) – a találatot a böngésződ keresi meg.</p></div>
  <div class="panel"><label for="pw-q">Jelszó</label>
    <div class="inline"><input id="pw-q" type="password" autocomplete="off" spellcheck="false" placeholder="••••••••">
      <button type="button" class="btn" id="pw-show">Mutat</button><button type="button" class="btn primary" id="pw-go">Kiszivárgott?</button></div></div>
  <p class="msg" id="pw-msg"></p>
  <div id="pw-out"></div>
</section>

<section id="tab-mh" hidden>
  <div class="sec-head"><h2>E-mail fejléc-elemző</h2>
    <p>Illeszd be a levél teljes fejlécét (Gmail: ⋮ → Eredeti megjelenítése; Outlook: Fájl → Tulajdonságok → Internetes fejlécek). Megmutatja az útvonalat, a küldő IP-t, az SPF/DKIM/DMARC eredményt és az adathalászatra utaló jeleket.</p></div>
  <form class="panel" id="mh-form"><label for="mh-q">Fejléc</label><textarea id="mh-q" rows="8" spellcheck="false" placeholder="Received: from …&#10;Authentication-Results: …&#10;From: …"></textarea>
    <div class="acts"><button type="submit" class="btn primary" id="mh-go">Elemzés</button></div></form>
  <p class="msg" id="mh-msg"></p>
  <div id="mh-out"></div>
</section>

<section id="tab-geo" hidden>
  <div class="sec-head"><h2>Koordináták</h2>
    <p>Tizedes vagy fok-perc-másodperc formátum, Google Maps / OpenStreetMap link vagy Plus Code. Két pont esetén a légvonalbeli távolságot és az irányt is kiszámolja.</p></div>
  <div class="panel"><label for="geo-q">Koordináta, térkép-link vagy Plus Code</label><input id="geo-q" placeholder="47.4979, 19.0402 · 47°29'52&quot;N 19°02'24&quot;E · 8FVXF2XR+53" autocomplete="off" spellcheck="false"></div>
  <p class="msg" id="geo-msg"></p>
  <div id="geo-out"></div>
</section>

<section id="tab-crypto" hidden>
  <div class="sec-head"><h2>Kriptó-cím elemző</h2>
    <p>Bitcoin, Ethereum/EVM, Litecoin, Dogecoin, Tron és Monero címek: melyik lánc, milyen típus, helyes-e az ellenőrzőösszeg, és linkek a blokklánc-böngészőkhöz és a csalás-bejelentésekhez.</p></div>
  <div class="panel"><label for="crypto-q">Cím</label><input id="crypto-q" placeholder="bc1q… · 0x… · T…" autocomplete="off" spellcheck="false"></div>
  <p class="msg" id="crypto-msg"></p>
  <div id="crypto-out"></div>
</section>

<section id="tab-iban" hidden>
  <div class="sec-head"><h2>IBAN-ellenőrző</h2>
    <p>Ellenőrzőösszeg (mod 97), országonkénti hossz, magyar számlánál a bank neve és a belső ellenőrző számjegy is.</p></div>
  <div class="panel"><label for="iban-q">IBAN</label><input id="iban-q" placeholder="HU42 1177 3016 1111 1018 0000 0000" autocomplete="off" spellcheck="false"></div>
  <p class="msg" id="iban-msg"></p>
  <div id="iban-out"></div>
</section>

<section id="tab-img" hidden>
  <div class="sec-head"><h2>Fordított képkeresés</h2>
    <p>Egy kép webcíméből: hol szerepel még, ki töltötte fel először, van-e róla más változat. Kamu profilképek leleplezésére is jó.</p></div>
  <div class="panel"><label for="img-q">Kép URL-je</label><input id="img-q" placeholder="https://példa.hu/kep.jpg" autocomplete="off" spellcheck="false" inputmode="url"></div>
  <p class="msg" id="img-msg"></p>
  <div id="img-out"></div>
</section>

<section id="tab-ua" hidden>
  <div class="sec-head"><h2>User-Agent elemző</h2>
    <p>Naplófájlokból vagy fejlécekből: milyen böngésző, rendszer és eszköz – és ember-e egyáltalán (keresőrobot, szkript, támadóeszköz).</p></div>
  <div class="panel"><label for="ua-q">User-Agent</label><input id="ua-q" placeholder="Mozilla/5.0 (…)" autocomplete="off" spellcheck="false">
    <div class="acts"><button type="button" class="btn small" id="ua-mine">A saját böngészőm</button></div></div>
  <p class="msg" id="ua-msg"></p>
  <div id="ua-out"></div>
</section>

<section id="tab-idt" hidden>
  <div class="sec-head"><h2>ID → létrehozás ideje</h2>
    <p>Sok platform azonosítója magában hordozza a létrehozás pillanatát (ezredmásodpercre). Illessz be egy Discord-, X/Twitter-, TikTok- vagy Instagram-linket vagy egy számot: megmondja, mikor készült a poszt, üzenet vagy fiók – akkor is, ha a dátumot elrejtették vagy átírták.</p></div>
  <div class="panel"><label for="idt-q">Azonosító vagy link</label><input id="idt-q" placeholder="https://x.com/…/status/1585341984679469056 · 175928847299117063" autocomplete="off" spellcheck="false"></div>
  <p class="msg" id="idt-msg"></p>
  <div id="idt-out"></div>
</section>

<section id="tab-txt" hidden>
  <div class="sec-head"><h2>Rejtett szöveg-vizsgáló</h2>
    <p>Láthatatlan karakterek (vízjel, nyomkövetés), irány-felülírás (kamu fájlkiterjesztés), „tag” karakterekbe rejtett üzenet, cirill/görög hasonmás betűk („pаypal”) és punycode domainek. Megtisztított változatot is ad.</p></div>
  <div class="panel"><label for="txt-q">Szöveg</label><textarea id="txt-q" rows="5" spellcheck="false" placeholder="Illeszd be a gyanús szöveget, nevet vagy linket"></textarea></div>
  <p class="msg" id="txt-msg"></p>
  <div id="txt-out"></div>
</section>

<section id="tab-evid" hidden>
  <div class="sec-head"><h2>Bizonyíték-mentés</h2>
    <p>Fotó, videó, hangfelvétel vagy dokumentum „ujjlenyomata”: SHA-256/SHA-1/MD5, méret, dátumok, EXIF és GPS egy letölthető igazolásban (.evidence.json). Később bármikor ellenőrizhető, hogy a fájl azóta nem változott. A fájl nem töltődik fel.</p></div>
  <div class="panel row">
    <div><label for="evid-file">Fájl</label><input id="evid-file" type="file"></div>
    <div><label for="evid-note">Leírás (mi ez, hol készült)</label><input id="evid-note" autocomplete="off" placeholder="pl. tüntetés, Kossuth tér, 14:05"></div>
  </div>
  <p class="msg" id="evid-msg"></p>
  <div id="evid-out"></div>
  <div class="cat">Ellenőrzés: változott-e azóta?</div>
  <div class="panel row">
    <div><label for="evid-vfile">Fájl</label><input id="evid-vfile" type="file"></div>
    <div><label for="evid-vman">Igazolás (.evidence.json)</label><input id="evid-vman" type="file" accept=".json,application/json"></div>
  </div>
  <p class="msg" id="evid-vmsg"></p>
  <div class="cat">Weboldal archiválása</div>
  <div class="panel"><label for="evid-url">Oldal URL-je</label><input id="evid-url" placeholder="https://… (mielőtt törlik)" autocomplete="off" spellcheck="false" inputmode="url"></div>
  <p class="msg" id="evid-umsg"></p>
  <div id="evid-uout"></div>
</section>

<section id="tab-time" hidden>
  <div class="sec-head"><h2>Időbélyeg-átváltó</h2>
    <p>Unix-idő (s / ms / µs), Windows FILETIME, WebKit/Chrome, ISO 8601, EXIF-dátum, e-mail fejléc vagy „most”. Időzóna nélküli dátumot budapesti időnek vesz.</p></div>
  <div class="panel"><label for="time-q">Érték</label><input id="time-q" placeholder="1700000000 · 2024-03-31 14:30 · Tue, 14 Nov 2023 22:13:20 +0000 · most" autocomplete="off" spellcheck="false"></div>
  <p class="msg" id="time-msg"></p>
  <div id="time-out"></div>
</section>

<section id="tab-notes" hidden>
  <div class="sec-head"><h2>Nyomozási napló</h2>
    <p>Időbélyeges jegyzetek a nyomozáshoz. Csak ebben a böngészőben tárolódnak; Markdownként letölthető. A dorkok „Naplóba” gombja is ide ír.</p></div>
  <div class="panel">
    <label for="note-text">Új bejegyzés</label>
    <textarea id="note-text" rows="3" placeholder="Mit találtál, hol, milyen kereséssel …"></textarea>
    <div class="acts"><button type="button" class="btn" id="note-add">Hozzáadás</button></div>
  </div>
  <div class="acts" id="notes-acts"></div>
  <p class="msg" id="notes-msg"></p><div class="list" id="notes-list"></div>
</section>

<section id="tab-codec" hidden>
  <div class="sec-head"><h2>Dekódoló / kódoló</h2>
    <p>Base64, URL, hex, bináris, HTML, JWT és ROT13 felismerése, valamint a hash típusának azonosítása.</p></div>
  <div class="panel">
    <label for="cd-text">Szöveg</label>
    <textarea id="cd-text" rows="4" placeholder="aGVsbG8=, %C3%A9, 68656c6c6f, eyJ…, 5d41402a…" spellcheck="false"></textarea>
    <div class="seg" role="radiogroup" aria-label="Mód">
      <label><input type="radio" name="cd-mode" value="decode" checked> Dekódolás</label>
      <label><input type="radio" name="cd-mode" value="encode"> Kódolás</label>
    </div>
  </div>
  <p class="msg" id="cd-msg"></p><div class="list" id="cd-out"></div>
</section>

<section id="tab-fav" hidden>
  <div class="sec-head"><h2>Kedvencek</h2>
    <p>A ☆ gombbal mentett dorkok. Csak ebben a böngészőben tárolódnak.</p></div>
  <div class="acts" id="fav-acts"></div>
  <p class="msg" id="fav-msg"></p><div class="list" id="fav-list"></div>
</section>

<section id="tab-ref" hidden>
  <div class="sec-head"><h2>Tudástár</h2>
    <p>Eszközök, MITRE ATT&amp;CK, Threat Intelligence, forensics, jog: a két forrásmű anyaga kereshetően.</p></div>
  <div class="panel"><label for="ref-q">Keresés a tudástárban</label><input id="ref-q" type="search" placeholder="MITRE, Shodan, GDPR…" autocomplete="off"></div>
  <p class="msg" id="ref-msg"></p><div id="ref-list"></div>
</section>

<section id="tab-export" hidden>
  <div class="sec-head"><h2>Export</h2>
    <p>A dork-könyvtár letöltése. A Dorkok fülön megadott cél domain és a kiválasztott keresőmotor is érvényes.</p></div>
  <div class="panel"><div class="acts" id="export-acts" style="margin:0"></div></div>
</section>

<footer>
  <div class="note"><svg class="i"><use href="#i-info"/></svg>
    <span>Csak oktatási célra, vagy olyan rendszerekhez, amelyek vizsgálatára jogosult vagy.</span></div>
</footer>
</main>
</div>
<script>
"use strict";
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const enc = encodeURIComponent;
const timers = {};
const debounce = (key, fn) => { clearTimeout(timers[key]); timers[key] = setTimeout(fn, 250); };
const engine = () => $("engine").value || "google";
const seq = {};  // drop responses that arrive after a newer request
const ticket = (key) => (seq[key] = (seq[key] || 0) + 1);
const stale = (key, t) => seq[key] !== t;

async function api(path) {
  const r = await fetch(path, {headers: {"Accept": "application/json"}});
  const data = await r.json().catch(() => ({error: "Hibás válasz a szervertől."}));
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

function copyBtn(text) {
  const b = el("button", "btn small", "Másolás");
  b.type = "button";
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(text); }
    catch (_) { const t = el("textarea"); t.value = text; document.body.appendChild(t); t.select(); document.execCommand("copy"); t.remove(); }
    const label = b.textContent;
    b.textContent = "Másolva ✓"; setTimeout(() => (b.textContent = label), 1500);
  });
  return b;
}
function openLink(url, label) {
  const a = el("a", "btn small", label || "Megnyitás");
  a.href = url; a.target = "_blank"; a.rel = "noopener noreferrer";
  return a;
}
function dorkCard(d) {
  const c = el("div", "card");
  c.appendChild(el("code", "", d.dork));
  if (d.description) c.appendChild(el("div", "desc", d.description));
  const acts = el("div", "acts");
  acts.append(openLink(d.search_url, "Keresés"), copyBtn(d.dork), favBtn(d), noteBtn(d.dork));
  c.appendChild(acts);
  return c;
}
// ── favourites (localStorage) ──
const FAV_KEY = "osint-vault-favs";
function favs() {
  try { const v = JSON.parse(localStorage.getItem(FAV_KEY) || "[]"); return Array.isArray(v) ? v.filter((x) => x && typeof x.dork === "string") : []; }
  catch (_) { return []; }
}
function saveFavs(list) {
  try { localStorage.setItem(FAV_KEY, JSON.stringify(list)); return true; } catch (_) { return false; }
}
const isFav = (dork) => favs().some((f) => f.dork === dork);
function favBtn(d) {
  const b = el("button", "btn small"); b.type = "button";
  const paint = () => { const on = isFav(d.dork); b.textContent = on ? "★ Mentve" : "☆ Kedvenc"; b.setAttribute("aria-pressed", String(on)); };
  b.addEventListener("click", () => {
    const list = favs();
    const i = list.findIndex((f) => f.dork === d.dork);
    if (i >= 0) list.splice(i, 1);
    else list.push({dork: d.dork, description: d.description || "", category: d.category || ""});
    saveFavs(list); paint();
    if (!$("tab-fav").hidden) renderFavs();
  });
  paint();
  return b;
}
function renderFavs() {
  const list = $("fav-list"), acts = $("fav-acts"), msg = $("fav-msg"), items = favs();
  list.replaceChildren(); acts.replaceChildren();
  msg.className = items.length ? "msg okmsg" : "msg";
  msg.textContent = items.length ? `${items.length} mentett dork` : "Még nincs kedvenc. A Dorkok fülön a ☆ gombbal menthetsz.";
  for (const f of items) {
    list.appendChild(dorkCard({dork: f.dork, description: f.description, category: f.category,
      search_url: SEARCH[engine()] + enc(f.dork).replace(/%20/g, "+")}));
  }
  if (!items.length) return;
  const dl = el("a", "btn", "Letöltés (.txt)");
  dl.href = "data:text/plain;charset=utf-8," + enc(items.map((f) => f.dork).join("\n") + "\n");
  dl.setAttribute("download", "kedvencek.txt");
  const clr = el("button", "btn", "Összes törlése"); clr.type = "button";
  clr.addEventListener("click", () => { if (confirm("Biztosan törlöd az összes kedvencet?")) { saveFavs([]); renderFavs(); } });
  acts.append(dl, copyBtn(items.map((f) => f.dork).join("\n")), clr);
}
function linkCard(l) {
  const c = el("div", "card");
  c.appendChild(el("div", "", l.name));
  c.appendChild(el("code", "", l.url));
  const acts = el("div", "acts"); acts.append(openLink(l.url), copyBtn(l.url)); c.appendChild(acts);
  return c;
}

async function loadDorks() {
  const list = $("dorks-list"), msg = $("dorks-msg"), t = ticket("dorks");
  try {
    const d = await api(`/api/dorks?target=${enc($("target").value.trim())}&q=${enc($("q").value.trim())}&engine=${enc(engine())}`);
    if (stale("dorks", t)) return;
    list.replaceChildren(); msg.textContent = "";
    msg.className = "msg okmsg";
    msg.textContent = `${d.rows.length} dork` + (d.target ? ` — cél: ${d.target}` : "");
    let last = null;
    const counts = {};
    d.rows.forEach((r) => (counts[r.category] = (counts[r.category] || 0) + 1));
    for (const r of d.rows) {
      if (r.category !== last) {
        const h = el("div", "cat", r.category);
        h.appendChild(el("span", "", "· " + counts[r.category]));
        h.lastChild.style.cssText = "color:var(--faint);font-weight:500";
        list.appendChild(h); last = r.category;
      }
      list.appendChild(dorkCard(r));
    }
  } catch (e) { if (stale("dorks", t)) return; msg.className = "msg"; msg.textContent = e.message; list.replaceChildren(); }
}
async function loadBuild() {
  const params = new URLSearchParams(new FormData($("build-form")));
  params.set("engine", engine());
  const t = ticket("build");
  const d = await api("/api/build?" + params.toString()).catch(() => null);
  if (stale("build", t)) return;
  const acts = $("build-acts");
  if (!d || !d.query) { $("build-out").textContent = "—"; acts.hidden = true; $("build-issues").replaceChildren(); return; }
  $("build-out").textContent = d.query;
  renderIssues($("build-issues"), d.issues, false);
  acts.replaceChildren(openLink(d.search_url, "Keresés"), copyBtn(d.query)); acts.hidden = false;
}
async function loadLinks(kind) {
  const isRecon = kind === "recon";
  const v = (isRecon ? $("recon-domain") : $("uname")).value.trim();
  const list = $(isRecon ? "recon-list" : "user-list"), msg = $(isRecon ? "recon-msg" : "user-msg");
  const t = ticket(kind);
  list.replaceChildren(); msg.textContent = "";
  if (!v) return;
  try {
    const d = await api(isRecon ? `/api/recon?domain=${enc(v)}&engine=${enc(engine())}`
                                : `/api/username?u=${enc(v)}&engine=${enc(engine())}`);
    if (stale(kind, t)) return;
    list.replaceChildren();
    d.links.forEach((l) => list.appendChild(linkCard(l)));
  } catch (e) { if (!stale(kind, t)) msg.textContent = e.message; }
}
async function loadRef() {
  const list = $("ref-list"), msg = $("ref-msg"), q = $("ref-q").value.trim(), t = ticket("ref");
  try {
    const d = await api(`/api/reference?q=${enc(q)}`);
    if (stale("ref", t)) return;
    list.replaceChildren();
    msg.className = "msg okmsg";
    msg.textContent = q ? `${d.sections.reduce((n, s) => n + s.items.length, 0)} találat` : "";
    if (q && !d.sections.length) { msg.className = "msg"; msg.textContent = "Nincs találat."; }
    for (const sec of d.sections) {
      const det = el("details");
      if (q) det.open = true;
      const sum = el("summary", "", sec.title + " ");
      sum.appendChild(el("small", "", `${sec.items.length} · ${sec.source}`));
      det.appendChild(sum);
      for (const i of sec.items) {
        const row = el("div", "item");
        if (i.title) row.appendChild(el("div", "", i.title));
        if (i.text) row.appendChild(el("div", "desc", i.text));
        if (i.url && /^https?:\/\//.test(i.url)) {
          const a = el("a", "", i.url); a.href = i.url; a.target = "_blank"; a.rel = "noopener noreferrer";
          row.appendChild(a);
        }
        det.appendChild(row);
      }
      list.appendChild(det);
    }
  } catch (e) { if (!stale("ref", t)) msg.textContent = e.message; }
}
async function loadEmails() {
  const name = $("em-name").value.trim(), dom = $("em-domain").value.trim();
  const out = $("em-out"), msg = $("em-msg"), t = ticket("email");
  out.replaceChildren(); msg.textContent = "";
  if (!name || !dom) return;
  try {
    const d = await api(`/api/emails?name=${enc(name)}&domain=${enc(dom)}&engine=${enc(engine())}`);
    if (stale("email", t)) return;
    out.replaceChildren();
    const c = el("div", "card");
    c.appendChild(el("div", "desc", `${d.emails.length} lehetséges cím`));
    c.appendChild(el("pre", "", d.emails.join("\n")));
    const acts = el("div", "acts"); acts.appendChild(copyBtn(d.emails.join("\n"))); c.appendChild(acts);
    out.appendChild(c);
    out.appendChild(el("div", "cat", "Kereső dorkok"));
    d.dorks.forEach((x) => out.appendChild(dorkCard(x)));
  } catch (e) { if (!stale("email", t)) msg.textContent = e.message; }
}
async function loadCodec() {
  const text = $("cd-text").value, mode = document.querySelector("input[name=cd-mode]:checked").value;
  const out = $("cd-out"), msg = $("cd-msg"), t = ticket("codec");
  if (!text.trim()) { out.replaceChildren(); msg.textContent = ""; return; }
  try {
    const d = await api(`/api/${mode}?text=${enc(text)}`);
    if (stale("codec", t)) return;
    out.replaceChildren();
    msg.className = "msg okmsg";
    msg.textContent = d.hash && d.hash.length ? "Lehetséges hash: " + d.hash.join(", ") + " (egyirányú, nem dekódolható)" : "";
    if (!d.results.length && !msg.textContent) { msg.className = "msg"; msg.textContent = "Nem találtam olvasható dekódolást."; }
    for (const r of d.results) {
      const c = el("div", "card");
      c.append(el("div", "desc", r.method), el("pre", "", r.value));
      const acts = el("div", "acts"); acts.appendChild(copyBtn(r.value)); c.appendChild(acts);
      out.appendChild(c);
    }
  } catch (e) { if (!stale("codec", t)) msg.textContent = e.message; }
}
// ── tappable links: findings open with one tap ──
function safeHref(u) {
  try { const x = new URL(u); return x.protocol === "http:" || x.protocol === "https:" ? x.href : null; }
  catch (_) { return null; }
}
function extLink(href, text, cls) {
  const a = el("a", cls || "", text);
  a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer";
  return a;
}
function linkList(values, toUrl) {
  const box = el("div", "links");
  for (const v of values) {
    const h = safeHref(toUrl(v));
    box.appendChild(h ? extLink(h, v) : el("span", "", v));
  }
  return box;
}
function linkify(text) {   // every http(s) URL in the text becomes a link; no HTML is built from strings
  const frag = document.createDocumentFragment();
  let last = 0;
  for (const m of text.matchAll(/https?:\/\/[^\s<>"'`]+/g)) {
    let u = m[0];
    while (u && ".,;:!?)]".includes(u[u.length - 1])) u = u.slice(0, -1);   // linear, no backtracking
    const h = safeHref(u);
    if (!h) continue;
    frag.append(document.createTextNode(text.slice(last, m.index)), extLink(h, u, "inl"));
    last = m.index + u.length;
  }
  frag.append(document.createTextNode(text.slice(last)));
  return frag;
}
function caution() {
  return el("p", "caution", "Koppintásra azonnal megnyílik. Gyanús oldalt csak óvatosan nyiss meg (pl. külön böngészőprofilban).");
}
const VT = (v) => "https://www.virustotal.com/gui/search/" + v;
const IOC_URL = {
  url: (v) => v, domain: (v) => "https://" + v, ipv4: (v) => "http://" + v + "/", ipv6: (v) => "http://[" + v + "]/",
  md5: VT, sha1: VT, sha256: VT, sha512: VT, cve: (v) => "https://nvd.nist.gov/vuln/detail/" + v.toUpperCase(),
};

// ── website check ──
async function runWebcheck(ev) {
  if (ev) ev.preventDefault();
  const q = $("wc-q").value.trim(), out = $("wc-out"), msg = $("wc-msg"), go = $("wc-go"), t = ticket("wc");
  out.replaceChildren();
  if (!q) { msg.className = "msg"; msg.textContent = "Adj meg egy címet."; return; }
  msg.className = "msg okmsg"; msg.textContent = "Ellenőrzés folyamatban… (általában 5–20 másodperc)";
  go.disabled = true;
  try {
    const d = await api(`/api/webcheck?u=${enc(q)}`);
    if (stale("wc", t)) return;
    msg.textContent = "";
    const head = el("div", "card grade"), g = el("div", "g " + d.grade, d.grade), info = el("div");
    const n = d.findings.length;
    info.append(el("div", "", n ? `${n} ellenőrzött hiba` : "Nem találtam ellenőrzött hibát"),
                el("div", "desc", `${d.score}/100 · ` + d.chain.map((c) => `${c.url} (${c.status})`).join(" → ")));
    head.append(g, info); out.appendChild(head);
    if (n) out.appendChild(el("div", "cat", "Hibák"));
    for (const f of d.findings) {
      const c = el("div", "card finding " + f.level), title = el("div");
      title.append(el("span", "lvl " + f.level, f.level.toUpperCase()), document.createTextNode(f.title));
      c.append(title, el("code", "", f.evidence), el("div", "desc", "Javítás: " + f.fix));
      const a = el("div", "acts"), h = safeHref(f.url);
      if (h) a.appendChild(extLink(h, "Megnyitás", "btn small"));
      a.append(copyBtn(`${f.title}\n${f.evidence}\n${f.url}`), noteBtn(`Weboldal-hiba (${f.level}): ${f.title} — ${f.url}`));
      c.appendChild(a); out.appendChild(c);
    }
    if (d.passed.length) {
      out.appendChild(el("div", "cat", "Rendben"));
      const ul = el("ul", "issues"); d.passed.forEach((x) => ul.appendChild(el("li", "ok", x)));
      const c = el("div", "card"); c.appendChild(ul); out.appendChild(c);
    }
    if (d.tech && d.tech.length) {
      out.appendChild(el("div", "cat", "Technológiák"));
      const c = el("div", "card"), box = el("div", "links");
      for (const x of d.tech) { const r = el("div", "lrow"); r.append(el("b", "", x.name), el("span", "meta", x.evidence)); box.appendChild(r); }
      c.appendChild(box); out.appendChild(c);
    }
    if (d.unknown.length) {
      out.appendChild(el("div", "cat", "Nem ellenőrizhető"));
      const ul = el("ul", "issues"); d.unknown.forEach((x) => ul.appendChild(el("li", "", x)));
      const c = el("div", "card"); c.appendChild(ul); out.appendChild(c);
    }
    out.appendChild(el("p", "note", "Csak azt jelzi, amit a szerver válasza bizonyít. Ha valami nincs a listán, az nem garancia arra, hogy az oldal biztonságos."));
  } catch (e) { if (!stale("wc", t)) { msg.className = "msg"; msg.textContent = e.message; } }
  finally { if (!stale("wc", t)) go.disabled = false; }
}

// ── network lookups: subdomains, archive, robots ──
async function lookup(key, route, ev, render) {
  if (ev) ev.preventDefault();
  const q = $(key + "-q").value.trim(), out = $(key + "-out"), msg = $(key + "-msg"), go = $(key + "-go"), t = ticket(key);
  out.replaceChildren();
  if (!q) { msg.className = "msg"; msg.textContent = "Adj meg egy domaint."; return; }
  msg.className = "msg okmsg"; msg.textContent = "Lekérdezés… (10–40 másodperc is lehet)";
  go.disabled = true;
  try {
    const d = await api(`/api/${route}?q=${enc(q)}`);
    if (stale(key, t)) return;
    msg.textContent = ""; render(d, out);
  } catch (e) { if (!stale(key, t)) { msg.className = "msg"; msg.textContent = e.message; } }
  finally { if (!stale(key, t)) go.disabled = false; }
}
function stat(n, label) { const s = el("div", "stat"); s.append(el("b", "", String(n)), el("span", "", label)); return s; }
function row(href, text, tags, meta) {
  const r = el("div", "lrow"), h = safeHref(href);
  r.appendChild(h ? extLink(h, text) : el("span", "", text));
  for (const [cls, t] of tags) r.appendChild(el("span", "tag " + cls, t));
  if (meta) r.appendChild(el("span", "meta", meta));
  return r;
}
function renderSubs(d, out) {
  const st = el("div", "stats");
  st.append(stat(d.total, "aldomain"), stat(d.active, "érvényes tanúsítvánnyal"), stat(d.interesting, "★ érdekes"));
  out.append(st, caution());
  const a = el("div", "acts"), cp = copyBtn(d.subdomains.map((x) => x.name).join("\n")); cp.textContent = "Összes másolása";
  a.append(cp, extLink(d.source, "Forrás: crt.sh", "btn small"), noteBtn(`Aldomainek (${d.domain}): ${d.total}, érdekes: ` + d.subdomains.filter((x) => x.interesting).map((x) => x.name).join(", ")));
  out.appendChild(a);
  const groups = [["★ Érdekes", d.subdomains.filter((x) => x.interesting)], ["Összes", d.subdomains]];
  for (const [title, list] of groups) {
    if (!list.length) continue;
    out.appendChild(el("div", "cat", `${title} (${list.length})`));
    const box = el("div", "links");
    for (const x of list.slice(0, 1500)) {
      const tags = [];
      if (x.interesting) tags.push(["warn", "★ " + x.interesting]);
      tags.push(x.active ? ["ok", "aktív"] : ["dim", "lejárt"]);
      if (x.wildcard) tags.push(["dim", "*."]);
      box.appendChild(row("https://" + x.name, x.name, tags, `${x.first} → ${x.last}`));
    }
    const c = el("div", "card"); c.appendChild(box); out.appendChild(c);
  }
  if (!d.total) out.appendChild(el("p", "note", "Nincs tanúsítvány ezzel a névvel a crt.sh-ban."));
}
function renderArchive(d, out) {
  const st = el("div", "stats");
  st.append(stat(d.first ? d.first.date : "–", "első mentés"), stat(d.last ? d.last.date : "–", "utolsó mentés"), stat(d.files.length, "archivált fájl"));
  out.appendChild(st);
  const a = el("div", "acts");
  for (const [k, v] of Object.entries(d.links)) a.appendChild(extLink(v, k, "btn small"));
  out.appendChild(a);
  if (d.first || d.last) {
    const box = el("div", "links");
    if (d.first) box.appendChild(row(d.first.url, "Első mentés", [], d.first.date));
    if (d.last) box.appendChild(row(d.last.url, "Utolsó mentés", [], d.last.date));
    for (const y of d.years) box.appendChild(row(y.url, y.year, [], y.date));
    out.appendChild(el("div", "cat", "Mentések"));
    const c = el("div", "card"); c.appendChild(box); out.appendChild(c);
  }
  if (d.files.length) {
    out.appendChild(el("div", "cat", `Archivált fájlok (${d.files.length})`));
    const box = el("div", "links");
    for (const f of d.files) box.appendChild(row(f.url, f.name, [["dim", (f.name.split(".").pop() || "").toLowerCase()]], f.date));
    const c = el("div", "card"); c.appendChild(box); out.appendChild(c);
  }
  if (!d.first && !d.last && !d.files.length) out.appendChild(el("p", "note", "Az archívum nem mentette ezt a címet."));
  for (const x of d.unknown) out.appendChild(el("p", "note", "Nem sikerült: " + x));
}
function renderRobots(d, out) {
  const st = el("div", "stats");
  st.append(stat(d.rules.length, "robots.txt szabály"), stat(d.total_urls, "URL a sitemapben"),
            stat(d.rules.filter((x) => x.interesting).length + d.interesting_urls.length, "★ érdekes"));
  out.append(st, caution());
  const a = el("div", "acts"); a.appendChild(extLink(d.robots_url, "robots.txt megnyitása", "btn small")); out.appendChild(a);
  if (d.rules.length) {
    out.appendChild(el("div", "cat", "Szabályok"));
    const box = el("div", "links");
    const sorted = d.rules.slice().sort((x, y) => (!!y.interesting) - (!!x.interesting));
    for (const x of sorted) {
      const tags = [[x.type === "disallow" ? "warn" : "ok", x.type === "disallow" ? "tiltott" : "engedett"]];
      if (x.interesting) tags.unshift(["warn", "★ " + x.interesting]);
      box.appendChild(row(x.url, x.path, tags, x.agent));
    }
    const c = el("div", "card"); c.appendChild(box); out.appendChild(c);
  }
  if (d.interesting_urls.length) {
    out.appendChild(el("div", "cat", "★ Érdekes URL-ek a sitemapben"));
    const box = el("div", "links");
    for (const x of d.interesting_urls) box.appendChild(row(x.url, x.url, [["warn", "★ " + x.why]]));
    const c = el("div", "card"); c.appendChild(box); out.appendChild(c);
  }
  if (d.sitemaps.length) {
    out.appendChild(el("div", "cat", "Sitemapek"));
    const box = el("div", "links");
    for (const s of d.sitemaps) box.appendChild(row(s.url, s.url, [[s.status === 200 ? "ok" : "dim", s.status ? String(s.status) : "hiba"]], `${s.count} ${s.index ? "sitemap" : "URL"}`));
    const c = el("div", "card"); c.appendChild(box); out.appendChild(c);
  }
  if (d.urls.length) {
    out.appendChild(el("div", "cat", `Sitemap URL-ek (${d.total_urls}${d.total_urls > d.urls.length ? ", első " + d.urls.length : ""})`));
    const c = el("div", "card"); c.appendChild(linkList(d.urls, (x) => x)); out.appendChild(c);
  }
  for (const x of d.unknown) out.appendChild(el("p", "note", x));
}

function findingCard(f) {
  const c = el("div", "card finding " + f.level), title = el("div");
  title.append(el("span", "lvl " + f.level, f.level.toUpperCase()), document.createTextNode(f.title));
  c.append(title, el("code", "", f.evidence), el("div", "desc", "Javítás: " + f.fix));
  const a = el("div", "acts"), h = safeHref(f.url);
  if (h) a.appendChild(extLink(h, "Megnyitás", "btn small"));
  a.append(copyBtn(`${f.title}\n${f.evidence}\n${f.url}`), noteBtn(`Hiba (${f.level}): ${f.title} — ${f.evidence}`));
  c.appendChild(a);
  return c;
}
function listCard(out, title, items, cls) {
  if (!items.length) return;
  out.appendChild(el("div", "cat", title));
  const ul = el("ul", "issues"); items.forEach((x) => ul.appendChild(el("li", cls || "", x)));
  const c = el("div", "card"); c.appendChild(ul); out.appendChild(c);
}
function renderDns(d, out) {
  const r = d.records, st = el("div", "stats");
  st.append(stat(r.A.length + r.AAAA.length, "IP-cím"), stat(r.MX.length, "levelező (MX)"), stat(d.dnssec ? "igen" : "nem", "DNSSEC"));
  out.appendChild(st);
  if (!d.exists) out.appendChild(el("p", "msg", "Ilyen név nincs a DNS-ben (NXDOMAIN)."));
  const LABEL = {A: "A (IPv4)", AAAA: "AAAA (IPv6)", CNAME: "CNAME (álnév)", MX: "MX (levelezés)", NS: "NS (névszerverek)", TXT: "TXT", CAA: "CAA (ki adhat tanúsítványt)", SOA: "SOA"};
  for (const [t, vals] of Object.entries(r)) {
    if (!vals.length) continue;
    out.appendChild(el("div", "cat", `${LABEL[t] || t} (${vals.length})`));
    const box = el("div", "links");
    for (const v of vals) {
      if (t === "A" || t === "AAAA") box.appendChild(row("https://bgp.he.net/ip/" + v, v, [], "hálózat ↗"));
      else box.appendChild(el("div", "lrow", v));
    }
    const c = el("div", "card"); c.appendChild(box);
    const a = el("div", "acts"); a.appendChild(copyBtn(vals.join("\n"))); c.appendChild(a);
    out.appendChild(c);
  }
  for (const x of d.errors) out.appendChild(el("p", "note", "Nem sikerült: " + x));
}
function renderMail(d, out) {
  const st = el("div", "stats");
  st.append(stat(d.spf.length ? "van" : "nincs", "SPF"), stat(d.dmarc.length ? "van" : "nincs", "DMARC"), stat(d.dkim.length, "DKIM-kulcs"));
  out.appendChild(st);
  const box = el("div", "links");
  box.append(el("div", "lrow", "MX: " + (d.mx.join(", ") || "nincs (nem fogad levelet)")),
             el("div", "lrow", "SPF: " + (d.spf.join(" | ") || "nincs")),
             el("div", "lrow", "DMARC: " + (d.dmarc.join(" | ") || "nincs") + (d.dmarc_at ? ` (${d.dmarc_at})` : "")));
  for (const k of d.dkim) box.appendChild(el("div", "lrow", `DKIM ${k.selector}: ${k.record}`));
  const c = el("div", "card"); c.appendChild(box); out.appendChild(c);
  if (d.findings.length) out.appendChild(el("div", "cat", "Hibák"));
  d.findings.forEach((f) => out.appendChild(findingCard(f)));
  listCard(out, "Rendben", d.passed, "ok");
  listCard(out, "Nem sikerült", d.unknown);
  if (!d.dkim.length) out.appendChild(el("p", "note", `DKIM-kulcsot a ${d.dkim_checked.length} szokásos szelektorral nem találtam – ettől még lehet egyedi néven.`));
}
function renderWhois(d, out) {
  for (const n of d.notes) out.appendChild(el("p", "msg", "⚠ " + n.text));
  const st = el("div", "stats");
  if (d.kind === "domain") {
    st.append(stat(d.events.registration || "–", "regisztrálva"), stat(d.events.expiration || "–", "lejár"),
              stat(d.age_days != null ? d.age_days + " nap" : "–", "kor"));
  } else {
    st.append(stat(d.country || "–", "ország"), stat(d.cidrs.length ? d.cidrs[0] : (d.range || "–"), "hálózat"), stat(d.handle || "–", "azonosító"));
  }
  out.appendChild(st);
  const rows = [["Név", d.name], ["Regisztrátor", d.registrar], ["Tulajdonos", d.registrant], ["Visszaélés-bejelentés", d.abuse],
    ["Utolsó módosítás", d.events["last changed"]], ["Tartomány", d.range], ["CIDR", (d.cidrs || []).join(", ")],
    ["Névszerverek", d.nameservers.join(", ")], ["Állapot", d.status.join(", ")]];
  const box = el("div", "links");
  for (const [k, v] of rows) if (v) { const r = el("div", "lrow"); r.append(el("b", "", k + ":"), el("span", "", v)); box.appendChild(r); }
  const c = el("div", "card"); c.appendChild(box); out.appendChild(c);
  const a = el("div", "acts"); a.appendChild(extLink(d.source, "Forrás: RDAP", "btn small"));
  a.appendChild(noteBtn(`WHOIS ${d.query}: ` + rows.filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`).join("; ")));
  out.appendChild(a);
}
async function lookupWhois(ev) {   // RDAP 404 still offers links
  if (ev) ev.preventDefault();
  const q = $("whois-q").value.trim(), out = $("whois-out"), msg = $("whois-msg"), go = $("whois-go"), t = ticket("whois");
  out.replaceChildren();
  if (!q) { msg.className = "msg"; msg.textContent = "Adj meg egy domaint vagy IP-címet."; return; }
  msg.className = "msg okmsg"; msg.textContent = "Lekérdezés…"; go.disabled = true;
  try {
    const r = await fetch(`/api/whois?q=${enc(q)}`, {headers: {"Accept": "application/json"}});
    const d = await r.json().catch(() => ({error: "Hibás válasz a szervertől."}));
    if (stale("whois", t)) return;
    if (!r.ok) {
      msg.className = "msg"; msg.textContent = d.error || ("HTTP " + r.status);
      if (d.links) { const a = el("div", "acts"); for (const [k, v] of Object.entries(d.links)) a.appendChild(extLink(v, k, "btn small")); out.appendChild(a); }
      return;
    }
    msg.textContent = ""; renderWhois(d, out);
  } catch (e) { if (!stale("whois", t)) { msg.className = "msg"; msg.textContent = e.message; } }
  finally { if (!stale("whois", t)) go.disabled = false; }
}

// ── password: same rules as password_strength() in Python ──
const COMMON_PW = new Set(__COMMON_PW__), KB_ROWS = ["qwertyuiop", "qwertzuiop", "asdfghjkl", "yxcvbnm", "zxcvbnm", "1234567890", "azertyuiop"];
function fmtDur(s) {
  for (const [lim, div, unit] of [[1, 0, "azonnal"], [60, 1, "másodperc"], [3600, 60, "perc"], [86400, 3600, "óra"], [86400 * 365, 86400, "nap"], [86400 * 365 * 1000, 86400 * 365, "év"]])
    if (s < lim) return div ? `${(s / div).toFixed(0)} ${unit}` : unit;
  return "több mint ezer év";
}
function pwStrength(pw) {
  if (!pw) return {bits: 0, score: 0, label: "üres", crack: "azonnal", notes: []};
  const cps = [...pw], low = pw.toLowerCase(), lowc = [...low];
  const pool = (/[a-z]/.test(pw) ? 26 : 0) + (/[A-Z]/.test(pw) ? 26 : 0) + (/[0-9]/.test(pw) ? 10 : 0) +
    (/[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/.test(pw) ? 33 : 0) + (/[^\x00-\x7f]/.test(pw) ? 100 : 0);
  const per = Math.log2(Math.max(pool, 2)), notes = [];
  let bits = cps.length * per;
  if (COMMON_PW.has(low)) return {bits: 1, score: 0, label: "nagyon gyenge", crack: "azonnal", notes: ["A leggyakoribb jelszavak egyike: a támadók ezzel kezdik."]};
  const words = [...COMMON_PW].filter((w) => [...w].length >= 4 && low.includes(w)).sort((a, b) => [...b].length - [...a].length);
  if (words.length) { bits -= [...words[0]].length * per - Math.log2(COMMON_PW.size); notes.push(`Gyakori jelszót / szót tartalmaz: „${words[0]}”.`); }
  let seq = 0;
  for (let i = 2; i < lowc.length; i++) {
    const a = lowc[i - 2].codePointAt(0), b = lowc[i - 1].codePointAt(0), c = lowc[i].codePointAt(0);
    if ((b - a === c - b && Math.abs(c - b) === 1) || (a === b && b === c)) seq++;
  }
  for (const r of KB_ROWS) for (let i = 0; i < r.length - 2; i++) {
    const t = r.slice(i, i + 3);
    if (low.includes(t) || low.includes([...t].reverse().join(""))) seq++;
  }
  if (seq) { bits -= seq * per; notes.push("Sorozatot vagy ismétlést tartalmaz (abc, 123, qwe, aaa)."); }
  if (/(19|20)\d\d/.test(pw)) { bits -= 4 * per - Math.log2(150); notes.push("Évszámot tartalmaz (könnyen kitalálható, pl. születési év)."); }
  if (cps.length < 12) notes.push("12 karakternél rövidebb.");
  if (pool <= 36 && cps.length < 16) notes.push("Kevés karaktertípus: keverj kis- és nagybetűt, számot, jelet – vagy legyen hosszabb.");
  bits = Math.max(bits, 1);
  const score = bits < 28 ? 0 : bits < 36 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return {bits: Math.round(bits * 10) / 10, score, label: ["nagyon gyenge", "gyenge", "közepes", "erős", "nagyon erős"][score],
          crack: fmtDur(2 ** bits / 2 / 1e10), notes};
}
function renderPw() {
  const pw = $("pw-q").value, out = $("pw-out");
  out.replaceChildren(); $("pw-msg").textContent = "";
  if (!pw) return;
  const r = pwStrength(pw);
  const st = el("div", "stats");
  st.append(stat(r.label, "erősség"), stat(r.bits, "bit"), stat(r.crack, "feltörés (10 milliárd/s)"));
  const bar = el("div", "meter"); bar.dataset.score = r.score; bar.appendChild(el("span"));
  out.append(st, bar);
  if (r.notes.length) listCard(out, "Miért?", r.notes, r.score < 2 ? "error" : "warn");
}
async function checkPwned() {
  const pw = $("pw-q").value, msg = $("pw-msg"), t = ticket("pw");
  if (!pw) { msg.className = "msg"; msg.textContent = "Írj be egy jelszót."; return; }
  if (!crypto.subtle) { msg.className = "msg"; msg.textContent = "A böngésző csak HTTPS-en vagy localhoston engedi a SHA-1 számítást."; return; }
  msg.className = "msg okmsg"; msg.textContent = "Ellenőrzés…";
  try {
    const h = hex(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(pw))).toUpperCase();
    const d = await api(`/api/pwned?prefix=${h.slice(0, 5)}`);
    if (stale("pw", t)) return;
    const n = d.suffixes[h.slice(5)] || 0;
    msg.className = n ? "msg" : "msg okmsg";
    msg.textContent = n ? `Ez a jelszó ${n.toLocaleString("hu-HU")} alkalommal szerepel kiszivárgott adatbázisokban. Ne használd!`
                        : "Nem szerepel ismert adatszivárgásban (Have I Been Pwned). Csak az SHA-1 első 5 karaktere ment ki.";
  } catch (e) { if (!stale("pw", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
function kv(pairs) {
  const c = el("div", "card kv");
  for (const [k, v] of pairs) if (v !== null && v !== undefined && v !== "") c.append(el("div", "k", k), el("div", "v", String(v)));
  return c;
}
function links(out, title, list) {
  if (!list || !list.length) return;
  out.appendChild(el("div", "cat", title));
  list.forEach((l) => out.appendChild(linkCard(l)));
}
function renderMh(d, out) {
  const a = d.auth, st = el("div", "stats");
  st.append(stat(a.spf || "?", "SPF"), stat(a.dkim || "?", "DKIM"), stat(a.dmarc || "?", "DMARC"), stat(d.hops.length, "ugrás"));
  out.append(st, kv([["Feladó", d.from], ["Címzett", d.to], ["Tárgy", d.subject], ["Dátum", d.date], ["Return-Path", d.return_path],
                     ["Reply-To", d.reply_to], ["Message-ID", d.message_id], ["Levelezőprogram", d.mailer], ["DKIM domain", d.dkim_domain],
                     ["Küldő IP", d.sender_ip || "(nem található)"]]));
  if (d.warnings.length) listCard(out, "Gyanús jelek", d.warnings, "warn");
  else out.appendChild(el("p", "msg okmsg", "Nem találtam adathalászatra utaló jelet a fejlécben."));
  if (d.hops.length) {
    out.appendChild(el("div", "cat", "Útvonal (az elsőtől)"));
    const c = el("div", "card");
    d.hops.forEach((h, i) => c.appendChild(row(null, `${i + 1}. ${h.from || "?"} → ${h.by || "?"}`, h.ip ? [["", h.ip]] : [],
      (h.date || "") + (h.delay !== null && h.delay !== undefined ? ` (+${Math.round(h.delay)} s)` : ""))));
    out.appendChild(c);
  }
  const acts = el("div", "acts");
  if (d.sender_ip) acts.appendChild(btnTo("Küldő IP vizsgálata", "ip", d.sender_ip));
  if (d.from_domain) acts.appendChild(btnTo("Feladó domain: e-mail-biztonság", "mailsec", d.from_domain));
  acts.appendChild(noteBtn(`E-mail fejléc: ${d.from} | SPF=${a.spf} DKIM=${a.dkim} DMARC=${a.dmarc} | IP ${d.sender_ip || "?"} | ${d.warnings.length} gyanús jel`));
  out.appendChild(acts);
}
function btnTo(text, tab, value, key) {
  key = key || tab;
  const b = el("button", "btn small", text); b.type = "button";
  b.addEventListener("click", () => { const i = $(key + "-q"); if (i) i.value = value; show(tab); const f = $(key + "-form"); if (f) f.requestSubmit(); else if (i) i.dispatchEvent(new Event("input")); });
  return b;
}
async function analyzeMh(ev) {
  if (ev) ev.preventDefault();
  const q = $("mh-q").value, out = $("mh-out"), msg = $("mh-msg"), t = ticket("mh");
  out.replaceChildren();
  if (!q.trim()) { msg.className = "msg"; msg.textContent = "Illeszd be a fejlécet."; return; }
  try {
    const d = await api(`/api/mailheaders?text=${enc(q.slice(0, 30000))}`);
    if (stale("mh", t)) return;
    msg.textContent = ""; renderMh(d, out);
  } catch (e) { if (!stale("mh", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
async function simple(key, route, render) {
  const q = $(key + "-q").value.trim(), out = $(key + "-out"), msg = $(key + "-msg"), t = ticket(key);
  out.replaceChildren(); msg.textContent = "";
  if (!q) return;
  try {
    const d = await api(`/api/${route}?q=${enc(q)}`);
    if (stale(key, t)) return;
    render(d, out);
  } catch (e) { if (!stale(key, t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
function renderGeo(d, out) {
  if (d.distance) {
    const st = el("div", "stats");
    st.append(stat(d.distance.km + " km", "légvonalban"), stat(d.distance.bearing + "°", "irány"), stat(d.distance.direction, "égtáj"));
    out.appendChild(st);
  }
  for (const p of d.points) {
    out.appendChild(kv([["Tizedes", p.decimal], ["Fok-perc-mp", p.dms], ["Plus Code", p.plus]]));
    const a = el("div", "acts"); a.append(copyBtn(p.decimal), noteBtn(`Koordináta: ${p.decimal} (${p.dms}, ${p.plus})`)); out.appendChild(a);
    links(out, "Térképek – " + p.decimal, p.links);
  }
}
function renderCrypto(d, out) {
  out.appendChild(kv([["Cím", d.address], ["Lánc", d.chain], ["Típus", d.type], ["Ellenőrzőösszeg", d.checksum]]));
  if (!d.valid) out.appendChild(el("p", "msg", "Az ellenőrzőösszeg hibás: elírt vagy hamis cím – erre küldött pénz elveszhet."));
  const a = el("div", "acts"); a.append(copyBtn(d.address), noteBtn(`Kriptó-cím (${d.chain}): ${d.address}`)); out.appendChild(a);
  links(out, "Blokklánc-böngészők", d.links);
}
function renderIban(d, out) {
  out.appendChild(el("p", d.valid ? "msg okmsg" : "msg", d.valid ? "Érvényes IBAN." : "ÉRVÉNYTELEN IBAN."));
  out.appendChild(kv([["IBAN", d.pretty], ["Ország", d.country], ["Bank", d.bank], ["Számlaszám", d.account]]));
  if (d.notes.length) listCard(out, "Megjegyzés", d.notes, d.valid ? "warn" : "error");
  const a = el("div", "acts"); a.append(copyBtn(d.iban), noteBtn(`IBAN: ${d.pretty} (${d.valid ? "érvényes" : "ÉRVÉNYTELEN"}${d.bank ? ", " + d.bank : ""})`)); out.appendChild(a);
}
function renderUa(d, out) {
  if (d.bot) out.appendChild(el("p", "msg", "Nem ember: " + d.bot));
  out.appendChild(kv([["Böngésző", d.browser || "ismeretlen"], ["Rendszer", d.os || "ismeretlen"], ["Eszköz", d.device], ["Típus", d.model]]));
  if (d.notes.length) listCard(out, "Megjegyzés", d.notes);
}
const renderLinks = (title) => (d, out) => links(out, title, d.links);

function renderReport(d, out) {
  const k = d.key_findings, st = el("div", "stats");
  st.append(stat(k.filter((f) => f.level === "magas").length, "súlyos"), stat(k.filter((f) => f.level === "közepes").length, "közepes"),
            stat(k.filter((f) => f.level === "alacsony").length, "alacsony"), stat(6 - Object.keys(d.errors).length + "/6", "forrás sikerült"));
  out.appendChild(st);
  const a = el("div", "acts"), dl = el("a", "btn primary", "Riport letöltése (.md)");
  dl.href = URL.createObjectURL(new Blob([d.markdown], {type: "text/markdown"}));
  dl.download = `riport-${d.domain}-${d.generated_utc.slice(0, 10)}.md`;
  a.append(dl, copyBtn(d.markdown), noteBtn(`Domain-riport ${d.domain}: ` + k.slice(0, 5).map((f) => `[${f.level}] ${f.title}`).join("; ")));
  out.appendChild(a);
  if (k.length) {
    out.appendChild(el("div", "cat", "Legfontosabb megállapítások"));
    const c = el("div", "card"), ul = el("ul", "issues");
    k.forEach((f) => ul.appendChild(el("li", f.level === "magas" ? "error" : f.level === "közepes" ? "warn" : "", `[${f.source}] ${f.title}`)));
    c.appendChild(ul); out.appendChild(c);
  } else out.appendChild(el("p", "msg okmsg", "Nem találtam ellenőrzött hibát."));
  for (const [kk, e] of Object.entries(d.errors)) out.appendChild(el("p", "msg", `${kk}: nem sikerült (${e})`));
  out.appendChild(el("div", "cat", "Riport"));
  const pre = el("pre", "report", d.markdown); out.appendChild(pre);
  const go = el("div", "acts");
  [["DNS", "dns"], ["E-mail", "mailsec"], ["WHOIS", "whois"], ["Aldomainek", "subs"], ["Archívum", "arch"]].forEach(([t, tab]) => go.appendChild(btnTo(t + " részletesen", tab === "arch" ? "archive" : tab, d.domain, tab)));
  out.appendChild(go);
}
function renderIdt(d, out) {
  if (!d.rows.length) { out.appendChild(el("p", "msg", "Egyik platform időformátumába sem illik.")); return; }
  const c = el("div", "card kv");
  for (const r of d.rows) {
    const local = new Date(r.utc).toLocaleString("hu-HU", {timeZone: "Europe/Budapest"});
    c.append(el("div", "k", (r.match ? "✓ " : "") + r.platform), el("div", "v", `${r.utc}  ·  Budapest: ${local}`));
  }
  out.append(el("p", "msg okmsg", "Azonosító: " + d.id + (d.hint ? ` (link alapján: ${d.hint})` : " – a platformot a szám maga nem árulja el, azt a sort nézd, ahonnan származik.")), c);
  const a = el("div", "acts"); a.appendChild(noteBtn(`ID ${d.id}: ` + d.rows.filter((r) => r.match || !d.hint).map((r) => `${r.platform} ${r.utc}`).join("; "))); out.appendChild(a);
}
function renderTxt(d, out) {
  if (d.warnings.length) listCard(out, "Figyelmeztetések", d.warnings, "warn");
  else if (!d.punycode.length) out.appendChild(el("p", "msg okmsg", "Nincs benne rejtett vagy megtévesztő karakter."));
  if (d.hidden_tag_text) { out.appendChild(el("div", "cat", "Rejtett üzenet")); out.appendChild(el("pre", "", d.hidden_tag_text)); }
  if (d.invisible.length) {
    out.appendChild(el("div", "cat", `Láthatatlan karakterek (${d.invisible_total})`));
    const c = el("div", "card kv"); d.invisible.slice(0, 50).forEach((x) => c.append(el("div", "k", `${x.pos}. · ${x.code}`), el("div", "v", x.name))); out.appendChild(c);
  }
  if (d.mixed.length) {
    out.appendChild(el("div", "cat", "Kevert ábécé (hasonmás betűk)"));
    const c = el("div", "card kv"); d.mixed.forEach((x) => c.append(el("div", "k", x.word), el("div", "v", `${x.scripts.join(" + ")} · úgy néz ki, mint: ${x.looks_like}`))); out.appendChild(c);
  }
  if (d.punycode.length) {
    out.appendChild(el("div", "cat", "Nemzetközi (punycode) domainek"));
    const c = el("div", "card kv"); d.punycode.forEach((x) => c.append(el("div", "k", x.unicode), el("div", "v", x.ascii))); out.appendChild(c);
  }
  if (d.clean !== null) {
    out.appendChild(el("div", "cat", "Megtisztított szöveg"));
    const c = el("div", "card"); c.appendChild(el("pre", "", d.clean)); const a = el("div", "acts"); a.appendChild(copyBtn(d.clean)); c.appendChild(a); out.appendChild(c);
  }
}
async function loadTxt() {
  const q = $("txt-q").value, out = $("txt-out"), msg = $("txt-msg"), t = ticket("txt");
  out.replaceChildren(); msg.textContent = "";
  if (!q.trim()) return;
  try {
    const d = await api(`/api/textinspect?text=${enc(q.slice(0, 20000))}`);
    if (stale("txt", t)) return;
    renderTxt(d, out);
  } catch (e) { if (!stale("txt", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}

// ── evidence: hashes + metadata, computed in the browser ──
async function evidenceFile() {
  const f = $("evid-file").files[0], out = $("evid-out"), msg = $("evid-msg"), t = ticket("evid");
  out.replaceChildren(); msg.textContent = "";
  if (!f) return;
  if (f.size > 1024 * 1024 * 1024) { msg.className = "msg"; msg.textContent = "A fájl túl nagy (max. 1 GB)."; return; }
  if (!crypto.subtle) { msg.className = "msg"; msg.textContent = "A böngésző csak HTTPS-en vagy localhoston engedi a SHA-számítást."; return; }
  msg.className = "msg okmsg"; msg.textContent = "Számolás…";
  try {
    const buf = await f.arrayBuffer(), u8 = new Uint8Array(buf);
    const ex = (u8[0] === 0xff && u8[1] === 0xd8) || /^(II\*\0|MM\0\*)$/.test(String.fromCharCode(...u8.slice(0, 4))) ? parseExif(u8) : null;
    const m = {tool: "The OSINT Vault (web)", manifest_version: 1, collected_utc: new Date().toISOString().replace(/\.\d+Z$/, "+00:00"),
               collector: "", note: $("evid-note").value.trim().slice(0, 2000),
               file: {name: f.name, size: f.size, modified_utc: new Date(f.lastModified).toISOString().replace(/\.\d+Z$/, "+00:00")},
               hashes: {sha256: hex(await crypto.subtle.digest("SHA-256", buf)), sha1: hex(await crypto.subtle.digest("SHA-1", buf)), md5: md5(u8)},
               exif: ex ? ex.fields : [], gps: ex && ex.gps ? ex.gps : null};
    if (stale("evid", t)) return;
    msg.textContent = `${f.name} · ${f.size} bájt (helyben számolva)`;
    out.appendChild(kv([["SHA-256", m.hashes.sha256], ["SHA-1", m.hashes.sha1], ["MD5", m.hashes.md5], ["Gyűjtve (UTC)", m.collected_utc],
                        ["Módosítva (UTC)", m.file.modified_utc], ["EXIF", m.exif.length ? m.exif.length + " mező" : "nincs"],
                        ["GPS", m.gps ? m.gps.join(", ") : "nincs"]]));
    const a = el("div", "acts"), dl = el("a", "btn primary", "Igazolás letöltése (.evidence.json)");
    dl.href = URL.createObjectURL(new Blob([JSON.stringify(m, null, 2)], {type: "application/json"}));
    dl.download = f.name + ".evidence.json";
    a.append(dl, copyBtn(m.hashes.sha256), noteBtn(`Bizonyíték: ${f.name} SHA-256 ${m.hashes.sha256}${m.note ? " — " + m.note : ""}`));
    out.appendChild(a);
    out.appendChild(el("p", "msg okmsg", "Tipp: a SHA-256-ot küldd el magadnak e-mailben vagy tedd fel nyilvánosan – így az is igazolható, hogy a fájl már ekkor létezett."));
  } catch (e) { if (!stale("evid", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
async function evidenceVerify() {
  const f = $("evid-vfile").files[0], j = $("evid-vman").files[0], msg = $("evid-vmsg");
  msg.textContent = "";
  if (!f || !j) return;
  try {
    let want;
    try { want = String(JSON.parse(await j.text()).hashes.sha256).toLowerCase(); } catch (e) { throw new Error("Nem olvasható igazolás (.evidence.json)."); }
    const got = hex(await crypto.subtle.digest("SHA-256", await f.arrayBuffer()));
    msg.className = got === want ? "msg okmsg" : "msg";
    msg.textContent = got === want ? `VÁLTOZATLAN: ${f.name} – a SHA-256 egyezik az igazolással.` : `MEGVÁLTOZOTT: ${f.name} – várt ${want}, kapott ${got}.`;
  } catch (e) { msg.className = "msg"; msg.textContent = e.message; }
}

// ── always fresh: an open page notices a new server version by itself ──
const BUILD = "__BUILD__";
let reloadOnShow = false;
async function checkVersion() {
  try {
    const r = await fetch("/api/version", {cache: "no-store"});
    if (!r.ok) return;
    const v = await r.json();
    if (!v.build || v.build === BUILD) return;
    if (document.hidden) { reloadOnShow = true; return; }
    if ($("update-bar")) return;
    const bar = el("div", "update-bar"); bar.id = "update-bar"; bar.setAttribute("role", "status");
    const b = el("button", "", "Frissítés"); b.type = "button"; b.addEventListener("click", () => location.reload());
    bar.append(el("span", "", `Új verzió érhető el (v${v.version})`), b);
    document.body.appendChild(bar);
  } catch (_) {}
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return;
  if (reloadOnShow) { location.reload(); return; }
  checkVersion();
});
setInterval(checkVersion, 5 * 60 * 1000);

// ── case notes (localStorage) ──
function notes() {
  try { const v = JSON.parse(localStorage.getItem("osint-notes") || "[]"); return Array.isArray(v) ? v : []; }
  catch (_) { return []; }
}
function saveNotes(list) { try { localStorage.setItem("osint-notes", JSON.stringify(list)); } catch (_) {} }
function stamp(d) {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
function addNote(text) {
  text = text.replace(/\s+/g, " ").trim();
  if (!text) return false;
  const list = notes(); list.push({t: stamp(new Date()), text}); saveNotes(list);
  return true;
}
function noteBtn(text) {
  const b = el("button", "btn small", "Naplóba");
  b.type = "button";
  b.addEventListener("click", () => {
    addNote(text); b.textContent = "Naplóba ✓"; setTimeout(() => (b.textContent = "Naplóba"), 1500);
  });
  return b;
}
function notesMarkdown() {
  return "# OSINT nyomozási napló\n\n" + notes().map((n) => `- **${n.t}** ${n.text}`).join("\n") + "\n";
}
function renderNotes() {
  const list = $("notes-list"), acts = $("notes-acts"), msg = $("notes-msg"), all = notes();
  list.replaceChildren(); acts.replaceChildren();
  msg.className = "msg okmsg"; msg.textContent = all.length ? `${all.length} bejegyzés` : "Még nincs bejegyzés.";
  if (all.length) {
    const md = notesMarkdown();
    const dl = el("a", "btn small", "Letöltés (.md)");
    dl.href = "data:text/markdown;charset=utf-8," + encodeURIComponent(md); dl.download = "osint-naplo.md";
    const cp = copyBtn(md); cp.textContent = "Összes másolása";
    const clr = el("button", "btn small", "Napló törlése"); clr.type = "button";
    clr.addEventListener("click", () => {
      if (clr.dataset.sure) { saveNotes([]); renderNotes(); return; }
      clr.dataset.sure = "1"; clr.textContent = "Biztosan? Kattints újra";
      setTimeout(() => { delete clr.dataset.sure; clr.textContent = "Napló törlése"; }, 3000);
    });
    acts.append(dl, cp, clr);
  }
  all.slice().reverse().forEach((n, ri) => {
    const i = all.length - 1 - ri, c = el("div", "card");
    const body = el("div"); body.appendChild(linkify(n.text));
    c.append(el("div", "desc", n.t), body);
    const a = el("div", "acts"), del = el("button", "btn small", "Törlés"); del.type = "button";
    del.addEventListener("click", () => { const l = notes(); l.splice(i, 1); saveNotes(l); renderNotes(); });
    a.append(copyBtn(n.text), del); c.appendChild(a);
    list.appendChild(c);
  });
}
async function loadTime() {
  const q = $("time-q").value.trim(), out = $("time-out"), msg = $("time-msg"), t = ticket("time");
  out.replaceChildren(); msg.textContent = "";
  if (!q) return;
  try {
    const d = await api(`/api/time?q=${enc(q)}`);
    if (stale("time", t)) return;
    out.replaceChildren();
    const card = el("div", "card kv");
    for (const r of d.rows) card.append(el("div", "k", r.name), el("div", "v", r.value));
    out.appendChild(card);
  } catch (e) { if (!stale("time", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
// ── EXIF (parsed in the browser, same rules as parse_exif in dork.py) ──
const EXIF_TAGS = [[0x010E, "Leírás"], [0x010F, "Gyártó"], [0x0110, "Típus"], [0x0112, "Tájolás"], [0x0131, "Szoftver"],
  [0x0132, "Módosítva"], [0x013B, "Szerző"], [0x8298, "Szerzői jog"], [0x9003, "Készült"], [0x9004, "Digitalizálva"],
  [0x9010, "Időzóna"], [0x9011, "Időzóna (készítés)"], [0x829A, "Expozíció"], [0x829D, "Rekesz"], [0x8827, "ISO"],
  [0x920A, "Gyújtótávolság"], [0xA002, "Szélesség (px)"], [0xA003, "Magasság (px)"], [0xA420, "Kép azonosító"],
  [0xA430, "Tulajdonos"], [0xA431, "Váz sorozatszám"], [0xA433, "Objektív gyártó"], [0xA434, "Objektív"]];
const TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8};
function exifIfd(t, off, le) {
  const dv = new DataView(t.buffer, t.byteOffset, t.byteLength);
  const n = dv.getUint16(off, le);
  if (n > 512) throw new Error("too many entries");
  const out = new Map();
  for (let i = 0; i < n; i++) {
    const e = off + 2 + i * 12;
    if (e + 12 > t.length) throw new RangeError("eof");
    const tag = dv.getUint16(e, le), typ = dv.getUint16(e + 2, le), cnt = dv.getUint32(e + 4, le);
    const size = TYPE_SIZE[typ];
    if (!size || cnt > 65536) continue;
    let p = e + 8;
    if (size * cnt > 4) { p = dv.getUint32(e + 8, le); if (p + size * cnt > t.length) continue; }
    let v;
    if (typ === 2) {
      let bytes = t.subarray(p, p + cnt); const z = bytes.indexOf(0); if (z >= 0) bytes = bytes.subarray(0, z);
      v = new TextDecoder("utf-8").decode(bytes).replace(/^[ \t\r\n\v\f]+|[ \t\r\n\v\f]+$/g, "");
    } else if (typ === 1 || typ === 7) v = t.subarray(p, p + cnt);
    else if (typ === 3 || typ === 4 || typ === 9) {
      v = []; for (let k = 0; k < cnt; k++) v.push(typ === 3 ? dv.getUint16(p + 2 * k, le) : typ === 4 ? dv.getUint32(p + 4 * k, le) : dv.getInt32(p + 4 * k, le));
    } else {
      v = []; for (let k = 0; k < cnt; k++) {
        const a = typ === 5 ? dv.getUint32(p + 8 * k, le) : dv.getInt32(p + 8 * k, le);
        const b = typ === 5 ? dv.getUint32(p + 8 * k + 4, le) : dv.getInt32(p + 8 * k + 4, le);
        v.push([a, b]);
      }
    }
    out.set(tag, [typ, v]);
  }
  return out;
}
const rat = (r) => (r[1] ? r[0] / r[1] : 0);
function fmtG(x) {   // Python's format(x, "g")
  if (!isFinite(x)) return String(x);
  if (x === 0) return Object.is(x, -0) ? "-0" : "0";
  const [m, e] = x.toExponential(5).split("e"), ex = +e;
  if (ex < -4 || ex >= 6) return m.replace(/\.?0+$/, "") + "e" + (ex < 0 ? "-" : "+") + String(Math.abs(ex)).padStart(2, "0");
  return x.toFixed(5 - ex).replace(/(\.\d*?)0+$/, "$1").replace(/\.$/, "");
}
const halfUp = (x, k) => Math.floor(x * 10 ** k + 0.5) / 10 ** k;
const fixedT = (x, k) => (k ? halfUp(x, k).toFixed(k).replace(/0+$/, "").replace(/\.$/, "") : String(halfUp(x, 0)));
function parseExif(data) {
  let t = null;
  if (data[0] === 0xFF && data[1] === 0xD8) {
    let i = 2;
    while (i + 4 <= data.length && data[i] === 0xFF) {
      const marker = data[i + 1], ln = (data[i + 2] << 8) | data[i + 3];
      if (marker === 0xE1 && String.fromCharCode(...data.subarray(i + 4, i + 10)) === "Exif\0\0") { t = data.subarray(i + 10, i + 2 + ln); break; }
      if (marker === 0xDA || marker === 0xD9 || ln < 2) break;
      i += 2 + ln;
    }
  } else {
    const h = String.fromCharCode(...data.subarray(0, 4));
    if (h === "II*\0" || h === "MM\0*") t = data;
  }
  if (!t || t.length < 8) return null;
  const bo = String.fromCharCode(t[0], t[1]);
  if (bo !== "II" && bo !== "MM") return null;
  const le = bo === "II";
  let ifd0;
  try { ifd0 = exifIfd(t, new DataView(t.buffer, t.byteOffset, t.byteLength).getUint32(4, le), le); }
  catch (_) { return null; }
  const tags = new Map(ifd0), gps = new Map();
  for (const [ptr, target] of [[0x8769, tags], [0x8825, gps]]) {
    const v = ifd0.get(ptr);
    if (v && v[0] === 4 && v[1].length) { try { exifIfd(t, v[1][0], le).forEach((x, k) => target.set(k, x)); } catch (_) {} }
  }
  const fields = [];
  for (const [tag, name] of EXIF_TAGS) {
    if (!tags.has(tag)) continue;
    const [typ, v] = tags.get(tag);
    let s;
    if (typ === 2) s = v;
    else if ((typ === 5 || typ === 10) && v.length) {
      const x = rat(v[0]);
      s = tag === 0x829A ? (x > 0 && x < 1 ? `1/${fixedT(1 / x, 0)} s` : `${fmtG(x)} s`)
        : tag === 0x829D ? `f/${halfUp(x, 1).toFixed(1)}` : tag === 0x920A ? `${fmtG(x)} mm` : fmtG(x);
    } else if ((typ === 3 || typ === 4 || typ === 9) && v.length) s = String(v[0]);
    else continue;
    if (s) fields.push([name, s]);
  }
  let pos = null;
  const g = (k) => gps.get(k) || [0, null];
  if (g(2)[0] === 5 && g(4)[0] === 5 && g(2)[1].length >= 3 && g(4)[1].length >= 3) {
    const dms = (v) => rat(v[0]) + rat(v[1]) / 60 + rat(v[2]) / 3600;
    let lat = dms(g(2)[1]), lon = dms(g(4)[1]);
    if (g(1)[0] === 2 && g(1)[1].toUpperCase().startsWith("S")) lat = -lat;
    if (g(3)[0] === 2 && g(3)[1].toUpperCase().startsWith("W")) lon = -lon;
    if (Math.abs(lat) <= 90 && Math.abs(lon) <= 180 && (lat || lon)) {
      pos = [halfUp(lat, 6), halfUp(lon, 6)];
      fields.push(["GPS", `${fixedT(lat, 6)}, ${fixedT(lon, 6)}`]);
      if (g(6)[0] === 5 && g(6)[1].length) {
        const below = (g(5)[0] === 1 || g(5)[0] === 7) && g(5)[1][0] === 1;
        fields.push(["Magasság", `${fmtG(rat(g(6)[1][0]) * (below ? -1 : 1))} m`]);
      }
    }
  }
  return {fields, gps: pos};
}
async function readExifFile() {
  const f = $("exif-file").files[0], out = $("exif-out"), msg = $("exif-msg");
  out.replaceChildren(); msg.textContent = "";
  if (!f) return;
  const ex = parseExif(new Uint8Array(await f.slice(0, 64 * 1024 * 1024).arrayBuffer()));
  if (!ex || !ex.fields.length) {
    msg.className = "msg"; msg.textContent = "Nincs EXIF-metaadat a fájlban (vagy nem JPEG/TIFF; a közösségi oldalak általában törlik).";
    return;
  }
  msg.className = "msg okmsg"; msg.textContent = `${f.name}: ${ex.fields.length} mező`;
  const card = el("div", "card kv");
  for (const [k, v] of ex.fields) card.append(el("div", "k", k), el("div", "v", v));
  out.appendChild(card);
  if (ex.gps) {
    const [la, lo] = ex.gps;
    out.appendChild(el("div", "cat", "Térkép"));
    [["Google Maps", `https://www.google.com/maps?q=${la},${lo}`],
     ["OpenStreetMap", `https://www.openstreetmap.org/?mlat=${la}&mlon=${lo}#map=17/${la}/${lo}`],
     ["Google Street View", `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${la},${lo}`]]
      .forEach(([name, url]) => out.appendChild(linkCard({name, url})));
  } else {
    out.appendChild(el("p", "msg", "Nincs GPS-koordináta a képen."));
  }
  const a = el("div", "acts"), cp = copyBtn(ex.fields.map(([k, v]) => `${k}: ${v}`).join("\n"));
  a.append(cp, noteBtn(`EXIF ${f.name}: ` + ex.fields.map(([k, v]) => `${k}: ${v}`).join("; ")));
  out.appendChild(a);
}
async function loadTypo() {
  const dom = $("typo-domain").value.trim(), out = $("typo-out"), msg = $("typo-msg"), acts = $("typo-acts"), t = ticket("typo");
  out.replaceChildren(); acts.replaceChildren(); msg.textContent = "";
  if (!dom) return;
  try {
    const d = await api(`/api/typo?domain=${enc(dom)}&engine=${enc(engine())}`);
    if (stale("typo", t)) return;
    out.replaceChildren(); acts.replaceChildren();
    msg.className = "msg okmsg"; msg.textContent = `${d.total} változat: ${d.domain}`;
    const all = d.kinds.flatMap((k) => k.domains);
    const cpAll = copyBtn(all.join("\n")); cpAll.textContent = "Összes másolása"; acts.appendChild(cpAll);
    out.appendChild(caution());
    for (const k of d.kinds) {
      const c = el("div", "card");
      c.append(el("div", "", `${k.label} (${k.domains.length})`), linkList(k.domains, (x) => "https://" + x));
      const a = el("div", "acts"); a.appendChild(copyBtn(k.domains.join("\n"))); c.appendChild(a);
      out.appendChild(c);
    }
    out.appendChild(el("div", "cat", "Márkavédelmi dorkok"));
    d.dorks.forEach((x) => out.appendChild(dorkCard(x)));
  } catch (e) { if (!stale("typo", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
async function loadPhone() {
  const q = $("phone-q").value.trim(), out = $("phone-out"), msg = $("phone-msg"), t = ticket("phone");
  out.replaceChildren(); msg.textContent = "";
  if (!q) return;
  try {
    const d = await api(`/api/phone?q=${enc(q)}&engine=${enc(engine())}`);
    if (stale("phone", t)) return;
    out.replaceChildren();
    const card = el("div", "card kv");
    for (const f of d.facts) card.append(el("div", "k", f.name), el("div", "v", f.value));
    out.appendChild(card);
    const v = el("div", "card");
    v.append(el("div", "desc", "Írásmódok"), el("pre", "", d.variants.join("\n")));
    const a = el("div", "acts"); a.appendChild(copyBtn(d.variants.join("\n"))); v.appendChild(a);
    out.appendChild(v);
    out.appendChild(el("div", "cat", "Kereső dorkok"));
    d.dorks.forEach((x) => out.appendChild(dorkCard(x)));
    out.appendChild(el("div", "cat", "Üzenetküldők"));
    d.links.forEach((l) => out.appendChild(linkCard(l)));
  } catch (e) { if (!stale("phone", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
async function loadIp() {
  const q = $("ip-q").value.trim(), msg = $("ip-msg"), facts = $("ip-facts"), links = $("ip-links"), t = ticket("ip");
  facts.replaceChildren(); links.replaceChildren(); msg.textContent = "";
  if (!q) return;
  try {
    const d = await api(`/api/ip?q=${enc(q)}`);
    if (stale("ip", t)) return;
    facts.replaceChildren(); links.replaceChildren();
    const card = el("div", "card kv");
    for (const f of d.facts) { card.append(el("div", "k", f.name), el("div", "v", f.value)); }
    facts.appendChild(card);
    if (d.links.length) d.links.forEach((l) => links.appendChild(linkCard(l)));
    else { msg.className = "msg okmsg"; msg.textContent = "Nem publikus cím: külső recon-linkek nem relevánsak."; }
  } catch (e) { if (!stale("ip", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
async function loadIocs() {
  const text = $("ioc-text").value, out = $("ioc-out"), msg = $("ioc-msg"), acts = $("ioc-acts"), t = ticket("ioc");
  if (!text.trim()) { out.replaceChildren(); acts.replaceChildren(); msg.textContent = ""; return; }
  if (text.length > 15000) { msg.className = "msg"; msg.textContent = "Csak az első 15 000 karaktert dolgozom fel."; }
  try {
    const d = await api(`/api/iocs?text=${enc(text.slice(0, 15000))}`);
    if (stale("ioc", t)) return;
    out.replaceChildren(); acts.replaceChildren();
    if (text.length <= 15000) { msg.className = d.total ? "msg okmsg" : "msg"; msg.textContent = d.total ? `${d.total} indikátor` : "Nem találtam indikátort."; }
    if (!d.total) return;
    out.appendChild(caution());
    const all = [];
    for (const ty of d.types) {
      const vals = d.iocs[ty.key];
      if (!vals.length) continue;
      all.push(`# ${ty.label}`, ...vals, "");
      const c = el("div", "card");
      c.appendChild(el("div", "", `${ty.label} · ${vals.length}`));
      if (IOC_URL[ty.key]) c.appendChild(linkList(vals, IOC_URL[ty.key]));
      else c.appendChild(el("pre", "", vals.join("\n")));
      const a = el("div", "acts"); a.appendChild(copyBtn(vals.join("\n"))); c.appendChild(a);
      out.appendChild(c);
    }
    acts.append(copyBtn(all.join("\n")));
    acts.lastChild.textContent = "Összes másolása";
    const df = el("button", "btn small", "Defangolt szöveg másolása"); df.type = "button";
    df.addEventListener("click", () => navigator.clipboard.writeText(d.defanged).then(() => { df.textContent = "Másolva ✓"; setTimeout(() => (df.textContent = "Defangolt szöveg másolása"), 1500); }));
    const dl = el("a", "btn small", "Letöltés (.txt)");
    dl.href = "data:text/plain;charset=utf-8," + enc(all.join("\n"));
    dl.setAttribute("download", "iocs.txt");
    acts.append(df, dl);
  } catch (e) { if (!stale("ioc", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
function renderIssues(ul, issues, showOk) {
  ul.replaceChildren();
  if (!issues.length && showOk) { ul.appendChild(el("li", "ok", "Nem találtam hibát.")); return; }
  for (const i of issues) ul.appendChild(el("li", i.level, i.message));
}
async function loadLint() {
  const q = $("lint-q").value, t = ticket("lint");
  if (!q.trim()) { $("lint-out").replaceChildren(); return; }
  const d = await api(`/api/lint?q=${enc(q)}`).catch(() => null);
  if (!d || stale("lint", t)) return;
  renderIssues($("lint-out"), d.issues, true);
}
async function loadUrl() {
  const u = $("url-q").value.trim(), out = $("url-out"), msg = $("url-msg"), t = ticket("url");
  out.replaceChildren(); msg.textContent = "";
  if (!u) return;
  try {
    const d = await api(`/api/url?u=${enc(u)}`);
    if (stale("url", t)) return;
    out.replaceChildren();
    const head = el("div", "card");
    const title = el("div", "", "Kockázat");
    title.appendChild(el("span", "risk " + d.risk, d.risk));
    head.appendChild(title);
    const ul = el("ul", "issues");
    renderIssues(ul, d.flags, false);
    if (!d.flags.length) ul.appendChild(el("li", "ok", "Nem találtam gyanús jelet. (Ez nem garancia arra, hogy biztonságos.)"));
    head.appendChild(ul);
    const ha = el("div", "acts"), href = safeHref(d.url);
    if (href) ha.appendChild(extLink(href, d.risk === "alacsony" ? "Megnyitás" : "Megnyitás (óvatosan)", "btn small"));
    ha.appendChild(copyBtn(d.url));
    head.appendChild(ha);
    out.appendChild(head);
    const kv = el("div", "card kv");
    for (const p of d.parts) kv.append(el("div", "k", p.name), el("div", "v", p.value));
    out.appendChild(kv);
    if (d.params.length) {
      const pc = el("div", "card kv");
      for (const p of d.params) { const v = el("div", "v"); v.appendChild(linkify(p.value)); pc.append(el("div", "k", p.name), v); }
      out.append(el("div", "cat", "Paraméterek"), pc);
    }
  } catch (e) { if (!stale("url", t)) { msg.className = "msg"; msg.textContent = e.message; } }
}
function hashCards(rows, note) {
  const out = $("hash-out"); out.replaceChildren();
  $("hash-msg").className = "msg okmsg"; $("hash-msg").textContent = note;
  for (const r of rows) {
    const c = el("div", "card");
    c.append(el("div", "desc", r.algo), el("code", "", r.value));
    const a = el("div", "acts"); a.appendChild(copyBtn(r.value)); c.appendChild(a);
    out.appendChild(c);
  }
}
async function loadHashText() {
  const text = $("hash-text").value, t = ticket("hash");
  if (!text) { $("hash-out").replaceChildren(); $("hash-msg").textContent = ""; return; }
  const d = await api(`/api/hash?text=${enc(text)}`).catch(() => null);
  if (!d || stale("hash", t)) return;
  hashCards(d.hashes, `Szöveg (UTF-8), ${d.bytes} bájt`);
}
// MD5 (RFC 1321) — WebCrypto has no MD5, so files are hashed here, locally.
function md5(bytes) {
  const K = new Uint32Array(64), S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
  const n = bytes.length, total = (((n + 8) >>> 6) + 1) * 64, m = new Uint8Array(total);
  m.set(bytes); m[n] = 0x80;
  const bits = n * 8, dv = new DataView(m.buffer);
  dv.setUint32(total - 8, bits >>> 0, true); dv.setUint32(total - 4, Math.floor(bits / 4294967296), true);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const X = new Uint32Array(16);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) X[i] = dv.getUint32(off + i * 4, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      const tmp = D; D = C; C = B;
      const sum = (A + F + K[i] + X[g]) >>> 0, s = S[(i >> 4) * 4 + (i % 4)];
      B = (B + ((sum << s) | (sum >>> (32 - s)))) >>> 0; A = tmp;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const out = new DataView(new ArrayBuffer(16));
  [a0, b0, c0, d0].forEach((v, i) => out.setUint32(i * 4, v, true));
  return [...new Uint8Array(out.buffer)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
const hex = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, "0")).join("");
async function hashFile() {
  const f = $("hash-file").files[0], t = ticket("hash");
  if (!f) return;
  if (f.size > 512 * 1024 * 1024) { $("hash-msg").className = "msg"; $("hash-msg").textContent = "A fájl túl nagy (max. 512 MB)."; return; }
  $("hash-msg").className = "msg okmsg"; $("hash-msg").textContent = "Számolás…";
  try {
    const buf = await f.arrayBuffer();
    if (!crypto.subtle) throw new Error("A böngésző csak HTTPS-en vagy localhoston engedi a SHA-számítást.");
    const rows = [{algo: "MD5", value: md5(new Uint8Array(buf))}];
    for (const [algo, name] of [["SHA-1", "SHA-1"], ["SHA-256", "SHA-256"], ["SHA-512", "SHA-512"]])
      rows.push({algo: name, value: hex(await crypto.subtle.digest(algo, buf))});
    if (stale("hash", t)) return;
    hashCards(rows, `${f.name} · ${f.size} bájt (helyben számolva)`);
  } catch (e) { if (!stale("hash", t)) { $("hash-msg").className = "msg"; $("hash-msg").textContent = e.message; } }
}
function renderExport() {
  const box = $("export-acts"); box.replaceChildren();
  for (const ext of ["txt", "md", "csv", "json"]) {
    const a = el("a", "btn", "." + ext);
    a.setAttribute("aria-label", "Letöltés ." + ext);
    a.href = `/export.${ext}?target=${enc($("target").value.trim())}&engine=${enc(engine())}`;
    a.setAttribute("download", "");
    box.appendChild(a);
  }
}
const SEARCH = {};
// ── navigation: one source of truth is the sidebar (#side) ──
const RECENT_KEY = "osint-recent";
function navInfo(tab) {
  const b = document.querySelector(`#side button[data-tab="${tab}"]`);
  if (!b) return null;
  let g = b.previousElementSibling;
  while (g && !g.classList.contains("nav-group")) g = g.previousElementSibling;
  return {button: b, name: b.textContent.trim(), desc: b.dataset.desc || "", group: g ? g.textContent.trim() : "",
          icon: b.querySelector("use").getAttribute("href")};
}
function icon(href) {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), use = document.createElementNS(ns, "use");
  svg.setAttribute("class", "i"); use.setAttribute("href", href); svg.appendChild(use);
  return svg;
}
function setMenu(open) {
  document.body.classList.toggle("menu-open", open);
  $("scrim").hidden = !open;
  $("menu-btn").setAttribute("aria-expanded", String(open));
}
function go(tab) {
  setMenu(false);
  if (location.hash.slice(1) === tab || (tab === "home" && !location.hash)) show(tab);
  else location.hash = tab === "home" ? "" : tab;   // hashchange -> show(); the back button works
  if (tab === "home" && location.hash === "#") history.replaceState(null, "", location.pathname + location.search);
}
function show(tab) {
  const info = navInfo(tab) || navInfo("home");
  tab = info.button.dataset.tab;
  document.querySelectorAll("#side button").forEach((x) => x.setAttribute("aria-selected", String(x.dataset.tab === tab)));
  document.querySelectorAll("main > section").forEach((sec) => (sec.hidden = sec.id !== "tab-" + tab));
  const crumb = $("crumb");
  crumb.replaceChildren();
  crumb.hidden = tab === "home";
  if (tab !== "home") {
    const back = el("button", "", "Áttekintés"); back.type = "button"; back.addEventListener("click", () => go("home"));
    crumb.append(back, el("span", "sep", "›"), el("span", "", info.group), el("span", "sep", "›"), el("b", "", info.name));
    try {
      const r = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]").filter((x) => x !== tab && navInfo(x));
      localStorage.setItem(RECENT_KEY, JSON.stringify([tab].concat(r).slice(0, 5)));
    } catch (_) {}
  } else renderRecent();
  document.title = tab === "home" ? "The OSINT Vault" : `${info.name} · The OSINT Vault`;
  window.scrollTo(0, 0);
  if (tab === "export") renderExport();
  if (tab === "fav") renderFavs();
  if (tab === "notes") renderNotes();
  if (tab === "ref" && !$("ref-list").childElementCount) loadRef();
}
function tile(tab) {
  const info = navInfo(tab), t = el("button", "tile");
  t.type = "button"; t.dataset.go = tab;
  const ic = el("span", "ic"); ic.appendChild(icon(info.icon));
  const tx = el("span"); tx.append(el("b", "", info.name), el("small", "", info.desc));
  t.append(ic, tx);
  t.addEventListener("click", () => go(tab));
  return t;
}
function buildHome() {
  const host = $("home-groups");
  let grid = null;
  for (const node of $("side").children) {
    if (node.classList.contains("nav-group")) {
      const g = el("section", "group"), head = el("div", "group-head");
      head.append(el("h2", "", node.textContent.trim()), el("span", "", node.dataset.desc || ""));
      grid = el("div", "tiles");
      g.append(head, grid); host.appendChild(g);
    } else if (grid && node.dataset.tab) grid.appendChild(tile(node.dataset.tab));
  }
}
function renderRecent() {
  const host = $("recent");
  host.replaceChildren();
  let list = [];
  try { list = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]").filter((x) => navInfo(x)); } catch (_) {}
  if (!list.length) return;
  const g = el("section", "group"), head = el("div", "group-head"), chips = el("div", "chips");
  head.appendChild(el("h2", "", "Legutóbb használt"));
  for (const tab of list) {
    const info = navInfo(tab), c = el("button", "chip");
    c.type = "button"; c.append(icon(info.icon), document.createTextNode(info.name));
    c.addEventListener("click", () => go(tab));
    chips.appendChild(c);
  }
  g.append(head, chips); host.appendChild(g);
}
function fold(x) { return x.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, ""); }
function filterHome() {
  const q = fold($("home-q").value.trim());
  let shown = 0;
  document.querySelectorAll("#home-groups .group").forEach((g) => {
    let n = 0;
    g.querySelectorAll(".tile").forEach((t) => {
      const hit = !q || fold(t.textContent + " " + t.dataset.go).includes(q);
      t.hidden = !hit; if (hit) n++;
    });
    g.hidden = !n; shown += n;
  });
  $("recent").hidden = !!q;
  const msg = $("home-msg"); msg.className = "msg";
  msg.textContent = shown ? "" : "Nincs ilyen funkció. Próbáld: domain, kép, link, telefon, hash, idő.";
}
async function init() {
  const meta = await api("/api/meta");
  Object.assign(SEARCH, meta.search_urls);
  for (const [key, name] of Object.entries(meta.engines)) {
    const o = el("option", "", name); o.value = key; $("engine").appendChild(o);
  }
  const ops = $("ops-list");
  for (const o of meta.operators) {
    const c = el("div", "card");
    c.append(el("div", "", o.operator), el("code", "", o.example), el("div", "desc", o.description));
    ops.appendChild(c);
  }
  buildHome();
  document.querySelectorAll("#side button").forEach((b) => b.addEventListener("click", () => go(b.dataset.tab)));
  $("menu-btn").addEventListener("click", () => setMenu(!document.body.classList.contains("menu-open")));
  $("scrim").addEventListener("click", () => setMenu(false));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") setMenu(false); });
  window.addEventListener("hashchange", () => show(location.hash.slice(1)));
  $("home-q").addEventListener("input", filterHome);
  show(location.hash.slice(1));
  $("target").addEventListener("input", () => debounce("dorks", loadDorks));
  $("q").addEventListener("input", () => debounce("dorks", loadDorks));
  $("build-form").addEventListener("input", () => debounce("build", loadBuild));
  $("recon-domain").addEventListener("input", () => debounce("recon", () => loadLinks("recon")));
  $("uname").addEventListener("input", () => debounce("user", () => loadLinks("user")));
  $("ref-q").addEventListener("input", () => debounce("ref", loadRef));
  $("em-name").addEventListener("input", () => debounce("email", loadEmails));
  $("em-domain").addEventListener("input", () => debounce("email", loadEmails));
  $("cd-text").addEventListener("input", () => debounce("codec", loadCodec));
  $("ip-q").addEventListener("input", () => debounce("ip", loadIp));
  $("typo-domain").addEventListener("input", () => debounce("typo", loadTypo));
  $("time-q").addEventListener("input", () => debounce("time", loadTime));
  $("wc-form").addEventListener("submit", runWebcheck);
  $("subs-form").addEventListener("submit", (e) => lookup("subs", "subdomains", e, renderSubs));
  $("dns-form").addEventListener("submit", (e) => lookup("dns", "dns", e, renderDns));
  $("mailsec-form").addEventListener("submit", (e) => lookup("mailsec", "mailsec", e, renderMail));
  $("whois-form").addEventListener("submit", lookupWhois);
  $("arch-form").addEventListener("submit", (e) => lookup("arch", "wayback", e, renderArchive));
  $("rob-form").addEventListener("submit", (e) => lookup("rob", "robots", e, renderRobots));
  $("exif-file").addEventListener("change", () => readExifFile().catch((e) => { $("exif-msg").textContent = "Hiba: " + e.message; }));
  $("pw-q").addEventListener("input", renderPw);
  $("pw-show").addEventListener("click", () => { const i = $("pw-q"); i.type = i.type === "password" ? "text" : "password"; $("pw-show").textContent = i.type === "password" ? "Mutat" : "Elrejt"; });
  $("pw-go").addEventListener("click", checkPwned);
  $("mh-form").addEventListener("submit", analyzeMh);
  $("geo-q").addEventListener("input", () => debounce("geo", () => simple("geo", "geo", renderGeo)));
  $("crypto-q").addEventListener("input", () => debounce("crypto", () => simple("crypto", "crypto", renderCrypto)));
  $("iban-q").addEventListener("input", () => debounce("iban", () => simple("iban", "iban", renderIban)));
  $("img-q").addEventListener("input", () => debounce("img", () => simple("img", "imgsearch", renderLinks("Keresők"))));
  $("ua-q").addEventListener("input", () => debounce("ua", () => simple("ua", "useragent", renderUa)));
  $("ua-mine").addEventListener("click", () => { $("ua-q").value = navigator.userAgent; simple("ua", "useragent", renderUa); });
  $("report-form").addEventListener("submit", (e) => lookup("report", "report", e, renderReport));
  $("idt-q").addEventListener("input", () => debounce("idt", () => simple("idt", "idtime", renderIdt)));
  $("txt-q").addEventListener("input", () => debounce("txt", loadTxt));
  $("evid-file").addEventListener("change", evidenceFile);
  $("evid-vfile").addEventListener("change", evidenceVerify);
  $("evid-vman").addEventListener("change", evidenceVerify);
  $("evid-url").addEventListener("input", () => debounce("evidu", () => {
    const q = $("evid-url").value.trim(), out = $("evid-uout"), msg = $("evid-umsg");
    out.replaceChildren(); msg.textContent = "";
    if (q) api(`/api/archivelinks?q=${enc(q)}`).then((d) => links(out, "Archiválás", d.links)).catch((e) => { msg.className = "msg"; msg.textContent = e.message; });
  }));
  $("note-add").addEventListener("click", () => { if (addNote($("note-text").value)) { $("note-text").value = ""; renderNotes(); } });
  $("phone-q").addEventListener("input", () => debounce("phone", loadPhone));
  $("lint-q").addEventListener("input", () => debounce("lint", loadLint));
  $("url-q").addEventListener("input", () => debounce("url", loadUrl));
  $("hash-text").addEventListener("input", () => { $("hash-file").value = ""; debounce("hash", loadHashText); });
  $("hash-file").addEventListener("change", () => { $("hash-text").value = ""; hashFile(); });
  $("ioc-text").addEventListener("input", () => debounce("ioc", loadIocs));
  document.querySelectorAll("input[name=cd-mode]").forEach((r) => r.addEventListener("change", loadCodec));
  $("engine").addEventListener("change", () => { loadDorks(); loadBuild(); loadLinks("recon"); loadLinks("user"); loadEmails(); loadTypo(); loadPhone(); renderExport(); if (!$("tab-fav").hidden) renderFavs(); });
  loadDorks();
}
init().catch((e) => { $("dorks-msg").textContent = "Hiba: " + e.message; });
if ("serviceWorker" in navigator && window.isSecureContext) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}
</script>
</body>
</html>
"""

def reference_sections() -> List[dict]:
    """All reference content (the non-dork menu items) as uniform sections:
    {"id", "title", "source", "items": [{"title", "text", "url"}]}."""
    def it(title="", text="", url=None):
        return {"title": title, "text": text, "url": url}
    st, kh, ov = "Stodelov & Miloslavskaya (2022)", "Khera, Prasad & Kwanoran (2024)", "OSINT Vault"
    b = BOOK_INFO
    return [
        {"id": "usecases", "title": "High-value use case-ek", "source": ov,
         "items": [it(text=u) for u in USECASES]},
        {"id": "workflow", "title": "Nyomozási lánc", "source": ov,
         "items": [it(f"{i}. {t}", d) for i, (t, d) in enumerate(WORKFLOW, 1)]},
        {"id": "methodology", "title": "Metodológia", "source": ov,
         "items": [it(f"{n} — {t}", d) for n, t, d in METHODOLOGY]},
        {"id": "tools", "title": "OSINT eszközök", "source": st,
         "items": [it(f"{n} — {c}", d, u) for n, u, c, d in OSINT_TOOLS]},
        {"id": "mitre", "title": "MITRE ATT&CK Reconnaissance (TA0043)", "source": st,
         "items": [it(t, ", ".join(x)) for t, x in MITRE_RECON]},
        {"id": "framework", "title": "OSINT Framework", "source": st,
         "items": [it(text=n) for n in OSINT_FRAMEWORK]},
        {"id": "recs", "title": "11 ajánlás kiszivárgás ellen", "source": st,
         "items": [it(text=r) for r in PAPER_RECS]},
        {"id": "paper", "title": "Forrás tanulmány", "source": st,
         "items": [it(text=PAPER_CITATION, url=PAPER_URL)]},
        {"id": "ti", "title": "Threat Intelligence", "source": kh,
         "items": [it(f"{n} ({w})", d) for n, w, d in TI_TYPES]
                  + [it(n, d) for n, d in TI_LIFECYCLE]
                  + [it("Pyramid of Pain: " + n, d) for n, d in PYRAMID_OF_PAIN]
                  + [it("Kill Chain", " → ".join(KILL_CHAIN))]
                  + [it(n, d) for n, d in TI_SHARING]
                  + [it(n, d, u) for n, u, d in TI_FREE_SOURCES]},
        {"id": "tracking", "title": "Online tracking & ellenintézkedések", "source": kh,
         "items": [it(n, d) for n, d in TRACKING_METHODS + TRACKING_COUNTERMEASURES]},
        {"id": "practical", "title": "Gyakorlati OSINT-lépések", "source": kh,
         "items": [it(f"{i}. {n}", d) for i, (n, d) in enumerate(PRACTICAL_STEPS, 1)]},
        {"id": "metadata", "title": "Metadata eszközök", "source": kh,
         "items": [it(n, d, u) for n, u, d in METADATA_TOOLS]},
        {"id": "ai", "title": "AI az OSINT-ban", "source": kh,
         "items": [it(n, d) for n, d in AI_OSINT]},
        {"id": "socmint", "title": "SOCMINT", "source": kh,
         "items": [it(n, d) for n, d in SOCMINT]},
        {"id": "weblayers", "title": "Web rétegek + TOR", "source": kh,
         "items": [it(n, d) for n, d in WEB_LAYERS]
                  + [it("TOR kereső: " + n, "", u) for n, u in TOR_SEARCH_ENGINES]},
        {"id": "forensics", "title": "Digital Forensics", "source": kh,
         "items": [it(n, d) for n, d in FORENSICS_PROCESS + OSINT_FOR_FORENSICS]},
        {"id": "legal", "title": "Jog — APAC és nemzetközi", "source": kh,
         "items": [it(n, d) for n, d in LEGAL_APAC] + [it(n, "", u) for n, u in LEGAL_INTL]},
        {"id": "book", "title": "Forráskönyv", "source": kh,
         "items": [it(b["title"], f"{b['authors']} · {b['publisher']}, {b['year']} · ISBN: {b['isbn']}")]
                  + [it(text=c) for c in BOOK_CHAPTERS]},
    ]


def _png_icon(size: int) -> bytes:
    """App icon (magnifier on dark background) drawn with the stdlib only."""
    import struct, zlib
    bg, fg = (15, 20, 25), (79, 195, 247)
    c, r_out, r_in = size * 0.42, size * 0.24, size * 0.17
    w = size * 0.055  # half-width of the handle
    rows = []
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            px, py = x + 0.5, y + 0.5
            d = ((px - c) ** 2 + (py - c) ** 2) ** 0.5
            ring = r_in <= d <= r_out
            # handle: segment from the ring towards the bottom-right corner
            t = ((px - c) + (py - c)) / 2
            off = abs((px - c) - (py - c)) / 2 ** 0.5
            handle = r_out * 0.70 <= t <= size * 0.40 and off <= w
            row += bytes(fg if (ring or handle) else bg)
        rows.append(bytes(row))
    raw = zlib.compress(b"".join(rows), 9)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", raw) + chunk(b"IEND", b""))


_ICON_CACHE = {}


def png_icon(size: int) -> bytes:
    if size not in _ICON_CACHE:
        _ICON_CACHE[size] = _png_icon(size)
    return _ICON_CACHE[size]


WEB_MANIFEST = {
    "name": "The OSINT Vault — Dork Generator",
    "short_name": "OSINT Vault",
    "lang": "hu",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "background_color": "#0f1419",
    "theme_color": "#0f1419",
    "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
              {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"},
              {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}],
}

# Network-first service worker: the app shell is cached only as an offline fallback;
# API calls and exports always go to the server.
SERVICE_WORKER = """'use strict';
const CACHE = 'osint-vault-__BUILD__';
const SHELL = ['/', '/manifest.webmanifest', '/icon-192.png'];
self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).catch(() => {}).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || !SHELL.includes(u.pathname)) return;
  e.respondWith(fetch(e.request).then((r) => {
    if (r.ok) { const copy = r.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); }
    return r;
  }).catch(() => caches.match(e.request)));
});
"""

# Build id: changes with any change of the page or the service worker, so open pages and the
# offline cache notice every update, not only version bumps.
import hashlib as _hashlib
WEB_PAGE = WEB_PAGE.replace("__COMMON_PW__", json.dumps(COMMON_PASSWORDS, ensure_ascii=False))
BUILD = _hashlib.sha256((VERSION + WEB_PAGE + SERVICE_WORKER).encode("utf-8")).hexdigest()[:12]
WEB_PAGE = WEB_PAGE.replace("__BUILD__", BUILD)
SERVICE_WORKER = SERVICE_WORKER.replace("__BUILD__", BUILD)

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
# The page's only <script> gets a fresh nonce per response, so no injected script could ever run.
_CSP = ("default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'; "
        "img-src 'self' data:; manifest-src 'self'; worker-src 'self'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
AUTH_MAX_FAILURES, AUTH_WINDOW = 10, 900        # wrong passwords per IP / seconds before a temporary lockout
RATE_MAX, RATE_WINDOW = 600, 60                  # requests per IP / seconds
_EXPORT_TYPES = {".txt": "text/plain", ".md": "text/markdown", ".csv": "text/csv",
                 ".json": "application/json"}


import threading as _threading
_WEBCHECK_LOCK = _threading.Lock()


def _engine_param(qs) -> str:
    e = (qs.get("engine", [""])[0] or ENGINE).lower()
    return e if e in SEARCH_ENGINES else ENGINE


def web_route(path: str):
    """Pure request router: path (with query) -> (status, content_type, body_bytes, extra_headers).
    Kept free of sockets so it can be unit-tested directly."""
    u = urllib.parse.urlsplit(path)
    qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    arg = lambda k: (qs.get(k, [""])[0] or "").strip()[:300]
    short = lambda v: v if len(v) <= 60 else v[:57] + "..."

    def js(obj, status=200):
        return status, "application/json; charset=utf-8", \
            json.dumps(obj, ensure_ascii=False).encode("utf-8"), {}

    def bad(msg, status=400):
        return js({"error": msg}, status)

    eng = _engine_param(qs)
    route = u.path.rstrip("/") or "/"
    if route == "/":
        return 200, "text/html; charset=utf-8", WEB_PAGE.encode("utf-8"), {}
    if route == "/healthz":
        return 200, "text/plain; charset=utf-8", b"ok", {}
    if route == "/manifest.webmanifest":
        return 200, "application/manifest+json; charset=utf-8", \
            json.dumps(WEB_MANIFEST, ensure_ascii=False).encode("utf-8"), {}
    if route == "/sw.js":
        return 200, "text/javascript; charset=utf-8", SERVICE_WORKER.encode("utf-8"), \
            {"Service-Worker-Allowed": "/"}
    if route in ("/icon-192.png", "/icon-512.png", "/apple-touch-icon.png", "/favicon.ico"):
        size = {"/icon-512.png": 512, "/apple-touch-icon.png": 180}.get(route, 192)
        return 200, "image/png", png_icon(size), {}
    if route == "/api/emails":
        domain = normalize_domain(arg("domain"))
        if not domain: return bad(f"Érvénytelen domain: {short(arg('domain'))}")
        name = arg("name")
        if not ascii_slug(name): return bad("Adj meg egy nevet (Keresztnév Vezetéknév).")
        return js({"name": name, "domain": domain, "emails": email_candidates(name, domain),
                   "dorks": [{"category": "E-mail", "dork": d, "description": x, "search_url": search_url(d, eng)}
                             for d, x in email_dorks(name, domain)]})
    if route == "/api/iocs":
        text = (qs.get("text", [""])[0] or "")[:15000]
        found = extract_iocs(text)
        return js({"types": [{"key": k, "label": l} for k, l in IOC_TYPES], "iocs": found,
                   "defanged": defang(text), "refanged": refang(text),
                   "total": sum(len(v) for v in found.values())})
    if route == "/api/lint":
        q = (qs.get("q", [""])[0] or "")[:4000]
        return js({"q": q, "issues": [{"level": l, "message": m} for l, m in lint_dork(q)]})
    if route == "/api/url":
        a = analyze_url((qs.get("u", [""])[0] or "")[:4000])
        if not a: return bad("Érvénytelen URL.")
        return js({"url": a["url"], "risk": a["risk"],
                   "parts": [{"name": k, "value": v} for k, v in a["parts"]],
                   "params": [{"name": k, "value": v} for k, v in a["params"]],
                   "flags": [{"level": l, "message": m} for l, m in a["flags"]]})
    if route == "/api/hash":
        text = (qs.get("text", [""])[0] or "")[:15000]
        return js({"bytes": len(text.encode("utf-8")),
                   "hashes": [{"algo": a, "value": h} for a, h in hash_bytes(text.encode("utf-8"))]})
    if route == "/api/webcheck":
        target = arg("u")
        if not target: return bad("Adj meg egy címet.")
        if not _WEBCHECK_LOCK.acquire(blocking=False):
            return bad("Már fut egy ellenőrzés, várj pár másodpercet.", 429)
        try:
            r = web_check(target, allow_private=os.environ.get("OSINT_VAULT_WEBCHECK_PRIVATE") == "1")
        finally:
            _WEBCHECK_LOCK.release()
        if "error" in r: return bad(r["error"])
        out = {k: r[k] for k in ("final_url", "status", "grade", "score", "findings", "passed", "unknown", "tech")}
        out["chain"] = [{"status": st, "url": u} for st, u in r["chain"]]
        return js(out)
    if route in ("/api/dns", "/api/mailsec", "/api/whois"):
        q = arg("q")
        if not q: return bad("Adj meg egy domaint" + (" vagy IP-címet." if route == "/api/whois" else "."))
        if route != "/api/whois":
            q = normalize_domain(q)
            if not q: return bad(f"Érvénytelen domain: {short(arg('q'))}")
        if not _EXT_SLOTS.acquire(blocking=False):
            return bad("Túl sok lekérdezés fut egyszerre, várj pár másodpercet.", 429)
        try:
            r = dns_records(q) if route == "/api/dns" else mail_security(q, dkim=True) if route == "/api/mailsec" else rdap_lookup(q)
        finally:
            _EXT_SLOTS.release()
        if "error" in r:
            st, ct, b, h = bad(r["error"], 502 if "links" not in r else 404)
            return (st, ct, json.dumps(r, ensure_ascii=False).encode("utf-8"), h) if "links" in r else (st, ct, b, h)
        if route == "/api/whois": r["notes"] = [{"kind": k, "text": t} for k, t in r["notes"]]
        return js(r)
    if route in ("/api/subdomains", "/api/wayback", "/api/robots"):
        target = arg("q")
        if not target: return bad("Adj meg egy domaint.")
        if route != "/api/robots":
            target = normalize_domain(target)
            if not target: return bad(f"Érvénytelen domain: {short(arg('q'))}")
        if not _EXT_SLOTS.acquire(blocking=False):
            return bad("Túl sok lekérdezés fut egyszerre, várj pár másodpercet.", 429)
        try:
            if route == "/api/subdomains": r = subdomains(target)
            elif route == "/api/wayback": r = wayback(target)
            else: r = robots_check(target, allow_private=os.environ.get("OSINT_VAULT_WEBCHECK_PRIVATE") == "1")
        finally:
            _EXT_SLOTS.release()
        if "error" in r: return bad(r["error"], 502 if route != "/api/robots" else 400)
        return js(r)
    if route == "/api/report":
        d = normalize_domain(arg("q"))
        if not d: return bad(f"Érvénytelen domain: {short(arg('q'))}")
        if not _EXT_SLOTS.acquire(blocking=False):
            return bad("Túl sok lekérdezés fut egyszerre, várj pár másodpercet.", 429)
        try:
            rep = domain_report(d, allow_private=os.environ.get("OSINT_VAULT_WEBCHECK_PRIVATE") == "1")
        finally:
            _EXT_SLOTS.release()
        if len(rep["errors"]) == 6: return bad("Egyik forrás sem érhető el: " + next(iter(rep["errors"].values())), 502)
        return js({"domain": d, "generated_utc": rep["generated_utc"], "key_findings": rep["key_findings"],
                   "errors": rep["errors"], "markdown": report_markdown(rep)})
    if route == "/api/idtime":
        r = decode_id(arg("q"))
        if not r: return bad("Nem találtam idő-alapú azonosítót (szám vagy X / TikTok / Discord / Instagram link).")
        return js(r)
    if route == "/api/textinspect":
        t = (qs.get("text", [""])[0] or "")[:20000]
        if not t.strip(): return bad("Üres szöveg.")
        return js(inspect_text(t))
    if route == "/api/pwned":
        p = arg("prefix")
        if not re.fullmatch(r"[0-9A-Fa-f]{5}", p): return bad("Érvénytelen előtag (5 hexadecimális karakter kell).")
        if not _EXT_SLOTS.acquire(blocking=False):
            return bad("Túl sok lekérdezés fut egyszerre, várj pár másodpercet.", 429)
        try:
            r = pwned_range(p)
        finally:
            _EXT_SLOTS.release()
        if "error" in r: return bad(r["error"], 502)
        return js(r)
    if route == "/api/mailheaders":
        r = parse_email_headers((qs.get("text", [""])[0] or "")[:30000])
        if not r: return bad("Nem találtam e-mail fejlécet.")
        return js(r)
    if route == "/api/geo":
        pts = parse_coords((qs.get("q", [""])[0] or "")[:2000])
        if not pts: return bad("Nem találtam koordinátát (pl. 47.4979, 19.0402).")
        out = []
        for p in pts[:2]:
            c = coord_info(*p); c["links"] = [{"name": n, "url": u} for n, u in c["links"]]; out.append(c)
        return js({"points": out, "distance": geo_distance(pts[0], pts[1]) if len(pts) > 1 else None})
    if route == "/api/crypto":
        r = crypto_address(arg("q"))
        if not r: return bad("Nem ismert kriptó-címformátum (BTC, ETH/EVM, LTC, DOGE, TRX, XMR).")
        r["links"] = [{"name": n, "url": u} for n, u in r["links"]]
        return js(r)
    if route == "/api/iban":
        r = iban_check(arg("q"))
        if not r: return bad("Nem IBAN formátum (két betű, két szám, majd a számla).")
        return js(r)
    if route in ("/api/imgsearch", "/api/archivelinks"):
        q = (qs.get("q", [""])[0] or "").strip()[:2000]
        ls = (reverse_image_links if route == "/api/imgsearch" else archive_links)(q)
        if not ls: return bad("Adj meg egy http(s) URL-t.")
        return js({"links": [{"name": n, "url": u} for n, u in ls]})
    if route == "/api/useragent":
        r = parse_user_agent((qs.get("q", [""])[0] or "")[:1000])
        if not r: return bad("Üres User-Agent.")
        return js(r)
    if route == "/api/version":
        return js({"version": VERSION, "build": BUILD})
    if route == "/api/time":
        t = parse_time(arg("q"))
        if not t: return bad("Nem ismerem fel: Unix-idő, FILETIME, WebKit, ISO 8601, ÉÉÉÉ-HH-NN ÓÓ:PP, e-mail dátum vagy „most”.")
        return js({"utc": t["utc"].isoformat(), "rows": [{"name": k, "value": v} for k, v in t["rows"]]})
    if route == "/api/typo":
        domain = normalize_domain(arg("domain"))
        rows = typo_domains(domain) if domain else []
        if not rows: return bad(f"Érvénytelen domain: {short(arg('domain'))}")
        return js({"domain": domain, "total": len(rows),
                   "kinds": [{"key": k, "label": l, "domains": [c for kk, c in rows if kk == k]}
                             for k, l in TYPO_KINDS if any(kk == k for kk, _ in rows)],
                   "dorks": [{"category": "Márkavédelem", "dork": q, "description": x, "search_url": search_url(q, eng)}
                             for q, x in typo_dorks(domain)]})
    if route == "/api/phone":
        p = phone_info(arg("q"))
        if not p: return bad("Érvénytelen telefonszám (+országkóddal vagy 06-tal add meg).")
        return js({"e164": p["e164"], "country": p["country"], "variants": p["variants"],
                   "facts": [{"name": k, "value": v} for k, v in p["facts"]],
                   "links": [{"name": n, "url": u} for n, u in p["links"]],
                   "dorks": [{"category": "Telefon", "dork": q, "description": x, "search_url": search_url(q, eng)}
                             for q, x in p["dorks"]]})
    if route == "/api/ip":
        info = ip_info(arg("q"))
        if not info: return bad(f"Érvénytelen IP-cím vagy hálózat: {short(arg('q'))}")
        return js({"input": info["input"], "kind": info["kind"],
                   "facts": [{"name": k, "value": v} for k, v in info["facts"]],
                   "links": [{"name": n, "url": u} for n, u in info["links"]]})
    if route in ("/api/decode", "/api/encode"):
        text = (qs.get("text", [""])[0] or "")[:4000]
        if route == "/api/encode":
            return js({"results": [{"method": m, "value": v} for m, v in encode_all(text)]})
        return js({"hash": identify_hash(text),
                   "results": [{"method": m, "value": v} for m, v in decode_all(text)]})
    if route == "/api/reference":
        secs = reference_sections()
        term = arg("q").casefold()
        if term:
            hit = lambda *vals: any(term in (v or "").casefold() for v in vals)
            secs = [sec if hit(sec["title"], sec["source"]) else   # whole section on a title match
                    dict(sec, items=[i for i in sec["items"] if hit(*i.values())])
                    for sec in secs]
            secs = [sec for sec in secs if sec["items"]]
        return js({"q": arg("q"), "sections": secs})
    if route == "/api/meta":
        return js({"version": VERSION, "build": BUILD,
                   "engines": {k: v[0] for k, v in SEARCH_ENGINES.items()},
                   "search_urls": {k: v[1] for k, v in SEARCH_ENGINES.items()},
                   "default_engine": ENGINE,
                   "categories": [{"name": n, "hu": hu, "count": len(items)} for n, hu, items in CATEGORIES],
                   "operators": [{"operator": o, "example": e, "description": d} for o, e, d in OPERATORS]})
    if route == "/api/dorks":
        target = arg("target")
        domain = None
        if target:
            domain = normalize_domain(target)
            if not domain: return bad(f"Érvénytelen domain: {short(target)}")
        term = arg("q")
        rows = all_dorks(domain)
        if term:
            t = term.casefold()
            rows = [r for r in rows if any(t in x.casefold() for x in r)]
        return js({"target": domain, "q": term, "engine": eng,
                   "rows": [{"category": c, "dork": d, "description": x, "search_url": search_url(d, eng)}
                            for c, d, x in rows]})
    if route == "/api/build":
        q = build_query(**{k: arg(k) for k in ("site", "filetype", "intitle", "inurl",
                                               "phrase", "or_", "exclude", "extra")})
        return js({"query": q, "search_url": search_url(q, eng) if q else "",
                   "issues": [{"level": l, "message": m} for l, m in lint_dork(q)] if q else []})
    if route == "/api/recon":
        domain = normalize_domain(arg("domain"))
        if not domain: return bad(f"Érvénytelen domain: {short(arg('domain'))}")
        return js({"domain": domain, "links": [{"name": n, "url": l} for n, l in recon_links(domain, eng)]})
    if route == "/api/username":
        user = arg("u")
        if not valid_username(user):
            return bad("Csak betű, szám, pont, kötőjel és aláhúzás (max. 40).")
        return js({"username": user.lstrip("@"),
                   "links": [{"name": n, "url": l} for n, l in username_links(user, eng)]})
    if route.startswith("/export."):
        ext = "." + route.rsplit(".", 1)[1].lower()
        if ext not in _EXPORT_TYPES: return bad(f"Ismeretlen formátum: {ext}", 404)
        target = arg("target")
        domain = None
        if target:
            domain = normalize_domain(target)
            if not domain: return bad(f"Érvénytelen domain: {short(target)}")
        name = f"dorks-{domain}{ext}" if domain else f"dorks{ext}"
        body = render_export(ext, domain, eng).encode("utf-8")
        return 200, _EXPORT_TYPES[ext] + "; charset=utf-8", body, \
            {"Content-Disposition": f'attachment; filename="{name}"'}
    return bad("Nem található.", 404)


# ── two-factor login (TOTP, RFC 6238): works with Google Authenticator, Microsoft Authenticator, Aegis, 1Password … ──
def _b32_secret(secret: str) -> Optional[bytes]:
    import base64
    s = re.sub(r"[\s-]", "", secret or "").upper()
    if not s or not re.fullmatch(r"[A-Z2-7]+=*", s): return None
    try:
        key = base64.b32decode(s + "=" * (-len(s.rstrip("=")) % 8 if "=" not in s else 0))
    except (ValueError, TypeError):
        return None
    return key if len(key) >= 10 else None


def totp_code(key: bytes, counter: int, digits: int = 6) -> str:
    import hmac, hashlib, struct
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)


def totp_match(key: bytes, code: str, now: Optional[float] = None, step: int = 30) -> Optional[int]:
    """The time step the code belongs to (now ±1 step for clock drift), or None."""
    import hmac, time
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code): return None
    t = int((time.time() if now is None else now) // step)
    for c in (t, t - 1, t + 1):
        if hmac.compare_digest(totp_code(key, c), code): return c
    return None


def totp_new_secret() -> str:
    import base64, secrets
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def action_totp_setup():
    import time
    secret = totp_new_secret()
    key = _b32_secret(secret)
    uri = f"otpauth://totp/OSINT%20Vault?secret={secret}&issuer=OSINT%20Vault&algorithm=SHA1&digits=6&period=30"
    print(f"\n{C.BOLD}  KÉTLÉPCSŐS BELÉPÉS BEÁLLÍTÁSA{C.RESET}\n")
    print(f"  1. Hitelesítő alkalmazásban (Google/Microsoft Authenticator, Aegis …): „Kulcs megadása”")
    print(f"     Fiók: OSINT Vault   Kulcs: {C.YELLOW}{' '.join(secret[i:i + 4] for i in range(0, len(secret), 4))}{C.RESET}   Típus: időalapú")
    print(f"  2. A szerveren (deploy/.env):  {C.CYAN}OSINT_VAULT_TOTP_SECRET={secret}{C.RESET}")
    print(f"  3. Újraindítás után a belépéshez a jelszó mellé a 6 jegyű kód is kell.\n")
    print(f"  {C.GRAY}otpauth URI (jelszókezelőkhöz): {uri}{C.RESET}")
    print(f"  {C.GRAY}Ellenőrzés: most ezt a kódot kell mutatnia: {totp_code(key, int(time.time() // 30))}{C.RESET}")
    print(f"  {C.RED}A kulcsot ne oszd meg senkivel, és ne tedd nyilvános helyre.{C.RESET}\n")


LOGIN_PAGE = """<!DOCTYPE html>
<html lang="hu"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Belépés · The OSINT Vault</title><meta name="robots" content="noindex">
<style>
:root{color-scheme:dark light}
body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
  background:radial-gradient(circle at 50% 30%,#0c4a6e,#020617 70%);color:#e2e8f0;padding:16px}
*{box-sizing:border-box}
form{width:100%;max-width:360px;background:rgba(15,23,42,.92);border:1px solid #1e3a5f;border-radius:16px;padding:28px;
  box-shadow:0 20px 60px rgba(0,0,0,.5)}
h1{font-size:20px;letter-spacing:.06em;margin:0 0 4px}h1 span{color:#38bdf8}
p{margin:0 0 18px;color:#94a3b8;font-size:14px}
label{display:block;font-size:13px;color:#94a3b8;margin:14px 0 6px}
input{width:100%;box-sizing:border-box;padding:12px 14px;border-radius:10px;border:1px solid #334155;background:#020617;color:#f8fafc;font:inherit}
input:focus{outline:2px solid #38bdf8;border-color:#38bdf8}
button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:10px;background:#38bdf8;color:#04121c;font:600 16px system-ui;cursor:pointer}
.err{background:rgba(239,68,68,.15);color:#fca5a5;border-radius:10px;padding:10px 12px;margin:0 0 6px;font-size:14px}
</style></head><body>
<form method="post" action="/login" autocomplete="on">
  <h1>THE <span>OSINT</span> VAULT</h1><p>Védett felület – jelentkezz be.</p>
  <!--MSG-->
  <label for="pw">Jelszó</label><input id="pw" name="password" type="password" autocomplete="current-password" required autofocus>
  <!--CODE-->
  <button type="submit">Belépés</button>
</form></body></html>"""
_LOGIN_CODE_FIELD = ('<label for="code">Kód a hitelesítő alkalmazásból</label><input id="code" name="code" inputmode="numeric" '
                     'pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" placeholder="123 456" required>')
SESSION_COOKIE, SESSION_TTL = "ov_session", 12 * 3600


def make_server(host: str = "127.0.0.1", port: int = 8080, password: Optional[str] = None,
                quiet: bool = False, trust_proxy: Optional[bool] = None, totp_secret: Optional[str] = None):
    """Create (not start) the HTTP server. port=0 picks a free port.
    trust_proxy: take the client IP / scheme from X-Forwarded-For / -Proto (only behind your own reverse proxy;
    default: OSINT_VAULT_TRUST_PROXY=1).
    totp_secret: base32 key for two-factor login (default: OSINT_VAULT_TOTP_SECRET); needs a password too."""
    import base64, hmac, secrets, time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    expected = None
    if password:
        expected = password.encode("utf-8")
    if trust_proxy is None:
        trust_proxy = os.environ.get("OSINT_VAULT_TRUST_PROXY") == "1"
    if totp_secret is None:
        totp_secret = os.environ.get("OSINT_VAULT_TOTP_SECRET") or None
    totp_key = _b32_secret(totp_secret) if totp_secret else None
    if totp_secret and not totp_key:
        raise ValueError("Érvénytelen OSINT_VAULT_TOTP_SECRET (base32 kulcs kell: python3 dork.py --totp-setup).")
    if totp_key and expected is None:
        raise ValueError("A kétlépcsős belépéshez jelszó is kell (OSINT_VAULT_PASSWORD).")
    guard = _threading.Lock()
    failures = {}      # ip -> [timestamps of wrong passwords]
    hits = {}          # ip -> [window start, count]
    sessions = {}      # token -> expiry
    used_steps = set()  # TOTP time steps already used: a code works once

    class Handler(BaseHTTPRequestHandler):
        server_version = "OSINTVault/" + VERSION
        timeout = 20       # drop connections that stall (slowloris)

        def _client_ip(self) -> str:
            ip = self.client_address[0]
            if trust_proxy:
                xff = self.headers.get("X-Forwarded-For", "")
                if xff.strip(): ip = xff.split(",")[-1].strip()
            return ip

        def _limited(self, ip: str) -> Optional[str]:
            now = time.time()
            with guard:
                if len(hits) > 10000: hits.clear()
                w = hits.get(ip)
                if not w or now - w[0] >= RATE_WINDOW: w = hits[ip] = [now, 0]
                w[1] += 1
                if w[1] > RATE_MAX: return "Túl sok kérés, várj egy percet."
                if expected is not None:
                    recent = [t for t in failures.get(ip, []) if now - t < AUTH_WINDOW]
                    failures[ip] = recent
                    if len(recent) >= AUTH_MAX_FAILURES:
                        return "Túl sok hibás jelszó erről a címről. Próbáld újra 15 perc múlva."
            return None

        def _failed_login(self, ip: str):
            with guard:
                if len(failures) > 10000: failures.clear()
                failures.setdefault(ip, []).append(time.time())

        def version_string(self):
            return self.server_version

        def log_message(self, fmt, *a):
            if not quiet:
                sys.stderr.write(f"{self.address_string()} - {fmt % a}\n")

        def _session(self) -> Optional[str]:
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == SESSION_COOKIE and v:
                    with guard:
                        exp = sessions.get(v)
                        if exp and exp > time.time(): return v
                        sessions.pop(v, None)
            return None

        def _https(self) -> bool:
            return trust_proxy and self.headers.get("X-Forwarded-Proto", "").lower() == "https"

        def _cookie(self, token: str, max_age: int) -> str:
            return (f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
                    + ("; Secure" if self._https() else ""))

        def _authorized(self) -> bool:
            if expected is None: return True
            if urllib.parse.urlsplit(self.path).path == "/healthz": return True  # for health checks
            if self._session(): return True
            if totp_key: return False          # with two-factor login only the login form lets you in
            h = self.headers.get("Authorization", "")
            if not h.startswith("Basic "): return False
            try:
                raw = base64.b64decode(h[6:].strip(), validate=True)
            except Exception:
                return False
            pw = raw.split(b":", 1)[1] if b":" in raw else b""
            return hmac.compare_digest(pw, expected)

        def _login_page(self, status: int, msg: str = ""):
            page = LOGIN_PAGE.replace("<!--CODE-->", _LOGIN_CODE_FIELD if totp_key else "")
            if msg: page = page.replace("<!--MSG-->", f'<div class="err" role="alert">{msg}</div>')
            return status, "text/html; charset=utf-8", page.encode("utf-8"), {}

        def _wants_html(self) -> bool:
            return "text/html" in self.headers.get("Accept", "")

        def _reply(self, head_only=False, result=None):
            ip = self._client_ip()
            path = urllib.parse.urlsplit(self.path).path
            health = path == "/healthz"
            why = None if health or result else self._limited(ip)
            if result:
                status, ctype, body, extra = result
            elif len(self.path) > 60000:      # long pasted texts (IOC, e-mail headers) travel in the query
                status, ctype, body, extra = 414, "text/plain; charset=utf-8", "Túl hosszú cím.".encode("utf-8"), {}
            elif why:
                status, ctype, body, extra = 429, "text/plain; charset=utf-8", why.encode("utf-8"), {"Retry-After": "60"}
            elif path == "/logout":
                tok = self._session()
                if tok:
                    with guard: sessions.pop(tok, None)
                status, ctype, body, extra = 303, "text/plain; charset=utf-8", b"", \
                    {"Location": "/", "Set-Cookie": self._cookie("", 0)}
            elif not self._authorized():
                if self.headers.get("Authorization"): self._failed_login(ip)
                if expected is not None and (self._wants_html() or totp_key):
                    status, ctype, body, extra = self._login_page(401)
                    if not self._wants_html():
                        status, ctype, body, extra = 401, "application/json; charset=utf-8", \
                            json.dumps({"error": "Bejelentkezés szükséges."}).encode("utf-8"), {}
                else:
                    status, ctype, body, extra = 401, "text/plain; charset=utf-8", "Jelszó szükséges.".encode("utf-8"), \
                        {"WWW-Authenticate": 'Basic realm="OSINT Vault", charset="UTF-8"'}
            else:
                try:
                    status, ctype, body, extra = web_route(self.path)
                except Exception as e:  # never kill the server on a bad request
                    status, ctype, body, extra = 500, "application/json; charset=utf-8", \
                        json.dumps({"error": f"Belső hiba: {type(e).__name__}"}).encode("utf-8"), {}
            nonce = secrets.token_urlsafe(18)
            if ctype.startswith("text/html"):
                body = body.replace(b"<script>", b'<script nonce="' + nonce.encode() + b'">', 1)
                if status == 200 and expected is not None and self._session():   # logged in with the form: logout link
                    body = body.replace(b'id="logout" href="/logout" hidden', b'id="logout" href="/logout"', 1)
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", _CSP.format(nonce=nonce))
            if self._https():
                self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            for k, v in list(_SECURITY_HEADERS.items()) + list(extra.items()):
                self.send_header(k, v)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def do_GET(self): self._reply()
        def do_HEAD(self): self._reply(head_only=True)

        def _not_allowed(self):
            body = b'{"error": "Method not allowed"}'
            self.send_response(405)
            self.send_header("Allow", "GET, HEAD" + (", POST" if expected is not None else ""))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_PUT = do_DELETE = do_PATCH = _not_allowed

        def do_POST(self):
            if expected is None or urllib.parse.urlsplit(self.path).path != "/login":
                return self._not_allowed()
            ip = self._client_ip()
            why = self._limited(ip)
            if why:
                return self._reply(result=(429, "text/plain; charset=utf-8", why.encode("utf-8"), {"Retry-After": "60"}))
            origin = self.headers.get("Origin")
            if origin and origin != "null" and urllib.parse.urlsplit(origin).netloc != self.headers.get("Host", ""):
                return self._reply(result=(403, "text/plain; charset=utf-8", "Idegen oldalról nem lehet belépni.".encode("utf-8"), {}))
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if not 0 < n <= 4096:
                return self._reply(result=(413 if n > 4096 else 400, "text/plain; charset=utf-8", b"", {}))
            form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)
            pw = (form.get("password") or [""])[0].encode("utf-8")
            good = hmac.compare_digest(pw, expected)
            step = None
            if totp_key:
                step = totp_match(totp_key, (form.get("code") or [""])[0])
                with guard:
                    if step is not None and step in used_steps: step = None     # replayed code
                    if good and step is not None:
                        used_steps.add(step)
                        if len(used_steps) > 100: used_steps.discard(min(used_steps))
                good = good and step is not None
            if not good:
                self._failed_login(ip)
                if not quiet: sys.stderr.write(f"[auth] sikertelen belépés: {ip}\n")
                msg = "Hibás jelszó vagy kód." if totp_key else "Hibás jelszó."
                return self._reply(result=self._login_page(401, msg))
            tok = secrets.token_urlsafe(32)
            now = time.time()
            with guard:
                for k in [k for k, v in sessions.items() if v <= now]: sessions.pop(k)
                if len(sessions) > 1000: sessions.pop(min(sessions, key=sessions.get))
                sessions[tok] = now + SESSION_TTL
                failures.pop(ip, None)
            if not quiet: sys.stderr.write(f"[auth] sikeres belépés: {ip}\n")
            self._reply(result=(303, "text/plain; charset=utf-8", b"", {"Location": "/", "Set-Cookie": self._cookie(tok, SESSION_TTL)}))

    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((host, port), Handler)


def serve(host: str = "127.0.0.1", port: int = 8080, password: Optional[str] = None) -> int:
    try:
        srv = make_server(host, port, password)
    except OSError as e:
        err(f"A szerver nem indult el ({host}:{port}): {e}")
        return 1
    except ValueError as e:
        err(str(e))
        return 1
    if password and len(password) < 12:
        warn("Rövid jelszó: legalább 12 karaktert ajánlok (pl. négy véletlen szó).")
    if os.environ.get("OSINT_VAULT_TOTP_SECRET"):
        ok("Kétlépcsős belépés bekapcsolva (jelszó + 6 jegyű kód).")
    real_port = srv.server_address[1]
    shown = "localhost" if host in ("127.0.0.1", "::1", "localhost") else host
    ok(f"Webes felület: http://{shown}:{real_port}/   (leállítás: Ctrl+C)")
    if host not in ("127.0.0.1", "::1", "localhost"):
        if password:
            ok("Jelszóval védve: a böngészőben belépőoldal, szkriptből Basic auth (ha nincs kétlépcsős kód).")
        else:
            warn("Más gépekről is elérhető, jelszó nélkül! Állíts be OSINT_VAULT_PASSWORD-öt.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        srv.server_close()
    ok("Szerver leállítva.")
    return 0


def action_serve():
    header()
    print(f"{C.BOLD}  WEBES FELÜLET{C.RESET} {C.GRAY}— böngészőből használható, telefonról is{C.RESET}\n")
    p = prompt("Port (Enter = 8080, 0 = vissza):")
    if p == "0": return
    try:
        port = int(p) if p else 8080
        if not 1 <= port <= 65535: raise ValueError
    except ValueError:
        invalid("Érvénytelen port."); return
    serve("127.0.0.1", port, os.environ.get("OSINT_VAULT_PASSWORD") or None)
    pause()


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
    host, e3 = _take_option(args, "--host")
    port_s, e4 = _take_option(args, "--port")
    if e1 or e2 or e3 or e4:
        err(e1 or e2 or e3 or e4); return 1
    if (host is not None or port_s is not None) and args[:1] != ["--serve"]:
        err("A --host és a --port csak a --serve mellett használható."); return 1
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
    if cmd == "--serve":
        if len(args) > 1: err(f"Ismeretlen paraméter: {args[1]}"); return 1
        try:
            port = int(port_s) if port_s is not None else int(os.environ.get("PORT", "8080"))
            if not 0 <= port <= 65535: raise ValueError
        except ValueError:
            err(f"Érvénytelen port: {port_s if port_s is not None else os.environ.get('PORT')}"); return 1
        return serve(host or os.environ.get("HOST", "127.0.0.1"), port,
                     os.environ.get("OSINT_VAULT_PASSWORD") or None)
    if cmd == "--target-pack":
        action_target(domain); return 0
    if cmd == "--export":
        if len(args) < 2: err("A(z) --export kapcsolóhoz fájlnév kell."); return 1
        try:
            n = export_dorks(args[1], domain)
        except (ValueError, OSError) as e:
            err(str(e)); return 1
        ok(f"{n} dork kiírva: {args[1]}"); return 0
    if cmd == "--emails":
        if len(args) < 3:
            err('Használat: --emails "Keresztnév Vezetéknév" domain.hu'); return 1
        d = normalize_domain(args[-1])
        if not d: err(f"Érvénytelen domain: {args[-1]}"); return 1
        name = " ".join(args[1:-1])
        if not ascii_slug(name): err(f"Érvénytelen név: {name}"); return 1
        action_emails(name, d); return 0
    if cmd in ("--iocs", "--defang", "--refang"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz szöveg kell (vagy - a standard bemenethez)."); return 1
        text = sys.stdin.read() if args[1:] == ["-"] else " ".join(args[1:])
        if cmd == "--defang": print(defang(text)); return 0
        if cmd == "--refang": print(refang(text)); return 0
        if not any(extract_iocs(text).values()):
            warn("Nem találtam indikátort."); return 1
        action_iocs(text); return 0
    if cmd in ("--lint", "--url", "--hash"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz érték kell."); return 1
        val = " ".join(args[1:])
        if cmd == "--lint":
            action_lint(val)
            return 1 if any(l == "error" for l, _ in lint_dork(val)) else 0
        if cmd == "--url":
            if not analyze_url(val): err(f"Érvénytelen URL: {val}"); return 1
            action_url(val); return 0
        if val == "-":
            data = sys.stdin.buffer.read()
            for name, h in hash_bytes(data): print(f"{name:<8} {h}")
            return 0
        action_hash(val); return 0
    if cmd == "--webcheck":
        if len(args) < 2: err("A(z) --webcheck kapcsolóhoz cím kell."); return 1
        r = web_check(args[1], allow_private=True)
        if "error" in r: err(r["error"]); return 1
        action_webcheck(args[1], r)
        return 2 if any(f["level"] == "magas" for f in r["findings"]) else 0
    if cmd == "--notes":
        rows = read_notes()
        for l in rows: print(l)
        if not rows: info(f"A napló üres: {notes_path()}")
        return 0
    if cmd in ("--exif", "--time", "--note"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz érték kell."); return 1
        val = " ".join(args[1:])
        if cmd == "--note":
            try:
                ok("Mentve: " + add_note(val)); return 0
            except (ValueError, OSError) as e:
                err(str(e)); return 1
        if cmd == "--time":
            if not parse_time(val): err(f"Nem ismerem fel: {val}"); return 1
            action_time(val); return 0
        if not os.path.isfile(val): err(f"Nincs ilyen fájl: {val}"); return 1
        with open(val, "rb") as f:
            ex = parse_exif(f.read(64 * 1024 * 1024))
        action_exif(val)
        return 0 if ex and ex["fields"] else 1
    if cmd in ("--typo", "--phone"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz érték kell."); return 1
        val = " ".join(args[1:])
        if cmd == "--typo":
            if not typo_domains(val): err(f"Érvénytelen domain: {val}"); return 1
            action_typo(val); return 0
        if not phone_info(val):
            err(f"Érvénytelen telefonszám: {val} (+országkóddal vagy 06-tal add meg)"); return 1
        action_phone(val); return 0
    if cmd == "--ip":
        if len(args) < 2: err("A(z) --ip kapcsolóhoz cím vagy hálózat kell."); return 1
        if not ip_info(args[1]): err(f"Érvénytelen IP-cím vagy hálózat: {args[1]}"); return 1
        action_ip(args[1]); return 0
    if cmd in ("--decode", "--encode"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz szöveg kell."); return 1
        text = " ".join(args[1:])
        action_codec(cmd[2:], text)
        return 0 if (decode_all(text) or identify_hash(text)) or cmd == "--encode" else 1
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
        print(f"The OSINT Vault — Google Dork Generator v{VERSION} (CLI)"); return 0
    if cmd in ("--dns", "--mailsec", "--whois"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz érték kell."); return 1
        if cmd == "--whois":
            r = rdap_lookup(args[1])
            if "error" in r: err(r["error"]); return 1
            action_whois(args[1]); return 0
        d = normalize_domain(args[1])
        if not d: err(f"Érvénytelen domain: {args[1]}"); return 1
        r = dns_records(d) if cmd == "--dns" else mail_security(d)
        if "error" in r: err(r["error"]); return 1
        (action_dns if cmd == "--dns" else action_mailsec)(d)
        return 2 if cmd == "--mailsec" and any(f["level"] == "magas" for f in r["findings"]) else 0
    if cmd in ("--subdomains", "--wayback", "--robots"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz cím kell."); return 1
        if cmd == "--robots":
            r = robots_check(args[1], allow_private=True)
            if "error" in r: err(r["error"]); return 1
            action_robots(args[1]); return 0
        d = normalize_domain(args[1])
        if not d: err(f"Érvénytelen domain: {args[1]}"); return 1
        r = subdomains(d) if cmd == "--subdomains" else wayback(d)
        if "error" in r: err(r["error"]); return 1
        (action_subdomains if cmd == "--subdomains" else action_wayback)(d); return 0
    if cmd == "--password":
        action_password(); return 0 if sys.stdin.isatty() else (2 if _LAST_PW.get("pwned") else 0)
    if cmd == "--mailheaders":
        src = args[1] if len(args) > 1 else "-"
        try:
            raw = sys.stdin.read() if src == "-" else open(src, encoding="utf-8", errors="replace").read()
        except OSError as e:
            err(str(e)); return 1
        r = parse_email_headers(raw)
        if not r: err("Nem találtam e-mail fejlécet."); return 1
        action_mailheaders(raw); return 2 if r["warnings"] else 0
    if cmd in ("--geo", "--crypto", "--iban", "--imgsearch", "--useragent", "--archive"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz érték kell."); return 1
        val = " ".join(args[1:])
        if cmd == "--geo":
            if not parse_coords(val): err(f"Nem találtam koordinátát: {val}"); return 1
            action_geo(val); return 0
        if cmd == "--crypto":
            r = crypto_address(val)
            if not r: err(f"Nem ismert kriptó-cím: {val}"); return 1
            action_crypto(val); return 0 if r["valid"] else 2
        if cmd == "--iban":
            r = iban_check(val)
            if not r: err(f"Nem IBAN: {val}"); return 1
            action_iban(val); return 0 if r["valid"] else 2
        if cmd == "--useragent":
            action_useragent(val); return 0
        fn, act = (reverse_image_links, action_imgsearch) if cmd == "--imgsearch" else (archive_links, action_archive)
        if not fn(val): err(f"Érvénytelen URL: {val}"); return 1
        act(val); return 0
    if cmd == "--report":
        if len(args) < 2: err("A(z) --report kapcsolóhoz domain kell."); return 1
        d = normalize_domain(args[1])
        if not d: err(f"Érvénytelen domain: {args[1]}"); return 1
        action_report(d, args[2] if len(args) > 2 else None); return 0
    if cmd == "--idtime":
        if len(args) < 2: err("A(z) --idtime kapcsolóhoz azonosító vagy link kell."); return 1
        if not decode_id(" ".join(args[1:])): err(f"Nem találtam idő-alapú azonosítót: {' '.join(args[1:])}"); return 1
        action_idtime(" ".join(args[1:])); return 0
    if cmd == "--textinspect":
        text = sys.stdin.read() if args[1:] == ["-"] else " ".join(args[1:])
        if not text: err("A(z) --textinspect kapcsolóhoz szöveg kell (vagy - a bemenethez)."); return 1
        action_textinspect(text); return 2 if inspect_text(text)["warnings"] else 0
    if cmd in ("--evidence", "--verify"):
        if len(args) < 2: err(f"A(z) {cmd} kapcsolóhoz fájl kell."); return 1
        if cmd == "--verify":
            r = verify_evidence(args[1], args[2] if len(args) > 2 else None)
            if "error" in r: err(r["error"]); return 1
            if r["intact"]: ok(f"VÁLTOZATLAN: {r['file']} (SHA-256 egyezik, gyűjtve: {r['collected_utc']})"); return 0
            err(f"MEGVÁLTOZOTT: {r['file']}\n    várt:   {r['expected']}\n    kapott: {r['actual']}"); return 2
        if not os.path.isfile(args[1]): err(f"Nincs ilyen fájl: {args[1]}"); return 1
        action_evidence(args[1], " ".join(args[2:])); return 0
    if cmd == "--totp-setup":
        action_totp_setup(); return 0
    if cmd == "--check-update":
        r = check_update()
        if "error" in r: err(r["error"]); return 1
        if r["status"] == "newer": info(f"Új verzió érhető el: v{VERSION} → v{r['remote']} (python dork.py --update)"); return 3
        ok(f"Naprakész (v{VERSION})."); return 0
    if cmd == "--update":
        done, msg = self_update()
        (ok if done else err)(msg); return 0 if done else 1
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
    ("31", C.BLUE, "Webes felület indítása", action_serve),
    ("32", C.BLUE, "E-mail formátumok", action_emails),
    ("33", C.BLUE, "Dekódoló / kódoló / hash", action_codec),
    ("34", C.BLUE, "IOC-kinyerő (defang)", action_iocs),
    ("35", C.BLUE, "IP / CIDR", action_ip),
    ("36", C.BLUE, "Dork-ellenőrző (linter)", action_lint),
    ("37", C.BLUE, "URL-elemző (adathalászat)", action_url),
    ("38", C.BLUE, "Hash-számító", action_hash),
    ("39", C.BLUE, "Typosquatting domainek", action_typo),
    ("40", C.BLUE, "Telefonszám-elemző", action_phone),
    ("41", C.BLUE, "EXIF-olvasó (kép metaadat, GPS)", action_exif),
    ("42", C.BLUE, "Időbélyeg-átváltó", action_time),
    ("43", C.BLUE, "Nyomozási napló", action_notes),
    ("44", C.BLUE, "Weboldal-ellenőrző (biztonság)", action_webcheck),
    ("45", C.BLUE, "Aldomain-kereső (tanúsítvány-naplók)", action_subdomains),
    ("46", C.BLUE, "Archívum (Wayback Machine)", action_wayback),
    ("47", C.BLUE, "robots.txt + sitemap", action_robots),
    ("48", C.BLUE, "Frissítés keresése / telepítése", action_update),
    ("49", C.BLUE, "DNS-rekordok", action_dns),
    ("50", C.BLUE, "E-mail-biztonság (SPF, DMARC, DKIM)", action_mailsec),
    ("51", C.BLUE, "WHOIS / RDAP (domain, IP)", action_whois),
    None,
    ("52", C.GREEN, "Jelszó-ellenőrző (erősség, kiszivárgott-e)", action_password),
    ("53", C.GREEN, "E-mail fejléc-elemző (adathalászat)", action_mailheaders),
    ("54", C.GREEN, "Koordináták, térképek, távolság", action_geo),
    ("55", C.GREEN, "Kriptó-cím elemző", action_crypto),
    ("56", C.GREEN, "IBAN-ellenőrző", action_iban),
    ("57", C.GREEN, "Fordított képkeresés", action_imgsearch),
    ("58", C.GREEN, "User-Agent elemző", action_useragent),
    ("59", C.GREEN, "Bizonyíték-mentés (hash + metaadat)", action_evidence),
    ("60", C.GREEN, "Weboldal archiválása", action_archive),
    ("61", C.GREEN, "Teljes domain-riport (Markdown)", action_report),
    ("62", C.GREEN, "ID → létrehozás ideje (Discord, X, TikTok…)", action_idtime),
    ("63", C.GREEN, "Rejtett szöveg-vizsgáló (láthatatlan, hasonmás)", action_textinspect),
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
