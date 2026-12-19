#!/usr/bin/env python3
"""Build the online edition of The OSINT Vault into docs/ (GitHub Pages serves that folder).

    python3 tools/build_web.py                 # after every change to dork.py: the tests fail while docs/ is stale
    python3 tools/build_web.py --out DIR --pyodide URL     # a test build with another copy of Pyodide

The page is the app's own page. tools/web_edition/bridge.js hands its /api/ calls to a Web Worker
(tools/web_edition/vault-worker.js) that runs dork.py with Pyodide, CPython compiled to WebAssembly,
inside the visitor's browser tab. There is no server: what people type and the files they open stay on their device."""
import argparse
import base64
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.join(ROOT, "tools", "web_edition")
PYODIDE = "https://cdn.jsdelivr.net/npm/pyodide@314.0.8/"      # pinned: the same files every visit, from npm via jsDelivr
REPO = "https://github.com/kicsiafaszom6-tech/osint-dork-generator"
SITE = "https://kicsiafaszom6-tech.github.io/osint-dork-generator/"
ICONS = ("icon-192.png", "icon-512.png", "apple-touch-icon.png", "favicon.ico")


def _sub(text: str, old: str, new: str) -> str:
    """Replace exactly one occurrence, or stop: a silent miss would ship a broken page."""
    n = text.count(old)
    if n != 1: raise SystemExit(f"build_web.py: expected 1 × {old[:70]!r} in the page, found {n}. Update the build.")
    return text.replace(old, new)


def _sub_all(text: str, old: str, new: str, least: int = 1) -> str:
    """Replace every occurrence; at least `least` must be there."""
    n = text.count(old)
    if n < least: raise SystemExit(f"build_web.py: expected {old[:70]!r} at least {least} × in the page, found {n}.")
    return text.replace(old, new)


def _read(name: str) -> str:
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read()


def page_html(dork) -> str:
    st, _, body, _ = dork.web_route("/")
    if st != 200: raise SystemExit(f"build_web.py: the app page answered {st}")
    html = body.decode("utf-8")
    for asset in ("manifest.webmanifest", "icon-192.png", "apple-touch-icon.png"):
        html = _sub(html, f'href="/{asset}"', f'href="{asset}"')
    html = _sub(html, 'navigator.serviceWorker.register("/sw.js")', "Promise.resolve()")      # no offline cache online
    html = _sub(html, "<small>Dork Generator · runs locally</small>", "<small>Online edition · runs in your browser</small>")
    html = _sub(html, "<small>Online edition · runs in your browser</small></div>\n  </div>",
                "<small>Online edition · runs in your browser</small></div>\n  </div>\n"
                '  <span class="py-pill" id="py-pill" role="status" data-state="loading" title="Starting Python…">'
                "<i></i><span>Loading Python…</span></span>")
    html = _sub(html, "</div></header>", "</div></header>\n"
                '<div class="webed-bar" id="webed-bar"><p><b>Online edition.</b> Python runs inside this tab: what you type '
                'and the files you open stay on your device. <span class="webed-long">Web check, TLS and username search '
                "connect to websites themselves, so they need the app on your computer: "
                '<a href="dork.py" download>download dork.py</a>, then run <code>python3 dork.py --serve</code></span>'
                '<span class="webed-short">A few tools need the app on a computer.</span> · '
                f'<a href="{REPO}" target="_blank" rel="noopener noreferrer">Source code</a></p>'
                '<button type="button" id="webed-x" aria-label="Hide this note" title="Hide">×</button></div>')
    html = _sub(html, "This page loads nothing from other sites: no CDN scripts, fonts, images or trackers. The browser enforces "
                "that with this Content-Security-Policy, so the page can only talk to this local server:",
                "This page itself loads nothing from other sites: no CDN scripts, fonts, images or trackers, and the browser "
                "enforces that with the Content-Security-Policy below. One exception: its background worker downloads the "
                "Python runtime (Pyodide) once from the jsDelivr CDN. Tools that look something up online contact that "
                "service straight from your browser; the log below lists each one:")
    html = _sub(html, "<p>A Python audit hook (PEP 578) on <code>socket.connect</code> sits underneath urllib, http.client, TLS "
                "and raw sockets, so no code path can skip it. The log is kept in memory only, and it resets when the server "
                "restarts.</p>",
                "<p>In the online edition every request the Python code makes goes through one function, which writes it "
                "here. The log is kept in memory only, and it resets when you reload the page.</p>")
    # the texts that say where things run: here it is the visitor's own browser tab
    html = _sub(html, "Everything runs on your own machine;", "Everything runs in your browser, on your own device;")
    html = _sub(html, "is sent to your own local server and parsed there", "is parsed inside this browser tab")
    html = _sub_all(html, "on your own local server", "inside this browser tab", 5)
    html = _sub_all(html, "already on this computer", "already in this tab")
    html = _sub(html, "the map is then kept on this computer (~/.osint-vault/maps) and not downloaded again",
                "the map is then kept while this tab is open, and downloaded again after a reload")
    html = _sub_all(html, "kept on this computer", "kept while this tab is open", 3)
    html = _sub(html, "License: ${R.license}. Kept on this computer.", "License: ${R.license}. Kept while this tab is open.")
    html = _sub(html, '<div class="cat np-head"><svg class="i"><use href="#i-globe"/></svg>Tools that go online, and what they send</div>',
                '<div class="cat np-head"><svg class="i"><use href="#i-globe"/></svg>Tools that go online, and what they send</div>\n'
                '  <p class="msg">In the online edition your browser makes these requests itself, and only to services that '
                "allow web pages to read them. Web check, TLS, robots.txt, favicon, screenshot, subdomain takeover, the full "
                "report, the username search and System status need the app on your computer, so they send nothing here.</p>")
    html = _sub_all(html, "through this server", "through your browser")
    html = _sub(html, "</style>", _read("online.css") + "</style>")
    html = _sub(html, "</head>", "<script>\n" + _read("bridge.js") + "</script>\n</head>")
    title = "The OSINT Vault — free OSINT & forensics toolkit, online"
    desc = ("Free, open-source OSINT and digital forensics toolkit that runs in your browser: Google dorks, DNS, RDAP, "
            "a YARA engine, PCAP, PE and EVTX parsers, a cipher lab and more. Nothing to install, nothing uploaded.")
    html = _sub(html, "<title>The OSINT Vault — Dork Generator</title>", f"<title>{title}</title>")
    scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
    hashes = " ".join("'sha256-" + base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode() + "'" for s in scripts)
    csp = (f"default-src 'none'; script-src {hashes}; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
           "manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'self'")
    meta = (f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n'
            f'<meta name="description" content="{desc}">\n'
            f'<meta property="og:type" content="website">\n<meta property="og:title" content="{title}">\n'
            f'<meta property="og:description" content="{desc}">\n<meta property="og:url" content="{SITE}">\n'
            f'<meta property="og:image" content="{SITE}icon-512.png">\n<meta name="twitter:card" content="summary">')
    return _sub(html, '<meta charset="utf-8">', '<meta charset="utf-8">\n' + meta)


def build_files(pyodide: str = PYODIDE) -> dict:
    """Every file of the site: {relative path: bytes}."""
    sys.path.insert(0, ROOT)
    import dork
    files = {"index.html": page_html(dork).encode("utf-8"), ".nojekyll": b""}
    worker = _read("vault-worker.js")
    files["vault-worker.js"] = _sub(worker, '"__PYODIDE__"', json.dumps(pyodide)).encode("utf-8")
    with open(os.path.join(ROOT, "dork.py"), "rb") as f:
        files["dork.py"] = f.read()
    man = json.loads(dork.web_route("/manifest.webmanifest")[2])
    man.update(start_url="./", scope="./", lang="en")
    for ic in man.get("icons", []): ic["src"] = ic["src"].lstrip("/")
    files["manifest.webmanifest"] = (json.dumps(man, ensure_ascii=False, indent=1) + "\n").encode("utf-8")
    for name in ICONS:
        st, _, body, _ = dork.web_route("/" + name)
        if st != 200: raise SystemExit(f"build_web.py: /{name} answered {st}")
        files[name] = body
    return files


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build the online edition (GitHub Pages) into docs/.")
    ap.add_argument("--out", default=os.path.join(ROOT, "docs"), help="output folder (default: docs/)")
    ap.add_argument("--pyodide", default=PYODIDE, help="where Pyodide's files are (a URL ending in /)")
    a = ap.parse_args(argv)
    if not a.pyodide.endswith("/"): ap.error("--pyodide must end with /")
    files = build_files(a.pyodide)
    os.makedirs(a.out, exist_ok=True)
    changed = 0
    for name, data in files.items():
        path = os.path.join(a.out, name)
        try:
            with open(path, "rb") as f:
                if f.read() == data: continue
        except OSError:
            pass
        with open(path, "wb") as f:
            f.write(data)
        changed += 1
    print(f"{a.out}: {len(files)} files, {changed} written ({sum(map(len, files.values())) // 1024} KB).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
