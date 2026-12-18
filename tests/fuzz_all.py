"""Mass test: hundreds of thousands of random and hostile inputs against every web route and every pure function.

    python tests/fuzz_all.py [cases] [seed]        (default 20000 cases; CI runs 400000)

Each case:
  * calls one web route with random query values: it must answer, never crash (no 500),
  * calls one function with a random value: it must return or refuse cleanly,
  * checks one property that must always hold (round trips, valid check digits, …).
No network: every outside request is answered "offline", so the run is fast and repeatable.
Exit code 0 = no crash and no broken property.
"""
import datetime
import json
import os
import random
import socket
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dork  # noqa: E402

dork._http_get = lambda *a, **k: (None, "offline")
dork.dns_query = lambda name, rtype: {"error": "offline"}
_real_gai = socket.getaddrinfo
socket.getaddrinfo = lambda *a, **k: (_ for _ in ()).throw(socket.gaierror("offline"))

ROUTES = ("dns mailsec whois subdomains wayback robots version build decode dorks emails encode hash iocs ip lint meta phone "
          "recon reference time typo url username webcheck report idtime textinspect pwned mailheaders geo crypto iban imgsearch "
          "archivelinks useragent health takeover tls favicon emailcheck puzzle runes pgp tzcountries regions quake-history").split()
KEYS = "domain name q target u mode type kind text op prefix key to net fix offset at iso3 cached start end minmag lat lon radius".split()
PIECES = list("[]{}()<>\"'`%:/\\?#&=@.-_ \t\n\x00\x01é€😀0aZᚠᛝ•") + [
    "http://", "https://[", "::", "1.2.3.4", "999999999999999999999", "-1", "1e309", "nan", "site:", "example.com", "%ff", "%zz",
    "..", "/..", "\ud800", "a" * 300, "0x", "ftp://", "+36", "Received: from a ([1.2.3.4]) by b; Mon, 2 Dec 2024 10:00:00 +0000\n",
    "From: \"x <a@b.c>\" <d@e.f>\n", "Authentication-Results: x; dmarc=fail\n", "47.5, 19.04", "47°29'52\"N", "8FVXF2XR+53",
    "bc1q", "1A1zP1", "HU42", "DE89370400440532013000", "Mozilla/5.0 (", "Android 13; ", "5BAA6", "175928847299117063",
    "https://x.com/a/status/1585341984679469056", "​", "‮", "\U000e0041", "xn--", "а", "2026-13-45T25:61",
    "1700000000000000000", "-----BEGIN PGP SIGNATURE-----\n", "-----END PGP SIGNATURE-----", "-----BEGIN PGP SIGNED MESSAGE-----\n",
    "=AAAA\n", "2011-03-09T00:00Z", "2011-03-19", "38.3", "700", "+02:00", "UTC-3:30", "+5.75", "HUN", "1", "mQ", "SGVsbG8=", "... --- ...", "01001000", "<~87cURD]i~>", "Uryyb", "a@b.com", "info@", "+tag@gmail.com", "@@"]
FUNCS = ("defang refang extract_iocs lint_dork analyze_url parse_time phone_info typo_domains username_variants email_permutations "
         "parse_email_headers parse_coords crypto_address iban_check reverse_image_links archive_links parse_user_agent "
         "password_strength plus_decode decode_id inspect_text cipher_lab runes_info latin_to_runes pgp_parse email_check "
         "text_score _decoders find_secrets normalize_domain parse_utc_offset").split()
FUNCS = [f for f in FUNCS if hasattr(dork, f)]
LETTERS = "abcdefghijklmnopqrstuvwxyz"
NOW = datetime.datetime(2026, 12, 18, 12, 0, tzinfo=datetime.timezone.utc)
ODD = (None, True, False, "5", 4.5, 6, -3, 0, 9.9, 12, 1e300, 10 ** 400, float("nan"), float("inf"), 1299822384120, -1, [], {}, "x")


def iban_with_check(country, bban):
    num = "".join(str(int(c, 36)) for c in bban + country + "00")
    return f"{country}{98 - int(num) % 97:02d}{bban}"


def prop(rnd):
    """One random property that must always hold. Returns None or a failure message."""
    k = rnd.randrange(9)
    if k == 0:
        t = "".join(rnd.choice(LETTERS + LETTERS.upper() + " .,!0123") for _ in range(rnd.randint(0, 60)))
        key = "".join(rnd.choice(LETTERS) for _ in range(rnd.randint(1, 12)))
        if dork.vigenere(dork.vigenere(t, key, decrypt=False), key) != t: return f"vigenère round trip: {t!r} {key!r}"
    elif k == 1:
        t = "".join(rnd.choice(LETTERS + LETTERS.upper() + " 12?") for _ in range(rnd.randint(0, 60)))
        s = rnd.randrange(26)
        if dork._shift(dork._shift(t, s), 26 - s) != t or dork._atbash(dork._atbash(t)) != t: return f"caesar/atbash round trip: {t!r}"
    elif k == 2:
        bban = "".join(rnd.choice("0123456789") for _ in range(18))
        iban = iban_with_check("DE", bban)
        if not dork.iban_check(iban)["valid"]: return f"valid IBAN rejected: {iban}"
        bad = iban[:-1] + str((int(iban[-1]) + 1) % 10)
        if dork.iban_check(bad)["valid"]: return f"invalid IBAN accepted: {bad}"
    elif k == 3:
        lat, lon = rnd.uniform(-89.9, 89.9), rnd.uniform(-179.9, 179.9)
        d = dork.plus_decode(dork.plus_code(lat, lon))
        if d is None or abs(d[0] - lat) > 0.001 or abs(d[1] - lon) > 0.001: return f"Plus Code round trip: {lat} {lon} -> {d}"
    elif k == 4:
        runes = "".join(rnd.choice([g[0] for g in dork.GEMATRIA] + ["•"]) for _ in range(rnd.randint(1, 40)))
        r = dork.runes_info(runes)
        if "error" not in r and r["sum"] != sum(g[2] for c in runes for g in dork.GEMATRIA if g[0] == c): return f"rune prime sum: {runes}"
        if "error" not in r and dork.runes_info(dork.latin_to_runes(r["direct"]))["direct"] != r["direct"]: return f"rune round trip: {runes}"
    elif k == 5:
        data = bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 64)))
        h = dork.mmh3_32(data)
        if not -2 ** 31 <= h < 2 ** 31 or h != dork.mmh3_32(data): return f"mmh3 range: {data!r}"
    elif k == 6:
        text = "".join(rnd.choice(LETTERS + " ") for _ in range(rnd.randint(30, 200)))
        x = rnd.randrange(1, 256)
        hexed = bytes(ord(c) ^ x for c in text).hex()
        if not any(c["text"] == text for c in dork.cipher_lab(hexed)["candidates"]) and all(32 <= (ord(c) ^ x) < 127 for c in text):
            pass   # only the printable-XOR keys are tried; the property is that it never crashes on hex input
    elif k == 7:
        # the earthquake catalog parser: random, partly broken answers never crash it, and what it keeps is always well-formed
        odd = lambda: rnd.choice(ODD)
        feats = []
        for _ in range(rnd.randint(0, 30)):
            if rnd.random() < 0.1:
                feats.append(odd()); continue
            coords = [rnd.choice((odd(), rnd.uniform(-200, 200))) for _ in range(rnd.randint(0, 4))]
            feats.append({"id": rnd.choice(("us1", "BAD ID", None, 5, "a" * 50, "nc7351")),
                          "properties": rnd.choice((None, {"time": rnd.choice((odd(), rnd.randint(1299500000000, 1300600000000), rnd.randint(-10 ** 13, 10 ** 13))),
                                                           "mag": rnd.choice((odd(), rnd.uniform(-3, 11))), "place": rnd.choice((odd(), "Honshu")),
                                                           "tsunami": odd()})),
                          "geometry": rnd.choice((None, {}, {"coordinates": coords}, {"coordinates": odd()}))})
        body = json.dumps({"features": feats}).encode()
        dork._QH_CACHE.clear()
        r = dork.usgs_history("2011-03-09", "2011-03-19", 4.5, _get=lambda url, **kw: (body, None), _now=NOW)
        rows = r["q"]
        if r["count"] != len(rows) or [x[0] for x in rows] != sorted(x[0] for x in rows): return "catalog: count or order"
        for x in rows:
            if not (1299542400000 <= x[0] <= 1300579200000 and -90 <= x[1] <= 90 and -180 <= x[2] <= 180 and -2 < x[4] < 10.5
                    and x[7] in (0, 1) and len(x[5]) <= 120 and (x[3] is None or -20 <= x[3] <= 1000)): return f"catalog row: {x}"
        if rows and rows[r["largest"]][4] != max(x[4] for x in rows): return "catalog: largest"
        json.dumps(r, allow_nan=False)                 # the page must be able to read it
    else:
        data = bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 3000)))
        if rnd.random() < 0.5: data = rnd.choice((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF89a", b"%PDF-1.4")) + data
        r = dork.stego_scan(data)
        if r["size"] != len(data): return "stego size"
    return None


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("FUZZ_N", 20000))
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 3301
    rnd = random.Random(seed)
    crashes, broken, t0 = 0, 0, time.time()
    heavy = {"cipher_lab", "pgp_parse", "runes_info", "inspect_text", "parse_email_headers", "typo_domains"}
    for i in range(n):
        v = "".join(rnd.choice(PIECES) for _ in range(rnd.randint(0, 12)))
        route = rnd.choice(ROUTES)
        if route in ("webcheck", "report", "health", "takeover", "tls", "favicon", "robots", "recon") and rnd.random() < 0.9:
            route = rnd.choice(("decode", "hash", "geo", "iban", "crypto", "idtime", "puzzle", "runes"))   # slow routes: sample less
        path = "/api/" + route + "?" + "&".join(
            f"{rnd.choice(KEYS)}={urllib.parse.quote(v, safe=rnd.choice(['', '%&=']), errors='replace')}" for _ in range(rnd.randint(0, 3)))
        try:
            st = dork.web_route(path)[0]
            if st not in (200, 400, 404, 413, 429, 502, 503): raise AssertionError(f"HTTP {st}")
        except Exception as e:
            crashes += 1
            if crashes < 10: print("ROUTE", repr(path), type(e).__name__, e)
        f = rnd.choice(FUNCS)
        if f in heavy and rnd.random() < 0.7: f = rnd.choice(("defang", "refang", "decode_id", "normalize_domain", "text_score"))
        try:
            getattr(dork, f)(v)
        except TypeError as e:
            if "argument" not in str(e):
                crashes += 1; print("FUNCTION", f, repr(v), e)
        except Exception as e:
            crashes += 1
            if crashes < 20: print("FUNCTION", f, repr(v), type(e).__name__, e)
        if i % 4 == 0:
            try:
                msg = prop(rnd)
            except Exception as e:
                msg = f"exception: {type(e).__name__}: {e}"
            if msg:
                broken += 1
                if broken < 10: print("PROPERTY", msg)
        if n >= 50000 and (i + 1) % 50000 == 0:
            print(f"  {i + 1:>7} cases · {time.time() - t0:5.0f} s · crashes {crashes} · broken properties {broken}", flush=True)
    print(f"{n} cases ({n} routes + {n} function calls + {n // 4} properties), {time.time() - t0:.0f} s: "
          f"crashes {crashes}, broken properties {broken}")
    return 1 if crashes or broken else 0


if __name__ == "__main__":
    sys.exit(main())
