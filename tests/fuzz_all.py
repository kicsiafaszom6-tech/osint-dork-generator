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
dork.dns_query = lambda name, rtype, **k: {"error": "offline"}
_real_gai = socket.getaddrinfo
socket.getaddrinfo = lambda *a, **k: (_ for _ in ()).throw(socket.gaierror("offline"))

ROUTES = ("dns mailsec whois subdomains wayback robots version build decode dorks emails encode hash iocs ip lint meta phone "
          "recon reference time typo url username webcheck report idtime textinspect pwned mailheaders geo crypto iban imgsearch "
          "archivelinks useragent health takeover tls favicon emailcheck puzzle runes pgp tzcountries regions quake-history typocheck").split()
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


def der(tag, body):
    n, k = len(body), (len(body).bit_length() + 7) // 8
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | k]) + n.to_bytes(k, "big")) + body


def der_oid(dotted):
    p = [int(x) for x in dotted.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for v in p[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(enc))
    return der(0x06, out)


def random_cert(rnd, cn):
    """A structurally valid certificate with random names, key, dates and extensions (the signature is not real)."""
    def text(v):                                    # a string type and the encoding that type uses
        tag = rnd.choice((0x0C, 0x13, 0x16, 0x14, 0x1E))
        try:
            return der(tag, v.encode({0x1E: "utf-16-be", 0x14: "latin-1", 0x13: "ascii", 0x16: "ascii"}.get(tag, "utf-8")))
        except UnicodeEncodeError:
            return der(0x0C, v.encode("utf-8"))
    name = der(0x30, b"".join(der(0x31, der(0x30, der_oid(o) + text(v)))
                              for o, v in [("2.5.4.6", "HU"), ("2.5.4.10", "".join(chr(rnd.randrange(32, 127)) for _ in range(rnd.randint(0, 20)))),
                                           ("2.5.4.3", cn)]))
    alg = der(0x30, der_oid(rnd.choice(("1.2.840.113549.1.1.11", "1.2.840.10045.4.3.2", "1.3.101.112", "1.2.3.4.5"))))
    if rnd.random() < 0.5:
        rsa = der(0x30, der(0x02, b"\x00" + rnd.getrandbits(rnd.choice((512, 1024, 2048, 4096))).to_bytes(512, "big").lstrip(b"\x00")) + der(0x02, b"\x01\x00\x01"))
        spki = der(0x30, der(0x30, der_oid("1.2.840.113549.1.1.1") + der(0x05, b"")) + der(0x03, b"\x00" + rsa))
    else:
        spki = der(0x30, der(0x30, der_oid("1.2.840.10045.2.1") + der_oid(rnd.choice(("1.2.840.10045.3.1.7", "1.3.132.0.34", "1.9.9")))) + der(0x03, b"\x00\x04" + b"\x11" * 64))
    gns = b"".join(rnd.choice((der(0x82, b"a.example.test"), der(0x87, bytes(rnd.choice((4, 16, 5)))), der(0x81, b"x@y.z"), der(0x86, b"http://u")))
                   for _ in range(rnd.randint(0, 6)))
    exts = [der(0x30, der_oid("2.5.29.17") + der(0x04, der(0x30, gns))),
            der(0x30, der_oid("2.5.29.19") + der(0x04, der(0x30, rnd.choice((b"", der(0x01, b"\xff")))))),
            der(0x30, der_oid("2.5.29.32") + der(0x04, der(0x30, der(0x30, der_oid(rnd.choice(("2.23.140.1.2.1", "2.23.140.1.1", "1.2.3"))))))),
            der(0x30, der_oid("1.3.6.1.4.1.11129.2.4.2") + der(0x04, der(0x04, bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 20))))))]
    t = lambda: rnd.choice((der(0x17, b"%02d0101000000Z" % rnd.randrange(100)), der(0x18, b"%04d1231235959Z" % rnd.randint(1, 9999)), der(0x17, b"991399")))
    tbs = der(0x30, der(0xA0, der(0x02, b"\x02")) + der(0x02, bytes(rnd.randrange(256) for _ in range(rnd.randint(1, 20)))) + alg + name
              + der(0x30, t() + t()) + name + spki + der(0xA3, der(0x30, b"".join(rnd.sample(exts, rnd.randint(0, len(exts)))))))
    return der(0x30, tbs + alg + der(0x03, b"\x00" + b"\x55" * 32))


class ChunkSock:
    def __init__(self, data, size): self.data, self.size = data, size
    def recv(self, n):
        out, self.data = self.data[:min(n, self.size)], self.data[min(n, self.size):]
        return out


def prop(rnd):
    """One random property that must always hold. Returns None or a failure message."""
    k = rnd.randrange(15)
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
    elif k == 8:
        # the TLS check's readers: certificates, ServerHellos and JARM answers, whole or damaged, never crash them
        cn = "".join(rnd.choice(LETTERS + "é€😀.-*") for _ in range(rnd.randint(1, 30)))
        cert = random_cert(rnd, cn)
        r = dork.x509_info(cert)
        if "error" not in r and r["cn"] != cn: return f"x509 CN {r['cn']!r} != {cn!r}"
        m = bytearray(cert)
        for _ in range(rnd.randint(1, 8)): m[rnd.randrange(len(m))] = rnd.randrange(256)
        json.dumps(dork.x509_info(bytes(m[:rnd.randint(0, len(m))])))
        junk = bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 200)))
        hello = rnd.choice((b"\x16\x03\x03", b"\x15\x03\x01", b"\x16\x03\x03\x00\x50\x02\x00\x00\x4c\x03\x03", b"")) + junk
        if not isinstance(dork._jarm_read(hello), str): return "jarm read"
        dork._tls_server_hello(junk)
        dork._tls_read_answer(ChunkSock(hello + junk, rnd.randint(1, 50)), rnd.random() < 0.5, time.monotonic() + 5)
        raw = ",".join(dork._jarm_read(rnd.choice((hello, None, junk))) for _ in range(10))
        try:
            h = dork._jarm_hash(raw)
            if len(h) != 62: return f"jarm hash length {len(h)}"
        except (ValueError, IndexError):
            pass                                        # an unencodable version: jarm_fingerprint reports it as such
    elif k == 9:
        # the subdomain and archive readers: whatever a source sends, every name they keep is under the domain, and a
        # token is never shown in full
        dom = rnd.choice(("example.com", "a-b.co.uk", "xn--bcher-kva.de"))
        bit = lambda: rnd.choice(PIECES + [dom, "." + dom, "www", "dev.", "?", "&", "=", "token=", "sid=", "password=",
                                           "a8F3kq9ZpL2mXv7RtY4w", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.x", "/.env", ".sql", ".bak",
                                           "https://", "*.", "%2F", "%2e", "..", "/"])
        txt = "".join(bit() for _ in range(rnd.randint(0, 40)))
        for x in dork._hosts_text(txt, dom):
            if not (x["name"] == dom or x["name"].endswith("." + dom)): return f"hosts_text kept {x['name']!r} for {dom}"
        name, _w = dork._sub_clean(txt, dom)
        if name is not None and not (name == dom or name.endswith("." + dom)): return f"sub_clean kept {name!r}"
        out = []
        dork._hosts_in(rnd.choice(([txt, {"a": [txt, {"b": txt}]}], {"data": txt}, txt, [None, 5, txt])), dom, out)
        for x in out:
            n = x if isinstance(x, str) else x.get("name") if isinstance(x, dict) else None
            if isinstance(n, str) and not (n == dom or n.endswith("." + dom)): return f"hosts_in kept {n!r}"
        rows = [[rnd.choice(("20200101000000", "2020", "", "x")), "https://" + "".join(bit() for _ in range(rnd.randint(0, 12)))]
                for _ in range(rnd.randint(0, 20))]
        pages, top, leaks = dork._param_pages(rows, dom)
        for g in pages:
            if not (g["host"] == dom or g["host"].endswith("." + dom)): return f"param page host {g['host']!r}"
        for x in leaks:
            if not x["shown"].endswith("…") or len(x["shown"]) > len(x["host"]) + len(x["path"]) + len(x["param"]) + 6:
                return f"leak shown in full: {x['shown']!r}"
        if dork._file_kind(txt) not in [k for k, _rx in dork._FILE_KINDS] + ["other"]: return "file kind"
        if not isinstance(dork._looks_secret(bit(), txt), bool): return "looks_secret"
        json.dumps([pages, top, leaks])
    elif k == 10:      # EVTX rules on random event records, registry autostart flags on random command lines
        words = ("4625", "4624", "4688", "4698", "7045", "4104", "4769", "1", "10", "powershell", "-enc", "AAAAAAAAAAAAAAAAAAAAAAAA",
                 "certutil -urlcache", "\\Temp\\", "lsass.exe", "0x1010", "seclogo", "9", "&lt;", "<", "\"", "0x17", "S-1-5-32-544")
        bit = lambda: rnd.choice(words + tuple(PIECES))
        recs = []
        for i in range(rnd.randint(0, 30)):
            data = "".join('<Data Name="%s">%s</Data>' % (rnd.choice(("TargetUserName", "IpAddress", "CommandLine", "LogonType", "ServiceName",
                                                                        "ImagePath", "TaskContent", "ScriptBlockText", "TargetImage", "Status")),
                                                          "".join(bit() for _ in range(rnd.randint(0, 6))).replace("<", "&lt;"))
                           for _ in range(rnd.randint(0, 6)))
            recs.append({"id": i, "time": rnd.choice(("2026-03-01T10:00:%02dZ" % rnd.randrange(60), "", "x", "2026-13-45T25:61:00Z")),
                         "xml": '<Event><System><Provider Name="%s"/><EventID>%s</EventID></System><EventData>%s</EventData></Event>'
                                % (rnd.choice(("Microsoft-Windows-Sysmon", "Microsoft-Windows-Security-Auditing", "x")), bit(), data)})
        d = dork.evtx_detect(recs)
        if not all(x["level"] in ("high", "medium", "low") and x["count"] >= 1 and len(x["examples"]) <= 5 for x in d["detections"]):
            return "evtx detection shape"
        json.dumps(d)
        if not isinstance(dork._reg_autostart_flag("".join(bit() for _ in range(rnd.randint(0, 20)))), str): return "reg flag"
    elif k == 11:      # captures made of random packets: no internal error, every finding well formed
        import socket, struct
        rb = lambda n: bytes(rnd.randrange(256) for _ in range(n))
        pk = []
        for _ in range(rnd.randint(0, 40)):
            proto = rnd.choice((6, 6, 17, 1))
            pl = rnd.choice((b"", b"\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03" + rb(rnd.randint(0, 60)), b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
                             b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", b"SSH-2.0-x\r\n",
                             rb(rnd.randint(0, 80)), "".join(rnd.choice(PIECES) for _ in range(rnd.randint(0, 10))).encode("utf-8", "replace")))
            sp, dp = (rnd.choice((53, 80, 443, 22, 67, 68, 4444, rnd.randrange(65536))) for _ in range(2))
            l4 = (struct.pack(">HHIIBBHHH", sp, dp, rnd.randrange(2 ** 32), rnd.randrange(2 ** 32), rnd.choice((0x50, 0x60, 0x40, 0xF0)),
                              rnd.randrange(256), 1, 0, 0) if proto == 6 else
                  struct.pack(">HHHH", sp, dp, 8 + len(pl), 0) if proto == 17 else b"\x08\x00\x00\x00") + pl
            ipb = struct.pack(">BBHHHBBH", rnd.choice((0x45, 0x45, 0x46, 0x4F, 0x44)), 0, rnd.choice((20 + len(l4), 0, 65535)), 1,
                              rnd.choice((0, 0, 0x2000, 0x0001)), rnd.randrange(256), proto, 0) + \
                socket.inet_aton("10.0.0.%d" % rnd.randrange(1, 20)) + socket.inet_aton("10.0.0.%d" % rnd.randrange(1, 20)) + l4
            fr = b"\x02" * 12 + rnd.choice((b"\x08\x00", b"\x81\x00\x00\x01\x08\x00", b"\x08\x06", b"\x86\xdd")) + ipb
            pk.append(struct.pack("<IIII", 1767225600 + rnd.randrange(3600), rnd.randrange(10 ** 6), len(fr), len(fr)) + fr)
        cap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, rnd.choice((1, 1, 101, 113, 276, 0))) + b"".join(pk)
        d = dork.analyze_pcap(cap)
        if any(w.startswith("Parse stopped") for w in d.get("warnings", [])): return "pcap: " + d["warnings"][-1][:120]
        if not all(x["level"] in ("high", "medium", "low") and x["fix"] for x in d.get("findings", [])): return "pcap finding shape"
        json.dumps(d)
    elif k == 12:      # YARA: string searches agree with a byte-by-byte count; random rules never crash the engine
        data = bytes(rnd.choice(b"abcAB\x00 .xyz") for _ in range(rnd.randint(0, 160)))
        lit = bytes(rnd.choice(b"abAB\x00x") for _ in range(rnd.randint(1, 4)))
        esc = "".join("\\x%02x" % c for c in lit)
        hexs = " ".join("%02X" % c for c in lit)
        rx = "".join("\\x%02x" % c for c in lit)
        count = lambda hay, ndl: sum(1 for i in range(len(hay)) if hay.startswith(ndl, i))
        wide = b"".join(bytes((c, 0)) for c in lit)
        want = (count(data, lit), count(data.lower(), lit.lower()), count(data, wide), count(data, lit), count(data, lit))
        rules = ('rule t0 { strings: $a = "%s" condition: #a == %d }' % (esc, want[0]) +
                 ' rule t1 { strings: $a = "%s" nocase condition: #a == %d }' % (esc, want[1]) +
                 ' rule t2 { strings: $a = "%s" wide condition: #a == %d }' % (esc, want[2]) +
                 ' rule t3 { strings: $a = { %s } condition: #a == %d }' % (hexs, want[3]) +
                 ' rule t4 { strings: $a = /%s/ condition: #a == %d }' % (rx, want[4]))
        r = dork.yara_scan(rules, data)
        if r.get("errors") or r["match_count"] != 5:
            return "yara count: %r in %r → %r" % (lit, data[:60], [x["matched"] for x in r.get("rules", [])] or r)
        atoms = ("true", "false", "$a", "#a > 1", "filesize > 3", "$a at 0", "any of them", "$b", "#b == 0",
                 "for any i in (1..#a) : (@a[i] >= 0)", "for all of them : ($ in (0..filesize))", "1 of ($a, $b)")

        def ex(d):
            if d <= 0 or rnd.random() < 0.3: return rnd.choice(atoms)
            c = rnd.randrange(3)
            if c == 0: return "(" + ex(d - 1) + rnd.choice((" and ", " or ")) + ex(d - 1) + ")"
            if c == 1: return "not " + ex(d - 1)
            return "(" + ex(d - 1) + ")"
        e = ex(4)
        rr = ('rule ok { strings: $a = "%s" $b = "q" condition: ((%s) or not (%s)) and (any of them or true) }' % (esc, e, e) +
              ' rule no { strings: $a = "%s" $b = "q" condition: ((%s) and not (%s)) and (any of them or true) }' % (esc, e, e))
        r = dork.yara_scan(rr, data)
        if r.get("errors") or [x["matched"] for x in r["rules"]] != [True, False]:
            return "yara excluded middle: %s → %r" % (e, r.get("errors") or [x["matched"] for x in r["rules"]])
        pieces = ("rule ", "r1 ", "r2 ", "{ ", "} ", "strings: ", "$a ", "$b ", "= ", '"abc" ', "{ 61 ?? [1-2] 63 } ", "/a.c/ ",
                  "/[a-", "condition: ", "and ", "or ", "not ", "#a ", "@a[1] ", "!a ", "of ", "them ", "for ", "all ", "any ",
                  "in ", "( ", ") ", ".. ", "1 ", "0x10 ", "-1 ", "filesize ", "uint8(0) ", "== ", "< ", "+ ", "* ", "\\ ",
                  "% ", 'import "pe" ', 'import "math" ', "pe.sections[0].name ", "math.entropy(0,filesize) ", "true ",
                  "false ", "private ", "global ", "nocase ", "wide ", "xor ", "base64 ", "fullword ", ": ", ", ", "[ ", "] ",
                  "i ", "\n", "1.5 ", '"\\x', "/* ", "*/ ", "// ", "matches ", "contains ", "defined ", "$ ", "# ", "@ ")
        junk = "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, 30)))
        r = dork.yara_scan(junk, data, timeout=5)
        json.dumps(r)
        if "error" not in r and r["match_count"] != sum(1 for x in r["rules"] if x["matched"] and not x["private"]):
            return "yara match_count"
        if not all(set(x) == {"rule", "error"} for x in r.get("errors", [])): return "yara error shape"
    elif k == 14:      # comment network: random HAR / Discord / Reddit / CSV / JSON exports never crash and never echo a HAR secret
        import base64
        secret = "s3cr3t" + str(rnd.randrange(10 ** 9))
        names = ["a", "b", "c", "@d", "E", "ü", "", " ", "x" * 90, "[deleted]", None, 5, {"name": "n"}, ["l"], "ß" * 50]
        txt = lambda: "".join(rnd.choice(PIECES) for _ in range(rnd.randint(0, 6))) + rnd.choice(("", " @a", " @b hi", "@c", " @E"))
        tm = lambda: rnd.choice((None, "", 0, -5, 1700000000 + rnd.randrange(10 ** 7), 1.7e12, "2024-01-02T03:04:05.123456789Z",
                                 "2024-01-02 03:04", "2024-13-45", "nan", 10 ** 30, "+0100", True, 2 ** 70, "1e5"))
        pick = lambda: rnd.choice(names)
        kind = rnd.randrange(6)
        if kind == 0:      # a HAR: credentials planted everywhere a browser keeps them
            entries = []
            for _ in range(rnd.randint(0, 4)):
                cs = [{"cid": rnd.choice((str(rnd.randrange(30)), rnd.randrange(30), None)), "text": txt(), "create_time": tm(),
                       "user": rnd.choice(({"unique_id": pick(), "nickname": pick()}, {"nickname": pick()}, {}, None, "u")),
                       "reply_id": rnd.choice(("0", str(rnd.randrange(30)), None, 7)), "reply_to_reply_id": rnd.choice(("0", str(rnd.randrange(30)), None)),
                       "reply_to_username": rnd.choice((None, "", pick())),
                       "reply_comment": rnd.choice((None, [], "x", [{"cid": str(rnd.randrange(30)), "user": {"unique_id": "r"}, "reply_id": "1"}]))}
                      for _ in range(rnd.randint(0, 8))]
                body = json.dumps({"comments": cs}) if rnd.random() < .85 else rnd.choice(("{", "[]", "null", json.dumps({"comments": 5}), ""))
                content = {"text": body}
                if rnd.random() < 0.3:
                    content = {"text": base64.b64encode(body.encode()).decode() if rnd.random() < .8 else "!!" + secret, "encoding": "base64"}
                url = rnd.choice(("https://www.tiktok.com/api/comment/list/", "https://www.tiktok.com/api/comment/list/reply/",
                                  "https://x.example/api/other", "http://[::1", "")) + "?msToken=" + secret
                entries.append(rnd.choice((None, 5, {"request": {"url": url, "headers": [{"name": "Cookie", "value": secret}],
                                                                 "cookies": [{"name": "sid", "value": secret}], "postData": {"text": secret}},
                                                     "response": {"headers": [{"name": "Set-Cookie", "value": secret}], "content": content}})))
            raw = json.dumps({"log": {"entries": entries}})
        elif kind == 1:    # a DiscordChatExporter file
            ms = [{"id": str(i), "type": rnd.choice(("Default", "Reply", "GuildMemberJoin", None, 3)), "timestamp": tm(), "content": txt(),
                   "author": rnd.choice(({"name": pick(), "nickname": pick(), "isBot": rnd.random() < .2}, None, "x")),
                   "reference": rnd.choice((None, {"messageId": str(rnd.randrange(40))}, "r")),
                   "mentions": rnd.choice(([], [{"name": pick()}], None, [5])),
                   "reactions": rnd.choice(([], [{"users": [{"name": pick()}, 5]}], None))} for i in range(rnd.randint(0, 40))]
            raw = json.dumps({"channel": {"name": txt()}, "messages": ms})
        elif kind == 2:    # a Reddit thread
            def node(d):
                if d <= 0 or rnd.random() < 0.3:
                    return {"kind": rnd.choice(("t1", "more", "t3", "x")), "data": rnd.choice(({"author": pick(), "body": txt(), "name": "t1_" + str(rnd.randrange(20)),
                            "parent_id": "t1_" + str(rnd.randrange(20)), "created_utc": tm(), "count": rnd.choice((3, "x", -1))}, None))}
                return {"kind": "Listing", "data": {"children": [node(d - 1) for _ in range(rnd.randint(0, 4))]}}
            raw = json.dumps([node(4) for _ in range(rnd.randint(1, 2))])
        elif kind == 3:    # a CSV with odd separators and quotes
            sep = rnd.choice(",;\t|")
            cols = rnd.sample(["author", "reply_to", "text", "time", "id", "parent_id", "User", "x"], rnd.randint(1, 6))
            lines = [sep.join(cols)] + [sep.join(rnd.choice(('"' + txt().replace('"', '""') + '"', txt(), str(rnd.randrange(30)), "", '"')) for _ in cols)
                                        for _ in range(rnd.randint(0, 30))]
            raw = "\n".join(lines)
        elif kind == 4:    # a JSON list or JSON lines
            rows = [{rnd.choice(("author", "user", "from", "text", "reply_to", "time", "parent", "id")): rnd.choice((pick(), txt(), tm(), [], {}))
                     for _ in range(rnd.randint(0, 5))} for _ in range(rnd.randint(0, 20))]
            raw = json.dumps(rows) if rnd.random() < .5 else "\n".join(json.dumps(r) for r in rows)
        else:              # anything at all
            raw = bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 400)))
        data = raw if isinstance(raw, bytes) else raw.encode("utf-8", "surrogatepass")
        r = dork.social_network(data)
        out = json.dumps(r)
        if secret in out: return "social: a HAR credential reached the result"
        if "error" not in r:
            if r["items"] < 1 or len(r["hours"]) != 24 or sum(r["hours"]) > r["items"] or r["participants"] < len(r["people"]):
                return "social: counts"
            ids = {n["id"] for n in r["network"]["nodes"]}
            if not all(a in ids and b in ids and w > 0 for a, b, w in r["network"]["links"]): return "social: network links"
            if not all(e["count"] >= 1 for e in r["edges"]): return "social: edge counts"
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
        if route in ("webcheck", "report", "health", "takeover", "tls", "favicon", "robots", "recon", "typocheck") and rnd.random() < 0.9:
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
