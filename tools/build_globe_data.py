#!/usr/bin/env python3
"""Rebuild the world map embedded in dork.py (GLOBE_DATA) from Natural Earth.

Source: Natural Earth 1:50m Admin 0 - Countries (public domain), e.g.
  https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_50m_admin_0_countries.geojson

Optional second source: Natural Earth 1:10m Populated Places (simple), public domain, e.g.
  https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_10m_populated_places_simple.geojson

Usage:  python3 tools/build_globe_data.py COUNTRIES.geojson [PLACES.geojson] [--python] > globe.txt
The output is one JSON line: {"q": scale, "c": [[name, iso2, label_lon, label_lat, [ring lengths], iso3], ...], "p": base64,
                              "t": {"q": scale, "p": base64, "m": "name|name|..."}}
where "p" is every ring's points as zigzag-varint deltas of (lon*q, lat*q), restarting at each ring.
Rings are simplified (Douglas-Peucker, finer for small islands) and slivers dropped, but every country keeps its largest ring.
iso3 is the ISO 3166-1 alpha-3 code ("" if none; Kosovo gets XKX, the code geoBoundaries uses).
"t" (only with PLACES) holds the populated places for the night-side city lights and the labels: per place the
zigzag-varint deltas of (lon*q, lat*q), one byte of population class (round((log10(population) - 3) * 13), so 0 = a
thousand people; +64 for a national capital) and the population as a zigzag varint; "m" has every place's name in the
same order. Research stations, weather stations and historic places are left out: they are not lit towns.
--python prints the GLOBE_DATA = (...) block for dork.py instead of the bare JSON line.
"""
import base64, json, math, sys

Q = 20            # borders: 1/20 degree grid
QP = 100          # places: 1/100 degree (about a kilometre), so "12 km northeast of Eger" is right
TOL = 0.07        # simplification tolerance, degrees
MIN_AREA = 0.04   # drop rings smaller than this (square degrees), except a country's largest


def dp(pts, tol):
    if len(pts) < 4: return pts
    keep = [False] * len(pts); keep[0] = keep[-1] = True
    stack = [(0, len(pts) - 1)]
    while stack:
        a, b = stack.pop()
        (x1, y1), (x2, y2) = pts[a], pts[b]
        dx, dy = x2 - x1, y2 - y1; L = math.hypot(dx, dy)
        best, idx = 0.0, -1
        for i in range(a + 1, b):
            x, y = pts[i]
            d = abs(dy * x - dx * y + x2 * y1 - y2 * x1) / L if L else math.hypot(x - x1, y - y1)
            if d > best: best, idx = d, i
        if best > tol and idx > 0:
            keep[idx] = True; stack += [(a, idx), (idx, b)]
    return [p for p, k in zip(pts, keep) if k]


def area(r):
    return abs(sum(r[i][0] * r[i + 1][1] - r[i + 1][0] * r[i][1] for i in range(len(r) - 1))) / 2


def varint(n, out):
    n = (n << 1) ^ (n >> 63)          # zigzag
    while True:
        b = n & 0x7F; n >>= 7
        if n: out.append(b | 0x80)
        else: out.append(b); return


def main(path):
    d = json.load(open(path, encoding="utf-8"))
    meta, buf = [], bytearray()
    for f in sorted(d["features"], key=lambda f: f["properties"]["NAME"]):
        pr, g = f["properties"], f["geometry"]
        iso = pr.get("ISO_A2_EH") if pr.get("ISO_A2") in (None, "-99") else pr["ISO_A2"]
        if iso in (None, "-99"): iso = ""
        if iso == "CN-TW": iso = "TW"   # Natural Earth's code; ISO 3166-1 is TW
        polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
        rings = [r for p in polys for r in p]
        big = max(rings, key=area)
        out = []
        for r in rings:
            if r is not big and area(r) < MIN_AREA: continue
            xs, ys = [x for x, _ in r], [y for _, y in r]
            s = dp(r, min(TOL, max(max(xs) - min(xs), max(ys) - min(ys)) / 14))   # small islands keep their shape
            q = []
            for x, y in s:
                p = (round(x * Q), round(y * Q))
                if not q or p != q[-1]: q.append(p)
            if len(q) > 1 and q[0] == q[-1]: q.pop()
            if len(q) < 3 and r is not big: continue
            out.append(q)
        lens = []
        for q in out:
            px = py = 0
            for x, y in q:
                varint(x - px, buf); varint(y - py, buf); px, py = x, y
            lens.append(len(q))
        a3 = pr.get("ISO_A3") if pr.get("ISO_A3") not in (None, "-99") else pr.get("ISO_A3_EH")
        if a3 in (None, "-99"): a3 = "XKX" if pr.get("ADM0_A3") == "KOS" else ""
        meta.append([pr["NAME"], iso, round(pr["LABEL_X"], 2), round(pr["LABEL_Y"], 2), lens, a3])
    return {"q": Q, "c": meta, "p": base64.b64encode(bytes(buf)).decode()}


NOT_LIT = {"Scientific station", "Meteorological Station", "Historic place"}


def places(path):
    d = json.load(open(path, encoding="utf-8"))
    rows = []
    for f in d["features"]:
        pr = f["properties"]
        pop = pr.get("pop_max") or 0
        if pr.get("featurecla") in NOT_LIT or pop <= 0: continue
        lon, lat = f["geometry"]["coordinates"][:2]
        cls = max(0, min(63, round((math.log10(max(pop, 1000)) - 3) * 13)))
        cap = 1 if pr.get("adm0cap") == 1 or pr.get("featurecla") == "Admin-0 capital" else 0
        rows.append((round(lat * QP), round(lon * QP), cls, pr["name"], int(pop), cap))
    rows.sort(key=lambda r: (r[0] // (5 * QP), r[1], r[0]))        # 5-degree bands, west to east: small deltas
    buf, px, py, names = bytearray(), 0, 0, []
    for la, lo, cls, name, pop, cap in rows:
        varint(lo - px, buf); varint(la - py, buf); buf.append(cls | (64 if cap else 0)); varint(pop, buf); px, py = lo, la
        if "|" in name: raise ValueError(f"a place name contains the separator: {name!r}")
        names.append(name)
    return {"q": QP, "p": base64.b64encode(bytes(buf)).decode(), "m": "|".join(names)}


def python_block(text, width=118):
    lit = json.dumps(text, ensure_ascii=False)[1:-1]
    parts, i = [], 0
    while i < len(lit):
        j = min(len(lit), i + width)
        while j < len(lit) and lit[j - 1] == "\\":   # never split an escape sequence
            j -= 1
        if j == i: j = i + width
        parts.append(lit[i:j]); i = j
    return "GLOBE_DATA = (\n" + "\n".join(f'    "{p}"' for p in parts) + "\n)\n"


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    data = main(args[0])
    if len(args) > 1: data["t"] = places(args[1])
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write(python_block(text) if "--python" in sys.argv else text)
