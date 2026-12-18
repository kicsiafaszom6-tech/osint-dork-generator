#!/usr/bin/env python3
"""Rebuild the world map embedded in dork.py (GLOBE_DATA) from Natural Earth.

Source: Natural Earth 1:50m Admin 0 - Countries (public domain), e.g.
  https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_50m_admin_0_countries.geojson

Usage:  python3 tools/build_globe_data.py ne_50m_admin_0_countries.geojson > globe.txt
The output is one JSON line: {"q": scale, "c": [[name, iso2, label_lon, label_lat, [ring lengths]], ...], "p": base64}
where "p" is every ring's points as zigzag-varint deltas of (lon*q, lat*q), restarting at each ring.
Rings are simplified (Douglas-Peucker, finer for small islands) and slivers dropped, but every country keeps its largest ring.
"""
import base64, json, math, sys

Q = 20            # 1/20 degree grid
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
        meta.append([pr["NAME"], iso, round(pr["LABEL_X"], 2), round(pr["LABEL_Y"], 2), lens])
    sys.stdout.write(json.dumps({"q": Q, "c": meta, "p": base64.b64encode(bytes(buf)).decode()},
                                ensure_ascii=False, separators=(",", ":")))


if __name__ == "__main__":
    main(sys.argv[1])
