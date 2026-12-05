#!/usr/bin/env python3
"""Builds ui/world.json, the country outlines for the dashboard map.

Source: Natural Earth (public domain, naturalearthdata.com), admin 0 countries,
as GeoJSON from github.com/nvkelso/natural-earth-vector:
  ne_110m_admin_0_countries.geojson  -> outlines
  ne_50m_admin_0_countries.geojson   -> marker positions for countries too small for the 110m set

usage: build_world.py <110m.geojson> <50m.geojson> <out.json>

Output: {"w":1000,"h":H,"c":{CC:{"d":svg path,"x":..,"y":..}},"p":{CC:[x,y]},"o":[paths without a code]}
Plain equirectangular projection, latitudes 84N to 58S (Antarctica left out).
"""
import json, sys

W, TOP, BOTTOM = 1000.0, 84.0, -58.0
H = round(W * (TOP - BOTTOM) / 360.0, 1)

def proj(lon, lat):
    return (round((lon + 180.0) / 360.0 * W, 1), round((TOP - lat) / (TOP - BOTTOM) * H, 1))

def rings(geom):
    polys = geom["coordinates"] if geom["type"] == "MultiPolygon" else [geom["coordinates"]]
    for poly in polys:
        yield poly[0]  # outer ring only; holes are not needed at this scale

def area_centroid(ring):
    a = cx = cy = 0.0
    for (x0, y0), (x1, y1) in zip(ring, ring[1:]):
        f = x0 * y1 - x1 * y0
        a += f; cx += (x0 + x1) * f; cy += (y0 + y1) * f
    if abs(a) < 1e-9:
        return 0.0, ring[0]
    return abs(a) / 2, (cx / (3 * a), cy / (3 * a))

def code(props):
    for k in ("ISO_A2_EH", "ISO_A2"):
        v = props.get(k)
        if v and v != "-99" and len(v) == 2:
            return v.upper()
    return None

def shape(geom):
    parts, best = [], (0.0, None)
    for ring in rings(geom):
        if max(p[1] for p in ring) < BOTTOM:
            continue
        pts = []
        for lon, lat in ring:
            p = proj(lon, max(lat, BOTTOM))
            if not pts or p != pts[-1]:
                pts.append(p)
        if len(pts) < 4:
            continue
        a, c = area_centroid(pts)
        if a > best[0]:
            best = (a, c)
        parts.append("M" + "L".join("%g,%g" % p for p in pts[:-1]) + "Z")
    return "".join(parts), best

# Parts of a country that the IP database reports under their own code:
# (parent, own code, test on a ring's first point as lon, lat).
SPLITS = [("FR", "GF", lambda lon, lat: lon < -40), ("NO", "SJ", lambda lon, lat: lat > 73)]

# Territories with their own code that have no shape or marker in the source sets (lon, lat).
EXTRA = {"GI": (-5.35, 36.14), "RE": (55.53, -21.12), "GP": (-61.55, 16.25), "MQ": (-61.0, 14.65),
         "YT": (45.15, -12.82), "VA": (12.45, 41.9), "BQ": (-68.25, 12.2), "TV": (179.2, -8.5),
         "TK": (-171.85, -9.2), "CX": (105.65, -10.48), "CC": (96.85, -12.15), "UM": (166.63, 19.3),
         "BV": (3.4, -54.42)}

def split(cc, geom):
    """Yields (code, geometry) with overseas parts separated from their parent."""
    polys = geom["coordinates"] if geom["type"] == "MultiPolygon" else [geom["coordinates"]]
    groups = {cc: []}
    for poly in polys:
        target = cc
        for parent, own, test in SPLITS:
            if cc == parent and test(*poly[0][0][:2]):
                target = own
        groups.setdefault(target, []).append(poly)
    for k, v in groups.items():
        if v:
            yield k, {"type": "MultiPolygon", "coordinates": v}

def main(f110, f50, out):
    countries, other, points = {}, [], {}
    for feat in json.load(open(f110))["features"]:
        cc = code(feat["properties"])
        if cc == "AQ":
            continue
        for part, geom in split(cc, feat["geometry"]):
            d, (a, c) = shape(geom)
            if not d:
                continue
            if part is None or part in countries:
                other.append(d)
            else:
                countries[part] = {"d": d, "x": round(c[0], 1), "y": round(c[1], 1)}
    best = {}
    for feat in json.load(open(f50))["features"]:
        cc = code(feat["properties"])
        if cc is None or cc in countries or cc == "AQ":
            continue
        _, (a, c) = shape(feat["geometry"])
        if c is not None and a >= best.get(cc, (-1,))[0]:
            best[cc] = (a, c)
    for cc, (a, c) in sorted(best.items()):
        points[cc] = [round(c[0], 1), round(c[1], 1)]
    for cc, (lon, lat) in EXTRA.items():
        if cc not in countries and cc not in points:
            points[cc] = list(proj(lon, lat))
    json.dump({"w": W, "h": H, "c": dict(sorted(countries.items())), "p": points, "o": other},
              open(out, "w"), separators=(",", ":"))
    print("outlines:", len(countries), "markers:", len(points), "uncoded:", len(other))

if __name__ == "__main__":
    main(*sys.argv[1:4])
