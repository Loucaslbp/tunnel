#!/usr/bin/env python3
"""Vérifie que le vrai site d'AirVPN répond comme l'app s'y attend. Informatif, sans compte."""
import gzip
import json
import re
import socket
import urllib.request


def lire(service):
    req = urllib.request.Request(f"https://airvpn.org/api/{service}/?format=json",
                                 headers={"User-Agent": "Tunnel", "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=20) as r:
        brut = r.read()
    clair = gzip.decompress(brut) if r.headers.get("Content-Encoding") == "gzip" else brut
    print(f"{service} : {len(brut) / 1000:.1f} Ko reçus, {len(clair) / 1000:.1f} Ko une fois ouverts")
    return json.loads(clair)


serveurs = lire("status")["servers"]
bons = [s for s in serveurs if s["health"] == "ok"]
codes = {s["country_code"].lower(): s["country_name"] for s in serveurs}
print(f"{len(serveurs)} serveurs, {len(bons)} en bon état, {len(codes)} pays")
assert all(re.fullmatch(r"\d+(\.\d+){3}", s["ip_v4_in3"]) for s in bons), "adresse d'entrée 3"
assert all(isinstance(int(s["currentload"]), int) for s in bons), "charge"
print("continents :", sorted({s["continent"] for s in serveurs}))

app = open("linux/tunnel.py", encoding="utf-8").read()
connus = set(re.findall(r'"([a-z]{2})": "', app[app.index("PAYS = {"):app.index("class Erreur")]))
print("pays sans nom français :", {c: n for c, n in codes.items() if c not in connus} or "aucun")

absents = []
for code in sorted(codes):
    try:
        socket.getaddrinfo(f"{code}3.vpn.airdns.org", 1637, socket.AF_INET)
    except OSError:
        absents.append(code)
print("pays sans nom de domaine :", absents or "aucun")

moi = lire("whatismyip")
assert moi["airvpn"] is False and moi["ip"], "whatismyip"
assert not absents
print("AirVPN : tout est comme prévu.")
