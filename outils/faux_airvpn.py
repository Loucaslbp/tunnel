#!/usr/bin/env python3
"""Faux airvpn.org pour les essais : serveurs, « par où je passe ? » et compte d'un abonné.

Usage : faux_airvpn.py PORT ADRESSE_DANS_LE_TUNNEL
Répond en 127.0.0.1 (en direct) et à l'adresse donnée (à travers le VPN) : l'app voit ainsi si
elle est protégée. Tous les serveurs mènent au même serveur WireGuard, sauf le premier, en panne.
"""
import json
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Chiffres d'AirVPN du 29 décembre 2026, vers 23 h
SERVEURS = """
nl Netherlands Europe Amsterdam Vindemiatrix 7895 20000 39 192.0.2.1
nl Netherlands Europe Alblasserdam Menkent 9115 20000 45
gb United_Kingdom Europe London Baiduri 7217 20000 36
gb United_Kingdom Europe London Amansinaya 7767 20000 38
ch Switzerland Europe Zurich Kaveh 10431 20000 52
ch Switzerland Europe Zurich Athebyne 13438 20000 67
de Germany Europe Frankfurt Ashlesha 12614 20000 63
de Germany Europe Frankfurt Fuyue 12786 20000 63
be Belgium Europe Brussels Mebsuta 1937 2000 96
be Belgium Europe Brussels Diadema 1939 2000 96
es Spain Europe Barcelona Eridanus 1930 2000 96
at Austria Europe Vienna Caelum 1878 2000 93
cz Czech_Republic Europe Prague Turais 1804 2000 90
se Sweden Europe Stockholm Segin 12647 20000 63
no Norway Europe Oslo Camelopardalis 1861 2000 93
lv Latvia Europe Riga Itonda 325 20000 1
ca Canada America Toronto Elgafar 9686 20000 48
us United_States America Los_Angeles Sarin 6910 20000 34
jp Japan Asia Tokyo Artena 429 6000 7
"""


def liste():
    champs = ("country_code", "country_name", "continent", "location", "public_name", "bw", "bw_max",
              "currentload", "ip_v4_in3")
    serveurs = []
    for ligne in SERVEURS.strip().splitlines():
        valeurs = [int(v) if v.isdigit() else v.replace("_", " ") for v in ligne.split()]
        serveurs.append({"health": "ok", "ip_v4_in3": "10.0.2.2", **dict(zip(champs, valeurs))})
    return {"servers": serveurs}


CLE = "cle-d-essai"
SESSIONS = {  # appareil : (adresse, serveur, code, ville, secondes, octets/s montants, descendants)
    "pcp": ("10.150.1.2", "Vindemiatrix", "nl", "Amsterdam", 7500, 90_000, 1_550_000),
    "nas": ("10.150.1.3", "Kaveh", "ch", "Zurich", 266_000, 2_400_000, 310_000),
}
ETEINTS = {"pixel": 5400, "pc-salon": None}  # appareil : secondes depuis la déconnexion


def compte(service, options):
    maintenant = int(time.time())
    if service == "disconnect":
        # Comme le vrai : sans nom d'appareil, tout est coupé.
        for nom in [options["device"]] if "device" in options else list(SESSIONS):
            if SESSIONS.pop(nom, None):
                ETEINTS[nom] = 0
        return {"result": "ok"}
    if service == "devices":
        def date(age):
            return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(maintenant - age))
        return {"result": "ok", "devices": [
            {"id": str(i), "name": nom, "status": "ready",
             "vpn_last_to_date": None if age is None else date(age)}
            for i, (nom, age) in enumerate({**dict.fromkeys(SESSIONS, 9), **ETEINTS}.items())]}
    return {"result": "ok", "user": {"login": "essai", "premium": True, "expiration_days": 1089},
            "sessions": [{
                "device_name": nom, "vpn_ip": ip, "server_name": serveur,
                "server_country_code": code.upper(), "server_location": ville,
                "connected_since_unix": maintenant - age, "speed_read": monte, "speed_write": descend,
            } for nom, (ip, serveur, code, ville, age, monte, descend) in SESSIONS.items()]}


class Site(BaseHTTPRequestHandler):
    def do_GET(self):
        adresse = urllib.parse.urlsplit(self.path)
        service = adresse.path.split("/")[2]
        par_le_vpn = self.server.server_address[0] != "127.0.0.1"
        if service == "status":
            reponse = liste()
        elif service == "whatismyip":
            reponse = {"airvpn": par_le_vpn, "ip": "203.0.113.42" if par_le_vpn else "198.51.100.7"}
        elif self.headers.get("API-KEY") != CLE:
            reponse = {"error": "Not authorized"}
        else:
            reponse = compte(service, dict(urllib.parse.parse_qsl(adresse.query)))
        reponse = json.dumps(reponse).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(reponse)))
        self.end_headers()
        self.wfile.write(reponse)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1])
    threading.Thread(target=ThreadingHTTPServer((sys.argv[2], port), Site).serve_forever).start()
    ThreadingHTTPServer(("127.0.0.1", port), Site).serve_forever()
