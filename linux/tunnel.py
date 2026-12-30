"""Tunnel : une interface simple pour AirVPN en WireGuard (GTK 4, libadwaita).

Ouvert par lanceur.py, qui a vérifié la signature de ce fichier.

Où sont les secrets :
- les clés WireGuard sont dans le trousseau chiffré du système (GNOME Keyring, KWallet) ;
- pendant la connexion, NetworkManager les garde en mémoire vive, jamais sur le disque.
"""
import asyncio
import base64
import fcntl
import gzip
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import gi

for _nom, _version in (("Gtk", "4.0"), ("Adw", "1"), ("NM", "1.0"), ("Secret", "1")):
    gi.require_version(_nom, _version)
from gi.repository import NM, Adw, Gdk, Gio, GLib, Gtk, Secret  # noqa: E402

import lanceur  # noqa: E402

APP_ID = "com.loucaslbp.Tunnel"
SITE = "https://github.com/Loucaslbp/tunnel"
API = "https://airvpn.org/api/"
PORT = 1637  # WireGuard chez AirVPN : port 1637 sur l'adresse d'entrée n° 3
CLE_AIRVPN = "PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk="  # la même sur tous leurs serveurs

CONFIG = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "tunnel"
CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "tunnel"
ALLUMAGE = CONFIG.parent / f"autostart/{APP_ID}.desktop"  # sa présence = option activée
MINUTEUR = CONFIG.parent / "systemd/user/tunnel-veille.timer"  # idem
CLE_API = "compte-airvpn"  # nom de la clé API d'AirVPN dans le trousseau
CONNEXIONS_MAX = 5  # en même temps, chez AirVPN

PAYS = {
    "at": "Autriche", "au": "Australie", "be": "Belgique", "bg": "Bulgarie", "br": "Brésil",
    "ca": "Canada", "ch": "Suisse", "cz": "Tchéquie", "de": "Allemagne", "dk": "Danemark",
    "ee": "Estonie", "es": "Espagne", "fi": "Finlande", "fr": "France", "gb": "Royaume-Uni",
    "gr": "Grèce", "hk": "Hong Kong", "hu": "Hongrie", "ie": "Irlande", "it": "Italie",
    "jp": "Japon", "lt": "Lituanie", "lu": "Luxembourg", "lv": "Lettonie", "nl": "Pays-Bas",
    "no": "Norvège", "nz": "Nouvelle-Zélande", "pl": "Pologne", "pt": "Portugal",
    "ro": "Roumanie", "rs": "Serbie", "se": "Suède", "sg": "Singapour", "sk": "Slovaquie",
    "tw": "Taïwan", "ua": "Ukraine", "us": "États-Unis",
}


class Erreur(Exception):
    """Erreur dont le texte peut être montré tel quel."""


# ================================================================ Configs WireGuard

_CLE = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")


def _lire_wireguard(texte):
    """Lit un .conf et ne garde que les champs connus, tous validés.

    Les commandes PostUp, PreDown, etc. qu'un fichier piégé pourrait contenir sont ignorées.
    Renvoie (champs, adresse du serveur, réseaux à joindre).
    """
    refus = Erreur("Ce fichier n'est pas une config WireGuard complète.")
    if len(texte) > 20_000:
        raise refus
    section, brut, pairs = "", {}, 0
    for ligne in texte.splitlines():
        ligne = ligne.split("#", 1)[0].strip()
        if ligne.startswith("["):
            section = ligne.strip("[] ").lower()
            pairs += section == "peer"
        elif "=" in ligne:
            cle, valeur = (x.strip() for x in ligne.split("=", 1))
            nom = f"{section}.{cle.lower()}"
            brut[nom] = f"{brut[nom]},{valeur}" if nom in brut else valeur
    if pairs != 1:
        raise refus

    def liste(nom):
        return [x.strip() for x in brut.get(nom, "").split(",") if x.strip()]

    hote, _, port = brut.get("peer.endpoint", "").rpartition(":")
    try:
        adresses = [ipaddress.ip_interface(a) for a in liste("interface.address")]
        dns = [ipaddress.ip_address(d) for d in liste("interface.dns")]
        reseaux = [ipaddress.ip_network(r, strict=False) for r in liste("peer.allowedips")]
        mtu, port = int(brut.get("interface.mtu", 0)), int(port)
    except ValueError:
        raise refus from None
    privee, serveur = brut.get("interface.privatekey", ""), brut.get("peer.publickey", "")
    partagee = brut.get("peer.presharedkey", "")
    if not (_CLE.fullmatch(privee) and _CLE.fullmatch(serveur) and (not mtu or 1280 <= mtu <= 1500)
            and (not partagee or _CLE.fullmatch(partagee)) and 1 <= port <= 65535
            and re.fullmatch(r"\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]{1,253}", hote)
            and any(a.version == 4 for a in adresses)):
        raise refus
    champs = {"cle_privee": privee, "cle_partagee": partagee, "cle_serveur": serveur,
              "adresses": [str(a) for a in adresses], "dns": [str(d) for d in dns], "mtu": mtu}
    return champs, f"{hote}:{port}", [str(r) for r in reseaux]


def lire_conf(texte):
    """Une config AirVPN. Le serveur indiqué ne compte pas : les clés marchent sur tous."""
    champs, point, _ = _lire_wireguard(texte)
    if champs["cle_serveur"] != CLE_AIRVPN and ".airdns.org:" not in point.lower():
        raise Erreur("Ce fichier ne vient pas d'AirVPN. Pour ton propre serveur (Freebox, NAS…), "
                     "utilise l'onglet Perso.")
    return {**champs, "dns": champs["dns"] or ["10.128.0.1"], "mtu": champs["mtu"] or 1320}


def lire_conf_perso(texte):
    """Une config vers son propre serveur, une Freebox par exemple."""
    champs, point, reseaux = _lire_wireguard(texte)
    return {**champs, "mtu": champs["mtu"] or 1420, "point": point,
            "reseaux": [r for r in reseaux if not r.endswith("/0")]}


def lire_reseaux(texte):
    """« 192.168.1.0/24, 10.0.0.0/8 » → liste vérifiée, ou None si c'est mal écrit."""
    try:
        reseaux = [ipaddress.ip_network(r.strip(), strict=False)
                   for r in texte.split(",") if r.strip()]
    except ValueError:
        return None
    return [str(r) for r in reseaux] if reseaux and all(r.prefixlen for r in reseaux) else None


def cle_publique(privee):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    cle = X25519PrivateKey.from_private_bytes(base64.b64decode(privee)).public_key()
    return base64.b64encode(cle.public_bytes_raw()).decode()


def faire_conf(champs, code):
    """Un .conf standard. Le nom de domaine d'AirVPN suit le meilleur serveur du pays."""
    ipv6 = any(":" in a for a in champs["adresses"])
    lignes = ["[Interface]", f"Address = {', '.join(champs['adresses'])}",
              f"PrivateKey = {champs['cle_privee']}", f"MTU = {champs['mtu']}",
              f"DNS = {', '.join(champs['dns'])}", "",
              "[Peer]", f"PublicKey = {champs['cle_serveur']}"]
    if champs["cle_partagee"]:
        lignes.append(f"PresharedKey = {champs['cle_partagee']}")
    lignes += [f"Endpoint = {code}3.vpn.airdns.org:{PORT}",
               f"AllowedIPs = 0.0.0.0/0{', ::/0' if ipv6 else ''}", "PersistentKeepalive = 15", ""]
    return "\n".join(lignes)


def faire_gluetun(champs, pays_en, port):
    """Bloc docker compose. Seule l'IPv4 est gardée : Docker n'a pas d'IPv6 par défaut."""
    ipv4 = [a for a in champs["adresses"] if ":" not in a]
    env = [("VPN_SERVICE_PROVIDER", "airvpn"), ("VPN_TYPE", "wireguard"),
           ("WIREGUARD_PRIVATE_KEY", champs["cle_privee"])]
    if champs["cle_partagee"]:
        env.append(("WIREGUARD_PRESHARED_KEY", champs["cle_partagee"]))
    env += [("WIREGUARD_ADDRESSES", ",".join(ipv4)), ("SERVER_COUNTRIES", pays_en)]
    if port:
        env.append(("FIREWALL_VPN_INPUT_PORTS", port))
    corps = "\n".join(f"      {k}: {json.dumps(v)}" for k, v in env)
    return ("services:\n  gluetun:\n    image: qmcgaw/gluetun\n    container_name: gluetun\n"
            "    cap_add:\n      - NET_ADMIN\n    devices:\n      - /dev/net/tun:/dev/net/tun\n"
            f"    environment:\n{corps}\n    restart: unless-stopped\n")


# ================================================================ Partage chiffré

FORMAT = "tunnel-chiffre-1"
TOURS = 600_000
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # sans i, l, o, 0, 1 : faciles à confondre


def mot_de_passe():
    """20 caractères au hasard, soit environ 99 bits."""
    t = "".join(secrets.choice(_ALPHABET) for _ in range(20))
    return "-".join(t[i:i + 4] for i in range(0, 20, 4))


def _cle_partage(mdp, sel, tours):
    mdp = re.sub(r"[\s-]", "", mdp).lower()
    return hashlib.pbkdf2_hmac("sha256", mdp.encode(), sel, tours, 32)


def chiffrer(texte, mdp):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    sel, iv = os.urandom(16), os.urandom(12)
    donnees = AESGCM(_cle_partage(mdp, sel, TOURS)).encrypt(iv, texte.encode(), FORMAT.encode())
    return json.dumps({"format": FORMAT, "tours": TOURS, "sel": base64.b64encode(sel).decode(),
                       "iv": base64.b64encode(iv).decode(),
                       "donnees": base64.b64encode(donnees).decode()}, indent=1) + "\n"


def dechiffrer(texte, mdp):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        d = json.loads(texte)
        if d["format"] != FORMAT or not 100_000 <= d["tours"] <= 5_000_000:
            raise ValueError
        sel, iv, donnees = (base64.b64decode(d[k], validate=True) for k in ("sel", "iv", "donnees"))
        if len(iv) != 12:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise Erreur("Ce fichier chiffré est abîmé.") from None
    try:
        return AESGCM(_cle_partage(mdp, sel, d["tours"])).decrypt(iv, donnees, FORMAT.encode()).decode()
    except InvalidTag:
        raise Erreur("Mot de passe incorrect.") from None


# ================================================================ Stockage

def ecrire_prive(chemin, texte):
    """Écrit un fichier lisible par l'utilisateur seul, d'un seul coup."""
    chemin = Path(chemin)
    fd, tmp = tempfile.mkstemp(dir=chemin.parent, prefix=".tunnel-")  # créé en 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
        os.replace(tmp, chemin)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def charger_etat():
    """Réglages sans aucun secret : noms des appareils, favoris, dernier serveur."""
    etat = {"appareils": [], "pc": None, "favoris": [], "serveur": None, "maj_auto": True,
            "coupe_circuit": False, "perso": [], "tri": "conseil", "compte": False, "dehors": False}
    chemin = CONFIG / "tunnel.json"
    try:
        etat.update(json.loads(chemin.read_text(encoding="utf-8")))
        # Pays choisi à la main, ou None si Tunnel a choisi. Absent des anciennes versions.
        etat.setdefault("voulu", (etat["serveur"] or {}).get("code"))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError):
        try:
            chemin.replace(chemin.with_suffix(".abime"))  # mis de côté, pas écrasé
        except OSError:
            pass
    etat.setdefault("voulu", None)
    return etat


def sauver_etat(etat):
    CONFIG.mkdir(parents=True, exist_ok=True, mode=0o700)
    ecrire_prive(CONFIG / "tunnel.json", json.dumps(etat, ensure_ascii=False, indent=1))


def regler_allumage(actif):
    """Lance ou non Tunnel avec la session, par le mécanisme standard des bureaux Linux."""
    if not actif:
        return ALLUMAGE.unlink(missing_ok=True)
    commande = shutil.which("tunnel-vpn")
    if not commande:
        raise Erreur("Cette option a besoin de l'app installée par son paquet.")
    ALLUMAGE.parent.mkdir(parents=True, exist_ok=True)
    ALLUMAGE.write_text(
        "[Desktop Entry]\nType=Application\nName=Tunnel\nComment=Connexion VPN à l'allumage\n"
        f"Exec={commande} --allumage\nTryExec={commande}\nIcon={APP_ID}\n", encoding="utf-8")


def regler_veille(active):
    """Réveille Tunnel toutes les 15 minutes, par le minuteur de la session (systemd)."""
    service = MINUTEUR.with_suffix(".service")

    def systemctl(*options):
        try:
            r = subprocess.run(["systemctl", "--user", *options], capture_output=True, text=True,
                               timeout=20)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Erreur(f"systemd ne répond pas : {e}") from None
        if r.returncode:
            raise Erreur(f"systemd a refusé : {r.stderr.strip()}")
    if not active:
        if MINUTEUR.exists():
            systemctl("disable", "--now", MINUTEUR.name)
        MINUTEUR.unlink(missing_ok=True)
        service.unlink(missing_ok=True)
        return systemctl("daemon-reload")
    commande = shutil.which("tunnel-vpn")
    if not commande:
        raise Erreur("Cette option a besoin de l'app installée par son paquet.")
    MINUTEUR.parent.mkdir(parents=True, exist_ok=True)
    titre = (f"[Unit]\nDescription=Tunnel, surveillance du serveur VPN\n"
             f"ConditionPathExists={commande}\n\n")
    service.write_text(f"{titre}[Service]\nType=oneshot\nExecStart={commande} --veille\n",
                       encoding="utf-8")
    MINUTEUR.write_text(f"{titre}[Timer]\nOnActiveSec=15min\nOnUnitInactiveSec=15min\n\n"
                        "[Install]\nWantedBy=timers.target\n", encoding="utf-8")
    try:
        systemctl("daemon-reload")
        systemctl("enable", "--now", MINUTEUR.name)
    except Erreur:
        MINUTEUR.unlink(missing_ok=True)
        service.unlink(missing_ok=True)
        raise


class Trousseau:
    """Clés WireGuard dans le trousseau chiffré du système."""
    SCHEMA = Secret.Schema.new(APP_ID, Secret.SchemaFlags.NONE,
                               {"appareil": Secret.SchemaAttributeType.STRING})
    AIDE = ("Le trousseau de clés du système ne répond pas. Vérifie que GNOME Keyring ou "
            "KWallet est activé et déverrouillé.")

    @classmethod
    def ranger(cls, ident, nom, champs):
        try:
            ok = Secret.password_store_sync(cls.SCHEMA, {"appareil": ident},
                                            Secret.COLLECTION_DEFAULT, f"Tunnel : {nom}",
                                            json.dumps(champs), None)
        except GLib.Error as e:
            raise Erreur(f"{cls.AIDE}\n\n{e.message}") from None
        if not ok:
            raise Erreur(cls.AIDE)

    @classmethod
    def lire(cls, ident):
        try:
            brut = Secret.password_lookup_sync(cls.SCHEMA, {"appareil": ident}, None)
        except GLib.Error as e:
            raise Erreur(f"{cls.AIDE}\n\n{e.message}") from None
        if not brut:
            raise Erreur("La clé de cet appareil n'est plus dans le trousseau. "
                         "Supprime l'appareil, puis ajoute-le à nouveau.")
        return json.loads(brut)

    @classmethod
    def effacer(cls, ident):
        try:
            Secret.password_clear_sync(cls.SCHEMA, {"appareil": ident}, None)
        except GLib.Error as e:
            raise Erreur(f"{cls.AIDE}\n\n{e.message}") from None


# ================================================================ Serveurs AirVPN

def api(service, delai=10, cle=None, **options):
    """Interroge AirVPN. La clé part dans un en-tête, jamais dans l'adresse."""
    entetes = {"User-Agent": "Tunnel", "Accept-Encoding": "gzip"}
    if cle:
        entetes["API-KEY"] = cle
    req = urllib.request.Request(
        f"{API}{service}/?{urllib.parse.urlencode({'format': 'json', **options})}", headers=entetes)
    with urllib.request.urlopen(req, timeout=delai) as r:
        flux = gzip.GzipFile(fileobj=r) if r.headers.get("Content-Encoding") == "gzip" else r
        try:
            return json.loads(flux.read(8 * 1024 * 1024))
        except (EOFError, zlib.error) as e:
            raise OSError("réponse coupée") from e


def trier_serveurs(brut):
    """Regroupe les serveurs en bon état par pays, le moins chargé en premier."""
    pays = {}
    for s in brut["servers"]:
        try:
            code, ip = s["country_code"].lower(), str(ipaddress.IPv4Address(s["ip_v4_in3"]))
            if s["health"] != "ok" or not re.fullmatch(r"[a-z]{2}", code):
                continue
            serveur = {"nom": str(s["public_name"]), "ville": str(s["location"]), "ip": ip,
                       "charge": int(s["currentload"]), "code": code,
                       # AirVPN additionne envoi et réception : la moitié profite à l'utilisateur
                       "libre": max(int(s.get("bw_max", 0)) - int(s.get("bw", 0)), 0) // 2}
        except (KeyError, ValueError, TypeError, AttributeError):
            continue
        p = pays.setdefault(code, {"code": code, "en": str(s["country_name"]), "serveurs": [],
                                   "nom": PAYS.get(code, str(s["country_name"])),
                                   "europe": s.get("continent") == "Europe"})
        p["serveurs"].append(serveur)
    for p in pays.values():
        p["serveurs"].sort(key=lambda s: s["charge"])
    return pays


def liste_pays():
    """Renvoie (pays, à_jour), avec la dernière liste connue si le site ne répond pas."""
    cache = CACHE / "serveurs.json"
    try:
        brut = api("status", 15)
        pays = trier_serveurs(brut)
        if not pays:
            raise ValueError("liste vide")
        CACHE.mkdir(parents=True, exist_ok=True)
        ecrire_prive(cache, json.dumps(brut))
        return pays, True
    except (OSError, ValueError, KeyError, TypeError):
        try:
            return trier_serveurs(json.loads(cache.read_text(encoding="utf-8"))), False
        except (OSError, ValueError, KeyError, TypeError):
            return {}, False


TRIS = (("conseil", "Recommandé"), ("nom", "Nom"), ("debit", "Débit libre"),
        ("charge", "Charge"), ("ping", "Ping"))
DEBIT_UTILE = 1000  # Mbit/s : au-delà, une connexion normale ne profite plus du débit en plus
PING_INCONNU = 100  # ms
TRANSFERT = 20  # Mbit/s : au-delà, un transfert est en cours et le serveur suit


def ville(serveur):
    """Les serveurs d'une même ville ont le même ping : on n'en mesure qu'un."""
    return f"{serveur['code']}/{serveur['ville']}"


def note(serveur, ms):
    """Temps estimé, en secondes, pour charger une page lourde (25 Mo). Le plus petit gagne.

    20 allers-retours (le ping compte autant de fois), plus le transfert dans le débit libre.
    Un serveur proche mais saturé perd donc contre un serveur un peu plus loin mais libre.
    """
    debit = max(min(serveur["libre"], DEBIT_UTILE), 1)
    return 20 * (PING_INCONNU if ms is None else ms) / 1000 + 200 / debit


def qualite(serveur, ms):
    """Verdict lisible et sa couleur, ou None tant qu'on ne connaît pas la distance."""
    n = note(serveur, ms)
    if n >= 3 and 200 / max(serveur["libre"], 1) > n / 2:
        return "Saturé", "error"
    if ms is None:
        return None
    if n < 0.9:
        return "Excellent", "success"
    if n < 1.6:
        return "Bon", "success"
    return ("Moyen", "warning") if n < 3 else ("Loin", "error")


def cle_tri(serveur, tri, pings):
    ms = pings.get(ville(serveur))
    if tri == "debit":
        return -serveur["libre"]
    if tri == "charge":
        return serveur["charge"]
    if tri == "ping":
        return (float("inf") if ms is None else ms), serveur["charge"]
    return note(serveur, ms)


def lieu(serveur):
    return f"{PAYS.get(serveur['code'], serveur['ville'])}, {serveur['ville']} ({serveur['nom']})"


def meilleur_serveur(pays, tri, pings, evites=()):
    """Le serveur utilisé quand on clique sur un pays. Évite ceux qui viennent d'échouer."""
    choix = [s for s in pays["serveurs"] if s["nom"] not in evites] or pays["serveurs"]
    return min(choix, key=lambda s: cle_tri(s, tri, pings))


def remplacant(pays, actuel, voulu, pings, evites=()):
    """Le serveur vers lequel partir si l'actuel est saturé, en panne ou retiré. None = rester.

    Dans le pays « voulu », choisi à la main, on reste tant qu'un serveur y répond.
    """
    tous = [(s, note(s, pings.get(ville(s)))) for p in pays.values() for s in p["serveurs"]
            if s["nom"] not in evites and (pings or p["europe"] or s["code"] == voulu
                                           or s["nom"] == actuel["nom"])]
    ici = next(((s, n) for s, n in tous if s["nom"] == actuel["nom"]), None)
    if ici and qualite(ici[0], pings.get(ville(ici[0]))) != ("Saturé", "error"):
        return None
    choix = [(s, n) for s, n in tous if s["nom"] != actuel["nom"]]
    sur_place = [(s, n) for s, n in choix if s["code"] == voulu]
    if voulu and (ici or sur_place):
        choix = sur_place
    mieux = min(choix, key=lambda c: c[1], default=None)
    if mieux is None or (ici and mieux[1] > ici[1] / 2):  # pas assez mieux pour une coupure
        return None
    return mieux[0]


def ecrire_debit(mbits):
    return f"{mbits / 1000:.1f} Gbit/s".replace(".", ",") if mbits >= 1000 else f"{mbits} Mbit/s"


def mesurer_pings(cibles, sortie):
    """Temps de réponse en millisecondes : {ville: ms}.

    Les pings partent directement par l'interface « sortie » (Wi-Fi ou câble), à côté du VPN.
    À travers lui, ils ajouteraient le détour par le serveur connecté.
    """
    def mesurer(ip):
        try:
            r = subprocess.run(["ping", "-n", "-q", "-c", "3", "-i", "0.3", "-W", "1", "-I", sortie,
                                ip], capture_output=True, text=True, timeout=8,
                               env={**os.environ, "LC_ALL": "C"})
        except (OSError, subprocess.TimeoutExpired):
            return None
        m = re.search(r"= ([\d.]+)/", r.stdout)
        return round(float(m[1])) if m else None
    with ThreadPoolExecutor(12) as equipe:
        mesures = dict(zip(cibles, equipe.map(mesurer, cibles.values())))
    return {v: ms for v, ms in mesures.items() if ms is not None}


def pings_connus():
    """Les derniers pings mesurés, et l'heure de la mesure."""
    try:
        d = json.loads((CACHE / "pings.json").read_text(encoding="utf-8"))
        return {str(v): int(ms) for v, ms in d["pings"].items()}, float(d["heure"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}, 0


def retenir_pings(pings):
    try:
        CACHE.mkdir(parents=True, exist_ok=True)
        ecrire_prive(CACHE / "pings.json", json.dumps({"heure": time.time(), "pings": pings}))
    except OSError:
        pass


def verifier_ip():
    """Demande à AirVPN s'il nous voit passer par lui. None = pas de réponse."""
    for essai in range(5):
        if essai:
            time.sleep(1)
        try:
            return api("whatismyip", 5)
        except (OSError, ValueError):
            pass
    return None


# ================================================================ Compte AirVPN

def api_compte(service, cle, **options):
    """Un service réservé au titulaire du compte. Erreur lisible si AirVPN refuse."""
    try:
        rep = api(service, cle=cle, **options)
        # Réussite : {"result": "ok", …}. Échec : {"result": raison} ou {"error": raison}.
        raison = rep.get("result") or rep.get("error") or "réponse illisible"
    except urllib.error.HTTPError as e:
        raison = "Not authorized" if e.code in (401, 403) else f"erreur {e.code}"
    except (OSError, ValueError, AttributeError):
        raise Erreur("airvpn.org ne répond pas.") from None
    if raison == "Not authorized":
        raise Erreur("AirVPN refuse cette clé. Vérifie qu'elle est bien activée.")
    if raison != "ok":
        raise Erreur(f"AirVPN a refusé la demande : {raison}")
    return rep


def lire_compte(cle):
    return resumer_compte(api_compte("userinfo", cle), api_compte("devices", cle, action="list"),
                          time.time())


def resumer_compte(infos, appareils, maintenant):
    """{"jours": 1089, "appareils": [...]}, les connectés d'abord."""
    def nombre(valeur):
        try:
            return float(valeur or 0)
        except (TypeError, ValueError):
            return 0.0

    def age(objet, champ):
        """Secondes depuis cette date, qu'AirVPN donne en UTC sous deux formes. None si absente."""
        quand = nombre(objet.get(f"{champ}_unix"))
        if not quand:
            try:
                quand = datetime.strptime(objet.get(f"{champ}_date") or "", "%Y-%m-%d %H:%M:%S") \
                    .replace(tzinfo=timezone.utc).timestamp()
            except (TypeError, ValueError):
                return None
        return max(maintenant - quand, 0)
    connectes = [{
        "nom": s.get("device_name") or "Appareil sans nom", "serveur": s.get("server_name") or "?",
        "ville": s.get("server_location") or "", "code": (s.get("server_country_code") or "").lower(),
        "ip": s.get("vpn_ip") or "", "age": age(s, "connected_since"),
        # Vu du serveur : ce qu'il écrit est ce que l'appareil reçoit.
        "recoit": nombre(s.get("speed_write")) * 8 / 1e6,
        "envoie": nombre(s.get("speed_read")) * 8 / 1e6,
    } for s in infos.get("sessions") or []]
    noms = {s["nom"] for s in connectes}
    eteints = [{"nom": a["name"], "serveur": None, "age": age(a, "vpn_last_to")}
               for a in appareils.get("devices") or [] if a.get("name") and a["name"] not in noms]
    eteints.sort(key=lambda a: float("inf") if a["age"] is None else a["age"])
    jours = (infos.get("user") or {}).get("expiration_days")
    return {"jours": None if jours is None else int(nombre(jours)), "appareils": connectes + eteints}


def ecrire_duree(secondes):
    for taille, un, plusieurs in ((86400, "jour", "jours"), (3600, "h", "h"), (60, "min", "min")):
        if secondes >= taille:
            n = int(secondes // taille)
            return f"{n} {un if n == 1 else plusieurs}"
    return "moins d'une minute"


# ================================================================ NetworkManager

class Reseau:
    """Pilote le tunnel. Les profils restent en mémoire et disparaissent à la déconnexion.

    Une « garde » (interface factice qui avale le trafic) prend le relais dès que le tunnel
    n'est plus là : le temps de changer de pays, ou en permanence avec le coupe-circuit.
    Seul le réseau local reste joignable.
    """
    TUNNEL, INTERFACE = "Tunnel (AirVPN)", "tunnel-airvpn"
    GARDE, INTERFACE_GARDE = "Tunnel (coupe-circuit)", "tunnel-garde"
    # Serveurs perso : accès à leur réseau en plus du reste, ou tout le trafic à la place d'AirVPN
    ACCES, TOUT, INTERFACE_PERSO = "Tunnel, accès à ", "Tunnel, tout par ", "tunnel-perso"
    MARQUE = 0x7E11          # posée sur les paquets chiffrés, seuls autorisés à sortir
    TABLE_GARDE = 0x7E12
    ACTIF = NM.ActiveConnectionState.ACTIVATED

    def __init__(self, change):
        try:
            self.client = NM.Client.new(None)
        except GLib.Error as e:
            raise Erreur(f"NetworkManager ne répond pas : {e.message}") from None
        self._change, self._suivis = change, {}
        self.client.connect("notify::active-connections", lambda *_: self._maj())
        self._maj(prevenir=False)

    def _maj(self, prevenir=True):
        presents = {ac.get_path(): ac for ac in self.client.get_active_connections()}
        for chemin, ac in presents.items():
            if chemin not in self._suivis:
                ac.connect("notify::state", lambda *_: self._change())
        self._suivis = presents
        if prevenir:
            self._change()

    # ---- État

    def _active(self, nom):
        return next((ac for ac in self.client.get_active_connections() if ac.get_id() == nom), None)

    def connecte(self):
        ac = self._active(self.TUNNEL)
        return ac is not None and ac.get_state() == self.ACTIF

    def perso(self):
        """Le serveur perso connecté : (nom, tout le trafic ?), ou None."""
        for ac in self.client.get_active_connections():
            for debut in (self.ACCES, self.TOUT):
                if ac.get_id().startswith(debut) and ac.get_state() == self.ACTIF:
                    return ac.get_id()[len(debut):], debut == self.TOUT
        return None

    def en_ligne(self):
        return self.client.get_state() in (NM.State.CONNECTED_SITE, NM.State.CONNECTED_GLOBAL)

    def bloque(self):
        """La garde est là, mais plus aucun tunnel qui prend tout : Internet est coupé."""
        return (self._active(self.GARDE) is not None and not self.connecte()
                and not (self.perso() or (None, False))[1])

    def autres(self):
        """Les VPN ouverts sans Tunnel, qui peuvent se disputer les routes avec nous."""
        return [ac.get_id() for ac in self.client.get_active_connections()
                if ac.get_connection_type() in ("wireguard", "vpn") and ac.get_id() != self.TUNNEL
                and not ac.get_id().startswith((self.ACCES, self.TOUT))]

    def sortie(self):
        """L'interface qui mène à Internet hors de tout VPN (Wi-Fi ou câble), ou None."""
        tunnels = (NM.DeviceType.WIREGUARD, NM.DeviceType.TUN, NM.DeviceType.IP_TUNNEL,
                   NM.DeviceType.DUMMY)
        sorties = []
        for d in self.client.get_devices():
            ip4 = d.get_ip4_config()
            if ip4 and d.get_device_type() not in tunnels:
                sorties += [(r.get_metric(), d.get_iface()) for r in ip4.get_routes()
                            if r.get_prefix() == 0]
        return min(sorties)[1] if sorties else None

    def dns(self, interface):
        """Les serveurs DNS donnés par ce réseau, même quand le VPN impose les siens."""
        d = self.client.get_device_by_iface(interface)
        ip4, ip6 = (d.get_ip4_config(), d.get_ip6_config()) if d else (None, None)
        # NetworkManager peut écrire « 1.1.1.1#nom » ou « dns+tls://1.1.1.1 ».
        trouves = re.findall(r"\d+(?:\.\d+){3}", " ".join(ip4.get_nameservers() if ip4 else []))
        return [ipaddress.ip_address(s) for s in trouves + (ip6.get_nameservers() if ip6 else [])]

    def adresse(self):
        """Notre adresse dans le tunnel d'AirVPN, ou None."""
        for d in self.client.get_devices():
            if d.get_iface() == self.INTERFACE and d.get_ip4_config():
                return next((a.get_address() for a in d.get_ip4_config().get_addresses()), None)
        return None

    def deja_sur(self, reseaux):
        """Le PC est-il déjà dans un de ces réseaux, hors tunnels ? Renvoie lequel, ou None."""
        cibles = [r for r in map(ipaddress.ip_network, reseaux) if r.version == 4]
        for d in self.client.get_devices():
            if d.get_iface() not in (self.INTERFACE, self.INTERFACE_PERSO, self.INTERFACE_GARDE):
                ip4 = d.get_ip4_config()
                for a in ip4.get_addresses() if ip4 else []:
                    for r in cibles:
                        if ipaddress.ip_address(a.get_address()) in r:
                            return str(r)
        return None

    # ---- Profils

    @staticmethod
    def _base(nom, genre, interface):
        base = NM.SettingConnection.new()
        base.props.id, base.props.uuid, base.props.type = nom, str(uuid.uuid4()), genre
        base.props.interface_name, base.props.autoconnect = interface, False
        if os.getuid():
            base.add_permission("user", GLib.get_user_name(), None)
        return base

    @staticmethod
    def _reglages_ip(adresses, dns, priorite):
        """Réglages IPv4 et IPv6. Priorité DNS négative : seuls les DNS du VPN sont utilisés."""
        for famille, reglage in ((4, NM.SettingIP4Config.new()), (6, NM.SettingIP6Config.new())):
            reglage.props.dns_priority = priorite
            for a in map(ipaddress.ip_interface, adresses):
                if a.version == famille:
                    reglage.add_address(NM.IPAddress.new(
                        socket.AF_INET if famille == 4 else socket.AF_INET6,
                        str(a.ip), a.network.prefixlen))
            for d in map(ipaddress.ip_address, dns):
                if d.version == famille:
                    reglage.add_dns(str(d))
            reglage.props.method = "manual" if reglage.get_num_addresses() else "disabled"
            if reglage.get_num_dns():
                reglage.add_dns_search("~")
            yield famille, reglage

    @staticmethod
    def _assembler(*reglages):
        profil = NM.SimpleConnection.new()
        for r in reglages:
            profil.add_setting(r)
        try:
            profil.verify()
        except GLib.Error as e:
            raise Erreur(f"NetworkManager refuse cette config : {e.message}") from None
        return profil

    @staticmethod
    def _wireguard(champs, point, reseaux, marque):
        pair = NM.WireGuardPeer.new()
        ok = pair.set_public_key(champs["cle_serveur"], False)
        if champs["cle_partagee"]:
            ok &= pair.set_preshared_key(champs["cle_partagee"], False)
            pair.set_preshared_key_flags(NM.SettingSecretFlags.NONE)
        ok &= pair.set_endpoint(point, False)
        for r in reseaux:
            ok &= pair.append_allowed_ip(r, False)
        pair.set_persistent_keepalive(15)
        if not ok:
            raise Erreur("La config de cet appareil est abîmée.")
        wg = NM.SettingWireGuard.new()
        wg.props.private_key, wg.props.mtu = champs["cle_privee"], champs["mtu"]
        wg.props.fwmark = marque
        wg.append_peer(pair)
        return wg

    def _profil_complet(self, nom, interface, champs, point):
        """Un tunnel qui prend tout le trafic."""
        adresses = list(champs["adresses"])
        if not any(":" in a for a in adresses):
            # Config sans IPv6 : on l'attire quand même dans le tunnel, où il est bloqué,
            # au lieu de le laisser sortir hors du VPN.
            adresses.append("fd00:7475:6e6e:656c::2/128")
        return self._assembler(self._base(nom, "wireguard", interface),
                               self._wireguard(champs, point, ("0.0.0.0/0", "::/0"), self.MARQUE),
                               *(r for _, r in self._reglages_ip(adresses, champs["dns"], -200)))

    def profil_tunnel(self, champs, serveur):
        return self._profil_complet(self.TUNNEL, self.INTERFACE, champs, f"{serveur['ip']}:{PORT}")

    def profil_perso(self, champs, nom, reseaux, tout):
        if tout:
            return self._profil_complet(self.TOUT + nom, self.INTERFACE_PERSO, champs, champs["point"])
        # Accès simple : seulement les routes demandées, et on ne touche pas aux DNS.
        reglages = [r for _, r in self._reglages_ip(champs["adresses"], [], 0)]
        for r in reglages:
            r.props.never_default = True
        return self._assembler(self._base(self.ACCES + nom, "wireguard", self.INTERFACE_PERSO),
                               self._wireguard(champs, champs["point"], reseaux, 0), *reglages)

    def profil_garde(self, champs):
        reglages = []
        # Adresses réservées aux interfaces factices (RFC 7600) et au rebut (RFC 6666)
        for famille, r in self._reglages_ip(["192.0.0.8/32", "100::1/128"], champs["dns"], -100):
            af, drapeau_af, moities = (
                (socket.AF_INET, NM.IPRoutingRuleAsStringFlags.AF_INET, ("0.0.0.0", "128.0.0.0"))
                if famille == 4 else
                (socket.AF_INET6, NM.IPRoutingRuleAsStringFlags.AF_INET6, ("::", "8000::")))
            for moitie in moities:
                route = NM.IPRoute.new(af, moitie, 1, None, -1)
                route.set_attribute("table", GLib.Variant("u", self.TABLE_GARDE))
                r.add_route(route)
            tout = "0.0.0.0/0" if famille == 4 else "::/0"
            for regle in (f"priority 32698 from {tout} table 254 suppress_prefixlength 0",
                          f"priority 32699 not from {tout} fwmark {self.MARQUE:#x} "
                          f"table {self.TABLE_GARDE}"):
                r.add_routing_rule(NM.IPRoutingRule.from_string(regle, drapeau_af, None))
            r.props.never_default = True
            reglages.append(r)
        return self._assembler(self._base(self.GARDE, "dummy", self.INTERFACE_GARDE),
                               NM.SettingDummy.new(), *reglages)

    # ---- Actions : toutes finissent par appeler fini(erreur), avec None si tout va bien

    @staticmethod
    def _quand(etat, fini, trop_long):
        """Surveille etat() : None = pas encore, "" = réussi, sinon le texte de l'erreur."""
        limite = time.monotonic() + 20

        def regarder():
            e = etat()
            if e is None and time.monotonic() < limite:
                return True
            fini(trop_long if e is None else e or None)
            return False
        if regarder():
            GLib.timeout_add(100, regarder)

    def _ouvrir(self, profil, fini):
        def ajoute(client, res):
            try:
                ac = client.add_and_activate_connection2_finish(res)[0]
            except GLib.Error as e:
                return fini(f"NetworkManager a refusé la connexion : {e.message}")

            def etat():
                e = ac.get_state()
                if e == NM.ActiveConnectionState.DEACTIVATED:
                    return "NetworkManager n'a pas pu ouvrir le tunnel."
                return "" if e == self.ACTIF else None
            self._quand(etat, fini, "NetworkManager met trop de temps à ouvrir le tunnel.")
        options = GLib.Variant("a{sv}", {"persist": GLib.Variant("s", "volatile")})
        self.client.add_and_activate_connection2(profil, None, None, options, None, ajoute)

    def fermer(self, nom, fini):
        ac = self._active(nom)
        if ac is None:
            return fini(None)
        interfaces = [d.get_iface() for d in ac.get_devices()] \
            if ac.get_connection_type() in ("wireguard", "dummy") else []

        def etat():
            reste = self._active(nom) or any(self.client.get_device_by_iface(i) for i in interfaces)
            return None if reste else ""

        def coupe(client, res):
            try:
                client.deactivate_connection_finish(res)
            except GLib.Error as e:
                return fini(f"NetworkManager n'a pas pu couper la connexion : {e.message}")
            self._quand(etat, fini, "NetworkManager met trop de temps à couper la connexion.")
        self.client.deactivate_connection_async(ac, None, coupe)

    def _fermer_tous(self, debuts, fini):
        """Ferme, l'une après l'autre, les connexions dont le nom commence ainsi."""
        ac = next((ac for ac in self.client.get_active_connections()
                   if ac.get_id().startswith(debuts)), None)
        if ac is None:
            return fini(None)
        self.fermer(ac.get_id(), lambda erreur: fini(erreur) if erreur
                    else self._fermer_tous(debuts, fini))

    def _remplacer(self, profil, champs, a_fermer, coupe_circuit, fini):
        """Ouvre un tunnel qui prend tout, à la place de celui en cours, sans rien laisser fuir."""
        garde = self.profil_garde(champs)

        def ouvert(erreur):
            if erreur or coupe_circuit:
                return fini(erreur)  # après un échec, la garde reste : rien ne sort
            self.fermer(self.GARDE, fini)

        def place_libre(erreur):
            fini(erreur) if erreur else self._ouvrir(profil, ouvert)

        def garde_prete(erreur):
            fini(erreur) if erreur else self._fermer_tous(a_fermer, place_libre)

        perso = self.perso()
        if self._active(self.GARDE):
            garde_prete(None)
        elif coupe_circuit or self._active(self.TUNNEL) or (perso and perso[1]):
            self._ouvrir(garde, garde_prete)
        else:
            garde_prete(None)

    def connecter(self, champs, serveur, coupe_circuit, fini):
        """AirVPN. Un accès perso déjà ouvert reste en place."""
        self._remplacer(self.profil_tunnel(champs, serveur), champs, (self.TUNNEL, self.TOUT),
                        coupe_circuit, fini)

    def connecter_perso(self, champs, nom, reseaux, tout, coupe_circuit, fini):
        profil = self.profil_perso(champs, nom, reseaux, tout)
        if tout:
            return self._remplacer(profil, champs, (self.TUNNEL, self.TOUT, self.ACCES),
                                   coupe_circuit, fini)
        # Accès simple, en plus d'AirVPN s'il tourne. Il remplace l'autre serveur perso.
        self.deconnecter_perso(lambda erreur: fini(erreur) if erreur
                               else self._ouvrir(profil, fini))

    def deconnecter_perso(self, fini):
        def ferme(erreur):
            # Si le perso prenait tout le trafic, la garde n'a plus rien à protéger.
            fini(erreur) if erreur or self._active(self.TUNNEL) else self.fermer(self.GARDE, fini)
        perso = self.perso()
        self._fermer_tous((self.ACCES, self.TOUT), ferme if perso and perso[1] else fini)

    def deconnecter(self, fini):
        """Coupe ce qui prend tout le trafic. Un simple accès perso reste ouvert."""
        self._fermer_tous((self.TUNNEL, self.TOUT), lambda erreur: fini(erreur) if erreur
                          else self.fermer(self.GARDE, fini))

    @classmethod
    def debit(cls):
        """Ce qui passe dans le tunnel en ce moment, en Mbit/s, mesuré sur 3 secondes."""
        compteurs = Path(f"/sys/class/net/{cls.INTERFACE}/statistics")

        def total():
            return sum(int((compteurs / f"{sens}_bytes").read_text()) for sens in ("rx", "tx"))
        try:
            avant = total()
            time.sleep(3)
            return (total() - avant) * 8 / 3 / 1e6
        except (OSError, ValueError):
            return 0

    @classmethod
    def perso_repond(cls):
        """Attend un premier paquet du serveur perso. WireGuard ne dit rien s'il ne répond pas."""
        compteur = Path(f"/sys/class/net/{cls.INTERFACE_PERSO}/statistics/rx_bytes")
        for _ in range(40):
            try:
                if int(compteur.read_text()):
                    return True
            except (OSError, ValueError):
                pass
            time.sleep(0.25)
        return False


# ================================================================ Fenêtre hors du VPN

# « tunnel-vpn --dehors » ouvre un navigateur à part et lui tient un petit relais SOCKS5. Les prises
# du relais sont liées à la carte réseau : comme le ping, elles sortent à côté du tunnel et de la
# garde. Tout ce qui ne passe pas par le relais garde son chemin habituel.

DEHORS = lanceur.MAJ.parent / "dehors"  # un profil de navigateur à part, gardé d'une fois sur l'autre
NAVIGATEURS = (("chromium", r"brave|chrom|vivaldi|microsoft[-.]edge"),
               ("firefox", r"firefox|librewolf|\bzen\b|cachy|floorp|waterfox"))
ORANGE = "198,70,0"  # la couleur de cette fenêtre, pour ne pas la confondre avec les autres
PORT_DNS = 53
A, AAAA = 1, 28  # les deux questions DNS : adresse IPv4, adresse IPv6

ACCUEIL = """<!doctype html><html lang="fr"><meta charset="utf-8"><title>Hors du VPN</title>
<meta name="color-scheme" content="light dark"><style>
body { font: 17px/1.5 system-ui, sans-serif; margin: 0 }
header { background: rgb(%s); color: #fff; padding: 28px 24px; text-align: center }
h1 { margin: 0 0 6px; font-size: 32px } p { margin: 0 }
main { max-width: 540px; margin: 36px auto; padding: 0 24px; display: grid; gap: 24px }
form { display: flex; gap: 8px } input { flex: 1; min-width: 0 }
input, button { font: inherit; padding: 10px 14px; border: 1px solid #888; border-radius: 10px }
</style>
<header><h1>Hors du VPN</h1><p>Dans cette fenêtre, les sites voient ta vraie adresse.</p></header>
<main><form><input autofocus required pattern="\\S+\\.\\S+" title="Une adresse, comme mabanque.fr"
placeholder="Adresse du site, comme mabanque.fr"><button>Ouvrir</button></form>
<p>Le reste de ton PC ne change pas. Ferme cette fenêtre quand tu as fini.</p>
<p>Wi-Fi d'hôtel ou de train : <a href="http://neverssl.com">affiche sa page de connexion</a>.</p>
</main><script>
document.forms[0].onsubmit = e => {
  e.preventDefault()
  const a = e.target[0].value.trim()
  location = /^https?:/i.test(a) ? a : "https://" + a
}
</script>
""" % ORANGE

STYLE_FIREFOX = """#navigator-toolbox, #nav-bar { background: rgb(%s) !important }
#nav-bar::before { content: "Hors du VPN"; align-self: center; padding: 0 12px; color: #fff }
""" % ORANGE


def trouver_navigateur():
    """Le navigateur par défaut s'il convient, sinon le premier trouvé : (sa fiche, sa famille)."""
    web = "x-scheme-handler/https"
    for fiche in (Gio.AppInfo.get_default_for_type(web, False), *Gio.AppInfo.get_all_for_type(web)):
        for famille, noms in NAVIGATEURS:
            if fiche and re.search(noms, fiche.get_id().lower()):
                return fiche, famille
    raise Erreur("Aucun navigateur compatible trouvé. Installe Brave, Chromium ou Firefox.")


def preparer_navigateur(ligne, famille, profil, port):
    """Prépare le profil et renvoie la commande qui l'ouvre à travers le relais.

    ligne est la commande du fichier .desktop, avec ses « %u » à retirer.
    """
    accueil = profil / "accueil.html"
    accueil.write_text(ACCUEIL, encoding="utf-8")
    commande = [m for m in shlex.split(ligne) if not re.fullmatch(r"%\w|@@u?", m)]
    if Path(commande[0]).name == "flatpak":
        commande.insert(commande.index("run") + 1, f"--filesystem={profil}")
    if famille == "chromium":
        return [*commande, f"--user-data-dir={profil}", f"--proxy-server=socks5://127.0.0.1:{port}",
                # Les appels vidéo passent en TCP par le relais, ou pas du tout.
                "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--no-first-run", "--no-default-browser-check", "--disable-background-mode",
                f"--install-autogenerated-theme={ORANGE}", "--window-name=Hors du VPN",
                "--new-window", accueil.as_uri()]
    reglages = {
        "network.proxy.type": 1, "network.proxy.socks": "127.0.0.1",
        "network.proxy.socks_port": int(port), "network.proxy.socks_version": 5,
        "network.proxy.socks5_remote_dns": True, "network.proxy.failover_direct": False,
        "network.trr.mode": 5,  # pas de DNS chiffré : le relais s'occupe des noms
        "media.peerconnection.ice.proxy_only": True,
        "browser.startup.homepage": accueil.as_uri(), "browser.aboutwelcome.enabled": False,
        "browser.shell.checkDefaultBrowser": False, "datareporting.policy.dataSubmissionEnabled": False,
        "toolkit.legacyUserProfileCustomizations.stylesheets": True}  # pour userChrome.css
    (profil / "user.js").write_text("".join(
        f"user_pref({json.dumps(nom)}, {json.dumps(v)});\n" for nom, v in reglages.items()))
    (profil / "chrome").mkdir(exist_ok=True)
    (profil / "chrome/userChrome.css").write_text(STYLE_FIREFOX, encoding="utf-8")
    return [*commande, "--profile", str(profil), "--new-window", accueil.as_uri()]


def prise_directe(ip, genre, interface):
    """Une prise liée à cette interface : les routes du VPN et de la garde ne la concernent pas."""
    prise = socket.socket(socket.AF_INET if ip.version == 4 else socket.AF_INET6, genre)
    prise.setblocking(False)
    prise.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode())
    return prise


async def joindre(ip, port, interface):
    prise = prise_directe(ip, socket.SOCK_STREAM, interface)
    try:
        await asyncio.get_running_loop().sock_connect(prise, (str(ip), port))
        return await asyncio.open_connection(sock=prise)
    except BaseException:
        prise.close()
        raise


def question_dns(nom, genre):
    parties = [p.encode("ascii") for p in nom.removesuffix(".").split(".")]
    if len(nom) > 254 or not all(0 < len(p) < 64 for p in parties):
        raise ValueError("nom de site invalide")
    return (secrets.token_bytes(2) + bytes([1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            + b"".join(bytes([len(p)]) + p for p in parties) + bytes([0, 0, genre, 0, 1]))


def lire_dns(question, reponse):
    """Les adresses de la réponse, ou None si elle est coupée, donc à redemander en TCP.

    ValueError si elle est illisible ou répond à autre chose, OSError si le serveur refuse.
    """
    i = len(question)
    try:
        etat, _, nombre = struct.unpack_from("!HHH", reponse, 2)
        if (reponse[:2] != question[:2] or not etat & 0x8000
                or reponse[12:i].lower() != question[12:].lower()):
            raise ValueError("réponse à une autre question")
        if etat & 0x0200:
            return None
        if etat & 15 not in (0, 3):  # 3 : ce nom n'existe pas
            raise OSError(f"erreur DNS {etat & 15}")
        adresses = []
        for _ in range(nombre):
            while 0 < reponse[i] < 0xC0:  # le nom, morceau par morceau, fini par 0 ou par un renvoi
                i += 1 + reponse[i]
            i += 2 if reponse[i] else 1
            genre, _, _, taille = struct.unpack_from("!HHIH", reponse, i)
            i += 10 + taille
            if genre == question[-3]:  # les autres sont des alias, déjà suivis par le serveur
                adresses.append(ipaddress.ip_address(reponse[i - taille:i]))
        return adresses
    except (IndexError, struct.error):
        raise ValueError("réponse DNS illisible") from None


async def interroger(question, serveur, interface):
    """Pose la question en UDP, puis en TCP si la réponse est trop longue pour un seul paquet."""
    boucle = asyncio.get_running_loop()
    with prise_directe(serveur, socket.SOCK_DGRAM, interface) as prise:
        await boucle.sock_connect(prise, (str(serveur), PORT_DNS))
        await boucle.sock_sendall(prise, question)
        while True:
            try:
                adresses = lire_dns(question, await boucle.sock_recv(prise, 65535))
                break
            except ValueError:
                pass  # un paquet de travers : le bon peut encore arriver
    if adresses is None:
        lecteur, ecrivain = await joindre(serveur, PORT_DNS, interface)
        try:
            ecrivain.write(len(question).to_bytes(2) + question)
            taille = int.from_bytes(await lecteur.readexactly(2))
            adresses = lire_dns(question, await lecteur.readexactly(taille))
        finally:
            ecrivain.close()
    return adresses or []


async def resoudre(nom, genre, interface, serveurs):
    """Demande les adresses d'un site aux DNS de la carte réseau, jamais à ceux du système."""
    question = question_dns(nom, genre)
    for serveur in serveurs * 2:  # un paquet UDP peut se perdre
        try:
            async with asyncio.timeout(2):
                return await interroger(question, serveur, interface)
        except (OSError, EOFError, ValueError):
            pass
    raise OSError("aucun serveur DNS ne répond")


def du_meme_compte(client, relais):
    """Cette connexion locale vient-elle d'un programme de l'utilisateur ? Le noyau le sait."""
    def hexa(adresse):
        ip, port = adresse
        return f"{int.from_bytes(socket.inet_aton(ip), sys.byteorder):08X}:{port:04X}"
    bouts = [hexa(client), hexa(relais)]
    with open("/proc/net/tcp", encoding="ascii") as f:
        return any(c[1:3] == bouts and int(c[7]) == os.getuid() for c in map(str.split, f))


async def lire_demande(lecteur, ecrivain):
    """Le début d'un échange SOCKS5 (RFC 1928) : le site et le port à joindre."""
    version, nombre = await lecteur.readexactly(2)
    if version != 5 or 0 not in await lecteur.readexactly(nombre):  # 0 : sans mot de passe
        raise ValueError("ce n'est pas du SOCKS5 sans mot de passe")
    ecrivain.write(b"\5\0")
    version, commande, _, genre = await lecteur.readexactly(4)
    if (version, commande) != (5, 1) or genre not in (1, 3, 4):
        raise ValueError("demande SOCKS inconnue")
    if genre == 3:
        hote = (await lecteur.readexactly((await lecteur.readexactly(1))[0])).decode("ascii")
    else:  # une adresse IPv4 (4 octets) ou IPv6 (16)
        hote = str(ipaddress.ip_address(await lecteur.readexactly(4 * genre)))
    return hote, int.from_bytes(await lecteur.readexactly(2))


async def copier(lecteur, ecrivain):
    """Recopie jusqu'à ce qu'un côté se ferme. EOFError arrête alors les deux sens."""
    while octets := await lecteur.read(65536):
        ecrivain.write(octets)
        await ecrivain.drain()
    raise EOFError


class Relais:
    """Relais SOCKS5 réservé à l'utilisateur, qui joint les sites hors du VPN."""

    def __init__(self, reseau):
        self.reseau = reseau

    async def adresses(self, hote, interface):
        """Les adresses d'un site, une par une : IPv6 n'est demandé que si IPv4 ne donne rien."""
        try:
            yield ipaddress.ip_address(hote)
        except ValueError:
            for genre in (A, AAAA):
                for ip in await resoudre(hote, genre, interface, self.reseau.dns(interface)):
                    yield ip

    async def ouvrir(self, hote, port):
        while GLib.MainContext.default().iteration(False):
            pass  # les nouvelles de NetworkManager : on a pu passer du Wi-Fi au câble
        interface, erreur = self.reseau.sortie(), None
        if interface:
            async for ip in self.adresses(hote, interface):
                try:
                    async with asyncio.timeout(10):
                        return await joindre(ip, port, interface)
                except OSError as e:
                    erreur = e
        raise erreur or OSError("site introuvable")

    async def accueillir(self, lecteur, ecrivain):
        """Un client : sa demande, la connexion au site, puis les octets dans les deux sens."""
        a_fermer = [ecrivain]
        try:
            if not du_meme_compte(*map(ecrivain.get_extra_info, ("peername", "sockname"))):
                return
            async with asyncio.timeout(10):
                site = await lire_demande(lecteur, ecrivain)
            try:
                depuis, vers = await self.ouvrir(*site)
            except (OSError, ValueError):
                return ecrivain.write(b"\5\4\0\1" + bytes(6))  # « site injoignable »
            a_fermer.append(vers)
            # Le navigateur ne voit pas les pannes de l'autre côté du relais : le noyau les guette.
            prise = vers.get_extra_info("socket")
            prise.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            prise.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 45)
            ecrivain.write(b"\5\0\0\1" + bytes(6))
            await asyncio.gather(copier(lecteur, vers), copier(depuis, ecrivain))
        except (OSError, EOFError, ValueError):
            pass
        finally:
            for e in a_fermer:
                e.close()


def profil_ouvert(profil):
    """Un navigateur tourne-t-il avec ce profil ? Il a pu se relancer après une mise à jour."""
    for f in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if str(profil).encode() in f.read_bytes():
                return True
        except OSError:
            pass
    return False


async def tenir_fenetre(ligne, famille, profil, etat):
    """Tient le relais tant que la fenêtre est ouverte."""
    serveur = await asyncio.start_server(Relais(Reseau(lambda: None)).accueillir, "127.0.0.1", 0)
    port = str(serveur.sockets[0].getsockname()[1])
    navigateur = await asyncio.create_subprocess_exec(
        *preparer_navigateur(ligne, famille, profil, port), stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    etat.write_text(port)
    lanceur.demarrage_ok()
    await navigateur.wait()
    while profil_ouvert(profil):
        await asyncio.sleep(1)


def dehors():
    """Ouvre la fenêtre, et ne rend la main qu'une fois qu'elle est fermée."""
    try:
        fiche, famille = trouver_navigateur()
        profil = DEHORS / fiche.get_id().removesuffix(".desktop")
        DEHORS.mkdir(parents=True, exist_ok=True, mode=0o700)
        profil.mkdir(exist_ok=True)
        etat = profil / "relais"  # verrouillé tant que la fenêtre est ouverte, contient le port
        with open(etat, "a", encoding="ascii") as verrou:
            while True:
                try:
                    fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    port = etat.read_text()
                if port:  # déjà ouverte : le navigateur montre une autre fenêtre, par le même relais
                    subprocess.Popen(preparer_navigateur(fiche.get_commandline(), famille, profil, port),
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
                    return 0
                time.sleep(0.1)
            etat.write_text("")
            asyncio.run(tenir_fenetre(fiche.get_commandline(), famille, profil, etat))
            etat.write_text("")
        return 0
    except Exception as e:  # noqa: BLE001 - une fenêtre en panne ne doit pas écarter la version
        print(e if isinstance(e, Erreur) else f"Erreur inattendue : {e}")
        return 1


# ================================================================ Interface

def drapeau(code):
    return "".join(chr(0x1F1E6 + ord(c) - 97) for c in code)


def simple(texte):
    """Minuscules sans accents, pour trier et chercher."""
    return "".join(c for c in unicodedata.normalize("NFD", texte.lower())
                   if not unicodedata.combining(c))


def en_fond(travail, fini):
    """Lance travail() hors de l'interface, puis fini(résultat, erreur) dedans."""
    def tourner():
        try:
            retour = travail(), None
        except Erreur as e:
            retour = None, str(e)
        except Exception as e:  # noqa: BLE001 - l'interface ne doit jamais rester bloquée
            retour = None, f"Erreur inattendue : {e}"
        GLib.idle_add(lambda: fini(*retour) and False)
    threading.Thread(target=tourner, daemon=True).start()


def bouton(icone, aide, action):
    b = Gtk.Button(icon_name=icone, tooltip_text=aide, valign=Gtk.Align.CENTER, css_classes=["flat"])
    b.connect("clicked", lambda *_: action())
    return b


def boite_liste(vide=None):
    liste = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"],
                        valign=Gtk.Align.START)
    if vide:
        liste.set_placeholder(Gtk.Label(label=vide, margin_top=24, margin_bottom=24,
                                        css_classes=["dim-label"]))
    return liste


def page_defilante(espace, *elements):
    boite = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=espace, margin_top=18,
                    margin_bottom=24, margin_start=12, margin_end=12)
    for e in elements:
        boite.append(e)
    return Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True,
                              child=Adw.Clamp(maximum_size=520, child=boite))


class Fenetre(Adw.ApplicationWindow):
    def __init__(self, app, mode=None):
        super().__init__(application=app, title="Tunnel", default_width=560, default_height=760,
                         width_request=360, height_request=480)
        self.etat = charger_etat()
        self.pays = {}
        self.ip = None          # réponse d'AirVPN à « d'où je viens ? »
        self.ip_a = 0           # heure de cette réponse
        self.occupe = None      # texte de l'action en cours
        self.relancer = False
        self.reseau = None
        self.pings, self.heure_pings = pings_connus()  # par ville, mesurés à côté du VPN
        self.mesure = False     # mesure des pings en cours
        self.apres_mesure = []  # à appeler quand elle est finie
        self.evites = {}        # nom du serveur sans réponse : heure de l'échec
        self.muet = False       # le serveur perso connecté n'a pas répondu
        self.discret = bool(mode)  # lancé à l'allumage ou par le minuteur, sans fenêtre
        self.apres_verif = None  # à appeler une fois la connexion vérifiée
        self.maj_en_cours = False

        self.pile = Adw.ViewStack()
        self.pile.add_titled_with_icon(self._page_pc(), "pc", "Ce PC", "computer-symbolic")
        self.pile.add_titled_with_icon(self._page_appareils(), "appareils", "Appareils",
                                       "drive-multidisk-symbolic")
        self.pile.add_titled_with_icon(self._page_perso(), "perso", "Perso", "user-home-symbolic")
        onglets = Adw.ViewSwitcher(stack=self.pile, policy=Adw.ViewSwitcherPolicy.WIDE)
        tete = Adw.HeaderBar(title_widget=onglets)
        tete.pack_start(self._menu())
        self.conflit = Adw.Banner(button_label="Couper l'autre")
        self.conflit.connect("button-clicked", lambda *_: self.couper_autres())
        self.annonce = Adw.Banner()
        self.annonce.connect("button-clicked", lambda *_: self._annonce_cliquee())
        vue = Adw.ToolbarView()
        for barre in (tete, self.annonce, self.conflit):
            vue.add_top_bar(barre)
        self.toasts = Adw.ToastOverlay(child=self.pile)
        vue.set_content(self.toasts)
        onglets_bas = Adw.ViewSwitcherBar(stack=self.pile)
        vue.add_bottom_bar(onglets_bas)
        self.set_content(vue)
        etroit = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 540sp"))
        titre = Adw.WindowTitle(title="Tunnel")
        for signal, haut, bas in (("apply", titre, True), ("unapply", onglets, False)):
            etroit.connect(signal, lambda _b, haut=haut, bas=bas:
                           (tete.set_title_widget(haut), onglets_bas.set_reveal(bas)))
        self.add_breakpoint(etroit)

        try:
            self.reseau = Reseau(self.reseau_change)
        except Erreur as e:
            GLib.idle_add(lambda m=str(e): self.alerte("Réseau indisponible", m))
        self.dessiner_appareils()
        self.lecture_compte = False
        self.dessiner_compte()
        self.pile.connect("notify::visible-child-name", lambda *_: self.lire_le_compte())
        GLib.timeout_add_seconds(15, self.lire_le_compte)
        self.reseau_change()
        if mode != "veille":
            self.actualiser(discret=bool(mode))
            if self.etat["maj_auto"]:
                self.chercher_maj()
        self.connect("notify::is-active", lambda *_: self._revient())
        GLib.timeout_add_seconds(300, self._toutes_les_5_min)
        GLib.timeout_add_seconds(900, lambda: self.veiller() or True)

    # ---------------------------------------------------------------- Outils

    def _menu(self):
        menu = Gio.Menu()
        menu.append("Actualiser les serveurs", "win.actualiser")
        menu.append("Couper Internet si le VPN s'arrête", "win.coupe-circuit")
        menu.append("Se connecter à l'allumage du PC", "win.allumage")
        menu.append("Changer de serveur s'il sature", "win.veille")
        maj = Gio.Menu()
        maj.append("Chercher une mise à jour", "win.maj")
        maj.append("Mises à jour automatiques", "win.maj-auto")
        menu.append_section(None, maj)
        fin = Gio.Menu()
        fin.append("À propos de Tunnel", "win.a-propos")
        menu.append_section(None, fin)
        for nom, action in (("actualiser", lambda: self.actualiser(forcer=True)),
                            ("a-propos", self.a_propos),
                            ("maj", lambda: self.chercher_maj(demande=True))):
            a = Gio.SimpleAction.new(nom, None)
            a.connect("activate", lambda _a, _p, f=action: f())
            self.add_action(a)
        for nom, cle, suite in (("maj-auto", "maj_auto", None),
                                ("coupe-circuit", "coupe_circuit", self._coupe_circuit_change)):
            a = Gio.SimpleAction.new_stateful(nom, None, GLib.Variant("b", bool(self.etat[cle])))

            def change(action, valeur, cle=cle, suite=suite):
                action.set_state(valeur)
                self.etat[cle] = valeur.get_boolean()
                self.sauver()
                if suite:
                    suite()
            a.connect("change-state", change)
            self.add_action(a)
        for nom, fichier, change in (("allumage", ALLUMAGE, self._allumage_change),
                                     ("veille", MINUTEUR, self._veille_change)):
            a = Gio.SimpleAction.new_stateful(nom, None, GLib.Variant("b", fichier.exists()))
            a.connect("change-state", change)
            self.add_action(a)
        return Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu, primary=True,
                              tooltip_text="Menu")

    def _allumage_change(self, action, valeur):
        try:
            regler_allumage(valeur.get_boolean())
        except (Erreur, OSError) as e:
            return self.alerte("Option non modifiée", str(e))
        action.set_state(valeur)
        if valeur.get_boolean():
            self.dire("À l'allumage, Tunnel choisira le meilleur serveur et se connectera.")

    def _veille_change(self, action, valeur):
        try:
            regler_veille(valeur.get_boolean())
        except (Erreur, OSError) as e:
            return self.alerte("Option non modifiée", str(e))
        action.set_state(valeur)
        if valeur.get_boolean():
            self.dire("Vérification toutes les 15 minutes, même quand Tunnel est fermé.")
            self.veiller()

    def _coupe_circuit_change(self):
        if self.connecte():
            self.dire("Pris en compte à la prochaine connexion.")

    def sauver(self):
        try:
            sauver_etat(self.etat)
        except OSError as e:
            self.alerte("Réglages non enregistrés", str(e))

    def dire(self, texte):
        self.toasts.add_toast(Adw.Toast(title=GLib.markup_escape_text(texte), timeout=5))

    def alerte(self, titre, texte):
        d = Adw.AlertDialog(heading=titre, body=texte)
        d.add_response("ok", "OK")
        d.present(self)

    def demander(self, titre, texte, bouton_oui, oui, enfant=None, danger=False, pret=True):
        """Boîte Annuler / action. Renvoie la boîte pour pouvoir griser l'action."""
        d = Adw.AlertDialog(heading=titre, body=texte or "")
        if enfant:
            d.set_extra_child(enfant)
        d.add_response("non", "Annuler")
        d.add_response("oui", bouton_oui)
        d.set_response_appearance("oui", Adw.ResponseAppearance.DESTRUCTIVE if danger
                                  else Adw.ResponseAppearance.SUGGESTED)
        d.set_response_enabled("oui", pret)
        d.set_default_response("non" if danger else "oui")
        d.connect("response", lambda _d, r: oui() if r == "oui" else None)
        d.present(self)
        return d

    def copier_secret(self, texte, message):
        """Copie pour 60 secondes, sans passer par l'historique du presse-papiers de KDE."""
        octets = GLib.Bytes.new(texte.encode())
        contenu = Gdk.ContentProvider.new_union(
            [Gdk.ContentProvider.new_for_bytes(t, octets)
             for t in ("text/plain;charset=utf-8", "text/plain")]
            + [Gdk.ContentProvider.new_for_bytes("x-kde-passwordManagerHint",
                                                 GLib.Bytes.new(b"secret"))])
        presse = self.get_clipboard()
        presse.set_content(contenu)

        def vider():
            if presse.get_content() == contenu:
                presse.set_content(None)
            return False
        GLib.timeout_add_seconds(60, vider)
        self.dire(message)

    def appareil_pc(self):
        return next((a for a in self.etat["appareils"] if a["id"] == self.etat["pc"]), None)

    # ---------------------------------------------------------------- Mises à jour

    def chercher_maj(self, demande=False):
        self.maj_en_cours = True

        def fini(res, err):
            self.maj_en_cours = False
            if err:
                if demande:
                    self.alerte("Mise à jour impossible", "GitHub ne répond pas, ou le fichier "
                                f"reçu a été refusé.\n\n{err}")
            elif res:
                genre, version = res
                self.annonce.genre = genre
                if genre == "prete":
                    self.annonce.set_title(f"La version {version} est prête")
                    self.annonce.set_button_label("Rouvrir")
                else:
                    self.annonce.set_title(f"Version {version} : paquet à réinstaller")
                    self.annonce.set_button_label("Voir")
                self.annonce.set_revealed(True)
            elif demande:
                self.dire(f"Tu as la dernière version ({lanceur.VERSION})."
                          if lanceur.maj_possibles() else
                          "Mises à jour inactives : lancé sans le paquet.")
        en_fond(lanceur.chercher_maj, fini)

    def _annonce_cliquee(self):
        if self.annonce.genre == "prete":
            self.relancer = True  # le VPN reste connecté, c'est NetworkManager qui le tient
            self.close()
        else:
            Gtk.UriLauncher(uri=f"{SITE}/releases/latest").launch(self, None, None)

    def a_propos(self):
        Adw.AboutDialog(
            application_name="Tunnel", application_icon=APP_ID, version=lanceur.VERSION,
            developer_name="Loucaslbp", website=SITE, issue_url=f"{SITE}/issues",
            comments="Pas de compte, pas de pistage. L'app contacte AirVPN (serveurs, "
                     "vérification, ping) et github.com (mises à jour), rien d'autre.\n\n"
                     "Projet indépendant, sans lien avec AirVPN.").present(self)

    # ---------------------------------------------------------------- Onglet « Ce PC »

    def _page_pc(self):
        centre = {"justify": Gtk.Justification.CENTER, "wrap": True}
        self.icone = Gtk.Image(pixel_size=64)
        self.titre = Gtk.Label(css_classes=["title-1"], **centre)
        self.detail = Gtk.Label(css_classes=["dim-label"], **centre)
        self.gros = Gtk.Button(halign=Gtk.Align.CENTER, css_classes=["pill"], margin_top=8)
        self.gros.connect("clicked", lambda *_: self.basculer())
        self.sortir = Gtk.Button(label="Ouvrir une fenêtre hors du VPN", halign=Gtk.Align.CENTER,
                                 css_classes=["flat"])
        self.sortir.connect("clicked", lambda *_: self.ouvrir_dehors())
        haut = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin_bottom=8)
        for w in (self.icone, self.titre, self.detail, self.gros, self.sortir):
            haut.append(w)
        self.cherche = Gtk.SearchEntry(placeholder_text="Chercher un pays ou une ville",
                                       hexpand=True)
        self.cherche.connect("search-changed", lambda *_: self.liste.invalidate_filter())
        self.liste = boite_liste("Aucun pays à afficher")
        self.liste.set_filter_func(
            lambda l: simple(self.cherche.get_text().strip()) in getattr(l, "mots", ""))
        self.tri = Gtk.DropDown(model=Gtk.StringList.new([nom for _, nom in TRIS]),
                                tooltip_text="Trier les pays")
        codes = [code for code, _ in TRIS]
        self.tri.set_selected(codes.index(self.etat["tri"]) if self.etat["tri"] in codes else 0)
        self.tri.connect("notify::selected", lambda *_: self.trier(codes[self.tri.get_selected()]))
        outils = Gtk.Box(spacing=8)
        for w in (self.cherche, self.tri,
                  bouton("dialog-information-symbolic", "Comment c'est choisi ?", self.expliquer)):
            outils.append(w)
        return page_defilante(12, haut, outils, self.liste)

    def expliquer(self):
        self.alerte("Comment le meilleur serveur est choisi", (
            "Tunnel estime le temps qu'il faudrait pour charger une page lourde (25 Mo) à travers "
            "chaque serveur, puis classe du plus rapide au plus lent.\n\n"
            "La distance : chaque échange fait l'aller-retour jusqu'au serveur. Plus il est loin, "
            "plus tout ralentit. C'est le ping.\n\n"
            "La place libre : un serveur saturé partage son débit entre tous. Le plus proche n'est "
            "donc pas toujours le meilleur.\n\n"
            "Au-delà de 1 Gbit/s libre, en avoir encore plus n'apporte rien à une connexion "
            "normale : à ce stade, c'est le plus proche qui gagne.\n\n"
            "Un serveur qui ne répond pas est évité pendant 10 minutes.\n\n"
            "Le ping est mesuré à côté du VPN, sans le couper : à travers lui, il serait faux. "
            "Ces quelques paquets vides ne vont qu'aux serveurs d'AirVPN."))

    def trier(self, tri):
        self.etat["tri"] = tri
        self.sauver()
        self.dessiner_pays()
        self.mesurer(forcer=tri == "ping" and not self.pings)

    def mesurer(self, forcer=False, suite=None):
        """Ping d'un serveur par ville, une fois par heure au plus, même VPN ouvert."""
        if suite:
            self.apres_mesure.append(suite)
        if self.mesure:
            return

        def rendre():
            suites, self.apres_mesure = self.apres_mesure, []
            for s in suites:
                s()
        recents = 0 <= time.time() - self.heure_pings < 3600
        # Internet bloqué par le coupe-circuit : rien ne doit sortir, pas même un ping.
        sortie = None if self.reseau is None or self.reseau.bloque() else self.reseau.sortie()
        if not sortie or not self.pays or (recents and not forcer):
            return rendre()
        self.mesure = True
        if not self.pings:
            self.dessiner_pays()  # montre que la mesure est en cours

        def fini(pings, _err):
            self.mesure = False
            if pings:
                self.pings, self.heure_pings = pings, time.time()
                retenir_pings(pings)
            elif forcer:
                self.dire("Aucune réponse au ping : ton réseau le bloque peut-être.")
            self.dessiner_pays()
            rendre()
        cibles = {}
        for p in self.pays.values():
            for s in p["serveurs"]:  # du moins chargé au plus chargé
                cibles.setdefault(ville(s), s["ip"])
        en_fond(lambda: mesurer_pings(cibles, sortie), fini)

    def meilleur(self, pays):
        self.evites = {n: t for n, t in self.evites.items() if time.monotonic() - t < 600}
        return meilleur_serveur(pays, self.etat["tri"], self.pings, self.evites)

    def rang(self, pays):
        """Place du pays selon le tri choisi : le plus petit d'abord."""
        return 0 if self.etat["tri"] == "nom" \
            else cle_tri(self.meilleur(pays), self.etat["tri"], self.pings)

    def mesure_de(self, pays):
        s, tri = self.meilleur(pays), self.etat["tri"]
        ms = self.pings.get(ville(s))
        ping = f"{ms} ms" if ms is not None else \
            "mesure du ping…" if self.mesure else "ping inconnu"
        libre = f"{ecrire_debit(s['libre'])} libres"
        if tri == "conseil":
            return f"{s['ville']}, {ping}, {libre}"
        n = len(pays["serveurs"])
        return f"{n} serveur{'s' * (n > 1)}, " + {"debit": libre, "ping": ping}.get(
            tri, f"{s['charge']} % de charge")

    def conseille(self):
        """Le pays mis en avant selon le tri. Sans ping mesuré, on reste en Europe."""
        choix = [p for p in self.pays.values() if self.pings or p["europe"]]
        tri = self.etat["tri"] if self.etat["tri"] != "nom" else "conseil"
        return min(choix, default=None, key=lambda p: cle_tri(meilleur_serveur(
            p, tri, self.pings, self.evites), tri, self.pings))

    def dessiner_pays(self):
        self.liste.remove_all()
        favoris = self.etat["favoris"]

        def choisir(serveur, voulu):
            self.etat["voulu"] = voulu
            self.aller(serveur)

        def ligne(icone, titre, detail, mots, serveur, voulu):
            l = Adw.ActionRow(title=GLib.markup_escape_text(titre), activatable=True,
                              subtitle=GLib.markup_escape_text(detail))
            l.add_prefix(Gtk.Label(label=icone, css_classes=["title-2"]))
            l.mots = simple(mots)
            l.connect("activated", lambda *_: choisir(serveur, voulu))
            self.liste.append(l)
            return l

        tri = self.etat["tri"]
        p = self.conseille()
        if p:
            titre = {"debit": "Le plus de débit libre", "charge": "Le moins chargé",
                     "ping": "Le plus proche"}.get(tri, "Recommandé pour toi")
            ligne("⚡", titre, f"{p['nom']}, {self.mesure_de(p)}", titre + " rapide",
                  self.meilleur(p), None)
        ici = (self.etat["serveur"] or {}).get("code") if self.connecte() else None
        for p in sorted(self.pays.values(), key=lambda p: (p["code"] not in favoris, self.rang(p),
                                                           simple(p["nom"]))):
            s, code = self.meilleur(p), p["code"]
            l = ligne(drapeau(code), p["nom"], self.mesure_de(p),
                      " ".join([p["nom"], p["en"], *(x["ville"] for x in p["serveurs"])]), s, code)
            verdict = qualite(s, self.pings.get(ville(s))) if tri == "conseil" else None
            if verdict:
                l.add_suffix(Gtk.Label(label=verdict[0], css_classes=[verdict[1], "caption-heading"]))
            if code == ici:
                l.add_suffix(Gtk.Image(icon_name="object-select-symbolic", css_classes=["success"],
                                       tooltip_text="Connecté"))
            fav = code in favoris
            l.add_suffix(bouton("starred-symbolic" if fav else "non-starred-symbolic",
                                f"Retirer {p['nom']} des favoris" if fav
                                else f"Ajouter {p['nom']} aux favoris",
                                lambda c=code: self.favori(c)))

    def favori(self, code):
        f = self.etat["favoris"]
        f.remove(code) if code in f else f.append(code)
        self.sauver()
        self.dessiner_pays()

    def connecte(self):
        return self.reseau is not None and self.reseau.connecte()

    def tout_par(self):
        """Nom du serveur perso qui prend tout le trafic, ou None."""
        perso = self.reseau.perso() if self.reseau else None
        return perso[0] if perso and perso[1] else None

    def reseau_occupe(self):
        """Le trafic passe-t-il déjà par un tunnel, ou est-il bloqué ?"""
        return self.reseau is not None and (self.connecte() or self.reseau.bloque()
                                            or self.tout_par() is not None)

    def dessiner_etat(self):
        s, style = self.etat["serveur"], ""
        pays = PAYS.get(s["code"], s["ville"]) if s else ""
        self.gros.set_sensitive(not self.occupe and self.reseau is not None)
        self.liste.set_sensitive(not self.occupe)
        if self.occupe:
            icone, titre, couleur = "network-vpn-acquiring-symbolic", "Un instant…", "dim-label"
            detail, texte = self.occupe, "Patiente"
        elif self.connecte():
            endroit = lieu(s) if s else "AirVPN"
            if self.ip and self.ip.get("airvpn") is True:
                icone, titre, couleur = "network-vpn-symbolic", "Protégé", "success"
                detail = f"{endroit}\nIP visible : {self.ip.get('ip', '?')}"
            elif self.ip_a:
                icone, titre, couleur = "dialog-warning-symbolic", "Tunnel sans réponse", "warning"
                detail = f"{endroit}\nRien ne fuit, mais rien ne passe. Choisis un autre pays."
            else:
                icone, titre, couleur = "network-vpn-symbolic", "Connecté", "dim-label"
                detail = f"{endroit}\nVérification en cours…"
            texte, style = "Déconnecter", "destructive-action"
        elif self.tout_par():
            icone, titre, couleur = "user-home-symbolic", f"Connecté à {self.tout_par()}", "dim-label"
            detail = "Tout ton trafic passe par ce serveur, pas par AirVPN."
            texte, style = "Déconnecter", "destructive-action"
        elif self.reseau is not None and self.reseau.bloque():
            icone, titre, couleur = "dialog-warning-symbolic", "Internet bloqué", "warning"
            detail = "Le VPN s'est arrêté, rien ne sort sans lui.\nChoisis un pays, ou débloque."
            texte = "Débloquer Internet"
        elif not self.appareil_pc():
            icone, titre, couleur = "network-vpn-disabled-symbolic", "Bienvenue", "dim-label"
            detail = ("Ajoute le fichier .conf créé sur AirVPN pour ce PC.\n"
                      "Un seul suffit pour tous les pays.")
            texte, style = "Ajouter ma config", "suggested-action"
        else:
            icone, titre, couleur = "network-vpn-disabled-symbolic", "Non protégé", "dim-label"
            detail = "Choisis un pays, ou reprends le dernier." if s else "Choisis un pays."
            texte, style = f"Connecter ({pays})" if s else "Connecter", "suggested-action"
        self.icone.set_from_icon_name(icone)
        self.icone.set_css_classes([couleur])
        self.titre.set_label(titre)
        self.detail.set_label(detail)
        self.gros.set_label(texte)
        self.gros.set_css_classes([c for c in ("pill", style) if c])
        self.sortir.set_visible(self.reseau_occupe())

    def basculer(self):
        if self.reseau_occupe():
            self.occuper("Déconnexion…")
            self.reseau.deconnecter(self.action_finie)
        elif not self.appareil_pc():
            self.ajouter("PCP", pour_pc=True)
        else:
            s, conseil = self.etat["serveur"], self.conseille()
            if s and s["code"] in self.pays:
                s = self.meilleur(self.pays[s["code"]])
            elif not s and conseil:
                s = self.meilleur(conseil)
            if s:
                self.aller(s)
            else:
                self.dire("La liste des serveurs n'est pas encore chargée.")

    def aller(self, serveur):
        pc = self.appareil_pc()
        if self.occupe or self.reseau is None:
            return
        if not pc:
            return self.ajouter("PCP", pour_pc=True)
        self.occuper(f"Connexion à {serveur['ville']}…")

        def cle_lue(champs, err):
            if err:
                return self.action_finie(err)

            def fini(erreur):
                if not erreur:
                    self.etat["serveur"] = serveur
                    self.sauver()
                self.action_finie(erreur)
            try:
                self.reseau.connecter(champs, serveur, self.etat["coupe_circuit"], fini)
            except Erreur as e:
                self.action_finie(str(e))
        en_fond(lambda: Trousseau.lire(pc["id"]), cle_lue)

    def ouvrir_dehors(self):
        """Une fenêtre de navigateur à côté du VPN, tenue par un autre processus : elle survit à l'app."""
        def attendre():
            r = subprocess.run([sys.executable, "-I", str(lanceur.ICI / "lanceur.py"), "--dehors"],
                               stdout=subprocess.PIPE, text=True, start_new_session=True)
            if r.returncode:
                raise Erreur(r.stdout.strip())

        def ouvrir():
            self.etat["dehors"] = True
            self.sauver()
            self.dire("Ton navigateur s'ouvre, hors du VPN…")
            en_fond(attendre, lambda _r, err: self.alerte("Fenêtre non ouverte", err) if err else None)
        if self.etat["dehors"]:
            return ouvrir()
        self.demander("Une fenêtre hors du VPN", "Pour les sites qui refusent les VPN : banque, vidéo, "
                      "administration, Wi-Fi d'hôtel. Dans cette fenêtre, ils voient ta vraie adresse. "
                      "Le reste du PC ne change pas.", "Ouvrir", ouvrir)

    def occuper(self, texte):
        self.occupe, self.ip, self.ip_a = texte, None, 0
        self.dessiner_etat()
        self.dessiner_perso()

    def action_finie(self, erreur):
        self.occupe = None
        if erreur:
            self.apres_verif = None
            self.montrer()  # au cas où on tournait sans fenêtre
            self.alerte("Ça n'a pas marché", erreur)
        self.reseau_change()

    def reseau_change(self):
        """Appelé à chaque changement, y compris depuis les réglages de GNOME ou de KDE."""
        if self.occupe:
            return
        autres = self.reseau.autres() if self.reseau else []
        self.conflit.set_title(GLib.markup_escape_text(
            f"{', '.join(autres)} est aussi actif : risque de conflit"))
        self.conflit.set_revealed(bool(autres) and self.connecte())
        if not self.connecte():
            self.ip, self.ip_a = None, 0
        elif not self.ip_a:
            self.verifier()
        self.dessiner_etat()
        self.dessiner_perso()
        ici = self.connecte() and self.etat["serveur"]
        if ici != getattr(self, "coche", None):  # évite de redessiner la liste pour rien
            self.coche = ici
            self.dessiner_pays()

    def verifier(self):
        if getattr(self, "verif", False):
            return
        self.verif = True

        def recu(res, _err):
            self.verif = False
            if self.connecte() and not self.occupe:
                self.ip, self.ip_a = res, time.monotonic()
                if res is None and self.etat["serveur"]:
                    self.evites[self.etat["serveur"]["nom"]] = self.ip_a
                suite, self.apres_verif = self.apres_verif, None
                if suite:
                    suite(bool(res) and res.get("airvpn") is True)
                self.dessiner_etat()
        en_fond(verifier_ip, recu)

    def _revient(self):
        """Fenêtre remise au premier plan : on revérifie si la réponse date."""
        if self.is_active() and self.connecte() and self.ip_a \
                and time.monotonic() - self.ip_a > 60:
            self.verifier()

    def couper_autres(self):
        noms = self.reseau.autres()
        self.occuper("Coupure de l'autre VPN…")

        def suivant(erreur=None):
            if noms and not erreur:
                self.reseau.fermer(noms.pop(), suivant)
            else:
                self.action_finie(erreur)
        suivant()

    def actualiser(self, discret=False, forcer=False, suite=None):
        """Recharge la liste, et remesure les pings s'ils datent ou si forcer est vrai."""
        def fini(res, _err):
            pays, frais = res or ({}, False)
            if pays and (frais or not self.pays):
                self.pays = pays
                self.dessiner_pays()
            if not frais and not discret:
                self.dire("airvpn.org ne répond pas : liste des serveurs pas à jour.")
            if suite and self.pings:
                return suite()  # à l'allumage : se protéger d'abord, remesurer ensuite
            self.mesurer(forcer, suite)
        en_fond(liste_pays, fini)

    def _toutes_les_5_min(self):
        if self.is_active() and not self.occupe:
            self.actualiser(discret=True)
        return True

    # ---------------------------------------------------------------- À l'allumage du PC

    def allumage(self):
        """Lancé avec la session, sans fenêtre : se connecte au mieux, prévient, puis se retire.

        NetworkManager garde le tunnel ouvert ensuite. En cas de souci, la fenêtre s'affiche.
        """
        if self.reseau is None or not self.appareil_pc():
            return self.montrer()
        if self.reseau_occupe():
            return self._se_retirer()
        self.etat["voulu"] = None

        def connecter():
            self._essayer(self.recommande, reussi, self.montrer)

        def reussi(serveur):
            self.prevenir("Tu es protégé", lieu(serveur))
            self.mesurer()  # pour le prochain allumage
            self._se_retirer()
        limite = time.monotonic() + 120

        def quand_en_ligne():
            if self.reseau.en_ligne():
                self.actualiser(discret=True, suite=connecter)
            elif time.monotonic() > limite:
                self.montrer()
            else:
                return True
            return False
        if quand_en_ligne():
            GLib.timeout_add_seconds(1, quand_en_ligne)

    def recommande(self):
        """Le meilleur serveur de tous les pays. Sans ping mesuré, on reste en Europe."""
        return min((s for p in self.pays.values() if self.pings or p["europe"]
                    for s in p["serveurs"] if s["nom"] not in self.evites),
                   key=lambda s: note(s, self.pings.get(ville(s))), default=None)

    def _essayer(self, choisir, reussi, rate, essais=3):
        """Se connecte au serveur que donne choisir(), ou au suivant s'il ne répond pas."""
        serveur = choisir()
        if serveur is None or not essais or self.occupe:
            return rate()
        # Un serveur muet est évité ensuite : choisir() en donnera un autre.
        self.apres_verif = lambda protege: reussi(serveur) if protege \
            else self._essayer(choisir, reussi, rate, essais - 1)
        self.aller(serveur)

    def montrer(self):
        """Affiche la fenêtre. À partir de là, plus question de se retirer tout seul."""
        self.discret = False
        self.present()

    def prevenir(self, titre, texte):
        if self.is_active():
            return self.dire(titre)
        avis = Gio.Notification.new(titre)
        avis.set_body(texte)
        self.get_application().send_notification("tunnel", avis)

    # ---------------------------------------------------------------- Surveillance du serveur

    def veiller(self, suite=lambda: None):
        """Quitte un serveur saturé, en panne ou retiré par AirVPN pour le meilleur autre."""
        actuel = self.etat["serveur"]
        if not MINUTEUR.exists() or self.occupe or not self.connecte() or not actuel:
            return suite()
        sortie = self.reseau.sortie()

        def observer():
            pays, frais = liste_pays()
            if frais:
                return pays, "transfert" if Reseau.debit() > TRANSFERT else "libre"
            # Pas de liste : est-ce le site, notre connexion ou le serveur ? Le ping direct tranche.
            temoins = {s["nom"]: s["ip"] for p in list(pays.values())[:5] for s in p["serveurs"][:1]
                       if s["nom"] != actuel["nom"]}
            muet = verifier_ip() is None and sortie and mesurer_pings(temoins, sortie)
            return pays, "panne" if muet else "inconnu"

        def decider(res, err):
            if err or self.occupe or not self.connecte() or self.etat["serveur"] != actuel:
                return suite()
            pays, situation = res
            if pays:
                self.pays = pays
                self.dessiner_pays()
            if situation == "panne":
                self.evites[actuel["nom"]] = time.monotonic()
            elif situation != "libre":
                return suite()  # rien d'urgent : on ne coupe pas un téléchargement en cours

            def choisir():
                return remplacant(self.pays, self.etat["serveur"], self.etat["voulu"], self.pings,
                                  self.evites)
            present = next((s for p in self.pays.values() for s in p["serveurs"]
                            if s["nom"] == actuel["nom"]), None)
            defaut = "ne répondait plus" if situation == "panne" else \
                "était saturé" if present else "n'est plus proposé"
            if not choisir():
                verdict = present and qualite(present, self.pings.get(ville(present)))
                if verdict and verdict[0] == "Saturé":
                    self.signaler_saturation(actuel)
                return suite()

            def reussi(serveur):
                self.prevenir(f"{actuel['nom']} {defaut} : serveur changé",
                              f"Tu passes maintenant par {lieu(serveur)}.")
                suite()

            def rate():
                self.prevenir("VPN sans réponse", "Ouvre Tunnel pour choisir un autre pays.")
                suite()
            self._essayer(choisir, reussi, rate)
        en_fond(observer, decider)

    def _se_retirer(self):
        """Quitte une fois les tâches de fond finies, sauf si la fenêtre a été ouverte."""
        def partir():
            occupe = self.maj_en_cours or self.mesure
            if self.discret and not occupe:
                self.get_application().quit()
            return self.discret and occupe
        GLib.timeout_add_seconds(1, partir)

    def signaler_saturation(self, serveur):
        """Tout le pays choisi est saturé : on y reste, mais on le dit, au plus toutes les 6 h."""
        if time.time() - self.etat.get("signale", 0) > 6 * 3600:
            self.etat["signale"] = time.time()
            self.sauver()
            self.prevenir(f"{PAYS.get(serveur['code'], serveur['ville'])} : tout est saturé",
                          "Tunnel reste dans le pays que tu as choisi. Pour aller plus vite, "
                          "ouvre-le et clique sur « Recommandé pour toi ».")

    # ---------------------------------------------------------------- Onglet « Appareils »

    def _page_appareils(self):
        self.compte = None      # dernier état connu du compte AirVPN
        self.groupe_compte = Adw.PreferencesGroup(title="Qui utilise ton compte")
        self.liste_compte = boite_liste()
        self.groupe_compte.add(self.liste_compte)
        aide = Gtk.Label(label="Une config par machine : crée un appareil par machine sur AirVPN, "
                               "génère son .conf (Linux, WireGuard), puis ajoute-le ici.",
                         wrap=True, xalign=0, css_classes=["dim-label"])
        self.appareils = boite_liste("Aucune config enregistrée")
        plus = Gtk.Button(label="Ajouter un appareil", halign=Gtk.Align.CENTER,
                          css_classes=["pill", "suggested-action"])
        plus.connect("clicked", lambda *_: self.ajouter("NAS" if self.appareil_pc() else "PCP"))
        site = Gtk.LinkButton(uri="https://airvpn.org/generator/", halign=Gtk.Align.CENTER,
                              label="Créer une config sur AirVPN")
        return page_defilante(16, aide, self.appareils, plus, site, self.groupe_compte)

    def dessiner_appareils(self):
        self.appareils.remove_all()
        for a in self.etat["appareils"]:
            ici = a["id"] == self.etat["pc"]
            l = Adw.ActionRow(title=GLib.markup_escape_text(a["nom"]), activatable=True,
                              subtitle="Utilisé par ce PC" if ici else "Exporter la config")
            l.add_prefix(Gtk.Image(icon_name="computer-symbolic" if ici
                                   else "drive-harddisk-symbolic"))
            l.add_suffix(bouton("user-trash-symbolic", f"Supprimer {a['nom']}",
                                lambda a=a: self.supprimer(a)))
            l.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
            l.connect("activated", lambda *_, a=a: self.exporter(a))
            self.appareils.append(l)

    # ---- Qui utilise le compte AirVPN

    def dessiner_compte(self, erreur=None):
        self.liste_compte.remove_all()
        cle = self.etat["compte"]
        self.groupe_compte.set_header_suffix(bouton(
            "edit-clear-all-symbolic", "Retirer la clé API", self.retirer_cle) if cle else None)
        if not cle:
            self.groupe_compte.set_description(None)
            l = Adw.ActionRow(title="Voir les appareils connectés", activatable=True,
                              subtitle="Leur serveur, leur débit, et tes jours d'abonnement restants")
            l.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
            l.connect("activated", lambda *_: self.demander_cle())
            return self.liste_compte.append(l)
        self.liste_compte.set_visible(self.compte is not None)
        if not self.compte:
            return self.groupe_compte.set_description(erreur or "Lecture en cours…")
        appareils, jours = self.compte["appareils"], self.compte["jours"]
        n = sum(1 for a in appareils if a["serveur"])
        reste = "" if jours is None else f" Abonnement : encore {jours} jour{'s' if jours > 1 else ''}."
        self.groupe_compte.set_description(
            erreur or f"{n} connexion{'s' if n > 1 else ''} sur {CONNEXIONS_MAX}.{reste}")
        ici = self.reseau.adresse() if self.reseau else None
        for a in appareils:
            moi = a["serveur"] and ici in re.split(r"[^\d.]+", a["ip"])
            l = Adw.ActionRow(title=GLib.markup_escape_text(a["nom"] + (" (ce PC)" if moi else "")),
                              subtitle=GLib.markup_escape_text(self.detail_compte(a)))
            l.add_prefix(Gtk.Label(label=drapeau(a["code"]) if a["serveur"] and a["code"] else "💤",
                                   css_classes=["title-2"]))
            if a["serveur"] and not moi:
                l.add_suffix(bouton("system-shutdown-symbolic", f"Déconnecter {a['nom']}",
                                    lambda a=a: self.couper_appareil(a)))
            self.liste_compte.append(l)

    @staticmethod
    def detail_compte(a):
        if not a["serveur"]:
            return "Jamais connecté" if a["age"] is None else f"Vu il y a {ecrire_duree(a['age'])}"
        depuis = "" if a["age"] is None else f"Depuis {ecrire_duree(a['age'])}, "
        debits = f"↓ {a['recoit']:.1f}  ↑ {a['envoie']:.1f} Mbit/s".replace(".", ",")
        ou = ", ".join(x for x in (PAYS.get(a["code"]), a["ville"]) if x)
        return f"{ou} ({a['serveur']})\n{depuis}{debits}"

    def demander_cle(self):
        champ = Adw.PasswordEntryRow(title="Clé API")
        liste = boite_liste()
        liste.append(champ)
        boite = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        boite.append(Gtk.LinkButton(uri="https://airvpn.org/apisettings/",
                                    label="Créer une clé sur AirVPN"))
        boite.append(liste)
        d = self.demander("Clé API d'AirVPN", "Sur AirVPN, crée une clé et active-la, puis colle-la "
                          "ici. Elle donne accès à ton compte : elle reste dans le trousseau chiffré "
                          "de ce PC.",
                          "Enregistrer", lambda: self.ranger_cle(champ.get_text().strip()), boite,
                          pret=False)
        champ.connect("changed", lambda *_: d.set_response_enabled(
            "oui", bool(champ.get_text().strip())))

    def ranger_cle(self, cle):
        def essayer():
            compte = lire_compte(cle)  # une clé refusée n'est pas gardée
            Trousseau.ranger(CLE_API, "compte AirVPN", {"cle": cle})
            return compte

        def fini(compte, err):
            if err:
                return self.alerte("Clé non enregistrée", err)
            self.compte, self.etat["compte"] = compte, True
            self.sauver()
            self.dessiner_compte()
        en_fond(essayer, fini)

    def retirer_cle(self):
        def oui():
            def fini(_res, err):
                if err:
                    return self.alerte("Clé non retirée", err)
                self.compte, self.etat["compte"] = None, False
                self.sauver()
                self.dessiner_compte()
            en_fond(lambda: Trousseau.effacer(CLE_API), fini)
        self.demander("Retirer la clé API ?", "Elle est effacée de ce PC. Pour qu'elle ne marche plus "
                      "du tout, supprime-la aussi sur AirVPN.", "Retirer", oui, danger=True)

    def lire_le_compte(self):
        """Toutes les 15 secondes, tant que l'onglet est sous les yeux."""
        visible = self.is_active() and self.pile.get_visible_child_name() == "appareils"
        if self.etat["compte"] and visible and not self.lecture_compte:
            self.lecture_compte = True

            def fini(compte, err):
                self.lecture_compte = False
                if self.etat["compte"]:
                    self.compte = compte or self.compte
                    self.dessiner_compte(err)
            en_fond(lambda: lire_compte(Trousseau.lire(CLE_API)["cle"]), fini)
        return True

    def couper_appareil(self, a):
        def oui():
            def fini(_res, err):
                if err:
                    return self.alerte("Appareil non déconnecté", err)
                self.dire(f"{a['nom']} est déconnecté.")
                self.lire_le_compte()
            en_fond(lambda: api_compte("disconnect", Trousseau.lire(CLE_API)["cle"],
                                       device=a["nom"]), fini)
        self.demander(f"Déconnecter {a['nom']} ?", "Il peut revenir s'il est réglé pour se reconnecter "
                      "tout seul. Pour le bloquer vraiment, renouvelle sa clé sur AirVPN.",
                      "Déconnecter", oui, danger=True)

    def ajouter(self, propose, pour_pc=False):
        self.choisir_conf("Choisis le fichier d'AirVPN", lire_conf,
                          lambda champs, chemin: self.nommer(champs, chemin, propose, pour_pc))

    def choisir_conf(self, titre, lire, suite):
        """Demande un fichier, le lit avec lire(texte), puis appelle suite(champs, chemin)."""
        filtres = Gio.ListStore.new(Gtk.FileFilter)
        filtre = Gtk.FileFilter(name="Configs WireGuard (.conf, .txt, .tunnel)")
        for motif in ("*.conf", "*.txt", "*.tunnel"):
            filtre.add_pattern(motif)
        filtres.append(filtre)
        choix = Gtk.FileDialog(title=titre, filters=filtres)
        dl = GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOWNLOAD)
        if dl:
            choix.set_initial_folder(Gio.File.new_for_path(dl))

        def choisi(d, res):
            try:
                chemin = Path(d.open_finish(res).get_path() or "")
            except GLib.Error:
                return  # fenêtre fermée
            self.importer(chemin, lire, suite)
        choix.open(self, None, choisi)

    def importer(self, chemin, lire, suite):
        try:
            if chemin.stat().st_size > 100_000:
                raise Erreur("Ce fichier est trop gros pour être une config.")
            texte = chemin.read_text(encoding="utf-8")
            if chemin.suffix != ".tunnel":
                return suite(lire(texte), chemin)
        except UnicodeDecodeError:
            return self.alerte("Fichier refusé", "Ce fichier n'est pas une config WireGuard.")
        except (Erreur, OSError) as e:
            return self.alerte("Fichier refusé", str(e))

        champ = Adw.PasswordEntryRow(title="Mot de passe")
        liste = boite_liste()
        liste.append(champ)

        def ouvrir():
            mdp = champ.get_text()
            en_fond(lambda: lire(dechiffrer(texte, mdp)), lambda champs, err:
                    self.alerte("Fichier refusé", err) if err else suite(champs, chemin))
        d = self.demander("Fichier protégé", "Entre le mot de passe donné par l'expéditeur.",
                          "Ouvrir", ouvrir, liste, pret=False)
        champ.connect("changed", lambda *_: d.set_response_enabled("oui", bool(champ.get_text())))

    def effacer_fichier(self, chemin):
        """Supprime le .conf d'origine. Renvoie de quoi compléter le message affiché."""
        try:
            chemin.unlink()
            return ""
        except OSError:
            return " Fichier d'origine non supprimé."

    def nommer(self, champs, chemin, propose, pour_pc):
        publique = cle_publique(champs["cle_privee"])
        jumeau = next((a["nom"] for a in self.etat["appareils"]
                       if a["cle_publique"] == publique), None)
        if jumeau:
            return self.alerte("Clé déjà utilisée", f"C'est la même clé que « {jumeau} ». Crée un "
                               "nouvel appareil sur AirVPN, sinon les deux machines se gêneront.")
        nom = Adw.EntryRow(title="Nom", text=propose)
        ici = Adw.SwitchRow(title="C'est la config de ce PC",
                            active=pour_pc or not self.appareil_pc())
        efface = Adw.SwitchRow(title="Supprimer le fichier d'origine",
                               subtitle="Il contient ta clé en clair")
        liste = boite_liste()
        for l in (nom, ici, efface):
            liste.append(l)

        def libre():
            t = nom.get_text().strip()
            return bool(t) and all(a["nom"] != t for a in self.etat["appareils"])

        def ajouter():
            a = {"id": uuid.uuid4().hex, "nom": nom.get_text().strip(), "cle_publique": publique,
                 "port": "", "pays": None}

            def range_(_res, err):
                if err:
                    return self.alerte("Clé non enregistrée", err)
                self.etat["appareils"].append(a)
                if ici.get_active():
                    self.etat["pc"] = a["id"]
                self.sauver()
                reste = self.effacer_fichier(chemin) if efface.get_active() else ""
                self.dessiner_appareils()
                self.dessiner_etat()
                self.dire(f"{a['nom']} est enregistré.{reste}")
            en_fond(lambda: Trousseau.ranger(a["id"], a["nom"], champs), range_)
        d = self.demander("Nouvel appareil", None, "Enregistrer", ajouter, liste, pret=libre())
        nom.connect("changed", lambda *_: d.set_response_enabled("oui", libre()))

    def supprimer(self, a):
        def oui():
            def efface(_res, err):
                if err:
                    return self.alerte("Suppression impossible", err)
                self.etat["appareils"].remove(a)
                if self.etat["pc"] == a["id"]:
                    self.etat["pc"] = None
                self.sauver()
                self.dessiner_appareils()
                self.dessiner_etat()
            en_fond(lambda: Trousseau.effacer(a["id"]), efface)
        self.demander(f"Supprimer {a['nom']} ?",
                      "Sa clé est effacée de ce PC. L'appareil reste sur ton compte AirVPN, et les "
                      "fichiers déjà exportés marchent toujours.", "Supprimer", oui, danger=True)

    def exporter(self, a):
        if not self.pays:
            return self.dire("La liste des serveurs n'est pas encore chargée.")
        codes = sorted(self.pays, key=lambda c: (c not in self.etat["favoris"],
                                                 simple(self.pays[c]["nom"])))
        pays = Adw.ComboRow(title="Pays", model=Gtk.StringList.new(
            [f"{drapeau(c)}  {self.pays[c]['nom']}" for c in codes]))
        propose = a["pays"] or (self.etat["serveur"] or {}).get("code")
        if propose in codes:
            pays.set_selected(codes.index(propose))
        port = Adw.EntryRow(title="Port réservé pour les torrents (facultatif)", text=a["port"],
                            input_purpose=Gtk.InputPurpose.DIGITS)
        propre = re.sub(r"[^\w-]+", "-", a["nom"]).strip("-").lower()[:12] or "appareil"

        def avec(faire, suite):
            """Lit la clé, prépare le texte voulu avec faire(champs, code), puis suite(texte)."""
            t = port.get_text().strip()
            if t and not (t.isascii() and t.isdigit() and 1 <= int(t) <= 65535):
                port.add_css_class("error")
                return self.dire("Le port doit être un nombre entre 1 et 65535.")
            port.remove_css_class("error")
            code = codes[pays.get_selected()]
            a["port"], a["pays"] = t, code
            self.sauver()
            en_fond(lambda: faire(Trousseau.lire(a["id"]), code), lambda texte, err:
                    self.alerte("Export impossible", err) if err else suite(texte))

        def conf(champs, code):
            return faire_conf(champs, code)

        def gluetun(champs, code):
            return faire_gluetun(champs, self.pays[code]["en"], a["port"])

        def enregistrer(texte, nom, message=None):
            choix = Gtk.FileDialog(title="Enregistrer", initial_name=nom)

            def fait(dlg, res):
                try:
                    chemin = Path(dlg.save_finish(res).get_path() or "")
                except GLib.Error:
                    return  # fenêtre fermée
                try:
                    ecrire_prive(chemin, texte)
                except OSError as e:
                    return self.alerte("Enregistrement impossible", str(e))
                (message or (lambda: self.dire(f"Enregistré : {chemin.name}")))()
            choix.save(self, None, fait)

        def partager():
            mdp = mot_de_passe()

            def montrer():
                ligne = Adw.ActionRow(title=mdp, title_selectable=True, css_classes=["monospace"])
                ligne.add_suffix(bouton("edit-copy-symbolic", "Copier le mot de passe",
                                        lambda: self.copier_secret(mdp, "Mot de passe copié.")))
                liste = boite_liste()
                liste.append(ligne)
                d = Adw.AlertDialog(
                    heading="Mot de passe du fichier", extra_child=liste,
                    body="Envoie le fichier d'un côté, et ce mot de passe par un autre moyen "
                         "(appel, autre messagerie). Il ne sera plus affiché.")
                d.add_response("ok", "C'est noté")
                d.present(self)
            avec(lambda champs, code: chiffrer(faire_conf(champs, code), mdp),
                 lambda texte: enregistrer(texte, f"{propre}.tunnel", montrer))

        def qr(texte):
            if not shutil.which("qrencode"):
                return self.alerte("Il manque qrencode", "Installe le paquet qrencode.")
            png = subprocess.run(["qrencode", "-t", "PNG", "-s", "8", "-o", "-"],
                                 input=texte.encode(), capture_output=True, timeout=10).stdout
            image = Gtk.Picture(paintable=Gdk.Texture.new_from_bytes(GLib.Bytes.new(png)),
                                width_request=300, height_request=300)
            d = Adw.AlertDialog(heading=a["nom"], extra_child=image,
                                body="Scanne-le avec Tunnel sur le téléphone. "
                                     "Ce code contient ta clé privée.")
            d.add_response("ok", "Fermer")
            d.present(self)

        reglages = Adw.PreferencesGroup(
            title="Config à exporter", description="Pour l'autre machine. Ne change rien à la "
                                                   "connexion de ce PC.")
        reglages.add(pays)
        reglages.add(port)
        sorties = Adw.PreferencesGroup(
            title="Exporter", description="Ces exports contiennent ta clé privée. "
                                          "Seul le fichier protégé peut être envoyé sans risque.")
        for titre, detail, icone, action in (
                ("QR code", "Pour Tunnel ou WireGuard sur le téléphone", "camera-photo-symbolic",
                 lambda: avec(conf, qr)),
                ("Copier pour Gluetun", "Bloc docker compose à coller sur le NAS",
                 "edit-copy-symbolic", lambda: avec(gluetun, lambda t: self.copier_secret(
                     t, "Bloc copié pour 60 secondes."))),
                ("Enregistrer pour Gluetun", "Le même bloc, en fichier compose.yaml",
                 "document-save-symbolic",
                 lambda: avec(gluetun, lambda t: enregistrer(t, "compose.yaml"))),
                ("Fichier .conf", "Pour WireGuard, sur n'importe quel système",
                 "document-save-symbolic",
                 lambda: avec(conf, lambda t: enregistrer(t, f"{propre}.conf"))),
                ("Fichier protégé", "Chiffré par mot de passe, pour l'envoyer à quelqu'un",
                 "mail-send-symbolic", partager)):
            l = Adw.ActionRow(title=titre, subtitle=detail, activatable=True)
            l.add_prefix(Gtk.Image(icon_name=icone))
            l.connect("activated", lambda *_, f=action: f())
            sorties.add(l)
        page = Adw.PreferencesPage()
        page.add(reglages)
        page.add(sorties)
        vue = Adw.ToolbarView(content=page)
        vue.add_top_bar(Adw.HeaderBar())
        dialogue = Adw.Dialog(title=a["nom"], child=vue, content_width=440, content_height=620)
        if a["id"] != self.etat["pc"]:
            ici = Adw.ActionRow(title="Utiliser cette config sur ce PC", activatable=True)
            ici.add_prefix(Gtk.Image(icon_name="computer-symbolic"))

            def utiliser(*_):
                self.etat["pc"] = a["id"]
                self.sauver()
                self.dessiner_appareils()
                self.dessiner_etat()
                dialogue.close()
            ici.connect("activated", utiliser)
            groupe = Adw.PreferencesGroup()
            groupe.add(ici)
            page.add(groupe)
        dialogue.present(self)

    # ---------------------------------------------------------------- Onglet « Perso »

    def _page_perso(self):
        aide = Gtk.Label(label="Tes propres serveurs WireGuard, comme celui de ta Freebox, pour "
                               "retrouver ton réseau de la maison quand tu es ailleurs. "
                               "Ça marche en même temps qu'AirVPN.",
                         wrap=True, xalign=0, css_classes=["dim-label"])
        self.persos = boite_liste("Aucun serveur perso")
        plus = Gtk.Button(label="Ajouter un serveur", halign=Gtk.Align.CENTER,
                          css_classes=["pill", "suggested-action"])
        plus.connect("clicked", lambda *_: self.choisir_conf(
            "Choisis le fichier WireGuard de ton serveur", lire_conf_perso, self.ajouter_perso))
        ou = Gtk.Label(label="Freebox : Freebox OS, Paramètres, Serveur VPN, WireGuard, puis "
                             "télécharge la config de ton utilisateur.",
                       wrap=True, justify=Gtk.Justification.CENTER, css_classes=["dim-label", "caption"])
        return page_defilante(16, aide, self.persos, plus, ou)

    def dessiner_perso(self):
        self.persos.remove_all()
        actif = (self.reseau.perso() if self.reseau else None) or (None, False)
        for p in self.etat["perso"]:
            connecte = actif[0] == p["nom"]
            ou = "Tout le trafic" if p["tout"] else f"Réseau {', '.join(p['reseaux'])}"
            etat = "" if not connecte else "Ne répond pas. " if self.muet else "Connecté. "
            l = Adw.ActionRow(title=GLib.markup_escape_text(p["nom"]), subtitle=etat + ou)
            l.add_prefix(Gtk.Image(icon_name="user-home-symbolic", css_classes=(
                ["warning"] if self.muet else ["success"]) if connecte else []))
            inter = Gtk.Switch(active=connecte, valign=Gtk.Align.CENTER, sensitive=not self.occupe
                               and self.reseau is not None, tooltip_text=f"Connecter {p['nom']}")
            inter.connect("state-set", lambda _i, voulu, p=p: self.basculer_perso(p, voulu) or True)
            l.add_suffix(bouton("document-edit-symbolic", f"Régler {p['nom']}",
                                lambda p=p: self.regler_perso(p)))
            l.add_suffix(bouton("user-trash-symbolic", f"Supprimer {p['nom']}",
                                lambda p=p: self.supprimer_perso(p)))
            l.add_suffix(inter)
            l.set_activatable_widget(inter)
            self.persos.append(l)

    def _fiche_perso(self, titre, p, dns, suite, fichier=False):
        """Boîte de réglages. suite(nom, réseaux, tout, effacer le fichier ?) à la validation."""
        nom = Adw.EntryRow(title="Nom", text=p["nom"])
        reseaux = Adw.EntryRow(title="Réseau à joindre", text=", ".join(p["reseaux"]))
        tout = Adw.SwitchRow(title="Tout faire passer par ce serveur", active=p["tout"] and dns,
                             subtitle="Remplace AirVPN" if dns
                             else "Impossible : le fichier n'indique pas de DNS", sensitive=dns)
        efface = Adw.SwitchRow(title="Supprimer le fichier d'origine",
                               subtitle="Il contient ta clé en clair")
        liste = boite_liste()
        for l in (nom, reseaux, tout, *([efface] if fichier else [])):
            liste.append(l)

        def pret():
            t = nom.get_text().strip()
            return bool(t) and all(x["nom"] != t or x["id"] == p.get("id")
                                   for x in self.etat["perso"]) \
                and (tout.get_active() or lire_reseaux(reseaux.get_text()) is not None)
        d = self.demander(titre, None, "Enregistrer", lambda: suite(
            nom.get_text().strip(), lire_reseaux(reseaux.get_text()) or [], tout.get_active(),
            efface.get_active()), liste, pret=pret())

        def change(*_):
            reseaux.set_sensitive(not tout.get_active())
            d.set_response_enabled("oui", pret())
        nom.connect("changed", change)
        reseaux.connect("changed", change)
        tout.connect("notify::active", change)
        change()

    def ajouter_perso(self, champs, chemin):
        publique = cle_publique(champs["cle_privee"])
        jumeau = next((p["nom"] for p in self.etat["perso"] if p["cle_publique"] == publique), None)
        if jumeau:
            return self.alerte("Déjà ajouté", f"Cette config est déjà là, sous le nom « {jumeau} ».")
        propose = {"nom": "Freebox" if all(x["nom"] != "Freebox" for x in self.etat["perso"])
                   else "Maison", "reseaux": champs["reseaux"] or ["192.168.1.0/24"], "tout": False}

        def ajouter(nom, reseaux, tout, effacer):
            p = {"id": uuid.uuid4().hex, "nom": nom, "cle_publique": publique,
                 "reseaux": reseaux, "tout": tout, "dns": bool(champs["dns"])}

            def range_(_res, err):
                if err:
                    return self.alerte("Clé non enregistrée", err)
                self.etat["perso"].append(p)
                self.sauver()
                reste = self.effacer_fichier(chemin) if effacer else ""
                self.dessiner_perso()
                self.dire(f"{nom} est enregistré.{reste}")
            en_fond(lambda: Trousseau.ranger(p["id"], nom, champs), range_)
        self._fiche_perso("Nouveau serveur", propose, bool(champs["dns"]), ajouter, fichier=True)

    def regler_perso(self, p):
        if self.perso_actif(p):
            return self.dire(f"Déconnecte {p['nom']} avant de le modifier.")

        def modifier(nom, reseaux, tout, _efface):
            p.update(nom=nom, reseaux=reseaux or p["reseaux"], tout=tout)
            self.sauver()
            self.dessiner_perso()
        self._fiche_perso(f"Régler {p['nom']}", p, p["dns"], modifier)

    def perso_actif(self, p):
        actif = self.reseau.perso() if self.reseau else None
        return actif is not None and actif[0] == p["nom"]

    def supprimer_perso(self, p):
        if self.perso_actif(p):
            return self.dire(f"Déconnecte {p['nom']} avant de le supprimer.")

        def oui():
            def efface(_res, err):
                if err:
                    return self.alerte("Suppression impossible", err)
                self.etat["perso"].remove(p)
                self.sauver()
                self.dessiner_perso()
            en_fond(lambda: Trousseau.effacer(p["id"]), efface)
        self.demander(f"Supprimer {p['nom']} ?", "Sa clé est effacée de ce PC. Le serveur, lui, "
                      "n'est pas modifié.", "Supprimer", oui, danger=True)

    def basculer_perso(self, p, voulu):
        if self.occupe or voulu == self.perso_actif(p):
            return
        if not voulu:
            self.occuper(f"Déconnexion de {p['nom']}…")
            return self.reseau.deconnecter_perso(self.action_finie)
        ici = self.reseau.deja_sur(p["reseaux"])
        if not ici:
            return self.connecter_perso(p)
        self.dessiner_perso()  # l'interrupteur revient en place si on annule
        self.demander("Tu es peut-être déjà chez toi", f"Ce PC est déjà sur le réseau {ici}. "
                      f"Si c'est ta maison, tu n'as pas besoin de {p['nom']}, et te connecter peut "
                      "couper l'accès à tes appareils.", "Connecter quand même",
                      lambda: self.connecter_perso(p))

    def connecter_perso(self, p):
        self.occuper(f"Connexion à {p['nom']}…")
        self.muet = False

        def cle_lue(champs, err):
            if err:
                return self.action_finie(err)
            try:
                self.reseau.connecter_perso(champs, p["nom"], p["reseaux"], p["tout"],
                                            self.etat["coupe_circuit"], ouvert)
            except Erreur as e:
                self.action_finie(str(e))

        def ouvert(erreur):
            self.action_finie(erreur)
            if not erreur:
                en_fond(Reseau.perso_repond, repond)

        def repond(oui, _err):
            if self.perso_actif(p) and not oui:
                self.muet = True
                self.dire(f"{p['nom']} ne répond pas. Vérifie qu'il est allumé et accessible.")
            self.dessiner_perso()
        en_fond(lambda: Trousseau.lire(p["id"]), cle_lue)


class Appli(Adw.Application):
    def __init__(self, mode=None):
        """mode : None (une fenêtre), « allumage » (début de session) ou « veille » (minuteur)."""
        super().__init__(application_id=APP_ID)
        self.fenetre, self.mode = None, mode

    def do_activate(self):
        if self.fenetre is None:
            self.fenetre = Fenetre(self, self.mode)
            GLib.timeout_add(1500, lambda: lanceur.demarrage_ok() and False)
            if self.mode == "allumage":
                return self.fenetre.allumage()
            if self.mode == "veille":
                return self.fenetre.veiller(self.fenetre._se_retirer)
        elif self.fenetre.discret:  # ouverte par l'utilisateur pendant un travail de fond
            self.fenetre.actualiser()
        self.fenetre.montrer()


def lancer():
    GLib.set_prgname(APP_ID)
    GLib.set_application_name("Tunnel")
    if "--dehors" in sys.argv[1:]:
        return dehors()
    mode = next((m for m in ("allumage", "veille") if f"--{m}" in sys.argv[1:]), None)
    appli = Appli(mode)
    if mode == "veille":
        lanceur.demarrage_ok()  # un arrêt du PC pendant la vérification n'est pas un plantage
        try:
            if not Gtk.init_check() or not appli.register(None) or appli.get_is_remote():
                return 0  # pas d'écran, ou fenêtre déjà ouverte : elle surveille elle-même
        except GLib.Error:
            return 0
    resultat = appli.run(None)
    if appli.fenetre and appli.fenetre.relancer:
        return lanceur.RELANCER
    return resultat
