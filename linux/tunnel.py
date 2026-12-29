"""Tunnel : une interface simple pour AirVPN en WireGuard (GTK 4, libadwaita).

Ouvert par lanceur.py, qui a vérifié la signature de ce fichier.

Où sont les secrets :
- les clés WireGuard sont dans le trousseau chiffré du système (GNOME Keyring, KWallet) ;
- pendant la connexion, NetworkManager les garde en mémoire vive, jamais sur le disque.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unicodedata
import urllib.request
import uuid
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


def lire_conf(texte):
    """Lit un .conf et ne garde que les champs connus, tous validés.

    Les commandes PostUp, PreDown, etc. qu'un fichier piégé pourrait contenir sont ignorées.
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

    try:
        adresses = [ipaddress.ip_interface(a) for a in liste("interface.address")]
        dns = [ipaddress.ip_address(d) for d in liste("interface.dns")]
        mtu = int(brut.get("interface.mtu", 1320))
    except ValueError:
        raise refus from None
    privee, serveur = brut.get("interface.privatekey", ""), brut.get("peer.publickey", "")
    partagee = brut.get("peer.presharedkey", "")
    if not (_CLE.fullmatch(privee) and _CLE.fullmatch(serveur) and 1280 <= mtu <= 1500
            and (not partagee or _CLE.fullmatch(partagee))
            and any(a.version == 4 for a in adresses)):
        raise refus
    if serveur != CLE_AIRVPN and ".airdns.org:" not in brut.get("peer.endpoint", "").lower():
        raise Erreur("Ce fichier ne vient pas d'AirVPN.")
    return {"cle_privee": privee, "cle_partagee": partagee, "cle_serveur": serveur,
            "adresses": [str(a) for a in adresses],
            "dns": [str(d) for d in dns] or ["10.128.0.1"], "mtu": mtu}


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
            "coupe_circuit": False}
    chemin = CONFIG / "tunnel.json"
    try:
        etat.update(json.loads(chemin.read_text(encoding="utf-8")))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError):
        try:
            chemin.replace(chemin.with_suffix(".abime"))  # mis de côté, pas écrasé
        except OSError:
            pass
    return etat


def sauver_etat(etat):
    CONFIG.mkdir(parents=True, exist_ok=True, mode=0o700)
    ecrire_prive(CONFIG / "tunnel.json", json.dumps(etat, ensure_ascii=False, indent=1))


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

def api(service, delai=10):
    req = urllib.request.Request(f"{API}{service}/?format=json", headers={"User-Agent": "Tunnel"})
    with urllib.request.urlopen(req, timeout=delai) as r:
        return json.loads(r.read(8 * 1024 * 1024))


def trier_serveurs(brut):
    """Regroupe les serveurs en bon état par pays, le moins chargé en premier."""
    pays = {}
    for s in brut["servers"]:
        try:
            code, ip = s["country_code"].lower(), str(ipaddress.IPv4Address(s["ip_v4_in3"]))
            if s["health"] != "ok" or not re.fullmatch(r"[a-z]{2}", code):
                continue
            serveur = {"nom": str(s["public_name"]), "ville": str(s["location"]), "ip": ip,
                       "charge": int(s["currentload"]), "code": code}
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


# ================================================================ NetworkManager

class Reseau:
    """Pilote le tunnel. Les profils restent en mémoire et disparaissent à la déconnexion.

    Une « garde » (interface factice qui avale le trafic) prend le relais dès que le tunnel
    n'est plus là : le temps de changer de pays, ou en permanence avec le coupe-circuit.
    Seul le réseau local reste joignable.
    """
    TUNNEL, INTERFACE = "Tunnel (AirVPN)", "tunnel-airvpn"
    GARDE, INTERFACE_GARDE = "Tunnel (coupe-circuit)", "tunnel-garde"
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

    def bloque(self):
        """La garde est là, mais pas le tunnel : Internet est coupé."""
        return self._active(self.GARDE) is not None and not self.connecte()

    def autres(self):
        """Les autres VPN actifs, qui peuvent se disputer les routes avec nous."""
        return [ac.get_id() for ac in self.client.get_active_connections()
                if ac.get_connection_type() in ("wireguard", "vpn") and ac.get_id() != self.TUNNEL]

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
            reglage.props.method, reglage.props.dns_priority = "manual", priorite
            for a in map(ipaddress.ip_interface, adresses):
                if a.version == famille:
                    reglage.add_address(NM.IPAddress.new(
                        socket.AF_INET if famille == 4 else socket.AF_INET6,
                        str(a.ip), a.network.prefixlen))
            for d in map(ipaddress.ip_address, dns):
                if d.version == famille:
                    reglage.add_dns(str(d))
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

    def profil_tunnel(self, champs, serveur):
        pair = NM.WireGuardPeer.new()
        ok = pair.set_public_key(champs["cle_serveur"], False)
        if champs["cle_partagee"]:
            ok &= pair.set_preshared_key(champs["cle_partagee"], False)
            pair.set_preshared_key_flags(NM.SettingSecretFlags.NONE)
        ok &= pair.set_endpoint(f"{serveur['ip']}:{PORT}", False)
        ok &= pair.append_allowed_ip("0.0.0.0/0", False) and pair.append_allowed_ip("::/0", False)
        pair.set_persistent_keepalive(15)
        if not ok:
            raise Erreur("La config de cet appareil est abîmée.")
        wg = NM.SettingWireGuard.new()
        wg.props.private_key, wg.props.mtu = champs["cle_privee"], champs["mtu"]
        wg.props.fwmark = self.MARQUE
        wg.append_peer(pair)
        adresses = list(champs["adresses"])
        if not any(":" in a for a in adresses):
            # Config sans IPv6 : on l'attire quand même dans le tunnel, où il est bloqué,
            # au lieu de le laisser sortir hors du VPN.
            adresses.append("fd00:7475:6e6e:656c::2/128")
        return self._assembler(self._base(self.TUNNEL, "wireguard", self.INTERFACE), wg,
                               *(r for _, r in self._reglages_ip(adresses, champs["dns"], -200)))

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

    def connecter(self, champs, serveur, coupe_circuit, fini):
        tunnel, garde = self.profil_tunnel(champs, serveur), self.profil_garde(champs)

        def ouvert(erreur):
            if erreur or coupe_circuit:
                return fini(erreur)  # après un échec, la garde reste : rien ne sort
            self.fermer(self.GARDE, fini)

        def place_libre(erreur):
            fini(erreur) if erreur else self._ouvrir(tunnel, ouvert)

        def garde_prete(erreur):
            fini(erreur) if erreur else self.fermer(self.TUNNEL, place_libre)

        if self._active(self.GARDE):
            garde_prete(None)
        elif self._active(self.TUNNEL) or coupe_circuit:
            self._ouvrir(garde, garde_prete)
        else:
            place_libre(None)

    def deconnecter(self, fini):
        self.fermer(self.TUNNEL, lambda erreur: fini(erreur) if erreur
                    else self.fermer(self.GARDE, fini))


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
    def __init__(self, app):
        super().__init__(application=app, title="Tunnel", default_width=470, default_height=740,
                         width_request=360, height_request=480)
        self.etat = charger_etat()
        self.pays = {}
        self.ip = None          # réponse d'AirVPN à « d'où je viens ? »
        self.ip_a = 0           # heure de cette réponse
        self.occupe = None      # texte de l'action en cours
        self.relancer = False
        self.reseau = None

        self.pile = Adw.ViewStack()
        self.pile.add_titled_with_icon(self._page_pc(), "pc", "Ce PC", "computer-symbolic")
        self.pile.add_titled_with_icon(self._page_appareils(), "appareils", "Appareils",
                                       "drive-multidisk-symbolic")
        tete = Adw.HeaderBar(title_widget=Adw.ViewSwitcher(
            stack=self.pile, policy=Adw.ViewSwitcherPolicy.WIDE))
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
        self.set_content(vue)

        try:
            self.reseau = Reseau(self.reseau_change)
        except Erreur as e:
            GLib.idle_add(lambda m=str(e): self.alerte("Réseau indisponible", m))
        self.dessiner_appareils()
        self.reseau_change()
        self.actualiser()
        if self.etat["maj_auto"]:
            self.chercher_maj()
        self.connect("notify::is-active", lambda *_: self._revient())

    # ---------------------------------------------------------------- Outils

    def _menu(self):
        menu = Gio.Menu()
        menu.append("Actualiser les serveurs", "win.actualiser")
        menu.append("Couper Internet si le VPN s'arrête", "win.coupe-circuit")
        maj = Gio.Menu()
        maj.append("Chercher une mise à jour", "win.maj")
        maj.append("Mises à jour automatiques", "win.maj-auto")
        menu.append_section(None, maj)
        fin = Gio.Menu()
        fin.append("À propos de Tunnel", "win.a-propos")
        menu.append_section(None, fin)
        for nom, action in (("actualiser", self.actualiser), ("a-propos", self.a_propos),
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
        return Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu, primary=True,
                              tooltip_text="Menu")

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
        def fini(res, err):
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
            comments="Pas de compte, pas de pistage. L'app contacte airvpn.org (serveurs et "
                     "vérification) et github.com (mises à jour), rien d'autre.\n\n"
                     "Projet indépendant, sans lien avec AirVPN.").present(self)

    # ---------------------------------------------------------------- Onglet « Ce PC »

    def _page_pc(self):
        centre = {"justify": Gtk.Justification.CENTER, "wrap": True}
        self.icone = Gtk.Image(pixel_size=64)
        self.titre = Gtk.Label(css_classes=["title-1"], **centre)
        self.detail = Gtk.Label(css_classes=["dim-label"], **centre)
        self.gros = Gtk.Button(halign=Gtk.Align.CENTER, css_classes=["pill"], margin_top=8)
        self.gros.connect("clicked", lambda *_: self.basculer())
        haut = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin_bottom=8)
        for w in (self.icone, self.titre, self.detail, self.gros):
            haut.append(w)
        self.cherche = Gtk.SearchEntry(placeholder_text="Chercher un pays ou une ville")
        self.cherche.connect("search-changed", lambda *_: self.liste.invalidate_filter())
        self.liste = boite_liste("Aucun pays à afficher")
        self.liste.set_filter_func(
            lambda l: simple(self.cherche.get_text().strip()) in getattr(l, "mots", ""))
        return page_defilante(12, haut, self.cherche, self.liste)

    def moins_charge(self):
        europe = [p for p in self.pays.values() if p["europe"]]
        return min(europe, key=lambda p: p["serveurs"][0]["charge"], default=None)

    def dessiner_pays(self):
        self.liste.remove_all()
        favoris = self.etat["favoris"]

        def ligne(icone, titre, detail, mots, serveur):
            l = Adw.ActionRow(title=GLib.markup_escape_text(titre), activatable=True,
                              subtitle=GLib.markup_escape_text(detail))
            l.add_prefix(Gtk.Label(label=icone, css_classes=["title-2"]))
            l.mots = simple(mots)
            l.connect("activated", lambda *_: self.aller(serveur))
            self.liste.append(l)
            return l

        p = self.moins_charge()
        if p:
            s = p["serveurs"][0]
            ligne("⚡", "Le moins chargé en Europe", f"{p['nom']}, {s['charge']} % de charge",
                  "le moins charge en europe rapide", s)
        ici = (self.etat["serveur"] or {}).get("code") if self.connecte() else None
        for p in sorted(self.pays.values(), key=lambda p: (p["code"] not in favoris,
                                                           simple(p["nom"]))):
            s, n, code = p["serveurs"][0], len(p["serveurs"]), p["code"]
            l = ligne(drapeau(code), p["nom"],
                      f"{n} serveur{'s' * (n > 1)}, {s['charge']} % de charge",
                      " ".join([p["nom"], p["en"], *(x["ville"] for x in p["serveurs"])]), s)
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

    def dessiner_etat(self):
        s, style = self.etat["serveur"], ""
        pays = PAYS.get(s["code"], s["ville"]) if s else ""
        self.gros.set_sensitive(not self.occupe and self.reseau is not None)
        self.liste.set_sensitive(not self.occupe)
        if self.occupe:
            icone, titre, couleur = "network-vpn-acquiring-symbolic", "Un instant…", "dim-label"
            detail, texte = self.occupe, "Patiente"
        elif self.connecte():
            lieu = f"{pays}, {s['ville']} ({s['nom']})" if s else "AirVPN"
            if self.ip and self.ip.get("airvpn") is True:
                icone, titre, couleur = "network-vpn-symbolic", "Protégé", "success"
                detail = f"{lieu}\nIP visible : {self.ip.get('ip', '?')}"
            elif self.ip_a:
                icone, titre, couleur = "dialog-warning-symbolic", "Tunnel sans réponse", "warning"
                detail = f"{lieu}\nRien ne fuit, mais rien ne passe. Choisis un autre pays."
            else:
                icone, titre, couleur = "network-vpn-symbolic", "Connecté", "dim-label"
                detail = f"{lieu}\nVérification en cours…"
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

    def basculer(self):
        if self.connecte() or self.reseau.bloque():
            self.occuper("Déconnexion…")
            self.reseau.deconnecter(self.action_finie)
        elif not self.appareil_pc():
            self.ajouter("PCP", pour_pc=True)
        else:
            s, moins = self.etat["serveur"], self.moins_charge()
            if s and s["code"] in self.pays:
                s = self.pays[s["code"]]["serveurs"][0]
            elif not s and moins:
                s = moins["serveurs"][0]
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

    def occuper(self, texte):
        self.occupe, self.ip, self.ip_a = texte, None, 0
        self.dessiner_etat()

    def action_finie(self, erreur):
        self.occupe = None
        if erreur:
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

    def actualiser(self):
        def fini(res, _err):
            pays, frais = res or ({}, False)
            if pays:
                self.pays = pays
                self.dessiner_pays()
            if not frais:
                self.dire("airvpn.org ne répond pas : liste des serveurs pas à jour.")
        en_fond(liste_pays, fini)

    # ---------------------------------------------------------------- Onglet « Appareils »

    def _page_appareils(self):
        aide = Gtk.Label(label="Une config par machine : crée un appareil par machine sur AirVPN, "
                               "génère son .conf (Linux, WireGuard), puis ajoute-le ici.",
                         wrap=True, xalign=0, css_classes=["dim-label"])
        self.appareils = boite_liste("Aucune config enregistrée")
        plus = Gtk.Button(label="Ajouter un appareil", halign=Gtk.Align.CENTER,
                          css_classes=["pill", "suggested-action"])
        plus.connect("clicked", lambda *_: self.ajouter("NAS" if self.appareil_pc() else "PCP"))
        site = Gtk.LinkButton(uri="https://airvpn.org/generator/", halign=Gtk.Align.CENTER,
                              label="Créer une config sur AirVPN")
        return page_defilante(16, aide, self.appareils, plus, site)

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

    def ajouter(self, propose, pour_pc=False):
        filtres = Gio.ListStore.new(Gtk.FileFilter)
        filtre = Gtk.FileFilter(name="Configs WireGuard (.conf, .tunnel)")
        for motif in ("*.conf", "*.tunnel"):
            filtre.add_pattern(motif)
        filtres.append(filtre)
        choix = Gtk.FileDialog(title="Choisis le fichier d'AirVPN", filters=filtres)
        dl = GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOWNLOAD)
        if dl:
            choix.set_initial_folder(Gio.File.new_for_path(dl))

        def choisi(d, res):
            try:
                chemin = Path(d.open_finish(res).get_path() or "")
            except GLib.Error:
                return  # fenêtre fermée
            self.importer(chemin, propose, pour_pc)
        choix.open(self, None, choisi)

    def importer(self, chemin, propose, pour_pc):
        try:
            if chemin.stat().st_size > 100_000:
                raise Erreur("Ce fichier est trop gros pour être une config.")
            texte = chemin.read_text(encoding="utf-8")
            if chemin.suffix != ".tunnel":
                return self.nommer(lire_conf(texte), chemin, propose, pour_pc)
        except UnicodeDecodeError:
            return self.alerte("Fichier refusé", "Ce fichier n'est pas une config WireGuard.")
        except (Erreur, OSError) as e:
            return self.alerte("Fichier refusé", str(e))

        champ = Adw.PasswordEntryRow(title="Mot de passe")
        liste = boite_liste()
        liste.append(champ)

        def ouvrir():
            mdp = champ.get_text()
            en_fond(lambda: lire_conf(dechiffrer(texte, mdp)), lambda champs, err:
                    self.alerte("Fichier refusé", err) if err
                    else self.nommer(champs, chemin, propose, pour_pc))
        d = self.demander("Fichier protégé", "Entre le mot de passe donné par l'expéditeur.",
                          "Ouvrir", ouvrir, liste, pret=False)
        champ.connect("changed", lambda *_: d.set_response_enabled("oui", bool(champ.get_text())))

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
                message = f"{a['nom']} est enregistré."
                if efface.get_active():
                    try:
                        chemin.unlink()
                    except OSError:
                        message += " Fichier d'origine non supprimé."
                self.dessiner_appareils()
                self.dessiner_etat()
                self.dire(message)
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
        if a["pays"] in codes:
            pays.set_selected(codes.index(a["pays"]))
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

        reglages = Adw.PreferencesGroup()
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


class Appli(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID)
        self.fenetre = None

    def do_activate(self):
        if not self.fenetre:
            self.fenetre = Fenetre(self)
            GLib.timeout_add(1500, lambda: lanceur.demarrage_ok() and False)
        self.fenetre.present()


def lancer():
    GLib.set_prgname(APP_ID)
    GLib.set_application_name("Tunnel")
    appli = Appli()
    resultat = appli.run(None)
    if appli.fenetre and appli.fenetre.relancer:
        return lanceur.RELANCER
    return resultat
