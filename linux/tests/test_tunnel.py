"""Tests sans réseau : python3 -m unittest discover linux/tests"""
import base64
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

LINUX = Path(__file__).resolve().parents[1]
os.environ["XDG_DATA_HOME"] = tempfile.mkdtemp()
sys.path.insert(0, str(LINUX))
import lanceur  # noqa: E402
import tunnel  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

REEL = subprocess.run  # certains tests le remplacent
VERIFIER = shutil.which("systemd-analyze")

PRIVEE = base64.b64encode(bytes([8] * 31 + [72])).decode()
CONF = f"""[Interface]
Address = 10.150.1.2/32,fd7d:76ee:e68f:a993::2/128
PrivateKey = {PRIVEE}
MTU = 1320
DNS = 10.128.0.1, fd7d:76ee:e68f:a993::1
PostUp = rm -rf /

[Peer]
PublicKey = {tunnel.CLE_AIRVPN}
PresharedKey = {PRIVEE}
Endpoint = nl3.vpn.airdns.org:1637
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 15
"""


# Le format exact d'une Freebox
FREEBOX = f"""[Interface]
PrivateKey = {PRIVEE}
Address = 192.168.27.65/32
DNS = 212.27.38.253
MTU = 1360

[Peer]
PublicKey = {PRIVEE}
Endpoint = 203.0.113.9:33125
AllowedIPs = 0.0.0.0/0, 192.168.27.64/27, 192.168.1.0/24
PersistentKeepalive = 0
"""


class Perso(unittest.TestCase):
    def test_freebox(self):
        c = tunnel.lire_conf_perso(FREEBOX)
        self.assertEqual(c["reseaux"], ["192.168.27.64/27", "192.168.1.0/24"])
        self.assertEqual((c["point"], c["mtu"], c["dns"]),
                         ("203.0.113.9:33125", 1360, ["212.27.38.253"]))
        self.assertEqual(tunnel.lire_conf_perso(FREEBOX.replace("203.0.113.9", "maison.exemple.fr"))
                         ["point"], "maison.exemple.fr:33125")

    def test_refus(self):
        for avant, apres in (("203.0.113.9:33125", "203.0.113.9"), (":33125", ":99999"),
                             ("203.0.113.9", "a b"), ("203.0.113.9", "$(reboot)"),
                             ("192.168.1.0/24", "maison"), ("MTU = 1360", "MTU = 1")):
            with self.assertRaises(tunnel.Erreur, msg=apres):
                tunnel.lire_conf_perso(FREEBOX.replace(avant, apres))
        with self.assertRaisesRegex(tunnel.Erreur, "onglet Perso"):
            tunnel.lire_conf(FREEBOX)

    def test_reseaux_saisis(self):
        self.assertEqual(tunnel.lire_reseaux("192.168.1.42/24, 10.0.0.0/8"),
                         ["192.168.1.0/24", "10.0.0.0/8"])
        for faux in ("", " , ", "maison", "0.0.0.0/0", "192.168.1.0/24, ::/0", "192.168.1.0/40"):
            self.assertIsNone(tunnel.lire_reseaux(faux), faux)

    def test_profils(self):
        """NetworkManager accepte les deux formes de profil, avec les bonnes routes."""
        reseau = object.__new__(tunnel.Reseau)
        c = tunnel.lire_conf_perso(FREEBOX)
        acces = reseau.profil_perso(c, "Freebox", c["reseaux"], False)
        self.assertEqual(acces.get_id(), "Tunnel, accès à Freebox")
        pair = acces.get_setting_by_name("wireguard").get_peer(0)
        self.assertEqual([pair.get_allowed_ip(i) for i in range(pair.get_allowed_ips_len())],
                         c["reseaux"])
        self.assertEqual(acces.get_setting_ip4_config().get_num_dns(), 0)
        self.assertEqual(acces.get_setting_ip6_config().get_method(), "disabled")
        tout = reseau.profil_perso(c, "Freebox", c["reseaux"], True)
        self.assertEqual(tout.get_setting_by_name("wireguard").get_peer(0).get_allowed_ips_len(), 2)
        self.assertEqual(tout.get_setting_ip4_config().get_dns(0), "212.27.38.253")


class Classement(unittest.TestCase):
    """Chiffres réels d'AirVPN, relevés le 29 décembre 2026 vers 23 h."""
    BRUXELLES = {"nom": "Mebsuta", "ville": "Brussels", "code": "be", "charge": 96, "libre": 31}
    LONDRES = {"nom": "Baiduri", "ville": "London", "code": "gb", "charge": 36, "libre": 6391}
    RIGA = {"nom": "Hunor", "ville": "Riga", "code": "lv", "charge": 14, "libre": 8555}
    PINGS = {"be/Brussels": 14, "gb/London": 19, "lv/Riga": 47}

    def test_proche_mais_sature_perd(self):
        ordre = sorted((self.BRUXELLES, self.RIGA, self.LONDRES),
                       key=lambda s: tunnel.cle_tri(s, "conseil", self.PINGS))
        self.assertEqual([s["nom"] for s in ordre], ["Baiduri", "Hunor", "Mebsuta"])
        self.assertEqual(tunnel.qualite(self.LONDRES, 19)[0], "Excellent")
        self.assertEqual(tunnel.qualite(self.BRUXELLES, 14)[0], "Saturé")
        self.assertEqual(tunnel.qualite({**self.LONDRES, "code": "jp"}, 235)[0], "Loin")
        # Distance inconnue : pas de verdict, sauf si le serveur est de toute façon saturé
        self.assertIsNone(tunnel.qualite(self.LONDRES, None))
        self.assertEqual(tunnel.qualite(self.BRUXELLES, None)[0], "Saturé")

    def test_autres_tris(self):
        tous = (self.BRUXELLES, self.LONDRES, self.RIGA)
        for tri, premier in (("debit", "Hunor"), ("charge", "Hunor"), ("ping", "Mebsuta")):
            self.assertEqual(min(tous, key=lambda s: tunnel.cle_tri(s, tri, self.PINGS))["nom"],
                             premier, tri)
        # Sans mesure, un pays passe après ceux qui ont répondu
        self.assertGreater(tunnel.cle_tri(self.RIGA, "ping", {}),
                           tunnel.cle_tri(self.BRUXELLES, "ping", self.PINGS))

    def test_serveur_en_panne_evite(self):
        pays = {"serveurs": [self.LONDRES, {**self.LONDRES, "nom": "Autre", "libre": 300}]}
        self.assertEqual(tunnel.meilleur_serveur(pays, "conseil", {})["nom"], "Baiduri")
        self.assertEqual(tunnel.meilleur_serveur(pays, "conseil", {}, {"Baiduri"})["nom"], "Autre")
        self.assertEqual(tunnel.meilleur_serveur({"serveurs": [self.RIGA]}, "conseil", {},
                                                 {"Hunor"})["nom"], "Hunor")

    def test_changer_si_sature(self):
        autre_belge = {**self.BRUXELLES, "nom": "Diadema", "libre": 25}
        pays = {"be": {"europe": True, "serveurs": [self.BRUXELLES, autre_belge]},
                "gb": {"europe": True, "serveurs": [self.LONDRES]},
                "lv": {"europe": True, "serveurs": [self.RIGA]},
                "jp": {"europe": False, "serveurs": [{**self.LONDRES, "nom": "Artena", "code": "jp",
                                                      "ville": "Tokyo", "libre": 9000}]}}

        def vers(actuel, voulu=None, pings=self.PINGS, evites=()):
            s = tunnel.remplacant(pays, actuel, voulu, pings, evites)
            return s and s["nom"]
        self.assertIsNone(vers(self.LONDRES), "tout va bien : on reste")
        self.assertEqual(vers(self.BRUXELLES), "Baiduri", "saturé : le meilleur de tous")
        self.assertEqual(vers(self.BRUXELLES, evites={"Baiduri"}), "Hunor")
        self.assertIsNone(vers(self.BRUXELLES, "be"), "Belgique choisie, pas mieux sur place : on reste")
        autre_belge["libre"] = 700
        self.assertEqual(vers(self.BRUXELLES, "be"), "Diadema", "on reste dans le pays choisi")
        self.assertEqual(vers(self.LONDRES, "gb", evites={"Baiduri"}), "Diadema",
                         "en panne, et seul dans son pays : ailleurs plutôt que rien")
        self.assertEqual(vers({**self.LONDRES, "nom": "Disparu"}, "lv"), "Hunor", "retiré par AirVPN")
        # Sans ping, impossible de savoir ce qui est loin : on reste en Europe
        self.assertEqual(vers(self.BRUXELLES, pings={}, evites={"Baiduri", "Hunor"}), "Diadema")
        self.assertIsNone(tunnel.remplacant({}, self.LONDRES, None, {}))

    def test_pings(self):
        sortie = "3 packets\nrtt min/avg/max/mdev = 13.612/14.900/16.100/0.700 ms\n"
        with mock.patch.object(tunnel.subprocess, "run", lambda c, **_: mock.Mock(
                stdout=sortie if c[-1] == "192.0.2.1" else "100% packet loss")):
            self.assertEqual(tunnel.mesurer_pings({"a": "192.0.2.1", "b": "192.0.2.2"}, "wlan0"),
                             {"a": 14})
        with tempfile.TemporaryDirectory() as d, mock.patch.object(tunnel, "CACHE", Path(d) / "c"):
            self.assertEqual(tunnel.pings_connus(), ({}, 0))
            tunnel.retenir_pings({"a": 14})
            pings, heure = tunnel.pings_connus()
            self.assertEqual(pings, {"a": 14})
            self.assertLess(time.time() - heure, 5)

    def test_sortie(self):
        """Le ping part par la vraie connexion, jamais par un tunnel."""
        def carte(nom, genre, *routes):
            return mock.Mock(**{
                "get_iface.return_value": nom, "get_device_type.return_value": genre,
                "get_ip4_config.return_value": mock.Mock(**{"get_routes.return_value": [
                    mock.Mock(**{"get_prefix.return_value": p, "get_metric.return_value": m})
                    for p, m in routes]}) if routes else None})
        g = tunnel.NM.DeviceType
        cartes = [carte("lo", g.LOOPBACK), carte("wlp2s0", g.WIFI, (24, 600), (0, 600)),
                  carte("tunnel-airvpn", g.WIREGUARD, (0, 50)), carte("tun0", g.TUN, (0, 50)),
                  carte("virbr0", g.BRIDGE, (24, 0))]
        reseau = object.__new__(tunnel.Reseau)
        reseau.client = mock.Mock(**{"get_devices.side_effect": lambda: cartes})
        self.assertEqual(reseau.sortie(), "wlp2s0")
        cartes.append(carte("enp3s0", g.ETHERNET, (0, 100)))  # le câble passe avant le Wi-Fi
        self.assertEqual(reseau.sortie(), "enp3s0")
        cartes[:] = cartes[2:5]
        self.assertIsNone(reseau.sortie())


class Configs(unittest.TestCase):
    def test_lecture_et_export(self):
        c = tunnel.lire_conf(CONF)
        self.assertEqual(c["adresses"], ["10.150.1.2/32", "fd7d:76ee:e68f:a993::2/128"])
        sortie = tunnel.faire_conf(c, "ch")
        self.assertIn("Endpoint = ch3.vpn.airdns.org:1637", sortie)
        self.assertNotIn("PostUp", sortie)
        self.assertEqual(tunnel.lire_conf(sortie), c)

    def test_cle_publique(self):
        attendu = subprocess.run(["wg", "pubkey"], input=PRIVEE, capture_output=True, text=True)
        self.assertEqual(tunnel.cle_publique(PRIVEE), attendu.stdout.strip())

    def test_refus(self):
        for mauvais in ("", "bonjour", CONF.replace(PRIVEE, "abc"), CONF.replace("10.150.1.2", "x"),
                        CONF.replace("MTU = 1320", "MTU = 9000"), CONF + "[Peer]\nPublicKey = x\n",
                        CONF.replace("10.150.1.2/32,", ""), "x" * 30_000,
                        CONF.replace(tunnel.CLE_AIRVPN, PRIVEE).replace("airdns.org", "exemple.fr")):
            with self.assertRaises(tunnel.Erreur):
                tunnel.lire_conf(mauvais)

    def test_gluetun(self):
        texte = tunnel.faire_gluetun(tunnel.lire_conf(CONF), "Netherlands", "12345")
        self.assertIn('WIREGUARD_ADDRESSES: "10.150.1.2/32"', texte)
        self.assertIn('FIREWALL_VPN_INPUT_PORTS: "12345"', texte)
        self.assertNotIn("FIREWALL", tunnel.faire_gluetun(tunnel.lire_conf(CONF), "Netherlands", ""))

    def test_partage_chiffre(self):
        mdp = tunnel.mot_de_passe()
        blob = tunnel.chiffrer(CONF, mdp)
        self.assertNotIn(PRIVEE, blob)
        self.assertEqual(tunnel.dechiffrer(blob, f" {mdp.upper()} "), CONF)
        with self.assertRaisesRegex(tunnel.Erreur, "incorrect"):
            tunnel.dechiffrer(blob, "faux")
        abime = json.loads(blob)
        abime["tours"] = 1
        with self.assertRaisesRegex(tunnel.Erreur, "abîmé"):
            tunnel.dechiffrer(json.dumps(abime), mdp)

    def test_serveurs(self):
        def s(nom, code, charge, sante="ok", ip="192.0.2.1"):
            return {"public_name": nom, "country_code": code, "country_name": code, "health": sante,
                    "location": "Ville", "currentload": charge, "ip_v4_in3": ip, "continent": "Europe",
                    "bw": 500, "bw_max": 2000}
        pays = tunnel.trier_serveurs({"servers": [
            s("A", "ch", 90), s("B", "ch", 10), s("C", "nl", 1, "error"), s("D", "nl", 5),
            s("E", "../", 1), s("F", "de", 1, ip="pas une ip"), {}]})
        self.assertEqual(sorted(pays), ["ch", "nl"])
        self.assertEqual([x["nom"] for x in pays["ch"]["serveurs"]], ["B", "A"])
        self.assertEqual(pays["nl"]["serveurs"][0]["nom"], "D")
        self.assertEqual(pays["nl"]["serveurs"][0]["libre"], 750)  # envoi + réception, donc la moitié
        self.assertEqual((tunnel.ecrire_debit(750), tunnel.ecrire_debit(6391)),
                         ("750 Mbit/s", "6,4 Gbit/s"))

    def test_veille(self):
        appels = []

        def systemctl(commande, **_):
            appels.append(" ".join(commande[2:]))
            return mock.Mock(returncode=self.code, stderr="Failed to connect to bus")
        self.code = 0
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(tunnel, "MINUTEUR", Path(d) / "systemd/user/tunnel-veille.timer"), \
                mock.patch.object(tunnel.subprocess, "run", systemctl), \
                mock.patch.object(tunnel.shutil, "which", lambda _: "/usr/bin/tunnel-vpn"):
            tunnel.regler_veille(False)  # déjà désactivé : pas d'erreur
            tunnel.regler_veille(True)
            service = tunnel.MINUTEUR.with_suffix(".service")
            self.assertIn("ExecStart=/usr/bin/tunnel-vpn --veille\n", service.read_text())
            self.assertIn("OnUnitInactiveSec=15min\n", tunnel.MINUTEUR.read_text())
            if VERIFIER:
                r = REEL([VERIFIER, "verify", "--user", "--man=no", tunnel.MINUTEUR, service],
                         capture_output=True, text=True, env={**os.environ, "XDG_RUNTIME_DIR": d})
                self.assertNotRegex(r.stderr, "Failed to initialize|Unknown|Failed to parse")
            tunnel.regler_veille(False)
            self.assertEqual(list(tunnel.MINUTEUR.parent.iterdir()), [])
            self.assertEqual(appels, ["daemon-reload", "daemon-reload",
                                      "enable --now tunnel-veille.timer",
                                      "disable --now tunnel-veille.timer", "daemon-reload"])
            self.code = 1  # systemd absent : rien ne traîne
            with self.assertRaisesRegex(tunnel.Erreur, "systemd"):
                tunnel.regler_veille(True)
            self.assertEqual(list(tunnel.MINUTEUR.parent.iterdir()), [])

    def test_compte(self):
        infos = {"result": "ok", "user": {"expiration_days": "1089"}, "sessions": [{
            "device_name": "nas", "server_name": "Kaveh", "server_location": "Zurich",
            "server_country_code": "CH", "vpn_ip": "10.1.2.3", "connected_since_unix": 1000,
            "speed_read": 1_000_000, "speed_write": "125000"}]}
        appareils = {"devices": [
            {"name": "nas", "vpn_last_to_date": "1970-01-01 00:00:05"}, {"name": "neuf"},
            {"name": "pcp", "vpn_last_to_date": "1970-01-01 01:00:00"},
            {"name": "pixel", "vpn_last_to_unix": 8000, "vpn_last_to_date": "n'importe quoi"}]}
        c = tunnel.resumer_compte(infos, appareils, 10_000)
        self.assertEqual(c["jours"], 1089)
        self.assertEqual([(a["nom"], a["serveur"], a["age"]) for a in c["appareils"]],
                         [("nas", "Kaveh", 9000), ("pixel", None, 2000), ("pcp", None, 6400),
                          ("neuf", None, None)])
        self.assertEqual((c["appareils"][0]["recoit"], c["appareils"][0]["envoie"]), (1, 8))
        self.assertEqual([tunnel.Fenetre.detail_compte(a) for a in c["appareils"]], [
            "Suisse, Zurich (Kaveh)\nDepuis 2 h, ↓ 1,0  ↑ 8,0 Mbit/s", "Vu il y a 33 min",
            "Vu il y a 1 h", "Jamais connecté"])
        self.assertEqual(tunnel.resumer_compte({}, {}, 0), {"jours": None, "appareils": []})
        self.assertEqual([tunnel.ecrire_duree(s) for s in (5, 60, 86400, 200000)],
                         ["moins d'une minute", "1 min", "1 jour", "2 jours"])

        vues = []

        def repondre(req, **_):
            vues.append(req)
            if isinstance(self.reponse, Exception):
                raise self.reponse
            r = io.BytesIO(json.dumps(self.reponse).encode())
            r.headers = {}
            return r
        with mock.patch.object(tunnel.urllib.request, "urlopen", repondre):
            self.reponse = {"result": "ok"}
            tunnel.api_compte("disconnect", "s3cret", device="nas & salon")
            self.assertEqual(vues[0].get_header("Api-key"), "s3cret")
            self.assertTrue(vues[0].full_url.endswith("/disconnect/?format=json&device=nas+%26+salon"))
            for reponse, texte in ((OSError("coupé"), "ne répond pas"), ([1], "ne répond pas"),
                                   ({}, "illisible"), ({"result": "Too many"}, "demande : Too many"),
                                   ({"error": "Not authorized"}, "refuse cette clé"),
                                   (urllib.error.HTTPError("", 403, "", {}, None), "refuse cette clé"),
                                   (urllib.error.HTTPError("", 500, "", {}, None), "500")):
                self.reponse = reponse
                with self.assertRaisesRegex(tunnel.Erreur, texte) as e:
                    tunnel.api_compte("userinfo", "s3cret")
                self.assertNotIn("s3cret", str(e.exception))

    def test_reponses_compressees(self):
        serre = gzip.compress(b'{"ip": "203.0.113.42"}')

        def repondre(corps, codage):
            r = io.BytesIO(corps)
            r.headers = {"Content-Encoding": codage}
            return mock.patch.object(tunnel.urllib.request, "urlopen", lambda *_, **__: r)
        for corps, codage in ((serre, "gzip"), (gzip.decompress(serre), None)):
            with repondre(corps, codage):
                self.assertEqual(tunnel.api("whatismyip")["ip"], "203.0.113.42")
        for abimee in (serre[:-12], b"<html>", serre[:12] + b"xx" + serre[14:]):
            with repondre(abimee, "gzip"), self.assertRaises((OSError, ValueError)):
                tunnel.api("whatismyip")

    def test_allumage(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(tunnel, "ALLUMAGE", Path(d) / "autostart/t.desktop"):
            with mock.patch.object(tunnel.shutil, "which", lambda _: "/usr/bin/tunnel-vpn"):
                tunnel.regler_allumage(True)
            self.assertIn("Exec=/usr/bin/tunnel-vpn --allumage\n", tunnel.ALLUMAGE.read_text())
            tunnel.regler_allumage(False)
            tunnel.regler_allumage(False)  # déjà désactivé : pas d'erreur
            self.assertFalse(tunnel.ALLUMAGE.exists())
            with mock.patch.object(tunnel.shutil, "which", lambda _: None), \
                    self.assertRaises(tunnel.Erreur):
                tunnel.regler_allumage(True)

    def test_etat_abime_mis_de_cote(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(tunnel, "CONFIG", Path(d)):
            (Path(d) / "tunnel.json").write_text("{pas du json")
            self.assertEqual(tunnel.charger_etat()["appareils"], [])
            self.assertTrue((Path(d) / "tunnel.abime").exists())
            tunnel.sauver_etat({"favoris": ["ch"]})
            self.assertEqual((Path(d) / "tunnel.json").stat().st_mode & 0o777, 0o600)
            self.assertEqual(tunnel.charger_etat()["favoris"], ["ch"])


class MisesAJour(unittest.TestCase):
    """Un faux paquet, une vraie signature et un faux GitHub."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        ici, maj = Path(self.tmp.name) / "paquet", Path(self.tmp.name) / "maj"
        ici.mkdir()
        self.cle = Ed25519PrivateKey.generate()
        (ici / "cle-maj.pem").write_bytes(self.cle.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        self.ici, self.maj = ici, maj
        for nom, valeur in (("ICI", ici), ("MAJ", maj), ("ESSAIS", maj / "essais.json"),
                            ("VERSION_PAQUET", "1.0.5"), ("VERSION", "1.0.5")):
            p = mock.patch.object(lanceur, nom, valeur)
            p.start()
            self.addCleanup(p.stop)

    def signer(self, version, code, cle=None, socle=1, contexte=lanceur.CONTEXTE):
        corps = json.dumps({"version": version, "socle": socle,
                            "linux": {"sha256": hashlib.sha256(code).hexdigest()}}).encode()
        return base64.b64encode((cle or self.cle).sign(contexte + corps)) + b"\n" + corps

    def chercher(self, blob, code=b""):
        fichiers = {"maj.signee": blob, "tunnel.py": code}
        with mock.patch.object(lanceur, "_telecharger",
                               lambda chemin, _maxi: fichiers[chemin.split("/")[-1]]):
            return lanceur.chercher_maj()

    def test_bonne_maj(self):
        code = b"print('nouveau')"
        self.assertEqual(self.chercher(self.signer("1.0.10", code), code), ("prete", "1.0.10"))
        self.assertEqual(lanceur.meilleure_maj(), ("1.0.10", code))

    def test_pas_de_retour_en_arriere(self):
        for vieille in ("1.0.5", "1.0.4", "0.9.99"):
            self.assertIsNone(self.chercher(self.signer(vieille, b"x"), b"x"))

    def test_signatures_refusees(self):
        bon = self.signer("1.0.10", b"x")
        for blob in (self.signer("1.0.10", b"x", cle=Ed25519PrivateKey.generate()),
                     self.signer("1.0.10", b"x", contexte=b"autre\n"),
                     bon.replace(b"1.0.10", b"1.0.11"), b"n'importe quoi", b""):
            with self.assertRaises(lanceur.SignatureInvalide):
                self.chercher(blob, b"x")
        with self.assertRaises(lanceur.SignatureInvalide):
            self.chercher(bon, b"code remplace")

    def test_fichier_modifie_sur_le_disque(self):
        code = b"print(1)"
        self.chercher(self.signer("1.0.10", code), code)
        (self.maj / "1.0.10/tunnel.py").write_bytes(b"print('pirate')")
        self.assertIsNone(lanceur.meilleure_maj())

    def test_maj_qui_plante_deux_fois(self):
        for v in ("1.0.10", "1.0.11"):
            self.chercher(self.signer(v, v.encode()), v.encode())
        lanceur._noter_essais({"1.0.11": 2})
        self.assertEqual(lanceur.meilleure_maj()[0], "1.0.10")  # retour à la précédente

    def test_nouveau_socle(self):
        self.assertEqual(self.chercher(self.signer("1.0.10", b"x", socle=2), b"x"),
                         ("paquet", "1.0.10"))

    def test_sans_cle_pas_de_maj(self):
        (self.ici / "cle-maj.pem").unlink()
        self.assertIsNone(lanceur.chercher_maj())


if __name__ == "__main__":
    unittest.main()
