"""Tests sans réseau : python3 -m unittest discover linux/tests"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

LINUX = Path(__file__).resolve().parents[1]
os.environ["XDG_DATA_HOME"] = tempfile.mkdtemp()
sys.path.insert(0, str(LINUX))
import lanceur  # noqa: E402
import tunnel  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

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
                    "location": "Ville", "currentload": charge, "ip_v4_in3": ip, "continent": "Europe"}
        pays = tunnel.trier_serveurs({"servers": [
            s("A", "ch", 90), s("B", "ch", 10), s("C", "nl", 1, "error"), s("D", "nl", 5),
            s("E", "../", 1), s("F", "de", 1, ip="pas une ip"), {}]})
        self.assertEqual(sorted(pays), ["ch", "nl"])
        self.assertEqual([x["nom"] for x in pays["ch"]["serveurs"]], ["B", "A"])
        self.assertEqual(pays["nl"]["serveurs"][0]["nom"], "D")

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
