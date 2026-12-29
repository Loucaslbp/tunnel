#!/usr/bin/python3 -I
"""Lanceur de Tunnel : vérifie les mises à jour et ouvre la bonne version.

Ce fichier appartient à root (installé par le paquet). Les mises à jour, elles, sont
téléchargées dans le dossier de l'utilisateur. À chaque ouverture, le lanceur contrôle
leur signature Ed25519 et exécute le code depuis la mémoire : un fichier modifié sur
le disque n'est jamais lancé.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import traceback
import types
import urllib.error
import urllib.request
from pathlib import Path

# À augmenter quand l'app a besoin d'un nouveau paquet (dépendance ou lanceur modifié) :
# les anciens lanceurs demandent alors de réinstaller le paquet au lieu de se mettre à jour.
SOCLE = 1
RELANCER = 75  # code renvoyé par l'app pour être rouverte
CONTEXTE = b"tunnel-maj-v1\n"  # évite de réutiliser une signature faite pour autre chose

ICI = Path(__file__).resolve().parent
MAJ = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "tunnel/maj"
ESSAIS = MAJ / "essais.json"


def _lire(nom, defaut):
    try:
        return (ICI / nom).read_text(encoding="ascii").strip()
    except OSError:
        return defaut


VERSION_PAQUET = _lire("version-paquet", "0.0")  # 0.0 = lancé depuis le dossier du code
DEPOT = _lire("depot", "https://github.com/Loucaslbp/tunnel/releases")
VERSION = VERSION_PAQUET  # version réellement ouverte


class SignatureInvalide(Exception):
    pass


def numero(version):
    if not isinstance(version, str) or not re.fullmatch(r"\d{1,6}(\.\d{1,9}){1,3}", version):
        raise ValueError("numéro de version illisible")
    return tuple(int(n) for n in version.split("."))


def maj_possibles():
    return (ICI / "cle-maj.pem").exists() and VERSION_PAQUET != "0.0"


def lire_manifeste(blob):
    """Renvoie le manifeste signé, ou lève SignatureInvalide."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    cle = load_pem_public_key((ICI / "cle-maj.pem").read_bytes())
    signature, _, corps = blob.partition(b"\n")
    try:
        if not isinstance(cle, Ed25519PublicKey):
            raise ValueError("mauvais type de clé")
        cle.verify(base64.b64decode(signature, validate=True), CONTEXTE + corps)
    except (InvalidSignature, ValueError) as e:
        raise SignatureInvalide("signature refusée") from e
    manifeste = json.loads(corps)
    numero(manifeste["version"])
    return manifeste


# ---------------------------------------------------------------- Essais de démarrage
# Une mise à jour qui plante deux fois de suite au démarrage est mise de côté.

def _essais():
    try:
        d = json.loads(ESSAIS.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _noter_essais(essais):
    try:
        ESSAIS.write_text(json.dumps(essais))
    except OSError:
        pass


def bloquee(version):
    n = _essais().get(version, 0)
    return isinstance(n, int) and n >= 2


def demarrage_ok():
    """Appelé par l'app quand sa fenêtre s'affiche correctement."""
    essais = _essais()
    if essais.pop(VERSION, None) is not None:
        _noter_essais(essais)


# ---------------------------------------------------------------- Mises à jour

def _dossiers():
    """Les versions téléchargées, de la plus récente à la plus ancienne."""
    trouves = []
    try:
        for d in MAJ.iterdir():
            try:
                trouves.append((numero(d.name), d))
            except ValueError:
                pass
    except OSError:
        pass
    return [d for _, d in sorted(trouves, reverse=True)]


def meilleure_maj():
    """La mise à jour la plus récente qui soit valide : (version, code), ou None."""
    if not maj_possibles():
        return None
    for dossier in _dossiers():
        version = dossier.name
        if numero(version) <= numero(VERSION_PAQUET) or bloquee(version):
            continue
        try:
            manifeste = lire_manifeste((dossier / "maj.signee").read_bytes())
            code = (dossier / "tunnel.py").read_bytes()
            if (manifeste["version"] == version and manifeste["socle"] <= SOCLE
                    and hashlib.sha256(code).hexdigest() == manifeste["linux"]["sha256"]):
                return version, code
        except (OSError, ValueError, KeyError, TypeError, SignatureInvalide):
            pass
        print(f"Tunnel : mise à jour {version} ignorée (fichier invalide).", file=sys.stderr)
    return None


class _HttpsSeulement(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if DEPOT.startswith("https://") and not newurl.startswith("https://"):
            raise urllib.error.URLError("redirection non sécurisée refusée")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _telecharger(chemin, maxi):
    req = urllib.request.Request(f"{DEPOT}/{chemin}", headers={"User-Agent": "Tunnel"})
    with urllib.request.build_opener(_HttpsSeulement).open(req, timeout=15) as r:
        donnees = r.read(maxi + 1)
    if len(donnees) > maxi:
        raise ValueError("fichier trop gros")
    return donnees


def chercher_maj():
    """Télécharge et vérifie la dernière version.

    Renvoie ("prete", version), ("paquet", version) s'il faut réinstaller le paquet, ou None.
    """
    if not maj_possibles():
        return None
    blob = _telecharger("latest/download/maj.signee", 64 * 1024)
    manifeste = lire_manifeste(blob)
    version = manifeste["version"]
    if numero(version) <= numero(VERSION) or bloquee(version):
        return None
    if manifeste["socle"] > SOCLE:
        return "paquet", version
    code = _telecharger(f"download/v{version}/tunnel.py", 4 * 1024 * 1024)
    if hashlib.sha256(code).hexdigest() != manifeste["linux"]["sha256"]:
        raise SignatureInvalide("le fichier ne correspond pas au manifeste signé")

    MAJ.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = Path(tempfile.mkdtemp(dir=MAJ, prefix=".telechargement-"))
    try:
        (tmp / "maj.signee").write_bytes(blob)
        (tmp / "tunnel.py").write_bytes(code)
        shutil.rmtree(MAJ / version, ignore_errors=True)
        tmp.rename(MAJ / version)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    for vieux in _dossiers()[2:]:  # on garde la précédente en secours
        shutil.rmtree(vieux, ignore_errors=True)
    return "prete", version


# ---------------------------------------------------------------- Ouverture

def _executer(version, code):
    module = types.ModuleType("tunnel")
    module.__file__ = str(ICI / "tunnel.py")
    sys.modules["tunnel"] = module
    exec(compile(code, f"tunnel-{version}.py", "exec"), module.__dict__)
    return module.lancer()


def _rouvrir():
    os.execv(sys.executable, [sys.executable, "-I", str(ICI / "lanceur.py")])


def main():
    global VERSION
    sys.modules["lanceur"] = sys.modules[__name__]
    maj = meilleure_maj()
    if maj:
        VERSION = maj[0]
    if "--version" in sys.argv[1:]:
        print(VERSION)
        return 0
    if maj:
        essais = _essais()
        _noter_essais({**essais, VERSION: essais.get(VERSION, 0) + 1})
        try:
            resultat = _executer(*maj)
        except Exception:  # noqa: BLE001 - une mise à jour cassée ne doit pas bloquer l'app
            traceback.print_exc()
            _noter_essais({**essais, VERSION: 2})
            _rouvrir()
        demarrage_ok()
    else:
        resultat = _executer(VERSION, (ICI / "tunnel.py").read_bytes())
    if resultat == RELANCER:
        _rouvrir()
    return resultat


if __name__ == "__main__":
    sys.exit(main())
