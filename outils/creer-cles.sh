#!/usr/bin/env bash
# À lancer une seule fois, sur ton PC. Crée les deux clés qui signent les versions de Tunnel,
# les confie à GitHub (secrets chiffrés du dépôt) et en garde une copie chez toi.
#
# Relancer le script ne change pas les clés : il renvoie simplement les mêmes à GitHub.
set -euo pipefail
cd "$(dirname "$0")/.."
cles="${XDG_CONFIG_HOME:-$HOME/.config}/tunnel-cles"

for outil in gh openssl git; do
    command -v $outil >/dev/null || {
        echo "Il manque $outil."
        echo "  Fedora  : sudo dnf install gh openssl git"
        echo "  CachyOS : sudo pacman -S github-cli openssl git"
        exit 1
    }
done
gh auth status >/dev/null 2>&1 || { echo "Connecte-toi d'abord à GitHub : gh auth login"; exit 1; }
depot=$(gh repo view --json nameWithOwner --jq .nameWithOwner)
git pull --quiet --ff-only

umask 077
mkdir -p "$cles"
if [ ! -s "$cles/maj.pem" ]; then
    openssl genpkey -algorithm ed25519 -out "$cles/maj.pem"
    echo "Clé des mises à jour Linux créée."
fi
if [ ! -s "$cles/apk.pem" ] || [ ! -s "$cles/apk-certificat.pem" ]; then
    openssl req -x509 -newkey rsa:4096 -sha256 -noenc -days 14600 -subj "/CN=Tunnel" \
        -keyout "$cles/apk.pem" -out "$cles/apk-certificat.pem" 2>/dev/null
    echo "Clé de l'app Android créée."
fi

gh secret set CLE_MAJ --repo "$depot" <"$cles/maj.pem"
gh secret set CLE_APK --repo "$depot" <"$cles/apk.pem"

# Les moitiés publiques vont dans le dépôt : elles servent à vérifier, pas à signer.
openssl pkey -in "$cles/maj.pem" -pubout -out linux/cle-maj.pem
cp "$cles/apk-certificat.pem" android/certificat.pem
git add linux/cle-maj.pem android/certificat.pem
if git diff --cached --quiet; then
    echo "Les clés publiques étaient déjà dans le dépôt."
else
    git commit --quiet -m "Clés publiques de signature"
    git push --quiet
    echo "GitHub construit la première version signée : https://github.com/$depot/actions"
fi

cat <<FIN

Sauvegarde maintenant ce dossier dans ton gestionnaire de mots de passe :
  $cles
Si tu perds ces clés, les apps déjà installées refuseront les mises à jour suivantes, et il
faudra les désinstaller puis les réinstaller. Ne les envoie à personne.
FIN
