#!/usr/bin/env bash
# Essaie la mise à jour automatique de l'app installée, avec une clé jetable et un faux GitHub.
# Usage : outils/essai_maj.sh VERSION_INSTALLEE
set -euo pipefail
cd "$(dirname "$0")/.."
installee=$1
nouvelle="${installee%.*}.$((${installee##*.} + 1))"
app=/usr/share/tunnel-vpn
tmp=$(mktemp -d)
export HOME="$tmp/maison" XDG_RUNTIME_DIR="$tmp/run" GTK_A11Y=none GSK_RENDERER=cairo LANG=C.UTF-8
mkdir -p "$HOME" "$XDG_RUNTIME_DIR" "$tmp/site/latest/download" "$tmp/site/download/v$nouvelle"
chmod 700 "$XDG_RUNTIME_DIR"

verifie() {
    if [ "$2" = "$3" ]; then echo "  ok    $1 ($2)"; else echo "  ÉCHEC $1 : $2 au lieu de $3"; exit 1; fi
}

# Pas de bureau dans le conteneur : on évite d'attendre ses services.
export GTK_USE_PORTAL=0 GDK_DEBUG=no-portals ADW_DISABLE_PORTAL=1

ouvrir() { # ouvre vraiment l'app, laisse le temps au réseau, photographie l'écran, ferme
    # shellcheck disable=SC2016 # les variables sont lues par le bash lancé dedans
    dbus-run-session -- xvfb-run -a -s "-screen 0 500x780x24" bash -c '
        echo -n x | gnome-keyring-daemon --unlock --components=secrets >/dev/null 2>&1
        tunnel-vpn >"$2" 2>&1 & app=$!
        sleep 12; import -window root "$1"; kill $app; wait $app' _ "$1" "$tmp/app.log" \
        >"$tmp/session.log" 2>&1 || true
}

mkdir -p /run/dbus /etc/NetworkManager/conf.d
printf '[main]\ndns=none\n[device]\nmanaged=0\n' > /etc/NetworkManager/conf.d/essai.conf
pgrep dbus-daemon >/dev/null || dbus-daemon --system --fork
NetworkManager --no-daemon >/tmp/nm.log 2>&1 &
sleep 3

echo "Mise à jour automatique de $installee vers $nouvelle"
CLE_MAJ=$(openssl genpkey -algorithm ed25519)
export CLE_MAJ
openssl pkey -pubout -out $app/cle-maj.pem <<<"$CLE_MAJ"
echo "http://127.0.0.1:8137" > $app/depot
cp linux/tunnel.py "$tmp/site/download/v$nouvelle/"
outils/signer.sh "$nouvelle" 1 "$tmp/site/download/v$nouvelle"
cp "$tmp/site/download/v$nouvelle/maj.signee" "$tmp/site/latest/download/"
python3 -m http.server 8137 --bind 127.0.0.1 --directory "$tmp/site" >/dev/null 2>&1 &
serveur=$!
trap 'kill $serveur; rm -rf "$tmp"' EXIT
sleep 1

verifie "avant" "$(tunnel-vpn --version)" "$installee"
ouvrir "$PWD/sortie/capture-1.png"
echo "--- journal de l'app"; tail -15 "$tmp/app.log"; echo "---"
verifie "après une ouverture" "$(tunnel-vpn --version)" "$nouvelle"
ouvrir "$PWD/sortie/capture-2.png"
verifie "essais de démarrage remis à zéro" "$(cat "$HOME/.local/share/tunnel/maj/essais.json")" "{}"

echo "# piège" >> "$HOME/.local/share/tunnel/maj/$nouvelle/tunnel.py"
verifie "fichier modifié sur le disque : refusé" "$(tunnel-vpn --version 2>/dev/null)" "$installee"

rm -rf "$HOME/.local/share/tunnel/maj"
cp linux/tunnel.py "$tmp/site/latest/download/"
CLE_MAJ=$(openssl genpkey -algorithm ed25519) \
    outils/signer.sh "$nouvelle" 1 "$tmp/site/latest/download"
ouvrir "$tmp/rien.png"
verifie "mise à jour signée par quelqu'un d'autre : refusée" "$(tunnel-vpn --version)" "$installee"
echo "Mises à jour : tout est bon."
