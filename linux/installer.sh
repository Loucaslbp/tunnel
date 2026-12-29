#!/bin/sh
# Copie l'app dans un paquet : installer.sh DOSSIER VERSION (utilisé par tunnel.spec et PKGBUILD)
set -eu
cd "$(dirname "$0")"
partage="$1/usr/share"
install -Dm755 lanceur.py "$partage/tunnel-vpn/lanceur.py"
install -Dm644 tunnel.py "$partage/tunnel-vpn/tunnel.py"
if [ -f cle-maj.pem ]; then install -Dm644 cle-maj.pem "$partage/tunnel-vpn/cle-maj.pem"; fi
echo "$2" > "$partage/tunnel-vpn/version-paquet"
chmod 644 "$partage/tunnel-vpn/version-paquet"
install -Dm644 com.loucaslbp.Tunnel.desktop "$partage/applications/com.loucaslbp.Tunnel.desktop"
install -Dm644 com.loucaslbp.Tunnel.svg \
    "$partage/icons/hicolor/scalable/apps/com.loucaslbp.Tunnel.svg"
mkdir -p "$1/usr/bin"
ln -s ../share/tunnel-vpn/lanceur.py "$1/usr/bin/tunnel-vpn"
