#!/usr/bin/env bash
# Dans un conteneur Fedora ou Arch : construit le paquet, l'installe, puis essaie l'app installée.
# Usage : outils/paquet.sh VERSION
set -euo pipefail
cd "$(dirname "$0")/.."
version=$1
mkdir -p sortie

if command -v dnf >/dev/null; then
    dnf install -y -q rpm-build python3 >/dev/null
    rpmbuild -bb --quiet --define "_topdir /tmp/rpm" --define "source_app $PWD/linux" \
        --define "version_app $version" linux/tunnel.spec
    cp /tmp/rpm/RPMS/noarch/*.rpm sortie/tunnel-fedora.rpm
    echo "::group::Installation du paquet"
    # Depuis une adresse web, comme dans le README
    python3 -m http.server 8000 --bind 127.0.0.1 --directory sortie >/dev/null 2>&1 &
    sleep 1
    dnf install -y http://127.0.0.1:8000/tunnel-fedora.rpm
    kill %1
    # Outils du banc d'essai, absents du paquet
    dnf install -y -q wireguard-tools nftables iproute procps-ng util-linux dbus-daemon \
        gnome-keyring xorg-x11-server-Xvfb ImageMagick openssl systemd-resolved iputils >/dev/null
    echo "::endgroup::"
else
    pacman -Syu --noconfirm --needed base-devel >/dev/null
    useradd -m construit
    cp -r linux /tmp/pkg && chown -R construit /tmp/pkg
    (cd /tmp/pkg && runuser -u construit -- env VERSION_APP="$version" makepkg --nodeps)
    cp /tmp/pkg/tunnel-vpn-*.pkg.tar.zst sortie/tunnel-cachyos.pkg.tar.zst
    echo "::group::Installation du paquet"
    pacman -U --noconfirm ./sortie/tunnel-cachyos.pkg.tar.zst
    pacman -S --noconfirm --needed wireguard-tools nftables iproute2 procps-ng util-linux dbus \
        gnome-keyring xorg-server-xvfb imagemagick openssl iputils noto-fonts-emoji >/dev/null
    echo "::endgroup::"
fi

echo "::group::Tests sans réseau"
python3 -m unittest discover linux/tests
echo "::endgroup::"
outils/essai_maj.sh "$version"
python3 outils/essai_tunnel.py
