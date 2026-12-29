#!/usr/bin/env bash
# Signe les fichiers à publier : outils/preparer_release.sh VERSION CODE
# Attend les fichiers construits dans construit/, et les clés privées dans CLE_MAJ et CLE_APK.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$1 code=$2
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p release
cp construit/linux-fedora/tunnel-fedora.rpm construit/linux-cachyos/tunnel-cachyos.pkg.tar.zst \
    linux/tunnel.py release/

outils_android=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 | sort -V | tail -1)
printf '%s\n' "$CLE_APK" | openssl pkcs8 -topk8 -nocrypt -outform DER -out "$tmp/apk.pk8"
"$outils_android/zipalign" -P 16 4 construit/android/tunnel-non-signe.apk "$tmp/aligne.apk"
"$outils_android/apksigner" sign --key "$tmp/apk.pk8" --cert android/certificat.pem \
    --out release/tunnel.apk "$tmp/aligne.apk"
rm -f release/tunnel.apk.idsig
outils/signer.sh "$version" "$code" release

# Contrôle avec les moitiés publiques du dépôt : ce que feront les apps installées.
"$outils_android/apksigner" verify --min-sdk-version 31 release/tunnel.apk
head -1 release/maj.signee | base64 -d > "$tmp/signature"
{ printf 'tunnel-maj-v1\n'; tail -n +2 release/maj.signee; } > "$tmp/signe"
openssl pkeyutl -verify -pubin -inkey linux/cle-maj.pem -rawin -in "$tmp/signe" -sigfile "$tmp/signature"
chmod 644 release/*
ls -l release
