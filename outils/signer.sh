#!/usr/bin/env bash
# Signe une version : outils/signer.sh VERSION CODE DOSSIER
# DOSSIER contient tunnel.py et, s'il y en a un, tunnel.apk. Crée DOSSIER/maj.signee.
# La clé privée Ed25519 (PEM) est dans la variable CLE_MAJ.
set -euo pipefail
version=$1 code=$2 dossier=$3
racine="$(cd "$(dirname "$0")/.." && pwd)"
socle=$(sed -n 's/^SOCLE = \([0-9]*\)$/\1/p' "$racine/linux/lanceur.py")
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

somme() { sha256sum "$1" | cut -d' ' -f1; }
android=""
if [ -f "$dossier/tunnel.apk" ]; then
    android=$(printf ', "android": {"code": %d, "sha256": "%s"}' "$code" "$(somme "$dossier/tunnel.apk")")
fi
printf '{"version": "%s", "socle": %d, "linux": {"sha256": "%s"}%s}' \
    "$version" "$socle" "$(somme "$dossier/tunnel.py")" "$android" > "$tmp/corps"
{ printf 'tunnel-maj-v1\n'; cat "$tmp/corps"; } > "$tmp/a-signer"
printf '%s\n' "$CLE_MAJ" > "$tmp/cle"
openssl pkeyutl -sign -rawin -inkey "$tmp/cle" -in "$tmp/a-signer" -out "$tmp/signature"
{ base64 -w0 "$tmp/signature"; echo; cat "$tmp/corps"; } > "$dossier/maj.signee"
chmod 644 "$dossier/maj.signee"
