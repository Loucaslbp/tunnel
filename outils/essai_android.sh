#!/usr/bin/env bash
# Essaie l'app Android dans un émulateur, sur la machine de GitHub (Linux avec KVM et sudo).
# Usage : outils/essai_android.sh CODE   (numéro de version Android de l'APK déjà construit)
set -euo pipefail
cd "$(dirname "$0")/.."
code=$1
prefixe=$(cat VERSION)
app=com.loucaslbp.tunnel
sorties=android/app/build/outputs/apk
tmp=$(mktemp -d)
mkdir -p sortie "$tmp/site/latest/download"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT

echo "::group::Serveur WireGuard d'essai"
# AppArmor n'autorise wg à lire que /etc/wireguard
sudo modprobe wireguard
serveur=$(wg genkey) client=$(wg genkey) partagee=$(wg genpsk)
echo "$serveur" | sudo tee /etc/wireguard/srv >/dev/null
echo "$partagee" | sudo tee /etc/wireguard/psk >/dev/null
sudo ip link add wgessai type wireguard
sudo wg set wgessai listen-port 1637 private-key /etc/wireguard/srv peer "$(wg pubkey <<<"$client")" \
    preshared-key /etc/wireguard/psk allowed-ips 10.150.1.2/32,fd7d:76ee:e68f:a993::2/128
sudo ip addr add 10.128.0.1/10 dev wgessai
sudo ip link set wgessai up mtu 1320
sudo python3 outils/faux_serveur.py A &
# Le faux airvpn.org répond à la même adresse en direct et dans le tunnel, où le ping est coupé :
# un ping ne peut aboutir qu'en passant à côté du VPN.
sudo ip addr add 10.0.2.2/32 dev wgessai
sudo iptables -I INPUT -i wgessai -p icmp -j DROP
python3 outils/faux_airvpn.py 8138 10.0.2.2 &
conf="[Interface]
Address = 10.150.1.2/32, fd7d:76ee:e68f:a993::2/128
PrivateKey = $client
MTU = 1320
DNS = 10.128.0.1

[Peer]
PublicKey = $(wg pubkey <<<"$serveur")
PresharedKey = $partagee
Endpoint = ch3.vpn.airdns.org:1637
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 15"
python3 -m http.server 8137 --bind 127.0.0.1 --directory "$tmp/site" >"$tmp/site.log" 2>&1 &
echo "::endgroup::"

echo "::group::Émulateur"
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' \
    | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules && sudo udevadm trigger --name-match=kvm
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/emulator:$ANDROID_HOME/platform-tools:$PATH"
export ANDROID_AVD_HOME="$HOME/.android/avd" # sinon les deux outils ne cherchent pas au même endroit
mkdir -p "$ANDROID_AVD_HOME"
ls -l /dev/kvm
image="system-images;android-36;google_apis;x86_64"
(yes || true) | sdkmanager --install "$image" emulator platform-tools >/dev/null
echo no | avdmanager create avd -n essai -k "$image" -d pixel_6 --force
# Écran plus petit : le dessin se fait sans carte graphique
printf '%s\n' hw.lcd.width=720 hw.lcd.height=1560 hw.lcd.density=320 \
    >> "$ANDROID_AVD_HOME/essai.avd/config.ini"
# Place pour la mémoire du téléphone virtuel (7 Go) : on retire des outils inutiles ici
df -h "$HOME" | tail -1
sudo rm -rf /usr/share/dotnet /opt/ghc /usr/local/.ghcup /opt/hostedtoolcache/CodeQL \
    /usr/share/swift "$ANDROID_HOME/ndk"
df -h "$HOME" | tail -1
emulator -avd essai -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect -cores "$(nproc)" -memory 4096 \
    >"$tmp/emulateur.log" 2>&1 &
emulateur=$!
sleep 10
kill -0 $emulateur || { tail -20 "$tmp/emulateur.log"; exit 1; }
# shellcheck disable=SC2016 # lu par le téléphone
timeout 400 adb wait-for-device shell 'while [ -z "$(getprop sys.boot_completed)" ]; do sleep 1; done' || {
    echo "::endgroup::"
    echo "ÉCHEC : l'émulateur ne démarre pas"
    tail -40 "$tmp/emulateur.log"
    exit 1
}
for r in window_animation_scale transition_animation_scale animator_duration_scale; do
    adb shell settings put global $r 0
done
sleep 60 # Android finit de s'installer : le brusquer le fait planter
adb shell cmd uimode night no
echo "::endgroup::"

echo "Tests dans l'émulateur"
adb install -r "$sorties/essai/app-essai.apk"
adb install -r "$sorties/androidTest/essai/app-essai-androidTest.apk"
adb shell am instrument -w -e conf "$(base64 -w0 <<<"$conf")" \
    $app.test/androidx.test.runner.AndroidJUnitRunner | tee "$tmp/tests.log"
for f in $(adb shell 'ls /sdcard/Download/tunnel-*.png' 2>/dev/null | tr -d '\r'); do
    adb pull "$f" sortie/ >/dev/null
done
if ! grep -q '^OK (' "$tmp/tests.log"; then
    adb logcat -d | grep -E "AndroidRuntime|WireGuard|$app" | grep -vE "Routine|UAPI" | tail -90
    exit 1
fi

installee() { adb shell dumpsys package $app | sed -n 's/.*versionCode=\([0-9]*\).*/\1/p' | head -1; }
publier() { # publier CODE APK : met en ligne une version sur le faux GitHub
    local dossier="$tmp/site/download/v$prefixe.$1"
    mkdir -p "$dossier"
    cp "$2" "$dossier/tunnel.apk"
    cp linux/tunnel.py "$dossier/"
    outils/signer.sh "$prefixe.$1" "$1" "$dossier"
    cp "$dossier/maj.signee" "$tmp/site/latest/download/"
}
visiter() { # ouvre l'app, attend, la quitte, laisse Android installer
    adb shell am start -W -n $app/.MainActivity >/dev/null
    sleep 15
    adb exec-out screencap -p > "sortie/$1.png"
    adb shell input keyevent KEYCODE_HOME
    sleep 15
}
CLE_MAJ=$(openssl genpkey -algorithm ed25519)
export CLE_MAJ

echo "Mise à jour automatique de $code vers $((code + 1))"
publier $((code + 1)) "$sorties/suivante1.apk"
adb shell appops set $app REQUEST_INSTALL_PACKAGES allow
visiter 5-mise-a-jour
[ "$(installee)" = $((code + 1)) ] || { echo "ÉCHEC : version $(installee)"; cat "$tmp/site.log"
    adb logcat -d | grep -iE "PackageInstaller|$app|AndroidRuntime" | tail -40; exit 1; }
echo "  ok    installée sans rien demander"

echo "Mise à jour signée par quelqu'un d'autre"
keytool -genkeypair -keystore "$tmp/pirate.jks" -storepass pirate -alias p -keyalg RSA -keysize 2048 \
    -validity 10 -dname CN=Pirate 2>/dev/null
apksigner=$(find "$ANDROID_HOME/build-tools" -name apksigner | sort -V | tail -1)
"$apksigner" sign --ks "$tmp/pirate.jks" --ks-pass pass:pirate --out "$tmp/pirate.apk" "$sorties/suivante2.apk"
publier $((code + 2)) "$tmp/pirate.apk"
visiter 6-refusee
[ "$(installee)" = $((code + 1)) ] || { echo "ÉCHEC : version $(installee)"; exit 1; }
grep -q "v$prefixe.$((code + 2))/tunnel.apk" "$tmp/site.log" || { echo "ÉCHEC : jamais téléchargée"; exit 1; }
echo "  ok    téléchargée puis refusée"
echo "Android : tout est bon."
