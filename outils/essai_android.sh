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
sudo sysctl -qw net.ipv6.conf.wgessai.disable_ipv6=0
sudo ip addr add fd7d:76ee:e68f:a993::1/64 dev wgessai
sudo ip link set wgessai up mtu 1320
# On sait par où sort une appli : 10.128.0.1 ne lui répond qu'à travers le VPN, par la lettre A, et 10.0.2.2
# qu'en direct, par la lettre D. Seul le faux airvpn.org répond à la même adresse dans les deux cas.
sudo python3 outils/faux_serveur.py A &
sudo python3 outils/faux_serveur.py 6 fd7d:76ee:e68f:a993::1 fd7d:76ee:e68f:a993::2 &
sudo python3 outils/faux_serveur.py D 127.0.0.1 127. &
sudo ip addr add 10.0.2.2/32 dev wgessai
sudo iptables -I INPUT -i wgessai -d 10.0.2.2 -p icmp -j DROP
sudo iptables -I INPUT ! -i wgessai -d 10.128.0.1 -p icmp -j DROP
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
# Une fausse box, avec un NAS derrière elle. Il répond par la lettre M à qui vient par la box, sous l'adresse
# qu'elle a donnée, et à personne d'autre. La config a le format exact de celle d'une Freebox.
box=$(wg genkey) tel=$(wg genkey)
echo "$box" | sudo tee /etc/wireguard/box >/dev/null
sudo ip link add boxessai type wireguard
sudo wg set boxessai listen-port 33125 private-key /etc/wireguard/box peer "$(wg pubkey <<<"$tel")" \
    allowed-ips 192.168.27.65/32
sudo ip addr add 192.168.77.1/32 dev boxessai
sudo ip link set boxessai up mtu 1360
sudo ip route add 192.168.27.64/27 dev boxessai
sudo python3 outils/faux_serveur.py M 192.168.77.1 192.168.27.65 &
conf_box="[Interface]
PrivateKey = $tel
Address = 192.168.27.65/32
DNS = 212.27.38.253
MTU = 1360

[Peer]
PublicKey = $(wg pubkey <<<"$box")
Endpoint = 10.0.2.2:33125
AllowedIPs = 0.0.0.0/0, 192.168.27.64/27, 192.168.77.0/24
PersistentKeepalive = 0"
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
# Le cobaye tourne en arrière-plan, où Android prive d'Internet les applis soumises à l'économie d'énergie
adb shell cmd deviceidle whitelist +$app.test
adresse=$(hostname -I | cut -d' ' -f1) # mène aussi au serveur d'essai, comme 10.0.2.2
echo ENQUETE
adb root >/dev/null; sleep 3; adb wait-for-device
rates=0
for n in $(seq 40); do
    adb logcat -c
    adb shell "tcpdump -i any -n -S -l tcp port 82 2>/dev/null" >"$tmp/vu.txt" &
    vu=$!
    sleep 1
    adb shell am instrument -w -e class com.loucaslbp.tunnel.EssaiTest#changerDeServeur \
        -e conf "$(base64 -w0 <<<"$conf")" -e box "$(base64 -w0 <<<"$conf_box")" \
        -e autre "$adresse" $app.test/androidx.test.runner.AndroidJUnitRunner >"$tmp/tests.log"
    kill $vu 2>/dev/null || true
    echo "== $n : $(grep -E '^OK|^Tests run' "$tmp/tests.log" | tr -d '\r') $(adb shell cat /proc/uptime)"
    grep -a 'silences' "$tmp/tests.log" || true
    if ! grep -q '^OK (' "$tmp/tests.log"; then
        rates=$((rates + 1))
        grep -aE 'Error|expected' "$tmp/tests.log" | head -3
        echo "-- moteur"; adb logcat -d -v time | grep -aE 'ENQ|Vpn *\(|Failed|Unable' | tail -80
        echo "-- paquets"; tail -90 "$tmp/vu.txt"
        [ $rates -lt 4 ] || break
    fi
done
echo "ENQUETE FINIE : $rates ratés"
exit 1
