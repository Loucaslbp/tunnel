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
adb shell am instrument -w -e conf "$(base64 -w0 <<<"$conf")" -e box "$(base64 -w0 <<<"$conf_box")" \
    -e autre "$adresse" $app.test/androidx.test.runner.AndroidJUnitRunner | tee "$tmp/tests.log"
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

adb uninstall $app >/dev/null
adb install "$sorties/essai/app-essai.apk" >/dev/null
adb shell appops set $app REQUEST_INSTALL_PACKAGES allow
adb shell appops set $app ACTIVATE_VPN allow
adb shell am instrument -w -e conf "$(base64 -w0 <<<"$conf")" -e box "$(base64 -w0 <<<"$conf_box")" \
    -e autre "$adresse" -e redemarrage oui -e class $app.EssaiTest#avantRedemarrage \
    $app.test/androidx.test.runner.AndroidJUnitRunner >"$tmp/avant.log"
grep -q '^OK (1 test)' "$tmp/avant.log" || { cat "$tmp/avant.log"; exit 1; }
uid() { adb shell pm list packages -U "$1" | sed -n "s/^package:$1 uid:\([0-9]*\).*/\1/p"; }
coupee=$(uid $app.test) autre=$(uid com.google.android.gms)
redemarrer() { # redemarrer BLOCAGE : 1 pour « Bloquer les connexions sans VPN »
    adb root >/dev/null; sleep 3; adb wait-for-device
    adb shell "settings put secure always_on_vpn_app $app; settings put secure always_on_vpn_lockdown $1"
    adb reboot
    timeout 60 adb wait-for-disconnect; timeout 200 adb wait-for-device
}
guets=()
guetter() { # guetter NOM UID ADRESSE : note quand cette appli joint l'adresse, en secondes depuis l'allumage
    adb shell su "$2" sh >"$tmp/$1" <<<"while [ ! -e /data/local/tmp/assez ]; do
        if [ -n \"\$(nc -w 1 -W 1 $3 80 </dev/null 2>/dev/null)\" ]; then cut -d ' ' -f 1 /proc/uptime; fi
        sleep 0.1; done; exit 0" &
    guets+=($!)
}
assez() { # arrête les guets et dit ce qu'ils ont vu
    adb shell touch /data/local/tmp/assez
    for g in "${guets[@]}"; do wait "$g" || rater "un guet s'est arrêté avant la fin"; done
    guets=()
    adb shell rm /data/local/tmp/assez
    for g in "$@"; do echo "  $g : $(wc -l <"$tmp/$g") réponses $(sed -n '1p;$p' "$tmp/$g" | paste -sd ' ' -)"; done
}
rater() { echo "ÉCHEC : $1"; adb logcat -d | grep -E "WireGuard/Tunnel| Vpn |$app" | grep -v artd | tail -40; exit 1; }
suivre() { # guette les deux applis dans les deux sens, jusqu'à 10 secondes après l'ouverture du tunnel
    guetter coupee-direct "$coupee" 10.0.2.2
    guetter coupee-vpn "$coupee" 10.128.0.1
    guetter autre-direct "$autre" 10.0.2.2
    guetter autre-vpn "$autre" 10.128.0.1
    timeout 240 sh -c "until [ -s '$tmp/autre-vpn' ]; do sleep 0.2; done" || true
    sleep 10
    assez coupee-direct coupee-vpn autre-direct autre-vpn
    [ -s "$tmp/autre-vpn" ] || rater "le tunnel ne s'est pas ouvert tout seul"
    [ ! -s "$tmp/coupee-vpn" ] || rater "l'appli coupée est passée par le VPN"
}
apres() { # apres NOM : secondes entre l'ouverture du tunnel et la dernière sortie de NOM
    awk 'NR == FNR {if (FNR == 1) debut = $1; next} {fin = $1} END {print int(fin - debut)}' \
        "$tmp/autre-vpn" "$tmp/$1"
}
toucher() { # touche l'élément de l'écran qui porte ce texte ou ce nom
    local vue=""
    for _ in $(seq 20); do
        vue=$(adb exec-out uiautomator dump /dev/tty | tr '>' '\n') || true
        vue=$(grep -m1 -- "$1" <<<"$vue") && break
        sleep 1
    done
    # shellcheck disable=SC2046 # deux nombres
    adb shell input tap $(sed -E 's/.*bounds="\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]".*/\1 \2 \3 \4/' <<<"$vue" \
        | awk '{print int(($1 + $3) / 2), int(($2 + $4) / 2)}')
}

echo "Mise à jour sans « VPN permanent », tunnel ouvert"
adb shell am start -W -n $app/.MainActivity >/dev/null
adb shell su 0 am start-service -a android.net.VpnService -p $app >/dev/null # comme le fait Android à l'allumage
suivre
adb install -r "$sorties/essai/app-essai.apk" >/dev/null
suivre
echo "  ok    Tunnel l'a rouvert lui-même"

echo "Une appli coupée et « VPN permanent », téléphone redémarré"
redemarrer 0
suivre
for n in coupee-direct autre-direct; do
    [ ! -s "$tmp/$n" ] || [ "$(apres $n)" -lt 2 ] || rater "$n, alors que le tunnel est ouvert"
done
echo "  ok    tunnel ouvert tout seul, et plus rien pour l'appli coupée"

echo "L'appli coupée, réinstallée"
adb uninstall $app.test >/dev/null
# Une appli jamais vue : Tunnel relit la liste, et n'y trouve plus personne à couper
adb shell su 19999 nc -w 1 -W 1 10.128.0.1 80 </dev/null >/dev/null || true
adb install "$sorties/androidTest/essai/app-essai-androidTest.apk" >/dev/null
adb shell cmd deviceidle whitelist +$app.test >/dev/null
coupee=$(uid $app.test)
suivre
[ ! -s "$tmp/coupee-direct" ] || rater "l'appli réinstallée a retrouvé Internet"
echo "  ok    toujours coupée"

echo "Mise à jour, tunnel ouvert"
# Le faux GitHub, vu à travers le VPN
python3 -m http.server 8137 --bind 10.0.2.2 --directory "$tmp/site" >"$tmp/site2.log" 2>&1 &
publier $((code + 1)) "$sorties/suivante1.apk"
adb shell "input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; am start -W -n $app/.MainActivity" >/dev/null
toucher '"Installer"'
for _ in $(seq 60); do [ "$(installee)" != $((code + 1)) ] || break; sleep 1; done
[ "$(installee)" = $((code + 1)) ] || rater "version $(installee)"
suivre
echo "  ok    Android a rouvert le tunnel, et l'appli est toujours coupée"

echo "Téléphone redémarré, avec le blocage d'Android"
redemarrer 1
suivre
[ ! -s "$tmp/coupee-direct" ] || rater "l'appli coupée est sortie en direct"
[ ! -s "$tmp/autre-direct" ] || rater "une appli est sortie en direct"
echo "  ok    rien ne sort avant l'ouverture du tunnel"
echo "Android : tout est bon."
