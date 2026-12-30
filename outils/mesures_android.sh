# shellcheck shell=bash disable=SC2154
# Mesures ponctuelles du nouveau moteur, à retirer. Lu par essai_android.sh, dont il reprend les variables.
ancienne=android/app/build/outputs/apk/ancienne.apk
essai() { # essai METHODE NOM : joue une mesure d'EssaiTest
    adb shell am instrument -w -e conf "$(base64 -w0 <<<"$conf")" -e mesures "$2" -e redemarrage oui \
        -e class $app.EssaiTest#$1 $app.test/androidx.test.runner.AndroidJUnitRunner | grep -vE '^\s*$|^Time|^com.loucas'
}
poser() { # poser APK [OPTIONS]
    adb uninstall $app >/dev/null 2>&1; adb install "${@:2}" "$1" >/dev/null && adb shell appops set $app ACTIVATE_VPN allow
}
lancer() { # comme Android avec « VPN permanent »
    adb shell su 0 am start-service -a android.net.VpnService -p $app >/dev/null
    for _ in $(seq 60); do [ -z "$(adb shell su "$(uid com.google.android.gms)" nc -w 1 -W 1 10.128.0.1 80 </dev/null)" ] || return 0; sleep 0.5; done
    echo "  le tunnel ne s'ouvre pas"
}
uid() { adb shell pm list packages -U "$1" | sed -n "s/^package:$1 uid:\([0-9]*\).*/\1/p"; }
sudo python3 - <<'PY' &
import socket, threading
def puits(c):
    while c.recv(1 << 20): pass
def source(c):
    try:
        while True: c.sendall(bytes(1 << 20))
    except OSError: pass
def sert(port, f):
    s = socket.create_server(("10.128.0.1", port))
    while True: threading.Thread(target=f, args=(s.accept()[0],), daemon=True).start()
threading.Thread(target=sert, args=(83, puits)).start(); sert(84, source)
PY

echo "== Débit et fuites, version publiée"
poser $ancienne
essai mesureDebit ancienne
essai changerDeServeurSansFuite ancienne
echo "== Débit et fuites, nouveau moteur"
poser "$sorties/essai/app-essai.apk"
essai mesureDebit nouvelle
essai mesureEtablir nouvelle
essai mesureDns nouvelle

echo "== Bibliothèque arm64, traduite par l'émulateur"
adb shell getprop ro.product.cpu.abilist
poser "$sorties/essai/app-essai.apk" --abi arm64-v8a && essai tunnelComplet arm64
poser $ancienne --abi arm64-v8a && essai tunnelComplet arm64-ancienne

echo "== Usage normal, une appli coupée"
sudo apt-get install -y -qq conntrack >/dev/null 2>&1
sudo sysctl -qw net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 10.150.0.0/16 ! -o wgessai -j MASQUERADE --random-fully
sudo iptables -I FORWARD -i wgessai -j ACCEPT; sudo iptables -I FORWARD -o wgessai -j ACCEPT
sudo iptables -t nat -I PREROUTING -i wgessai -p udp --dport 53 -j DNAT --to 8.8.8.8
poser "$sorties/essai/app-essai.apk"
essai avantRedemarrage nouvelle
adb logcat -G 8M; adb logcat -c
lancer
adb shell pm list packages | grep -E "chrome|webview_shell"
adb shell 'echo "chrome --disable-fre --no-default-browser-check --no-first-run" > /data/local/tmp/chrome-command-line'
adb shell am set-debug-app --persistent com.android.chrome
push() { adb shell cat /proc/net/tcp6 /proc/net/tcp | awk '$3 ~ /:146C$/ {print "  connexion aux notifications Google :", $2, $4}'; }
n=0
for page in https://fr.wikipedia.org/wiki/Nantes https://www.lemonde.fr https://www.youtube.com https://github.com/WireGuard \
    https://www.ouest-france.fr https://www.google.com/maps https://www.reddit.com https://speed.cloudflare.com; do
    adb shell am start -a android.intent.action.VIEW -d "$page" >/dev/null 2>&1; sleep 15; n=$((n + 1))
    adb exec-out screencap -p >"sortie/9-usage-$n.png"
done
adb logcat -d -s Proprio >"$tmp/proprio"
awk '/Proprio/ {q[$(NF-3)]++; if ($NF == -1) {i[$(NF-3)]++; print "  inconnu :", $0}}
    END {for (p in q) print "  protocole", p, ":", q[p], "questions,", i[p] + 0, "inconnus"}' "$tmp/proprio" | tail -40
awk '/Proprio/ {print $(NF-3), $(NF-1), $NF}' "$tmp/proprio" | sort | uniq -c | sort -rn | head -30
push
echo "  changement de serveur, vu du reste du monde"
adb shell su 0 am start-service -a android.net.VpnService -p $app >/dev/null; sudo conntrack -F >/dev/null 2>&1
for _ in 1 2 3; do sleep 10; push; done
sudo iptables -t nat -D PREROUTING 1
echo "== Fin des mesures"
