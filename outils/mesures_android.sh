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

echo "== Débit"
for _ in 1 2; do
    poser $ancienne; essai mesureDebit ancienne
    poser "$sorties/essai/app-essai.apk"; essai mesureDebit nouvelle
done

echo "== Vrai Internet au bout du tunnel"
sudo apt-get install -y -qq conntrack >/dev/null 2>&1
sudo sysctl -qw net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 10.150.0.0/16 ! -o wgessai -j MASQUERADE --random-fully
sudo iptables -I FORWARD -i wgessai -j ACCEPT; sudo iptables -I FORWARD -o wgessai -j ACCEPT
sudo iptables -t nat -I PREROUTING -i wgessai -p udp --dport 53 -j DNAT --to 8.8.8.8
adb shell 'echo "chrome --disable-fre --no-default-browser-check --no-first-run" > /data/local/tmp/chrome-command-line'
adb shell am set-debug-app --persistent com.android.chrome
adb shell pm grant com.android.chrome android.permission.POST_NOTIFICATIONS
adb shell pm grant com.google.android.youtube android.permission.POST_NOTIFICATIONS
adb logcat -G 16M
essai mesureUsage nouvelle
adb logcat -d -s Proprio >"$tmp/proprio"
awk '/Proprio/ && NF > 5 {q[$(NF-3)]++; if ($NF == -1) i[$(NF-3)]++; if ($NF == 0) z[$(NF-3)]++}
    END {for (p in q) print "  protocole", p, ":", q[p], "questions,", i[p] + 0, "sans réponse,", z[p] + 0, "au système"}' "$tmp/proprio"
echo "  sans réponse, ou au système :"; grep -E ' (-1|0)$' "$tmp/proprio" | tail -30 | sed 's/^/    /'
echo "  par appli et par port :"; awk '/Proprio/ && NF > 5 {print $(NF-3), $(NF-1), $NF}' "$tmp/proprio" | sort | uniq -c | sort -rn | head -25
for f in $(adb shell 'ls /sdcard/Download/tunnel-9*.png' | tr -d '\r'); do adb pull "$f" sortie/ >/dev/null; done
# Chaque nouveau serveur a une autre adresse : les anciennes connexions n'y mènent plus
(while :; do sudo conntrack -F >/dev/null 2>&1; sleep 5; done) & oubli=$!
essai mesurePush nouvelle
kill $oubli
sudo iptables -t nat -D PREROUTING 1
echo "== Fin des mesures"

depuis_la_version_publiee() {
    echo "== « VPN permanent », de la version publiée à celle-ci"
    services() { adb shell dumpsys activity services $app | grep -oE 'ServiceRecord\{[^}]*' | grep -v Tuile || true; }
    adb uninstall $app >/dev/null; adb install $ancienne >/dev/null
    adb shell appops set $app REQUEST_INSTALL_PACKAGES allow; adb shell appops set $app ACTIVATE_VPN allow
    essai avantRedemarrage ancienne
    redemarrer 0
    guetter autre-vpn "$autre" 10.128.0.1; guetter coupee-vpn "$coupee" 10.128.0.1
    timeout 240 sh -c "until [ -s '$tmp/autre-vpn' ]; do sleep 0.2; done"; sleep 15; assez autre-vpn coupee-vpn
    services
    mettre_a_jour
    echo "  version $(installee)"
    suivre
    services
    echo "  ok    de la version publiée à celle-ci, tunnel rouvert par Android"
}
