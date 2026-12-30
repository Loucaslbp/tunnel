#!/usr/bin/env python3
"""Banc d'essai du tunnel, en root dans un conteneur privilégié, avec le paquet installé.

Monte un petit Internet de poche : deux serveurs WireGuard (A et B, même clé, comme chez
AirVPN) et une sonde qui compte tout ce qui sort du PC hors du tunnel.
"""
import os
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

SESSION = Path("/run/user/0")
SESSION.mkdir(parents=True, exist_ok=True, mode=0o700)
os.environ["XDG_RUNTIME_DIR"] = str(SESSION)
INSTALLE = "/usr/share/tunnel-vpn"
sys.path.insert(0, INSTALLE)
import tunnel as T  # noqa: E402
from gi.repository import GLib  # noqa: E402


def sh(commande, entree=None):
    r = subprocess.run("set -e\n" + commande, shell=True, input=entree, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"ÉCHEC : {commande}\n{r.stdout}{r.stderr}")
    return r.stdout.strip()


def ok(condition, texte):
    print(("  ok    " if condition else "  ÉCHEC ") + texte, flush=True)
    if not condition:
        for c in ("ip -br addr", "ip rule", "ip -6 rule", "nmcli device", "cat /etc/resolv.conf",
                  "ip netns exec net nft list ruleset", "wg show",
                  "ip netns exec srvA wg show", "ip route show table all",
                  "resolvectl status", "tail -15 /tmp/resolved.log",
                  "tail -40 /tmp/nm.log"):
            print(f"--- {c}\n{subprocess.run(c, shell=True, capture_output=True, text=True).stdout}")
        sys.exit(1)


# ---------------------------------------------------------------- Le petit Internet

SRV_PRIVEE, PC_PRIVEE, PARTAGEE = sh("wg genkey"), sh("wg genkey"), sh("wg genpsk")
SRV_PUBLIQUE, PC_PUBLIQUE = sh("wg pubkey", SRV_PRIVEE), sh("wg pubkey", PC_PRIVEE)
V4, V6 = "10.150.1.2/32", "fd7d:76ee:e68f:a993::2/128"
CONF = f"""[Interface]
Address = {V4}, {V6}
PrivateKey = {PC_PRIVEE}
MTU = 1320
DNS = 10.128.0.1, fd7d:76ee:e68f:a993::1

[Peer]
PublicKey = {SRV_PUBLIQUE}
PresharedKey = {PARTAGEE}
Endpoint = nl3.vpn.airdns.org:1637
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 15
"""

sh("""
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
ip netns add net
ip link add wan0 type veth peer name pc netns net
ip addr add 198.51.100.2/24 dev wan0; ip -6 addr add 2001:db8:1::2/64 dev wan0 nodad
ip link set wan0 up
ip -n net addr add 198.51.100.1/24 dev pc; ip -n net -6 addr add 2001:db8:1::1/64 dev pc nodad
ip -n net link set pc up; ip -n net link set lo up
ip netns exec net sysctl -qw net.ipv4.ip_forward=1
""")
# AppArmor, sur la machine de GitHub, n'autorise wg à lire que ce dossier.
WG = Path("/etc/wireguard")
WG.mkdir(parents=True, exist_ok=True)
(WG / "psk").write_text(PARTAGEE)
(WG / "srv").write_text(SRV_PRIVEE)
for i, nom in enumerate("AB", 1):
    sh(f"""
    ip netns add srv{nom}
    ip -n net link add vers{nom} type veth peer name eth0 netns srv{nom}
    ip -n net addr add 10.9.{i}.1/24 dev vers{nom}; ip -n net link set vers{nom} up
    ip -n net route add 203.0.113.{i}/32 via 10.9.{i}.2
    ip -n srv{nom} link set lo up; ip -n srv{nom} addr add 10.9.{i}.2/24 dev eth0
    ip -n srv{nom} link set eth0 up; ip -n srv{nom} route add default via 10.9.{i}.1
    ip -n srv{nom} addr add 203.0.113.{i}/32 dev lo
    ip -n srv{nom} link add wg0 type wireguard
    ip netns exec srv{nom} wg set wg0 listen-port 1637 private-key /etc/wireguard/srv \
        peer {PC_PUBLIQUE} preshared-key /etc/wireguard/psk allowed-ips {V4},{V6}
    ip -n srv{nom} addr add 10.128.0.1/10 dev wg0
    ip -n srv{nom} -6 addr add fd7d:76ee:e68f:a993::1/64 dev wg0 nodad
    ip -n srv{nom} link set wg0 up mtu 1320; ip -n srv{nom} route add 10.150.1.2/32 dev wg0
    """)
    subprocess.Popen(["ip", "netns", "exec", f"srv{nom}", sys.executable,
                      str(Path(__file__).with_name("faux_serveur.py")), nom])
# La « Freebox » : un serveur WireGuard perso, avec un réseau de maison derrière.
BOX_PRIVEE, BOX_PC = sh("wg genkey"), sh("wg genkey")
BOX_PUBLIQUE, BOX_PC_PUBLIQUE = sh("wg pubkey", BOX_PRIVEE), sh("wg pubkey", BOX_PC)
FREEBOX = f"""[Interface]
PrivateKey = {BOX_PC}
Address = 192.168.27.65/32
DNS = 192.168.77.10
MTU = 1360

[Peer]
PublicKey = {BOX_PUBLIQUE}
Endpoint = 203.0.113.3:33125
AllowedIPs = 0.0.0.0/0, 192.168.27.64/27, 192.168.77.0/24
PersistentKeepalive = 0
"""
(WG / "box").write_text(BOX_PRIVEE)
sh(f"""
ip netns add box
ip -n net link add versBox type veth peer name eth0 netns box
ip -n net addr add 10.9.3.1/24 dev versBox; ip -n net link set versBox up
ip -n net route add 203.0.113.3/32 via 10.9.3.2
ip -n box link set lo up; ip -n box addr add 10.9.3.2/24 dev eth0
ip -n box link set eth0 up; ip -n box route add default via 10.9.3.1
ip -n box addr add 203.0.113.3/32 dev lo; ip -n box addr add 192.168.77.10/24 dev lo
ip -n box link add wg0 type wireguard
ip netns exec box wg set wg0 listen-port 33125 private-key /etc/wireguard/box \
    peer {BOX_PC_PUBLIQUE} allowed-ips 192.168.27.65/32
ip -n box addr add 192.168.27.94/27 dev wg0; ip -n box link set wg0 up mtu 1360
""")
subprocess.Popen(["ip", "netns", "exec", "box", sys.executable,
                  str(Path(__file__).with_name("faux_serveur.py")), "H", "192.168.77.10", "192.168.27."])
# Les serveurs A et B donnent accès au reste d'Internet, comme de vrais serveurs VPN.
for nom in "AB":
    sh(f"ip netns exec srv{nom} sysctl -qw net.ipv4.ip_forward=1")
    sh(f"ip netns exec srv{nom} nft -f -", """
table ip sortie {
  chain p {
    type nat hook postrouting priority 100;
    oifname "eth0" masquerade
  }
}""")
(WG / "box").unlink()
(WG / "psk").unlink()
(WG / "srv").unlink()
# La sonde : tout paquet du PC autre que WireGuard vers A ou B (et que la découverte de voisins)
sh("ip netns exec net nft -f -", """
table inet sonde {
  counter fuites { }
  counter directs { }
  counter pings { }
  chain c { type filter hook prerouting priority -300;
    iifname "pc" ip daddr { 203.0.113.1, 203.0.113.2 } udp dport 1637 accept
    iifname "pc" ip daddr 203.0.113.3 udp dport 33125 counter name directs accept
    iifname "pc" ip daddr 203.0.113.2 icmp type echo-request counter name pings accept
    iifname "pc" meta l4proto ipv6-icmp accept
    iifname "pc" ip daddr 198.51.100.1 meta l4proto icmp accept
    iifname "pc" counter name fuites drop
  }
}""")
subprocess.run("umount /etc/resolv.conf; ip route del default; ip -6 route del default",
               shell=True, stderr=subprocess.DEVNULL)
sh("ip route add default via 198.51.100.1; ip -6 route add default via 2001:db8:1::1")
Path("/etc/resolv.conf").write_text("nameserver 198.51.100.53\n")


def compteur(nom):
    return int(sh(f"ip netns exec net nft list counter inet sonde {nom}").split("packets")[1].split()[0])


def fuites():
    return compteur("fuites")


def remettre_a_zero():
    sh("ip netns exec net nft reset counters")


def serveur_joint(delai=1.0, adresse="10.128.0.1"):
    try:
        with socket.create_connection((adresse, 80), delai) as s:
            return s.recv(1).decode()
    except OSError:
        return None


def attendre_serveur(nom, maxi):
    debut = time.monotonic()
    while time.monotonic() - debut < maxi:
        if serveur_joint(0.3) == nom:
            return time.monotonic() - debut
    return None


def bavarder(stop):
    """Un PC bavard : envoie sans arrêt des paquets IPv4 et IPv6 vers Internet."""
    sondes = [(socket.socket(f, socket.SOCK_DGRAM), a) for f, a in (
        (socket.AF_INET, ("192.0.2.99", 9999)), (socket.AF_INET6, ("2001:db8:ffff::1", 9999)))]
    while not stop.is_set():
        for s, a in sondes:
            try:
                s.sendto(b"x", a)
            except OSError:
                pass
        time.sleep(0.005)


# ---------------------------------------------------------------- NetworkManager

# Comme sur un vrai Fedora : systemd-resolved gère les DNS. Arch : /etc/resolv.conf direct.
RESOLVED = Path("/usr/lib/systemd/systemd-resolved")
DNS = "systemd-resolved" if Path("/etc/fedora-release").exists() else "default"
subprocess.run("pkill NetworkManager; sleep 1", shell=True)
sh("pgrep dbus-daemon || (mkdir -p /run/dbus; dbus-daemon --system --fork)")
if DNS == "systemd-resolved":
    sh("mkdir -p /run/systemd/resolve; chown systemd-resolve: /run/systemd/resolve")
    subprocess.Popen(f"{RESOLVED} >/tmp/resolved.log 2>&1", shell=True)
    time.sleep(1)
    Path("/etc/resolv.conf").write_text("nameserver 127.0.0.53\n")
Path("/etc/NetworkManager/conf.d").mkdir(parents=True, exist_ok=True)
Path("/etc/NetworkManager/conf.d/essai.conf").write_text(
    f"[main]\nplugins=keyfile\nauth-polkit=false\ndns={DNS}\nrc-manager=file\nno-auto-default=*\n"
    # Son propre contrôle de connexion sort par la carte, à côté du VPN : la sonde le compterait.
    "[connectivity]\nenabled=false\n"
    "[device-essai]\nmatch-device=interface-name:wan0,interface-name:eth0\nmanaged=0\n")
# /sys en lecture seule : sans udev ici, NetworkManager refuserait sinon de gérer une carte.
subprocess.Popen(["unshare", "-m", "sh", "-c", "mount -o remount,ro,bind /sys; "
                  "exec NetworkManager --debug --log-level=INFO >/tmp/nm.log 2>&1"])
for _ in range(50):
    if subprocess.run("nmcli general status", shell=True, capture_output=True).returncode == 0:
        break
    time.sleep(0.2)

boucle = GLib.MainLoop()
reseau = T.Reseau(lambda: None)
A = {"ip": "203.0.113.1"}
B = {"ip": "203.0.113.2"}


def faire(action, *args):
    """Lance une action de Reseau et attend sa fin."""
    retour = []
    action(*args, lambda erreur: (retour.append(erreur), boucle.quit()))
    if not retour:
        minuteur = GLib.timeout_add_seconds(60, lambda: boucle.quit() or True)
        boucle.run()
        GLib.source_remove(minuteur)
    ok(bool(retour) and retour[0] is None, f"{action.__name__} : {retour or 'pas de réponse'}")


print("Contrôle de la sonde", flush=True)
stop = threading.Event()
threading.Thread(target=bavarder, args=(stop,), daemon=True).start()
time.sleep(0.5)
ok(fuites() > 50, f"sans VPN, la sonde voit bien le trafic ({fuites()} paquets)")

champs = T.lire_conf(CONF)
print("Connexion au serveur A", flush=True)
faire(reseau.connecter, champs, A, False)
ok(attendre_serveur("A", 15) is not None, "le serveur A répond dans le tunnel")
ok(reseau.connecte(), "l'app se voit connectée")
remettre_a_zero()
for cible in ("8.8.8.8", "-6 2001:4860:4860::8888"):
    famille, ip = ("-6", cible.split()[1]) if " " in cible else ("-4", cible)
    ok("tunnel-airvpn" in sh(f"ip {famille} route get {ip}"), f"{ip} passe par le tunnel")
ok(sh("getent ahostsv4 essai.exemple").startswith("10.128.0.1"), "les noms sont résolus par le VPN")
time.sleep(1)
ok(fuites() == 0, "aucune fuite, IPv4 et IPv6")

print("Ping à côté du tunnel", flush=True)
ok(reseau.sortie() == "wan0", "l'app reconnaît la vraie connexion, VPN ouvert")
mesure = sh(f"""runuser -u nobody -- {sys.executable} -c '
import sys; sys.path.insert(0, "{INSTALLE}"); sys.dont_write_bytecode = True
import tunnel; print(tunnel.mesurer_pings({{"b": "203.0.113.2", "mort": "203.0.113.77"}}, "wan0"))'""")
ok(mesure.startswith("{'b': ") and "mort" not in mesure and compteur("pings") == 3,
   f"mesuré sans couper le VPN, par un utilisateur normal : {mesure}")
ok(reseau.connecte() and serveur_joint() == "A", "le VPN n'a pas bougé")
remettre_a_zero()  # la sonde a compté comme fuites les pings vers « mort », inconnu d'elle

print("Débit du tunnel", flush=True)
calme, debits = T.Reseau.debit(), []
mesure = threading.Thread(target=lambda: debits.append(T.Reseau.debit()))
mesure.start()
while mesure.is_alive():
    with socket.create_connection(("10.128.0.1", 81), 5) as gros:
        while gros.recv(65536):
            pass
ok(calme < T.TRANSFERT < debits[0],
   f"un téléchargement en cours se voit : {calme:.1f} puis {debits[0]:.0f} Mbit/s")

print("Changement de serveur, de A vers B", flush=True)
debut = time.monotonic()
faire(reseau.connecter, champs, B, False)
ok(attendre_serveur("B", 15) is not None,
   f"le serveur B répond ({time.monotonic() - debut:.1f} s en tout)")
ok(fuites() == 0, "aucune fuite pendant le changement")
ok(not Path("/sys/class/net/tunnel-garde").exists(), "la garde s'est retirée")

print("Panne du serveur B", flush=True)
sh("ip -n srvB link set eth0 down")
time.sleep(3)
ok(serveur_joint() is None and fuites() == 0, "plus de réponse, et toujours aucune fuite")
sh("ip -n srvB link set eth0 up; ip -n srvB route add default via 10.9.2.1")

print("Secrets", flush=True)
trouve = subprocess.run(["grep", "-rlF", "-e", PC_PRIVEE, "-e", PARTAGEE, "/etc", "/var", "/root"],
                        capture_output=True, text=True).stdout.split()
ok(not trouve, f"aucune clé sur le disque pendant la connexion {trouve}")

print("Déconnexion", flush=True)
faire(reseau.deconnecter)
time.sleep(1)
ok(not Path("/sys/class/net/tunnel-airvpn").exists(), "l'interface a disparu")
ok(T.Reseau.TUNNEL not in sh("nmcli -g NAME connection show"), "le profil a disparu")
ok(fuites() > 0, "le trafic normal a repris")
ok(not subprocess.run(["grep", "-rlF", PC_PRIVEE, "/run"], capture_output=True, text=True).stdout,
   "aucune clé ne traîne en mémoire partagée")

print("Config sans IPv6", flush=True)
faire(reseau.connecter, T.lire_conf(CONF.replace(f", {V6}", "")), A, False)
remettre_a_zero()
time.sleep(1)
ok(attendre_serveur("A", 15) is not None and fuites() == 0, "IPv6 bloqué au lieu de fuir")
faire(reseau.deconnecter)

print("Coupe-circuit", flush=True)
faire(reseau.connecter, champs, A, True)
remettre_a_zero()
ok(attendre_serveur("A", 5) is not None, "connecté, avec la garde en place")
sh(f"nmcli connection down '{T.Reseau.TUNNEL}'")  # comme depuis les réglages de GNOME
time.sleep(2)
GLib.timeout_add(500, boucle.quit)
boucle.run()
ok(reseau.bloque() and not reseau.connecte(), "l'app voit qu'Internet est bloqué")
ok(fuites() == 0, "VPN arrêté de l'extérieur : aucune fuite")
ok(subprocess.run("getent ahostsv4 essai.exemple", shell=True, capture_output=True).returncode != 0
   and fuites() == 0, "les questions DNS ne sortent pas non plus")
sh("ping -c1 -W2 198.51.100.1")
ok(True, "le réseau local reste joignable")
faire(reseau.connecter, champs, B, True)
ok(attendre_serveur("B", 5) is not None and fuites() == 0, "reconnexion depuis l'état bloqué")
faire(reseau.deconnecter)
time.sleep(1)
ok(fuites() > 0 and not Path("/sys/class/net/tunnel-garde").exists(), "Internet débloqué")

MAISON = "192.168.77.10"
box = T.lire_conf_perso(FREEBOX)


def maison():
    fin = time.monotonic() + 8
    while time.monotonic() < fin:
        if serveur_joint(0.5, MAISON) == "H":
            return True
    return False


print("Serveur perso : accès à la maison seulement", flush=True)
ok(serveur_joint(0.5, MAISON) is None, "sans connexion, la maison est injoignable")
faire(reseau.connecter_perso, box, "Freebox", box["reseaux"], False, False)
ok(maison() and reseau.perso() == ("Freebox", False), "la maison répond")
ok(T.Reseau.perso_repond(), "l'app voit que le serveur répond")
ok("tunnel-perso" not in sh("ip route get 8.8.8.8"), "le reste du trafic ne passe pas par la maison")
ok(reseau.deja_sur(["198.51.100.0/24"]) == "198.51.100.0/24" and not reseau.deja_sur(box["reseaux"]),
   "l'app sait si on est déjà sur le réseau")

print("Maison et AirVPN en même temps", flush=True)
faire(reseau.connecter, champs, A, False)
remettre_a_zero()
ok(attendre_serveur("A", 5) is not None and maison(), "les deux répondent")
time.sleep(1)
ok(fuites() == 0 and compteur("directs") == 0, "tout passe par AirVPN, même le tunnel de la maison")
with socket.create_connection((MAISON, 81), 5) as gros:  # gros transfert : la taille des paquets va-t-elle ?
    recu = 0
    while morceau := gros.recv(65536):
        recu += len(morceau)
ok(recu == 3_000_000, "3 Mo reçus à travers les deux tunnels")
ok(reseau.autres() == [], "pas de fausse alerte de conflit")
faire(reseau.deconnecter)
ok(maison() and not reseau.connecte(), "AirVPN coupé, la maison répond toujours")
faire(reseau.deconnecter_perso)
ok(reseau.perso() is None and serveur_joint(0.5, MAISON) is None, "maison déconnectée")

print("Tout le trafic par la maison", flush=True)
faire(reseau.connecter, champs, A, False)
remettre_a_zero()
faire(reseau.connecter_perso, box, "Freebox", box["reseaux"], True, False)
ok(maison() and reseau.perso() == ("Freebox", True) and not reseau.connecte(), "la maison remplace AirVPN")
for famille, ip in (("-4", "8.8.8.8"), ("-6", "2001:4860:4860::8888")):
    ok("tunnel-perso" in sh(f"ip {famille} route get {ip}"), f"{ip} passe par la maison")
ok(sh("getent ahostsv4 essai.exemple").startswith(MAISON), "les noms sont résolus par la maison")
ok(fuites() == 0, "aucune fuite pendant le passage d'AirVPN à la maison")
faire(reseau.connecter, champs, B, False)
ok(attendre_serveur("B", 5) is not None and reseau.perso() is None and fuites() == 0,
   "retour à AirVPN sans fuite")
faire(reseau.deconnecter)

print("Tout par la maison, avec le coupe-circuit", flush=True)
faire(reseau.connecter_perso, box, "Freebox", box["reseaux"], True, True)
remettre_a_zero()
ok(maison() and not reseau.bloque(), "connecté, avec la garde en place")
sh("nmcli connection down 'Tunnel, tout par Freebox'")
time.sleep(1)
GLib.timeout_add(500, boucle.quit)
boucle.run()
ok(reseau.bloque() and fuites() == 0, "arrêté de l'extérieur : bloqué, sans fuite")
faire(reseau.deconnecter)
ok(not reseau.bloque() and not Path("/sys/class/net/tunnel-garde").exists(), "Internet débloqué")

# ---------------------------------------------------------------- L'accès à la maison, tout seul

print("Trois réseaux au bout du même câble, dont deux avec les mêmes adresses", flush=True)
PERSO = Path("/sys/class/net/tunnel-perso")
LIEUX = {"cafe": ("198.51.100.2", "198.51.100.1", "02:00:00:00:00:0c"),
         "maison": ("192.168.77.50", "192.168.77.1", "02:00:00:00:00:0a"),
         "parents": ("192.168.77.51", "192.168.77.1", "02:00:00:00:00:0b")}
# Le voisinage n'est pas une fuite. Le port 9 : le paquet vide qui fait répondre la box.
# Et la box du lieu fait du NAT, comme une vraie : la Freebox ne voit jamais les adresses d'ici.
sh("""ip -n net addr add 192.168.77.1/24 dev pc; ip -n net addr add 192.168.77.10/24 dev pc
nmcli device set wan0 managed yes
ip netns exec net nft -f -""", """
add counter inet sonde box
insert rule inet sonde c iifname "pc" ip daddr { 192.168.77.0/24, 224.0.0.0/4 } accept
insert rule inet sonde c iifname "pc" ip6 daddr ff00::/8 accept
insert rule inet sonde c iifname "pc" udp dport 9 ip daddr { 198.51.100.1, 192.168.77.1 } \
    counter name box accept
table ip nat {
  chain p {
    type nat hook postrouting priority 100;
    oifname "versBox" masquerade
  }
}""")
for nom, adresse in (("L", MAISON), ("B", "192.168.77.1")):  # un appareil local ; la box et son DNS
    subprocess.Popen(["ip", "netns", "exec", "net", sys.executable,
                      str(Path(__file__).with_name("faux_serveur.py")), nom, adresse, "192.168.77."])
for nom, (adresse, routeur, _) in LIEUX.items():
    sh(f"nmcli connection add type ethernet ifname wan0 con-name {nom} autoconnect no "
       f"ipv4.method manual ipv4.addresses {adresse}/24 ipv4.gateway {routeur} ipv4.dns {routeur} "
       "ipv6.method manual ipv6.addresses 2001:db8:1::2/64 ipv6.gateway 2001:db8:1::1")


def aller(nom):
    global ici
    ici = LIEUX[nom][2]
    sh(f"ip -n net link set pc down; ip -n net link set pc address {LIEUX[nom][2]} up; "
       f"ip -n net -6 addr replace 2001:db8:1::1/64 dev pc nodad; nmcli connection up {nom}")


def remous(commande):
    """Ce qu'un utilisateur normal voit bouger dans le dossier que surveille Tunnel."""
    guet = subprocess.Popen(["runuser", "-u", "nobody", "--", sys.executable, "-c", f"""if 1:
        from gi.repository import Gio, GLib
        boucle, vus = GLib.MainLoop(), []
        dossier = Gio.File.new_for_path("{T.CARTES}").monitor_directory(0, None)
        dossier.connect("changed", lambda *a: vus.append(a))
        GLib.timeout_add(7000, boucle.quit); boucle.run(); print(len(vus))"""],
                            stdout=subprocess.PIPE, text=True)
    time.sleep(2)
    sh(commande)
    return int(guet.communicate()[0])


aller("cafe")
vus = [remous(c) for c in ("true", "nmcli connection down cafe", "nmcli connection up cafe")]
ok(vus[0] == 0 and min(vus[1:]) > 0, f"le dossier ne bouge que si le réseau change : {vus}")

os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={SESSION}/bus-essai"
sh(f"dbus-daemon --session --fork --address=unix:path={SESSION}/bus-essai")
sh("gnome-keyring-daemon --unlock --components=secrets >/dev/null 2>&1", "motdepasse")
for _ in range(10):  # il rend la main avant d'être prêt
    time.sleep(1)
    try:
        T.Trousseau.ranger("box", "Freebox", box)
        break
    except T.Erreur as e:
        print(f"  pas encore de trousseau : {e}", flush=True)


def noter(**lieux):
    """Les réponses à « Es-tu chez toi ? », comme si elles venaient de l'app."""
    T.sauver_etat({**T.charger_etat(), "perso": [{
        "id": "box", "nom": "Freebox", "reseaux": box["reseaux"], "tout": False, "auto": True,
        "lieux": {LIEUX[nom][2]: reponse for nom, reponse in lieux.items()}}]})
    T.REGLE.unlink(missing_ok=True)


def voisin(attendu, delai=5):
    """Qui répond à l'adresse du NAS : H par le tunnel, L sur place."""
    fin = time.monotonic() + delai
    while (qui := serveur_joint(0.5, MAISON)) != attendu and time.monotonic() < fin:
        time.sleep(0.1)
    return qui


def reveil(texte, ouvert):
    """Ce que fait systemd quand le réseau change : l'app du paquet, sans écran."""
    r = subprocess.run(["tunnel-vpn", "--maison"], capture_output=True, text=True, timeout=90)
    qui = voisin("H" if ouvert else "L")
    ok(r.returncode == 0 and PERSO.exists() == ouvert and (qui == "H") == ouvert
       and T.reseau_regle() == ici,  # Tunnel a bien vu ce réseau-ci, et n'a pas seulement laissé faire
       f"{texte} ({qui!r} répond, code {r.returncode}) {r.stderr}")


noter(maison=True)
ok(voisin("H", 1) != "H", "au café, la maison est injoignable")
reveil("au café, l'accès s'ouvre tout seul", True)
aller("maison")
ok(PERSO.exists() and voisin("L") == "L", "rentré avec l'accès encore ouvert : le local répond en direct")
reveil("chez soi, l'accès se ferme", False)

print("Ailleurs, avec les mêmes adresses", flush=True)
aller("parents")
reveil("box inconnue : rien ne s'ouvre", False)
lieux = T.charger_etat()["perso"][0]["lieux"]
ok(lieux == {LIEUX["maison"][2]: True, LIEUX["parents"][2]: None}, "la question est posée")
noter(maison=True, parents=False)
reveil("« je ne suis pas chez moi » : la maison passe devant le réseau d'ici", True)
remettre_a_zero()
time.sleep(0.5)
ok(fuites() > 0 and "via 192.168.77.1 dev wan0" in sh("ip route get 8.8.8.8"),
   "Internet passe toujours par la box d'ici")
ok(serveur_joint(1, "192.168.77.1") == "B"
   and sh("getent ahostsv4 essai.exemple").startswith("192.168.77.1 "), "son DNS répond toujours")

print("Avec AirVPN, et pendant une mise en veille", flush=True)
GLib.timeout_add(500, boucle.quit)
boucle.run()
faire(reseau.connecter, champs, A, False)
remettre_a_zero()
ok(attendre_serveur("A", 5) is not None and voisin("H") == "H", "AirVPN et la maison répondent")
aller("cafe")
reveil("au café avec AirVPN, l'accès suit", True)
sh("nmcli device disconnect tunnel-perso")  # comme depuis les réglages de GNOME
reveil("fermé à la main : il reste fermé sur ce réseau", False)
aller("parents")
reveil("et revient sur le suivant", True)
ok(fuites() == 0 and compteur("directs") == 0,
   f"aucune fuite en changeant de réseau, {compteur('box')} paquets vides vers les box")


def sommeil(dort):
    """Ce que logind annonce à NetworkManager quand le portable s'endort, puis se réveille."""
    sh("busctl --system call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager "
       f"org.freedesktop.NetworkManager Sleep b {str(dort).lower()}")
    time.sleep(2)
    return re.findall(r"^(\S+):connected$", sh("nmcli -t -f DEVICE,STATE device"), re.M)


endormi, reveille = sommeil(True), sommeil(False)
print(f"  encore connectés pendant la veille : {endormi}, au réveil : {reveille}", flush=True)
aller("parents")
ok(attendre_serveur("A", 30) is not None, "après la veille, AirVPN répond")
reveil("et la maison aussi", True)
ok(fuites() == 0 and compteur("directs") == 0, "aucune fuite pendant la veille ni après")
faire(reseau.deconnecter)

print("Réveil par systemd", flush=True)
Path("/run/systemd/system").mkdir(parents=True, exist_ok=True)  # sans quoi il refuse de démarrer
subprocess.Popen("exec /usr/lib/systemd/systemd --user >/tmp/session.log 2>&1", shell=True)
for _ in range(50):
    if subprocess.run(["systemctl", "--user", "import-environment", "DBUS_SESSION_BUS_ADDRESS"],
                      capture_output=True).returncode == 0:
        break
    time.sleep(0.2)
T.regler_maison(True)
for nom, ouvert in (("maison", False), ("cafe", True), ("maison", False), ("parents", True)):
    aller(nom)
    debut = time.monotonic()
    while PERSO.exists() != ouvert and time.monotonic() - debut < 30:
        time.sleep(0.1)
    delai = time.monotonic() - debut
    ok(PERSO.exists() == ouvert and voisin("H" if ouvert else "L") == ("H" if ouvert else "L"),
       f"{nom} : {'ouvert' if ouvert else 'fermé'} tout seul en {delai:.0f} s")
T.regler_maison(False)
sh("nmcli device disconnect tunnel-perso")
time.sleep(1)
trouve = subprocess.run(["grep", "-rlF", "-e", BOX_PC, "/etc", "/var", "/root", "/run"],
                        capture_output=True, text=True).stdout.split()
ok(not trouve, f"aucune clé perso laissée derrière {trouve}")
stop.set()

subprocess.run("pkill NetworkManager; ip netns pids srvA | xargs -r kill; "
               "ip netns pids srvB | xargs -r kill; ip netns pids box | xargs -r kill; "
               "ip netns pids net | xargs -r kill; ip link del wan0", shell=True)
print("Tunnel : tout est bon.", flush=True)
