/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2022 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 *
 * Repris de tunnel/tools/libwg-go/api-android.go, dans wireguard-android. Modifié pour Tunnel : un seul
 * tunnel à la fois, ouvert avant d'être configuré, le filtre des applis devant l'interface, et un second
 * tunnel vers la box de la maison, dans la même interface.
 */

package main

// #cgo LDFLAGS: -llog
// #include <android/log.h>
// extern int proprietaire(int protocole, const void *source, int port_source, const void *destination,
//                         int port_destination, int taille);
import "C"

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/Loucaslbp/tunnel/android/moteur/aiguillage"
	"github.com/Loucaslbp/tunnel/android/moteur/filtre"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type AndroidLogger struct {
	level C.int
	tag   *C.char
}

func cstring(s string) *C.char {
	b, err := unix.BytePtrFromString(s)
	if err != nil {
		b := [1]C.char{}
		return &b[0]
	}
	return (*C.char)(unsafe.Pointer(b))
}

func (l AndroidLogger) Printf(format string, args ...interface{}) {
	C.__android_log_write(l.level, l.tag, cstring(fmt.Sprintf(format, args...)))
}

var (
	journal = device.Logger{
		Verbosef: AndroidLogger{C.ANDROID_LOG_DEBUG, cstring("WireGuard/Tunnel")}.Printf,
		Errorf:   AndroidLogger{C.ANDROID_LOG_ERROR, cstring("WireGuard/Tunnel")}.Printf,
	}
	routes aiguillage.Aiguillage
	applis = filtre.Filtre{Proprietaire: demander, Maison: routes.Maison}
	verrou sync.Mutex
	tunnel *device.Device // vers AirVPN ; nil : fermé
	maison *device.Device // vers la box ; nil : fermé
	box    *aiguillage.Box
	pair   *device.Peer // le WireGuard de la box ; nil : pas encore de config
)

// demander interroge Android, à travers jni.c.
func demander(protocole uint8, source, destination netip.AddrPort) int {
	s, d := source.Addr().AsSlice(), destination.Addr().AsSlice()
	return int(C.proprietaire(C.int(protocole), unsafe.Pointer(&s[0]), C.int(source.Port()),
		unsafe.Pointer(&d[0]), C.int(destination.Port()), C.int(len(s))))
}

// moteurDemarrer remplace le tunnel en cours, sans toucher à celui de la maison. Rien ne part avant
// moteurConfigurer : d'ici là, l'app fait passer nos prises à côté du VPN.
//
//export moteurDemarrer
func moteurDemarrer(fd int32) bool {
	verrou.Lock()
	defer verrou.Unlock()
	filtre.Dire = journal.Errorf
	filtre.Dire("ENQ demarrer")
	fermer(&tunnel)
	t, _, err := tun.CreateUnmonitoredTUNFromFD(int(fd))
	if err != nil {
		journal.Errorf("CreateUnmonitoredTUNFromFD: %v", err)
		return false
	}
	tunnel = lancer(routes.Derriere(applis.Devant(t)))
	return tunnel != nil
}

// lancer ouvre un WireGuard sur cette interface. Nil si ça échoue.
func lancer(t tun.Device) *device.Device {
	d := device.NewDevice(t, conn.NewStdNetBind(), &journal)
	d.DisableSomeRoamingForBrokenMobileSemantics()
	if err := d.Up(); err != nil {
		journal.Errorf("Unable to bring up device: %v", err)
		d.Close()
		return nil
	}
	return d
}

func fermer(d **device.Device) {
	if *d != nil {
		(*d).Close()
		*d = nil
	}
}

//export moteurArreter
func moteurArreter() {
	verrou.Lock()
	defer verrou.Unlock()
	fermer(&maison)
	fermer(&tunnel)
}

//export moteurConfigurer
func moteurConfigurer(config string, autreServeur bool) bool {
	verrou.Lock()
	defer verrou.Unlock()
	if tunnel == nil || tunnel.IpcSet(config) != nil {
		return false
	}
	filtre.Dire("ENQ configurer, autre %v", autreServeur)
	if autreServeur {
		applis.Rompre()
	}
	return true
}

// moteurDemarrerMaison ouvre un second tunnel, vers la box, dans la même interface. Il remplace le précédent.
// Comme pour le premier, rien n'y passe avant sa config.
//
//export moteurDemarrerMaison
func moteurDemarrerMaison() bool {
	verrou.Lock()
	defer verrou.Unlock()
	fermer(&maison)
	pair = nil
	if tunnel == nil {
		return false
	}
	box = routes.Box()
	maison = lancer(box)
	return maison != nil
}

// moteurConfigurerMaison envoie vers la box les réseaux que sa config annonce. adresses : la nôtre chez AirVPN,
// la nôtre chez la box, puis les DNS d'AirVPN.
//
//export moteurConfigurerMaison
func moteurConfigurerMaison(config, adresses string) bool {
	verrou.Lock()
	defer verrou.Unlock()
	a, err := aiguillage.Lire(config, adresses)
	if maison == nil || err != nil {
		return false
	}
	box.Ouvrir(a)
	_, reste, _ := strings.Cut(config, "public_key=")
	texte, _, _ := strings.Cut(reste, "\n")
	var cle device.NoisePublicKey
	if cle.FromHex(texte) != nil || maison.IpcSet(config) != nil {
		return false
	}
	pair = maison.LookupPeer(cle)
	return pair != nil
}

//export moteurArreterMaison
func moteurArreterMaison() {
	verrou.Lock()
	defer verrou.Unlock()
	fermer(&maison)
}

// moteurMaisonRepond dit si la box a répondu il y a moins de deux minutes. Sinon, un paquet vide part l'appeler :
// l'app redemande un peu plus tard.
//
//export moteurMaisonRepond
func moteurMaisonRepond() bool {
	verrou.Lock()
	defer verrou.Unlock()
	if maison == nil || pair == nil {
		return false
	}
	if time.Now().Unix()-lire(maison, "last_handshake_time_sec") < 120 {
		return true
	}
	pair.SendKeepalive()
	return false
}

// moteurPrise donne la prise réseau d'un des deux tunnels, en IPv4 ou en IPv6, ou -1.
//
//export moteurPrise
func moteurPrise(v6, deLaMaison bool) int32 {
	verrou.Lock()
	defer verrou.Unlock()
	d := tunnel
	if deLaMaison {
		d = maison
	}
	if d == nil {
		return -1
	}
	prises := d.Bind().(conn.PeekLookAtSocketFd)
	lire := prises.PeekLookAtSocketFd4
	if v6 {
		lire = prises.PeekLookAtSocketFd6
	}
	fd, err := lire()
	if err != nil {
		return -1
	}
	return int32(fd)
}

// moteurOctets compte ce qui est passé dans le tunnel, dans les deux sens.
//
//export moteurOctets
func moteurOctets() int64 {
	verrou.Lock()
	defer verrou.Unlock()
	if tunnel == nil {
		return 0
	}
	return lire(tunnel, "rx_bytes", "tx_bytes")
}

// lire additionne des nombres dans l'état d'un tunnel.
func lire(d *device.Device, noms ...string) (total int64) {
	etat, _ := d.IpcGet()
	for _, ligne := range strings.Split(etat, "\n") {
		if nom, valeur, _ := strings.Cut(ligne, "="); slices.Contains(noms, nom) {
			n, _ := strconv.ParseInt(valeur, 10, 64)
			total += n
		}
	}
	return total
}

//export moteurCouper
func moteurCouper(uids *int32, nombre int32) {
	liste := make([]int, nombre)
	for i, uid := range unsafe.Slice(uids, nombre) {
		liste[i] = int(uid)
	}
	applis.Couper(liste)
}

func main() {}
