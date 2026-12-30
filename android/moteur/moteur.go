/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2022 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 *
 * Repris de tunnel/tools/libwg-go/api-android.go, dans wireguard-android. Modifié pour Tunnel : un seul
 * tunnel à la fois, ouvert avant d'être configuré, et le filtre des applis devant l'interface.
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
	"strconv"
	"strings"
	"sync"
	"unsafe"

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
	applis = filtre.Filtre{Proprietaire: demander}
	verrou sync.Mutex
	tunnel *device.Device // nil : fermé
)

// demander interroge Android, à travers jni.c.
func demander(protocole uint8, source, destination netip.AddrPort) int {
	s, d := source.Addr().AsSlice(), destination.Addr().AsSlice()
	return int(C.proprietaire(C.int(protocole), unsafe.Pointer(&s[0]), C.int(source.Port()),
		unsafe.Pointer(&d[0]), C.int(destination.Port()), C.int(len(s))))
}

// moteurDemarrer remplace le tunnel en cours. Rien ne part avant moteurConfigurer : d'ici là, l'app fait
// passer nos prises à côté du VPN.
//
//export moteurDemarrer
func moteurDemarrer(fd int32) bool {
	moteurArreter()
	verrou.Lock()
	defer verrou.Unlock()
	t, _, err := tun.CreateUnmonitoredTUNFromFD(int(fd))
	if err != nil {
		journal.Errorf("CreateUnmonitoredTUNFromFD: %v", err)
		return false
	}
	d := device.NewDevice(applis.Devant(t), conn.NewStdNetBind(), &journal)
	d.DisableSomeRoamingForBrokenMobileSemantics()
	if err = d.Up(); err != nil {
		journal.Errorf("Unable to bring up device: %v", err)
		d.Close()
		return false
	}
	tunnel = d
	return true
}

//export moteurArreter
func moteurArreter() {
	verrou.Lock()
	defer verrou.Unlock()
	if tunnel != nil {
		tunnel.Close()
		tunnel = nil
	}
}

//export moteurConfigurer
func moteurConfigurer(config string, autreServeur bool) bool {
	verrou.Lock()
	defer verrou.Unlock()
	if tunnel == nil || tunnel.IpcSet(config) != nil {
		return false
	}
	if autreServeur {
		applis.Rompre()
	}
	return true
}

// moteurPrise donne notre prise réseau, en IPv4 ou en IPv6, ou -1.
//
//export moteurPrise
func moteurPrise(v6 bool) int32 {
	verrou.Lock()
	defer verrou.Unlock()
	if tunnel == nil {
		return -1
	}
	prises := tunnel.Bind().(conn.PeekLookAtSocketFd)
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
func moteurOctets() (total int64) {
	verrou.Lock()
	defer verrou.Unlock()
	if tunnel == nil {
		return 0
	}
	etat, _ := tunnel.IpcGet()
	for _, ligne := range strings.Split(etat, "\n") {
		if nom, valeur, _ := strings.Cut(ligne, "="); nom == "rx_bytes" || nom == "tx_bytes" {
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
