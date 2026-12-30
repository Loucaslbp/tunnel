// Package filtre coupe Internet à des applis. Il se place entre l'interface du VPN et WireGuard : les paquets
// des applis coupées sont jetés avant d'être chiffrés.
package filtre

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	tcp      = 6
	udp      = 17
	fragment = 44 // numéro de l'en-tête IPv6, qui sert aussi ici pour IPv4

	syn, ack = 2, 16 // drapeaux TCP

	memoire = 1024             // connexions retenues au plus
	revoir  = 10 * time.Second // en UDP, rien n'annonce qu'un port change de main
)

// connexion est ce qu'il faut pour retrouver une appli. Pour un fragment, les ports portent son numéro.
type connexion struct {
	protocole           uint8
	source, destination netip.AddrPort
}

type paquet struct {
	connexion
	drapeaux uint8     // en TCP
	suite    connexion // des fragments à venir, s'il y en a
}

// Filtre ne coupe personne tant que Couper n'a pas été appelé.
type Filtre struct {
	// Proprietaire donne l'uid de l'appli à qui est une connexion, ou un nombre négatif s'il est inconnu.
	Proprietaire func(protocole uint8, source, destination netip.AddrPort) int
	etat         atomic.Pointer[etat] // nil : rien à filtrer
}

type etat struct {
	proprietaire func(uint8, netip.AddrPort, netip.AddrPort) int
	coupees      map[int]bool // par uid
	connues      map[connexion]verdict
}

type verdict struct {
	passe bool
	rendu time.Time
}

// Couper remplace la liste des applis coupées. Les connexions déjà ouvertes sont rejugées.
func (f *Filtre) Couper(uids []int) {
	if len(uids) == 0 {
		f.etat.Store(nil)
		return
	}
	e := &etat{f.Proprietaire, map[int]bool{}, map[connexion]verdict{}}
	for _, uid := range uids {
		e.coupees[uid] = true
	}
	f.etat.Store(e)
}

// Devant pose le filtre devant une interface. Une seule à la fois peut être lue.
func (f *Filtre) Devant(t tun.Device) tun.Device { return filtree{t, f} }

type filtree struct {
	tun.Device
	filtre *Filtre
}

func (t filtree) Read(paquets [][]byte, tailles []int, debut int) (int, error) {
	n, err := t.Device.Read(paquets, tailles, debut)
	if e := t.filtre.etat.Load(); e != nil {
		for i, taille := range tailles[:n] {
			if !e.passe(paquets[i][debut : debut+taille]) {
				tailles[i] = 0 // WireGuard saute les paquets vides
			}
		}
	}
	return n, err
}

func (e *etat) passe(octets []byte) bool {
	p, lisible := lire(octets)
	if !lisible {
		return false
	}
	v := verdict{passe: true} // ICMP, surtout : Android ne dit pas à qui il est
	switch {
	case p.protocole == fragment:
		return e.connues[p.connexion].passe
	case p.destination.Port() == 53 && p.destination.Addr().IsPrivate():
		// Le DNS du VPN répond à tous. Sinon, Android ferait attendre les autres applis qui posent la même
		// question.
	case p.protocole == tcp || p.protocole == udp:
		v = e.verdict(p)
	}
	if p.suite != (connexion{}) {
		e.retenir(p.suite, v)
	}
	return v.passe
}

func (e *etat) verdict(p paquet) verdict {
	cle := p.connexion
	if p.protocole == udp {
		cle.destination = netip.AddrPort{} // un port UDP parle à plusieurs adresses, mais n'a qu'une appli
	}
	v, connu := e.connues[cle]
	if connu && p.drapeaux&syn == 0 && (p.protocole == tcp || time.Since(v.rendu) < revoir) {
		return v
	}
	if p.drapeaux&(syn|ack) == syn|ack {
		// Connexion reçue : aucune appli ne la tient encore. On cherche celle qui attend sur ce port.
		p.destination = netip.AddrPortFrom(p.destination.Addr(), 0)
	}
	uid := e.proprietaire(p.protocole, p.source, p.destination)
	if uid < 0 || uid == 0 && p.protocole == tcp && p.drapeaux&syn == 0 {
		// Inconnu, donc refusé. Zéro en cours de route : l'appli a fermé la connexion, et le système finit
		// de l'envoyer.
		delete(e.connues, cle)
		return verdict{}
	}
	v = verdict{!e.coupees[uid], time.Now()}
	e.retenir(cle, v)
	return v
}

func (e *etat) retenir(c connexion, v verdict) {
	if len(e.connues) >= memoire {
		clear(e.connues)
	}
	e.connues[c] = v
}

// lire trouve la connexion d'un paquet IP. Faux s'il est mal formé.
func lire(o []byte) (p paquet, lisible bool) {
	if len(o) < 20 {
		return p, false
	}
	var source, destination netip.Addr
	var debut int // de l'en-tête TCP ou UDP
	var position, numero uint32
	var decoupe bool
	switch o[0] >> 4 {
	case 4:
		p.protocole, debut = o[9], int(o[0]&15)*4
		source, destination = netip.AddrFrom4([4]byte(o[12:16])), netip.AddrFrom4([4]byte(o[16:20]))
		morceau := uint32(binary.BigEndian.Uint16(o[6:]))
		position, decoupe = morceau&0x1fff, morceau&0x2000 != 0
		numero = uint32(binary.BigEndian.Uint16(o[4:]))
		if debut < 20 {
			return p, false
		}
	case 6:
		if len(o) < 40 {
			return p, false
		}
		p.protocole, debut = o[6], 40
		source, destination = netip.AddrFrom16([16]byte(o[8:24])), netip.AddrFrom16([16]byte(o[24:40]))
		for position == 0 && annonce(p.protocole) {
			if len(o) < debut+8 {
				return p, false
			}
			longueur := 8 + 8*int(o[debut+1])
			switch p.protocole {
			case 51: // authentification
				longueur = 8 + 4*int(o[debut+1])
			case fragment:
				longueur = 8
				morceau := uint32(binary.BigEndian.Uint16(o[debut+2:]))
				position, decoupe = morceau>>3, morceau&1 != 0
				numero = binary.BigEndian.Uint32(o[debut+4:])
			}
			p.protocole, debut = o[debut], debut+longueur
		}
	default:
		return p, false
	}
	suite := connexion{
		fragment, netip.AddrPortFrom(source, uint16(numero>>16)), netip.AddrPortFrom(destination, uint16(numero)),
	}
	if position != 0 { // seul le premier fragment porte les ports
		p.connexion = suite
		return p, true
	}
	if decoupe {
		p.suite = suite
	}
	if p.protocole != tcp && p.protocole != udp {
		return p, true
	}
	if len(o) < debut+8 || p.protocole == tcp && len(o) < debut+20 {
		return p, false
	}
	p.source = netip.AddrPortFrom(source, binary.BigEndian.Uint16(o[debut:]))
	p.destination = netip.AddrPortFrom(destination, binary.BigEndian.Uint16(o[debut+2:]))
	if p.protocole == tcp {
		p.drapeaux = o[debut+13]
	}
	return p, true
}

// annonce dit si cet en-tête IPv6 est suivi d'un autre.
func annonce(protocole uint8) bool {
	switch protocole {
	case 0, 43, fragment, 51, 60, 135, 139, 140:
		return true
	}
	return false
}
