// Package filtre coupe Internet à des applis. Il se place entre l'interface du VPN et WireGuard : les paquets
// des applis coupées sont jetés avant d'être chiffrés. Il sait aussi rompre les connexions en cours, quand le
// tunnel change de serveur.
package filtre

import (
	"cmp"
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	tcp      = 6
	udp      = 17
	fragment = 44 // numéro de l'en-tête IPv6, qui sert aussi ici pour IPv4

	fin, syn, rst, ack = 1, 2, 4, 16 // drapeaux TCP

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
	recu     uint32    // en TCP, le prochain octet attendu du serveur
	suite    connexion // des fragments à venir, s'il y en a
}

// Filtre ne coupe personne tant que Couper n'a pas été appelé.
type Filtre struct {
	// Proprietaire donne l'uid de l'appli à qui est une connexion, ou un nombre négatif s'il est inconnu.
	Proprietaire func(protocole uint8, source, destination netip.AddrPort) int
	// Maison dit si une adresse se joint par la box, et non par AirVPN.
	Maison func(netip.Addr) bool
	etat   atomic.Pointer[etat] // nil : rien à filtrer

	verrou     sync.Mutex
	interieure tun.Device
	ouvertes   map[connexion]avancee // connexions TCP
	paquets    uint64                // vus par suivre
}

// avancee dit où en est une connexion TCP.
type avancee struct {
	recu   uint32 // le prochain octet attendu du serveur, ou 0 s'il n'a encore rien répondu
	vue    uint64 // le numéro de son dernier paquet
	rompue bool
}

type etat struct {
	proprietaire func(uint8, netip.AddrPort, netip.AddrPort) int
	maison       func(netip.Addr) bool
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
	e := &etat{f.Proprietaire, f.Maison, map[int]bool{}, map[connexion]verdict{}}
	for _, uid := range uids {
		e.coupees[uid] = true
	}
	f.etat.Store(e)
}

// Devant pose le filtre devant une interface. Une seule à la fois peut être lue.
func (f *Filtre) Devant(t tun.Device) tun.Device {
	f.verrou.Lock()
	defer f.verrou.Unlock()
	f.interieure = t
	if f.ouvertes == nil {
		f.ouvertes = map[connexion]avancee{}
	}
	return filtree{t, f}
}

// Rompre ferme les connexions TCP en cours, comme si les serveurs d'en face avaient raccroché. Au bout d'un autre
// tunnel, elles ne mènent plus à rien. Une appli qui parle s'en aperçoit, mais pas celle qui attend : les
// notifications Google n'arriveraient plus pendant plusieurs minutes. Celles de la maison, elles, continuent.
func (f *Filtre) Rompre() {
	f.verrou.Lock()
	defer f.verrou.Unlock()
	for c, a := range f.ouvertes {
		if a.rompue { // la fois d'avant
			delete(f.ouvertes, c)
		} else if !f.Maison(c.destination.Addr()) {
			f.interieure.Write([][]byte{raccrocher(c, a.recu)}, 0)
			f.ouvertes[c] = avancee{rompue: true}
		}
	}
}

// suivre retient où en est une connexion TCP, de son premier paquet au dernier. Faux si elle est rompue.
func (f *Filtre) suivre(p paquet) bool {
	f.verrou.Lock()
	defer f.verrou.Unlock()
	a, connue := f.ouvertes[p.connexion]
	debute := p.drapeaux&syn != 0
	if a.rompue && !debute {
		// Android n'a pas raccroché : des données venaient d'arriver, et notre numéro était périmé. Ce paquet
		// donne le bon.
		if p.drapeaux&rst == 0 {
			f.interieure.Write([][]byte{raccrocher(p.connexion, p.recu)}, 0)
		}
		return false
	}
	if p.drapeaux&(fin|rst) != 0 {
		delete(f.ouvertes, p.connexion)
	} else if connue || debute {
		if !connue && len(f.ouvertes) >= memoire {
			f.alleger()
		}
		f.paquets++
		f.ouvertes[p.connexion] = avancee{recu: p.recu, vue: f.paquets}
	}
	return true
}

// alleger oublie un quart des connexions : celles que personne n'a acceptées, puis celles qui se taisent depuis le
// plus longtemps. Le filtre ne voit que ce qui part. Il ne sait donc pas qu'un serveur a refusé, et une appli qui
// insiste remplirait la mémoire en quelques secondes.
func (f *Filtre) alleger() {
	utilite := func(c connexion) uint64 {
		a := f.ouvertes[c]
		if a.recu == 0 || a.rompue {
			return a.vue
		}
		return a.vue + 1<<63
	}
	toutes := slices.SortedFunc(maps.Keys(f.ouvertes), func(a, b connexion) int {
		return cmp.Compare(utilite(a), utilite(b))
	})
	for _, c := range toutes[:len(toutes)/4] {
		delete(f.ouvertes, c)
	}
}

type filtree struct {
	tun.Device
	filtre *Filtre
}

func (t filtree) Read(paquets [][]byte, tailles []int, debut int) (int, error) {
	n, err := t.Device.Read(paquets, tailles, debut)
	for i, taille := range tailles[:n] {
		if !t.filtre.passe(paquets[i][debut : debut+taille]) {
			tailles[i] = 0 // WireGuard saute les paquets vides
		}
	}
	return n, err
}

func (f *Filtre) passe(octets []byte) bool {
	p, lisible := lire(octets)
	if e := f.etat.Load(); e != nil && !(lisible && e.passe(p)) {
		return false
	}
	return p.protocole != tcp || !lisible || f.suivre(p)
}

func (e *etat) passe(p paquet) bool {
	v := verdict{passe: true} // ICMP, surtout : Android ne dit pas à qui il est
	switch {
	case p.protocole == fragment:
		return e.connues[p.connexion].passe
	case p.destination.Port() == 53 && p.destination.Addr().IsPrivate() && !e.maison(p.destination.Addr()):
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
		p.drapeaux, p.recu = o[debut+13], binary.BigEndian.Uint32(o[debut+8:])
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

// raccrocher fabrique le paquet par lequel un serveur coupe court à une connexion.
func raccrocher(c connexion, recu uint32) []byte {
	adresses := append(c.destination.Addr().AsSlice(), c.source.Addr().AsSlice()...)
	segment := make([]byte, 20)
	binary.BigEndian.PutUint16(segment, c.destination.Port())
	binary.BigEndian.PutUint16(segment[2:], c.source.Port())
	binary.BigEndian.PutUint32(segment[4:], recu)
	segment[12], segment[13] = 5<<4, rst
	binary.BigEndian.PutUint16(segment[16:], controle(adresses, []byte{0, tcp, 0, 20}, segment))
	if c.source.Addr().Is6() {
		return append(append([]byte{6 << 4, 0, 0, 0, 0, 20, tcp, 64}, adresses...), segment...)
	}
	entete := append([]byte{4<<4 + 5, 0, 0, 40, 0, 0, 0, 0, 64, tcp, 0, 0}, adresses...)
	binary.BigEndian.PutUint16(entete[10:], controle(entete))
	return append(entete, segment...)
}

// controle est la somme de contrôle d'IP et de TCP, sur des morceaux de longueur paire.
func controle(morceaux ...[]byte) uint16 {
	var somme uint32
	for _, m := range morceaux {
		for i := 0; i < len(m); i += 2 {
			somme += uint32(binary.BigEndian.Uint16(m[i:]))
		}
	}
	for somme > 0xffff {
		somme = somme>>16 + somme&0xffff
	}
	return ^uint16(somme)
}
