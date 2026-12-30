// Package aiguillage partage l'interface du VPN entre deux tunnels WireGuard. Ce qui va à la maison part vers la box,
// et tout le reste vers AirVPN.
package aiguillage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	tcp = 6
	udp = 17

	source, destination = 12, 16 // places des adresses dans un en-tête IPv4

	attente = 256 // paquets en file vers la box ; les suivants se perdent, comme sur un réseau saturé
)

// Adresses dit ce qui va à la maison. L'interface porte l'adresse donnée par AirVPN, mais la box n'accepte que la
// sienne : l'une remplace l'autre à l'aller, et l'inverse au retour.
type Adresses struct {
	Vpn, Box netip.Addr
	Sauf     []netip.Addr // les DNS d'AirVPN, qui restent à lui même s'ils sont dans ces réseaux
	Reseaux  []netip.Prefix
}

// Lire trouve les réseaux de la maison dans la config que WireGuard va recevoir. adresses : la nôtre chez AirVPN, la
// nôtre chez la box, puis les DNS d'AirVPN.
func Lire(config, adresses string) (a Adresses, err error) {
	for _, ligne := range strings.Split(config, "\n") {
		if texte, oui := strings.CutPrefix(ligne, "allowed_ip="); oui {
			r, err := netip.ParsePrefix(texte)
			if err != nil {
				return a, err
			}
			a.Reseaux = append(a.Reseaux, r)
		}
	}
	for _, texte := range strings.Fields(adresses) {
		ip, err := netip.ParseAddr(texte)
		if err != nil {
			return a, err
		}
		a.Sauf = append(a.Sauf, ip)
	}
	if len(a.Sauf) < 2 || !a.Sauf[0].Is4() || !a.Sauf[1].Is4() {
		return a, errors.New("il faut deux adresses IPv4")
	}
	a.Vpn, a.Box, a.Sauf = a.Sauf[0], a.Sauf[1], a.Sauf[2:]
	return a, nil
}

func (a *Adresses) maison(ip netip.Addr) bool {
	return !slices.Contains(a.Sauf, ip) &&
		slices.ContainsFunc(a.Reseaux, func(r netip.Prefix) bool { return r.Contains(ip) })
}

// Aiguillage laisse tout à AirVPN tant qu'aucune Box n'est ouverte.
type Aiguillage struct {
	ouverte    atomic.Pointer[Box]
	verrou     sync.Mutex
	interieure tun.Device
}

// Derriere pose l'aiguillage derrière le filtre. L'interface peut changer sans que la box soit fermée.
func (a *Aiguillage) Derriere(t tun.Device) tun.Device {
	a.verrou.Lock()
	defer a.verrou.Unlock()
	a.interieure = t
	return aiguillee{t, a}
}

// Maison dit si on joint cette adresse par la box.
func (a *Aiguillage) Maison(ip netip.Addr) bool {
	b := a.ouverte.Load()
	return b != nil && b.adresses.maison(ip)
}

func (a *Aiguillage) vraie() tun.Device {
	a.verrou.Lock()
	defer a.verrou.Unlock()
	return a.interieure
}

type aiguillee struct {
	tun.Device
	aiguillage *Aiguillage
}

func (t aiguillee) Read(paquets [][]byte, tailles []int, debut int) (int, error) {
	n, err := t.Device.Read(paquets, tailles, debut)
	if b := t.aiguillage.ouverte.Load(); b != nil {
		for i, taille := range tailles[:n] {
			if b.prendre(paquets[i][debut : debut+taille]) {
				tailles[i] = 0 // WireGuard saute les paquets vides
			}
		}
	}
	return n, err
}

// Box est l'interface que voit le WireGuard de la maison : il y lit ce qui part vers la box, et y écrit ce qui en
// revient.
type Box struct {
	aiguillage *Aiguillage
	adresses   Adresses
	file       chan []byte
	fin        chan struct{}
	evenements chan tun.Event // aucun : WireGuard attend seulement qu'il se ferme
	fermeture  sync.Once
}

func (a *Aiguillage) Box() *Box {
	return &Box{
		aiguillage: a, file: make(chan []byte, attente), fin: make(chan struct{}), evenements: make(chan tun.Event),
	}
}

// Ouvrir fait passer la maison par cette box, à la place de la précédente.
func (b *Box) Ouvrir(a Adresses) {
	b.adresses = a
	b.aiguillage.ouverte.Store(b)
}

// prendre met en file la copie d'un paquet, s'il va à la maison.
func (b *Box) prendre(p []byte) bool {
	if !entier(p) || adresse(p, source) != b.adresses.Vpn || !b.adresses.maison(adresse(p, destination)) {
		return false
	}
	p = bytes.Clone(p)
	remplacer(p, source, b.adresses.Box)
	select {
	case b.file <- p:
	default:
	}
	return true
}

func (b *Box) Read(paquets [][]byte, tailles []int, debut int) (int, error) {
	select {
	case p := <-b.file:
		tailles[0] = copy(paquets[0][debut:], p)
		return 1, nil
	case <-b.fin:
		return 0, os.ErrClosed
	}
}

// Write ne rend à l'interface que ce qui vient de la maison et nous est adressé.
func (b *Box) Write(paquets [][]byte, debut int) (int, error) {
	bons := make([][]byte, 0, len(paquets))
	for _, p := range paquets {
		o := p[debut:]
		if entier(o) && adresse(o, destination) == b.adresses.Box && b.adresses.maison(adresse(o, source)) {
			remplacer(o, destination, b.adresses.Vpn)
			bons = append(bons, p)
		}
	}
	return b.aiguillage.vraie().Write(bons, debut)
}

// Close ferme la box sans toucher à la vraie interface. La maison repart alors vers AirVPN, où elle n'existe pas.
func (b *Box) Close() error {
	b.fermeture.Do(func() {
		b.aiguillage.ouverte.CompareAndSwap(b, nil)
		close(b.fin)
		close(b.evenements)
	})
	return nil
}

func (b *Box) MTU() (int, error)        { return b.aiguillage.vraie().MTU() }
func (b *Box) Name() (string, error)    { return "maison", nil }
func (b *Box) File() *os.File           { return nil }
func (b *Box) Events() <-chan tun.Event { return b.evenements }
func (b *Box) BatchSize() int           { return 1 }

// entier dit si un paquet IPv4 a tout son en-tête.
func entier(p []byte) bool {
	return len(p) >= 20 && p[0]>>4 == 4 && p[0]&15 >= 5 && len(p) >= int(p[0]&15)*4
}

func adresse(p []byte, place int) netip.Addr {
	return netip.AddrFrom4([4]byte(p[place : place+4]))
}

// remplacer change une adresse, et les sommes de contrôle qui en dépendent.
func remplacer(p []byte, place int, nouvelle netip.Addr) {
	avant, apres := [4]byte(p[place:place+4]), nouvelle.As4()
	copy(p[place:], apres[:])
	corriger(p[10:12], avant, apres)
	if binary.BigEndian.Uint16(p[6:])&0x1fff != 0 {
		return // suite d'un paquet découpé : le premier morceau porte la somme TCP ou UDP
	}
	suite := p[int(p[0]&15)*4:]
	switch {
	case p[9] == tcp && len(suite) >= 18:
		corriger(suite[16:18], avant, apres)
	case p[9] == udp && len(suite) >= 8 && suite[6]|suite[7] != 0: // zéro : personne ne l'a calculée
		corriger(suite[6:8], avant, apres)
		if suite[6]|suite[7] == 0 {
			suite[6], suite[7] = 255, 255 // la même, en UDP
		}
	}
}

// corriger met à jour une somme de contrôle sans relire tout le paquet (RFC 1624).
func corriger(somme []byte, avant, apres [4]byte) {
	s := uint32(^binary.BigEndian.Uint16(somme))
	for i := 0; i < 4; i += 2 {
		s += uint32(^binary.BigEndian.Uint16(avant[i:])) + uint32(binary.BigEndian.Uint16(apres[i:]))
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	binary.BigEndian.PutUint16(somme, ^uint16(s))
}
