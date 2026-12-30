package filtre

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	coupee = 10001
	autre  = 10002
)

var (
	ici4, la4 = netip.MustParseAddr("10.150.1.2"), netip.MustParseAddr("203.0.113.9")
	ici6, la6 = netip.MustParseAddr("fd7d::2"), netip.MustParseAddr("2001:db8::9")
	nas       = netip.MustParseAddr("192.168.1.5") // joint par la box
)

// v4 fabrique un paquet IPv4. options se place entre l'en-tête et la suite, par blocs de 4 octets.
func v4(protocole uint8, options int, suite []byte) []byte {
	p := make([]byte, 20+options)
	p[0], p[9] = byte(0x45+options/4), protocole
	copy(p[12:], ici4.AsSlice())
	copy(p[16:], la4.AsSlice())
	return append(p, suite...)
}

// v6 fabrique un paquet IPv6. premier est le numéro de l'en-tête qui suit.
func v6(premier uint8, suites ...[]byte) []byte {
	p := make([]byte, 40)
	p[0], p[6] = 0x60, premier
	copy(p[8:], ici6.AsSlice())
	copy(p[24:], la6.AsSlice())
	for _, s := range suites {
		p = append(p, s...)
	}
	return p
}

func segment(source, destination uint16, drapeaux uint8) []byte {
	s := make([]byte, 20)
	binary.BigEndian.PutUint16(s, source)
	binary.BigEndian.PutUint16(s[2:], destination)
	s[13] = drapeaux
	return s
}

func datagramme(source, destination uint16) []byte { return segment(source, destination, 0)[:8] }

// extension fabrique un en-tête IPv6 de 8 octets et plus, qui annonce le suivant.
func extension(suivant uint8, blocs uint8) []byte {
	e := make([]byte, 8+8*int(blocs))
	e[0], e[1] = suivant, blocs
	return e
}

func fragment6(suivant uint8, position, encore uint16) []byte {
	e := extension(suivant, 0)
	binary.BigEndian.PutUint16(e[2:], position<<3|encore)
	copy(e[4:], []byte{1, 2, 3, 4})
	return e
}

func fragment4(p []byte, position, encore uint16) []byte {
	binary.BigEndian.PutUint16(p[4:], 77)
	binary.BigEndian.PutUint16(p[6:], encore<<13|position)
	return p
}

func TestLire(t *testing.T) {
	vers := func(a netip.Addr, port uint16) netip.AddrPort { return netip.AddrPortFrom(a, port) }
	tcp4 := connexion{tcp, vers(ici4, 4000), vers(la4, 443)}
	udp4 := connexion{udp, vers(ici4, 4000), vers(la4, 443)}
	tcp6 := connexion{tcp, vers(ici6, 4000), vers(la6, 443)}
	udp6 := connexion{udp, vers(ici6, 4000), vers(la6, 443)}
	suite4 := connexion{fragment, vers(ici4, 0), vers(la4, 77)}
	suite6 := connexion{fragment, vers(ici6, 0x0102), vers(la6, 0x0304)}
	seg, dat := segment(4000, 443, syn), datagramme(4000, 443)
	for nom, essai := range map[string]struct {
		octets []byte
		voulu  paquet
	}{
		"TCP v4":              {v4(tcp, 0, seg), paquet{connexion: tcp4, drapeaux: syn}},
		"TCP v4 avec options": {v4(tcp, 40, seg), paquet{connexion: tcp4, drapeaux: syn}},
		"UDP v4":              {v4(udp, 0, dat), paquet{connexion: udp4}},
		"premier fragment v4": {fragment4(v4(udp, 0, dat), 0, 1), paquet{connexion: udp4, suite: suite4}},
		"fragment v4":         {fragment4(v4(udp, 0, dat), 9, 1), paquet{connexion: suite4}},
		"dernier fragment v4": {fragment4(v4(udp, 0, nil), 9, 0), paquet{connexion: suite4}},
		"TCP v6":              {v6(tcp, seg), paquet{connexion: tcp6, drapeaux: syn}},
		"UDP v6":              {v6(udp, dat), paquet{connexion: udp6}},
		"UDP v6, 3 extensions": {
			v6(0, extension(60, 0), extension(43, 2), extension(udp, 1), dat), paquet{connexion: udp6},
		},
		"TCP v6, authentifié": {v6(51, extension(tcp, 1)[:12], seg), paquet{connexion: tcp6, drapeaux: syn}},
		"premier fragment v6": {
			v6(60, extension(44, 0), fragment6(udp, 0, 1), dat), paquet{connexion: udp6, suite: suite6},
		},
		"fragment v6":            {v6(60, extension(44, 0), fragment6(udp, 9, 1), dat), paquet{connexion: suite6}},
		"fragment v6 en un seul": {v6(44, fragment6(udp, 0, 0), dat), paquet{connexion: udp6}},
	} {
		p, lisible := lire(essai.octets)
		if !lisible || p != essai.voulu {
			t.Errorf("%s : %v %+v", nom, lisible, p)
		}
		// Coupé n'importe où avant la fin des ports, il est refusé.
		if p.protocole != fragment {
			for n := range essai.octets {
				if _, lisible := lire(essai.octets[:n]); lisible {
					t.Errorf("%s : lisible avec %d octets", nom, n)
				}
			}
		}
	}
	court := v4(tcp, 0, seg)
	court[0] = 0x44
	for nom, octets := range map[string][]byte{
		"en-tête trop court": court, "version 5": append([]byte{0x55}, seg...), "zéros": make([]byte, 60),
		"extension trop longue": v6(0, extension(udp, 0), dat)[:41],
		"extension sans fin":    v6(0, []byte{0, 255, 0, 0, 0, 0, 0, 0}, dat),
	} {
		if p, lisible := lire(octets); lisible {
			t.Errorf("%s : lu comme %+v", nom, p)
		}
	}
}

// interfaceFactice rend un paquet par lecture, derrière 16 octets, comme pour WireGuard.
type interfaceFactice struct {
	tun.Device
	octets []byte
	ecrits [][]byte
}

func (i *interfaceFactice) Read(paquets [][]byte, tailles []int, debut int) (int, error) {
	tailles[0] = copy(paquets[0][debut:], i.octets)
	return 1, nil
}

func (i *interfaceFactice) Write(paquets [][]byte, debut int) (int, error) {
	i.ecrits = append(i.ecrits, paquets[0][debut:])
	return 1, nil
}

type banc struct {
	*testing.T
	filtre    Filtre
	interieur interfaceFactice
	exterieur tun.Device
	applis    map[uint16]int // par port local
	questions int
	port      uint16 // port distant de la dernière question
}

func nouveauBanc(t *testing.T, applis map[uint16]int) *banc {
	b := &banc{T: t, applis: applis}
	b.filtre.Maison = func(a netip.Addr) bool { return a == nas }
	b.filtre.Proprietaire = func(_ uint8, source, destination netip.AddrPort) int {
		b.questions++
		b.port = destination.Port()
		if uid, connu := b.applis[source.Port()]; connu {
			return uid
		}
		return -1
	}
	b.exterieur = b.filtre.Devant(&b.interieur)
	return b
}

// attendre envoie un paquet, et vérifie s'il passe et combien de fois Android a été interrogé.
func (b *banc) attendre(quoi string, octets []byte, passe bool, questions int) {
	b.Helper()
	b.interieur.octets, b.questions = octets, 0
	tampon, tailles := [][]byte{make([]byte, 2000)}, []int{0}
	if _, err := b.exterieur.Read(tampon, tailles, 16); err != nil {
		b.Fatal(err)
	}
	if voulu := map[bool]int{true: len(octets)}[passe]; tailles[0] != voulu || b.questions != questions {
		b.Errorf("%s : %d octets sur %d, %d questions", quoi, tailles[0], len(octets), b.questions)
	}
}

func TestCouper(t *testing.T) {
	b := nouveauBanc(t, map[uint16]int{1: coupee, 2: autre, 3: 0})
	pour := func(port uint16, drapeaux uint8) []byte { return v4(tcp, 0, segment(port, 443, drapeaux)) }
	b.attendre("rien de coupé, rien à demander", pour(1, syn), true, 0)

	b.filtre.Couper([]int{coupee})
	b.attendre("connexion ouverte avant", pour(1, ack), false, 1)
	b.attendre("elle reste coupée", pour(1, ack), false, 0)
	b.attendre("l'autre appli", pour(2, syn), true, 1)
	b.attendre("elle continue", pour(2, ack), true, 0)
	b.applis[2] = coupee
	b.attendre("son port, repris par l'appli coupée", pour(2, syn), false, 1)

	b.attendre("connexion reçue", pour(1, syn|ack), false, 1)
	if b.port != 0 {
		t.Error("il faut chercher l'appli qui attend sur ce port")
	}
	b.attendre("le système ouvre", pour(3, syn), true, 1)
	b.filtre.Couper([]int{coupee})
	b.attendre("connexion abandonnée par son appli", pour(3, ack), false, 1)
	b.attendre("inconnu", pour(4, ack), false, 1)
	b.attendre("toujours inconnu", pour(4, ack), false, 1)

	b.attendre("un ping", v4(1, 0, make([]byte, 8)), true, 0)
	b.attendre("illisible", make([]byte, 50), false, 0)
	b.filtre.Couper(nil)
	b.attendre("tout est rétabli", pour(1, ack), true, 0)
}

func TestUdp(t *testing.T) {
	b := nouveauBanc(t, map[uint16]int{1: coupee, 2: autre})
	b.filtre.Couper([]int{coupee})
	pour := func(port, distant uint16) []byte { return v6(udp, datagramme(port, distant)) }
	b.attendre("coupée", pour(1, 443), false, 1)
	b.attendre("autre", pour(2, 443), true, 1)
	b.attendre("même port, autre adresse", pour(2, 500), true, 0)
	b.applis[2] = coupee
	for c, v := range b.filtre.etat.Load().connues {
		v.rendu = v.rendu.Add(-revoir)
		b.filtre.etat.Load().connues[c] = v
	}
	b.attendre("vérifié à nouveau", pour(2, 443), false, 1)

	dns := v4(udp, 0, datagramme(1, 53))
	b.attendre("un DNS public n'a pas de passe-droit", dns, false, 1)
	copy(dns[16:], []byte{10, 128, 0, 1})
	b.attendre("le DNS du VPN répond à tous", dns, true, 0)
	copy(dns[16:], nas.AsSlice())
	b.attendre("celui de la maison, non", dns, false, 0)
}

func TestFragments(t *testing.T) {
	b := nouveauBanc(t, map[uint16]int{1: coupee, 2: autre})
	b.filtre.Couper([]int{coupee})
	for port, passe := range map[uint16]bool{1: false, 2: true} {
		b.attendre("fragment sans le premier", fragment4(v4(udp, 0, make([]byte, 8)), 9, 0), false, 0)
		b.attendre("premier fragment", fragment4(v4(udp, 0, datagramme(port, 443)), 0, 1), passe, 1)
		b.attendre("la suite", fragment4(v4(udp, 0, make([]byte, 8)), 9, 0), passe, 0)
		b.filtre.Couper([]int{coupee})
	}
	b.attendre("grand ping", v6(44, fragment6(58, 0, 1), make([]byte, 8)), true, 0)
	b.attendre("sa suite", v6(44, fragment6(58, 9, 0), make([]byte, 8)), true, 0)
}

func TestMemoireBornee(t *testing.T) {
	b := nouveauBanc(t, map[uint16]int{})
	b.filtre.Couper([]int{coupee})
	for port := range uint16(5 * memoire) {
		b.applis[port] = autre
		b.attendre("connexion", v4(tcp, 0, segment(port, 443, syn)), true, 1)
	}
	if n := len(b.filtre.etat.Load().connues); n > memoire {
		t.Errorf("%d connexions retenues", n)
	}
}

// Une appli qui se fait refuser des milliers de fois ne doit pas faire oublier celles qui marchent.
func TestMemoirePleine(t *testing.T) {
	b := nouveauBanc(t, nil)
	envoyer := func(port, distant uint16, drapeaux uint8, recu uint32) {
		s := segment(port, distant, drapeaux)
		binary.BigEndian.PutUint32(s[8:], recu)
		b.attendre("connexion", v4(tcp, 0, s), true, 0)
	}
	ouvrir := func(combien int, distant uint16) {
		for port := range uint16(combien) {
			envoyer(port, distant, syn, 0)
			envoyer(port, distant, ack, 70000)
		}
	}
	retenue := func(port, distant uint16) bool {
		s, _ := lire(v4(tcp, 0, segment(port, distant, syn)))
		return b.filtre.ouvertes[s.connexion].recu == 70000
	}
	ouvrir(1, 5228) // les notifications, qui se taisent ensuite
	for port := range uint16(5 * memoire) {
		envoyer(port, 443, syn, 0)
	}
	ouvrir(memoire/2, 80)
	if !retenue(0, 5228) || !retenue(0, 80) {
		t.Error("une connexion qui marche est oubliée")
	}
	ouvrir(2*memoire, 81)
	if n := len(b.filtre.ouvertes); n > memoire || retenue(0, 5228) || !retenue(2*memoire-1, 81) {
		t.Errorf("%d connexions, et la plus ancienne devait partir", n)
	}
}

func TestRompre(t *testing.T) {
	b := nouveauBanc(t, map[uint16]int{1: coupee})
	b.filtre.Couper([]int{coupee})
	b.attendre("coupée, donc pas à rompre", v4(tcp, 0, segment(1, 443, syn)), false, 1)
	b.filtre.Couper(nil)
	envoyer := func(port uint16, drapeaux uint8, recu uint32) {
		for _, fabrique := range []func([]byte) []byte{
			func(s []byte) []byte { return v4(tcp, 0, s) }, func(s []byte) []byte { return v6(tcp, s) },
		} {
			s := segment(port, 443, drapeaux)
			binary.BigEndian.PutUint32(s[8:], recu)
			b.attendre("connexion", fabrique(s), true, 0)
		}
	}
	envoyer(2, syn, 0)
	envoyer(2, ack, 70000)
	envoyer(2, ack, 80000)
	envoyer(3, syn, 0)
	envoyer(3, fin|ack, 5)
	envoyer(3, ack, 6) // déjà finie
	versNas := v4(tcp, 0, segment(4, 443, syn))
	copy(versNas[16:], nas.AsSlice())
	b.attendre("par la box, donc pas à rompre", versNas, true, 0)
	b.filtre.Rompre()
	if len(b.interieur.ecrits) != 2 {
		t.Fatalf("%d connexions rompues", len(b.interieur.ecrits))
	}
	for _, octets := range b.interieur.ecrits {
		p, lisible := lire(octets)
		ici, la, entete := ici4, la4, 20
		if p.source.Addr().Is6() {
			ici, la, entete = ici6, la6, 40
		} else if controle(octets[:20]) != 0 {
			t.Error("somme de contrôle IP fausse")
		}
		voulu := connexion{tcp, netip.AddrPortFrom(la, 443), netip.AddrPortFrom(ici, 2)}
		if !lisible || p.connexion != voulu || p.drapeaux != rst || binary.BigEndian.Uint32(octets[entete+4:]) != 80000 {
			t.Errorf("%+v", p)
		}
		if controle(la.AsSlice(), ici.AsSlice(), []byte{0, tcp, 0, 20}, octets[entete:]) != 0 {
			t.Error("somme de contrôle TCP fausse")
		}
	}

	// Des données venaient d'arriver : Android refuse notre numéro, et le paquet qu'il envoie donne le bon.
	raccroches := func(quoi string, drapeaux uint8, passe bool, voulu ...uint32) {
		t.Helper()
		b.interieur.ecrits = nil
		s := segment(2, 443, drapeaux)
		binary.BigEndian.PutUint32(s[8:], 90000)
		b.attendre(quoi, v4(tcp, 0, s), passe, 0)
		var obtenu []uint32
		for _, octets := range b.interieur.ecrits {
			obtenu = append(obtenu, binary.BigEndian.Uint32(octets[24:]))
		}
		if !slices.Equal(obtenu, voulu) {
			t.Errorf("%s : %d", quoi, obtenu)
		}
	}
	raccroches("numéro refusé", ack, false, 90000)
	raccroches("fin d'une connexion rompue", fin|ack, false, 90000)
	raccroches("l'appli raccroche aussi", rst, false)
	raccroches("nouvelle connexion, même port", syn, true)
	raccroches("elle marche", ack, true)

	b.interieur.ecrits = nil
	b.filtre.Rompre()
	if len(b.interieur.ecrits) != 1 {
		t.Errorf("la nouvelle seulement, pas %d", len(b.interieur.ecrits))
	}
	b.filtre.Rompre()
	if len(b.interieur.ecrits) != 1 || len(b.filtre.ouvertes) != 1 {
		t.Errorf("il ne reste que celle du NAS, pas %d", len(b.filtre.ouvertes))
	}
}

func FuzzPasse(f *testing.F) {
	for _, p := range [][]byte{
		v4(tcp, 8, segment(1, 443, syn)), fragment4(v4(udp, 0, datagramme(1, 53)), 0, 1),
		v6(0, extension(51, 1), extension(44, 0), fragment6(tcp, 0, 1), segment(1, 443, ack)),
	} {
		f.Add(p)
	}
	uid := 0
	filtre := Filtre{
		Proprietaire: func(uint8, netip.AddrPort, netip.AddrPort) int { return uid },
		Maison:       func(a netip.Addr) bool { return a == nas },
	}
	filtre.Devant(nil)
	filtre.Couper([]int{coupee})
	f.Fuzz(func(t *testing.T, octets []byte) {
		e := filtre.etat.Load()
		p, lisible := lire(octets)
		clear(e.connues)
		uid = coupee
		if filtre.passe(octets) && (!lisible || p.destination.Port() != 53 && (p.protocole == tcp || p.protocole == udp)) {
			t.Errorf("une appli coupée passe : %+v", p)
		}
		clear(e.connues)
		uid = autre
		if !filtre.passe(octets) && lisible && p.protocole != fragment {
			t.Errorf("une autre appli est coupée : %+v", p)
		}
	})
}

func BenchmarkRead(b *testing.B) {
	for nom, uids := range map[string][]int{"vide": nil, "coupee": {coupee}} {
		b.Run(nom, func(b *testing.B) {
			filtre := Filtre{Proprietaire: func(uint8, netip.AddrPort, netip.AddrPort) int { return autre }}
			filtre.Couper(uids)
			exterieur := filtre.Devant(&interfaceFactice{octets: v4(tcp, 0, segment(1, 443, ack))})
			tampon, tailles := [][]byte{make([]byte, 2000)}, []int{0}
			for range b.N {
				exterieur.Read(tampon, tailles, 16)
			}
		})
	}
}
