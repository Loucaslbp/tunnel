package aiguillage

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	icmp = 1
	// Le dernier réseau contient le DNS d'AirVPN.
	reseaux = "allowed_ip=192.168.27.64/27\nallowed_ip=192.168.1.0/24\nallowed_ip=10.0.0.0/8\n"
	nous    = "10.150.1.2 192.168.27.65 10.128.0.1"
)

var (
	vpn = netip.MustParseAddr("10.150.1.2")    // notre adresse chez AirVPN
	ici = netip.MustParseAddr("192.168.27.65") // et chez la box
	dns = netip.MustParseAddr("10.128.0.1")
	nas = netip.MustParseAddr("192.168.1.5")
	web = netip.MustParseAddr("203.0.113.9")
)

func somme(morceaux ...[]byte) uint16 {
	var s uint32
	for _, m := range morceaux {
		for i, o := range m {
			s += uint32(o) << (8 * (1 - i%2))
		}
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// controle calcule la somme de ce qui suit l'en-tête : zéro si elle y est déjà, et juste.
func controle(p []byte) uint16 {
	suite := p[int(p[0]&15)*4:]
	if p[9] == icmp {
		return somme(suite)
	}
	return somme(p[12:20], []byte{0, p[9]}, binary.BigEndian.AppendUint16(nil, uint16(len(suite))), suite)
}

// paquet fabrique un paquet IPv4 dont les sommes de contrôle sont justes.
func paquet(protocole uint8, options int, de, vers netip.Addr, donnees string) []byte {
	entete := map[uint8]int{tcp: 20, udp: 8, icmp: 8}[protocole]
	p := make([]byte, 20+options+entete)
	p[0], p[8], p[9] = byte(0x45+options/4), 64, protocole
	copy(p[source:], de.AsSlice())
	copy(p[destination:], vers.AsSlice())
	p = append(p, donnees...)
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	binary.BigEndian.PutUint16(p[10:], somme(p[:20+options]))
	suite := p[20+options:]
	binary.BigEndian.PutUint16(suite[map[uint8]int{tcp: 16, udp: 6, icmp: 2}[protocole]:], controle(p))
	return p
}

// comparer vérifie que seules les adresses ont changé, et que les sommes de contrôle sont restées justes.
func comparer(t *testing.T, quoi string, avant, apres []byte, de, vers netip.Addr) {
	t.Helper()
	if len(apres) != len(avant) || adresse(apres, source) != de || adresse(apres, destination) != vers {
		t.Fatalf("%s : %x", quoi, apres)
	}
	if somme(apres[:int(apres[0]&15)*4]) != 0 || controle(apres) != 0 {
		t.Errorf("%s : somme de contrôle fausse, %x", quoi, apres)
	}
	voulu := bytes.Clone(avant)
	copy(voulu[10:20], apres[10:20])
	if place := map[uint8]int{tcp: 16, udp: 6}[apres[9]]; place > 0 {
		place += int(apres[0]&15) * 4
		copy(voulu[place:place+2], apres[place:])
	}
	if !bytes.Equal(voulu, apres) {
		t.Errorf("%s : autre chose a changé, %x puis %x", quoi, avant, apres)
	}
}

// factice est une interface dont on choisit les paquets lus, et qui montre les paquets écrits.
type factice struct {
	lus, ecrits chan []byte
	evenements  chan tun.Event
}

func nouvelle() *factice {
	return &factice{make(chan []byte, 9), make(chan []byte, 9), make(chan tun.Event)}
}

func (f *factice) Read(paquets [][]byte, tailles []int, debut int) (int, error) {
	p, ouverte := <-f.lus
	if !ouverte {
		return 0, os.ErrClosed
	}
	tailles[0] = copy(paquets[0][debut:], p)
	return 1, nil
}

func (f *factice) Write(paquets [][]byte, debut int) (int, error) {
	for _, p := range paquets {
		f.ecrits <- bytes.Clone(p[debut:])
	}
	return len(paquets), nil
}

func (f *factice) Close() error {
	close(f.lus)
	close(f.evenements)
	return nil
}

func (f *factice) MTU() (int, error)        { return 1320, nil }
func (f *factice) Name() (string, error)    { return "factice", nil }
func (f *factice) File() *os.File           { return nil }
func (f *factice) Events() <-chan tun.Event { return f.evenements }
func (f *factice) BatchSize() int           { return 1 }

// lire donne le prochain paquet que verrait le WireGuard posé sur cette interface.
func lire(t *testing.T, i tun.Device) []byte {
	t.Helper()
	tampon, tailles := [][]byte{make([]byte, 2000)}, []int{0}
	if _, err := i.Read(tampon, tailles, 16); err != nil {
		t.Fatal(err)
	}
	return tampon[0][16 : 16+tailles[0]]
}

func attendre(t *testing.T, quoi string, d <-chan []byte) []byte {
	t.Helper()
	select {
	case p := <-d:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal(quoi + " : rien n'arrive")
		return nil
	}
}

type banc struct {
	routes Aiguillage
	tel    *factice
	airvpn tun.Device
	box    *Box
}

func nouveauBanc(t testing.TB) *banc {
	a, err := Lire(reseaux, nous)
	if err != nil {
		t.Fatal(err)
	}
	b := &banc{tel: nouvelle()}
	b.airvpn, b.box = b.routes.Derriere(b.tel), b.routes.Box()
	b.box.Ouvrir(a)
	return b
}

func TestLire(t *testing.T) {
	for _, faux := range [][2]string{
		{"allowed_ip=maison\n", nous}, {reseaux, ""}, {reseaux, "10.150.1.2"}, {reseaux, "fd7d::2 192.168.27.65"},
		{reseaux, "10.150.1.2 fd7d::2"}, {reseaux, "10.150.1.2 192.168.27.65 dns"},
	} {
		if a, err := Lire(faux[0], faux[1]); err == nil {
			t.Errorf("%q accepté : %+v", faux, a)
		}
	}
}

func TestAller(t *testing.T) {
	b := nouveauBanc(t)
	for _, protocole := range []uint8{tcp, udp, icmp} {
		for _, options := range []int{0, 8} {
			for _, donnees := range []string{"", "maison", "impair."} {
				p := paquet(protocole, options, vpn, nas, donnees)
				b.tel.lus <- p
				if reste := lire(t, b.airvpn); len(reste) != 0 {
					t.Errorf("parti aussi chez AirVPN : %x", reste)
				}
				comparer(t, fmt.Sprint(protocole, options, donnees), p, lire(t, b.box), ici, nas)
			}
		}
	}
	ipv6 := append([]byte{0x60, 0, 0, 0, 0, 0, udp, 64}, make([]byte, 32)...)
	for quoi, p := range map[string][]byte{
		"Internet": paquet(tcp, 0, vpn, web, "a"), "DNS d'AirVPN": paquet(udp, 0, vpn, dns, "a"),
		"autre source": paquet(udp, 0, web, nas, "a"), "IPv6": ipv6,
	} {
		b.tel.lus <- p
		if !bytes.Equal(lire(t, b.airvpn), p) || len(b.box.file) != 0 {
			t.Errorf("%s : doit rester chez AirVPN", quoi)
		}
	}
	if b.routes.Maison(dns) || b.routes.Maison(web) || !b.routes.Maison(nas) {
		t.Error("seul le NAS est à la maison")
	}
}

func TestRetour(t *testing.T) {
	b := nouveauBanc(t)
	devant := func(p []byte) []byte { return append(make([]byte, 16), p...) }
	bon := paquet(tcp, 0, nas, ici, "maison")
	lot := [][]byte{
		devant(paquet(tcp, 0, web, ici, "pas de la maison")), devant(paquet(udp, 0, dns, ici, "faux DNS")),
		devant(bon), devant(paquet(tcp, 0, nas, vpn, "pas à nous")), devant(nil), devant(make([]byte, 40)),
	}
	if _, err := b.box.Write(lot, 16); err != nil {
		t.Fatal(err)
	}
	comparer(t, "retour", bon, <-b.tel.ecrits, nas, vpn)
	if len(b.tel.ecrits) != 0 {
		t.Errorf("de trop : %x", <-b.tel.ecrits)
	}
}

func TestSommeUdp(t *testing.T) {
	sans := paquet(udp, 0, vpn, nas, "ab")
	sans[26], sans[27] = 0, 0
	remplacer(sans, source, ici)
	if sans[26]|sans[27] != 0 {
		t.Error("une somme absente doit le rester")
	}
	pleines := 0
	for n := range 1 << 16 { // une somme qui tombe à zéro s'écrit 0xffff, car zéro veut dire « absente »
		p := paquet(udp, 0, vpn, nas, string([]byte{byte(n >> 8), byte(n)}))
		if p[26]|p[27] == 0 {
			continue
		}
		remplacer(p, source, ici)
		if p[26]|p[27] == 0 || controle(p) != 0 {
			t.Fatalf("%x", p)
		}
		if p[26]&p[27] == 255 {
			pleines++
		}
	}
	if pleines == 0 {
		t.Error("le cas n'a pas été essayé")
	}
}

func TestFragments(t *testing.T) {
	for _, protocole := range []uint8{tcp, udp} {
		entier := paquet(protocole, 0, vpn, nas, "le début de la phrase, et sa fin")
		coupe := 20 + 24
		premier, second := bytes.Clone(entier[:coupe]), append(bytes.Clone(entier[:20]), entier[coupe:]...)
		binary.BigEndian.PutUint16(premier[6:], 1<<13)
		binary.BigEndian.PutUint16(second[6:], 24/8)
		suite := bytes.Clone(second[20:])
		for _, p := range [][]byte{premier, second} {
			p[10], p[11] = 0, 0
			binary.BigEndian.PutUint16(p[10:], somme(p[:20]))
			remplacer(p, source, ici)
			if somme(p[:20]) != 0 {
				t.Error("somme de contrôle IP fausse")
			}
		}
		if !bytes.Equal(second[20:], suite) {
			t.Error("dans la suite, il n'y a que des données")
		}
		if controle(append(premier, second[20:]...)) != 0 {
			t.Error("somme de contrôle fausse, une fois les morceaux réunis")
		}
	}
}

func TestMalformes(t *testing.T) {
	b := nouveauBanc(t)
	for _, protocole := range []uint8{tcp, udp, icmp} {
		for n := range 60 {
			p := paquet(protocole, 8, vpn, nas, "")
			if pris := b.box.prendre(p[:min(n, len(p))]); pris != (n >= 28) {
				t.Errorf("%d octets : %v", n, pris)
			}
			p = paquet(protocole, 8, nas, ici, "")
			b.box.Write([][]byte{p[:min(n, len(p))]}, 0)
			if ecrits := len(b.tel.ecrits); ecrits != map[bool]int{true: 1}[n >= 28] {
				t.Errorf("%d octets : %d écrits", n, ecrits)
			}
			for len(b.tel.ecrits) > 0 {
				<-b.tel.ecrits
			}
		}
	}
}

func TestFileBornee(t *testing.T) {
	b := nouveauBanc(t)
	for range 3 * attente {
		if !b.box.prendre(paquet(udp, 0, vpn, nas, "")) {
			t.Fatal("un paquet de trop se perd, il ne part pas chez AirVPN")
		}
	}
	if len(b.box.file) != attente {
		t.Errorf("%d paquets en file", len(b.box.file))
	}
}

func TestFermeture(t *testing.T) {
	b := nouveauBanc(t)
	fini := make(chan error)
	go func() {
		_, err := b.box.Read([][]byte{make([]byte, 2000)}, []int{0}, 16)
		fini <- err
	}()
	time.Sleep(10 * time.Millisecond)
	b.box.Close()
	b.box.Close()
	if err := <-fini; !errors.Is(err, os.ErrClosed) {
		t.Error(err)
	}
	if _, ouvert := <-b.box.Events(); ouvert {
		t.Error("WireGuard attend la fin des évènements")
	}
	p := paquet(tcp, 0, vpn, nas, "")
	b.tel.lus <- p
	if !bytes.Equal(lire(t, b.airvpn), p) || b.routes.Maison(nas) {
		t.Error("fermée, la maison n'a plus de chemin à elle")
	}
	// Une box fermée après son remplacement laisse la nouvelle ouverte.
	ancienne, nouvelle := b.routes.Box(), b.routes.Box()
	ancienne.Ouvrir(b.box.adresses)
	nouvelle.Ouvrir(b.box.adresses)
	ancienne.Close()
	if !b.routes.Maison(nas) {
		t.Error("la nouvelle box est fermée")
	}
}

// TestBoutEnBout relie deux vrais WireGuard : celui du téléphone, sur l'aiguillage, et celui d'une box.
func TestBoutEnBout(t *testing.T) {
	b := nouveauBanc(t)
	var privees, publiques [2]string
	for i := range 2 {
		cle, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		privees[i], publiques[i] = fmt.Sprintf("%x", cle.Bytes()), fmt.Sprintf("%x", cle.PublicKey().Bytes())
	}
	lancer := func(i tun.Device, config string) *device.Device {
		d := device.NewDevice(i, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, ""))
		if err := errors.Join(d.Up(), d.IpcSet(config)); err != nil {
			t.Fatal(err)
		}
		return d
	}
	maison := nouvelle()
	libre, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	point := libre.LocalAddr().(*net.UDPAddr)
	libre.Close()
	box := lancer(maison, fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n", privees[1], point.Port, publiques[0], ici,
	))
	defer box.Close()
	tel := lancer(b.box, fmt.Sprintf(
		"private_key=%s\npublic_key=%s\n%sendpoint=%s\n", privees[0], publiques[1], reseaux, point,
	))
	defer tel.Close()

	interieure := b.tel
	for _, quand := range []string{"première interface", "après un changement d'interface"} {
		aller, retour := paquet(tcp, 0, vpn, nas, "bonjour"), paquet(tcp, 0, nas, ici, "maison")
		interieure.lus <- aller
		if len(lire(t, b.airvpn)) != 0 {
			t.Error("parti aussi chez AirVPN")
		}
		comparer(t, quand, aller, attendre(t, quand, maison.ecrits), ici, nas)
		maison.lus <- retour
		comparer(t, quand, retour, attendre(t, quand, interieure.ecrits), nas, vpn)
		interieure = nouvelle()
		b.airvpn = b.routes.Derriere(interieure)
	}
}

// FuzzRemplacer : quoi qu'il arrive, pas de plantage, et une somme juste reste juste.
func FuzzRemplacer(f *testing.F) {
	for _, protocole := range []uint8{tcp, udp, icmp} {
		f.Add(paquet(protocole, 0, vpn, nas, "maison"))
		f.Add(paquet(protocole, 8, nas, ici, "impair."))
	}
	b := nouveauBanc(f)
	b.routes.Derriere(rien{})
	f.Fuzz(func(t *testing.T, p []byte) {
		avant := bytes.Clone(p)
		if b.box.prendre(p) {
			o := <-b.box.file
			juste := somme(avant[:int(avant[0]&15)*4]) == 0
			if len(o) != len(avant) || juste && somme(o[:int(o[0]&15)*4]) != 0 {
				t.Errorf("%x puis %x", avant, o)
			}
		}
		if !bytes.Equal(p, avant) {
			t.Error("l'original a changé")
		}
		b.box.Write([][]byte{p}, 0)
	})
}

type rien struct{ tun.Device }

func (rien) Write(paquets [][]byte, _ int) (int, error) { return len(paquets), nil }
