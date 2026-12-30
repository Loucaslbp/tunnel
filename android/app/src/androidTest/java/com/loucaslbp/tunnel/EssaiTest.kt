package com.loucaslbp.tunnel

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.content.IntentFilter
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.RouteInfo
import android.net.VpnService
import android.os.Bundle
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.Settings
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.concurrent.thread

// Dans les réglages d'Android
private const val PERMANENT = "Always-on VPN"
private const val BLOCAGE = "Block connections without VPN"

// Ce que répondent, en TCP puis en UDP, les serveurs joints par le VPN (A, et 6 en IPv6) et en direct (D)
private const val PAR_LE_VPN = "A6A6"
private const val EN_DIRECT = "DD"

private const val BOX = "fe80::224:d4ff:fe12:3456" // l'adresse IPv6 locale d'une box

/** Lancé par outils/essai_android.sh, avec un vrai serveur WireGuard sur la machine hôte. */
@RunWith(AndroidJUnit4::class)
class EssaiTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext.applicationContext
    private val telephone = UiDevice.getInstance(instrumentation)
    private val conf = lireArgument("conf")
    private val confBox = lireArgument("box")
    private val hote = Serveur("Essai", "Zurich", "10.0.2.2", 31, "ch")
    private val autre = hote.copy(ip = InstrumentationRegistry.getArguments().getString("autre")!!)
    private val cobaye = instrumentation.context.packageName // l'app d'essai, qui a son uid et droit à Internet

    private fun lireArgument(nom: String) =
        String(Base64.decode(InstrumentationRegistry.getArguments().getString(nom), Base64.DEFAULT))

    private fun attendre(quoi: String, secondes: Int = 15, condition: () -> Boolean) {
        val fin = SystemClock.elapsedRealtime() + secondes * 1000
        while (!condition()) {
            if (SystemClock.elapsedRealtime() > fin) fail("$quoi : trop long. ${Vpn.etat.value}, ${Vpn.lieu.value}")
            Thread.sleep(100)
        }
    }

    private fun joindre(ip: String, port: Int): String? = try {
        Socket().use {
            it.connect(InetSocketAddress(ip, port), 2000)
            it.soTimeout = 2000
            if (port == 80) String(it.getInputStream().readNBytes(1)).ifEmpty { null } else "ouvert"
        }
    } catch (_: java.io.IOException) {
        null
    }

    /** Un ping comme un autre, sans contourner le VPN. */
    private fun pingOrdinaire() =
        ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "2", "10.0.2.2").start().waitFor() == 0

    private fun photo(nom: String) {
        Thread.sleep(1500)
        telephone.executeShellCommand("screencap -p /sdcard/Download/tunnel-$nom.png")
    }

    private fun ouvrirApp() {
        app.startActivity(
            Intent(app, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
        )
        trouver(By.desc("Réglages"))
    }

    /** Ouvre le panneau des réglages, et touche une ligne. */
    private fun choisir(reglage: String) {
        trouver(By.desc("Réglages")).click()
        toucher(reglage)
    }

    private fun trouver(quoi: BySelector): UiObject2 {
        telephone.wait(Until.findObject(quoi), 40_000)?.let { return it }
        photo("0-echec")
        val vue = ByteArrayOutputStream().also(telephone::dumpWindowHierarchy).toString("UTF-8")
        throw AssertionError("$quoi introuvable. À l'écran : " + Regex("""(package|text)="([^"]+)"""").findAll(vue)
            .map { it.groupValues[2] }.distinct().joinToString())
    }

    private fun voir(texte: String, contient: Boolean = false) {
        trouver(if (contient) By.textContains(texte) else By.text(texte))
    }

    private fun toucher(texte: String) = trouver(By.text(texte)).click()

    /** Touche « Scanner le QR code », et fait comme si la caméra avait lu ce texte. */
    private fun scanner(texte: String) {
        val lu = Instrumentation.ActivityResult(Activity.RESULT_OK, Intent().putExtra("SCAN_RESULT", texte))
        val camera = instrumentation.addMonitor("com.journeyapps.barcodescanner.CaptureActivity", lu, true)
        toucher("Scanner le QR code")
        attendre("scanner ouvert", 5) { camera.hits > 0 }
        instrumentation.removeMonitor(camera)
    }

    /** Un essai raté ne laisse rien au suivant : ni tunnel ouvert, ni réglage d'Android. */
    @Before
    fun preparer() {
        Reglages(app).run {
            coupees = emptySet(); acces = Acces.JAMAIS; maisons = emptyMap(); box = null; parLaBox = false
        }
        if (app.packageName in telephone.executeShellCommand("settings get secure always_on_vpn_app"))
            reglerAndroid(PERMANENT, false)
        fermer()
    }

    /** Sinon, l'app rouvrirait le tunnel après sa mise à jour, qu'outils/essai_android.sh essaie juste après. */
    @After
    fun ranger() = fermer()

    private fun fermer() {
        Vpn.deconnecter()
        attendre("déconnexion") { !Vpn.etat.value.connecte && Vpn.etat.value.occupe == null }
    }

    private fun connecter(serveur: Serveur = hote) {
        Vpn.connecter(serveur)
        Thread.sleep(500)
        // Le faux AirVPN est lui-même sur le réseau local : avec cet accès, il ne peut pas confirmer l'IP.
        attendre("connexion") {
            Vpn.etat.value.run { connecte && occupe == null && (ip != null || local) }
        }
    }

    private fun surLeDisque() = File(app.dataDir, "shared_prefs/tunnel.xml").readText()

    @Test
    fun clesChiffreesSurLeTelephone() {
        val coffre = Coffre.chiffrer("secret")
        assertEquals("secret", Coffre.dechiffrer(coffre))
        assertNull(Coffre.dechiffrer(coffre.dropLast(6) + "AAAAAA"))
        Reglages(app).conf = Configs.lire(conf)
        val fichier = surLeDisque()
        val cle = Regex("PrivateKey = (\\S+)").find(conf)!!.groupValues[1]
        assertTrue("config" in fichier || "conf" in fichier)
        assertFalse("clé en clair sur le disque", cle in fichier)
    }

    @Test
    fun configsRefusees() {
        for (mauvaise in listOf("", "bonjour", conf.replace("PrivateKey", "Inconnu"),
            conf + "\nPostUp = reboot", conf.replace("airdns.org", "exemple.fr"))) {
            try {
                Configs.lire(mauvaise)
                fail("acceptée : $mauvaise")
            } catch (_: Erreur) {
            }
        }
    }

    /** Même format que FREEBOX, dans linux/tests/test_tunnel.py. */
    @Test
    fun configsDeBox() {
        fun reseaux(annonces: String) =
            Configs.lireBox(confBox.replace(Regex("AllowedIPs = .*"), "AllowedIPs = $annonces"))
                .peers.single().allowedIps.map { it.toString() }
        val siens = listOf("192.168.27.64/27", "192.168.77.0/24")
        assertEquals("sans le reste d'Internet", siens, reseaux("0.0.0.0/0, " + siens.joinToString()))
        assertEquals("aucun nommé", listOf("192.168.1.0/24", "192.168.27.65/24"), reseaux("0.0.0.0/0, ::/0"))
        assertEquals(
            "rien de public", listOf("10.0.0.0/8", "172.16.0.0/12"),
            reseaux("8.8.8.0/24, 192.0.0.0/8, 10.0.0.0/8, 172.0.0.0/8, 172.16.0.0/12, 10.0.0.0/7, fd00::/8")
        )
        val box = Configs.lireBox(confBox.replace("10.0.2.2", "maison.exemple.fr").replace("alive = 0", "alive = 25"))
        assertEquals("maison.exemple.fr", box.peers.single().endpoint.get().host)
        assertFalse("ni DNS, ni paquets réguliers", Regex("DNS|Keepalive") in box.toWgQuickString())
        for (mauvaise in listOf("", "bonjour", conf, confBox.replace("PrivateKey", "Inconnu"),
            confBox.replace("192.168.27.65/32", "fd00::2/128"), confBox.replace(Regex("Endpoint.*"), ""))) {
            try {
                Configs.lireBox(mauvaise)
                fail("acceptée : $mauvaise")
            } catch (_: Erreur) {
            }
        }
        val reglages = Reglages(app)
        reglages.box = box
        assertEquals("relue telle quelle", box.toWgQuickString(), reglages.box?.toWgQuickString())
        val cle = Regex("PrivateKey = (\\S+)").find(confBox)!!.groupValues[1]
        assertFalse("clé en clair sur le disque", cle in surLeDisque())
    }

    /** Fichier créé par l'app Linux. */
    @Test
    fun partageChiffreAvecLinux() {
        val fichier = """{ "format": "tunnel-chiffre-1", "tours": 600000, "sel": "zqCPLfI9UdGoshHj2XXE8g==", "iv": "tPG/9GVOzygxds04", "donnees": "FTLNzOjZsAiScZ+luEvBeOCvtWVDBU5JxdDirCsnDsNH1A==" }"""
        assertTrue(Partage.estChiffre(fichier))
        assertEquals("bonjour le partage", Partage.dechiffrer(fichier, " K7WQ 9mzt-abcd-efgh-2345 "))
        try {
            Partage.dechiffrer(fichier, "faux")
            fail("mauvais mot de passe accepté")
        } catch (e: Erreur) {
            assertEquals("Mot de passe incorrect.", e.message)
        }
    }

    /** Mêmes cas que linux/tests/test_tunnel.py. */
    @Test
    fun classement() {
        val bruxelles = Serveur("Mebsuta", "Brussels", "192.0.2.1", 96, "be", 31)
        val londres = Serveur("Baiduri", "London", "192.0.2.2", 36, "gb", 6391)
        val riga = Serveur("Hunor", "Riga", "192.0.2.3", 14, "lv", 8555)
        val pings = mapOf("be/Brussels" to 14, "gb/London" to 19, "lv/Riga" to 47)
        fun ordre(tri: Tri) = listOf(bruxelles, riga, londres).sortedBy { rang(it, tri, pings) }.map { it.nom }
        assertEquals(listOf("Baiduri", "Hunor", "Mebsuta"), ordre(Tri.CONSEIL))
        assertEquals("Hunor", ordre(Tri.DEBIT).first())
        assertEquals("Hunor", ordre(Tri.CHARGE).first())
        assertEquals("Mebsuta", ordre(Tri.PING).first())
        assertEquals(Qualite.EXCELLENT, qualite(londres, 19))
        assertEquals(Qualite.SATURE, qualite(bruxelles, 14))
        assertEquals(Qualite.LOIN, qualite(londres, 235))
        assertNull(qualite(londres, null))
        val pays = Pays("gb", "Royaume-Uni", "United Kingdom", true, listOf(londres, londres.copy(nom = "Autre", libre = 300)))
        assertEquals("Autre", pays.meilleur(Tri.CONSEIL, pings, setOf("Baiduri")).nom)
        assertEquals("Baiduri", pays.meilleur(Tri.CONSEIL, pings, setOf("Baiduri", "Autre")).nom)
        assertEquals("6,4\u00A0Gbit/\u2060s", ecrireDebit(londres.libre))
        assertEquals(londres, Serveur.lire(londres.json()))
    }

    /** Ce qu'Android dit d'un réseau. Il ne laisse pas une app fabriquer une route : on lui en fait lire une. */
    private fun liaison(passerelles: List<String>, dns: List<String>, vararg autresRoutes: Pair<String, String>) =
        LinkProperties().apply {
            interfaceName = "wlan0"
            val parDefaut = passerelles.map { (if (':' in it) "::/0" else "0.0.0.0/0") to it }
            for ((destination, passerelle) in autresRoutes.toList() + parDefaut) {
                val lue = Parcel.obtain()
                val (adresse, longueur) = destination.split("/")
                lue.writeParcelable(IpPrefix(InetAddress.getByName(adresse), longueur.toInt()), 0)
                lue.writeByteArray(InetAddress.getByName(passerelle).address)
                lue.writeString("wlan0")
                lue.writeInt(RouteInfo.RTN_UNICAST)
                lue.writeInt(0)
                lue.setDataPosition(0)
                addRoute(RouteInfo.CREATOR.createFromParcel(lue))
                lue.recycle()
            }
            setDnsServers(dns.map(InetAddress::getByName))
            dhcpServerAddress = passerelles.firstOrNull { ':' !in it }?.let(InetAddress::getByName) as Inet4Address?
        }

    @Test
    fun reconnaitreLaBox() {
        val ipv4 = listOf("192.168.1.254")
        val direct = arrayOf("192.168.1.0/24" to "0.0.0.0", "fe80::/64" to "::")
        // Une Freebox. L'IPv4 arrive d'abord : on ne sait pas encore, donc on n'ouvre pas.
        val avant = Lieu.lire(liaison(ipv4, ipv4, *direct))
        assertEquals(Lieu(null, "192.168.1.254 192.168.1.254 192.168.1.254"), avant)
        assertNull(avant.cle)
        val freebox = Lieu.lire(liaison(ipv4 + "fe80::224:d4ff:fe12:3456", ipv4 + "fd0f:ee:b0::1", *direct))
        assertEquals("fe80::224:d4ff:fe12:3456", freebox.cle)
        assertFalse(Lieu.incertain(freebox.cle!!))
        // Celle du voisin a les mêmes adresses IPv4, mais pas la même IPv6.
        val voisin = Lieu.lire(liaison(ipv4 + "fe80::8e97:eaff:fe65:4321", ipv4, *direct))
        assertEquals(freebox.adresses, voisin.adresses)
        assertFalse(freebox.cle == voisin.cle)
        // Une box sans IPv6 : ses adresses, une fois sûr que rien d'autre n'arrive.
        val sansIpv6 = Lieu.lire(liaison(listOf("192.168.1.1"), listOf("192.168.1.1", "80.10.246.2")))
        assertNull(sansIpv6.cle)
        assertEquals("192.168.1.1 192.168.1.1 192.168.1.1 80.10.246.2", sansIpv6.copy(pose = true).cle)
        assertTrue(Lieu.incertain(sansIpv6.copy(pose = true).cle!!))
        // fe80::1 est l'adresse de beaucoup de box, et fe80::2 celle de tous les émulateurs.
        for (commune in listOf("fe80::1", "fe80::2")) assertNull(Lieu.lire(liaison(ipv4 + commune, ipv4)).box)
        // Un appareil Thread de la maison annonce une route, sans être la box.
        assertNull(Lieu.lire(liaison(ipv4, ipv4, "fd12:3456::/64" to "fe80::aabb:ccff:fedd:eeff")).box)
        val iphone = "172.20.10.1"
        assertEquals("partage de connexion", Lieu(), Lieu.lire(liaison(listOf(iphone, BOX), listOf(iphone))))
        assertEquals("rien à reconnaître", Lieu(), Lieu.lire(LinkProperties()))
    }

    /** Le réglage d'avant était oui ou non. */
    @Test
    fun ancienReglageRepris() {
        val disque = app.getSharedPreferences("tunnel", 0)
        for ((ancien, attendu) in listOf(true to Acces.PARTOUT, false to Acces.JAMAIS)) {
            disque.edit().remove("acces").putBoolean("reseauLocal", ancien).commit()
            assertEquals(attendu, Reglages(app).acces)
        }
        disque.edit().remove("reseauLocal").commit()
        assertEquals(Acces.JAMAIS, Reglages(app).acces)
        val maisons = mapOf("fe80::224:d4ff:fe12:3456" to "Chez l'été", "192.168.1.1 192.168.1.1" to "Bureau")
        Reglages(app).maisons = maisons
        assertEquals(maisons.toList(), Reglages(app).maisons.toList())
    }

    /** Même cas que test_compte, dans linux/tests/test_tunnel.py. */
    @Test
    fun lectureDuCompte() {
        val infos = JSONObject(
            """{"result": "ok", "user": {"expiration_days": "1089"}, "sessions": [{
                "device_name": "nas", "server_name": "Kaveh", "server_location": "Zurich",
                "server_country_code": "CH", "vpn_ip": "10.1.2.3", "connected_since_unix": 1000,
                "speed_read": 1000000, "speed_write": "125000"}]}"""
        )
        val appareils = JSONObject(
            """{"devices": [
                {"name": "nas", "vpn_last_to_date": "1970-01-01 00:00:05"}, {"name": "neuf"},
                {"name": "pcp", "vpn_last_to_date": "1970-01-01 01:00:00"},
                {"name": "pixel", "vpn_last_to_unix": 8000, "vpn_last_to_date": "n'importe quoi"}]}"""
        )
        val c = CompteAirVpn.resumer(infos, appareils, 10_000)
        assertEquals("1 connexion sur 5. Abonnement : encore 1089 jours.", c.resume)
        assertEquals(
            listOf(
                Triple("nas", "Kaveh", 9000L), Triple("pixel", null, 2000L), Triple("pcp", null, 6400L),
                Triple("neuf", null, null)
            ), c.appareils.map { Triple(it.nom, it.serveur, it.age) }
        )
        assertEquals(1.0 to 8.0, c.appareils[0].run { recoit to envoie })
        assertEquals(
            listOf(
                "Suisse, Zurich (Kaveh)\nDepuis 2 h, ↓ 1,0  ↑ 8,0 Mbit/s", "Vu il y a 33 min", "Vu il y a 1 h",
                "Jamais connecté"
            ), c.appareils.map { it.detail }
        )
        val sansDate = JSONObject("""{"user": {"expiration_days": null}}""")
        assertEquals(Compte(null, emptyList()), CompteAirVpn.resumer(sansDate, JSONObject(), 0))
        assertEquals(
            listOf("moins d'une minute", "1 min", "1 jour", "2 jours"),
            listOf(5L, 60L, 86_400L, 200_000L).map(::ecrireDuree)
        )
    }

    /**
     * « VPN permanent » : au démarrage du téléphone, Android réveille le service de l'app.
     * Le serveur recommandé est en panne : l'app doit passer au suivant toute seule.
     */
    @Test
    fun meilleurServeurAuDemarrage() {
        telephone.executeShellCommand("appops set ${app.packageName} ACTIVATE_VPN allow")
        fun reveiller() = app.startService(Intent("android.net.VpnService").setPackage(app.packageName))
        val reglages = Reglages(app)
        reglages.conf = Configs.lire(conf)
        reglages.acces = Acces.JAMAIS
        reglages.serveur = hote
        reglages.meilleurAuDemarrage = true
        reglages.allumage = -1
        val (pays, aJour) = runBlocking { AirVpn.pays(app) }
        assertTrue("liste reçue", aJour && pays.size > 10)
        reglages.pings = pays.flatMap { it.serveurs }.associate { it.lieu to 60 } + ("nl/Amsterdam" to 17)
        assertEquals("Vindemiatrix", recommande(pays, reglages.pings)?.nom)
        val suivant = recommande(pays, reglages.pings, setOf("Vindemiatrix"))!!

        reveiller()
        attendre("passage au serveur suivant", 90) { Vpn.etat.value.ip == "203.0.113.42" }
        assertTrue("le serveur en panne est évité", "Vindemiatrix" in Vpn.evites())
        assertEquals(suivant.nom, Vpn.etat.value.serveur?.nom)

        // Réveillé sans redémarrage, après une mise à jour par exemple : on garde le serveur en cours.
        reglages.serveur = hote
        reveiller()
        attendre("reprise du dernier serveur") {
            Vpn.etat.value.serveur?.nom == hote.nom && Vpn.etat.value.ip != null
        }
    }

    /** Le serveur en cours sature : l'app en change, mais reste dans un pays choisi à la main. */
    @Test
    fun changeSiSature() {
        telephone.executeShellCommand("appops set ${app.packageName} ACTIVATE_VPN allow")
        val reglages = Reglages(app)
        reglages.conf = Configs.lire(conf)
        reglages.acces = Acces.JAMAIS
        val (pays, _) = runBlocking { AirVpn.pays(app) }
        reglages.pings = pays.flatMap { it.serveurs }.associate { it.lieu to 60 } +
            mapOf("be/Brussels" to 14, "gb/London" to 19)
        val belge = pays.first { it.code == "be" }.serveurs.first()
        assertEquals(Qualite.SATURE, qualite(belge, 14))
        fun protegePar(nom: String) = Vpn.etat.value.run { serveur?.nom == nom && ip != null && occupe == null }

        reglages.voulu = "be"
        Vpn.connecter(belge)
        attendre("connexion au serveur saturé") { protegePar(belge.nom) }
        runBlocking { Vpn.veiller() }
        assertTrue("toute la Belgique sature, on y reste : ${Vpn.etat.value}", protegePar(belge.nom))

        reglages.voulu = null
        runBlocking { Vpn.veiller() }
        assertTrue("départ pour le meilleur serveur : ${Vpn.etat.value}", protegePar("Baiduri"))
        runBlocking { Vpn.veiller() }
        assertTrue("celui-là va bien, on y reste : ${Vpn.etat.value}", protegePar("Baiduri"))
    }

    @Test
    fun tunnelComplet() {
        telephone.executeShellCommand("appops set ${app.packageName} ACTIVATE_VPN allow")
        val reglages = Reglages(app)
        reglages.conf = Configs.lire(conf)
        reglages.acces = Acces.JAMAIS
        assertNull("sans VPN, le serveur privé est injoignable", joindre("10.128.0.1", 80))
        assertEquals("ouvert", joindre("10.0.2.2", 8137))
        assertTrue("sans VPN, un ping passe", pingOrdinaire())

        // Question posée trop tôt, donc en direct : AirVPN répond non, et l'app doit la reposer.
        val tropTot = CoroutineScope(Dispatchers.IO).async { AirVpn.ipVisible() }
        Thread.sleep(500)
        Vpn.connecter(hote)
        attendre("connexion") { Vpn.etat.value.connecte && Vpn.etat.value.occupe == null }
        attendre("réponse dans le tunnel") { joindre("10.128.0.1", 80) == "A" }
        assertEquals("10.128.0.1", InetAddress.getByName("essai.exemple").hostAddress)
        assertNull("rien ne contourne le tunnel", joindre("10.0.2.2", 8137))
        attendre("l'app se voit protégée") { Vpn.etat.value.ip == "203.0.113.42" }
        assertEquals("203.0.113.42", runBlocking { tropTot.await() })
        assertFalse("un ping ordinaire non plus", pingOrdinaire())
        val pings = runBlocking { Pings.mesurer(mapOf("direct" to "10.0.2.2", "mort" to "192.0.2.1")) }
        assertEquals("ping mesuré à côté du tunnel, sans le couper", setOf("direct"), pings.keys)
        assertTrue("$pings", pings.getValue("direct") in 0..500 && Vpn.etat.value.ip != null)

        reglages.acces = Acces.PARTOUT
        Vpn.connecter(hote)
        Thread.sleep(500)
        attendre("reconnexion") { Vpn.etat.value.connecte && Vpn.etat.value.occupe == null }
        attendre("réponse dans le tunnel") { joindre("10.128.0.1", 80) == "A" }
        assertEquals("le réseau local reste joignable", "ouvert", joindre("10.0.2.2", 8137))
        reglages.acces = Acces.JAMAIS

        fermer()
        assertEquals("ouvert", joindre("10.0.2.2", 8137))
        assertEquals("dernier serveur retenu", hote, reglages.serveur)
    }

    @Test
    fun ecrans() {
        val reglages = Reglages(app)
        reglages.majAuto = false
        reglages.conf = null
        ouvrirApp()
        assertNotNull(telephone.findObject(By.text("Scanner le QR code")))
        photo("1-bienvenue")

        reglages.conf = Configs.lire(conf)
        reglages.favoris = setOf("ch")
        reglages.tri = Tri.CONSEIL
        reglages.serveur = null
        reglages.pings = mapOf(
            "be/Brussels" to 14, "nl/Amsterdam" to 17, "nl/Alblasserdam" to 17, "gb/London" to 19,
            "ch/Zurich" to 21, "de/Frankfurt" to 21, "es/Barcelona" to 24, "at/Vienna" to 29,
            "cz/Prague" to 31, "se/Stockholm" to 44, "no/Oslo" to 46, "lv/Riga" to 47,
            "ca/Toronto" to 88, "us/Los Angeles" to 140, "jp/Tokyo" to 235
        )
        ouvrirApp()
        voir("Recommandé pour toi")
        photo("2-pays")
        telephone.findObject(By.text("Pourquoi ?")).click()
        voir("Comment le meilleur serveur est choisi")
        photo("2b-pourquoi")
        telephone.findObject(By.text("OK")).click()
        voir("Ping")
        telephone.findObject(By.text("Ping")).click()
        voir("Le plus proche")
        assertEquals(Tri.PING, Reglages(app).tri)
        photo("2c-ping")
        telephone.findObject(By.text("Recommandé")).click()
        voir("Recommandé pour toi")
        telephone.swipe(360, 1200, 360, 700, 150) // lent, pour que la liste s'arrête avec le doigt
        voir("Suisse")
        photo("2d-liste")
        telephone.executeShellCommand("cmd uimode night yes")
        photo("2e-nuit")
        telephone.executeShellCommand("cmd uimode night no")
        ouvrirApp()

        // État « Protégé » simulé : le serveur d'essai n'est pas chez AirVPN.
        val champ = Vpn::class.java.getDeclaredField("interne").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        val etat = champ.get(Vpn) as MutableStateFlow<Etat>
        val avant = etat.value
        etat.value = Etat(connecte = true, serveur = hote.copy(nom = "Xuange"), ip = "203.0.113.42", verifie = true)
        photo("3-protege")
        etat.value = avant
        panneauDesReglages()
        choisir("Ma maison")
        toucher("Chez moi")
        voir("Tunnel n'est pas connecté")
        photo("4g-acces-deconnecte")
        telephone.pressBack()
        choisir("Couper Internet à des applis")
        voir("Connecte-toi d'abord")
        photo("4e-applis")
        toucher("Bon à savoir")
        photo("4f-bon-a-savoir")
        reglages.majAuto = true
    }

    /** La croix le referme, le bouton retour aussi, et le guide s'ouvre dans le navigateur. */
    private fun panneauDesReglages() {
        val titre = By.text("Réglages de l'app")
        for (croix in listOf(true, false)) {
            trouver(By.desc("Réglages")).click()
            trouver(titre)
            photo("4-reglages")
            if (croix) trouver(By.desc("Fermer les réglages")).click() else telephone.pressBack()
            assertTrue(if (croix) "la croix" else "le bouton retour", telephone.wait(Until.gone(titre), 5_000))
        }
        val page = IntentFilter(Intent.ACTION_VIEW).apply { addDataScheme("https") }
        val navigateur = instrumentation.addMonitor(page, null, true)
        choisir("Comprendre chaque option")
        attendre("guide ouvert", 5) { navigateur.hits > 0 }
        instrumentation.removeMonitor(navigateur)
        telephone.pressBack()
        assertTrue(telephone.wait(Until.gone(titre), 5_000))
    }

    /** Dans les vrais réglages d'Android, comme la personne : la roue à côté de Tunnel, puis l'interrupteur. */
    private fun reglerAndroid(interrupteur: String, actif: Boolean) {
        app.startActivity(
            Intent(Settings.ACTION_VPN_SETTINGS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
        )
        trouver(By.res("com.android.settings:id/settings_button")).click()
        voir(interrupteur)
        trouver(By.checkable(true))
        fun enPlace() = runCatching { // l'écran peut changer pendant qu'on le lit
            telephone.findObjects(By.checkable(true))[if (interrupteur == PERMANENT) 0 else 1].isChecked == actif
        }.getOrDefault(false)
        if (enPlace()) return
        toucher(interrupteur)
        if (interrupteur == BLOCAGE && actif) trouver(By.res("android:id/button1")).click()
        attendre("$interrupteur : $actif", 5) { enPlace() }
    }

    /** Fait agir le cobaye, dans son app à lui. Cobaye.faire() fait la même chose depuis Tunnel. */
    private fun demander(action: String, adresse: String = ""): String? =
        app.contentResolver.call("com.loucaslbp.tunnel.cobaye", action, adresse, null)?.getString("reponse")

    /** Par où sort une appli ? Les deux premiers ne répondent qu'à travers le VPN, et le dernier qu'en direct. */
    private fun sorties(appli: (String, String) -> String? = ::demander) = listOf("tcp", "udp").flatMap { protocole ->
        listOf("10.128.0.1 80", "fd7d:76ee:e68f:a993::1 80", "10.0.2.2 80").mapNotNull { appli(protocole, it) }
    }.joinToString("")

    /** Le NAS derrière la fausse box : « MM » si on le joint par elle, et rien par un autre chemin. */
    private fun nas(appli: (String, String) -> String? = Cobaye::faire) =
        listOf("tcp", "udp").mapNotNull { appli(it, "192.168.77.1 80") }.joinToString("")

    /** Depuis combien de temps la connexion ouverte par « suivre » n'a rien reçu. Le serveur parle sans arrêt. */
    private fun silence(appli: (String, String) -> String? = ::demander) = appli("silence", "")!!.toLong()

    private fun noter(texte: String) =
        instrumentation.sendStatus(0, Bundle().apply { putString("stream", "\n  $texte") })

    @Test
    fun applisSansInternet() {
        telephone.executeShellCommand("appops set ${app.packageName} ACTIVATE_VPN allow")
        val reglages = Reglages(app)
        reglages.majAuto = false
        reglages.conf = Configs.lire(conf)
        val uid = app.packageManager.getPackageUid(cobaye, 0)
        /** Dans la page de l'app, tunnel ouvert. */
        fun basculerCobaye(coupe: Boolean) {
            ouvrirApp()
            choisir("Couper Internet à des applis")
            trouver(By.clazz("android.widget.EditText")).text = "cobaye"
            toucher("Cobaye")
            if (coupe) voir("Internet coupé") else telephone.wait(Until.gone(By.text("Internet coupé")), 5_000)
            photo(if (coupe) "7a-coupee" else "7b-retablie")
        }
        assertEquals("sans VPN", EN_DIRECT, sorties())
        connecter()
        for (blocage in listOf(false, true)) {
            if (blocage) {
                reglerAndroid(PERMANENT, true)
                reglerAndroid(BLOCAGE, true)
            }
            assertEquals("pas encore coupée", PAR_LE_VPN, sorties())
            for (appli in listOf(::demander, Cobaye::faire)) appli("suivre", "10.128.0.1 82")
            Thread.sleep(1000)
            assertTrue("deux connexions ouvertes", silence() < 1000 && silence(Cobaye::faire) < 1000)

            basculerCobaye(true)
            attendre("la sienne tombe", 10) { silence() > 3000 }
            assertEquals("plus rien, ni par le VPN, ni en direct", "", sorties())
            basculerCobaye(false)
            assertEquals("décochée, elle remarche", PAR_LE_VPN, sorties())
            basculerCobaye(true)
            assertEquals("recochée, plus rien", "", sorties())
            assertTrue("l'autre connexion n'a rien senti", silence(Cobaye::faire) < 1000)
            // Ce qui passe encore, dans le VPN : le DNS, exprès, et le ping, dont Android ne connaît pas l'appli
            assertEquals("10.128.0.1", demander("dns", "coupee-$blocage.exemple"))
            assertTrue(" 1 received" in telephone.executeShellCommand("su $uid ping -c 1 -W 2 10.128.0.1"))

            // Le réseau local reste joignable, sauf si Android bloque tout ce qui ne passe pas par le VPN.
            reglages.acces = Acces.PARTOUT
            connecter()
            assertEquals("coupée, accès au réseau local", if (blocage) "" else EN_DIRECT, sorties())
            basculerCobaye(false)
            assertEquals("décochée", if (blocage) PAR_LE_VPN else "A6DA6D", sorties())
            reglages.acces = Acces.JAMAIS
            connecter()
        }
        reglerAndroid(PERMANENT, false)
        attendre("Android ferme le tunnel", 5) { !Vpn.etat.value.connecte }
        Thread.sleep(3000)
        assertFalse("Tunnel ne le rouvre pas : ${Vpn.etat.value}", Vpn.etat.value.connecte)
        reglages.majAuto = true
    }

    /** Combien de paquets du cobaye passent à côté du VPN pendant [action] ? Il en envoie des milliers. */
    private fun sortisEnDirect(action: () -> Unit): Int {
        val ecoute = instrumentation.uiAutomation.executeShellCommand(
            "su 0 tcpdump -i any -nl udp and dst host 10.0.2.2 and dst port 9"
        )
        val (dedans, dehors) = listOf(mutableListOf<String>(), mutableListOf())
        val lecture = thread {
            ParcelFileDescriptor.AutoCloseInputStream(ecoute).bufferedReader().forEachLine {
                if (" > 10.0.2.2.9: " in it) (if (" tun" in it) dedans else dehors) += it
            }
        }
        demander("inonder", "10.0.2.2 9")
        Thread.sleep(1000)
        action()
        Thread.sleep(1000)
        demander("assez")
        telephone.executeShellCommand("su 0 pkill tcpdump")
        lecture.join()
        assertTrue("trop peu de paquets : ${dedans.size}", dedans.size > 1000)
        noter("${dedans.size} paquets dans le VPN, ${dehors.size} dehors ${dehors.take(1) + dehors.takeLast(1)}")
        return dehors.size
    }

    /** Sans le blocage d'Android, qui rattraperait tout. */
    @Test
    fun changerDeServeur() {
        telephone.executeShellCommand("appops set ${app.packageName} ACTIVATE_VPN allow")
        Reglages(app).conf = Configs.lire(conf)
        for (ip in listOf("10.128.0.1", "fd7d:76ee:e68f:a993::1")) {
            connecter()
            Cobaye.faire("suivre", "$ip 82")
            connecter()
            Thread.sleep(3000) // passé le début, Android tarde à dire ce qu'il a reçu, et le moteur est en retard
            assertTrue("même serveur : les connexions continuent", silence(Cobaye::faire) < 1000)
            connecter(autre)
            attendre("autre serveur : elles sont rompues, et l'appli le sait", 5) { silence(Cobaye::faire) > 60_000 }
        }
        assertEquals("dix changements de serveur", 0, sortisEnDirect {
            repeat(10) { connecter(if (it % 2 == 0) hote else autre) }
        })
        assertTrue("l'essai voit une fuite", sortisEnDirect { fermer(); connecter() } > 0)
    }

    /** Combien d'interfaces Android a ouvertes pour nous [depuis] cette heure ? */
    private fun ouvertures(depuis: Long) =
        telephone.executeShellCommand("logcat -d -T ${depuis / 1000}.000 -s Vpn").lines()
            .count { "Established by ${app.packageName}" in it }

    /**
     * Le Wi-Fi de l'émulateur sert de maison, et son réseau mobile de dehors, où la box prend la suite. Tous deux ont
     * les mêmes adresses. Le blocage d'Android est désactivé : il rattraperait tout.
     */
    @Test
    fun accesChezMoi() {
        telephone.executeShellCommand("appops set ${app.packageName} ACTIVATE_VPN allow")
        val reglages = Reglages(app)
        reglages.majAuto = false
        reglages.conf = Configs.lire(conf)
        reglages.coupees = setOf(cobaye)
        reglages.box = Configs.lireBox(confBox)
        reglages.parLaBox = true
        fun ouvert() = Vpn.etat.value.run { connecte && occupe == null && local }
        fun ferme() = Vpn.etat.value.run { connecte && occupe == null && !local }
        /** Une appli ordinaire, puis une appli coupée : elle ne passe jamais par le VPN. */
        fun verifier(quand: String, ouvert: Boolean) {
            // Android finit de changer les routes juste après avoir ouvert l'interface.
            if (ouvert) attendre("$quand, en direct", 10) { joindre("10.0.2.2", 80) == "D" }
            assertEquals(quand, if (ouvert) "A6DA6D" else PAR_LE_VPN, sorties(Cobaye::faire))
            assertEquals("$quand, appli coupée", if (ouvert) EN_DIRECT else "", sorties())
            assertEquals("$quand, par la box", if (ouvert) "" else "MM", nas())
            assertEquals("$quand, appli coupée, par la box", "", nas(::demander))
        }
        fun wifi(allume: Boolean) = telephone.executeShellCommand("svc wifi " + if (allume) "enable" else "disable")
        fun chrono(quoi: String, secondes: Int, condition: () -> Boolean) {
            val debut = SystemClock.elapsedRealtime()
            attendre(quoi, secondes, condition)
            noter("$quoi en ${SystemClock.elapsedRealtime() - debut} ms, sur ${Vpn.lieu.value}")
        }
        try {
            connecter()
            ouvrirApp()
            choisir("Ma maison")
            voir("Maison : par ta box")
            voir("Réseau inconnu.", contient = true)
            photo("9a-inconnu")
            verifier("réseau inconnu", false)
            toucher("Je suis chez moi")
            voir("Maison : en direct")
            voir("Tu es chez toi.", contient = true)
            photo("9b-chez-moi")
            verifier("chez moi", true)

            var depuis = System.currentTimeMillis()
            wifi(false)
            chrono("Wi-Fi coupé, accès fermé", 10, ::ferme)
            attendre("le VPN tient, sur le réseau mobile", 30) { joindre("10.128.0.1", 80) == "A" }
            verifier("dehors", false)
            voir("Pas de Wi-Fi ni de câble.", contient = true)
            photo("9c-dehors")
            for (choix in listOf(Acces.PARTOUT, Acces.CHEZ_MOI)) {
                reglages.acces = choix
                runBlocking { Vpn.constater().join() }
                assertEquals("$choix, sans Wi-Fi", "par ta box", Vpn.etat.value.maison)
            }
            wifi(true)
            chrono("Wi-Fi remis, accès rouvert", 60, ::ouvert)
            verifier("de retour", true)
            assertEquals("une interface à chaque changement, pas davantage", 2, ouvertures(depuis))

            // Mêmes adresses IPv4, mais la box s'annonce en IPv6 : ce n'est pas celle qu'on a retenue.
            telephone.executeShellCommand("su 0 ip -6 route add default via $BOX dev wlan0 proto 9 metric 4096")
            chrono("autre box, accès fermé", 10, ::ferme)
            voir("Réseau inconnu.", contient = true)
            verifier("autre box", false)
            toucher("Je suis chez moi")
            attendre("celle-là aussi", 5, ::ouvert)
            assertEquals(BOX, reglages.maisons.keys.last())
            // Internet tombe : la box ne s'annonce plus, mais on n'a pas bougé.
            telephone.executeShellCommand("su 0 ip -6 route del default via $BOX dev wlan0 proto 9 metric 4096")
            attendre("Android ne voit plus la box", 5) {
                Vpn.reseaux.allNetworks.none { BOX in Vpn.reseaux.getLinkProperties(it).toString() }
            }
            Thread.sleep(1000)
            assertTrue("toujours chez moi : ${Vpn.lieu.value}", ouvert() && Vpn.lieu.value?.box == BOX)
            toucher("Maison 2")
            trouver(By.clazz("android.widget.EditText")).text = "Bureau"
            toucher("Enregistrer")
            voir("Bureau")
            photo("9d-deux-reseaux")

            // Le réseau est regardé avant d'ouvrir le tunnel : une seule interface.
            fermer()
            depuis = System.currentTimeMillis()
            connecter()
            assertTrue("ouvert d'emblée", ouvert())
            assertEquals(1, ouvertures(depuis))
            trouver(By.desc("Oublier Bureau")).click()
            attendre("oubliée, accès fermé", 5, ::ferme)
            verifier("oubliée", false)
        } finally {
            telephone.executeShellCommand("su 0 ip -6 route del default via $BOX dev wlan0 proto 9 metric 4096")
            wifi(true)
            reglages.majAuto = true
        }
    }

    /**
     * Une fausse box mène à un NAS (M), qui ne répond que par elle. Tout le reste passe par AirVPN, avec la même
     * interface.
     */
    @Test
    fun maisonParLaBox() {
        telephone.executeShellCommand("appops set ${app.packageName} ACTIVATE_VPN allow")
        val reglages = Reglages(app)
        reglages.majAuto = false
        reglages.conf = Configs.lire(conf)
        fun verifier(quand: String, maison: Boolean) {
            assertEquals(quand, if (maison) "MM" else "", nas())
            assertEquals("$quand, le reste", PAR_LE_VPN, sorties(Cobaye::faire))
        }
        fun bas() = telephone.swipe(360, 1300, 360, 300, 40)

        connecter()
        verifier("sans box", false)
        ouvrirApp()
        assertFalse("pas de ligne si on ne s'en sert pas", telephone.hasObject(By.textStartsWith("Maison :")))
        val depuis = System.currentTimeMillis()

        reglages.box = Configs.lireBox(confBox.replace(":33125", ":33126"))
        reglages.parLaBox = true
        connecter()
        verifier("box muette", false)
        ouvrirApp()
        toucher("Maison : par ta box")
        bas()
        voir("Ta box ne répond pas")
        photo("10a-box-muette")

        reglages.box = Configs.lireBox(confBox)
        runBlocking { Vpn.constater().join() }
        verifier("par la box", true)
        ouvrirApp()
        voir("Protégé")
        photo("10b-accueil")
        toucher("Maison : par ta box")
        photo("10c-ma-maison")
        bas()
        voir("Ta box répond")
        photo("10d-ma-box")

        Cobaye.faire("suivre", "192.168.77.1 82")
        connecter(autre)
        Thread.sleep(1000)
        assertTrue("AirVPN change de serveur, la maison ne sent rien", silence(Cobaye::faire) < 1000)
        verifier("autre serveur", true)

        reglages.coupees = setOf(cobaye)
        runBlocking { Vpn.couper().join() }
        assertEquals("appli coupée", "", nas(::demander) + sorties())
        verifier("les autres", true)
        reglages.coupees = emptySet()
        runBlocking { Vpn.couper().join() }
        assertEquals("appli rétablie", "MM", nas(::demander))

        toucher("Fermée")
        attendre("fermée", 5) { Vpn.etat.value.maison == "fermée" }
        verifier("fermée", false)
        toucher("Par ma box")
        attendre("rouverte", 5) { Vpn.etat.value.maison == "par ta box" }
        verifier("rouverte", true)
        assertEquals("l'interface n'a jamais bougé", 0, ouvertures(depuis))

        reglages.acces = Acces.PARTOUT
        connecter()
        assertEquals("en direct", Vpn.etat.value.maison)
        assertEquals("en direct, le NAS n'est pas ici", "", nas())
        reglages.acces = Acces.JAMAIS
        connecter()
        verifier("une nouvelle interface, la même box", true)

        toucher("Oublier ma box")
        toucher("Oublier")
        attendre("oubliée", 5) { Vpn.etat.value.maison == "fermée" }
        verifier("oubliée", false)
        assertNull(reglages.box)
        toucher("Par ma box")
        voir("Ajoute d'abord ta box")
        photo("10e-ajouter")
        scanner(conf)
        voir("C'est ta config AirVPN, pas celle de ta box.")
        toucher("OK")
        verifier("mauvais QR code", false)
        bas()
        photo("10f-ajouter")
        scanner(confBox)
        voir("Ta box répond")
        verifier("ajoutée par son QR code", true)
        reglages.majAuto = true
    }

    /** Un autre VPN prend la place : Tunnel doit dire qu'il ne protège plus, et ne pas la reprendre tout seul. */
    @Test
    fun autreVpn() {
        for (paquet in listOf(app.packageName, cobaye))
            telephone.executeShellCommand("appops set $paquet ACTIVATE_VPN allow")
        val reglages = Reglages(app)
        reglages.majAuto = false
        reglages.conf = Configs.lire(conf)
        repeat(5) { connecter() }
        ouvrirApp()
        voir("Protégé")
        try {
            telephone.executeShellCommand("su 0 am start-service -n $cobaye/${AutreVpn::class.java.name}")
            attendre("Tunnel se voit fermé", 10) { !Vpn.etat.value.connecte }
            voir("Non protégé")
            photo("8-autre-vpn")
            assertEquals("l'autre VPN reste ouvert", "", sorties(Cobaye::faire))
            assertFalse("Tunnel ne reprend pas la place : ${Vpn.etat.value}", Vpn.etat.value.connecte)
            connecter()
            assertEquals("sauf si on le demande", PAR_LE_VPN, sorties(Cobaye::faire))
        } finally {
            VpnService.prepare(app) // reprend la place, ce qui ferme l'autre VPN
            telephone.executeShellCommand("appops set $cobaye ACTIVATE_VPN default")
            reglages.majAuto = true
        }
    }

    /** Lancé à part par outils/essai_android.sh, juste avant de redémarrer le téléphone. */
    @Test
    fun avantRedemarrage() {
        assumeTrue(InstrumentationRegistry.getArguments().containsKey("redemarrage"))
        val reglages = Reglages(app)
        reglages.serveur = hote
        reglages.meilleurAuDemarrage = false
        reglages.coupees = setOf(cobaye)
        reglages.conf = Configs.lire(conf) // en dernier : lui seul attend que tout soit écrit
    }

    /** Le compte est celui d'outils/faux_airvpn.py. */
    @Test
    fun ecranCompte() {
        val reglages = Reglages(app)
        reglages.majAuto = false
        reglages.conf = Configs.lire(conf)
        reglages.favoris = setOf("ch")
        reglages.cleApi = null
        ouvrirApp()
        voir("Suisse")
        fun enHaut() = telephone.hasObject(By.text("Non protégé"))
        attendre("la liste défile") {
            telephone.swipe(360, 1300, 360, 500, 150)
            !enHaut()
        }
        choisir("Ton compte AirVPN")

        val refus = "AirVPN refuse cette clé. Vérifie qu'elle est bien activée."
        fun essayer(cle: String) {
            trouver(By.clazz("android.widget.EditText")).text = cle
            telephone.wait(Until.gone(By.text(refus)), 5_000) // le bouton remonte quand le refus s'efface
            toucher("Enregistrer")
        }
        essayer("mauvaise clé")
        voir(refus)
        photo("4b-compte-refus")
        assertNull("clé refusée, donc pas gardée", reglages.cleApi)
        essayer("cle-d-essai")
        voir("2 connexions sur 5. Abonnement : encore 1089 jours.")
        voir("pcp (ce téléphone)")
        photo("4c-compte")
        assertEquals("cle-d-essai", reglages.cleApi)
        assertFalse("clé API en clair sur le disque", "cle-d-essai" in surLeDisque())

        telephone.findObject(By.desc("Déconnecter nas")).click()
        voir("Déconnecter nas ?")
        toucher("Déconnecter")
        voir("1 connexion sur 5. Abonnement : encore 1089 jours.")
        voir("Vu il y a moins d'une minute")
        assertFalse(telephone.hasObject(By.desc("Déconnecter nas")))
        photo("4d-compte-coupe")

        telephone.pressBack()
        trouver(By.desc("Réglages"))
        assertFalse("la liste a gardé sa position", enHaut())
        reglages.cleApi = null
        reglages.majAuto = true
    }
}
