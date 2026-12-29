package com.loucaslbp.tunnel

import android.content.Intent
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/** Lancé par outils/essai_android.sh, avec un vrai serveur WireGuard sur la machine hôte. */
@RunWith(AndroidJUnit4::class)
class EssaiTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext.applicationContext
    private val telephone = UiDevice.getInstance(instrumentation)
    private val conf = String(
        Base64.decode(InstrumentationRegistry.getArguments().getString("conf"), Base64.DEFAULT)
    )
    private val hote = Serveur("Essai", "Zurich", "10.0.2.2", 31, "ch")

    private fun attendre(quoi: String, condition: () -> Boolean) {
        repeat(150) {
            if (condition()) return
            Thread.sleep(100)
        }
        fail("$quoi : trop long. ${Vpn.etat.value}")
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

    private fun photo(nom: String) {
        Thread.sleep(1500)
        telephone.executeShellCommand("screencap -p /sdcard/Download/tunnel-$nom.png")
    }

    private fun ouvrirApp() {
        app.startActivity(
            Intent(app, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
        )
        val ouverte = telephone.wait(Until.hasObject(By.text("Réglages")), 40_000) == true
        if (!ouverte) {
            photo("0-echec")
            val vue = ByteArrayOutputStream().also(telephone::dumpWindowHierarchy).toString("UTF-8")
            fail("l'app ne s'affiche pas : " + Regex("""(package|text)="([^"]+)"""").findAll(vue)
                .map { it.groupValues[2] }.distinct().joinToString())
        }
    }

    @Test
    fun clesChiffreesSurLeTelephone() {
        val coffre = Coffre.chiffrer("secret")
        assertEquals("secret", Coffre.dechiffrer(coffre))
        assertNull(Coffre.dechiffrer(coffre.dropLast(6) + "AAAAAA"))
        Reglages(app).conf = Configs.lire(conf)
        val fichier = File(app.dataDir, "shared_prefs/tunnel.xml").readText()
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

    @Test
    fun tunnelComplet() {
        telephone.executeShellCommand("appops set ${app.packageName} ACTIVATE_VPN allow")
        val reglages = Reglages(app)
        reglages.conf = Configs.lire(conf)
        reglages.reseauLocal = false
        assertNull("sans VPN, le serveur privé est injoignable", joindre("10.128.0.1", 80))
        assertEquals("ouvert", joindre("10.0.2.2", 8137))

        Vpn.connecter(hote)
        attendre("connexion") { Vpn.etat.value.connecte && Vpn.etat.value.occupe == null }
        attendre("réponse dans le tunnel") { joindre("10.128.0.1", 80) == "A" }
        assertEquals("10.128.0.1", InetAddress.getByName("essai.exemple").hostAddress)
        assertNull("rien ne contourne le tunnel", joindre("10.0.2.2", 8137))

        reglages.reseauLocal = true
        Vpn.connecter(hote)
        Thread.sleep(500)
        attendre("reconnexion") { Vpn.etat.value.connecte && Vpn.etat.value.occupe == null }
        attendre("réponse dans le tunnel") { joindre("10.128.0.1", 80) == "A" }
        assertEquals("le réseau local reste joignable", "ouvert", joindre("10.0.2.2", 8137))
        reglages.reseauLocal = false

        Vpn.deconnecter()
        attendre("déconnexion") { !Vpn.etat.value.connecte && Vpn.etat.value.occupe == null }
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
        reglages.favoris = setOf("ch", "nl")
        ouvrirApp()
        assertTrue("les vrais serveurs s'affichent", telephone.wait(Until.hasObject(By.text("Suisse")), 30_000))
        photo("2-pays")

        // État « Protégé » simulé : le serveur d'essai n'est pas chez AirVPN.
        val champ = Vpn::class.java.getDeclaredField("interne").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        val etat = champ.get(Vpn) as MutableStateFlow<Etat>
        val avant = etat.value
        etat.value = Etat(connecte = true, serveur = hote.copy(nom = "Xuange"), ip = "203.0.113.42", verifie = true)
        photo("3-protege")
        etat.value = avant
        telephone.findObject(By.text("Réglages")).click()
        assertTrue(telephone.wait(Until.hasObject(By.text("Accès au réseau local")), 5_000))
        photo("4-reglages")
        reglages.majAuto = true
    }
}
