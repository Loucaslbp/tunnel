package com.loucaslbp.tunnel

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import com.wireguard.android.backend.BackendException
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.ConcurrentHashMap

class Appli : Application() {
    override fun onCreate() {
        super.onCreate()
        Vpn.demarrer(this)
    }
}

data class Etat(
    val connecte: Boolean = false,
    val serveur: Serveur? = null,
    val occupe: String? = null, // texte de l'action en cours
    val ip: String? = null, // IP visible, confirmée par AirVPN
    val verifie: Boolean = false, // AirVPN a été interrogé depuis la connexion
    val erreur: String? = null
)

private const val VEILLE = 15 * 60_000L // entre deux vérifications du serveur
private const val TRANSFERT = 20 // Mbit/s : au-delà, un transfert est en cours et le serveur suit

/** Le tunnel, piloté par la bibliothèque officielle WireGuard. */
object Vpn : Tunnel {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val verrou = Mutex()
    private val interne = MutableStateFlow(Etat())
    private lateinit var moteur: GoBackend
    private lateinit var reglages: Reglages
    private lateinit var app: Context
    private var verification: Job? = null
    private var automate: Job? = null // change de serveur sans qu'on le demande
    private val echecs = ConcurrentHashMap<String, Long>() // serveur sans réponse : heure de l'échec
    val etat = interne.asStateFlow()

    fun demarrer(context: Context) {
        app = context.applicationContext
        reglages = Reglages(context)
        moteur = GoBackend(context)
        interne.update { it.copy(serveur = reglages.serveur) }
        // « VPN permanent » d'Android : il ouvre le tunnel au démarrage du téléphone, et le rouvre
        // après une mise à jour. On ne change de serveur que dans le premier cas.
        GoBackend.setAlwaysOnCallback {
            val reprise = reglages.allumage == numeroAllumage() || !reglages.meilleurAuDemarrage
            if (reprise) {
                reglages.serveur?.let { connecter(it) }
            } else {
                automate = scope.launch { connecterAuMieux() }
            }
        }
        // Rien quand l'écran est éteint. Et ces petites attentes ne réveillent jamais le téléphone.
        val ecran = context.getSystemService(PowerManager::class.java)
        scope.launch {
            var derniere = SystemClock.elapsedRealtime()
            while (true) {
                delay(30_000)
                if (SystemClock.elapsedRealtime() - derniere < VEILLE || !ecran.isInteractive) continue
                derniere = SystemClock.elapsedRealtime()
                if (reglages.veille && etat.value.connecte && etat.value.occupe == null) {
                    val tache = launch { veiller() }
                    automate = tache
                    tache.join()
                }
            }
        }
    }

    private fun numeroAllumage() = Settings.Global.getInt(app.contentResolver, Settings.Global.BOOT_COUNT, 0)

    /**
     * Se protège tout de suite avec les derniers chiffres connus. Une fois en ligne, les rafraîchit,
     * et change de serveur s'il ne répond pas ou s'il est devenu bien moins bon que le meilleur.
     */
    private suspend fun connecterAuMieux() {
        reglages.voulu = null
        var pays = AirVpn.connus(app)
        var pings = reglages.pings
        repeat(4) {
            val meilleur = recommande(pays, pings, evites()) ?: reglages.serveur ?: return
            val actuel = pays.flatMap { it.serveurs }.find { it.nom == etat.value.serveur?.nom }
            if (etat.value.ip != null && actuel != null &&
                note(actuel, pings[actuel.lieu]) <= 2 * note(meilleur, pings[meilleur.lieu])
            ) return
            ouvrir(meilleur).join()
            verification?.join()
            if (!etat.value.verifie) return // déconnecté entre-temps
            if (etat.value.ip != null) {
                pays = AirVpn.pays(app).first
                pings = Pings.actualiser(app, pays)
            }
        }
    }

    /** Quitte un serveur saturé, en panne ou retiré par AirVPN pour le meilleur autre. */
    suspend fun veiller() {
        val actuel = etat.value.serveur ?: return
        val (pays, aJour) = AirVpn.pays(app)
        if (aJour) {
            if (debit() > TRANSFERT) return // on ne coupe pas un téléchargement en cours
        } else {
            // Pas de liste : est-ce le site, notre connexion ou le serveur ? Le ping direct tranche.
            val temoins = pays.take(5).map { it.serveurs.first() }.filter { it.nom != actuel.nom }
            val muet = AirVpn.ipVisible() == null && Pings.mesurer(temoins.associate { it.nom to it.ip }).isNotEmpty()
            if (!muet) return
            echecs[actuel.nom] = SystemClock.elapsedRealtime()
        }
        repeat(3) {
            val e = etat.value
            if (!e.connecte || e.occupe != null) return
            val nouveau = remplacant(pays, e.serveur ?: return, reglages.voulu, reglages.pings, evites()) ?: return
            ouvrir(nouveau).join()
            verification?.join()
            if (etat.value.ip != null || !etat.value.verifie) return
        }
    }

    /** Ce qui passe dans le tunnel en ce moment, en Mbit/s, mesuré sur 3 secondes. */
    private suspend fun debit(): Double {
        fun total() = moteur.getStatistics(this).run { totalRx() + totalTx() }
        return try {
            val avant = total()
            delay(3000)
            (total() - avant) * 8 / 3 / 1e6
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            0.0
        }
    }

    /** Les serveurs restés sans réponse depuis moins de 10 minutes. */
    fun evites(): Set<String> {
        val limite = SystemClock.elapsedRealtime() - 600_000
        echecs.values.removeAll { it < limite }
        return echecs.keys.toSet()
    }

    /** Fait passer une prise réseau à côté du tunnel. Android ne l'accorde qu'à l'app du VPN. */
    fun horsTunnel(prise: Int) = VpnService().protect(prise)

    override fun getName() = "airvpn"

    override fun onStateChange(newState: Tunnel.State) {
        verification?.cancel()
        interne.update { it.copy(connecte = newState == Tunnel.State.UP, ip = null, verifie = false) }
    }

    fun connecter(serveur: Serveur): Job {
        automate?.cancel() // un choix fait à la main l'emporte
        return ouvrir(serveur)
    }

    private fun ouvrir(serveur: Serveur) = scope.launch {
        verrou.withLock {
            interne.update { it.copy(occupe = "Connexion à ${serveur.ville}…", erreur = null) }
            val erreur = try {
                val conf = reglages.conf ?: throw Erreur("Ajoute d'abord ta config AirVPN.")
                moteur.setState(this@Vpn, Tunnel.State.UP, Configs.pour(conf, serveur.ip, reglages.reseauLocal))
                reglages.serveur = serveur
                reglages.allumage = numeroAllumage()
                interne.update { it.copy(serveur = serveur) }
                null
            } catch (e: Erreur) {
                e.message
            } catch (e: BackendException) {
                when (e.reason) {
                    BackendException.Reason.VPN_NOT_AUTHORIZED ->
                        "Ouvre Tunnel et autorise la connexion VPN."
                    else -> "Android n'a pas pu ouvrir le tunnel (${e.reason})."
                }
            } catch (e: Exception) {
                "Le tunnel ne s'est pas ouvert : ${e.message}"
            }
            interne.update { it.copy(occupe = null, erreur = erreur) }
            if (erreur == null) verifier()
        }
    }

    fun deconnecter() = scope.launch {
        automate?.cancel()
        verrou.withLock {
            interne.update { it.copy(occupe = "Déconnexion…", erreur = null) }
            val erreur = runCatching { moteur.setState(this@Vpn, Tunnel.State.DOWN, null) }.exceptionOrNull()
            interne.update { it.copy(occupe = null, erreur = erreur?.let { "Déconnexion impossible : ${it.message}" }) }
        }
    }

    fun verifier() {
        if (!interne.value.connecte) return
        verification?.cancel()
        verification = scope.launch {
            enLigne().first() // au démarrage du téléphone, le réseau arrive après nous
            val ip = AirVpn.ipVisible()
            if (ip == null) etat.value.serveur?.let { echecs[it.nom] = SystemClock.elapsedRealtime() }
            interne.update { if (it.connecte) it.copy(ip = ip, verifie = true) else it }
        }
    }

    /** Émet dès qu'il y a du Wi-Fi ou du réseau mobile sous le VPN. */
    private fun enLigne() = callbackFlow {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val ecoute = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                trySend(network)
            }
        }
        // Sauf mention contraire, une demande exclut les VPN.
        val demande = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        cm.registerNetworkCallback(demande.build(), ecoute)
        awaitClose { cm.unregisterNetworkCallback(ecoute) }
    }

    fun erreurLue() = interne.update { it.copy(erreur = null) }

    /** Réglages d'Android : VPN permanent, et blocage d'Internet sans VPN. Connus tunnel ouvert. */
    fun permanent() = runCatching { interne.value.connecte && moteur.isAlwaysOn }.getOrDefault(false)
    fun blocage() = runCatching { interne.value.connecte && moteur.isLockdownEnabled }.getOrDefault(false)
}
