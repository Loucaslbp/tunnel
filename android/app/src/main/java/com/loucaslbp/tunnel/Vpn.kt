package com.loucaslbp.tunnel

import android.app.Application
import android.content.Context
import com.wireguard.android.backend.BackendException
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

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

/** Le tunnel, piloté par la bibliothèque officielle WireGuard. */
object Vpn : Tunnel {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val verrou = Mutex()
    private val interne = MutableStateFlow(Etat())
    private lateinit var moteur: GoBackend
    private lateinit var reglages: Reglages
    private var verification: Job? = null
    val etat = interne.asStateFlow()

    fun demarrer(context: Context) {
        reglages = Reglages(context)
        moteur = GoBackend(context)
        interne.update { it.copy(serveur = reglages.serveur) }
        // « VPN permanent » d'Android : il relance le tunnel au démarrage du téléphone.
        GoBackend.setAlwaysOnCallback { reglages.serveur?.let { connecter(it) } }
    }

    override fun getName() = "airvpn"

    override fun onStateChange(newState: Tunnel.State) {
        verification?.cancel()
        interne.update { it.copy(connecte = newState == Tunnel.State.UP, ip = null, verifie = false) }
    }

    fun connecter(serveur: Serveur) = scope.launch {
        verrou.withLock {
            interne.update { it.copy(occupe = "Connexion à ${serveur.ville}…", erreur = null) }
            val erreur = try {
                val conf = reglages.conf ?: throw Erreur("Ajoute d'abord ta config AirVPN.")
                moteur.setState(this@Vpn, Tunnel.State.UP, Configs.pour(conf, serveur.ip, reglages.reseauLocal))
                reglages.serveur = serveur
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
            val ip = AirVpn.ipVisible()
            interne.update { if (it.connecte) it.copy(ip = ip, verifie = true) else it }
        }
    }

    fun erreurLue() = interne.update { it.copy(erreur = null) }

    /** Vrai si Android bloque Internet sans VPN. Connu seulement quand le tunnel tourne. */
    fun blocageActif() = runCatching { interne.value.connecte && moteur.isLockdownEnabled }.getOrDefault(false)
}
