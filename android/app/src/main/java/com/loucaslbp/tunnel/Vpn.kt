package com.loucaslbp.tunnel

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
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
    val local: Boolean = false, // la maison se joint en direct
    val box: Boolean = false, // ailleurs, elle se joint par la box
    val erreur: String? = null
) {
    /** Par où on joint la maison. Null sans VPN : tout passe alors en direct. */
    val maison get() = when {
        !connecte -> null
        local -> "en direct"
        box -> "par ta box"
        else -> "fermée"
    }
}

private const val VEILLE = 15 * 60_000L // entre deux vérifications du serveur
private const val TRANSFERT = 20 // Mbit/s : au-delà, un transfert est en cours et le serveur suit

/** Le tunnel : quand l'ouvrir, vers quel serveur, et s'il marche. */
object Vpn {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val verrou = Mutex()
    private val interne = MutableStateFlow(Etat())
    private val ici = MutableStateFlow<Lieu?>(null) // null : Android n'a encore rien dit
    private lateinit var reglages: Reglages
    private lateinit var app: Context
    private var verification: Job? = null
    private var automate: Job? = null // change de serveur sans qu'on le demande
    private val echecs = ConcurrentHashMap<String, Long>() // serveur sans réponse : heure de l'échec
    private var coupees = emptySet<Int>() // uid des applis que le moteur coupe
    private val vues = mutableSetOf<Int>() // uid que le filtre a vus passer depuis que cette liste a changé
    val etat = interne.asStateFlow()
    val lieu = ici.asStateFlow()
    val reseaux: ConnectivityManager by lazy { app.getSystemService(ConnectivityManager::class.java) }

    fun demarrer(context: Context) {
        app = context.applicationContext
        reglages = Reglages(context)
        interne.update { it.copy(serveur = reglages.serveur) }
        scope.launch {
            // Si Android refusait cette écoute, tant pis : une app qui plante au démarrage ne se met plus à jour.
            lieux().catch { }.distinctUntilChanged().collectLatest {
                ici.value = it
                delay(3000) // l'IPv6 arrive parfois après l'IPv4
                ici.value = it.copy(pose = true)
            }
        }
        scope.launch { ici.collect { constater() } }
        // Rien quand l'écran est éteint. Et ces petites attentes ne réveillent jamais le téléphone.
        val ecran = context.getSystemService(PowerManager::class.java)
        scope.launch {
            var derniere = SystemClock.elapsedRealtime()
            while (true) {
                delay(30_000)
                if (!ecran.isInteractive) continue
                if (SystemClock.elapsedRealtime() - derniere < VEILLE) continue
                derniere = SystemClock.elapsedRealtime()
                if (reglages.veille && etat.value.connecte && etat.value.occupe == null) {
                    val tache = launch { veiller() }
                    automate = tache
                    tache.join()
                }
            }
        }
    }

    /**
     * Android nous lance : au démarrage du téléphone, après une mise à jour ou après un plantage. On ne change
     * de serveur que dans le premier cas.
     */
    fun reprendre() {
        if (reglages.allumage == numeroAllumage() || !reglages.meilleurAuDemarrage) {
            reglages.serveur?.let { connecter(it) }
        } else {
            automate = scope.launch { connecterAuMieux() }
        }
    }

    /**
     * Une mise à jour vient de fermer le tunnel. « VPN permanent » le rouvre aussi, mais pas à tous les coups : il ne
     * fait rien si Android croit encore l'ancien ouvert.
     */
    fun rouvrir() = scope.launch {
        if (reglages.ouvert && reglages.allumage == numeroAllumage() && !etat.value.connecte)
            reglages.serveur?.let { connecter(it).join() }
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
            attendreReponse()
            if (etat.value.ip != null) {
                pays = AirVpn.pays(app).first
                pings = Pings.actualiser(app, pays)
            }
            if (!etat.value.connecte) return // déconnecté entre-temps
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
            attendreReponse()
            if (etat.value.ip != null || !etat.value.verifie) return
        }
    }

    /** La réponse d'AirVPN, même si un changement de réseau fait reposer la question. */
    private suspend fun attendreReponse() = etat.first { it.verifie || !it.connecte }

    /** Ce qui passe dans le tunnel en ce moment, en Mbit/s, mesuré sur 3 secondes. */
    private suspend fun debit(): Double {
        val avant = Moteur.octets()
        delay(3000)
        return (Moteur.octets() - avant) * 8 / 3 / 1e6
    }

    /** Les serveurs restés sans réponse depuis moins de 10 minutes. */
    fun evites(): Set<String> {
        val limite = SystemClock.elapsedRealtime() - 600_000
        echecs.values.removeAll { it < limite }
        return echecs.keys.toSet()
    }

    /** Fait passer une prise réseau à côté du tunnel. Android ne l'accorde qu'à l'app du VPN. */
    fun horsTunnel(prise: Int) = VpnService().protect(prise)

    fun connecter(serveur: Serveur): Job {
        automate?.cancel() // un choix fait à la main l'emporte
        return ouvrir(serveur)
    }

    private fun ouvrir(serveur: Serveur) = scope.launch {
        verrou.withLock { etablir(serveur, "Connexion à ${serveur.ville}…") }
    }

    private suspend fun etablir(serveur: Serveur, action: String) {
        verification?.cancel()
        interne.update { it.copy(occupe = action, erreur = null) }
        val erreur = try {
            val conf = reglages.conf ?: throw Erreur("Ajoute d'abord ta config AirVPN.")
            if (VpnService.prepare(app) != null) throw Erreur("Ouvre Tunnel et autorise la connexion VPN.")
            appliquerCoupures()
            val local = accesVoulu()
            Moteur.ouvrir(ServiceVpn.lancer(app), Configs.pour(conf, serveur.ip, local))
            reglages.serveur = serveur
            reglages.allumage = numeroAllumage()
            reglages.ouvert = true
            interne.update { it.copy(connecte = true, serveur = serveur, ip = null, verifie = false, local = local) }
            suivreMaison()
            null
        } catch (e: Erreur) {
            e.message
        } catch (e: Exception) {
            "Le tunnel ne s'est pas ouvert : ${e.message}"
        }
        if (Moteur.ouvert) verifier() else fermer()
        interne.update { it.copy(occupe = null, erreur = erreur) }
    }

    /** Ouvre, garde ou ferme le chemin de la box, selon les réglages. AirVPN n'en dépend jamais. */
    private suspend fun suivreMaison() {
        val box = reglages.box.takeIf { reglages.parLaBox }
        if (box == null) Moteur.fermerMaison()
        else if (!Moteur.maisonOuverte(box)) {
            Moteur.fermerMaison()
            // Si la box a un nom de domaine, le DNS peut se faire attendre.
            val config = withTimeoutOrNull(3000) { scope.async { box.toWgUserspaceString() }.await() }
            if (config != null && "endpoint=" in config) Moteur.ouvrirMaison(box, config) // sinon, introuvable
        }
        interne.update { it.copy(box = box != null && Moteur.maisonOuverte(box)) }
    }

    /** Là où on est, faut-il joindre la maison en direct ? */
    private suspend fun accesVoulu() = when (reglages.acces) {
        Acces.JAMAIS -> false
        // En 4G, il n'y a rien à joindre en direct : la box prend la suite.
        Acces.PARTOUT -> !reglages.parLaBox || lieuConnu()?.vide == false
        Acces.CHEZ_MOI -> lieuConnu()?.cle in reglages.maisons
    }

    /** Quand Tunnel vient d'être lancé, Android met un instant à dire où on est. */
    private suspend fun lieuConnu() = withTimeoutOrNull(1000) { ici.filterNotNull().first() }

    /** Quand la liste des applis à couper a changé. Le tunnel reste ouvert. */
    fun couper() = scope.launch { appliquerCoupures() }

    @Synchronized
    private fun appliquerCoupures() {
        val choisies = reglages.coupees
        // Android peut donner un uid à part aux publicités d'une appli : le sien plus 10 000.
        val uids = Applis.presentes(app, choisies).values.flatMap { listOf(it, it + 10_000) }.toMutableSet()
        if (choisies.isNotEmpty()) uids += Process.INVALID_UID // même désinstallées, le filtre guette leur retour
        if (uids == coupees) return
        Moteur.couper(uids.toIntArray())
        coupees = uids
        vues.clear()
    }

    /**
     * Le filtre voit passer cette appli. La première fois, on relit la liste : une appli réinstallée change d'uid,
     * et Android ne l'annonce qu'une ou deux secondes plus tard. Vrai si on découvre qu'elle est coupée.
     */
    @Synchronized
    fun decouvrir(uid: Int): Boolean {
        if (uid in vues) return false
        appliquerCoupures()
        vues += uid
        return uid in coupees
    }

    fun deconnecter() = scope.launch {
        automate?.cancel()
        verrou.withLock {
            interne.update { it.copy(occupe = "Déconnexion…", erreur = null) }
            fermer()
            interne.update { it.copy(occupe = null) }
        }
    }

    private fun fermer() {
        verification?.cancel()
        Moteur.fermer()
        reglages.ouvert = false
        ServiceVpn.arreter()
        interne.update { it.copy(connecte = false, ip = null, verifie = false, local = false, box = false) }
    }

    /** Notre VPN a pu être fermé par Android, et l'accès à la maison ne plus être celui qu'il faut. */
    fun constater() = scope.launch {
        verrou.withLock {
            val e = etat.value
            if (!e.connecte || e.serveur == null) return@withLock
            if (!VpnService().setUnderlyingNetworks(null)) return@withLock fermer()
            if (accesVoulu() != e.local) etablir(e.serveur, "Accès à ta maison…") else suivreMaison()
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
            // Au démarrage, le nom de domaine de la box ne se trouve pas avant l'arrivée du réseau.
            if (ip != null && reglages.parLaBox && !etat.value.box) constater()
        }
    }

    /** Émet dès qu'il y a du Wi-Fi ou du réseau mobile sous le VPN. */
    private fun enLigne() = callbackFlow {
        val ecoute = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                trySend(network)
            }
        }
        // Sauf mention contraire, une demande exclut les VPN.
        val demande = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        reseaux.registerNetworkCallback(demande.build(), ecoute)
        awaitClose { reseaux.unregisterNetworkCallback(ecoute) }
    }

    /** Le réseau sous le VPN, chaque fois qu'il change. */
    private fun lieux() = callbackFlow<Lieu> {
        val ecoute = object : ConnectivityManager.NetworkCallback() {
            private var fixe = false
            private var lu: Lieu? = null

            private fun dire() {
                lu?.let { trySend(if (fixe) it else Lieu()) }
            }

            override fun onAvailable(network: Network) {
                lu = null
            }

            override fun onCapabilitiesChanged(network: Network, c: NetworkCapabilities) {
                // Android compte les données d'un partage de connexion, comme celles du réseau mobile.
                fixe = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) &&
                    (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                        c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
                dire()
            }

            override fun onLinkPropertiesChanged(network: Network, l: LinkProperties) {
                val lieu = Lieu.lire(l)
                // Quand Internet tombe, la box n'annonce plus son IPv6. Si le reste est pareil, on n'a pas bougé.
                lu = lieu.copy(box = lieu.box ?: lu?.takeIf { it.adresses == lieu.adresses }?.box)
                dire()
            }

            override fun onLost(network: Network) {
                trySend(Lieu())
            }
        }
        // Comme dans enLigne(), les VPN sont exclus. Un seul réseau à la fois : celui dont Android se sert.
        val demande = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        reseaux.registerBestMatchingNetworkCallback(demande.build(), ecoute, Handler(Looper.getMainLooper()))
        awaitClose { reseaux.unregisterNetworkCallback(ecoute) }
    }

    fun erreurLue() = interne.update { it.copy(erreur = null) }

    /** Réglages d'Android : VPN permanent, et blocage d'Internet sans VPN. Connus tunnel ouvert. */
    fun permanent() = etat.value.connecte && VpnService().isAlwaysOn
    fun blocage() = etat.value.connecte && VpnService().isLockdownEnabled
}
