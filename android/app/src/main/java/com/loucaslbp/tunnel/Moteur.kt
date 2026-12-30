package com.loucaslbp.tunnel

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.Process
import com.wireguard.config.Config
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress

/** L'interface du VPN, et dessus WireGuard et notre filtre, compilés depuis android/moteur. */
object Moteur {
    private var tun: ParcelFileDescriptor? = null
    private var forme: List<Any>? = null // celle de l'interface ouverte
    private var serveur: Any? = null // au bout du tunnel
    private var airVpn: Config? = null // celle du tunnel ouvert
    private var maison: String? = null // ce qui a été demandé au second tunnel, vers la box, s'il est ouvert
    val ouvert get() = tun != null

    init {
        System.loadLibrary("moteur")
    }

    private external fun demarrer(tun: Int): Boolean
    private external fun configurer(config: String, autreServeur: Boolean): Boolean
    private external fun prise(v6: Boolean, maison: Boolean): Int
    private external fun arreter()
    private external fun demarrerMaison(): Boolean
    private external fun configurerMaison(config: String, adresses: String): Boolean
    private external fun arreterMaison()

    /** Remplace la liste des applis coupées, même tunnel ouvert. */
    external fun couper(uids: IntArray)

    /** Ce qui est passé dans le tunnel depuis son ouverture, dans les deux sens. */
    external fun octets(): Long

    /** La box a-t-elle répondu depuis moins de deux minutes ? Sinon, l'appelle : il faut redemander peu après. */
    external fun maisonRepond(): Boolean

    /**
     * Ouvre le tunnel, ou change de serveur. L'interface est gardée si elle convient : le temps qu'Android en
     * change, les applis sortent en direct, environ un vingtième de seconde.
     */
    fun ouvrir(service: VpnService, config: Config) {
        val i = config.`interface`
        val pair = config.peers.single()
        val voulue = listOf(i.addresses, i.dnsServers, i.mtu, pair.allowedIps)
        // Le dernier appel ne change rien, mais Android ne l'accepte que si notre VPN est vraiment ouvert.
        val gardee = tun?.takeIf { forme == voulue && service.setUnderlyingNetworks(null) }
        val nouvelle = gardee ?: etablir(service, config)
        val demarre = demarrer(nouvelle.dup().detachFd())
        if (gardee == null) tun?.close()
        tun = nouvelle
        forme = voulue
        // Rien ne part avant la suite : WireGuard doit d'abord pouvoir passer à côté du VPN.
        service.protect(prise(v6 = false, maison = false))
        service.protect(prise(v6 = true, maison = false))
        // Vers un autre serveur, les connexions en cours ne mènent plus à rien : le moteur les rompt.
        if (!demarre || !configurer(config.toWgUserspaceString(), pair.endpoint != serveur)) {
            fermer()
            throw Erreur("Le moteur du tunnel ne démarre pas.")
        }
        serveur = pair.endpoint
        airVpn = config
    }

    fun fermer() {
        arreter()
        maison = null
        tun?.close()
        tun = null
    }

    /** Le second tunnel mène-t-il à cette box, avec les adresses d'AirVPN du moment ? */
    fun maisonOuverte(box: Config) = maison == box.toWgQuickString() + adresses(box)

    /**
     * Ouvre un second tunnel vers la box, dans la même interface, qui ne bouge pas. Il reste ouvert quand AirVPN
     * change de serveur. [config] : celle de la box pour le moteur, avec son adresse IP.
     */
    fun ouvrirMaison(box: Config, config: String) {
        val demarre = demarrerMaison()
        Vpn.horsTunnel(prise(v6 = false, maison = true))
        Vpn.horsTunnel(prise(v6 = true, maison = true))
        if (demarre && configurerMaison(config, adresses(box))) maison = box.toWgQuickString() + adresses(box)
        else fermerMaison()
    }

    fun fermerMaison() {
        arreterMaison()
        maison = null
    }

    /** Notre adresse chez AirVPN, celle chez la box, puis les DNS d'AirVPN, qui ne vont jamais à la maison. */
    private fun adresses(box: Config): String {
        val vpn = airVpn!!
        val dns = vpn.`interface`.dnsServers.filterIsInstance<Inet4Address>().map { it.hostAddress }
        return (listOf(Configs.adresse(vpn), Configs.adresse(box)) + dns).joinToString(" ")
    }

    private fun etablir(service: VpnService, config: Config): ParcelFileDescriptor {
        val i = config.`interface`
        val b = service.Builder().setSession("airvpn").setMtu(i.mtu.get()).setMetered(false)
        i.addresses.forEach { b.addAddress(it.address, it.mask) }
        i.dnsServers.forEach { b.addDnsServer(it) }
        config.peers.single().allowedIps.forEach { b.addRoute(it.address, it.mask) }
        return b.establish() ?: throw Erreur("Ouvre Tunnel et autorise la connexion VPN.")
    }

    /** Appelée par le filtre : à quelle appli est cette connexion ? */
    @JvmStatic
    private fun proprietaire(protocole: Int, source: ByteArray, portSource: Int, dest: ByteArray, portDest: Int): Int {
        val uid = Vpn.reseaux.getConnectionOwnerUid(
            protocole, InetSocketAddress(InetAddress.getByAddress(source), portSource),
            InetSocketAddress(InetAddress.getByAddress(dest), portDest)
        )
        // Pour ce paquet, le filtre a encore l'ancienne liste. D'un inconnu, il le refuse aussi.
        return if (Vpn.decouvrir(uid)) Process.INVALID_UID else uid
    }
}

/** Le service VPN, tel qu'Android le lance et l'arrête. */
class ServiceVpn : VpnService() {
    override fun onCreate() {
        actif.value = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        actif.value = this
        // Android le lance sans le nommer pour « VPN permanent », et sans rien dire après un plantage.
        if (intent?.component == null) Vpn.reprendre()
        return START_STICKY
    }

    /** Un autre VPN prend la place, ou « VPN permanent » est retiré. */
    override fun onRevoke() {
        Vpn.constater()
    }

    override fun onDestroy() {
        actif.compareAndSet(this, null)
        Vpn.constater()
    }

    companion object {
        private val actif = MutableStateFlow<ServiceVpn?>(null)

        suspend fun lancer(context: Context): ServiceVpn {
            if (actif.value == null) context.startService(Intent(context, ServiceVpn::class.java))
            return withTimeoutOrNull(5000) { actif.filterNotNull().first() }
                ?: throw Erreur("Android n'a pas lancé le service VPN.")
        }

        fun arreter() {
            actif.value?.stopSelf()
            actif.value = null
        }
    }
}
