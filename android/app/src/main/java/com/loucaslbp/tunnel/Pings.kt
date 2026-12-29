package com.loucaslbp.tunnel

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructTimeval
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import java.io.FileDescriptor
import java.io.IOException
import java.net.InetAddress
import kotlin.math.roundToInt

/** Temps de réponse des serveurs, mesuré à côté du VPN : à travers lui, il serait faux. */
object Pings {
    private val verrou = Mutex()

    /** Faux hors ligne, ou derrière le VPN d'une autre app, qu'on ne peut pas contourner. */
    fun possible(context: Context): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val reseau = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        return Vpn.etat.value.connecte || !reseau.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    /**
     * Mesure un serveur par ville, une fois par heure au plus, sauf si [forcer].
     * Renvoie les derniers pings connus.
     */
    suspend fun actualiser(context: Context, pays: List<Pays>, forcer: Boolean = false): Map<String, Int> =
        verrou.withLock {
            val reglages = Reglages(context)
            if ((reglages.pingsRecents && !forcer) || !possible(context)) return@withLock reglages.pings
            val cibles = LinkedHashMap<String, String>()
            // Du moins chargé au plus chargé : le premier de chaque ville répond le mieux.
            pays.forEach { p -> p.serveurs.forEach { cibles.putIfAbsent(it.lieu, it.ip) } }
            val mesures = mesurer(cibles)
            if (mesures.isNotEmpty()) reglages.pings = mesures
            reglages.pings
        }

    /** {lieu: adresse} vers {lieu: ms}, sans ceux qui ne répondent pas. */
    suspend fun mesurer(cibles: Map<String, String>): Map<String, Int> = coroutineScope {
        val places = Semaphore(12)
        cibles.map { (lieu, ip) ->
            async(Dispatchers.IO) { places.withPermit { ping(ip)?.let { lieu to it } } }
        }.awaitAll().filterNotNull().toMap()
    }

    /** Le plus rapide de trois allers-retours, en millisecondes. */
    private fun ping(ip: String): Int? = try {
        val prise = Os.socket(OsConstants.AF_INET, OsConstants.SOCK_DGRAM, OsConstants.IPPROTO_ICMP)
        try {
            ParcelFileDescriptor.dup(prise).use { Vpn.horsTunnel(it.fd) }
            Os.setsockoptTimeval(
                prise, OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO, StructTimeval.fromMillis(1000)
            )
            Os.connect(prise, InetAddress.getByName(ip), 0)
            (1..3).mapNotNull { allerRetour(prise, it.toByte()) }.minOrNull()
        } finally {
            Os.close(prise)
        }
    } catch (_: ErrnoException) {
        null
    } catch (_: IOException) {
        null
    }

    private fun allerRetour(prise: FileDescriptor, numero: Byte): Int? = try {
        // Demande d'écho ICMP. Le système remplit la somme de contrôle et l'identifiant.
        val demande = ByteArray(16).also { it[0] = 8; it[7] = numero }
        val reponse = ByteArray(64)
        val debut = System.nanoTime()
        Os.write(prise, demande, 0, demande.size)
        do {
            Os.read(prise, reponse, 0, reponse.size)
        } while (reponse[7] != numero) // réponse en retard d'une demande précédente
        ((System.nanoTime() - debut) / 1e6).roundToInt()
    } catch (_: ErrnoException) {
        null // rien reçu en une seconde
    }
}
