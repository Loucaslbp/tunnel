package com.loucaslbp.tunnel

import android.net.LinkProperties
import java.net.Inet4Address
import java.net.Inet6Address

/** Quand joindre en direct les appareils du réseau local, hors du VPN. */
enum class Acces(val titre: String, val detail: String) {
    JAMAIS("Jamais", "Tout passe par le VPN, même à la maison"),
    CHEZ_MOI("Chez moi", "Seulement sur les réseaux que tu choisis"),
    PARTOUT("Partout", "Même sur un Wi-Fi public, où un inconnu peut se faire passer pour ton NAS")
}

/**
 * Le réseau sous le VPN, vide hors d'un Wi-Fi ou d'un câble. Android ne donne le nom du Wi-Fi qu'avec la
 * localisation : on reconnaît donc la box, à ce qu'elle annonce sur son réseau.
 */
data class Lieu(
    val box: String? = null, // son adresse IPv6 locale, qu'elle seule porte
    val adresses: String? = null, // sa passerelle, son DHCP et ses DNS en IPv4 : les mêmes pour tout un modèle de box
    val pose: Boolean = false // depuis assez longtemps pour que l'IPv6 soit arrivé
) {
    val vide get() = box == null && adresses == null

    /** De quoi reconnaître ce réseau, ou null tant qu'on n'est pas sûr. */
    val cle get() = box ?: adresses?.takeIf { pose }

    companion object {
        fun lire(l: LinkProperties): Lieu {
            val passerelles = l.routes.filter { it.isDefaultRoute && it.hasGateway() }.mapNotNull { it.gateway }
            val box = passerelles.filter { it is Inet6Address && it.isLinkLocalAddress }
                // fe80::1 et ses pareilles sont choisies à la main : beaucoup de box ont la même.
                .filter { a -> a.address.slice(8..11).any { it != 0.toByte() } }
                .minOfOrNull { it.hostAddress!!.substringBefore('%') }
            val passerelle = passerelles.find { it is Inet4Address } ?: return Lieu(box)
            // L'adresse de tous les iPhone qui partagent leur connexion en IPv4 : ce n'est jamais chez soi.
            if (passerelle.hostAddress == "172.20.10.1") return Lieu()
            val autres = listOfNotNull(l.dhcpServerAddress) + l.dnsServers.filterIsInstance<Inet4Address>()
            return Lieu(box, (listOf(passerelle) + autres).joinToString(" ") { it.hostAddress!! })
        }

        /** Reconnu faute de mieux à ses adresses, donc pas à coup sûr. */
        fun incertain(cle: String) = ':' !in cle
    }
}
