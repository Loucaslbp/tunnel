package com.loucaslbp.tunnel

import java.util.Locale

// Même classement que l'app Linux (linux/tunnel.py) : les deux doivent rester d'accord.

enum class Tri(val titre: String, val enAvant: String) {
    CONSEIL("Recommandé", "Recommandé pour toi"),
    PING("Ping", "Le plus proche"),
    DEBIT("Débit libre", "Le plus de débit libre"),
    CHARGE("Charge", "Le moins chargé"),
    NOM("Nom", "Recommandé pour toi")
}

enum class Qualite(val texte: String) {
    EXCELLENT("Excellent"), BON("Bon"), MOYEN("Moyen"), SATURE("Saturé"), LOIN("Loin")
}

/** Au-delà, une connexion normale ne profite plus du débit en plus (Mbit/s). */
private const val DEBIT_UTILE = 1000
private const val PING_INCONNU = 100

/** Les serveurs d'une même ville ont le même ping : on n'en mesure qu'un. */
val Serveur.lieu get() = "$code/$ville"

/**
 * Temps estimé, en secondes, pour charger une page lourde (25 Mo). Le plus petit gagne.
 * 20 allers-retours (le ping), plus le transfert dans le débit libre : un serveur proche
 * mais saturé perd contre un serveur un peu plus loin mais libre.
 */
fun note(s: Serveur, ms: Int?) =
    20 * (ms ?: PING_INCONNU) / 1000.0 + 200.0 / s.libre.coerceIn(1, DEBIT_UTILE)

/** Verdict lisible, ou null tant qu'on ne connaît pas la distance d'un serveur libre. */
fun qualite(s: Serveur, ms: Int?): Qualite? {
    val n = note(s, ms)
    val sature = n >= 3 && 200.0 / s.libre.coerceAtLeast(1) > n / 2
    return when {
        sature -> Qualite.SATURE
        ms == null -> null
        n < 0.9 -> Qualite.EXCELLENT
        n < 1.6 -> Qualite.BON
        n < 3 -> Qualite.MOYEN
        else -> Qualite.LOIN
    }
}

/** Place d'un serveur selon le tri : le plus petit d'abord. */
fun rang(s: Serveur, tri: Tri, pings: Map<String, Int>): Double = when (tri) {
    Tri.DEBIT -> -s.libre.toDouble()
    Tri.CHARGE -> s.charge.toDouble()
    Tri.PING -> (pings[s.lieu] ?: 1_000_000) + s.charge / 1000.0
    Tri.CONSEIL, Tri.NOM -> note(s, pings[s.lieu])
}

/** Le serveur utilisé quand on touche un pays. Évite ceux qui viennent d'échouer. */
fun Pays.meilleur(tri: Tri, pings: Map<String, Int>, evites: Set<String> = emptySet()): Serveur =
    serveurs.filter { it.nom !in evites }.ifEmpty { serveurs }.minBy { rang(it, tri, pings) }

/** Le pays mis en avant selon le tri. Sans ping mesuré, on reste en Europe. */
fun conseille(pays: List<Pays>, tri: Tri, pings: Map<String, Int>, evites: Set<String> = emptySet()): Pays? =
    pays.filter { pings.isNotEmpty() || it.europe }.minByOrNull { rang(it.meilleur(tri, pings, evites), tri, pings) }

/** Le meilleur serveur de tous les pays. */
fun recommande(pays: List<Pays>, pings: Map<String, Int>, evites: Set<String> = emptySet()): Serveur? =
    pays.filter { pings.isNotEmpty() || it.europe }.flatMap { it.serveurs }
        .filter { it.nom !in evites }.minByOrNull { note(it, pings[it.lieu]) }

/**
 * Le serveur vers lequel partir si l'actuel est saturé, en panne ou retiré. null = rester.
 * Dans le pays [voulu], choisi à la main, on reste tant qu'un serveur y répond.
 */
fun remplacant(
    pays: List<Pays>, actuel: Serveur, voulu: String?, pings: Map<String, Int>, evites: Set<String> = emptySet()
): Serveur? {
    fun noter(s: Serveur) = note(s, pings[s.lieu])
    val ici = pays.flatMap { it.serveurs }.find { it.nom == actuel.nom && it.nom !in evites }
    if (ici != null && qualite(ici, pings[ici.lieu]) != Qualite.SATURE) return null
    val choix = pays.filter { pings.isNotEmpty() || it.europe || it.code == voulu }.flatMap { it.serveurs }
        .filter { it.nom != actuel.nom && it.nom !in evites }
    val surPlace = choix.filter { it.code == voulu }
    val mieux = (if (voulu != null && (ici != null || surPlace.isNotEmpty())) surPlace else choix)
        .minByOrNull(::noter) ?: return null
    return mieux.takeIf { ici == null || noter(it) <= noter(ici) / 2 } // assez mieux pour une coupure ?
}

// Espaces et barre insécables : « 4,8 Gbit/s » ne se coupe pas en fin de ligne.
fun ecrireDebit(mbits: Int) =
    if (mbits >= 1000) String.format(Locale.FRANCE, "%.1f\u00A0Gbit/\u2060s", mbits / 1000.0)
    else "$mbits\u00A0Mbit/\u2060s"
