package com.loucaslbp.tunnel

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.net.URLEncoder
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import java.util.Locale

// Même lecture et mêmes textes que l'app Linux (« Compte AirVPN » dans linux/tunnel.py).

private const val CONNEXIONS_MAX = 5 // en même temps, chez AirVPN

/** Un appareil du compte. [serveur] est null s'il n'est pas connecté. [age] : depuis quand, en secondes. */
data class AppareilCompte(
    val nom: String, val serveur: String?, val age: Long?, val ville: String = "", val code: String = "",
    val ip: String = "", val recoit: Double = 0.0, val envoie: Double = 0.0 // en Mbit/s
) {
    val detail: String
        get() {
            if (serveur == null) return age?.let { "Vu il y a ${ecrireDuree(it)}" } ?: "Jamais connecté"
            val ou = listOfNotNull(nomPays(code), ville.ifEmpty { null }).joinToString(", ")
            val depuis = age?.let { "Depuis ${ecrireDuree(it)}, " }.orEmpty()
            return "$ou ($serveur)\n$depuis" + String.format(Locale.FRANCE, "↓ %.1f  ↑ %.1f Mbit/s", recoit, envoie)
        }

    /** Est-il connecté avec cette adresse ? AirVPN peut en donner plusieurs, collées dans le même texte. */
    fun aPourAdresse(adresse: String?) = serveur != null && adresse in ip.split(Regex("""[^\d.]+"""))
}

data class Compte(val jours: Int?, val appareils: List<AppareilCompte>) {
    val resume: String
        get() {
            val n = appareils.count { it.serveur != null }
            val reste = jours?.let { " Abonnement : encore $it jour${if (it > 1) "s" else ""}." }.orEmpty()
            return "$n connexion${if (n > 1) "s" else ""} sur $CONNEXIONS_MAX.$reste"
        }
}

fun ecrireDuree(secondes: Long) = when {
    secondes >= 86_400 -> (secondes / 86_400).let { "$it jour${if (it > 1) "s" else ""}" }
    secondes >= 3_600 -> "${secondes / 3_600} h"
    secondes >= 60 -> "${secondes / 60} min"
    else -> "moins d'une minute"
}

object CompteAirVpn {
    suspend fun lire(cle: String): Compte = withContext(Dispatchers.IO) {
        resumer(
            demander("userinfo", cle), demander("devices", cle, "&action=list"), System.currentTimeMillis() / 1000
        )
    }

    /** Toujours avec le nom d'un appareil : sans lui, AirVPN les déconnecte tous. */
    suspend fun deconnecter(cle: String, appareil: String) {
        withContext(Dispatchers.IO) {
            demander("disconnect", cle, "&device=" + URLEncoder.encode(appareil, "UTF-8"))
        }
    }

    private fun demander(service: String, cle: String, options: String = ""): JSONObject {
        val adresse = "${BuildConfig.AIRVPN}/$service/?format=json$options"
        val rep = try {
            JSONObject(telechargerTexte(adresse, 1L shl 20, 10_000, cle))
        } catch (e: ReponseHttp) {
            JSONObject().put("error", if (e.code == 401 || e.code == 403) "Not authorized" else "erreur ${e.code}")
        } catch (_: IllegalArgumentException) { // un accent, par exemple, ne passe pas dans un en-tête
            JSONObject().put("error", "Not authorized")
        } catch (_: IOException) {
            throw Erreur("airvpn.org ne répond pas.")
        } catch (_: JSONException) {
            throw Erreur("airvpn.org ne répond pas.")
        }
        // Réussite : {"result": "ok", …}. Échec : {"result": raison} ou {"error": raison}.
        val raison = rep.texte("result").ifEmpty { rep.texte("error") }.ifEmpty { "réponse illisible" }
        if (raison == "Not authorized") throw Erreur("AirVPN refuse cette clé. Vérifie qu'elle est bien activée.")
        if (raison != "ok") throw Erreur("AirVPN a refusé la demande : $raison")
        return rep
    }

    /** Les connectés d'abord, puis les autres du plus récent au plus ancien. */
    fun resumer(infos: JSONObject, appareils: JSONObject, maintenant: Long): Compte {
        val connectes = infos.optJSONArray("sessions").objets().map { s ->
            AppareilCompte(
                s.texte("device_name").ifEmpty { "Appareil sans nom" }, s.texte("server_name").ifEmpty { "?" },
                s.age("connected_since", maintenant), s.texte("server_location"),
                s.texte("server_country_code").lowercase(), s.texte("vpn_ip"),
                // Vu du serveur : ce qu'il écrit est ce que l'appareil reçoit.
                s.optDouble("speed_write", 0.0) * 8 / 1e6, s.optDouble("speed_read", 0.0) * 8 / 1e6
            )
        }
        val noms = connectes.map { it.nom }.toSet()
        val eteints = appareils.optJSONArray("devices").objets()
            .filter { it.texte("name").isNotEmpty() && it.texte("name") !in noms }
            .map { AppareilCompte(it.texte("name"), null, it.age("vpn_last_to", maintenant)) }
            .sortedBy { it.age ?: Long.MAX_VALUE }
        val jours = infos.optJSONObject("user")?.takeUnless { it.isNull("expiration_days") }?.optInt("expiration_days")
        return Compte(jours, connectes + eteints)
    }

    private fun JSONArray?.objets() = if (this == null) emptyList() else (0 until length()).mapNotNull(::optJSONObject)

    private fun JSONObject.texte(nom: String) = if (isNull(nom)) "" else optString(nom)

    /** Secondes depuis cette date, qu'AirVPN donne en UTC sous deux formes. null si absente. */
    private fun JSONObject.age(champ: String, maintenant: Long): Long? {
        val quand = optLong("${champ}_unix").takeIf { it > 0 } ?: try {
            LocalDateTime.parse(texte("${champ}_date"), DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"))
                .toEpochSecond(ZoneOffset.UTC)
        } catch (_: DateTimeParseException) {
            return null
        }
        return (maintenant - quand).coerceAtLeast(0)
    }
}
