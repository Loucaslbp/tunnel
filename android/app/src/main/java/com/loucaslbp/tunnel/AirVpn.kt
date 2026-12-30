package com.loucaslbp.tunnel

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.text.Normalizer

data class Serveur(
    val nom: String, val ville: String, val ip: String, val charge: Int, val code: String,
    val libre: Int = 0 // débit qu'un utilisateur peut encore y trouver, en Mbit/s
) {
    val pays get() = NOMS[code] ?: ville

    fun json(): JSONObject = JSONObject()
        .put("nom", nom).put("ville", ville).put("ip", ip).put("charge", charge).put("code", code)
        .put("libre", libre)

    companion object {
        fun lire(j: JSONObject) = Serveur(
            j.getString("nom"), j.getString("ville"), j.getString("ip"), j.getInt("charge"),
            j.getString("code"), j.optInt("libre")
        )
    }
}

data class Pays(
    val code: String, val nom: String, val en: String, val europe: Boolean, val serveurs: List<Serveur>
) {
    val mots = simple("$nom $en ${serveurs.joinToString(" ") { it.ville }}")
}

private val NOMS = mapOf(
    "at" to "Autriche", "au" to "Australie", "be" to "Belgique", "bg" to "Bulgarie", "br" to "Brésil",
    "ca" to "Canada", "ch" to "Suisse", "cz" to "Tchéquie", "de" to "Allemagne", "dk" to "Danemark",
    "ee" to "Estonie", "es" to "Espagne", "fi" to "Finlande", "fr" to "France", "gb" to "Royaume-Uni",
    "gr" to "Grèce", "hk" to "Hong Kong", "hu" to "Hongrie", "ie" to "Irlande", "it" to "Italie",
    "jp" to "Japon", "lt" to "Lituanie", "lu" to "Luxembourg", "lv" to "Lettonie", "nl" to "Pays-Bas",
    "no" to "Norvège", "nz" to "Nouvelle-Zélande", "pl" to "Pologne", "pt" to "Portugal",
    "ro" to "Roumanie", "rs" to "Serbie", "se" to "Suède", "sg" to "Singapour", "sk" to "Slovaquie",
    "tw" to "Taïwan", "ua" to "Ukraine", "us" to "États-Unis"
)

fun nomPays(code: String): String? = NOMS[code]

/** Minuscules sans accents, pour trier et chercher. */
fun simple(texte: String) =
    Normalizer.normalize(texte.lowercase(), Normalizer.Form.NFD).replace(Regex("\\p{Mn}+"), "")

fun drapeau(code: String) = code.map { Character.toString(0x1F1E6 + (it - 'a')) }.joinToString("")

/** Télécharge vers [sortie], sans jamais dépasser [maxi] octets. La [cle] API part dans un en-tête, pas dans [url]. */
fun telecharger(url: String, maxi: Long, sortie: OutputStream, delai: Int = 15_000, cle: String? = null) {
    val c = URL(url).openConnection() as HttpURLConnection
    c.connectTimeout = delai
    c.readTimeout = delai
    c.setRequestProperty("User-Agent", "Tunnel")
    c.setRequestProperty("Connection", "close") // gardée, une connexion d'avant le VPN ne passerait pas par lui
    cle?.let { c.setRequestProperty("API-KEY", it) }
    try {
        if (c.responseCode != 200) throw ReponseHttp(c.responseCode)
        var total = 0L
        val tampon = ByteArray(64 * 1024)
        c.inputStream.use { entree ->
            while (true) {
                val n = entree.read(tampon)
                if (n < 0) break
                total += n
                if (total > maxi) throw IOException("fichier trop gros")
                sortie.write(tampon, 0, n)
            }
        }
    } finally {
        c.disconnect()
    }
}

class ReponseHttp(val code: Int) : IOException("réponse $code")

fun telechargerTexte(url: String, maxi: Long, delai: Int = 15_000, cle: String? = null) =
    ByteArrayOutputStream().also { telecharger(url, maxi, it, delai, cle) }.toString("UTF-8")

object AirVpn {
    private const val API = BuildConfig.AIRVPN
    private val IPV4 = Regex("""\d{1,3}(\.\d{1,3}){3}""")

    /** Serveurs en bon état groupés par pays, le moins chargé en premier. */
    fun trier(brut: String): List<Pays> {
        val liste = JSONObject(brut).getJSONArray("servers")
        val noms = HashMap<String, Pair<String, Boolean>>()
        val serveurs = (0 until liste.length()).mapNotNull { i ->
            val s = liste.getJSONObject(i)
            val code = s.optString("country_code").lowercase()
            val ip = s.optString("ip_v4_in3")
            if (s.optString("health") != "ok" || !code.matches(Regex("[a-z]{2}")) || !ip.matches(IPV4)) null
            else {
                noms[code] = s.optString("country_name") to (s.optString("continent") == "Europe")
                Serveur(
                    s.optString("public_name"), s.optString("location"), ip, s.optInt("currentload"), code,
                    // AirVPN additionne l'envoi et la réception : on ne profite que de la moitié.
                    (s.optInt("bw_max") - s.optInt("bw")).coerceAtLeast(0) / 2
                )
            }
        }
        return serveurs.groupBy { it.code }.map { (code, groupe) ->
            val (en, europe) = noms.getValue(code)
            Pays(code, NOMS[code] ?: en, en, europe, groupe.sortedBy { it.charge })
        }
    }

    private fun memoire(context: Context) = File(context.cacheDir, "serveurs.json")

    /** La dernière liste reçue, sans passer par Internet. */
    fun connus(context: Context): List<Pays> =
        runCatching { trier(memoire(context).readText()) }.getOrDefault(emptyList())

    /** Renvoie la liste et si elle est à jour, avec la dernière connue si le site ne répond pas. */
    suspend fun pays(context: Context): Pair<List<Pays>, Boolean> = withContext(Dispatchers.IO) {
        val memoire = memoire(context)
        try {
            val brut = telechargerTexte("$API/status/?format=json", 8L shl 20)
            val pays = trier(brut)
            if (pays.isEmpty()) throw IOException("liste vide")
            memoire.writeText(brut)
            pays to true
        } catch (e: Exception) {
            if (e !is IOException && e !is JSONException) throw e
            connus(context) to false
        }
    }

    /** Demande à AirVPN s'il nous voit passer par lui : renvoie l'IP visible, ou null. */
    suspend fun ipVisible(): String? = withContext(Dispatchers.IO) {
        repeat(5) { essai ->
            if (essai > 0) delay(1000)
            try {
                val j = JSONObject(telechargerTexte("$API/whatismyip/?format=json", 64 * 1024, 5_000))
                // Un « non » juste après l'ouverture : Android faisait encore sortir l'app en direct. On insiste.
                if (j.optBoolean("airvpn")) return@withContext j.optString("ip")
            } catch (_: IOException) {
            } catch (_: JSONException) {
            }
        }
        null
    }
}
