package com.loucaslbp.tunnel

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.edit
import com.wireguard.config.BadConfigException
import com.wireguard.config.Config
import com.wireguard.config.InetNetwork
import com.wireguard.config.Interface
import com.wireguard.config.Peer
import org.json.JSONException
import org.json.JSONObject
import java.io.BufferedReader
import java.io.StringReader
import java.net.Inet4Address
import java.net.Inet6Address
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** Erreur dont le texte peut être montré tel quel. */
class Erreur(message: String) : Exception(message)

/** Chiffre avec une clé AES gardée par Android Keystore : elle ne quitte jamais le téléphone. */
object Coffre {
    private const val ALIAS = "tunnel"

    private fun cle(): SecretKey {
        val magasin = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (magasin.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val usage = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(
                KeyGenParameterSpec.Builder(ALIAS, usage)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
            )
        }.generateKey()
    }

    fun chiffrer(texte: String): String {
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, cle()) }
        return Base64.encodeToString(c.iv + c.doFinal(texte.toByteArray()), Base64.NO_WRAP)
    }

    fun dechiffrer(texte: String): String? = try {
        val brut = Base64.decode(texte, Base64.NO_WRAP)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, cle(), GCMParameterSpec(128, brut, 0, 12))
        String(c.doFinal(brut, 12, brut.size - 12))
    } catch (_: GeneralSecurityException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    }
}

object Configs {
    const val PORT = 1637 // WireGuard chez AirVPN, sur l'adresse d'entrée n° 3
    private const val CLE_AIRVPN = "PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk="

    // Tout Internet sauf les réseaux privés (10/8, 172.16/12, 192.168/16) et le multicast
    private const val SANS_RESEAU_LOCAL =
        "0.0.0.0/5, 8.0.0.0/7, 11.0.0.0/8, 12.0.0.0/6, 16.0.0.0/4, 32.0.0.0/3, 64.0.0.0/2, " +
            "128.0.0.0/3, 160.0.0.0/5, 168.0.0.0/6, 172.0.0.0/12, 172.32.0.0/11, 172.64.0.0/10, " +
            "172.128.0.0/9, 173.0.0.0/8, 174.0.0.0/7, 176.0.0.0/4, 192.0.0.0/9, 192.128.0.0/11, " +
            "192.160.0.0/13, 192.169.0.0/16, 192.170.0.0/15, 192.172.0.0/14, 192.176.0.0/12, " +
            "192.192.0.0/10, 193.0.0.0/8, 194.0.0.0/7, 196.0.0.0/6, 200.0.0.0/5, 208.0.0.0/4"

    fun lire(texte: String): Config {
        val config = decoder(texte)
        if (!estAirVpn(config))
            throw Erreur("Cette config ne vient pas d'AirVPN. Celle de ta box s'ajoute dans Réglages, Ma maison.")
        return config
    }

    private fun decoder(texte: String): Config {
        val refus = Erreur("Ce n'est pas une config WireGuard complète.")
        if (texte.length > 20_000) throw refus
        val config = try {
            Config.parse(BufferedReader(StringReader(texte)))
        } catch (_: BadConfigException) {
            throw refus
        }
        if (config.peers.size != 1 || adresse(config) == null) throw refus
        return config
    }

    private fun estAirVpn(config: Config) = config.peers.single().run {
        publicKey.toBase64() == CLE_AIRVPN || endpoint.map { it.host }.orElse("").endsWith(".airdns.org")
    }

    /**
     * Une config vers sa box, dont on ne garde que le chemin de la maison : ses réseaux privés, sans DNS ni paquets
     * réguliers. Même tri que lire_conf_perso, dans linux/tunnel.py.
     */
    fun lireBox(texte: String): Config {
        val config = decoder(texte)
        if (estAirVpn(config)) throw Erreur("C'est ta config AirVPN, pas celle de ta box.")
        val p = config.peers.single()
        val point = p.endpoint.orElse(null) ?: throw Erreur("Cette config ne dit pas où joindre ta box.")
        val ici = adresse(config)!!
        // Si aucun réseau n'est nommé : celui de presque toutes les box, et celui de l'adresse qu'elle nous donne.
        val reseaux = p.allowedIps.filter(::prive).ifEmpty {
            listOf("192.168.1.0/24", "$ici/24").map(InetNetwork::parse).filter(::prive)
        }
        val pair = Peer.Builder().setPublicKey(p.publicKey).setEndpoint(point).addAllowedIps(reseaux)
        p.preSharedKey.ifPresent { pair.setPreSharedKey(it) }
        val iface = Interface.Builder().setKeyPair(config.`interface`.keyPair).addAddress(InetNetwork.parse(ici))
        return Config.Builder().setInterface(iface.build()).addPeer(pair.build()).build()
    }

    /** Entièrement dans 10/8, 172.16/12 ou 192.168/16. */
    private fun prive(r: InetNetwork) = r.address is Inet4Address && r.address.isSiteLocalAddress &&
        r.mask >= when (r.address.hostAddress!!.substringBefore('.')) {
            "10" -> 8
            "172" -> 12
            else -> 16
        }

    /** Notre adresse IPv4 dans le tunnel. */
    fun adresse(config: Config) =
        config.`interface`.addresses.map { it.address }.filterIsInstance<Inet4Address>().firstOrNull()?.hostAddress

    /** La même config, vers un autre serveur : les clés d'AirVPN marchent sur tous. */
    fun pour(base: Config, ip: String, reseauLocal: Boolean): Config {
        val i = base.`interface`
        val iface = Interface.Builder()
            .setKeyPair(i.keyPair)
            .addAddresses(i.addresses)
            .addDnsServers(i.dnsServers)
            .setMtu(i.mtu.orElse(1320))
        // Config sans IPv6 : on l'attire dans le tunnel, où il est bloqué, au lieu de le laisser fuir.
        if (i.addresses.none { it.address is Inet6Address })
            iface.addAddress(InetNetwork.parse("fd00:7475:6e6e:656c::2/128"))
        if (i.dnsServers.isEmpty()) iface.parseDnsServers("10.128.0.1")

        val p = base.peers.single()
        val pair = Peer.Builder()
            .setPublicKey(p.publicKey)
            .parseEndpoint("$ip:$PORT")
            .setPersistentKeepalive(15)
            .parseAllowedIPs("::/0")
        p.preSharedKey.ifPresent { pair.setPreSharedKey(it) }
        if (reseauLocal) {
            pair.parseAllowedIPs(SANS_RESEAU_LOCAL)
            // Le DNS du VPN est dans une plage privée : il doit rester dans le tunnel.
            val dns = i.dnsServers.filterIsInstance<Inet4Address>().map { it.hostAddress }
                .ifEmpty { listOf("10.128.0.1") }
            dns.forEach { pair.parseAllowedIPs("$it/32") }
        } else {
            pair.parseAllowedIPs("0.0.0.0/0")
        }
        return Config.Builder().setInterface(iface.build()).addPeer(pair.build()).build()
    }
}

/** Fichiers .tunnel : une config chiffrée par mot de passe, créée par l'app Linux. */
object Partage {
    private const val FORMAT = "tunnel-chiffre-1"

    fun estChiffre(texte: String) = texte.trimStart().startsWith("{") && FORMAT in texte

    fun dechiffrer(texte: String, motDePasse: String): String {
        try {
            val d = JSONObject(texte)
            val tours = d.getInt("tours")
            val iv = Base64.decode(d.getString("iv"), Base64.DEFAULT)
            if (d.getString("format") != FORMAT || tours !in 100_000..5_000_000 || iv.size != 12)
                throw Erreur("Ce fichier chiffré est abîmé.")
            val mdp = motDePasse.filterNot { it.isWhitespace() || it == '-' }.lowercase()
            val sel = Base64.decode(d.getString("sel"), Base64.DEFAULT)
            val cle = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(PBEKeySpec(mdp.toCharArray(), sel, tours, 256)).encoded
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, SecretKeySpec(cle, "AES"), GCMParameterSpec(128, iv))
            c.updateAAD(FORMAT.toByteArray())
            return String(c.doFinal(Base64.decode(d.getString("donnees"), Base64.DEFAULT)))
        } catch (_: AEADBadTagException) {
            throw Erreur("Mot de passe incorrect.")
        } catch (_: JSONException) {
            throw Erreur("Ce fichier chiffré est abîmé.")
        } catch (_: IllegalArgumentException) {
            throw Erreur("Ce fichier chiffré est abîmé.")
        }
    }
}

/** Réglages de l'app. Les configs et la clé API sont secrètes : elles passent par le Coffre. */
class Reglages(context: Context) {
    private val p = context.applicationContext.getSharedPreferences("tunnel", Context.MODE_PRIVATE)

    var conf: Config?
        get() = p.getString("conf", null)?.let(Coffre::dechiffrer)
            ?.let { runCatching { Configs.lire(it) }.getOrNull() }
        set(v) = p.edit(commit = true) {
            if (v == null) remove("conf") else putString("conf", Coffre.chiffrer(v.toWgQuickString()))
        }

    /** Clé API du compte AirVPN, pour voir qui l'utilise. */
    var cleApi: String?
        get() = p.getString("cleApi", null)?.let(Coffre::dechiffrer)
        set(v) = p.edit(commit = true) {
            if (v == null) remove("cleApi") else putString("cleApi", Coffre.chiffrer(v))
        }

    /** Applis à priver d'Internet, par nom de paquet. */
    var coupees: Set<String>
        get() = p.getStringSet("coupees", null)?.toSet() ?: emptySet()
        set(v) = p.edit { putStringSet("coupees", v) }

    var favoris: Set<String>
        get() = p.getStringSet("favoris", null)?.toSet() ?: emptySet()
        set(v) = p.edit { putStringSet("favoris", v) }

    var serveur: Serveur?
        get() = p.getString("serveur", null)?.let { runCatching { Serveur.lire(JSONObject(it)) }.getOrNull() }
        set(v) = p.edit { putString("serveur", v?.json()?.toString()) }

    /** Avant ce choix à trois, « reseauLocal » disait oui ou non. */
    var acces: Acces
        get() = Acces.entries.find { it.name == p.getString("acces", null) }
            ?: if (p.getBoolean("reseauLocal", false)) Acces.PARTOUT else Acces.JAMAIS
        set(v) = p.edit { putString("acces", v.name) }

    /** Les réseaux où on est chez soi : la clé de leur [Lieu], et le nom qu'on leur a donné. */
    var maisons: Map<String, String>
        get() = JSONObject(p.getString("maisons", null) ?: "{}")
            .let { j -> j.keys().asSequence().associateWith(j::getString) }
        set(v) = p.edit { putString("maisons", JSONObject(v).toString()) }

    /** La config de la box, pour joindre la maison de loin. */
    var box: Config?
        get() = p.getString("box", null)?.let(Coffre::dechiffrer)
            ?.let { runCatching { Configs.lireBox(it) }.getOrNull() }
        set(v) = p.edit(commit = true) {
            if (v == null) remove("box") else putString("box", Coffre.chiffrer(v.toWgQuickString()))
        }

    /** Ailleurs que chez soi, joindre la maison par la box. Jamais vrai sans sa config. */
    var parLaBox: Boolean
        get() = p.getBoolean("parLaBox", false) && p.contains("box")
        set(v) = p.edit { putBoolean("parLaBox", v) }

    var tri: Tri
        get() = Tri.entries.find { it.name == p.getString("tri", null) } ?: Tri.CONSEIL
        set(v) = p.edit { putString("tri", v.name) }

    /** Derniers pings mesurés, par ville. */
    var pings: Map<String, Int>
        get() = try {
            JSONObject(p.getString("pings", null) ?: "{}").let { j -> j.keys().asSequence().associateWith(j::getInt) }
        } catch (_: JSONException) {
            emptyMap()
        }
        set(v) = p.edit {
            putString("pings", JSONObject(v).toString())
            putLong("pingsHeure", System.currentTimeMillis())
        }
    val pingsRecents get() = System.currentTimeMillis() - p.getLong("pingsHeure", 0) in 0..3_600_000

    /** Au démarrage du téléphone : le meilleur serveur, ou le dernier utilisé. */
    var meilleurAuDemarrage: Boolean
        get() = p.getBoolean("meilleurAuDemarrage", true)
        set(v) = p.edit { putBoolean("meilleurAuDemarrage", v) }

    /** Changer de serveur tout seul quand il sature. */
    var veille: Boolean
        get() = p.getBoolean("veille", false)
        set(v) = p.edit { putBoolean("veille", v) }

    /** Code du pays choisi à la main, ou null si l'app a choisi. Absent des anciennes versions. */
    var voulu: String?
        get() = (p.getString("voulu", null) ?: serveur?.code)?.ifEmpty { null }
        set(v) = p.edit { putString("voulu", v.orEmpty()) }

    /** Numéro du démarrage du téléphone lors de la dernière connexion. */
    var allumage: Int
        get() = p.getInt("allumage", -1)
        set(v) = p.edit { putInt("allumage", v) }

    /** Vrai du moment où le tunnel s'ouvre à celui où on le ferme. Une app tuée laisse donc vrai. */
    var ouvert: Boolean
        get() = p.getBoolean("ouvert", false)
        set(v) = p.edit { putBoolean("ouvert", v) }

    var majAuto: Boolean
        get() = p.getBoolean("majAuto", true)
        set(v) = p.edit { putBoolean("majAuto", v) }
}
