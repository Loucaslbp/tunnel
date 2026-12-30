package com.loucaslbp.tunnel

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.content.pm.Signature
import androidx.core.content.IntentCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.security.MessageDigest

sealed interface EtatMaj {
    data object Rien : EtatMaj
    data object Cherche : EtatMaj
    data object AJour : EtatMaj
    data class Prete(val version: String, val fichier: File) : EtatMaj
    data class Echec(val message: String) : EtatMaj
}

/**
 * Mises à jour depuis GitHub.
 *
 * La vraie protection vient d'Android : il refuse d'installer par-dessus l'app un APK signé
 * avec une autre clé. On le contrôle aussi ici, pour ne pas proposer un fichier douteux.
 */
object Maj {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val interne = MutableStateFlow<EtatMaj>(EtatMaj.Rien)
    val etat = interne.asStateFlow()

    fun chercher(context: Context, demande: Boolean = false) {
        if (interne.value is EtatMaj.Cherche || interne.value is EtatMaj.Prete) return
        interne.value = EtatMaj.Cherche
        scope.launch {
            interne.value = try {
                telechargerDerniere(context.applicationContext)
                    ?: if (demande) EtatMaj.AJour else EtatMaj.Rien
            } catch (e: Exception) { // réseau, fichier illisible : on réessaiera à la prochaine ouverture
                if (demande) EtatMaj.Echec("Mise à jour impossible : ${e.message}") else EtatMaj.Rien
            }
        }
    }

    fun lue() {
        if (interne.value is EtatMaj.AJour || interne.value is EtatMaj.Echec) interne.value = EtatMaj.Rien
    }

    private fun telechargerDerniere(context: Context): EtatMaj.Prete? {
        val dossier = File(context.cacheDir, "maj").apply { mkdirs() }
        // 1re ligne : signature destinée à l'app Linux. La suite : le manifeste.
        val manifeste = JSONObject(
            telechargerTexte("${BuildConfig.DEPOT}/latest/download/maj.signee", 64 * 1024).substringAfter('\n')
        )
        val version = manifeste.getString("version")
        val android = manifeste.getJSONObject("android")
        val code = android.getInt("code")
        val fichier = File(dossier, "tunnel-$code.apk")
        dossier.listFiles()?.filter { it != fichier }?.forEach { it.delete() }
        if (code <= BuildConfig.VERSION_CODE) {
            fichier.delete()
            return null
        }
        if (!version.matches(Regex("""\d{1,6}(\.\d{1,9}){1,3}"""))) throw IOException("version illisible")
        val somme = android.getString("sha256")
        if (!fichier.exists() || sha256(fichier) != somme) {
            fichier.outputStream().use {
                telecharger("${BuildConfig.DEPOT}/download/v$version/tunnel.apk", 200L shl 20, it)
            }
        }
        if (sha256(fichier) != somme || !vientDeNous(context, fichier, code)) {
            fichier.delete()
            throw IOException("fichier refusé, sa signature n'est pas la bonne")
        }
        return EtatMaj.Prete(version, fichier)
    }

    private fun sha256(f: File): String {
        val d = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { entree ->
            val tampon = ByteArray(64 * 1024)
            while (true) {
                val n = entree.read(tampon)
                if (n < 0) break
                d.update(tampon, 0, n)
            }
        }
        return d.digest().joinToString("") { "%02x".format(it) }
    }

    private fun vientDeNous(context: Context, apk: File, code: Int): Boolean {
        val pm = context.packageManager
        val drapeau = PackageManager.GET_SIGNING_CERTIFICATES
        val nouveau = pm.getPackageArchiveInfo(apk.path, drapeau) ?: return false
        val actuel = pm.getPackageInfo(context.packageName, drapeau)
        fun cles(p: PackageInfo): Set<Signature> = p.signingInfo?.apkContentsSigners?.toSet() ?: emptySet()
        return nouveau.packageName == context.packageName && nouveau.longVersionCode == code.toLong() &&
            cles(actuel).isNotEmpty() && cles(nouveau) == cles(actuel)
    }

    /** Installe. Sans question si Android l'autorise, sinon il affiche sa confirmation. */
    fun installer(context: Context) {
        val prete = interne.value as? EtatMaj.Prete ?: return
        val app = context.applicationContext
        scope.launch {
            try {
                val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
                params.setAppPackageName(app.packageName)
                params.setSize(prete.fichier.length())
                params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
                val installeur = app.packageManager.packageInstaller
                val id = installeur.createSession(params)
                installeur.openSession(id).use { session ->
                    session.openWrite("tunnel.apk", 0, prete.fichier.length()).use { sortie ->
                        prete.fichier.inputStream().use { it.copyTo(sortie) }
                        session.fsync(sortie)
                    }
                    // Modifiable, car Android y ajoute le résultat. Elle ne vise que notre récepteur.
                    val retour = PendingIntent.getBroadcast(
                        app, id, Intent(app, SuiviMaj::class.java),
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
                    )
                    session.commit(retour.intentSender)
                }
            } catch (e: IOException) {
                interne.value = EtatMaj.Echec("Installation impossible : ${e.message}")
            }
        }
    }

    /** Quand on quitte l'app : installe en silence, sauf si ça couperait le VPN. */
    fun installerEnFond(context: Context) {
        if (!Vpn.etat.value.connecte && Vpn.etat.value.occupe == null && Reglages(context).majAuto &&
            context.packageManager.canRequestPackageInstalls()
        ) installer(context)
    }

    internal fun echec(message: String) {
        interne.value = EtatMaj.Echec(message)
    }
}

/** Le résultat d'une installation, puis la nouvelle version qui prend la suite. */
class SuiviMaj : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            val suite = goAsync()
            Vpn.rouvrir().invokeOnCompletion { suite.finish() }
            return
        }
        when (val etat = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_SUCCESS -> Unit
            PackageInstaller.STATUS_FAILURE_ABORTED -> Unit // refusé par la personne
            PackageInstaller.STATUS_PENDING_USER_ACTION ->
                IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)?.let {
                    // En arrière-plan, Android ignore cette ouverture : la bannière reste pour plus tard.
                    runCatching { context.startActivity(it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                }
            else -> Maj.echec(
                "Android a refusé la mise à jour (" +
                    (intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "code $etat") + ")."
            )
        }
    }
}
