package com.loucaslbp.tunnel

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Process
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.core.graphics.drawable.toBitmap

/** Une appli du téléphone. Android coupe ensemble celles qui ont le même [uid]. [systeme] : rien à ouvrir. */
class AppliTel(val paquet: String, val uid: Int, val nom: String, val systeme: Boolean)

object Applis {
    /** Les notifications de presque toutes les applis passent par eux. */
    const val SERVICES_GOOGLE = "com.google.android.gms"

    /** Celles qui ont droit à Internet, par nom. Sans Tunnel, ni Android lui-même : il lui faut Internet. */
    fun lister(context: Context): List<AppliTel> {
        val pm = context.packageManager
        val aOuvrir = pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .map { it.activityInfo.packageName }.toSet()
        return pm.getPackagesHoldingPermissions(arrayOf(Manifest.permission.INTERNET), 0)
            .mapNotNull { it.applicationInfo }
            .filter { it.enabled && it.uid >= Process.FIRST_APPLICATION_UID && it.packageName != context.packageName }
            .map { AppliTel(it.packageName, it.uid, it.loadLabel(pm).toString(), it.packageName !in aOuvrir) }
            .sortedBy { simple(it.nom) }
    }

    /** Celles de [paquets] encore installées, et leur uid. Une seule absente empêcherait le tunnel de s'ouvrir. */
    fun presentes(context: Context, paquets: Set<String>): Map<String, Int> = paquets.mapNotNull {
        try {
            it to context.packageManager.getPackageUid(it, 0)
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }
    }.toMap()

    fun icone(context: Context, paquet: String): ImageBitmap? = try {
        context.packageManager.getApplicationIcon(paquet).toBitmap(96, 96).asImageBitmap()
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }
}
