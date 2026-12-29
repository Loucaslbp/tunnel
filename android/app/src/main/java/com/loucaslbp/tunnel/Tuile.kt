package com.loucaslbp.tunnel

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** Bouton des réglages rapides : connecte au dernier pays, ou déconnecte. */
class Tuile : TileService() {
    private var scope: CoroutineScope? = null

    override fun onStartListening() {
        scope = MainScope().also { it.launch { Vpn.etat.collect(::dessiner) } }
    }

    override fun onStopListening() {
        scope?.cancel()
        scope = null
    }

    private fun dessiner(e: Etat) = qsTile?.run {
        state = if (e.connecte) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        label = "Tunnel"
        subtitle = e.occupe ?: if (e.connecte) e.serveur?.pays else "Déconnecté"
        updateTile()
    }

    override fun onClick() {
        val serveur = Vpn.etat.value.serveur
        when {
            // Téléphone verrouillé : personne ne coupe le VPN sans le déverrouiller.
            Vpn.etat.value.connecte -> if (isLocked) unlockAndRun { Vpn.deconnecter() } else Vpn.deconnecter()
            serveur == null || Reglages(this).conf == null || VpnService.prepare(this) != null -> ouvrirApp()
            else -> Vpn.connecter(serveur)
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun ouvrirApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34)
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        else @Suppress("DEPRECATION") startActivityAndCollapse(intent)
    }
}
