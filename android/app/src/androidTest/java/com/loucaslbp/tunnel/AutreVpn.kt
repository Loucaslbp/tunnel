package com.loucaslbp.tunnel

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor

/**
 * Un autre VPN, qui prend la place de Tunnel et ne laisse rien sortir. Il tourne dans l'app d'essai, à part :
 * elle n'a pas la bibliothèque standard de Kotlin, donc rien ici ne doit s'en servir.
 */
class AutreVpn : VpnService() {
    private var tun: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        prepare(this)
        tun = Builder().addAddress("10.99.0.1", 32).addRoute("0.0.0.0", 0).establish()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        tun?.close()
    }
}
