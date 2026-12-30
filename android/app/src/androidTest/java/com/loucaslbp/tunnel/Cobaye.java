package com.loucaslbp.tunnel;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.concurrent.locks.LockSupport;

/**
 * Une appli qui se connecte comme on le lui demande. Elle tourne dans l'app d'essai, à part, avec son propre uid.
 * En Java : l'app d'essai n'a pas la bibliothèque standard de Kotlin.
 */
public class Cobaye extends ContentProvider {
    private static volatile long dernier; // heure du dernier octet reçu par la connexion suivie
    private static volatile boolean assez = true;

    @Override
    public Bundle call(String action, String adresse, Bundle rien) {
        Bundle reponse = new Bundle();
        reponse.putString("reponse", faire(action, adresse));
        return reponse;
    }

    /** Aussi appelée par les essais eux-mêmes, qui tournent dans Tunnel. */
    static String faire(String action, String adresse) {
        try {
            String[] cible = adresse.split(" ");
            InetAddress hote = InetAddress.getByName(cible[0]);
            if (action.equals("dns")) return hote.getHostAddress();
            if (action.equals("silence")) return String.valueOf(SystemClock.elapsedRealtime() - dernier);
            if (action.equals("assez")) {
                assez = true;
                return "";
            }
            InetSocketAddress serveur = new InetSocketAddress(hote, Integer.parseInt(cible[1]));
            switch (action) {
                case "tcp":
                    try (Socket s = new Socket()) {
                        s.connect(serveur, 2000);
                        s.setSoTimeout(2000);
                        int lu = s.getInputStream().read();
                        return lu < 0 ? null : String.valueOf((char) lu);
                    }
                case "udp":
                    try (DatagramSocket s = new DatagramSocket()) {
                        s.setSoTimeout(2000);
                        s.send(new DatagramPacket(new byte[1], 1, serveur));
                        DatagramPacket recu = new DatagramPacket(new byte[9], 9);
                        s.receive(recu);
                        return new String(recu.getData(), 0, recu.getLength());
                    }
                case "suivre":
                    Socket suivie = new Socket();
                    suivie.connect(serveur, 2000);
                    new Thread(() -> {
                        try {
                            while (suivie.getInputStream().read() >= 0) dernier = SystemClock.elapsedRealtime();
                        } catch (IOException ignoree) {
                        }
                        dernier = 0; // finie, et l'appli le sait
                    }).start();
                    return "";
                case "inonder": // jusqu'à « assez »
                    assez = false;
                    new Thread(() -> {
                        try (DatagramSocket s = new DatagramSocket()) {
                            while (!assez) {
                                try {
                                    s.send(new DatagramPacket(new byte[1], 1, serveur));
                                } catch (IOException ignoree) { // pas de réseau, un instant
                                }
                                LockSupport.parkNanos(300_000);
                            }
                        } catch (IOException ignoree) {
                        }
                    }).start();
                    return "";
            }
        } catch (IOException e) {
            return null;
        }
        throw new IllegalArgumentException(action);
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri u, String[] c, String s, String[] a, String t) {
        return null;
    }

    @Override
    public String getType(Uri u) {
        return null;
    }

    @Override
    public Uri insert(Uri u, ContentValues v) {
        return null;
    }

    @Override
    public int delete(Uri u, String s, String[] a) {
        return 0;
    }

    @Override
    public int update(Uri u, ContentValues v, String s, String[] a) {
        return 0;
    }
}
