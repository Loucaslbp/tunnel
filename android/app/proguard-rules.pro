# Appelées depuis le code natif de WireGuard
-keep class com.wireguard.android.backend.** { *; }
# Simples annotations de documentation, absentes d'Android
-dontwarn javax.annotation.**
