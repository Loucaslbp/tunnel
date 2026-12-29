# Les tests appellent directement ces classes : on les garde entières.
-dontobfuscate
-keep class com.loucaslbp.tunnel.** { *; }
-keep class com.wireguard.** { *; }
-keep class kotlin.** { *; }
-keep class kotlinx.coroutines.** { *; }
-keep class androidx.tracing.** { *; }
