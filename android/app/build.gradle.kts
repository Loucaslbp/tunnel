import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Sur la machine hôte de l'émulateur. Seule la version « release » parle aux vrais sites.
val fauxGitHub = "\"http://10.0.2.2:8137\""
val fauxAirVpn = "\"http://10.0.2.2:8138/api\""

android {
    namespace = "com.loucaslbp.tunnel"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.loucaslbp.tunnel"
        minSdk = 31
        targetSdk = 36
        // Donnés par GitHub : -PversionCode=12 -PversionName=1.0.12
        versionCode = (findProperty("versionCode") as String? ?: "1").toInt()
        versionName = findProperty("versionName") as String? ?: "0.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
        buildConfigField("String", "DEPOT", "\"https://github.com/Loucaslbp/tunnel/releases\"")
        buildConfigField("String", "GUIDE", "\"https://github.com/Loucaslbp/tunnel/blob/main/GUIDE.md\"")
        buildConfigField("String", "AIRVPN", "\"https://airvpn.org/api\"")
    }

    buildTypes {
        release {
            // Sorti sans signature : seul le job « publier » a la clé.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        // La version publiée, à peu de chose près, pour les essais dans l'émulateur.
        create("essai") {
            initWith(getByName("release"))
            matchingFallbacks += "release"
            signingConfig = signingConfigs.getByName("debug")
            proguardFile("proguard-essai.pro")
            testProguardFile("proguard-tests.pro")
            buildConfigField("String", "DEPOT", fauxGitHub)
            buildConfigField("String", "AIRVPN", fauxAirVpn)
        }
        debug { // « version suivante » des essais
            buildConfigField("String", "DEPOT", fauxGitHub)
            buildConfigField("String", "AIRVPN", fauxAirVpn)
        }
    }
    testBuildType = "essai"
    sourceSets.getByName("debug").res.srcDir("src/essai/res")
    // Le moteur compilé par ../moteur/compiler.sh remplace ceux de la bibliothèque officielle.
    sourceSets.getByName("main").jniLibs.srcDir("../moteur/build/jni")
    packaging.jniLibs.excludes += "**/libwg*.so"

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        isCoreLibraryDesugaringEnabled = true
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    // Ne pas joindre la liste chiffrée des dépendances destinée au Play Store.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
}

kotlin {
    compilerOptions { jvmTarget = JvmTarget.JVM_17 }
}

dependencies {
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
    implementation("com.wireguard.android:tunnel:1.0.20260102") // officielle : lecture des configs et des clés
    implementation("com.journeyapps:zxing-android-embedded:4.3.0") // lecture des QR codes, hors ligne
    implementation(platform("androidx.compose:compose-bom:2025.09.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.11.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.3.0")
}
