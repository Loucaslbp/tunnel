package com.loucaslbp.tunnel

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconToggleButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.wireguard.config.Config
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException

class MainActivity : ComponentActivity() {
    /** Vrai pendant qu'on attend un autre écran (scanner, fichiers, autorisation). */
    var attend = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null && Reglages(this).majAuto) Maj.chercher(this)
        setContent {
            val contexte = LocalContext.current
            MaterialTheme(
                if (isSystemInDarkTheme()) dynamicDarkColorScheme(contexte) else dynamicLightColorScheme(contexte)
            ) { Ecran(this) }
        }
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations && !attend) Maj.installerEnFond(this)
    }
}

private val Vert = Color(0xFF1E8E5A)
private val Orange = Color(0xFFB3590B)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Ecran(activite: MainActivity) {
    val reglages = remember { Reglages(activite) }
    val etat by Vpn.etat.collectAsStateWithLifecycle()
    val maj by Maj.etat.collectAsStateWithLifecycle()
    val portee = rememberCoroutineScope()
    val messages = remember { SnackbarHostState() }
    var conf by remember { mutableStateOf(reglages.conf) }
    var box by remember { mutableStateOf(reglages.box) }
    var favoris by remember { mutableStateOf(reglages.favoris) }
    var pays by remember { mutableStateOf(emptyList<Pays>()) }
    var lectures by remember { mutableIntStateOf(0) }
    var lueA by remember { mutableLongStateOf(0L) }
    var tri by remember { mutableStateOf(reglages.tri) }
    var pings by remember { mutableStateOf(reglages.pings) }
    var mesure by remember { mutableStateOf(false) }
    var forcer by remember { mutableStateOf(false) } // remesurer même si c'est récent
    var explique by rememberSaveable { mutableStateOf(false) }
    var recherche by rememberSaveable { mutableStateOf("") }
    val panneau = rememberDrawerState(DrawerValue.Closed) // les réglages
    var montreApplis by rememberSaveable { mutableStateOf(false) }
    var montreCompte by rememberSaveable { mutableStateOf(false) }
    var montreMaison by rememberSaveable { mutableStateOf(false) }
    var alerte by remember { mutableStateOf<String?>(null) }
    var chiffre by remember { mutableStateOf<String?>(null) }

    // Une mise à jour prête s'affiche tout en haut : on y remonte si on n'en était pas loin.
    val defilement = rememberLazyListState()
    LaunchedEffect(maj is EtatMaj.Prete) {
        if (maj is EtatMaj.Prete && defilement.firstVisibleItemIndex <= 1) defilement.scrollToItem(0)
    }

    fun dire(texte: String) = portee.launch { messages.showSnackbar(texte) }

    LaunchedEffect(lectures) {
        val (liste, aJour) = AirVpn.pays(activite)
        lueA = SystemClock.elapsedRealtime()
        if (liste.isNotEmpty()) pays = liste
        if (!aJour) dire("airvpn.org ne répond pas : liste des serveurs pas à jour.")
        mesure = true
        pings = Pings.actualiser(activite, pays, forcer)
        mesure = false
        if (forcer && pings.isEmpty()) dire(
            if (Pings.possible(activite)) "Aucune réponse au ping : ton réseau le bloque peut-être."
            else "Un autre VPN est ouvert : le ping serait faux."
        )
        forcer = false
    }
    LifecycleResumeEffect(Unit) {
        // Les charges changent vite : on les relit au bout de 5 minutes.
        if (lueA > 0 && SystemClock.elapsedRealtime() - lueA > 300_000) lectures++
        // Le réseau est peut-être revenu depuis la dernière vérification.
        Vpn.etat.value.let { if (it.connecte && it.verifie && it.ip == null) Vpn.verifier() }
        onPauseOrDispose { }
    }
    fun trier(choix: Tri) {
        tri = choix
        reglages.tri = choix
        if ((choix == Tri.PING || choix == Tri.CONSEIL) && pings.isEmpty() && !mesure) {
            forcer = true
            lectures++
        }
    }
    LaunchedEffect(etat.erreur) {
        etat.erreur?.let { alerte = it; Vpn.erreurLue() }
    }
    LaunchedEffect(maj) {
        when (val m = maj) {
            is EtatMaj.AJour -> { dire("Tu as la dernière version (${BuildConfig.VERSION_NAME})."); Maj.lue() }
            is EtatMaj.Echec -> { alerte = m.message; Maj.lue() }
            else -> Unit
        }
    }

    // ---- Connexion, avec l'autorisation VPN demandée par Android la première fois
    var enAttente by remember { mutableStateOf<Serveur?>(null) }
    val autorisation = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        activite.attend = false
        val s = enAttente
        if (s != null && VpnService.prepare(activite) == null) Vpn.connecter(s)
        else dire("Android doit autoriser Tunnel pour se connecter.")
        enAttente = null
    }
    fun aller(s: Serveur) {
        if (etat.occupe != null) return
        if (conf == null) return run { dire("Ajoute d'abord ta config AirVPN.") }
        val demande = VpnService.prepare(activite)
        if (demande == null) Vpn.connecter(s)
        else {
            enAttente = s
            activite.attend = true
            autorisation.launch(demande)
        }
    }

    // ---- Import de la config, celle d'AirVPN ou celle de la box
    var pourLaBox by rememberSaveable { mutableStateOf(false) }
    fun importer(texte: String) {
        if (Partage.estChiffre(texte)) {
            chiffre = texte
            return
        }
        try {
            if (pourLaBox) {
                val lue = Configs.lireBox(texte)
                reglages.box = lue
                reglages.parLaBox = true
                box = lue
                Vpn.constater()
                return
            }
            val lue = Configs.lire(texte)
            reglages.conf = lue
            conf = lue
            dire("Config enregistrée. Choisis un pays.")
        } catch (e: Erreur) {
            alerte = e.message
        }
    }
    val scanner = rememberLauncherForActivityResult(ScanContract()) { r ->
        activite.attend = false
        r.contents?.let(::importer)
    }
    val fichier = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        activite.attend = false
        if (uri != null) portee.launch {
            val texte = withContext(Dispatchers.IO) { lireTexte(activite, uri) }
            if (texte == null) alerte = "Ce fichier est illisible." else importer(texte)
        }
    }
    fun scanner(laBox: Boolean = false) {
        pourLaBox = laBox
        activite.attend = true
        scanner.launch(
            ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setBeepEnabled(false)
                .setPrompt(if (laBox) "Vise le QR code de ta box" else "Vise le QR code affiché par Tunnel sur le PC")
                .setOrientationLocked(true)
        )
    }
    fun choisirFichier(laBox: Boolean = false) {
        pourLaBox = laBox
        activite.attend = true
        fichier.launch(arrayOf("*/*"))
    }

    fun replier() {
        portee.launch { panneau.close() }
    }

    if (montreApplis) PageApplis(reglages, etat) { montreApplis = false }
    else if (montreCompte) PageCompte(reglages, conf?.let(Configs::adresse), { alerte = it }) { montreCompte = false }
    else if (montreMaison) PageMaison(reglages, etat, box, { scanner(true) }, { choisirFichier(true) }, {
        reglages.box = null
        box = null
        Vpn.constater()
    }) { montreMaison = false }
    else ModalNavigationDrawer(
        drawerContent = {
            // À côté du panneau, on voit toujours l'écran : y toucher le referme.
            ModalDrawerSheet(panneau, Modifier.padding(end = 56.dp).width(360.dp)) {
                if (!panneau.isClosed || panneau.isAnimationRunning) PanneauReglages(
                    reglages, etat, conf != null,
                    fermer = ::replier,
                    applis = { replier(); montreApplis = true },
                    compte = { replier(); montreCompte = true },
                    maison = { replier(); montreMaison = true },
                    actualiser = { replier(); forcer = true; lectures++ },
                    chercherMaj = { replier(); Maj.chercher(activite, demande = true) },
                    scanner = { replier(); scanner() },
                    fichier = { replier(); choisirFichier() },
                    oublier = {
                        replier()
                        if (etat.connecte) Vpn.deconnecter()
                        reglages.conf = null
                        conf = null
                    }
                )
            }
        },
        drawerState = panneau, gesturesEnabled = panneau.isOpen // sinon, il s'ouvrirait en faisant défiler les tris
    ) {
        Scaffold(
            topBar = {
                CenterAlignedTopAppBar(
                    title = { Text("Tunnel") },
                    navigationIcon = {
                        IconButton({ portee.launch { panneau.open() } }) {
                            Icon(painterResource(R.drawable.ic_menu), "Réglages")
                        }
                    }
                )
            },
            snackbarHost = { SnackbarHost(messages) }
        ) { marges ->
            val mot = simple(recherche.trim())
            val evites = remember(etat, pays) { Vpn.evites() }
            fun meilleur(p: Pays) = p.meilleur(tri, pings, evites)
            fun detail(p: Pays, s: Serveur): String {
                val n = p.serveurs.size
                val nombre = "$n serveur${if (n > 1) "s" else ""}"
                val ping = pings[s.lieu]?.let { "$it\u00A0ms" } ?: if (mesure) "mesure du ping…" else "ping inconnu"
                return when (tri) {
                    Tri.CONSEIL -> "${s.ville}, $ping, ${ecrireDebit(s.libre)}"
                    Tri.DEBIT -> "$nombre, ${ecrireDebit(s.libre)} libres"
                    Tri.PING -> "$nombre, $ping"
                    Tri.CHARGE, Tri.NOM -> "$nombre, ${s.charge} % de charge"
                }
            }
            val visibles = remember(pays, mot, favoris, tri, pings, evites) {
                pays.filter { mot in it.mots }.sortedWith(
                    compareBy(
                        { it.code !in favoris },
                        { if (tri == Tri.NOM) 0.0 else rang(meilleur(it), tri, pings) },
                        { simple(it.nom) })
                )
            }
            val enAvant = remember(pays, tri, pings, evites) { conseille(pays, tri, pings, evites) }
            fun choisir(s: Serveur, voulu: String?) {
                reglages.voulu = voulu
                aller(s)
            }
            LazyColumn(Modifier.fillMaxWidth(), defilement, marges) {
                (maj as? EtatMaj.Prete)?.let { prete ->
                    item("maj") { CarteMaj(prete.version, etat.connecte) { installerMaj(activite) } }
                }
                item("etat") {
                    val propose = etat.serveur?.let { s -> pays.find { it.code == s.code }?.let(::meilleur) ?: s }
                        ?: enAvant?.let(::meilleur)
                    Etat(
                        etat, conf, propose, { if (etat.serveur == null) choisir(it, null) else aller(it) },
                        { scanner() }, { choisirFichier() },
                        etat.maison.takeIf { box != null || reglages.acces != Acces.JAMAIS }, { montreMaison = true }
                    )
                }
                if (conf != null) {
                    item("recherche") {
                        OutlinedTextField(
                            recherche, { recherche = it }, singleLine = true,
                            placeholder = { Text("Chercher un pays ou une ville") },
                            shape = CircleShape,
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)
                        )
                    }
                    item("tri") {
                        Row(
                            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp),
                            Arrangement.spacedBy(8.dp)
                        ) {
                            Tri.entries.forEach { t -> FilterChip(t == tri, { trier(t) }, { Text(t.titre) }) }
                        }
                    }
                    if (mot.isEmpty() && enAvant != null) item("en-avant") {
                        val s = meilleur(enAvant)
                        Ligne("⚡", tri.enAvant, "${enAvant.nom}, ${detail(enAvant, s)}", etat.occupe == null, { choisir(s, null) }) {
                            TextButton(onClick = { explique = true }) { Text("Pourquoi ?") }
                        }
                    }
                    items(visibles, key = { it.code }) { p ->
                        val s = meilleur(p)
                        val ici = etat.connecte && etat.serveur?.code == p.code
                        val favori = p.code in favoris
                        Ligne(
                            drapeau(p.code), p.nom, detail(p, s) + if (ici) ", connecté" else "",
                            etat.occupe == null, { choisir(s, p.code) }, ici
                        ) {
                            if (tri == Tri.CONSEIL) qualite(s, pings[s.lieu])?.let {
                                Text(it.texte, color = it.couleur(), style = MaterialTheme.typography.labelLarge)
                            }
                            IconToggleButton(favori, {
                                favoris = if (it) favoris + p.code else favoris - p.code
                                reglages.favoris = favoris
                            }) {
                                Text(
                                    if (favori) "★" else "☆", fontSize = 22.sp,
                                    modifier = Modifier.clearAndSetSemantics {
                                        contentDescription = "${p.nom} en favori"
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (explique) AlertDialog(
        onDismissRequest = { explique = false },
        title = { Text("Comment le meilleur serveur est choisi") },
        text = { Text(EXPLICATION, Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = { TextButton(onClick = { explique = false }) { Text("OK") } }
    )
    alerte?.let { texte ->
        AlertDialog(
            onDismissRequest = { alerte = null }, text = { Text(texte) },
            confirmButton = { TextButton(onClick = { alerte = null }) { Text("OK") } }
        )
    }
    chiffre?.let { texte ->
        DemandeMotDePasse(annuler = { chiffre = null }) { mdp ->
            chiffre = null
            portee.launch {
                try {
                    importer(withContext(Dispatchers.Default) { Partage.dechiffrer(texte, mdp) })
                } catch (e: Erreur) {
                    alerte = e.message
                }
            }
        }
    }
}

private const val EXPLICATION =
    "Tunnel estime le temps qu'il faudrait pour charger une page lourde (25 Mo) à travers chaque serveur, " +
        "puis classe du plus rapide au plus lent.\n\n" +
        "La distance : chaque échange fait l'aller-retour jusqu'au serveur. Plus il est loin, plus tout " +
        "ralentit. C'est le ping.\n\n" +
        "La place libre : un serveur saturé partage son débit entre tous. Le plus proche n'est donc pas " +
        "toujours le meilleur.\n\n" +
        "Au-delà de 1 Gbit/s libre, en avoir encore plus n'apporte rien à une connexion normale : à ce " +
        "stade, c'est le plus proche qui gagne.\n\n" +
        "Un serveur qui ne répond pas est évité pendant 10 minutes.\n\n" +
        "Le ping est mesuré à côté du VPN, sans le couper : à travers lui, il serait faux. Ces quelques " +
        "paquets vides ne vont qu'aux serveurs d'AirVPN."

@Composable
private fun Qualite.couleur(): Color {
    val sombre = isSystemInDarkTheme()
    return when (this) {
        Qualite.EXCELLENT, Qualite.BON -> if (sombre) Color(0xFF7FDBA9) else Color(0xFF1B6E46)
        Qualite.MOYEN -> if (sombre) Color(0xFFFFB77C) else Color(0xFF8F4700)
        Qualite.SATURE, Qualite.LOIN -> MaterialTheme.colorScheme.error
    }
}

@Composable
private fun CarteMaj(version: String, connecte: Boolean, installer: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(MaterialTheme.colorScheme.primaryContainer),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        Row(Modifier.padding(16.dp), Arrangement.spacedBy(12.dp), Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("La version $version est prête", style = MaterialTheme.typography.titleSmall)
                Text(
                    if (connecte) "L'installer coupe le VPN quelques secondes."
                    else "Elle s'installe aussi quand tu quittes l'app.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Button(onClick = installer) { Text("Installer") }
        }
    }
}

@Composable
private fun Etat(
    e: Etat, conf: Config?, propose: Serveur?, aller: (Serveur) -> Unit, scanner: () -> Unit, fichier: () -> Unit,
    maison: String?, versMaison: () -> Unit
) {
    val lieu = e.serveur?.let { "${it.pays}, ${it.ville} (${it.nom})" }.orEmpty()
    val gris = MaterialTheme.colorScheme.outline
    val (titre, detail, couleur) = when {
        e.occupe != null -> Triple("Un instant…", e.occupe, gris)
        e.connecte && e.ip != null -> Triple("Protégé", "$lieu\nIP visible : ${e.ip}", Vert)
        e.connecte && e.verifie -> Triple(
            "Tunnel sans réponse", "$lieu\nRien ne fuit, mais rien ne passe. Choisis un autre pays.", Orange
        )
        e.connecte -> Triple("Connecté", "$lieu\nVérification en cours…", gris)
        conf == null -> Triple(
            "Bienvenue",
            "Sur ton PC, ouvre Tunnel, puis Appareils, ton téléphone, QR code. " +
                "Tu peux aussi choisir un fichier .conf ou .tunnel.",
            gris
        )
        else -> Triple("Non protégé", "Choisis un pays.", gris)
    }
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 20.dp),
        Arrangement.spacedBy(8.dp), Alignment.CenterHorizontally
    ) {
        Box(Modifier.size(92.dp).clip(CircleShape).background(couleur), Alignment.Center) {
            Icon(painterResource(R.drawable.ic_tunnel), null, Modifier.size(48.dp), Color.White)
        }
        Spacer(Modifier.height(4.dp))
        Text(titre, style = MaterialTheme.typography.headlineMedium)
        Text(
            detail, textAlign = TextAlign.Center, style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (maison != null) TextButton(versMaison) { Text("Maison : $maison") }
        Spacer(Modifier.height(4.dp))
        when {
            e.occupe != null -> Button(onClick = {}, enabled = false) { Text("Patiente") }
            e.connecte -> FilledTonalButton(onClick = { Vpn.deconnecter() }) { Text("Déconnecter") }
            conf == null -> {
                Button(onClick = scanner) { Text("Scanner le QR code") }
                TextButton(onClick = fichier) { Text("Choisir un fichier") }
            }
            else -> Button(onClick = { propose?.let(aller) }, enabled = propose != null) {
                Text(propose?.let { "Connecter (${it.pays})" } ?: "Connecter")
            }
        }
    }
}

@Composable
fun Ligne(
    icone: String, titre: String, detail: String, actif: Boolean = true, action: (() -> Unit)? = null,
    choisie: Boolean = false, fin: @Composable () -> Unit = {}
) {
    ListItem(
        headlineContent = { Text(titre) },
        supportingContent = { Text(detail) },
        leadingContent = { Text(icone, fontSize = 26.sp, modifier = Modifier.clearAndSetSemantics {}) },
        trailingContent = { Row(verticalAlignment = Alignment.CenterVertically) { fin() } },
        colors = if (choisie) ListItemDefaults.colors(MaterialTheme.colorScheme.secondaryContainer)
        else ListItemDefaults.colors(),
        modifier = if (action == null) Modifier else Modifier.clickable(enabled = actif, onClick = action)
    )
}

@Composable
private fun PanneauReglages(
    reglages: Reglages, etat: Etat, aUneConf: Boolean, fermer: () -> Unit, applis: () -> Unit, compte: () -> Unit,
    maison: () -> Unit, actualiser: () -> Unit, chercherMaj: () -> Unit, scanner: () -> Unit, fichier: () -> Unit,
    oublier: () -> Unit
) {
    val contexte = LocalContext.current
    var auto by remember { mutableStateOf(reglages.majAuto) }
    var mieux by remember { mutableStateOf(reglages.meilleurAuDemarrage) }
    var veille by remember { mutableStateOf(reglages.veille) }
    var confirme by remember { mutableStateOf(false) }
    val permanent = reglageAndroid(etat, Vpn::permanent)
    val blocage = reglageAndroid(etat, Vpn::blocage)
    val coupees = remember { Applis.presentes(contexte, reglages.coupees).size }

    @Composable
    fun ligne(titre: String, detail: String? = null, fin: @Composable (() -> Unit)? = null, action: () -> Unit) =
        ListItem(
            headlineContent = { Text(titre) }, supportingContent = detail?.let { { Text(it) } },
            trailingContent = fin, modifier = Modifier.clickable(onClick = action),
            colors = ListItemDefaults.colors(Color.Transparent)
        )

    Column {
        Row(Modifier.height(64.dp).padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(fermer) { Icon(painterResource(R.drawable.ic_fermer), "Fermer les réglages") }
            Text(
                "Réglages de l'app", Modifier.padding(start = 4.dp).semantics { heading() },
                style = MaterialTheme.typography.titleLarge
            )
        }
        Column(Modifier.verticalScroll(rememberScrollState())) {
            fun changeMieux(v: Boolean) {
                mieux = v
                reglages.meilleurAuDemarrage = v
            }
            fun changeVeille(v: Boolean) {
                veille = v
                reglages.veille = v
            }
            fun changeAuto(v: Boolean) {
                auto = v
                reglages.majAuto = v
            }
            ligne("Comprendre chaque option", "Le guide, sur GitHub") {
                ouvrir(contexte, Intent(Intent.ACTION_VIEW, Uri.parse(BuildConfig.GUIDE)))
            }
            HorizontalDivider()
            ligne(
                "Couper Internet à des applis",
                when {
                    coupees == 0 -> "Elles ne se connectent plus, ni par le VPN, ni en direct"
                    !etat.connecte -> "Rien n'est coupé tant que Tunnel n'est pas connecté"
                    coupees == 1 -> "1 appli coupée"
                    else -> "$coupees applis coupées"
                },
                action = applis
            )
            ligne(
                "Ton compte AirVPN",
                "Les appareils connectés, leur serveur, leur débit, et tes jours d'abonnement restants",
                action = compte
            )
            ligne("Ma maison", "Pour joindre ton NAS ou ta domotique, chez toi comme ailleurs", action = maison)
            ligne(
                "Démarrer avec le téléphone",
                when {
                    blocage -> "Activé dans Android, et Internet est coupé sans VPN"
                    permanent -> "Activé dans Android. Le blocage, dans le même écran, coupe Internet sans VPN, " +
                        "mais aussi l'accès direct à ta maison."
                    else -> "Dans Android, touche la roue à côté de Tunnel, puis active « VPN permanent ». " +
                        "Le blocage, juste dessous, coupe Internet sans VPN, mais aussi l'accès direct à ta maison."
                }
            ) { ouvrir(contexte, Intent(Settings.ACTION_VPN_SETTINGS)) }
            ligne(
                "Meilleur serveur au démarrage", "Sinon, Tunnel reprend le dernier utilisé",
                { Switch(mieux, ::changeMieux, Modifier.semantics { contentDescription = "Meilleur serveur au démarrage" }) }
            ) { changeMieux(!mieux) }
            ligne(
                "Changer de serveur s'il sature",
                "Vérifie toutes les 15 minutes, écran allumé. Reste dans le pays si tu en as choisi un.",
                { Switch(veille, ::changeVeille, Modifier.semantics { contentDescription = "Changer de serveur s'il sature" }) }
            ) { changeVeille(!veille) }
            ligne("Actualiser les serveurs", action = actualiser)
            ligne(
                "Mises à jour automatiques", null,
                { Switch(auto, ::changeAuto, Modifier.semantics { contentDescription = "Mises à jour automatiques" }) }
            ) { changeAuto(!auto) }
            ligne("Chercher une mise à jour", "Version ${BuildConfig.VERSION_NAME}", action = chercherMaj)
            if (aUneConf) {
                ligne("Remplacer la config", "En scannant un QR code", action = scanner)
                ligne("Remplacer la config", "Avec un fichier", action = fichier)
                ligne("Oublier la config", "Efface la clé de ce téléphone") { confirme = true }
            }
            Text(
                "Pas de compte, pas de pistage. L'app contacte airvpn.org et github.com, rien d'autre. " +
                    "Projet indépendant, sans lien avec AirVPN.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(16.dp)
            )
        }
    }
    if (confirme) AlertDialog(
        onDismissRequest = { confirme = false },
        title = { Text("Oublier la config ?") },
        text = { Text("La clé est effacée de ce téléphone. L'appareil reste sur ton compte AirVPN.") },
        confirmButton = { TextButton(onClick = { confirme = false; oublier() }) { Text("Oublier") } },
        dismissButton = { TextButton(onClick = { confirme = false }) { Text("Annuler") } }
    )
}

@Composable
private fun DemandeMotDePasse(annuler: () -> Unit, ouvrir: (String) -> Unit) {
    var mdp by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = annuler,
        title = { Text("Fichier protégé") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Entre le mot de passe donné par l'expéditeur.")
                OutlinedTextField(
                    mdp, { mdp = it }, singleLine = true, label = { Text("Mot de passe") },
                    keyboardOptions = KeyboardOptions(
                        capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Password
                    )
                )
            }
        },
        confirmButton = { TextButton(onClick = { ouvrir(mdp) }, enabled = mdp.isNotBlank()) { Text("Ouvrir") } },
        dismissButton = { TextButton(onClick = annuler) { Text("Annuler") } }
    )
}

private fun installerMaj(activite: MainActivity) {
    if (activite.packageManager.canRequestPackageInstalls()) Maj.installer(activite)
    else ouvrir(
        activite,
        Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${activite.packageName}"))
    )
}

fun ouvrir(contexte: Context, intent: Intent) {
    try {
        contexte.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        contexte.startActivity(Intent(Settings.ACTION_SETTINGS))
    }
}

private fun lireTexte(contexte: Context, uri: Uri): String? = try {
    contexte.contentResolver.openInputStream(uri)?.use { entree ->
        val octets = ByteArray(100_001)
        var n = 0
        while (n < octets.size) {
            val lu = entree.read(octets, n, octets.size - n)
            if (lu < 0) break
            n += lu
        }
        if (n > 100_000) null else String(octets, 0, n)
    }
} catch (_: IOException) {
    null
} catch (_: SecurityException) {
    null
}
