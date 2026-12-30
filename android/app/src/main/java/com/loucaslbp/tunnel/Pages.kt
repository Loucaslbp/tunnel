package com.loucaslbp.tunnel

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import com.wireguard.config.Config
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// Les pages ouvertes depuis la feuille Réglages.

/** Un réglage du VPN dans Android, relu quand on revient dans l'app. */
@Composable
fun reglageAndroid(etat: Etat, lire: () -> Boolean): Boolean {
    var valeur by remember { mutableStateOf(false) }
    val portee = rememberCoroutineScope()
    LifecycleResumeEffect(etat.connecte) {
        portee.launch { valeur = withContext(Dispatchers.IO) { lire() } }
        onPauseOrDispose { }
    }
    return valeur
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Page(titre: String, fermer: () -> Unit, contenu: LazyListScope.() -> Unit) {
    BackHandler(onBack = fermer)
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(titre) },
                navigationIcon = {
                    IconButton(onClick = fermer) { Icon(painterResource(R.drawable.ic_retour), "Retour") }
                }
            )
        }
    ) { marges -> LazyColumn(Modifier.fillMaxSize().imePadding(), contentPadding = marges, content = contenu) }
}

@Composable
private fun Carte(titre: String, texte: String, boutons: @Composable () -> Unit) {
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
        Column(Modifier.padding(16.dp), Arrangement.spacedBy(8.dp)) {
            Text(titre, style = MaterialTheme.typography.titleMedium)
            Text(texte, style = MaterialTheme.typography.bodyMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) { boutons() }
        }
    }
}

/** Couper Internet à des applis. Chaque choix s'applique tout de suite, tunnel ouvert. */
@Composable
fun PageApplis(reglages: Reglages, etat: Etat, fermer: () -> Unit) {
    val contexte = LocalContext.current
    var coupees by remember { mutableStateOf(reglages.coupees) }
    val enTete = remember { coupees } // l'ordre ne bouge pas pendant qu'on coche
    var applis by remember { mutableStateOf<List<AppliTel>?>(null) }
    var recherche by rememberSaveable { mutableStateOf("") }
    var systeme by rememberSaveable { mutableStateOf(false) }
    var explique by rememberSaveable { mutableStateOf(false) }
    val permanent = reglageAndroid(etat, Vpn::permanent)
    val blocage = reglageAndroid(etat, Vpn::blocage)
    LaunchedEffect(Unit) { applis = withContext(Dispatchers.IO) { Applis.lister(contexte) } }

    fun basculer(uid: Int, couper: Boolean) {
        val ensemble = applis.orEmpty().filter { it.uid == uid }.map { it.paquet }
        coupees = if (couper) coupees + ensemble else coupees - ensemble
        reglages.coupees = coupees
        Vpn.couper()
    }

    val mot = simple(recherche.trim())
    val visibles = remember(applis, mot, systeme) {
        applis?.filter { mot in simple(it.nom) && (mot.isNotEmpty() || it.systeme == systeme) }
            ?.sortedBy { it.paquet !in enTete }
    }
    Page("Couper Internet", fermer) {
        item("etat") {
            CarteApplis(etat, permanent, blocage, { ouvrir(contexte, Intent(Settings.ACTION_VPN_SETTINGS)) }) {
                explique = true
            }
        }
        item("recherche") {
            OutlinedTextField(
                recherche, { recherche = it }, singleLine = true, shape = CircleShape,
                placeholder = { Text("Chercher une appli") },
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)
            )
        }
        item("genre") {
            Row(Modifier.padding(horizontal = 16.dp), Arrangement.spacedBy(8.dp)) {
                FilterChip(!systeme, { systeme = false }, { Text("Tes applis") })
                FilterChip(systeme, { systeme = true }, { Text("Système") })
            }
        }
        if (visibles == null) item("attente") {
            Box(Modifier.fillMaxWidth().padding(48.dp), Alignment.Center) { CircularProgressIndicator() }
        }
        else items(visibles, key = { it.paquet }) { a ->
            val couper = a.paquet in coupees
            val detail = when {
                couper -> if (etat.connecte) "Internet coupé" else "Coupée dès que Tunnel est connecté"
                a.paquet == Applis.SERVICES_GOOGLE -> "Les couper arrête les notifications de toutes tes applis"
                else -> null
            }
            LigneAppli(a, couper, detail) { basculer(a.uid, it) }
        }
    }
    if (explique) AlertDialog(
        onDismissRequest = { explique = false },
        title = { Text("Bon à savoir") },
        text = { Text(LIMITES, Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = { TextButton(onClick = { explique = false }) { Text("OK") } }
    )
}

private const val LIMITES =
    "Une appli coupée ne peut plus se connecter, ni par le VPN, ni en direct. Il lui reste une chose : demander " +
        "l'adresse d'un site, à travers le VPN.\n\n" +
        "Elle n'est coupée que tant que Tunnel est connecté. Avec « VPN permanent », il se connecte dès " +
        "l'allumage et le reste.\n\n" +
        "À l'allumage, tout passe en direct pendant quelques secondes, le temps que Tunnel se connecte. " +
        "« Bloquer les connexions sans VPN » évite ça, mais ton téléphone ne joint alors plus en direct les " +
        "appareils de la maison : NAS, domotique, Chromecast.\n\n" +
        "Quand ta maison se joint en direct, une appli coupée joint encore ces appareils. Par ta box, non.\n\n" +
        "Ses notifications peuvent encore arriver, car elles passent par les services Google. Couper ces " +
        "services arrête celles de toutes tes applis.\n\n" +
        "Certaines applis vont ensemble pour Android : en couper une coupe les autres."

/** Ce qu'il faut pour que les applis soient coupées, et le restent. */
@Composable
private fun CarteApplis(
    etat: Etat, permanent: Boolean, blocage: Boolean, regler: () -> Unit, expliquer: () -> Unit
) {
    val choisis = "Choisis les applis à couper"
    val (titre, texte) = when {
        etat.occupe != null -> "Un instant…" to etat.occupe
        !etat.connecte -> "Connecte-toi d'abord" to "Les applis ne sont coupées que si Tunnel est connecté."
        blocage -> choisis to "C'est immédiat. « Bloquer les connexions sans VPN » n'est pas nécessaire. Tu peux " +
            "le désactiver pour joindre les appareils de la maison."
        permanent -> choisis to "C'est immédiat."
        else -> choisis to "C'est immédiat, et ça tient tant que Tunnel est connecté. Pour qu'il le soit " +
            "toujours, touche la roue à côté de Tunnel, puis active « VPN permanent »."
    }
    Carte(titre, texte) {
        if (etat.connecte && (blocage || !permanent)) Button(onClick = regler) { Text("Réglages VPN") }
        TextButton(onClick = expliquer) { Text("Bon à savoir") }
    }
}

@Composable
private fun LigneAppli(a: AppliTel, couper: Boolean, detail: String?, basculer: (Boolean) -> Unit) {
    val contexte = LocalContext.current
    val icone by produceState<ImageBitmap?>(null, a.paquet) {
        value = withContext(Dispatchers.IO) { Applis.icone(contexte, a.paquet) }
    }
    ListItem(
        headlineContent = { Text(a.nom) },
        supportingContent = detail?.let { { Text(it) } },
        leadingContent = { Box(Modifier.size(40.dp)) { icone?.let { Image(it, null, Modifier.fillMaxSize()) } } },
        trailingContent = { Switch(couper, null) },
        modifier = Modifier.toggleable(couper, role = Role.Switch, onValueChange = basculer)
    )
}

private const val CHEMIN_BOX =
    "Pour une Freebox : dans Freebox OS, ouvre Paramètres, Serveur VPN, WireGuard. Active-le, crée un utilisateur " +
        "pour ce téléphone, puis affiche son QR code ou télécharge sa config."

/** Joindre la maison : en direct quand on y est, et par sa box quand on est ailleurs. */
@Composable
fun PageMaison(
    reglages: Reglages, etat: Etat, box: Config?, scanner: () -> Unit, fichier: () -> Unit, oublier: () -> Unit,
    fermer: () -> Unit
) {
    val contexte = LocalContext.current
    val lieu by Vpn.lieu.collectAsStateWithLifecycle()
    var acces by remember { mutableStateOf(reglages.acces) }
    var parLaBox by remember(box) { mutableStateOf(reglages.parLaBox) }
    var maisons by remember { mutableStateOf(reglages.maisons) }
    var aRenommer by rememberSaveable { mutableStateOf<String?>(null) }
    var ajoute by rememberSaveable { mutableStateOf(false) }
    var oublie by remember { mutableStateOf(false) }
    val blocage = reglageAndroid(etat, Vpn::blocage)

    fun ouvrirEnDirect(choix: Acces) {
        acces = choix
        reglages.acces = choix
        Vpn.constater()
    }
    fun passerParLaBox(oui: Boolean) {
        parLaBox = oui
        reglages.parLaBox = oui
        Vpn.constater()
    }
    fun retenir(choix: Map<String, String>) {
        maisons = choix
        reglages.maisons = choix
        Vpn.constater()
    }

    Page("Ma maison", fermer) {
        item("ici") {
            CarteLieu(lieu, maisons, etat, acces) { cle ->
                val noms = listOf("Maison") + (2..maisons.size + 1).map { "Maison $it" }
                retenir(maisons + (cle to noms.first { it !in maisons.values }))
                ouvrirEnDirect(Acces.CHEZ_MOI)
            }
        }
        if (blocage) item("blocage") {
            Carte(
                "Pas d'accès en direct",
                "« Bloquer les connexions sans VPN » est activé dans Android, et il bloque aussi ce qui va en direct " +
                    "à ta maison."
            ) { Button({ ouvrir(contexte, Intent(Settings.ACTION_VPN_SETTINGS)) }) { Text("Réglages VPN") } }
        }
        item("direct") { Titre("En direct") }
        items(Acces.entries) { a -> Choix(a.titre, a.detail, a == acces) { ouvrirEnDirect(a) } }
        if (acces == Acces.CHEZ_MOI) items(maisons.toList(), key = { it.first }) { (cle, nom) ->
            ListItem(
                headlineContent = { Text(nom) },
                supportingContent = {
                    val risque = "Sans adresse unique (IPv6), une autre box du même modèle serait prise pour elle."
                    Text(if (Lieu.incertain(cle)) "$risque Touche pour renommer." else "Touche pour renommer.")
                },
                trailingContent = {
                    TextButton(
                        { retenir(maisons - cle) }, Modifier.semantics { contentDescription = "Oublier $nom" }
                    ) { Text("Oublier") }
                },
                modifier = Modifier.clickable { aRenommer = cle }
            )
        }
        item("ailleurs") { Titre("Quand je suis ailleurs") }
        item("fermee") {
            Choix("Fermée", "Ta maison ne se joint pas", !parLaBox) { passerParLaBox(false) }
        }
        item("par-la-box") {
            Choix("Par ma box", "En 4G ou sur un autre Wi-Fi, aux mêmes adresses que chez toi", parLaBox) {
                if (box == null) ajoute = true else passerParLaBox(true)
            }
        }
        item("box") {
            if (box == null) Carte("Ajouter ma box", CHEMIN_BOX) {
                Button(scanner) { Text("Scanner le QR code") }
                TextButton(fichier) { Text("Choisir un fichier") }
            } else CarteBox(box, etat, parLaBox) { oublie = true }
        }
    }
    aRenommer?.let { cle ->
        DemandeNom(maisons[cle].orEmpty(), { aRenommer = null }) { retenir(maisons + (cle to it)) }
    }
    if (ajoute) AlertDialog(
        onDismissRequest = { ajoute = false }, title = { Text("Ajoute d'abord ta box") }, text = { Text(CHEMIN_BOX) },
        confirmButton = { TextButton({ ajoute = false; scanner() }) { Text("Scanner le QR code") } },
        dismissButton = { TextButton({ ajoute = false; fichier() }) { Text("Choisir un fichier") } }
    )
    if (oublie) Confirmation(
        "Oublier ma box ?",
        "Sa clé est effacée de ce téléphone. Pour qu'elle ne marche plus du tout, supprime aussi l'utilisateur dans " +
            "Freebox OS.",
        "Oublier", { oublie = false }, oublier
    )
}

@Composable
private fun Titre(texte: String) = Text(
    texte, Modifier.padding(16.dp, 24.dp, 16.dp, 4.dp), MaterialTheme.colorScheme.primary,
    style = MaterialTheme.typography.titleSmall
)

@Composable
private fun Choix(titre: String, detail: String, choisi: Boolean, choisir: () -> Unit) = ListItem(
    headlineContent = { Text(titre) }, supportingContent = { Text(detail) },
    leadingContent = { RadioButton(choisi, null) },
    modifier = Modifier.selectable(choisi, role = Role.RadioButton, onClick = choisir)
)

/** Par où on joint la maison, et où on est. */
@Composable
private fun CarteLieu(
    lieu: Lieu?, maisons: Map<String, String>, etat: Etat, acces: Acces, retenir: (String) -> Unit
) {
    val cle = lieu?.cle
    val texte = when {
        lieu == null || lieu.vide -> "Pas de Wi-Fi ni de câble. Le réseau mobile et les partages de connexion ne " +
            "comptent jamais comme chez toi."
        acces == Acces.PARTOUT -> "Tu as choisi l'accès en direct sur tous les Wi-Fi."
        cle == null -> "Un instant, Tunnel regarde sur quel réseau tu es."
        cle in maisons -> "Tu es chez toi. Réseau reconnu : ${maisons[cle]}."
        else -> "Réseau inconnu. Si tu es chez toi, touche le bouton. Tunnel reconnaîtra ta box les prochaines fois." +
            if (Lieu.incertain(cle)) " Attention : elle n'a pas d'adresse unique (IPv6). Une autre box du même " +
                "modèle serait prise pour elle." else ""
    }
    val sansTunnel = "Pour l'instant, tout se joint en direct.\n\n"
    Carte(
        etat.maison?.let { "Maison : $it" } ?: "Tunnel n'est pas connecté",
        if (etat.connecte) texte else sansTunnel + texte
    ) {
        if (acces != Acces.PARTOUT && cle != null && cle !in maisons)
            Button({ retenir(cle) }) { Text("Je suis chez moi") }
    }
}

/** La box ajoutée. Si elle doit servir, on vérifie qu'elle répond, tant que la page est sous les yeux. */
@Composable
private fun CarteBox(box: Config, etat: Etat, parLaBox: Boolean, oublier: () -> Unit) {
    var repond by remember { mutableStateOf<Boolean?>(null) }
    val cycle = LocalLifecycleOwner.current
    LaunchedEffect(box, etat.connecte, etat.box, parLaBox) {
        repond = null
        if (etat.connecte && parLaBox) cycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            if (!etat.box) Vpn.constater()
            var essais = 0
            while (repond != true) {
                if (withContext(Dispatchers.IO) { Moteur.maisonRepond() }) repond = true
                else if (++essais > 16) repond = false
                delay(500)
            }
        }
    }
    val (titre, texte) = when {
        !parLaBox -> "Ta box est enregistrée" to "Choisis « Par ma box » pour t'en servir."
        !etat.connecte -> "Ta box est enregistrée" to "Connecte Tunnel pour savoir si elle répond."
        repond == null -> "Un instant…" to "Tunnel appelle ta box."
        repond == true -> "Ta box répond" to
            "Elle mène à ces réseaux : ${box.peers.single().allowedIps.joinToString()}. Le reste passe par AirVPN."
        else -> "Ta box ne répond pas" to "Dans Freebox OS, vérifie que le serveur WireGuard est activé et que " +
            "l'utilisateur de ce téléphone existe toujours. Si tu es chez toi, essaie sans le Wi-Fi : certaines box " +
            "ne répondent que de l'extérieur."
    }
    Carte(titre, texte) { TextButton(oublier) { Text("Oublier ma box") } }
}

@Composable
private fun DemandeNom(actuel: String, fermer: () -> Unit, enregistrer: (String) -> Unit) {
    var nom by remember { mutableStateOf(actuel) }
    AlertDialog(
        onDismissRequest = fermer, title = { Text("Renommer ce réseau") },
        text = { OutlinedTextField(nom, { nom = it }, singleLine = true, label = { Text("Nom") }) },
        confirmButton = {
            TextButton({ fermer(); enregistrer(nom.trim()) }, enabled = nom.isNotBlank()) { Text("Enregistrer") }
        },
        dismissButton = { TextButton(fermer) { Text("Annuler") } }
    )
}

/** Qui utilise le compte AirVPN. [ici] : l'adresse de ce téléphone dans le VPN. */
@Composable
fun PageCompte(reglages: Reglages, ici: String?, alerter: (String?) -> Unit, fermer: () -> Unit) {
    var cle by remember { mutableStateOf(reglages.cleApi) }
    var compte by remember { mutableStateOf<Compte?>(null) }
    var erreur by remember { mutableStateOf<String?>(null) }
    var lectures by remember { mutableIntStateOf(0) }
    var aCouper by remember { mutableStateOf<AppareilCompte?>(null) }
    var retire by remember { mutableStateOf(false) }
    val portee = rememberCoroutineScope()

    // Toutes les 15 secondes, tant que la page est sous les yeux.
    val cycle = LocalLifecycleOwner.current
    LaunchedEffect(cle, lectures) {
        val c = cle ?: return@LaunchedEffect
        cycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                try {
                    compte = CompteAirVpn.lire(c)
                    erreur = null
                } catch (e: Erreur) {
                    erreur = e.message
                }
                delay(15_000)
            }
        }
    }

    Page("Ton compte AirVPN", fermer) {
        if (cle == null) item("cle") {
            DemandeCle { essai ->
                compte = CompteAirVpn.lire(essai) // une clé refusée n'est pas gardée
                reglages.cleApi = essai
                cle = essai
            }
        } else {
            item("resume") {
                Text(erreur ?: compte?.resume ?: "Lecture en cours…", Modifier.padding(16.dp))
            }
            items(compte?.appareils.orEmpty()) { a ->
                val moi = a.aPourAdresse(ici)
                Ligne(
                    if (a.serveur != null && a.code.isNotEmpty()) drapeau(a.code) else "💤",
                    if (moi) "${a.nom} (ce téléphone)" else a.nom, a.detail
                ) {
                    if (a.serveur != null && !moi) TextButton(
                        onClick = { aCouper = a }, Modifier.semantics { contentDescription = "Déconnecter ${a.nom}" }
                    ) { Text("Couper") }
                }
            }
            item("retirer") {
                TextButton(onClick = { retire = true }, Modifier.padding(8.dp)) { Text("Retirer la clé API") }
            }
        }
    }
    aCouper?.let { a ->
        Confirmation(
            "Déconnecter ${a.nom} ?",
            "Il peut revenir s'il est réglé pour se reconnecter tout seul. Pour le bloquer vraiment, " +
                "renouvelle sa clé sur AirVPN.",
            "Déconnecter", { aCouper = null }
        ) {
            portee.launch {
                try {
                    CompteAirVpn.deconnecter(cle ?: return@launch, a.nom)
                } catch (e: Erreur) {
                    alerter(e.message)
                }
                lectures++
            }
        }
    }
    if (retire) Confirmation(
        "Retirer la clé API ?",
        "Elle est effacée de ce téléphone. Pour qu'elle ne marche plus du tout, supprime-la aussi sur AirVPN.",
        "Retirer", { retire = false }
    ) {
        reglages.cleApi = null
        cle = null
        compte = null
        erreur = null
    }
}

@Composable
private fun DemandeCle(enregistrer: suspend (String) -> Unit) {
    val contexte = LocalContext.current
    val portee = rememberCoroutineScope()
    var texte by remember { mutableStateOf("") }
    var erreur by remember { mutableStateOf<String?>(null) }
    var essai by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().padding(16.dp), Arrangement.spacedBy(12.dp)) {
        Text(
            "Vois quels appareils utilisent ton abonnement, leur serveur et leur débit.\n\n" +
                "Sur AirVPN, crée une clé et active-la, puis colle-la ici. Elle donne accès à ton compte : " +
                "elle reste chiffrée sur ce téléphone."
        )
        TextButton(onClick = {
            ouvrir(contexte, Intent(Intent.ACTION_VIEW, Uri.parse("https://airvpn.org/apisettings/")))
        }) { Text("Créer une clé sur AirVPN") }
        OutlinedTextField(
            texte, { texte = it; erreur = null }, singleLine = true, label = { Text("Clé API") },
            isError = erreur != null, supportingText = erreur?.let { { Text(it) } },
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(
                capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                keyboardType = KeyboardType.Password
            ),
            modifier = Modifier.fillMaxWidth()
        )
        Button(
            enabled = texte.isNotBlank() && !essai,
            onClick = {
                essai = true
                portee.launch {
                    try {
                        enregistrer(texte.trim())
                    } catch (e: Erreur) {
                        erreur = e.message
                    }
                    essai = false
                }
            }
        ) { Text(if (essai) "Vérification…" else "Enregistrer") }
    }
}

@Composable
private fun Confirmation(titre: String, texte: String, action: String, fermer: () -> Unit, agir: () -> Unit) =
    AlertDialog(
        onDismissRequest = fermer, title = { Text(titre) }, text = { Text(texte) },
        confirmButton = { TextButton(onClick = { fermer(); agir() }) { Text(action) } },
        dismissButton = { TextButton(onClick = fermer) { Text("Annuler") } }
    )
