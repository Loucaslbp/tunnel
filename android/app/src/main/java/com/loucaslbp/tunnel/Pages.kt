package com.loucaslbp.tunnel

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

// Les pages ouvertes depuis la feuille Réglages.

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
