# Le guide de Tunnel

Chaque bouton et chaque réglage, expliqué simplement. Pas besoin de tout lire : va droit à ce qui
t'intéresse. Pour installer l'app, c'est [dans le README](README.md#installer).

- [L'essentiel](#lessentiel)
- [Je veux…](#je-veux), pour trouver le bon réglage
- [Choisir un serveur](#choisir-un-serveur)
- [Sur le téléphone](#sur-le-téléphone) : [les réglages](#les-réglages), [couper des
  applis](#couper-internet-à-des-applis), [ta maison](#ma-maison), [ton compte](#ton-compte-airvpn),
  [le bouton rapide](#le-bouton-rapide)
- [Sur le PC](#sur-le-pc) : [Ce PC](#onglet-ce-pc), [le menu](#le-menu), [Appareils](#onglet-appareils),
  [Perso](#onglet-perso)
- [Ça ne marche pas](#ça-ne-marche-pas)
- [Les mots compliqués](#les-mots-compliqués)

## L'essentiel

**Sans VPN**, ton opérateur voit les sites que tu visites, et chaque site voit l'adresse de ta box.

**Avec Tunnel**, tout passe d'abord par un serveur d'AirVPN, dans un tunnel chiffré. Ton opérateur ne
voit plus qu'AirVPN, et les sites voient l'adresse du serveur. Ça ne te rend pas invisible : un site où tu
entres ton compte sait toujours que c'est toi.

**Pour t'en servir, touche un pays. C'est tout.** Le reste est facultatif.

| À l'écran | Ce que ça veut dire |
|---|---|
| **Protégé** | Tout passe par AirVPN, et AirVPN l'a confirmé. *IP visible* est l'adresse que voient les sites. |
| **Connecté** | Le tunnel est ouvert, Tunnel vérifie encore. Ça dure quelques secondes. |
| **Non protégé** | Le VPN est fermé. Tu es sur Internet comme d'habitude. |
| **Tunnel sans réponse** | Le serveur ne répond pas. Rien ne fuit, mais rien ne passe : choisis un autre pays. |
| **Internet bloqué** (PC) | Le VPN s'est arrêté, et tu as demandé de tout couper dans ce cas. |

## Je veux…

| | Sur le téléphone | Sur le PC |
|---|---|---|
| **Aller le plus vite possible** | *Recommandé pour toi* | *Recommandé pour toi* |
| **Être protégé dès l'allumage** | ☰ > *Démarrer avec le téléphone* | Menu > *Se connecter à l'allumage du PC* |
| **Quitter tout seul un serveur plein** | ☰ > *Changer de serveur s'il sature* | Menu > *Changer de serveur s'il sature* |
| **Ne rien laisser sortir sans VPN** | *Bloquer les connexions sans VPN*, dans Android | Menu > *Couper Internet si le VPN s'arrête* |
| **Priver une appli d'Internet** | ☰ > *Couper Internet à des applis* | Pas possible |
| **Joindre mon NAS, chez moi** | ☰ > *Ma maison* > *Chez moi* | Rien à faire, ça marche déjà |
| **Joindre mon NAS, de loin** | ☰ > *Ma maison* > *Par ma box* | Onglet *Perso* > *Automatique* |
| **Voir qui utilise mon abonnement** | ☰ > *Ton compte AirVPN* | Onglet *Appareils*, tout en bas |
| **Mettre AirVPN sur mon NAS** | Depuis le PC | Onglet *Appareils* > *Copier pour Gluetun* |
| **Envoyer une config à quelqu'un** | Depuis le PC | Onglet *Appareils* > *Fichier protégé* |

## Choisir un serveur

Tu choisis un pays, et Tunnel prend son meilleur serveur. La liste se trie de cinq façons :

| Tri | En premier | Quand t'en servir |
|---|---|---|
| **Recommandé** | Le plus rapide pour toi, distance et place libre comprises | Presque toujours |
| **Ping** | Le plus proche | Jeux en ligne, appels vidéo |
| **Débit libre** | Celui qui a le plus de place | Très gros téléchargements |
| **Charge** | Le moins rempli, en pourcentage | Pour voir : un petit serveur vide peut être plus lent qu'un gros à moitié plein |
| **Nom** | Par ordre alphabétique | Retrouver un pays |

Avec le tri *Recommandé*, un mot résume chaque pays. Il vient du temps qu'il faudrait pour charger une page
lourde (25 Mo) :

| Mot | Temps estimé |
|---|---|
| **Excellent** | Moins de 0,9 seconde |
| **Bon** | Moins de 1,6 seconde |
| **Moyen** | Moins de 3 secondes |
| **Loin** | 3 secondes ou plus, à cause de la distance |
| **Saturé** | 3 secondes ou plus, parce que le serveur est plein |

Les autres repères :

- **⚡ Recommandé pour toi** est le meilleur serveur de tous les pays. *Pourquoi ?* (💡 sur le PC) explique
  le calcul.
- **★** garde un pays en haut de la liste.
- **Recommandé ou un pays, ce n'est pas pareil** quand *Changer de serveur s'il sature* est activé. Si tu
  touches *Recommandé pour toi*, Tunnel pourra changer de pays. Si tu touches un pays, il y reste.

## Sur le téléphone

À la première ouverture, Tunnel demande ta config. Sur le PC, ouvre l'onglet *Appareils*, clique sur ton
téléphone, puis sur *QR code*, et scanne-le.

<p align="center">
  <img src="docs/guide/telephone-accueil.png" width="240" alt="L'écran principal : Protégé, le pays, l'adresse visible, la ligne Maison, le bouton Déconnecter, puis la liste des pays">
  &nbsp;&nbsp;
  <img src="docs/guide/telephone-reglages.png" width="240" alt="Le panneau des réglages, ouvert par les trois barres et fermé par la croix">
</p>

L'écran principal, de haut en bas :

| Élément | À quoi ça sert |
|---|---|
| **☰** | Ouvre les réglages. La croix ✕ les referme. |
| **Connecter** | Ouvre le VPN. *Connecter (Suisse)* reprend le dernier pays, sur son meilleur serveur du moment. |
| **Déconnecter** | Ferme le VPN. Tu reviens sur Internet sans protection. |
| **Maison : …** | Par où passe [ta maison](#ma-maison) en ce moment. Touche la ligne pour la régler. |
| **Chercher** | Trouve un pays ou une ville. |

### Les réglages

Touche ☰, en haut à gauche.

| Réglage | À quoi ça sert | Au départ |
|---|---|---|
| **Couper Internet à des applis** | Empêche les applis de ton choix d'aller sur Internet. [Détails](#couper-internet-à-des-applis) | Aucune |
| **Ton compte AirVPN** | Montre les appareils qui utilisent ton abonnement. [Détails](#ton-compte-airvpn) | À relier |
| **Ma maison** | Joint ton NAS ou ta domotique, chez toi comme ailleurs. [Détails](#ma-maison) | Fermée |
| **Démarrer avec le téléphone** | Ouvre le bon écran d'Android. Touche la roue à côté de Tunnel, puis active *VPN permanent* : le VPN s'ouvre dès l'allumage. | Non |
| **Meilleur serveur au démarrage** | À l'allumage, prend le meilleur serveur du moment. Sinon, Tunnel reprend le dernier. Ne sert qu'avec *VPN permanent*. | Oui |
| **Changer de serveur s'il sature** | Toutes les 15 minutes, écran allumé, regarde si ton serveur est plein ou en panne. Tunnel n'en change que si un autre fait au moins deux fois mieux, et laisse finir les gros téléchargements. | Non |
| **Actualiser les serveurs** | Relit la liste d'AirVPN et refait les pings. Tunnel le fait déjà à l'ouverture. | |
| **Mises à jour automatiques** | Télécharge la nouvelle version à l'ouverture, et l'installe quand tu quittes l'app. VPN ouvert, Tunnel attend que tu touches *Installer*. | Oui |
| **Chercher une mise à jour** | Vérifie tout de suite, et montre ta version. | |
| **Remplacer la config** | Change la clé AirVPN de ce téléphone, avec un QR code ou un fichier. | |
| **Oublier la config** | Efface la clé de ce téléphone. L'appareil reste sur ton compte AirVPN. | |

**Bloquer les connexions sans VPN** est juste sous *VPN permanent*, dans le même écran d'Android. Sans lui,
quelques secondes passent en direct à l'allumage. Avec lui, rien ne sort jamais sans VPN, mais ton téléphone
ne joint plus en direct les appareils de la maison (NAS, domotique, Chromecast).

### Couper Internet à des applis

<p align="center">
  <img src="docs/guide/telephone-applis.png" width="240" alt="La liste des applis, avec un interrupteur pour couper chacune">
</p>

Active l'interrupteur d'une appli : elle ne peut plus se connecter, ni par le VPN, ni en direct. C'est
immédiat.

| Élément | À quoi ça sert |
|---|---|
| **Tes applis** | Celles que tu as installées. |
| **Système** | Celles d'Android. Évite les services Google : les couper arrête les notifications de toutes tes applis. |
| **Chercher une appli** | Trouve une appli par son nom. |
| **Bon à savoir** | Rappelle les limites, dans l'app. |

À savoir :

- **Ça ne marche que si Tunnel est connecté.** Active *VPN permanent* pour qu'il le soit toujours.
- **Des notifications peuvent encore arriver.** Elles passent par les services Google, pas par l'appli.
- **Couper une appli peut en couper une autre.** Certaines vont ensemble pour Android.

### Ma maison

<p align="center">
  <img src="docs/guide/telephone-maison.png" width="240" alt="La page Ma maison : Chez moi est choisi, et le réseau de la maison est reconnu">
  &nbsp;&nbsp;
  <img src="docs/guide/telephone-box.png" width="240" alt="La suite de la page : Par ma box est choisi, et la box répond">
</p>

Avec un VPN, ton téléphone ne voit plus ton NAS ni ta domotique. Cette page les remet à portée, sans fermer
le VPN. Il y a deux choix à faire.

**En direct**, quand tu es sur le même Wi-Fi qu'eux :

| Choix | Ce que ça fait | |
|---|---|---|
| **Jamais** | Tout passe par le VPN, même chez toi. | Au départ |
| **Chez moi** | L'accès s'ouvre sur les réseaux que tu as choisis, et se ferme ailleurs. | **Conseillé** |
| **Partout** | L'accès est ouvert sur tous les Wi-Fi. Sur un Wi-Fi public, un inconnu pourrait se faire passer pour ton NAS. | À éviter |

**Quand je suis ailleurs**, en 4G ou sur un autre Wi-Fi :

| Choix | Ce que ça fait | |
|---|---|---|
| **Fermée** | Ta maison ne se joint pas. | Au départ |
| **Par ma box** | Ton téléphone passe par ta box, aux mêmes adresses que chez toi. AirVPN protège le reste. | **Conseillé** |

À régler une seule fois :

1. Chez toi, en Wi-Fi, touche **Je suis chez moi**. Tunnel retient ce réseau.
2. Sur ton PC, dans Freebox OS, ouvre les Paramètres de la Freebox, puis *Serveur VPN* en mode avancé. Active
   WireGuard, et crée un utilisateur rien que pour ce téléphone, sans changer les réglages proposés.
3. Ouvre la page *WireGuard* (pas *Utilisateurs*) et clique sur l'icône QR code, à côté de cet utilisateur.
4. Dans Tunnel, touche **Scanner le QR code**.
5. Coupe le Wi-Fi. La page doit dire **Ta box répond**.

Les autres boutons :

| Bouton | À quoi ça sert |
|---|---|
| Le nom d'un réseau | Le renomme. Tu peux en retenir plusieurs : chez toi, chez tes parents… |
| **Oublier**, à côté d'un réseau | L'accès en direct ne s'y ouvre plus. |
| **Oublier ma box** | Efface sa clé de ce téléphone. Pour qu'elle ne marche plus du tout, supprime aussi l'utilisateur dans Freebox OS. |

### Ton compte AirVPN

<p align="center">
  <img src="docs/guide/telephone-compte.png" width="240" alt="Les appareils connectés, avec leur pays, leur débit et un bouton Couper">
</p>

Montre combien d'appareils sont connectés (cinq au maximum), où, depuis quand, à quel débit, et les jours
d'abonnement qu'il te reste.

Il faut d'abord une **clé API**. Crée-la sur [AirVPN](https://airvpn.org/apisettings/), active-la, puis
colle-la dans Tunnel. Elle donne accès à ton compte : ne la donne à personne.

| Bouton | À quoi ça sert |
|---|---|
| **Couper** | Déconnecte cet appareil à distance. Il peut revenir s'il se reconnecte tout seul. Pour le bloquer vraiment, renouvelle sa clé sur AirVPN. |
| **Retirer la clé API** | L'efface de ce téléphone. Supprime-la aussi sur AirVPN pour qu'elle ne marche plus du tout. |

### Le bouton rapide

Ouvre et ferme le VPN sans ouvrir l'app. Pour l'ajouter, descends les réglages rapides d'Android en entier,
touche le crayon, puis ajoute **Tunnel**. Il reprend le dernier serveur. Téléphone verrouillé,
il faut le déverrouiller pour fermer le VPN.

## Sur le PC

### Onglet Ce PC

<p align="center">
  <img src="docs/guide/pc-principal.png" width="460" alt="L'onglet Ce PC : Protégé, le bouton Déconnecter, la recherche, le tri et la liste des pays">
</p>

Comme sur le téléphone : l'état du VPN, le bouton pour l'ouvrir ou le fermer, puis
[les pays](#choisir-un-serveur). Le ✓ marque le pays utilisé. Pour changer, clique sur un autre : rien ne
sort en clair pendant le changement.

### Le menu

C'est le bouton ☰, en haut à gauche.

<p align="center">
  <img src="docs/guide/pc-menu.png" width="300" alt="Le menu du PC">
</p>

| Réglage | À quoi ça sert | Au départ |
|---|---|---|
| **Actualiser les serveurs** | Relit la liste d'AirVPN et refait les pings. | |
| **Couper Internet si le VPN s'arrête** | Si le VPN tombe, rien ne sort tant que tu n'as pas choisi un pays ou cliqué sur *Débloquer Internet*. Ton réseau local marche toujours. | Non |
| **Se connecter à l'allumage du PC** | À l'ouverture de ta session, prend le meilleur serveur, sans fenêtre. Les toutes premières secondes ne sont pas encore protégées. | Non |
| **Changer de serveur s'il sature** | Vérifie toutes les 15 minutes, même Tunnel fermé. N'en change que si un autre fait au moins deux fois mieux, et laisse finir les gros téléchargements. | Non |
| **Chercher une mise à jour** | Vérifie tout de suite. | |
| **Mises à jour automatiques** | Télécharge la nouvelle version à l'ouverture. Elle sert dès que tu cliques sur *Rouvrir*, ou la fois d'après. | Oui |
| **Comprendre chaque option** | Ouvre ce guide. | |
| **À propos de Tunnel** | Montre ta version. | |

### Onglet Appareils

C'est ici que tu ranges tes configs AirVPN, une par machine. Deux machines avec la même config se coupent la
connexion l'une l'autre.

<p align="center">
  <img src="docs/guide/pc-appareils.png" width="380" alt="L'onglet Appareils : les configs, puis les appareils connectés au compte">
  &nbsp;
  <img src="docs/guide/pc-export.png" width="380" alt="Les façons d'exporter la config d'un NAS">
</p>

**Ajouter un appareil** demande le fichier `.conf` créé sur AirVPN, puis :

| Option | À quoi ça sert |
|---|---|
| **Nom** | Pour t'y retrouver. |
| **C'est la config de ce PC** | Ce PC s'en servira pour se connecter. |
| **Supprimer le fichier d'origine** | Il contient ta clé en clair. Tunnel la garde dans le trousseau chiffré du PC. |

**Clique sur un appareil** pour préparer sa config :

| Option | À quoi ça sert |
|---|---|
| **Pays** | Le pays de l'autre machine. Ça ne change rien pour ce PC. |
| **Port réservé pour les torrents** | Facultatif. Un port réservé sur AirVPN permet à plus de monde de se connecter à toi, donc des torrents plus rapides. |
| **QR code** | À scanner avec Tunnel, sur le téléphone. |
| **Copier pour Gluetun** | Un bloc prêt à coller sur ton NAS, dans Docker. Il s'efface du presse-papiers après 60 secondes. |
| **Enregistrer pour Gluetun** | Le même bloc, dans un fichier `compose.yaml`. |
| **Fichier .conf** | Pour WireGuard, sur n'importe quel système. |
| **Fichier protégé** | Chiffré par un mot de passe. C'est le seul que tu peux envoyer sans risque. Donne le mot de passe par un autre moyen. |
| **Utiliser cette config sur ce PC** | Remplace celle dont ce PC se sert. |

**Qui utilise ton compte**, tout en bas, montre la même chose que [sur le téléphone](#ton-compte-airvpn), avec
la même clé API. Le bouton ⏻ déconnecte un appareil à distance.

### Onglet Perso

Tes propres serveurs WireGuard, comme celui de ta Freebox, pour joindre ta maison quand tu es ailleurs. Ça
marche en même temps qu'AirVPN.

<p align="center">
  <img src="docs/guide/pc-perso.png" width="380" alt="Les réglages d'un serveur perso">
</p>

**Ajouter un serveur** demande la config de ton utilisateur, à télécharger dans Freebox OS (Paramètres, Serveur
VPN, WireGuard). L'interrupteur ouvre ou ferme l'accès, et le crayon le règle :

| Option | À quoi ça sert | Au départ |
|---|---|---|
| **Réseau à joindre** | Les adresses de ta maison. Tunnel les lit dans la config, tu n'as normalement rien à changer. | Rempli |
| **Automatique** | L'accès s'ouvre quand tu es ailleurs et se ferme chez toi, même Tunnel fermé. | Non |
| **Tout faire passer par ce serveur** | Remplace AirVPN : tu sors sur Internet par ta box, comme si tu étais chez toi. | Non |

**Es-tu chez toi en ce moment ?** Beaucoup de box utilisent les mêmes adresses. Sur un réseau qui ressemble au
tien, Tunnel te le demande une seule fois, puis s'en souvient. La réponse se corrige d'un clic.

## Ça ne marche pas

| Ce que tu vois | Quoi faire |
|---|---|
| **Tunnel sans réponse** | Choisis un autre pays. Tunnel évite ce serveur pendant 10 minutes. |
| **Aucune réponse au ping** | Ton Wi-Fi le bloque sans doute. Le VPN marche quand même, le classement est juste moins précis. |
| **airvpn.org ne répond pas** | La liste date un peu, mais tu peux te connecter. Réessaie plus tard. |
| **… est aussi actif : risque de conflit** (PC) | Un autre VPN est ouvert. Clique sur *Couper l'autre*. |
| **Non protégé**, alors que tu n'as rien touché (téléphone) | Une autre appli VPN a pris la place : Android n'en accepte qu'une à la fois. |
| **Clé déjà utilisée** (PC) | Cette config sert déjà à une autre machine. Crée un nouvel appareil sur AirVPN. |
| **Ta box ne répond pas** | Dans Freebox OS, vérifie que le serveur WireGuard est activé et que l'utilisateur existe toujours. Essaie aussi sans le Wi-Fi : certaines box ne répondent que de l'extérieur. |
| Le téléphone ne joint pas le NAS, chez toi | Désactive *Bloquer les connexions sans VPN* dans Android, et vérifie que *Ma maison* dit « en direct ». |
| Gluetun affiche « i/o timeout » | Mets-le à jour : `docker compose pull gluetun`, puis `docker compose up -d --force-recreate`. |
| Un site refuse de s'ouvrir, ou demande sans cesse de prouver que tu es humain | Beaucoup de gens partagent l'adresse du serveur. Change de pays. |

## Les mots compliqués

| Mot | En clair |
|---|---|
| **VPN** | Un tunnel chiffré entre ta machine et un serveur, par lequel passe ton Internet. |
| **WireGuard** | La technique qui fabrique ce tunnel. Elle est rapide, et son code est ouvert. |
| **Config** (`.conf`) | Le fichier créé sur AirVPN pour une machine. Il contient sa clé. |
| **Clé privée** | Le secret qui prouve que c'est bien toi. Qui l'a peut utiliser ton abonnement. |
| **Clé API** | Un autre secret, qui permet à Tunnel de lire ton compte AirVPN. |
| **Adresse IP** | Le numéro par lequel les sites te voient. |
| **Ping** | Le temps d'un aller-retour jusqu'au serveur. Plus il est petit, plus c'est réactif. |
| **Débit libre** | La place qu'il reste sur le serveur. |
| **Charge** | À quel point le serveur est rempli, en pourcentage. |
| **DNS** | L'annuaire d'Internet : il donne l'adresse IP d'un site à partir de son nom. |
| **Réseau local** | Les appareils reliés à ta box : NAS, télé, domotique. |
| **Gluetun** | Un programme Docker qui fait passer d'autres programmes par un VPN, sur un NAS par exemple. |
