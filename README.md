<p align="center"><img src="docs/icone.svg" width="128" alt=""></p>
<h1 align="center">Tunnel</h1>
<p align="center">Une interface simple pour AirVPN, sur Linux et Android.</p>

Choisis un pays, clique, c'est connecté. Tunnel remplace l'app officielle d'AirVPN par une petite
app claire, et prépare aussi les configs de tes autres machines (NAS, téléphone).

**[Le guide explique chaque bouton et chaque réglage](GUIDE.md)**, avec des images.

<p align="center"><img src="docs/linux.png" width="700" alt="Tunnel sur Linux : connecté au Royaume-Uni avec le classement des pays, puis l'onglet des serveurs perso"></p>

- **Une seule config pour tous les pays.** Pas besoin d'en générer une par serveur.
- **Le meilleur serveur est choisi pour toi**, selon la distance et la place libre
  ([comment](#comment-le-meilleur-serveur-est-choisi)). Tu peux aussi trier par débit, charge ou ping.
- **Tes propres serveurs** : l'accès à ta maison par ta Freebox, en même temps qu'AirVPN (Linux).
- **L'accès à ta maison s'ouvre tout seul** quand tu es ailleurs et se ferme chez toi, si tu l'actives
  (Linux).
- **Connexion à l'allumage**, du PC comme du téléphone, si tu l'actives.
- **Change de serveur s'il sature**, si tu l'actives : vérification toutes les 15 minutes.
- **Qui utilise ton compte** : les appareils connectés, leur serveur, leur débit, et un bouton pour
  en déconnecter un à distance.
- **Couper Internet à des applis** de ton choix (Android).
- **Ta maison en direct, seulement chez toi** : le téléphone joint ton NAS ou ta domotique sans couper le
  VPN, et cet accès se ferme tout seul ailleurs (Android).
- **Ta maison de loin, sans rien changer** : en 4G ou sur un autre Wi-Fi, le téléphone joint ton NAS par ta
  Freebox, aux mêmes adresses, pendant qu'AirVPN protège le reste (Android).
- **Tes autres machines** : bloc Docker prêt pour Gluetun, QR code pour le téléphone, fichier
  `.conf`, ou fichier protégé par mot de passe pour un ami.
- **Se met à jour tout seul** à l'ouverture.

Il te faut un abonnement [AirVPN](https://airvpn.org). Tunnel est un projet indépendant, sans lien
avec AirVPN.

<p align="center"><img src="docs/android.png" width="520" alt="Tunnel sur Android : connecté en Suisse, puis le classement des pays"></p>

## Installer

### Fedora

```bash
sudo dnf install https://github.com/Loucaslbp/tunnel/releases/latest/download/tunnel-fedora.rpm
```

### CachyOS, Arch

```bash
curl -LO https://github.com/Loucaslbp/tunnel/releases/latest/download/tunnel-cachyos.pkg.tar.zst
sudo pacman -U ./tunnel-cachyos.pkg.tar.zst
```

Sous KDE, garde KWallet activé : c'est lui qui protège tes clés.

### Android 12 et plus

Ouvre [tunnel.apk](https://github.com/Loucaslbp/tunnel/releases/latest/download/tunnel.apk) sur le
téléphone. Android demande d'autoriser l'installation depuis ton navigateur, c'est normal hors du
Play Store. En 2027, Google ajoute des étapes pour les apps dont l'auteur n'est pas enregistré chez
lui ([détails](https://developer.android.com/developer-verification)).

## Premiers pas

1. Sur AirVPN, dans **Client Area > Devices**, crée un appareil par machine (PC, NAS, téléphone).
2. Dans **Config Generator**, choisis Linux, WireGuard et ton appareil, puis télécharge le `.conf`.
   Le pays n'a pas d'importance.
3. Dans Tunnel, clique sur **Ajouter ma config** et choisis ce fichier.
4. Clique sur un pays.

**Pour le téléphone**, ajoute sa config dans l'onglet **Appareils** du PC, ouvre-la, puis
**QR code**. Scanne-le avec Tunnel sur le téléphone.

**Pour un NAS avec Gluetun**, ajoute sa config, choisis le pays et le port réservé sur AirVPN, puis
**Copier pour Gluetun**. Mets d'abord Gluetun à jour (`docker compose pull gluetun`) : une vieille
version appelle des serveurs qui n'existent plus.

**Pour ta Freebox**, active son serveur WireGuard (Freebox OS, Paramètres, Serveur VPN), crée un
utilisateur, télécharge sa config, puis ajoute-la dans l'onglet **Perso**. Par défaut, seul le
réseau de la maison passe par là. Un réglage permet d'y faire passer tout le trafic.

**Pour que cet accès s'ouvre tout seul**, clique sur le crayon du serveur dans l'onglet **Perso** et
active **Automatique**. Il s'ouvre quand tu es ailleurs et se ferme chez toi, même si Tunnel est
fermé. Presque toutes les box utilisent les mêmes adresses : sur un réseau qui ressemble au tien,
Tunnel te demande une seule fois si tu es chez toi. Si tu coupes l'accès à la main, il reste fermé
jusqu'au prochain réseau.

**Pour voir qui utilise ton compte**, crée une clé API sur
[AirVPN](https://airvpn.org/apisettings/), active-la, puis colle-la en bas de l'onglet **Appareils**
du PC, ou dans **☰ > Ton compte AirVPN** sur le téléphone. Elle donne accès à ton compte : ne
la partage avec personne.

**Pour joindre ton NAS ou ta domotique depuis le téléphone**, ouvre **☰ > Ma maison** quand tu es
chez toi, et touche **Je suis chez moi** : Tunnel retient ce réseau. L'accès en direct s'y ouvre tout seul,
et se ferme ailleurs. *Bloquer les connexions sans VPN*, dans Android, bloque aussi cet accès.

**Pour les joindre aussi en 4G**, active le serveur WireGuard de ta Freebox (Freebox OS, Paramètres, Serveur
VPN) et crée un utilisateur rien que pour le téléphone. Dans **☰ > Ma maison**, touche **Scanner le
QR code** : Tunnel te dit si ta box répond. Loin de chez toi, tout marche alors aux mêmes adresses, sans
rien toucher. Sur l'écran principal, une ligne dit par où passe ta maison.

**Pour couper Internet à des applis** sur Android, ouvre **☰ > Couper Internet à des applis**
et coche-les. C'est immédiat, et ça tient tant que Tunnel est connecté. Pour qu'il le soit toujours,
active *VPN permanent* dans Android : la page t'y emmène.

- Une appli coupée ne peut plus se connecter, ni par le VPN, ni en direct. Il lui reste une chose :
  demander l'adresse d'un site (le DNS), à travers le VPN.
- À l'allumage, tout passe en direct pendant quelques secondes, le temps que Tunnel se connecte.
  *Bloquer les connexions sans VPN* évite ça, mais le téléphone ne joint alors plus en direct les appareils
  de la maison (NAS, domotique, Chromecast).
- Quand ta maison se joint en direct, une appli coupée joint aussi ces appareils. Par ta box, non.
- Ses notifications peuvent encore arriver, car elles passent par les services Google. Couper ces
  services arrête celles de toutes tes applis.

La liste de tes applis reste sur le téléphone.

Cette fonction remplace Rethink. C'est un VPN lui aussi, et Android n'en accepte qu'un à la fois : tu
peux donc le désinstaller.

Une config ne sert qu'à une machine à la fois. Si deux machines partagent la même, elles se
coupent la connexion l'une l'autre.

## Comment le meilleur serveur est choisi

Le tri **Recommandé**, sur Linux comme sur Android, estime le temps nécessaire pour charger une page
lourde (25 Mo) à travers chaque serveur, et classe du plus rapide au plus lent :

> 20 allers-retours (le ping) + 25 Mo ÷ débit libre, plafonné à 1 Gbit/s

- **La distance.** Chaque échange fait l'aller-retour jusqu'au serveur : plus le ping est haut, plus
  tout ralentit. Il est mesuré depuis ta connexion, un serveur par ville, une fois par heure au plus.
  La mesure passe à côté du VPN sans le couper : à travers lui, elle serait fausse.
- **La place libre.** Un serveur saturé partage son débit entre tous. Un soir de décembre 2026, 121
  serveurs AirVPN sur 250 dépassaient 90 % de charge. La Belgique, toute proche de la France, avait
  31 Mbit/s libres sur son meilleur serveur, contre 6 400 à Londres.
- **Le plafond.** Au-delà de 1 Gbit/s libre, en avoir plus ne change rien pour une connexion
  normale : c'est alors le plus proche qui gagne.

AirVPN additionne l'envoi et la réception dans ses chiffres. Tunnel affiche la moitié, ce dont tu
profites vraiment. Un serveur qui ne répond pas est évité pendant 10 minutes.

**Changer de serveur s'il sature** (☰ sur Linux comme sur Android) vérifie ton serveur toutes
les 15 minutes, même app fermée. Sur Android, rien ne tourne quand l'écran est éteint. Tunnel n'en
change que s'il est saturé, en panne ou retiré, et si un autre fait au moins deux fois mieux : chaque
changement coupe les connexions en cours. Il laisse finir les gros téléchargements (plus de
20 Mbit/s), et reste dans le pays si tu en as choisi un à la main.

## Sécurité

**Ce qui sort de ta machine.** L'app contacte AirVPN (liste des serveurs, ping, vérification que tu
passes bien par eux) et `github.com` (mises à jour). Pas de compte, pas de pistage, pas de serveur
à nous. Une fois connecté, seul le ping passe à côté du VPN : trois petits paquets vides par ville,
vers les serveurs d'AirVPN et personne d'autre.

**Où tu es.** Avec l'accès automatique à la maison, Tunnel reconnaît la box du lieu à son adresse
matérielle, quitte à lui envoyer un paquet vide. Il la note sur ce PC et ne la donne à personne.

Le téléphone reconnaît la box à l'adresse IPv6 qu'elle annonce sur son réseau, sans demander ta position, et
la garde pour lui. Sans IPv6, il ne voit que des adresses communes à beaucoup de box : une autre du même
modèle serait prise pour la tienne. Et ce n'est pas une preuve : quelqu'un qui connaît ta box pourrait
l'imiter. Il n'y gagnerait que cet accès, pas le reste de ton trafic.

**Tes clés**, clé API comprise. Sur Linux, elles sont dans le trousseau chiffré du système. Pendant la
connexion, NetworkManager garde celles du VPN en mémoire vive, jamais sur le disque. Sur Android,
elles sont chiffrées par Android Keystore et exclues des sauvegardes Google.

**Les fuites.** Tout le trafic passe dans le tunnel, DNS et IPv6 compris. Si le serveur tombe, ou
pendant un changement de pays, rien ne sort en clair.

- *Couper Internet si le VPN s'arrête* (menu, Linux) garde le blocage même si le VPN est coupé
  depuis les réglages du bureau. Le réseau local reste joignable.
- *Se connecter à l'allumage du PC* agit une fois la session ouverte : les toutes premières secondes
  ne passent pas encore par le VPN.
- Sur Android, **☰ > Démarrer avec le téléphone** ouvre le bon écran. *VPN permanent* connecte
  dès l'allumage, au serveur recommandé. *Bloquer les connexions sans VPN* coupe Internet tant que
  Tunnel n'est pas connecté, et l'accès direct aux appareils de la maison dans tous les cas.
- Sur Android, quand l'accès en direct à ta maison s'ouvre ou se ferme, tout passe en direct pendant environ
  un vingtième de seconde. Ça vient d'Android, et Tunnel n'y peut rien.
- Si un autre VPN prend la place de Tunnel sur Android, l'app affiche « Non protégé » et ne la reprend
  pas toute seule.

**Ta maison par ta box** (Android). Ce qui va à ta maison ne passe pas par AirVPN : ça va droit à ta box,
chiffré par WireGuard. Ton opérateur, ou le Wi-Fi du lieu, voit que tu échanges avec ta Freebox, mais pas
quoi. Seuls les réseaux privés annoncés par sa config prennent ce chemin : Internet et le DNS restent chez
AirVPN. Et rien ne part vers elle tant que tu ne joins pas ta maison.

**Le moteur Android** est celui de WireGuard, avec notre filtre devant : c'est lui qui jette les paquets
des applis coupées. GitHub le compile à chaque version, depuis les sources officielles dont l'empreinte
est vérifiée. Le filtre demande à Android à quelle appli est chaque connexion, et ne note rien.

**Les mises à jour.** Chaque version est signée. Sur Linux, la signature est revérifiée à chaque
ouverture, et une version modifiée sur le disque n'est jamais lancée. Une version qui plante deux
fois au démarrage est mise de côté. Sur Android, le système refuse tout APK signé par quelqu'un
d'autre.

**Ce que ça ne protège pas.** Les signatures sont faites par GitHub : si quelqu'un prend le contrôle
du compte GitHub, il peut publier une fausse version. La double authentification du compte est donc
indispensable.

## Développer

| Dossier | Contenu |
|---|---|
| `linux/` | L'app GTK (`tunnel.py`) et le lanceur qui vérifie les mises à jour (`lanceur.py`) |
| `android/` | L'app Kotlin |
| `android/moteur/` | Son moteur en Go : WireGuard, le filtre qui coupe les applis, l'aiguillage vers la box |
| `outils/` | Construction, signature et essais |

```bash
python3 linux/lanceur.py                      # lancer l'app Linux sans l'installer
python3 -m unittest discover linux/tests      # tests rapides
android/moteur/compiler.sh                    # compiler le moteur Android (il faut le NDK)
cd android && ./gradlew assembleDebug         # construire l'app Android
```

Chaque envoi sur `main` lance [les essais](.github/workflows/publier.yml) : installation sur Fedora
et Arch, vrai tunnel WireGuard avec recherche de fuites, émulateur Android, vraie mise à jour. Si
tout passe, la version est signée et publiée. Le numéro suit tout seul (`VERSION` donne le début).

Si l'app Linux a besoin d'un nouveau paquet système, ajoute-le dans `tunnel.spec` et `PKGBUILD`, et
augmente `SOCLE` dans `lanceur.py` : les apps installées demanderont alors de réinstaller le paquet.

### Clés de signature

Elles se créent une seule fois, sur ton PC :

```bash
outils/creer-cles.sh
```

Le script les donne à GitHub sous forme de secrets et garde l'original dans
`~/.config/tunnel-cles`. Sauvegarde ce dossier : sans lui, les apps installées ne pourront plus être
mises à jour. Pour publier depuis une copie du dépôt, change aussi l'adresse `Loucaslbp/tunnel` dans
`linux/lanceur.py`, `linux/tunnel.py` et `android/app/build.gradle.kts`.

## Crédits

[WireGuard](https://www.wireguard.com/) (marque déposée de Jason A. Donenfeld), dont le moteur Android est
repris dans `android/moteur` avec ses licences, GTK et libadwaita, NetworkManager, ZXing pour la lecture
des QR codes.
