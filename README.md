# Sonde Réseau (version Windows)

Application Windows qui montre en direct quel programme du PC échange des données avec quel site, et combien.

![Sonde Réseau](docs/screenshots/sondereseau.png)

*L'adresse IP de la carte et les hôtes contactés sont masqués sur la capture.*

Une version Python, avec interface web et décodage paquet par paquet, existe aussi : [SondeReseau](https://github.com/choisnel56-ui/SondeReseau).

## Fonctions

- **Débit en direct**, en réception et en envoi, avec un graphique des 2 dernières minutes.
- **Totaux** reçus et envoyés, et nombre de connexions actives.
- **Trois vues** :
  - **Connexions** : application, hôte, adresse distante, service, protocole, volumes, paquets, activité ;
  - **Applications** : trafic par programme et part du total ;
  - **Hôtes** : principaux sites ou machines contactés.
- **Nom des sites** même en HTTPS, grâce au SNI de TLS, à l'en-tête Host en HTTP et aux réponses DNS observées.
- **Association de chaque connexion à son programme**, via les tables de connexions de Windows.
- Recherche par application, hôte, adresse ou service, et filtre « seulement les connexions actives ».

Le contenu des échanges n'est ni déchiffré ni enregistré : seuls les en-têtes servent aux statistiques.

## Prérequis

- Windows 10 ou 11, 64 bits.
- [Npcap](https://npcap.com/#download), gratuit, pour lire le trafic réseau.

## Installation

1. Installez d'abord **Npcap**.
2. Téléchargez `SondeReseau-Setup-x.y.z.exe` dans la page **Releases** du dépôt.
3. Lancez l'installateur. Il contient sa propre version de .NET. Si Npcap manque, il propose d'ouvrir sa page de téléchargement.

L'installateur n'est pas signé numériquement, donc Windows SmartScreen peut afficher un avertissement.

Si Npcap n'est pas installé, l'installateur le signale avant de continuer :

![Npcap absent](docs/screenshots/installation/npcap-absent.png)

Une fois Npcap installé, la capture démarre et liste les connexions de chaque application :

![Capture en cours](docs/screenshots/trafic.png)

## Utilisation

Choisissez la carte réseau dans la liste en haut. Le bouton **Arrêter** suspend la capture, et **Remettre à zéro** efface les compteurs.

## Compiler depuis les sources

Prérequis : le [SDK .NET 10](https://dotnet.microsoft.com/download).

```powershell
dotnet publish -c Release -r win-x64 --self-contained -o installer\app -p:DebugType=none -p:DebugSymbols=false
```

L'installateur se construit ensuite avec [Inno Setup](https://jrsoftware.org/isinfo.php) à partir de `installer/SondeReseau.iss`.

## Technologies

- C# / WPF, .NET 10
- [SharpPcap](https://github.com/dotpcap/sharppcap) + Npcap pour la capture
- Décodeur maison : Ethernet, IPv4/IPv6, TCP/UDP, DNS, TLS (SNI)

## Licence

Distribué sous licence [MIT](LICENSE) : vous pouvez utiliser, copier, modifier et redistribuer ce code librement, à condition de conserver la mention de copyright et le texte de la licence. Le logiciel est fourni « tel quel », sans garantie.
