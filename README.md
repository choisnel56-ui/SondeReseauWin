# Sonde Réseau

Pour voir ce qui passe sur le réseau de votre PC : quel programme échange des données avec quel site, et combien. Sonde Réseau existe en deux versions pour Windows, à choisir selon l'usage.

## Quelle version choisir ?

| | 🖥️ **Application Windows** | 🐍 **Version Python** |
|---|---|---|
| Pour qui | Pour **surveiller** son PC simplement | Pour **analyser** le trafic en détail, à la manière de Wireshark |
| Ce qu'elle montre | Débit en direct, trafic par **programme** et par **site** | Chaque **paquet** décodé : couches, champs, octets |
| Interface | Fenêtre Windows | Page web locale, dans le navigateur |
| Installation | Installateur `.exe`, rien d'autre à installer que Npcap | Python 3 + Npcap, puis un double-clic sur le lanceur |
| Enregistrer / ouvrir des captures `.pcap` | — | ✅ |
| Filtres | Recherche par application, hôte, adresse ou service | Filtre de capture BPF et filtre d'affichage |
| Téléchargement | [**Installateur `.exe`**](https://github.com/choisnel56-ui/SondeReseauWin/releases/latest) | [**Archive `.zip` du code**](https://github.com/choisnel56-ui/SondeReseau/archive/refs/heads/main.zip) |
| Code source et détails | [voir plus bas](#application-windows) | [dépôt SondeReseau](https://github.com/choisnel56-ui/SondeReseau) |

Les deux versions ont besoin de [**Npcap**](https://npcap.com/#download), gratuit, pour lire le trafic réseau. Aucune des deux ne déchiffre le contenu des échanges.

<table>
<tr>
<td align="center"><img src="docs/screenshots/sondereseau.png" alt="Application Windows" width="400"><br><em>Application Windows</em></td>
<td align="center"><img src="https://raw.githubusercontent.com/choisnel56-ui/SondeReseau/main/docs/screenshots/paquets.png" alt="Version Python" width="400"><br><em>Version Python (interface web)</em></td>
</tr>
</table>

---

## Application Windows

*Sur la capture, l'adresse IP de la carte et les hôtes contactés sont masqués.*

### Fonctions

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

### Prérequis

- Windows 10 ou 11, 64 bits.
- [Npcap](https://npcap.com/#download), gratuit, pour lire le trafic réseau.

### Installation

1. Installez d'abord **Npcap**.
2. Téléchargez `SondeReseau-Setup-x.y.z.exe` dans la page [**Releases**](https://github.com/choisnel56-ui/SondeReseauWin/releases/latest).
3. Lancez l'installateur. Il contient sa propre version de .NET. Si Npcap manque, il propose d'ouvrir sa page de téléchargement.

L'installateur n'est pas signé numériquement, donc Windows SmartScreen peut afficher un avertissement.

Si Npcap n'est pas installé, l'installateur le signale avant de continuer :

![Npcap absent](docs/screenshots/installation/npcap-absent.png)

Une fois Npcap installé, la capture démarre et liste les connexions de chaque application :

![Capture en cours](docs/screenshots/trafic.png)

### Utilisation

Choisissez la carte réseau dans la liste en haut. Le bouton **Arrêter** suspend la capture, et **Remettre à zéro** efface les compteurs.

### Compiler depuis les sources

Prérequis : le [SDK .NET 10](https://dotnet.microsoft.com/download).

```powershell
dotnet publish -c Release -r win-x64 --self-contained -o installer\app -p:DebugType=none -p:DebugSymbols=false
```

L'installateur se construit ensuite avec [Inno Setup](https://jrsoftware.org/isinfo.php) à partir de `installer/SondeReseau.iss`.

### Technologies

- C# / WPF, .NET 10
- [SharpPcap](https://github.com/dotpcap/sharppcap) + Npcap pour la capture
- Décodeur maison : Ethernet, IPv4/IPv6, TCP/UDP, DNS, TLS (SNI)

---

## Version Python

Le code, les prérequis et l'utilisation sont décrits dans le dépôt [**SondeReseau**](https://github.com/choisnel56-ui/SondeReseau).

En bref : installez [Python 3](https://www.python.org/downloads/) (cochez « Add python.exe to PATH ») et Npcap, téléchargez [l'archive du code](https://github.com/choisnel56-ui/SondeReseau/archive/refs/heads/main.zip), décompressez-la, puis double-cliquez sur **`Lancer Sonde.bat`**. Le navigateur s'ouvre sur l'interface, qui n'écoute que sur la machine locale.

## Licence

Les deux versions sont distribuées sous licence [MIT](LICENSE) : vous pouvez utiliser, copier, modifier et redistribuer ce code librement, à condition de conserver la mention de copyright et le texte de la licence. Le logiciel est fourni « tel quel », sans garantie.
