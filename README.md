# NetScan — Scanner réseau IP (Rust)

Version graphique de `Scan-Network.ps1`, en un seul exécutable Windows (aucun runtime à installer, aucun droit administrateur requis pour scanner). Fonctionne aussi sans carte graphique (Windows Server, machine virtuelle) : l'affichage passe par DirectX 12 ou, à défaut, par la carte logicielle de Windows (WARP).

![NetScan : résultats d'un scan, avec les appareils nouveaux et disparus](docs/screenshot.png)

*Capture réalisée sur un réseau fictif.*

## Fonctionnalités

| | |
|---|---|
| **Plages IP** | `192.168.1.0-254`, `192.168.1.1-192.168.1.50`, `192.168.1.0/24`, IP seule, ou plusieurs séparées par des virgules (max. 65 536 adresses) |
| **Réseaux détectés** | liste des interfaces locales → remplit la plage en un clic |
| **Autre sous-réseau** | si la plage est hors des réseaux du PC (ex. appareil en `192.168.0.x`, PC en `192.168.1.x`), une **IP temporaire** (`192.168.0.253/24`) peut être ajoutée à la carte le temps du scan, puis retirée automatiquement ; elle n'est pas enregistrée (un redémarrage l'efface aussi) |
| **Cartes réseau** | onglet dédié : configuration de chaque carte (IP, masque, passerelle, DNS, MAC, IPv6), passage en **IP fixe** ou retour en **DHCP**, **IPv6** activé / désactivé. Windows demande une confirmation (droits administrateur) à chaque modification ; l'app elle-même tourne sans droits |
| **Serveur DHCP** | onglet dédié : distribue les adresses d'une plage (proposée : `.100` à `.200`) aux appareils branchés sur une carte en IP fixe, avec passerelle et DNS facultatifs ; liste des appareils servis (IP, MAC, nom, heure). Les adresses déjà prises par un appareil en IP fixe sont évitées (ping). Le port DHCP n'est ouvert dans le pare-feu que le temps que le serveur tourne (confirmation Windows au démarrage). À n'utiliser que sur un réseau sans autre serveur DHCP |
| **Détection** | ping ICMP, **ARP** (trouve les PC Windows qui bloquent le ping sur le même segment), **TCP** (un port ouvert suffit) |
| **Infos par hôte** | nom (DNS inverse, puis NetBIOS), adresse MAC, **fabricant** (registre IEEE embarqué), latence, ports TCP ouverts |
| **Suivi entre deux scans** | le dernier scan est rechargé au lancement ; au scan suivant, les appareils **nouveaux** et **disparus** sont signalés (taper `nouveau` ou `disparu` dans le filtre pour les isoler) |
| **Ports** | liste libre (`22,80,8000-8100`) + préréglages (Web, Windows/AD, Bases de données, 1-1024…) + **groupes personnels** : une liste saisie s'enregistre sous un nom (« Enregistrer la liste comme groupe… » dans le menu des préréglages), se retrouve dans ce menu et s'y supprime |
| **Tableau** | résultats en direct, tri par colonne (clic sur l'en-tête), colonnes déplaçables (glisser l'en-tête ; clic droit pour rétablir l'ordre), filtre texte (IP, nom, MAC, fabricant, port, service), affichage des inactifs |
| **Outils** | onglet dédié, résultat en direct dans l'app : ping continu, traceroute, pathping, résolution DNS (nslookup), test de port TCP (`hôte:port`), table ARP, configuration IP (`ipconfig /all`), table de routage, connexions (`netstat`). La cible accepte aussi des options (`-n 4 192.168.1.1`) ; Échap arrête l'outil, « Copier » reprend le résultat. Chaque outil continue quand on passe à un autre (pastille verte dans la liste) |
| **Fichier hosts** | dans l'onglet Outils : édition du fichier hosts de Windows, enregistrement en administrateur (une confirmation Windows), cache DNS vidé ensuite ; « Bloc-notes (admin) » pour un fichier trop gros |
| **Consoles** | invite de commandes (cmd) et PowerShell dans l'onglet Outils : on tape une commande, le résultat s'affiche dans l'app (Échap arrête la console et la commande en cours, y compris un `ping -t` ; la commande suivante en rouvre une). « Relancer NetScan en admin » les passe en administrateur (une confirmation Windows ; NetScan rouvre directement sur la même console). Boutons « Nouvelle fenêtre » / « Nouvelle fenêtre (admin) » pour une vraie fenêtre, nécessaire aux programmes qui demandent une saisie (mot de passe…) |
| **Actions** (clic droit ou panneau de détails) | ouvrir http/https, RDP, partages SMB, SSH, ping continu et traceroute (dans l'onglet Outils), Wake-on-LAN, rescanner un seul hôte, copier IP/nom/MAC |
| **Export** | CSV (séparateur `;`, compatible Excel, colonnes du script PowerShell + `Detection` et `Vendor`) ou copie collable dans Excel |
| **Clavier** | Tab dans les formulaires d'adresses (Cartes réseau, Serveur DHCP) : tout le champ est sélectionné, curseur à la fin · F5 lancer · Entrée (dans Plage IP / Ports) lancer · Échap arrêter, fermer le menu ou désélectionner · ↑/↓ changer d'hôte · Ctrl+C copier l'IP · Ctrl+Maj+C copier la ligne |
| **Confort** | thème clair/sombre (celui de Windows au premier lancement), réglages mémorisés, fenêtre sans barre de titre qui retrouve sa taille, sa position et son état agrandi |

Les réglages et le dernier scan sont enregistrés dans `%APPDATA%\NetScan\data` (`app.ron`, `last_scan.tsv`). Le bouton corbeille en haut de la barre latérale (« Effacer les données de NetScan et quitter ») supprime ce dossier et les fichiers temporaires de NetScan, puis ferme l'application.

Interface : design « NetScan · egui » réalisé avec Claude Design (tokens de couleurs, typographie Segoe UI / Consolas, icônes Lucide).

## Utilisation

Double-cliquer sur `NetScan.exe`, ou en ligne de commande :

```
NetScan.exe 192.168.1.0/24 --start
```

(`--start` lance le scan immédiatement ; pratique dans un raccourci. `--cmd` ou `--powershell` ouvre directement cette console de l'onglet Outils.)

## Compilation

Prérequis : [Rust](https://rustup.rs) + Visual Studio Build Tools (charge de travail C++).

```
cargo build --release
```

L'exécutable est produit dans `target\release\NetScan.exe`.

Pour un exécutable destiné à être publié, utiliser `.\build-release.ps1` : il compile de la même façon mais retire
de l'exe les chemins de la machine de compilation (dont le nom de la session Windows), puis vérifie qu'il n'en reste aucun.

> Si le dossier du projet a un chemin très long (> 260 caractères avec `target\...`),
> l'éditeur de liens échoue (LNK1104). Il suffit alors de définir un dossier de sortie court :
> `set CARGO_TARGET_DIR=C:\build\netscan`

Tests : `cargo test` (analyse des plages, ports, messages d'erreur, fabricants, enregistrement du dernier scan) — `cargo test -- --ignored --nocapture` lance un vrai scan des 20 premières adresses du réseau local.

En build de débogage, la variable `NETSCAN_SCRIPT` rejoue des clics et touches pour tester l'interface sans souris
(ex. `13:rclick:450,279;16:key:Escape`, voir `src/demo.rs`). Les coordonnées sont en points depuis le coin
haut-gauche de la fenêtre ; la première ligne du tableau est centrée sur y = 247. Ce code n'est pas compilé en release.

## Structure

- `src/scanner.rs` — moteur : analyse des plages, ping (API Windows `IcmpSendEcho`), ARP (`SendARP`), DNS/NetBIOS, ports TCP, pool de threads
- `src/app.rs` — fenêtre principale : onglets, panneau de paramètres, statistiques, tableau, détails, menu contextuel, barre d'état, boutons de fenêtre
- `src/app/cards.rs` — page « Cartes réseau » : liste des cartes, formulaire IP fixe / DHCP / IPv6
- `src/app/dhcp_page.rs` — page « Serveur DHCP » : carte, plage, options, appareils servis
- `src/app/tools_page.rs` — page « Outils » : consoles, fichier hosts, outils (un état par outil), résultat en direct
- `src/tools.rs` — outils de diagnostic : commandes de Windows lancées sans console (sortie OEM décodée), test de port TCP
- `src/dhcp.rs` — serveur DHCP (propositions, baux, refus, adresses rendues)
- `src/netcfg.rs` — lecture des cartes (`GetAdaptersAddresses`), modifications via `netsh` en administrateur (confirmation Windows), IP temporaire, port DHCP du pare-feu, fichier hosts
- `src/history.rs` — dernier scan enregistré sur disque, comparaison nouveaux / disparus
- `src/win.rs` — thème de Windows, présence d'un écran (restauration de la fenêtre)
- `src/widgets.rs` — composants du design (boutons, champs, interrupteurs, curseurs, badges, éléments de menu, logo)
- `src/theme.rs` — tokens du design (palettes claire/sombre), polices, style egui
- `src/icons.rs` — icônes Lucide en SVG, teintées à l'affichage
- `src/icon.rs` + `build.rs` — logo dessiné par le code et intégré à l'exe, runtime Visual C++ intégré lui aussi (`static_vcruntime`)
- `src/demo.rs` — rejeu de clics pour les tests (débogage uniquement)
