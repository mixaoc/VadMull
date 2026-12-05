# VadMull

Un outil de sécurité pour Windows qui tourne **à côté de ton antivirus**, pas à sa place.

VadMull regarde en continu ce qui se passe vraiment sur le PC (nouveaux fichiers, programmes lancés, connexions réseau, réglages de Windows) et te l'explique simplement. Il ne coupe jamais Microsoft Defender ni ton antivirus. Tout tourne sur ton PC : pas de compte, pas de cloud, aucune donnée collectée.

[English](README.md) · [Télécharger](https://github.com/mixaoc/VadMull/releases/latest)

![VadMull](docs/screenshots/scan.png)

## Installer

Dans [Releases](https://github.com/mixaoc/VadMull/releases/latest) :

- `VadMull-Setup-x64.exe` : Windows 64 bits (presque tous les PC)
- `VadMull-Setup-x86.exe` : Windows 32 bits

L'installateur montre ce que fait VadMull et sa politique de confidentialité, te laisse choisir le dossier par défaut ou le tien, puis propose de télécharger les moteurs et l'IA (Windows 64 bits). Windows affichera « éditeur inconnu » : l'installateur n'a pas de certificat payant (les SHA-256 sont dans la release).
À la fin, crée ton mot de passe et ton code à 6 chiffres. Garde ta clé de récupération ailleurs que sur ce PC.

Désinstaller : Paramètres Windows > Applications > VadMull (mot de passe et code demandés).
Tout perdu ? Démarre en mode sans échec et lance en administrateur `VadMull-Setup.exe /cleanup` depuis le dossier d'installation.

## Ce que fait VadMull

- **Fichiers** : chaque nouveau fichier (Téléchargements, Bureau, Documents, clés USB, autres disques) est analysé dès qu'il est écrit, sans être ouvert. Programme non signé qui arrive : lu par capa tout de suite. Menace confirmée → quarantaine ; suspect → notification avec Quarantaine, Analyse approfondie, Autoriser, Détails. Clic droit dans l'Explorateur.
- **Programmes** : arbre des programmes, signatures, éditeurs, logos ; comportement, programmes cachés, code injecté, démarrages automatiques ; pause d'un programme suspect ; applications installées avec leur historique.
- **Réseau** : chaque connexion classée (30 catégories, 4 niveaux), sites en direct, pays et drapeau de chaque IP (base locale), carte du monde, blocage d'un programme en un clic.
- **Tes données** : ouvertures en masse, gros envois, clés USB, cloud, webcam et micro.
- **Sécurité de Windows** : 51 réglages lus tels que Windows les affiche, corrections annulables.
- **VadMull AI** : IA locale (Ollama) qui relie les événements, compare les moteurs, repère les fausses alertes et explique. Le score est déterministe : l'IA ne monte jamais le niveau et ne bloque rien seule.
- **Enquêtes** : corrélation sur 14 jours, journaux Windows, règles Sigma (Hayabusa), dossiers scellés exportables (PDF, JSON, texte).
- **L'application** : mot de passe + code à 6 chiffres, journal scellé, liste d'intégrité signée, sauvegardes chiffrées, diagnostic, notifications avec sons, 14 langues (celle de Windows est choisie toute seule), planète de nuit animée en fond ou ton image en 4K.

## Moteurs officiels (optionnels)

L'installateur propose de les télécharger (environ 0,7 Go) depuis leurs publications officielles (GitHub, Microsoft Sysinternals, registre Ollama). Chaque fichier est vérifié par une empreinte SHA-256 écrite dans `tools\Install-Engines.ps1` avant installation, et VadMull refuse de lancer un moteur modifié. Relance l'installateur quand tu veux pour en ajouter ou changer.

| Moteur | Rôle |
|---|---|
| ClamAV | Signatures, sur chaque fichier lu ; mises à jour 12 fois par jour |
| YARA + règles communautaires | Motifs (jamais de quarantaine sur YARA seul) |
| capa | Capacités des programmes non signés |
| Sysmon | Journal détaillé du système |
| Fibratus | Règles de comportement (VadMull décide) |
| Hayabusa | Règles Sigma sur les journaux Windows |
| osquery | Inventaire comparé |
| Velociraptor, Volatility 3 | Enquêtes à la demande |
| Ollama + Qwen 3.5 | Modèle local de VadMull AI |

Tu choisis la taille de l'IA à l'installation, selon ton PC :

| Choix | Modèle | Téléchargement | Pour |
|---|---|---|---|
| Complète | Qwen 3.5 9B | 6,1 Go | 16 Go de mémoire ou plus |
| Équilibrée | Qwen 3.5 4B | 3,1 Go | 8 Go de mémoire |
| Légère | Qwen 3.5 0.8B | 1,2 Go | PC modestes, portables |
| Sans IA | | | les moteurs et règles marchent quand même |

Ollama ajoute 1,7 Go la première fois. L'installateur conseille un choix selon la mémoire du PC.

## Confidentialité

VadMull ne collecte aucune donnée : pas de compte, pas de télémétrie, pas de statistiques, pas de publicité. Tout reste dans `C:\ProgramData\VadMull`.
Internet ne sert qu'à : télécharger les moteurs et le modèle d'IA que tu choisis à l'installation (sources officielles) ; télécharger des listes publiques de menaces (abuse.ch) et les signatures des moteurs ; vérifier un fichier en ligne **si tu l'actives** (seule l'empreinte SHA-256 part, jamais le fichier ni son nom) ; chercher le propriétaire d'une IP **sur ton clic**.

## Compiler

`powershell -ExecutionPolicy Bypass -File build.ps1`

Il faut Visual Studio Build Tools. Rien n'est téléchargé. Le script fabrique les versions 64 et 32 bits, lance les 86 tests (EICAR seulement, aucun vrai virus) et crée les deux installateurs dans `dist\`.
`keys\signing.private.json` signe la liste d'intégrité et les mises à jour des règles : ne le partage jamais (il n'est pas dans le dépôt).

## Architecture

| Partie | Rôle |
|---|---|
| `src\Service` | Service Windows, démarre avec le PC, redémarre seul après une panne |
| `src\Core\Engine.cs` | Surveillance, score de risque, réponse |
| `src\Core\Detect.cs` | Lecture des programmes, règles, IA locale |
| `src\Core\Monitor.cs` | Programmes, réseau, démarrages, webcam, micro |
| `src\Core\Security.cs` | Quarantaine, double authentification, QR, signatures |
| `src\Core\Store.cs` | Base locale et journal scellé |
| `src\Core\Ipc.cs` | Canal entre le moteur et l'interface |
| `src\Core\NetSense.cs` | Classement des connexions, sites en direct, Wi-Fi, DNS, Bluetooth, partages |
| `src\Core\Apps.cs` | Applications installées, historique, arbre des programmes |
| `src\Core\Posture.cs` | Sécurité de Windows, corrections annulables, pilotes, mémoire |
| `src\Core\Intel.cs` | Renseignement (STIX, TAXII, CSV, KEV, NVD), chaîne logicielle |
| `src\Core\Dlp.cs` | Fuites de données |
| `src\Core\Corr.cs` | Corrélation, journaux Windows, dossiers d'enquête |
| `src\Core\SelfTest.cs` | Sauvegardes chiffrées, réparation, diagnostic, essais intégrés |
| `src\Core\Engines.cs` | Moteurs officiels : lancement vérifié, mises à jour |
| `src\Core\Brain.cs` | VadMull AI |
| `src\UI` | Interface WPF, sans droits administrateur |
| `src\Setup` | Installateur et désinstallateur |

L'interface ne décide de rien : elle demande au moteur, qui vérifie le mot de passe et le code.

## Les quatre niveaux

- **Confirmée** : empreinte connue, signature ClamAV ou avis du moteur Windows. Quarantaine.
- **Probable** : plusieurs indices forts. Programme mis en pause, tu décides.
- **Suspect** : signalé, rien n'est bloqué.
- **Inconnu** : rien. Être inconnu ne veut jamais dire dangereux.

VadMull ne lit pas la mémoire des jeux et ne les met pas en pause, pour ne pas gêner les anti-triche.

## Licence

MIT, voir [LICENSE](LICENSE). Développé par [mixaoc](https://github.com/mixaoc).
