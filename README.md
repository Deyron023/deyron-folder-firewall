# Deyron Folder Firewall

Petit outil libre pour gérer des règles **par chemin d’exécutable** dans le pare-feu Windows. L’interface dresse une liste des fichiers `.exe` trouvés dans un dossier choisi, puis peut créer deux règles de blocage (entrée et sortie) par chemin. L’outil ne change pas les réglages globaux du pare-feu ni ceux de l’antivirus. Aucun compte, service externe, télémétrie ou module tiers.

## Démarrer

1. Sur Windows 10 ou 11, extrais le ZIP du code dans un dossier accessible en écriture.
2. Double-clique sur **Lancer.cmd**. Le premier lancement compile le code avec le compilateur .NET Framework de Windows. Tu peux aussi exécuter **Construire.cmd**, puis lancer **dist\Deyron-Folder-Firewall-OSS.exe** directement.
3. Choisis un dossier local et clique **Analyser / actualiser**. Lis les chemins affichés. Décoche **Inclure les sous-dossiers** si nécessaire.
4. Si tu veux appliquer les règles, utilise **Mode administrateur…**, accepte la demande Windows, puis sélectionne et analyse à nouveau le dossier avant de confirmer **Bloquer l’aperçu…**. L’ajout répété des mêmes chemins ne crée pas de doublons.

## Annuler

En mode administrateur, sélectionne ou saisis le **même chemin de dossier**, puis utilise **Retirer nos règles…**. Le dossier et ses fichiers ne doivent pas forcément encore exister. Seules les règles correspondantes attribuées à cette édition sont retirées. Les règles restent actives après fermeture de l’application et il faut les retirer explicitement. Les règles d’autres outils ou éditions restent en place.

## Limites

- Il ne s’agit pas d’un bac à sable : une règle vise un chemin d’exécutable précis. Un nouveau fichier ou un fichier déplacé vers un autre chemin nécessite une nouvelle analyse et application. Les règles ajoutées auparavant restent jusqu’au retrait ; un autre binaire au même chemin est aussi concerné.
- L’application ne contrôle pas les services ou les autres programmes auxquels l’exécutable délègue une connexion. Le blocage par règle peut aussi concerner le réseau local.
- Les chemins distants et les jonctions/liens sont écartés. Un dossier inaccessible arrête l’analyse plutôt que de présenter un résultat incomplet.
- La stratégie de l’organisation peut ignorer les règles locales, et un pare-feu désactivé n’applique pas le blocage. Le message de vérification concerne la présence des règles locales, pas la vérification effective du trafic. Voir [le fonctionnement des règles de pare-feu Windows](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules).

## Code et tests

Le code tient dans `FolderFirewall.cs`. Compilation avec les références système de Windows/.NET Framework uniquement. `Tests.cmd` compile et exécute les tests avec un magasin de règles simulé ; aucun accès administrateur nécessaire et aucune règle réelle n’est modifiée. `Tests.cmd --ui` ajoute un contrôle de démarrage de l’interface et de son aperçu. L’interopérabilité réseau réelle n’est pas validée par ces tests.

[Licence MIT](LICENSE) © Deyron.

