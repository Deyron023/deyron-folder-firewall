![Deyron Folder Firewall pour Windows 10 et 11 : règles réseau par exécutable, version portable et licence MIT](vitrine-firewall.svg)

# Deyron Folder Firewall

**Choisis un dossier, vérifie les exécutables trouvés, puis bloque leurs connexions avec le pare-feu Windows.** L’application crée une règle entrante et une règle sortante par chemin. Tu peux ensuite retirer les règles qu’elle a créées, sans modifier Defender ni les réglages globaux du pare-feu.

**[⬇ Télécharger le portable Windows](https://github.com/Deyron023/deyron-folder-firewall/releases/download/v1.0.0/Deyron-Folder-Firewall-OSS.exe)** · [Notes de version v1.0.0](https://github.com/Deyron023/deyron-folder-firewall/releases/tag/v1.0.0) · [Licence MIT](LICENSE)

Windows 10 / 11 · Sans installation · Sans compte ni télémétrie

## Découvrir l’interface

![Fenêtre de Deyron Folder Firewall avec la liste des exécutables détectés dans un dossier de démonstration, avant toute modification](interface-apercu.png)

*Dossier de démonstration, avant application des règles.*

## Analyser, confirmer, annuler

![Trois étapes : analyser les chemins, relire et confirmer, puis retirer les règles de l’outil](parcours-firewall.svg)

1. **Analyser.** Choisis un dossier local et clique sur **Analyser / actualiser**. Décoche **Inclure les sous-dossiers** si tu n’en as pas besoin.
2. **Confirmer.** Relis les chemins. Pour appliquer, passe en **Mode administrateur**, accepte la demande Windows, puis sélectionne et analyse de nouveau le dossier avant de confirmer **Bloquer l’aperçu**. Relancer le même blocage ne crée pas de doublons.
3. **Annuler.** En mode administrateur, indique le **même chemin de dossier** et clique sur **Retirer nos règles**, même si le dossier n’existe plus. Fermer l’appli ne retire pas les règles. Celles créées par d’autres outils restent en place.

## À savoir avant de bloquer

- Une règle vise un **chemin précis**, pas le dossier entier. Un exécutable ajouté ou déplacé nécessite une nouvelle analyse ; un autre binaire au même chemin reste concerné.
- Le blocage peut concerner le réseau local. Il ne couvre pas les connexions effectuées par d’autres programmes ou services pour le compte d’un exécutable.
- Les chemins distants, liens et jonctions sont écartés. Un dossier inaccessible arrête l’analyse au lieu de présenter une liste incomplète.
- Le pare-feu doit être actif. Une politique d’entreprise peut ignorer les règles locales. La vérification de l’appli confirme la présence des règles, pas leur effet sur le trafic. [Documentation Microsoft](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules).

## Code, compilation et tests

Le portable n’est pas signé. Pour compiler depuis les sources, extrais le ZIP du code dans un dossier accessible en écriture, puis double-clique sur `Lancer.cmd` ou lance `Construire.cmd`. Le projet utilise le compilateur .NET Framework et les bibliothèques système de Windows. Le code est dans `FolderFirewall.cs`.

`Tests.cmd` vérifie le comportement sur un magasin de règles simulé. `Tests.cmd --ui` vérifie aussi le démarrage et l’aperçu. Ces tests ne modifient aucune règle réelle et ne valident pas le blocage du trafic.

[Licence MIT](LICENSE) © Deyron.

