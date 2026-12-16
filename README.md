[![Deyron Folder Firewall pour Windows 10 et 11, gestion des règles du pare-feu par programme](Apercu.png)](https://deyron023.github.io/deyron-folder-firewall/)

# Deyron Folder Firewall

**Vérifiez les programmes d’un dossier avant de bloquer leurs connexions.** Deyron Folder Firewall crée une règle entrante et une règle sortante pour chaque chemin d’exécutable. Vous pouvez retirer ces règles à tout moment. L’application laisse Defender et les réglages globaux du pare-feu Windows inchangés.

**[Télécharger Deyron Folder Firewall pour Windows](https://github.com/Deyron023/deyron-folder-firewall/releases/download/v1.0.0/Deyron-Folder-Firewall-OSS.exe)** · [Site et guide](https://deyron023.github.io/deyron-folder-firewall/) · [Notes de version et empreinte SHA-256](https://github.com/Deyron023/deyron-folder-firewall/releases/tag/v1.0.0) · [Licence MIT](LICENSE)

Windows 10 ou 11 · Version portable 1.0.0 · Sans installation, compte ni télémétrie

L’exécutable est **non signé**. Windows peut afficher un avertissement. Les droits administrateur sont nécessaires pour appliquer ou retirer les règles. **Les règles restent actives après la fermeture de l’application.**

## Analyser un dossier, confirmer le blocage et l’annuler

![Les trois étapes pour vérifier les chemins, confirmer le blocage et retirer les règles de l’application](parcours-firewall.svg)

1. **Analyser.** Sélectionnez un dossier local. Décochez **Inclure les sous-dossiers** si nécessaire, puis cliquez sur **Analyser / actualiser**. Vérifiez la liste des chemins. À ce stade, aucune règle n’a été créée. Pour un premier essai, vous pouvez vous arrêter ici.
2. **Confirmer.** Passez en **Mode administrateur** et acceptez la demande de Windows. Sélectionnez et analysez de nouveau le dossier. Relisez les chemins, puis cliquez sur **Bloquer l’aperçu** et confirmez. Répéter le même blocage ne crée aucun doublon.
3. **Annuler.** En mode administrateur, indiquez le **même chemin de dossier**, même si le dossier n’existe plus. Cliquez sur **Retirer nos règles**. Les règles créées par d’autres outils restent en place.

[![Trois exécutables détectés dans un dossier de démonstration avant toute modification du pare-feu](interface-apercu.png)](interface-apercu.png)

*Aperçu de l’analyse d’un dossier de démonstration. Cliquez sur la capture pour l’agrandir.*

## À savoir avant de bloquer

- Chaque règle vise un **chemin d’exécutable précis**. Un programme ajouté ou déplacé nécessite une nouvelle analyse et l’application des règles correspondantes. Un autre programme placé au même chemin reste soumis aux règles existantes.
- Le blocage peut concerner le réseau local. Il ne couvre pas les connexions effectuées par d’autres programmes ou services pour le compte d’un exécutable.
- L’application écarte les chemins distants, les liens et les jonctions. Si un dossier est inaccessible, elle interrompt l’analyse pour éviter d’afficher une liste incomplète.
- Le pare-feu doit être actif. Une stratégie d’entreprise peut ignorer les règles locales. L’application vérifie leur présence. Leur effet sur le trafic réel reste à vérifier. [Consulter la documentation Microsoft](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules).

## Code, compilation et tests

Pour compiler depuis les sources, extrayez le ZIP du code dans un dossier accessible en écriture. Double-cliquez sur `Lancer.cmd` ou lancez `Construire.cmd`. Le projet utilise le compilateur .NET Framework et les bibliothèques système de Windows. Le code se trouve dans [FolderFirewall.cs](FolderFirewall.cs).

`Tests.cmd` vérifie le comportement de l’application avec un magasin de règles simulé. `Tests.cmd --ui` vérifie également le démarrage de l’interface et l’aperçu. Ces tests ne modifient aucune règle réelle et ne valident pas le blocage du trafic.

[Licence MIT](LICENSE) © Deyron.
