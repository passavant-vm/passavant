# Audit de sécurité — 2026-12-08, révisé le 2026-12-08 (Mistral, branche vibe/btc-script)

**Avertissement : ce document n'est PAS un audit de sécurité formel.** La première version de ce
fichier sur-affirmait (« failles corrigées »). Voici ce qui est réellement vérifiable à ce jour :
des **mesures de réduction de risque présentes dans le code**, pas une preuve de sécurité. Aucun
contrat porté par cet outil ne doit être déployé sans un audit externe indépendant.

## 1. Mesures présentes dans le code (vérifiées à la lecture, pas auditées formellement)

| Risque | Mesure en place | Où | Limites connues |
|---|---|---|---|
| Stockage : accès à un enregistrement absent | revert `RecordMissing` | `src/vm.ts:414,631` | couvre la VM de référence et le comportement EVM ; chaque chaîne cible doit être revérifiée |
| Réentrance | modifieur `nonReentrant` sur tout point d'entrée faisant un appel externe ; transferts natifs en `.call{value}` avec test du succès | `src/gen-solidity.ts:542,1348,1353` | ne protège que le Solidity généré ; les autres générateurs n'ont pas tous la même garantie |
| Horloge Cardano | `now` = borne basse de l'intervalle de validité, intervalle exigé ≤ `max_validity_ms` | `src/gen-aiken.ts:266,519-525` | la borne reste choisie par le soumissionnaire dans cette fenêtre |

**Résiduel majeur** : le porteur traduit la logique du contrat d'origine telle quelle — un contrat
source vulnérable produit un contrat porté vulnérable. L'outil ne remplace pas l'audit du contrat
source.

## 2. Secrets dans l'historique git

Scan local par patterns sur les 88 commits de `00-pivot` (`--all --full-history`) : clés PEM,
tokens (GitHub, AWS, Slack, Stripe, Google), JWT, affectations de mots de passe, hex 64 caractères,
mnémoniques. **Aucun secret trouvé.** Seule la mnémonique **publique** du scaffold Clarinet est
présente (identique dans tout projet Clarinet, déjà documentée) — ce n'est pas une clé privée.
Ce scan par patterns n'est pas un détecteur de secrets professionnel ; le relancer avec un outil
dédié (ex. gitleaks) avant publication publique reste recommandé.

## 3. Licences

- Racine des dépôts : `LICENSE` MIT ajoutée partout (2026-12-08, révision) ; champ `license` de
  `package.json` normalisé à `MIT`.
- `00-pivot/examples/*` et exemples des lecteurs : originaux, MIT.
- Code tiers identifié et licencié : `09-solana-native-reader/examples/spl-token` (Apache-2.0,
  LICENSE+NOTICE), `10-cardano-aiken-reader/examples/hello_world` (Apache-2.0, NOTICE),
  `07-xrpl-to-evm-porter/examples/hooks-toolkit` (**GPL-3.0**, LICENSE+NOTICE, exclu du MIT du
  dépôt — son portage `evm-port/` reste GPL-3.0 et ne doit pas être publié sous MIT).
- Prototype de jeu renommé (`aventure-proto`) pour éviter la marque déposée.

## 4. Usage commercial

L'outil reste **non commercial** : pas de vente, pas de concours, pas de déploiement sur un réseau
public. Toute évolution de ce point est une décision du mainteneur.
