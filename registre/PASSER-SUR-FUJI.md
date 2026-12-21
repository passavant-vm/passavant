# Passer la sauvegarde sur chaîne sur Avalanche Fuji (réseau de TEST)

Fuji est un réseau d'**essai** : ses AVAX sont gratuits et **sans valeur**. Rien ici ne touche de vrais AVAX.

> ⚠ **Ne donnez jamais votre phrase secrète** (les 12 ou 24 mots de MetaMask) : ni à une page, ni à un jeu, ni à
> personne, ni à moi. MetaMask ne la demande jamais pour signer. Une page qui la demande est une arnaque.

## 0. Relancer le service (une fois)

Le service déjà lancé sur 8094 date d'avant ce branchement : il ne connaît pas la page de dépôt.

```
kill <numéro du service 8094>        # ps aux | grep registre/service.ts
node registre/service.ts    # 127.0.0.1:8094
```

(Sans le couper : `node registre/service.ts 8096`, puis utiliser `http://127.0.0.1:8096/deployer` à l'étape 2 ;
il écrit dans le même `reseaux.json`. Les jeux verront Fuji quand le 8094 aura été relancé.)

## 1. Avoir des AVAX de test

1. Dans MetaMask, copier l'adresse du compte (en haut, « 0x… »). Un compte séparé, juste pour les essais, c'est mieux.
2. Ouvrir le robinet (faucet) d'Avalanche : `https://core.app/tools/testnet-faucet/?subnet=c&token=c`
   (choisir « Fuji (C-Chain) », coller l'adresse, demander). Il en faut environ **0,15 AVAX de test** (le dépôt coûte ≈ 0,1).
   Le robinet peut demander une connexion ou un code ; ce sont toujours des jetons de test.

## 2. Déposer le registre (deux clics MetaMask)

Ouvrir `http://127.0.0.1:8094/deployer` dans le navigateur où MetaMask est installé, puis :

1. **Connecter MetaMask** → MetaMask demande d'autoriser le site : « Se connecter ».
2. **Passer sur ce réseau** (si proposé) → MetaMask propose d'ajouter/choisir « Avalanche Fuji C-Chain »
   (chainId 43113) : « Approuver » puis « Changer de réseau ».
3. **Estimer** → la page affiche le coût (≈ 0,1 AVAX de test) et dit si le solde suffit.
4. **Déposer l'interpréteur** → MetaMask s'ouvre : vérifier qu'il est écrit **Avalanche Fuji**, puis « Confirmer ».
   Attendre « ✓ Interpréteur déposé » (quelques secondes).
5. **Déposer le registre** → MetaMask : vérifier Fuji, « Confirmer ». Attendre « ✓ Terminé ».

L'adresse est alors notée dans `registre/reseaux.json`.

## 3. Vérifier dans l'explorateur

Cliquer « voir dans l'explorateur ↗ » : la page `testnet.snowtrace.io` montre le contrat et les deux transactions
(statut « Success »).

## 4. Sauvegarder depuis un jeu

1. Ouvrir la trilogie (`http://127.0.0.1:8092/`), un jeu, puis le panneau « ⛓ Sur une chaîne »
   (Seed : Échap → Charger ; Hunger : pause → Sauvegardes ; Prism : Échap → Sauvegardes → « ⛓ Chaîne »).
2. **Réseau** : choisir « Test : Avalanche Fuji » (le mode local reste celui par défaut).
3. **Connecter MetaMask**, puis **Enregistrer sur la chaîne** → MetaMask montre la transaction (≈ 0,01 AVAX de test) :
   « Confirmer ».
4. Le panneau affiche « ✓ Inscrit sur Avalanche Fuji (inscription n°1) » et le lien de la transaction.
5. **Vérifier** → « ✓ Identique ». Si la partie a changé depuis : « ✗ Modifiée ».

## Si quelque chose coince

| Message | Que faire |
|---|---|
| Aucun portefeuille dans ce navigateur | installer l'extension MetaMask, recharger la page |
| Le portefeuille est sur un autre réseau | cliquer « Passer sur Avalanche Fuji » |
| Pas assez d'AVAX de test | repasser au robinet (étape 1) |
| Refusé dans le portefeuille | rien n'est parti ; recommencer si c'était voulu |
| Toujours en attente | ouvrir le lien de l'explorateur ; la transaction finit en général en quelques secondes |
| Fuji n'apparaît pas dans le jeu | le service 8094 n'a pas été relancé, ou le dépôt n'est pas allé jusqu'à « ✓ Terminé » |

Le réseau principal (vrais AVAX) n'est **pas** ouvert : il reste « bientôt » dans le panneau.
