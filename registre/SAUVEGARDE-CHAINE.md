# Sauvegarde sur une chaîne — registre de sauvegardes pivot

État : **local par défaut.** Famille EVM : interpréteur et registre déposés sur des réseaux de TEST (Avalanche Fuji, BNB
testnet, Polygon Amoy : `reseaux.json`). Autres familles : une note de sauvegarde signée par le portefeuille de
l'utilisateur (`navigateur/memo-navigateur.mjs`). Ni le service ni les pages ne contactent un réseau eux-mêmes : seul
le portefeuille de l'utilisateur le fait, après sa confirmation. Aucun réseau principal.

## Ce qui part sur la chaîne

La sauvegarde complète reste chez le joueur (navigateur, ou fichier exporté). Sur la chaîne, un **point de contrôle** :

- l'**empreinte** : SHA-256 du contenu de l'emplacement écrit en JSON canonique (clés triées, sans espaces), `0x` + 64 chiffres ;
- une **méta courte** : jeu (1 Seed, 2 Hunger, 3 Prism), emplacement (1 à 5 ; le contrat accepte 1 à 16), chapitre, version du format ;
  la date est celle de la chaîne (`now`) ;
- rattachés à l'**adresse de l'appelant** : la fiche est rangée sous `fiche(appelant, jeu, emplacement)`, personne d'autre ne peut l'écrire.

Ce qui est haché, par jeu :

| Jeu | Contenu haché |
|---|---|
| Seed | la partie nommée de l'emplacement (`wop-partie:<nom>`, le texte JSON entier) |
| Hunger | les clés de partie de l'emplacement (`cles` de `woh-emplacement-N`, sans le résumé qui change de date à chaque écriture) |
| Prism | `{ cles, fez }` de `prism-sauvegarde:N` (sans la date) |

Avant d'ouvrir le panneau, chaque jeu range d'abord la partie en cours dans son emplacement : on inscrit son état actuel.

## Les pièces

| Fichier | Rôle |
|---|---|
| `registre/registre.ts` | le contrat pivot « registre de sauvegardes » : `enregistrer(jeu, emplacement, empreinte, chapitre, version)` par l'appelant ; `lire(qui, jeu, emplacement)` ; `nombre` ; `verifier` ; `ancienne(…, numero)` (les 8 dernières inscriptions de chaque emplacement, anneau borné) |
| `test/registre-sauvegardes.test.ts` | conformité : même trace que la machine de référence sur chaque interpréteur activé ; le service ; l'empreinte canonique |
| `registre/fournisseurs.ts` | l'interface `Fournisseur` (une par chaîne et par réseau), `FournisseurLocal` (seul activé), `FournisseurReseau` (prévu, refuse tout), `Portefeuille` |
| `registre/service.ts` | le service local (127.0.0.1:8094) |
| `navigateur/chaine.mjs` | le module commun des jeux : empreinte canonique, identifiant du joueur, appels au service, panneau (mode local / test / principal), `PORTEFEUILLES` (un module navigateur par famille) |
| `registre/reseaux-catalogue.mjs` | catalogue des réseaux réels, toutes familles : seul `avalanche-fuji` est `actif` |
| `registre/evm.ts` | famille EVM : artefacts (interpréteur PivotHost « paris » + registre compilés, sélecteurs, erreurs) ; tenue de `reseaux.json` |
| `registre/evm-navigateur.mjs` | famille EVM dans le navigateur : `PortefeuilleEvm` (EIP-1193 : connecter, changer de réseau, coût, enregistrer, vérifier, déposer) ; aucun `fetch` |
| `registre/deployer.html` | page de dépôt (servie en `/deployer`) : deux transactions MetaMask, puis l'adresse est notée |
| `registre/reseaux.json` | créé au premier dépôt : `{ "avalanche-fuji": { famille, chainId, registre, programme, bloc, date, deposant, txInterpreteur, txProgramme, empreinteProgramme } }` |
| `test/registre-reseau.test.ts` | sans réseau : encodage, faux MetaMask sur une EVM locale (dépôt, inscriptions, états, panneau) ; `PIVOT_ANVIL=1` rejoue tout sur un nœud anvil local |

Pourquoi pas l'Ancre (`examples/ancre`) : elle n'accepte un point de contrôle que cosigné par un comité et garde une seule
empreinte commune. Ici chaque joueur signe seul ses propres fiches.

## Lancer le service

```
node registre/service.ts            # port 8094, 127.0.0.1 seulement
node registre/service.ts 8095       # un autre port (les jeux cherchent 8094)
```

Données : `donnees/chaine/<chaine>.json` (dossier non versionné ; `REGISTRE_DONNEES=dossier` pour en changer).
Chaque fichier garde l'histoire des appels de la chaîne locale et ce que la chaîne a rendu (fiche, historique).

Chaînes ouvertes par défaut (en mémoire, quelques secondes par inscription) : Ethereum, Avalanche, Polygon, XRPL EVM,
Rootstock, BNB, Hedera, Telcoin, Tron — le même interpréteur EVM sous les règles de chaque chaîne — et la machine de
référence pivot. Les autres interpréteurs compilent leur hôte à chaque inscription (lent : de quelques dizaines de secondes
à plusieurs minutes) et ne s'ouvrent qu'avec leur variable, comme dans `src/conformance.ts` :

```
PIVOT_SOLANA=1 PIVOT_NEAR=1 PIVOT_COSMWASM=1 PIVOT_SOROBAN=1 node registre/service.ts
```

(`PIVOT_CARGO` Casper, `PIVOT_AIKEN` Cardano, `PIVOT_TON`, `PIVOT_ICP`, `PIVOT_APTOS`, `PIVOT_SUI`, `PIVOT_TEZOS`,
`PIVOT_STARKNET`.) Algorand reste fermé dans le service : son banc lance un nœud `algod`.

## API (JSON)

| Requête | Réponse |
|---|---|
| `GET /chaines` | `{ chaines: [{ id, nom, famille, reseau, disponible, raison?, lente }] }` |
| `POST /enregistrer { chaine, joueur, jeu, emplacement, empreinte, chapitre, version }` | `{ ok, numero, fiche, compte, ms }` |
| `GET /lire?chaine=&joueur=&jeu=&emplacement=` | `{ fiche \| null, historique, compte }` |
| `POST /verifier { chaine, joueur, jeu, emplacement, empreinte }` | `{ etat: "identique" \| "modifiee" \| "absente", ancienne?, fiche }` |
| `GET /chaine.mjs` | le module commun des jeux |
| `GET /reseaux` | `{ reseaux: [entrée du catalogue + deploiement \| null] }` |
| `POST /reseaux { reseau, chainId, registre, programme, bloc, deposant, txInterpreteur, txProgramme, empreinteProgramme }` | note un dépôt (réseau actif, bon `chainId`, programme actuel) dans `reseaux.json` |
| `GET /registre-evm.json` | artefacts EVM (octets à déposer, sélecteurs, numéros des points d'entrée, erreurs, événements) |
| `GET /deployer`, `/evm-navigateur.mjs`, `/reseaux-catalogue.mjs` | page de dépôt et ses modules |

Accès autorisé depuis les pages de `127.0.0.1` / `localhost` (n'importe quel port) seulement.

## Comment l'état d'une chaîne locale est tenu

Les interpréteurs du dépôt sont des machines de test qui rejouent un **scénario** (pas des nœuds qui restent allumés).
L'état d'une chaîne locale est donc l'histoire de ses appels : à chaque inscription, le service rejoue toute l'histoire
puis le nouvel appel et la lecture de la fiche, sur l'interpréteur de la chaîne ; ce que la chaîne rend (numéro,
fiche relue) est noté dans l'index, qui sert `lire` et `verifier` sans tout rejouer. Une inscription refusée par la
chaîne n'entre pas dans l'histoire. Limite connue : la durée d'une inscription croît avec l'histoire (sans gêne à
l'échelle d'un joueur ; un nœud local qui garde son état la rendrait constante).

## Comptes

Le navigateur tire un identifiant de 12 caractères (`trilogie:chaine:joueur`, commun aux trois jeux) ; le service en fait
le compte de test `j<identifiant>`. Ce n'est pas une clé. Sur la famille EVM, l'adresse affichée est celle que le banc
d'essai dérive du nom (clé d'essai publique, `sha256("pivot-scenario:" + nom)`) — jamais un vrai portefeuille. Aucun
fichier de clé du système (`~/.config/solana`, `~/.sui`, `~/.aptos`, `~/.tezos-client`…) n'est lu.

## Dans les jeux

- **Seed** (Échap → Charger, et Échap → Options) : « ⛓ Sur une chaîne ».
- **Hunger** (pause → page Sauvegardes) : « ⛓ Sur une chaîne… ».
- **Prism** (Échap → Sauvegardes) : action « ⛓ Chaîne » (←→), pour l'emplacement choisi (↑↓).

Le panneau : choisir la chaîne (choix commun aux trois jeux), l'emplacement, « Enregistrer sur la chaîne », « Vérifier »
(✓ identique / ✗ modifiée, ou « correspond à une inscription plus ancienne n°k »). Au chargement d'un emplacement qui
a un point de contrôle, l'état est affiché (bannière Seed, bulle Hunger, note en haut de l'écran Prism).
Service non lancé : un message clair, le jeu continue. Crochet gratuit / payant : `estDebloque("sauvegarde-chaine")`
(payant ; accès complet par défaut ; `?acces=gratuit` montre le cadenas).

## Réseaux réels — état : branché (EVM, Fuji), pas déposé

**Qui fait quoi.** La page (jeu ou `/deployer`) prépare les octets de l'appel ; le portefeuille du joueur (MetaMask,
`window.ethereum`, EIP-1193) les montre, les signe et les envoie ; la page relit la chaîne par le même portefeuille
(`eth_call`). Le service ne voit aucune clé et ne contacte aucun réseau : il sert le catalogue, les artefacts et note
l'adresse du dépôt. Les adresses RPC du catalogue ne sont données qu'à MetaMask (`wallet_addEthereumChain`).

**Dépôt (une fois, par l'opérateur).** `/deployer` : connecter MetaMask, passer sur Fuji (ajouté s'il manque : chainId 43113,
« Avalanche Fuji C-Chain », AVAX 18 décimales), coût estimé, puis deux transactions : ① l'interpréteur PivotHost
(17 430 octets déployés, sous le plafond EIP-170 de 24 576 ; ≈ 3,87 M de gaz), ② le registre dedans (`deploy`, ≈ 0,32 M
de gaz). Comme `scripts/testnet.ts` / `deployAnchor` (src/evm-anchor.ts), mais signé par MetaMask au lieu d'une clé
d'environnement. À 25 gwei : ≈ 0,1 AVAX de test en tout. Après confirmation, l'adresse est notée dans `reseaux.json`
(`POST /reseaux`) et le lien de l'explorateur (testnet.snowtrace.io) est affiché.

**Inscription (chaque joueur).** Panneau : `Réseau` = Local (défaut) / Test : Avalanche Fuji (proposé seulement si
`reseaux.json` a un dépôt à jour) / Principal (désactivé, « bientôt »). En mode Test : « Connecter MetaMask », bascule de
réseau proposée, simulation (`eth_call` : un refus du registre est nommé, BadSlot…), coût estimé et solde (« pas assez
d'AVAX » → adresse du robinet en texte), envoi, « en attente » avec le lien de la transaction, puis « ✓ Inscrit (n°k) ».
La fiche est rangée sous l'adresse MetaMask du joueur. Une inscription ≈ 0,3 à 0,42 M de gaz (≈ 0,01 AVAX à 25 gwei).
« Vérifier » lit `nombre`, `verifier`, puis `ancienne` (les 8 dernières). Au chargement d'une partie, la vérification
ne fait rien s'ouvrir (`eth_accounts` seulement).

**Service 8094 déjà lancé avant ce branchement** : il sert le nouveau `chaine.mjs` (lu à chaque demande) mais ne
connaît ni `/reseaux` ni `/deployer` → les jeux restent en local. Pour la suite, le relancer :
`kill <pid du service 8094>` puis `node registre/service.ts` (ou lancer à côté `node registre/service.ts 8096`
et ouvrir `http://127.0.0.1:8096/deployer` pour déposer ; les jeux, eux, lisent le 8094).

**Changer le registre** (`registre.ts`) après un dépôt : son empreinte change, le dépôt noté devient « périmé » et
n'est plus proposé ; redéposer (l'ancien reste dans `_anciens`).

**Principal** (Avalanche C-Chain 43114) : décrit dans le catalogue, `actif: false`. Pas activé dans cette version.
La monétisation par appel des interpréteurs reste à zéro (commission 0 au dépôt).

### Brancher les autres familles (même forme)

Une famille = 1) un module navigateur `registre/<famille>-navigateur.mjs` qui exporte
`creerPortefeuille({ reseau, artefacts, … })` avec l'interface de `PortefeuilleEvm` (present, connecter,
adresseSiConnecte, surLeBonReseau, changerReseau, enregistrer(point, surEtat), verifier(qui, point), lien ; erreurs
`ErreurPortefeuille.code`) ; 2) ses artefacts servis par le service ; 3) une ligne dans `PORTEFEUILLES` (chaine.mjs) ;
4) `actif: true` dans le catalogue ; 5) le dépôt (une page ou un script signé par le portefeuille) qui note l'adresse ;
6) un faux portefeuille sur l'interpréteur local de la famille pour les essais. Le panneau, `reseaux.json` et le
mode Test n'ont pas à changer. Le catalogue porte déjà : Solana devnet, Casper testnet, NEAR testnet, Stellar testnet,
Sui testnet, Aptos testnet, TON testnet, Tezos Ghostnet, Starknet Sepolia, Cardano preprod, CosmWasm, Algorand testnet,
ICP (tous `actif: false`).
