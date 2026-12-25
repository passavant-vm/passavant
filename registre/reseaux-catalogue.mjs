// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Catalogue des réseaux RÉELS du registre de sauvegardes (sans dépendance ; lu par le service et par les pages).
//
// Une entrée par réseau et par famille de chaînes. Seuls les réseaux `actif: true` peuvent recevoir un dépôt et des
// inscriptions ; un réseau n'apparaît dans les jeux qu'une fois le registre déposé (registre/reseaux.json).
// Aujourd'hui : Avalanche Fuji (test) seulement. Les adresses `rpc` et `explorateur` ne sont JAMAIS appelées par notre
// code : `rpc` n'est donné qu'au portefeuille du joueur (wallet_addEthereumChain), `explorateur` sert à faire des liens.
//
// Familles : « evm » est branchée (registre/evm-navigateur.mjs, portefeuille EIP-1193). Les autres sont décrites
// (portefeuille attendu) et se brancheront de la même façon : un module navigateur par famille qui expose la même
// interface (voir PORTEFEUILLES dans navigateur/chaine.mjs et SAUVEGARDE-CHAINE.md).

const evm = (o) => ({ famille: "evm", portefeuille: "MetaMask (ou tout portefeuille EIP-1193)", ...o });
const autre = (o) => ({ actif: false, ...o });

export const CATALOGUE = [
  // ── famille EVM ─────────────────────────────────────────────────────────────
  evm({
    id: "avalanche-fuji", nom: "Avalanche Fuji (test)", reseau: "testnet", actif: true,
    chainId: 43113, nomChaine: "Avalanche Fuji C-Chain",
    monnaie: { name: "Avalanche", symbol: "AVAX", decimals: 18 },
    rpc: ["https://api.avax-test.network/ext/bc/C/rpc"],
    explorateur: "https://testnet.snowtrace.io",
    robinet: "https://core.app/tools/testnet-faucet/?subnet=c&token=c",
  }),
  evm({
    id: "polygon-amoy", nom: "Polygon Amoy (test)", reseau: "testnet", actif: true,
    chainId: 80002, nomChaine: "Polygon Amoy Testnet",
    monnaie: { name: "POL", symbol: "POL", decimals: 18 },
    rpc: ["https://polygon-amoy-bor-rpc.publicnode.com", "https://rpc-amoy.polygon.technology"],
    explorateur: "https://amoy.polygonscan.com",
    robinet: "https://faucet.quicknode.com/polygon/amoy",
  }),
  evm({
    id: "bnb-testnet", nom: "BNB Smart Chain (test)", reseau: "testnet", actif: true,
    chainId: 97, nomChaine: "BNB Smart Chain Testnet",
    monnaie: { name: "tBNB", symbol: "tBNB", decimals: 18 },
    rpc: ["https://bsc-testnet-rpc.publicnode.com", "https://data-seed-prebsc-1-s1.bnbchain.org:8545"],
    explorateur: "https://testnet.bscscan.com",
    robinet: "https://tokentool.bitbond.com/faucet/bsc-testnet",
  }),
  evm({
    // pas de registre ici : l'interpréteur dépasse le plafond de 16 777 216 gaz par transaction (EIP-7825) ; un journal de
    // 51 octets à la place (famille « evmjournal », navigateur/memo-navigateur.mjs), noté dans reseaux.json
    id: "ethereum-sepolia", famille: "evmjournal", portefeuilleCourt: "MetaMask", nom: "Ethereum Sepolia (test)", reseau: "testnet", actif: true,
    chainId: 11155111, nomChaine: "Sepolia", lienTx: "https://sepolia.etherscan.io/tx/{tx}",
    monnaie: { name: "Sepolia Ether", symbol: "ETH", decimals: 18 },
    rpc: ["https://ethereum-sepolia-rpc.publicnode.com", "https://sepolia.drpc.org"],
    explorateur: "https://sepolia.etherscan.io",
    robinet: "https://sepolia-faucet.pk910.de",
  }),
  evm({
    id: "avalanche", nom: "Avalanche C-Chain (principal)", reseau: "principal", actif: false,
    chainId: 43114, nomChaine: "Avalanche C-Chain",
    monnaie: { name: "Avalanche", symbol: "AVAX", decimals: 18 },
    rpc: ["https://api.avax.network/ext/bc/C/rpc"],
    explorateur: "https://snowtrace.io",
    robinet: "",
  }),

  // ── Solana, NEAR, Cardano : pas de registre, une note signée par le joueur (navigateur/memo-navigateur.mjs) ──
  // lienTx : le lien d'une transaction dans l'explorateur ({tx}) ; deploiement (reseaux.json) : « notes » (rien à déposer)
  // ou, pour NEAR, le compte du contrat du journal (registre/deposer-near.mjs).
  {
    id: "solana-devnet", famille: "solana", nom: "Solana Devnet (test)", reseau: "testnet", actif: true,
    portefeuille: "Phantom (ou MetaMask, Solflare : wallet-standard)", portefeuilleCourt: "Phantom",
    monnaie: { name: "Solana", symbol: "SOL", decimals: 9 }, rpc: ["https://api.devnet.solana.com"], chaineStandard: "solana:devnet",
    explorateur: "https://explorer.solana.com", lienTx: "https://explorer.solana.com/tx/{tx}?cluster=devnet", robinet: "https://faucet.solana.com",
  },
  {
    id: "near-testnet", famille: "near", nom: "NEAR testnet", reseau: "testnet", actif: true,
    portefeuille: "Meteor (fenêtre wallet.meteorwallet.app)", portefeuilleCourt: "Meteor", changementManuel: true,
    monnaie: { name: "NEAR", symbol: "NEAR", decimals: 24 }, rpc: ["https://rpc.testnet.near.org"], reseauNear: "testnet",
    explorateur: "https://testnet.nearblocks.io", lienTx: "https://testnet.nearblocks.io/txns/{tx}", robinet: "https://near-faucet.io",
  },
  {
    id: "cardano-preprod", famille: "cardano", nom: "Cardano Preprod (test)", reseau: "testnet", actif: true,
    portefeuille: "Lace (ou Eternl, Yoroi : CIP-30)", portefeuilleCourt: "Lace", changementManuel: true,
    monnaie: { name: "Cardano", symbol: "ADA", decimals: 6 }, koios: "https://preprod.koios.rest/api/v1",
    explorateur: "https://preprod.cardanoscan.io", lienTx: "https://preprod.cardanoscan.io/transaction/{tx}", robinet: "https://docs.cardano.org/cardano-testnets/tools/faucet",
  },
  {
    id: "casper-testnet", famille: "casper", nom: "Casper testnet", reseau: "testnet", actif: true,
    portefeuille: "Casper Wallet (window.CasperWalletProvider)", portefeuilleCourt: "Casper Wallet",
    monnaie: { name: "Casper", symbol: "CSPR", decimals: 9 }, rpc: ["https://node.testnet.casper.network/rpc"], chaineCasper: "casper-test",
    explorateur: "https://testnet.cspr.live", lienTx: "https://testnet.cspr.live/deploy/{tx}", robinet: "https://testnet.cspr.live/tools/faucet",
  },
  {
    id: "tron-nile", famille: "tron", nom: "TRON Nile (test)", reseau: "testnet", actif: true,
    portefeuille: "TronLink (window.tronLink)", portefeuilleCourt: "TronLink", changementManuel: true,
    monnaie: { name: "TRON", symbol: "TRX", decimals: 6 }, trongrid: "https://nile.trongrid.io",
    explorateur: "https://nile.tronscan.org", lienTx: "https://nile.tronscan.org/#/transaction/{tx}", robinet: "https://nileex.io/join/getJoinPage",
  },
  {
    id: "ton-testnet", famille: "ton", nom: "TON testnet", reseau: "testnet", actif: true,
    portefeuille: "Gram Wallet, Tonkeeper ou MyTonWallet (TON Connect)", portefeuilleCourt: "Gram Wallet", changementManuel: true,
    monnaie: { name: "Toncoin", symbol: "TON", decimals: 9 }, toncenter: "https://testnet.toncenter.com",
    manifesteTon: "", // à remplir : URL publique HTTPS de votre fiche TON Connect (le relais du portefeuille refuse 127.0.0.1)
    explorateur: "https://testnet.tonviewer.com", lienTx: "https://testnet.tonviewer.com/transaction/{tx}", robinet: "https://t.me/testgiver_ton_bot",
  },
  {
    id: "bitcoin-signet", famille: "bitcoin", nom: "Bitcoin Signet (test)", reseau: "testnet", actif: true,
    portefeuille: "UniSat (window.unisat)", portefeuilleCourt: "UniSat", chaineUnisat: "BITCOIN_SIGNET",
    monnaie: { name: "Bitcoin Signet", symbol: "sBTC", decimals: 8 }, mempool: "https://mempool.space/signet",
    explorateur: "https://mempool.space/signet", lienTx: "https://mempool.space/signet/tx/{tx}", robinet: "https://signetfaucet.com",
  },
  {
    id: "stellar-testnet", famille: "stellar", nom: "Stellar testnet", reseau: "testnet", actif: true,
    portefeuille: "Varial (ex-Freighter, extension de la Stellar Development Foundation)", portefeuilleCourt: "Varial", changementManuel: true,
    monnaie: { name: "Lumens", symbol: "XLM", decimals: 7 }, horizon: "https://horizon-testnet.stellar.org",
    explorateur: "https://stellar.expert/explorer/testnet", lienTx: "https://stellar.expert/explorer/testnet/tx/{tx}", robinet: "https://lab.stellar.org/account/fund",
  },
  {
    id: "algorand-testnet", famille: "algorand", nom: "Algorand testnet", reseau: "testnet", actif: true,
    portefeuille: "Lute (lute.app : portefeuille web ou extension)", portefeuilleCourt: "Lute",
    genesisId: "testnet-v1.0", genesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=",
    monnaie: { name: "Algo", symbol: "ALGO", decimals: 6 }, algod: "https://testnet-api.algonode.cloud", indexeur: "https://testnet-idx.algonode.cloud",
    explorateur: "https://lora.algokit.io/testnet", lienTx: "https://lora.algokit.io/testnet/transaction/{tx}", robinet: "https://bank.testnet.algorand.network",
  },
  {
    id: "sui-testnet", famille: "sui", nom: "Sui testnet", reseau: "testnet", actif: true,
    portefeuille: "Slush (ex-Sui Wallet, Wallet Standard)", portefeuilleCourt: "Slush", chaineSui: "sui:testnet", changementManuel: true,
    monnaie: { name: "Sui", symbol: "SUI", decimals: 9 }, graphql: "https://graphql.testnet.sui.io/graphql",
    explorateur: "https://suiscan.xyz/testnet", lienTx: "https://suiscan.xyz/testnet/tx/{tx}", robinet: "https://faucet.sui.io/?network=testnet",
  },
  {
    id: "aptos-testnet", famille: "aptos", nom: "Aptos testnet", reseau: "testnet", actif: true,
    portefeuille: "Petra (Wallet Standard AIP-62)", portefeuilleCourt: "Petra", idChaineAptos: 2,
    monnaie: { name: "Aptos", symbol: "APT", decimals: 8 }, api: "https://api.testnet.aptoslabs.com/v1",
    explorateur: "https://explorer.aptoslabs.com/?network=testnet", lienTx: "https://explorer.aptoslabs.com/txn/{tx}?network=testnet", robinet: "https://aptos.dev/network/faucet",
  },
  {
    id: "cosmos-testnet", famille: "cosmos", nom: "Osmosis testnet (Cosmos)", reseau: "testnet", actif: true,
    portefeuille: "Keplr (window.keplr, signature DIRECT)", portefeuilleCourt: "Keplr", idChaineCosmos: "osmo-test-5", prefixe: "osmo", denom: "uosmo", prixGaz: 0.05,
    monnaie: { name: "Osmosis", symbol: "OSMO", decimals: 6 }, api: "https://lcd.osmotest5.osmosis.zone", rpc: "https://rpc.osmotest5.osmosis.zone",
    explorateur: "https://www.mintscan.io/osmosis-testnet", lienTx: "https://www.mintscan.io/osmosis-testnet/tx/{tx}", robinet: "https://faucet.testnet.osmosis.zone",
  },
  {
    id: "starknet-sepolia", famille: "starknet", nom: "Starknet Sepolia", reseau: "testnet", actif: true,
    portefeuille: "Ready (ex-Argent X) ou Braavos", portefeuilleCourt: "Ready", idChaineStarknet: "0x534e5f5345504f4c4941",
    contratNote: "0x03310d751f7aa0ccb5f9c572af8c2a0866cb670ee307519a89755686da68970a", blocDepart: 19917379, // NoteAelora (source contracts/note-starknet), classe 0x0499bdd0aff1ccd1fef65e4b53801b86ec1afe0cb22e1834d0048e57214aeef7, déployé le 2026-12-20
    monnaie: { name: "Starknet Token", symbol: "STRK", decimals: 18 }, api: "https://starknet-sepolia.drpc.org",
    explorateur: "https://sepolia.voyager.online", lienTx: "https://sepolia.voyager.online/tx/{tx}", robinet: "https://starknet-faucet.vercel.app",
  },
  {
    id: "tezos-shadownet", famille: "tezos", nom: "Tezos Shadownet", reseau: "testnet", actif: true,
    portefeuille: "Temple (extension officielle, templewallet.com)", portefeuilleCourt: "Temple", idChaineTezos: "NetXsqzbfFenSTS", reseauTemple: "shadownet",
    contratNote: "KT1TMTSSwuUSCh7ACWAuUJthXSH5ejeWNJ1v", // NoteAelora : parameter bytes ; storage unit ; code { CDR ; NIL operation ; PAIR }
    monnaie: { name: "Tez", symbol: "XTZ", decimals: 6 }, rpc: "https://rpc.shadownet.teztnets.com", tzkt: "https://api.shadownet.tzkt.io",
    explorateur: "https://shadownet.tzkt.io", lienTx: "https://shadownet.tzkt.io/{tx}", robinet: "https://faucet.shadownet.teztnets.com",
  },
  {
    id: "xrpl-testnet", famille: "xrpl", nom: "XRP Ledger testnet", reseau: "testnet", actif: true,
    portefeuille: "GemWallet (extension open source, gemwallet.app)", portefeuilleCourt: "GemWallet", reseauGem: "Testnet",
    // la note : mémo d'un paiement de 1 drop vers rrrrrrrrrrrrrrrrrrrrBZbvji (trou noir, personne n'en a la clé)
    monnaie: { name: "XRP", symbol: "XRP", decimals: 6 }, rpc: "https://testnet.xrpl-labs.com",
    // l'historique d'un compte se relit par la prise « wss » : le nœud « rpc » ci-dessus répond aux pages web mais ne garde qu'une heure
    // de registres environ ; ceux de Ripple gardent tout, sans en-tête CORS sur leur JSON-RPC (mesuré le 25/12/2026)
    ws: ["wss://s.altnet.rippletest.net:51233", "wss://clio.altnet.rippletest.net:51233"],
    explorateur: "https://testnet.xrpl.org", lienTx: "https://testnet.xrpl.org/transactions/{tx}", robinet: "https://xrpl.org/resources/dev-tools/xrp-faucets",
  },
  // ── autres familles : décrites, pas encore branchées (portefeuille du joueur indiqué) ──
  autre({ id: "icp", famille: "icp", nom: "Internet Computer", reseau: "principal", portefeuille: "Internet Identity / Plug" }),
];

export const reseauDe = (id) => CATALOGUE.find((r) => r.id === id) ?? null;
