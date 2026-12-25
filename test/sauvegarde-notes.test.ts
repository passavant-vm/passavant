// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// La sauvegarde sur chaîne par une note signée (Solana, NEAR, Cardano) : la note, son état, le message Solana, le contrat
// NEAR du journal, le relais Koios, puis chaque portefeuille avec un faux portefeuille et un faux réseau.
//   node --test test/sauvegarde-notes.test.ts      (aucun réseau : tout est simulé)
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as M from "../navigateur/memo-navigateur.mjs";
import { b58enc, b58dec, MEMO } from "../navigateur/solana-note.mjs";
import { relaisKoios } from "../navigateur/cardano-note.mjs";
import { wasmJournal } from "../registre/near-journal.mjs";
import { CATALOGUE } from "../registre/reseaux-catalogue.mjs";
import * as C from "../navigateur/casper-deploy.mjs";
import * as T from "../navigateur/ton-note.mjs";
import * as S from "../navigateur/stellar-note.mjs";
import * as A from "../navigateur/algorand-note.mjs";
import * as U from "../navigateur/sui-note.mjs";
import * as P from "../navigateur/aptos-note.mjs";
import * as CO from "../navigateur/cosmos-note.mjs";
import * as SN from "../navigateur/starknet-note.mjs";
import * as TZ from "../navigateur/tezos-note.mjs";
import * as XR from "../navigateur/xrpl-note.mjs";
import crypto from "node:crypto";
import { reseauxUtilisables, nomPortefeuille, PORTEFEUILLES } from "../navigateur/chaine.mjs";
// la bibliothèque Cardano assemblée (navigateur/assemblage/cardano) n'est pas versionnée : sans elle, le bloc Cardano est sauté
const K: any = fs.existsSync(new URL("../navigateur/cardano-csl.mjs", import.meta.url)) ? await import(new URL("../navigateur/cardano-csl.mjs", import.meta.url).href) : null;

describe("TON : adresses et commentaire (vérifiés à part chez toncenter)", () => {
  it("adresse brute ↔ lisible (test, non-rebondissante) ; commentaire en cellules de 127 octets au plus", () => {
    const brute = "0:" + "83df".repeat(16);
    assert.equal(T.adresseLisible(brute), "0QCD34Pfg9-D34Pfg9-D34Pfg9-D34Pfg9-D34Pfg9-D38LO"); // toncenter detectAddress : non_bounceable testnet
    assert.equal(T.adresseBrute(T.adresseLisible(brute)), brute);
    assert.equal(T.adresseBrute("0QCD34Pfg9-D34Pfg9-D34Pfg9-D34Pfg9-D34Pfg9-D38LP"), null); // CRC faux
    assert.equal(T.crc16(Buffer.from("123456789")), 0x31c3);
    const memo = "aelora:sauve:1:hunger:2:11:" + "a".repeat(64) + ":" + "b".repeat(64);
    const c: any = T.celluleCommentaire(memo);
    assert.deepEqual([c.octets.length, c.refs[0].octets.length, c.refs[0].refs.length], [127, 4 + memo.length - 127, 0]);
    assert.equal(T.lireCommentaire(T.boc(c)), memo); // toncenter /api/v3/decode : text_comment, même texte
    assert.equal(T.hashHex(Buffer.from("ab".repeat(32), "hex").toString("base64")), "ab".repeat(32));
  });
});

describe("TON : enregistrer puis vérifier (faux Gram Wallet, faux toncenter)", () => {
  it("un envoi à soi-même avec la note en commentaire ; les messages sortants du compte la retrouvent ; testnet seulement", async () => {
    const compte = "0:" + "07".repeat(32), envois: any[] = [], transactions: any[] = [];
    let reseauTon = "-3", connecte = false;
    const tc: any = {
      deviceInfo: { appName: "Gram Wallet" },
      restoreConnection: async () => (connecte ? { event: "connect", payload: { items: [{ name: "ton_addr", address: compte, network: reseauTon }] } } : { event: "connect_error", payload: { code: 0, message: "non connecté" } }),
      connect: async (v: number, req: any) => { assert.equal(v, 2); assert.match(req.manifestUrl, /tonconnect-manifest\.json$/); connecte = true; return tc.restoreConnection(); },
      send: async ({ method, params }: any) => {
        assert.equal(method, "sendTransaction");
        const p = JSON.parse(params[0]); envois.push(p);
        const commentaire = T.lireCommentaire(p.messages[0].payload);
        transactions.unshift({ hash: Buffer.from((transactions.length + 1).toString(16).padStart(64, "0"), "hex").toString("base64"), lt: String(transactions.length + 10), description: { aborted: false },
          out_msgs: [{ source: compte.toUpperCase(), message_content: { decoded: { type: "text_comment", comment: commentaire } } }] });
        return { result: "te6cc", id: "1" };
      },
    };
    (globalThis as any).gramwallet = { tonconnect: tc };
    globalThis.fetch = (async (u: string) => {
      const url = String(u);
      assert.ok(url.startsWith("https://testnet.toncenter.com/api/v3/"), url);
      if (url.includes("/transactions?account=" + encodeURIComponent(compte))) return Response.json({ transactions });
      if (url.includes("/account?address=")) return Response.json({ balance: "2000000000" });
      return new Response("", { status: 404 });
    }) as typeof fetch;
    const w = M.creerPortefeuille({ reseau: reseau("ton-testnet") }) as any;
    w.rythme = { api: 0, attente: 0 };
    assert.equal(await w.adresseSiConnecte(), null);
    const r = await w.enregistrer(point({ signature: SIG }));
    assert.equal(r.numero, 1); assert.equal(r.compte, compte); assert.match(r.lien, /testnet\.tonviewer\.com\/transaction\/0+1$/);
    const m = envois[0].messages[0];
    assert.deepEqual([envois[0].network, envois[0].from, m.address, m.amount], ["-3", compte, T.adresseLisible(compte), "10000000"]);
    assert.equal(T.lireCommentaire(m.payload), M.memoSauvegarde(point({ signature: SIG })));
    assert.deepEqual(await w.verifier(compte, point()), { etat: "identique", nombre: 1, signature: SIG });
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(compte, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
    reseauTon = "-239"; // le portefeuille sur le réseau principal
    await assert.rejects(w.enregistrer(point()), (e: any) => e.code === "mauvaisReseau");
    reseauTon = "-3"; tc.send = async () => ({ error: { code: 300, message: "User declined" }, id: "1" });
    await assert.rejects(w.enregistrer(point()), (e: any) => e.code === "refuse");
    delete (globalThis as any).gramwallet;
    await assert.rejects(w.enregistrer(point()), (e: any) => e.code === "sansPortefeuille");
  });
});

const E = "0x" + "ab".repeat(32), E2 = "0x" + "cd".repeat(32), SIG = "0x" + "45737361692041656c6f7261".padEnd(64, "0");
const point = (o = {}) => ({ jeu: "hunger", emplacement: 2, chapitre: 10, empreinte: E, ...o });
const reseau = (id: string, extra = {}) => ({ ...(CATALOGUE as any[]).find((r) => r.id === id), ...extra });
const vraiFetch = globalThis.fetch;
after(() => { globalThis.fetch = vraiFetch; delete (globalThis as any).phantom; delete (globalThis as any).cardano; delete (globalThis as any).CasperWalletProvider; delete (globalThis as any).tronLink; delete (globalThis as any).gramwallet; delete (globalThis as any).unisat; });

describe("la note", () => {
  it("s'écrit et se relit, avec ou sans signature, même entourée d'autre texte", () => {
    const m = M.memoSauvegarde(point());
    assert.equal(m, "aelora:sauve:1:hunger:2:10:" + "ab".repeat(32));
    assert.deepEqual(M.lireMemo("[96] " + m), point());
    assert.deepEqual(M.lireMemo(M.memoSauvegarde(point({ signature: SIG }))), point({ signature: SIG }));
    assert.equal(M.memoSauvegarde(point({ signature: "0x" + "0".repeat(64) })), m); // signature vide : rien
    assert.equal(M.lireMemo("aelora:hunger:Ab12cd34"), null); // une note d'achat n'est pas une sauvegarde
    assert.throws(() => M.memoSauvegarde(point({ jeu: "autre" })));
    assert.throws(() => M.memoSauvegarde(point({ empreinte: "0x12" })));
  });
  it("l'état comme le registre EVM : absente, identique, ancienne, modifiée ; les autres emplacements ne comptent pas", () => {
    const n = (e: string, emp = 2) => ({ ...point({ empreinte: e, emplacement: emp }) });
    assert.deepEqual(M.etatDepuis([], point()), { etat: "absente", nombre: 0 });
    assert.deepEqual(M.etatDepuis([n(E2), n(E, 3), n(E)], point()), { etat: "identique", nombre: 2 });
    assert.deepEqual(M.etatDepuis([n(E), n(E2)], point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
    assert.deepEqual(M.etatDepuis([n(E2)], point({ empreinte: "0x" + "ef".repeat(32) })), { etat: "modifiee", nombre: 1 });
    assert.deepEqual(M.etatDepuis([{ ...n(E), signature: SIG }], point()), { etat: "identique", nombre: 1, signature: SIG });
  });
});

describe("Solana : le message Memo", () => {
  it("un seul signataire (le joueur), le programme Memo, une instruction qui porte la note", () => {
    const payeur = b58enc(new Uint8Array(32).fill(7)), blockhash = b58enc(new Uint8Array(32).fill(9));
    const m = M.messageMemo({ payeur, memo: "aelora:sauve:essai", blockhash });
    assert.deepEqual([...m.slice(0, 4)], [1, 0, 1, 2]); // 1 signature, 0 signataire en lecture, 1 compte en lecture (Memo), 2 comptes
    assert.equal(b58enc(m.slice(4, 36)), payeur);
    assert.equal(b58enc(m.slice(36, 68)), MEMO);
    assert.equal(b58enc(m.slice(68, 100)), blockhash);
    assert.deepEqual([...m.slice(100, 105)], [1, 1, 1, 0, 18]); // 1 instruction : programme n°1, comptes [0], 18 octets
    assert.equal(new TextDecoder().decode(m.slice(105)), "aelora:sauve:essai");
    assert.throws(() => M.messageMemo({ payeur: "pas-une-adresse", memo: "x", blockhash }));
  });
});

describe("NEAR : le contrat du journal", () => {
  it("un module WebAssembly valide qui recopie ses arguments dans le journal", async () => {
    const w = wasmJournal();
    assert.ok(WebAssembly.validate(w));
    const entree = new TextEncoder().encode(M.memoSauvegarde(point())), journal: string[] = [];
    let mem: WebAssembly.Memory;
    const { instance } = await WebAssembly.instantiate(w, { env: {
      input: () => {}, register_len: () => BigInt(entree.length),
      read_register: (_r: bigint, p: bigint) => new Uint8Array(mem.buffer).set(entree, Number(p)),
      log_utf8: (n: bigint, p: bigint) => journal.push(new TextDecoder().decode(new Uint8Array(mem.buffer, Number(p), Number(n)))) } });
    mem = instance.exports.memory as WebAssembly.Memory;
    (instance.exports.inscrire as () => void)();
    assert.deepEqual(journal, [M.memoSauvegarde(point())]);
  });
});

describe("relais Koios (service de chaîne)", () => {
  it("lectures publiques seulement, arguments vérifiés ; tx_info demande entrées et métadonnées", async () => {
    const vus: string[] = [];
    const f = (async (u: string, i: any = {}) => { vus.push(u.replace("https://k", "") + " " + (i.body ?? "")); return new Response("[1]", { status: 200 }); }) as typeof fetch;
    const q = (s = "") => new URLSearchParams(s);
    assert.equal((await relaisKoios("https://k", "GET", "/tip", q(), null, f)).statut, 200);
    assert.equal((await relaisKoios("https://k", "GET", "/epoch_params", q("_epoch_no=x"), null, f)).statut, 404);
    assert.equal((await relaisKoios("https://k", "POST", "/tx_info", q(), { _tx_hashes: ["AB".repeat(32), "nope"] }, f)).statut, 200);
    assert.equal((await relaisKoios("https://k", "POST", "/tx_info", q(), { _tx_hashes: ["nope"] }, f)).statut, 400);
    assert.equal((await relaisKoios("https://k", "POST", "/address_txs", q(), { _addresses: ["addr1qvraiereseau"] }, f)).statut, 400); // pas une adresse de test
    const adr = "addr_test1qqzxs7svc5tafukdqzhqunag4ce5fjwlnylcpwkw7qdz9smx9sfp2rjvyl7xeayzav0f72avdnkttk4yrlmj9p6aj8zq2d6z3y";
    assert.equal((await relaisKoios("https://k", "POST", "/address_txs", q(), { _addresses: [adr] }, f)).statut, 200);
    assert.equal((await relaisKoios("https://k", "POST", "/account_info", q(), {}, f)).statut, 404);
    assert.deepEqual(vus, ["/tip ", `/tx_info {"_tx_hashes":["${"ab".repeat(32)}"],"_inputs":true,"_metadata":true}`, `/address_txs {"_addresses":["${adr}"]}`]);
  });
});

describe("catalogue et panneau", () => {
  it("Solana, NEAR, Cardano et Casper sont actifs et utilisables une fois notés dans reseaux.json", () => {
    const deps: Record<string, unknown> = JSON.parse(fs.readFileSync(new URL("../registre/reseaux.json", import.meta.url), "utf8"));
    // dépôts d'exemple (le fichier public ne garde que les réseaux sans dépôt) : NEAR, TRON et le journal Sepolia
    Object.assign(deps, { "near-testnet": { famille: "near", mode: "notes", contrat: "ab".repeat(32) }, "tron-nile": { famille: "tron", mode: "notes", journal: "TEdvoHEatmDKvTh3o9vBRB9Vdtbhn4QFhy" },
      "ethereum-sepolia": { famille: "evmjournal", mode: "journal", chainId: 11155111, journal: "0x" + "4a".repeat(20), bloc: 5 } });
    const liste = (CATALOGUE as any[]).map((r) => ({ ...r, deploiement: deps[r.id] ?? null }));
    const ids = reseauxUtilisables(liste).map((r: any) => r.id);
    for (const id of ["solana-devnet", "near-testnet", "cardano-preprod", "casper-testnet", "tron-nile", "ton-testnet", "ethereum-sepolia", "bitcoin-signet", "stellar-testnet", "algorand-testnet", "sui-testnet", "aptos-testnet", "cosmos-testnet", "starknet-sepolia", "tezos-shadownet", "xrpl-testnet"]) assert.ok(ids.includes(id), id);
    assert.equal(M.hexTron((deps["tron-nile"] as any).journal), "413333333333333333333333333333333333333333");
    assert.equal((deps["near-testnet"] as any).contrat.length, 64);
    assert.deepEqual(["evm", "solana", "near", "cardano", "casper", "tron", "ton", "evmjournal", "bitcoin", "stellar"].map((f) => !!PORTEFEUILLES[f]), [true, true, true, true, true, true, true, true, true, true]);
    assert.deepEqual(["avalanche-fuji", "solana-devnet", "near-testnet", "cardano-preprod", "casper-testnet", "tron-nile", "ton-testnet", "ethereum-sepolia", "bitcoin-signet", "stellar-testnet", "algorand-testnet", "sui-testnet", "aptos-testnet", "cosmos-testnet", "starknet-sepolia", "tezos-shadownet", "xrpl-testnet"].map((id) => nomPortefeuille(reseau(id))), ["MetaMask", "Phantom", "Meteor", "Lace", "Casper Wallet", "TronLink", "Gram Wallet", "MetaMask", "UniSat", "Varial", "Lute", "Slush", "Petra", "Keplr", "Ready", "Temple", "GemWallet"]);
    assert.equal(reseau("casper-testnet").chaineCasper, "casper-test");
    assert.equal(reseau("solana-devnet").lienTx.replace("{tx}", "S"), "https://explorer.solana.com/tx/S?cluster=devnet");
  });
});

/** un faux réseau : chaque appel JSON-RPC (ou chemin Koios) → une réponse */
function fauxReseau(repondre: (cle: string, corps: any) => unknown) {
  globalThis.fetch = (async (u: string, i: any = {}) => {
    const corps = i.body ? JSON.parse(i.body) : null;
    const cle = String(u).includes("/cardano/") ? String(u).replace(/^.*\/cardano/, "") : corps?.method;
    return new Response(JSON.stringify(corps?.jsonrpc ? { jsonrpc: "2.0", id: 1, result: repondre(cle, corps) } : repondre(cle, corps)), { status: 200 });
  }) as typeof fetch;
}

describe("Solana : enregistrer puis vérifier (faux Phantom, faux devnet)", () => {
  it("la note part dans une transaction signée par Phantom, l'historique du compte la retrouve", async () => {
    const compte = b58enc(new Uint8Array(32).fill(3)), notes: string[] = [];
    let envoye: Uint8Array | null = null;
    (globalThis as any).phantom = { solana: { isPhantom: true, publicKey: { toString: () => compte }, connect: async () => ({ publicKey: { toString: () => compte } }),
      request: async ({ params }: any) => { envoye = b58dec(params.message); const t = new TextDecoder().decode(envoye!); notes.push(t.slice(t.indexOf("aelora:sauve"))); return { signature: "5".repeat(88) }; } } };
    fauxReseau((m, c) => ({
      getBalance: { value: 1_000_000 }, getLatestBlockhash: { value: { blockhash: b58enc(new Uint8Array(32).fill(1)) } },
      getSignatureStatuses: { value: [{ confirmationStatus: "confirmed", slot: 42 }] },
      getSignaturesForAddress: [...notes].reverse().map((n) => ({ signature: "x", err: null, memo: `[${n.length}] ${n}` })),
    } as any)[m]);
    const w = M.creerPortefeuille({ reseau: reseau("solana-devnet") }) as any;
    const etats: string[] = [];
    const r = await w.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(r.numero, 1); assert.equal(r.compte, compte); assert.match(r.lien, /cluster=devnet$/);
    assert.equal(notes[0], M.memoSauvegarde(point({ signature: SIG })));
    assert.deepEqual(await w.verifier(compte, point()), { etat: "identique", nombre: 1, signature: SIG });
    assert.equal((await w.verifier(compte, point({ empreinte: E2 }))).etat, "modifiee");
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(compte, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("Phantom annoncé par le standard (wallet-standard) passe avant son ancienne interface", async () => {
    const compte = b58enc(new Uint8Array(32).fill(5)), recu: any[] = [];
    const compteStd = { address: compte };
    const std = { name: "Phantom", chains: ["solana:mainnet", "solana:devnet"], accounts: [compteStd], features: {
      "standard:connect": { connect: async () => ({ accounts: [compteStd] }) },
      "solana:signAndSendTransaction": { signAndSendTransaction: async (o: any) => { recu.push(o); return [{ signature: new Uint8Array(64).fill(2) }]; } } } };
    Object.defineProperty(globalThis.navigator, "wallets", { value: { get: () => [std] }, configurable: true });
    (globalThis as any).phantom = { solana: { isPhantom: true, connect: async () => { throw new Error("ancienne interface utilisée"); } } };
    try {
      fauxReseau((m) => ({ getBalance: { value: 1_000_000 }, getLatestBlockhash: { value: { blockhash: b58enc(new Uint8Array(32).fill(1)) } },
        getSignatureStatuses: { value: [{ confirmationStatus: "confirmed", slot: 7 }] }, getSignaturesForAddress: [] } as any)[m]);
      const r = await (M.creerPortefeuille({ reseau: reseau("solana-devnet") }) as any).enregistrer(point());
      assert.equal(r.compte, compte); assert.equal(r.hash, b58enc(new Uint8Array(64).fill(2)));
      assert.equal(recu[0].chain, "solana:devnet"); assert.equal(recu[0].account, compteStd);
      const t = new TextDecoder().decode(recu[0].transaction);
      assert.equal(t.slice(t.indexOf("aelora:sauve")), M.memoSauvegarde(point()));
    } finally { delete (globalThis.navigator as any).wallets; }
  });
  it("sans SOL pour les frais : pasAssez, avant toute signature", async () => {
    const compte = b58enc(new Uint8Array(32).fill(4));
    (globalThis as any).phantom = { solana: { isPhantom: true, connect: async () => ({ publicKey: { toString: () => compte } }), request: async () => { throw new Error("ne doit pas signer"); } } };
    fauxReseau((m) => (m === "getBalance" ? { value: 100 } : null));
    await assert.rejects((M.creerPortefeuille({ reseau: reseau("solana-devnet") }) as any).enregistrer(point()), (e: any) => e.code === "pasAssez" && e.cout === 100_000n);
  });
});

describe("NEAR : enregistrer puis vérifier (faux Meteor, faux testnet)", () => {
  it("l'appel « inscrire » porte la note ; la transaction notée ici la relit", async () => {
    const contrat = "e4".repeat(32), compte = "joueur.testnet", appels: any[] = [];
    const module = { connecter: async () => ({ accountId: compte }), compteConnecte: async () => compte, appeler: async (o: any) => { appels.push(o); return { hash: "H1" }; } };
    fauxReseau((m, c) => m === "query" ? { amount: (10n ** 24n).toString() }
      : m === "tx" ? { transaction: { signer_id: c.params.sender_account_id, receiver_id: contrat }, status: { SuccessValue: "" }, receipts_outcome: [{ outcome: { logs: [appels.at(-1).texte] } }] } : null);
    const w = M.creerPortefeuille({ reseau: reseau("near-testnet", { deploiement: { contrat } }), module }) as any;
    const r = await w.enregistrer(point(), () => {}, { precedent: { chaine: "near-testnet", adresse: compte, numero: 3, tx: "H0" } });
    assert.equal(r.numero, 4); assert.equal(r.hash, "H1"); assert.match(r.lien, /nearblocks\.io\/txns\/H1$/);
    assert.deepEqual({ ...appels[0], gas: String(appels[0].gas) }, { network: "testnet", receiverId: contrat, methodName: "inscrire", texte: M.memoSauvegarde(point()), gas: "10000000000000" });
    const noteIci = { chaine: "near-testnet", adresse: compte, numero: 4, tx: "H1" };
    assert.deepEqual(await w.verifier(compte, point(), { precedent: noteIci }), { etat: "identique", nombre: 4 });
    assert.equal((await w.verifier(compte, point({ empreinte: E2 }), { precedent: noteIci })).etat, "modifiee");
    assert.equal((await w.verifier(compte, point(), {})).etat, "absente"); // rien de noté sur cette machine
    await assert.rejects((M.creerPortefeuille({ reseau: reseau("near-testnet"), module }) as any).enregistrer(point()), (e: any) => e.code === "absent");
  });
});

describe("Cardano : enregistrer puis vérifier (faux Lace, faux Koios)", { skip: !K && "navigateur/cardano-csl.mjs absent : npm install && npm run assembler dans navigateur/assemblage/cardano" }, () => {
  before(async () => { await K.charger(new Uint8Array(fs.readFileSync(new URL("../navigateur/cardano-csl.wasm", import.meta.url)))); });
  it("un envoi à soi-même avec la note en métadonnée 674, retrouvée parmi les transactions de l'adresse", async () => {
    const cle = K.essai.cle(), adr = K.essai.adresse(cle), compte = adr.to_bech32(), txs: any[] = [];
    const api = {
      getNetworkId: async () => 0, getUtxos: async () => [K.essai.piece(adr, 20_000_000)], getChangeAddress: async () => K.essai.octetsEnHex(adr.to_bytes()),
      signTx: async (hex: string) => K.essai.temoins(hex, cle),
      submitTx: async (hex: string) => { const l = K.lireTransaction(hex); txs.push({ tx_hash: l.hash, block_height: txs.length + 1, inputs: [{ payment_addr: { bech32: compte } }], metadata: { "674": l.note }, sorties: l.sorties }); return l.hash; },
    };
    (globalThis as any).cardano = { lace: { name: "lace", enable: async () => api, isEnabled: async () => true } };
    const PARAMS = { min_fee_a: 44, min_fee_b: 155381, max_tx_size: 16384, max_val_size: 5000, key_deposit: "2000000", pool_deposit: "500000000", coins_per_utxo_size: "4310", price_mem: 0.0577, price_step: 7.21e-05 };
    fauxReseau((chemin, c) => ({
      "/tip": [{ epoch_no: 332, abs_slot: 1000 }], "/epoch_params?_epoch_no=332": [PARAMS],
      "/tx_status": [{ num_confirmations: 0 }], "/address_txs": txs.map((t) => ({ tx_hash: t.tx_hash, block_height: t.block_height })),
      "/tx_info": txs.filter((t) => c?._tx_hashes?.includes(t.tx_hash)),
    } as any)[chemin]);
    const w = M.creerPortefeuille({ reseau: reseau("cardano-preprod"), module: { ...K, charger: async () => {} } }) as any;
    const r = await w.enregistrer(point({ signature: SIG }));
    assert.equal(r.numero, 1); assert.equal(r.compte, compte); assert.match(r.lien, /cardanoscan\.io\/transaction\/[0-9a-f]{64}$/);
    assert.equal(txs[0].sorties[0].adresse, compte); // le joueur s'envoie l'ADA à lui-même : seuls les frais partent
    assert.ok(txs[0].metadata["674"].msg.every((l: string) => new TextEncoder().encode(l).length <= 64)); // CIP-20 : 64 octets par ligne
    assert.equal(txs[0].metadata["674"].msg.join(""), M.memoSauvegarde(point({ signature: SIG })));
    assert.deepEqual(await w.verifier(compte, point()), { etat: "identique", nombre: 1, signature: SIG });
    await w.enregistrer(point({ empreinte: E2 }));
    assert.deepEqual(await w.verifier(compte, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
    api.getNetworkId = async () => 1;
    await assert.rejects(w.enregistrer(point()), (e: any) => e.code === "mauvaisReseau"); // portefeuille sur le réseau principal
  });
});

describe("Casper : le deploy « note »", () => {
  it("BLAKE2b-256 : vecteurs connus", () => {
    assert.equal(C.hex(C.blake2b256(new Uint8Array(0))), "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
    assert.equal(C.hex(C.blake2b256(new TextEncoder().encode("abc"))), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
  });
  it("un deploy figé : même hachage qu'avec casper-types (vérifié à part), note en argument, programme de 42 octets qui consomme du gaz", () => {
    const { hash, deploy } = C.construireDeploy({ compte: "01" + "11".repeat(32), note: "aelora:sauve:essai", chaine: "casper-test", horodatage: 1_797_600_000_000 });
    assert.match(hash, /^[0-9a-f]{64}$/);
    assert.equal(deploy.header.ttl, "30m"); assert.equal(deploy.header.chain_name, "casper-test");
    assert.deepEqual(deploy.payment.ModuleBytes.args, [["amount", { cl_type: "U512", bytes: "0400f90295", parsed: "2500000000" }]]);
    assert.equal(deploy.session.ModuleBytes.module_bytes.length, 84);
    assert.ok(deploy.session.ModuleBytes.module_bytes.endsWith("0a070105004101" + "1a0b")); // i32.const 1 ; drop : « 0 gaz » est refusé par le réseau
    assert.deepEqual(deploy.session.ModuleBytes.args[0][1].parsed, "aelora:sauve:essai");
    assert.throws(() => C.construireDeploy({ compte: "03" + "11".repeat(32), note: "x", chaine: "casper-test" }));
    assert.throws(() => C.signerDeploy(deploy, "ab"));
    assert.equal(C.signerDeploy(deploy, "01" + "cd".repeat(64)).approvals[0].signature, "01" + "cd".repeat(64)); // déjà préfixée
  });
  it("relais : quelques méthodes, des notes vers casper-test seulement", async () => {
    const vus: any[] = [];
    const f = (async (_u: string, i: any) => { vus.push(JSON.parse(i.body)); return new Response(JSON.stringify({ result: 1 })); }) as typeof fetch;
    const { deploy } = C.construireDeploy({ compte: "01" + "11".repeat(32), note: "n", chaine: "casper-test" });
    assert.equal((await C.relaisCasper("http://n", { method: "info_get_deploy", params: { deploy_hash: "ab".repeat(32) } }, f)).statut, 200);
    assert.equal((await C.relaisCasper("http://n", { method: "account_put_deploy", params: { deploy } }, f)).statut, 200);
    assert.equal((await C.relaisCasper("http://n", { method: "account_put_deploy", params: { deploy: { ...deploy, header: { ...deploy.header, chain_name: "casper" } } } }, f)).statut, 400);
    assert.equal((await C.relaisCasper("http://n", { method: "account_put_deploy", params: { deploy: { ...deploy, session: { ModuleBytes: { module_bytes: "00", args: [] } } } } }, f)).statut, 400);
    assert.equal((await C.relaisCasper("http://n", { method: "info_get_deploy", params: { deploy_hash: "zz" } }, f)).statut, 404);
    assert.equal((await C.relaisCasper("http://n", { method: "state_get_dictionary_item", params: {} }, f)).statut, 404);
    assert.equal(vus.length, 2); assert.equal(vus[0].params.finalized_approvals, false);
  });
});

describe("Casper : enregistrer puis vérifier (faux Casper Wallet, faux testnet)", () => {
  it("le deploy signé porte la note ; celui noté ici la relit", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const compte = "01" + C.hex(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
    const deploys = new Map<string, any>(), signes: string[] = [];
    let connecte = false;
    (globalThis as any).CasperWalletProvider = () => ({
      requestConnection: async () => (connecte = true), isConnected: async () => connecte,
      getActivePublicKey: async () => { if (!connecte) throw new Error("Active account not approved to connect with the site."); return compte; },
      sign: async (json: string, cle: string) => { const d = JSON.parse(json).deploy; assert.equal(cle, compte); signes.push(d.hash);
        return { cancelled: false, signatureHex: C.hex(crypto.sign(null, Buffer.from(d.hash, "hex"), privateKey)) }; },
    });
    globalThis.fetch = (async (u: string, i: any) => {
      assert.match(String(u), /\/casper\/rpc$/);
      const { method, params } = JSON.parse(i.body);
      if (method === "query_balance") return Response.json({ result: { balance: "9000000000" } });
      if (method === "account_put_deploy") {
        const d = params.deploy, a = d.approvals[0];
        assert.ok(crypto.verify(null, Buffer.from(d.hash, "hex"), publicKey, Buffer.from(a.signature.slice(2), "hex"))); assert.equal(a.signer, compte);
        deploys.set(d.hash, d); return Response.json({ result: { deploy_hash: d.hash } });
      }
      if (method === "info_get_deploy") { const d = deploys.get(params.deploy_hash);
        return Response.json(d ? { result: { deploy: d, execution_info: { execution_result: { Version2: { error_message: null } } } } } : { error: { message: "No such deploy" } }); }
      return Response.json({ error: { message: "méthode" } });
    }) as typeof fetch;
    const w = M.creerPortefeuille({ reseau: reseau("casper-testnet") }) as any;
    assert.equal(await w.adresseSiConnecte(), null);
    const etats: string[] = [];
    const r = await w.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(r.numero, 1); assert.equal(r.compte, compte); assert.equal(r.hash, signes[0]); assert.match(r.lien, /testnet\.cspr\.live\/deploy\/[0-9a-f]{64}$/);
    assert.equal(deploys.get(r.hash).session.ModuleBytes.args[0][1].parsed, M.memoSauvegarde(point({ signature: SIG })));
    const noteIci = { chaine: "casper-testnet", adresse: compte, numero: 1, tx: r.hash };
    assert.deepEqual(await w.verifier(compte, point(), { precedent: noteIci }), { etat: "identique", nombre: 1, signature: SIG });
    assert.equal((await w.verifier(compte, point({ empreinte: E2 }), { precedent: noteIci })).etat, "modifiee");
    assert.equal((await w.verifier("01" + "22".repeat(32), point(), { precedent: noteIci })).etat, "absente"); // un autre compte
    const echec = { deploy: deploys.get(r.hash), execution_info: { execution_result: { Version2: { error_message: "Wasm consumed 0 gas" } } } };
    assert.equal(C.noteDuDeploy(echec, compte), null); assert.equal(C.erreurDuDeploy(echec), "Wasm consumed 0 gas");
    globalThis.fetch = (async () => Response.json({ result: { balance: "100" } })) as typeof fetch;
    await assert.rejects(w.enregistrer(point()), (e: any) => e.code === "pasAssez" && e.cout === 2_500_000_000n);
  });
});

describe("TRON : enregistrer puis vérifier (faux TronLink, faux TronGrid)", () => {
  it("1 sun vers l'adresse journal avec la note en mémo ; l'historique du compte la retrouve ; Nile seulement", async () => {
    const adresseTron = (octet: number) => { const c = new Uint8Array(25); c[0] = 0x41; c.fill(octet, 1, 21); return b58enc(c); };
    const compte = adresseTron(7), journal = "TEdvoHEatmDKvTh3o9vBRB9Vdtbhn4QFhy", envoyees: any[] = [];
    assert.equal(M.hexTron(compte), "41" + "07".repeat(20)); assert.equal(M.hexTron("0x12"), null);
    const hexDe = (t: string) => Buffer.from(t, "utf8").toString("hex");
    const tronWeb: any = {
      defaultAddress: { base58: false }, fullNode: { host: "https://api.nileex.io" },
      trx: {
        getBalance: async () => 50_000_000,
        sign: async (tx: any) => ({ ...tx, signature: ["ab".repeat(65)] }),
        sendRawTransaction: async (tx: any) => { envoyees.push({ txID: tx.txID, block_timestamp: envoyees.length + 1, raw_data: tx.raw_data, ret: [{ contractRet: "SUCCESS" }] }); return { result: true, txid: tx.txID }; },
      },
      transactionBuilder: {
        sendTrx: async (vers: string, montant: number, de: string) => ({ txID: "0".repeat(64), raw_data: { contract: [{ type: "TransferContract", parameter: { value: { owner_address: M.hexTron(de), to_address: M.hexTron(vers), amount: montant } } }] } }),
        addUpdateData: async (tx: any, texte: string, format: string) => { assert.equal(format, "utf8"); return { ...tx, txID: (envoyees.length + 1).toString(16).padStart(64, "0"), raw_data: { ...tx.raw_data, data: hexDe(texte) } }; },
      },
    };
    (globalThis as any).tronLink = { tronWeb, request: async ({ method }: any) => { assert.equal(method, "tron_requestAccounts"); tronWeb.defaultAddress.base58 = compte; return { code: 200 }; } };
    globalThis.fetch = (async (u: string) => {
      const url = String(u);
      assert.ok(url.startsWith("https://nile.trongrid.io/"), url);
      if (url.includes(`/v1/accounts/${compte}/transactions`)) return Response.json({ data: [...envoyees].reverse() });
      if (url.endsWith("/wallet/gettransactioninfobyid")) return Response.json({ blockNumber: 12 });
      return new Response("", { status: 404 });
    }) as typeof fetch;
    const w = M.creerPortefeuille({ reseau: reseau("tron-nile", { deploiement: { journal } }) }) as any;
    assert.equal(await w.adresseSiConnecte(), null);
    const r = await w.enregistrer(point({ signature: SIG }));
    assert.equal(r.numero, 1); assert.equal(r.compte, compte); assert.match(r.lien, /nile\.tronscan\.org\/#\/transaction\/0+1$/);
    const v = envoyees[0].raw_data.contract[0].parameter.value;
    assert.deepEqual([v.to_address, v.amount], [M.hexTron(journal), 1]);
    assert.equal(Buffer.from(envoyees[0].raw_data.data, "hex").toString("utf8"), M.memoSauvegarde(point({ signature: SIG })));
    assert.deepEqual(await w.verifier(compte, point()), { etat: "identique", nombre: 1, signature: SIG });
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(compte, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
    tronWeb.fullNode.host = "https://api.trongrid.io"; // TronLink sur le réseau principal
    await assert.rejects(w.enregistrer(point()), (e: any) => e.code === "mauvaisReseau");
    tronWeb.fullNode.host = "https://api.nileex.io"; tronWeb.trx.getBalance = async () => 100;
    await assert.rejects(w.enregistrer(point()), (e: any) => e.code === "pasAssez");
    await assert.rejects((M.creerPortefeuille({ reseau: reseau("tron-nile", { deploiement: {} }) }) as any).enregistrer(point()), (e: any) => e.code === "absent");
  });
});

describe("Sepolia : le journal EVM (faux MetaMask, faux nœud)", () => {
  const moi = "0x" + "5e".repeat(20), J = "0x" + "4a".repeat(20), H = "0x" + "77".repeat(32);
  const sepolia = () => ({ ...reseau("ethereum-sepolia"), deploiement: { journal: J, bloc: 5 } });
  const point = { jeu: "hunger", emplacement: 2, chapitre: 12, empreinte: "0x" + "ab".repeat(32), signature: "0x" + "cd".repeat(32) };
  const mot = (a: string) => "0x" + "0".repeat(24) + a.slice(2);
  function monde({ chaine = "0xaa36a7", code = M.CODE_JOURNAL_EVM, refuser = false } = {}) {
    const logs: any[] = [], envois: any[] = [], filtres: any[] = [];
    const ethereum = {
      request: async ({ method, params }: any) => {
        switch (method) {
          case "eth_requestAccounts": case "eth_accounts": return [moi];
          case "eth_chainId": return chaine;
          case "eth_estimateGas": return "0x6200";
          case "eth_gasPrice": return "0x1fc0c";
          case "eth_getBalance": return "0xde0b6b3a7640000";
          case "eth_sendTransaction": {
            if (refuser) throw Object.assign(new Error("User rejected"), { code: 4001 });
            envois.push(params[0]);
            logs.push({ address: J, topics: [M.SUJET_JOURNAL_EVM, mot(moi)], data: params[0].data, blockNumber: "0x9", logIndex: "0x0", transactionHash: H });
            return H;
          }
          case "eth_getTransactionReceipt": return { blockNumber: "0x9", status: "0x1", logs };
        }
        throw new Error("inattendu : " + method);
      },
    };
    globalThis.fetch = (async (_u: string, i: any) => {
      const { method, params } = JSON.parse(i.body);
      const result = method === "eth_getCode" ? code : method === "eth_blockNumber" ? "0x10" : method === "eth_getLogs" ? (filtres.push(params[0]), logs.filter(() => params[0].topics[1] === mot(moi))) : null;
      return Response.json({ jsonrpc: "2.0", id: 1, result });
    }) as typeof fetch;
    return { w: M.creerPortefeuille({ reseau: sepolia(), ethereum }), envois, filtres };
  }
  it("51 octets : refuse la monnaie, recopie les données dans LOG2(sujet, appelant) ; le dépôt rend ce code", () => {
    assert.equal(M.CODE_JOURNAL_EVM.length, 2 + 51 * 2);
    assert.ok(M.CODE_JOURNAL_EVM.startsWith("0x34156008575f5ffd5b365f5f37337f" + M.SUJET_JOURNAL_EVM.slice(2)));
    assert.ok(M.CODE_JOURNAL_EVM.endsWith("365fa200"));
    assert.equal(M.CREATION_JOURNAL_EVM, "0x60338060095f395ff3" + M.CODE_JOURNAL_EVM.slice(2));
  });
  it("la note part en données d'un appel au journal (sans monnaie) ; eth_getLogs la retrouve ; Sepolia seulement", async () => {
    const { w, envois, filtres } = monde();
    const etats: string[] = [];
    const r = await w.enregistrer(point, (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(envois.length, 1);
    assert.equal(envois[0].to, J);
    assert.equal(envois[0].value, "0x0");
    assert.equal(Buffer.from(envois[0].data.slice(2), "hex").toString(), M.memoSauvegarde(point));
    assert.deepEqual({ numero: r.numero, hash: r.hash, compte: r.compte }, { numero: 1, hash: H, compte: moi });
    assert.equal(r.lien, "https://sepolia.etherscan.io/tx/" + H);
    assert.equal((await w.verifier(moi, point)).etat, "identique");
    assert.equal((await w.verifier(moi, { ...point, empreinte: "0x" + "ee".repeat(32) })).etat, "modifiee");
    assert.equal(filtres.at(-1).fromBlock, "0x5");
    assert.deepEqual(filtres.at(-1).topics, [M.SUJET_JOURNAL_EVM, mot(moi)]);
  });
  it("autre réseau : mauvaisReseau ; refus : refuse ; code inattendu à l'adresse notée : absent — rien n'est signé", async () => {
    for (const [o, code] of [[{ chaine: "0x1" }, "mauvaisReseau"], [{ refuser: true }, "refuse"], [{ code: "0x00" }, "absent"]] as const) {
      const { w, envois } = monde(o as any);
      await assert.rejects(w.enregistrer(point), (e: any) => e.code === code);
      assert.equal(envois.length, 0);
    }
  });
});

describe("Bitcoin Signet : note OP_RETURN (faux UniSat, faux mempool.space)", () => {
  const moi = "tb1p" + "q".repeat(58), autre = "tb1q" + "z".repeat(38);
  const pousse = (hex: string) => "6a" + (hex.length / 2 <= 75 ? "" : "4c") + (hex.length / 2).toString(16).padStart(2, "0") + hex;
  it("44 octets sans signature, 76 avec ; relue telle quelle, comme la note texte ; le reste est ignoré", () => {
    const sans = M.noteBitcoin(point()), avec = M.noteBitcoin(point({ signature: SIG }));
    assert.equal(sans.length, 88); assert.equal(avec.length, 152);
    assert.equal(sans, "61656c6f7261" + "01" + "02" + "0002" + "000a" + E.slice(2));
    assert.deepEqual(M.lireNoteBitcoin(pousse(sans)), point());
    assert.deepEqual(M.lireNoteBitcoin(pousse(avec)), point({ signature: SIG }));
    assert.equal(M.noteBitcoin(point({ signature: "0x" + "0".repeat(64) })), sans);
    const texte = Buffer.from(M.memoSauvegarde(point())).toString("hex");
    assert.deepEqual(M.lireNoteBitcoin("6a4d" + Buffer.from([texte.length / 2, 0]).toString("hex") + texte), point());
    assert.deepEqual(M.donneesOpReturn("6a0201020103"), Uint8Array.from([1, 2, 3]));
    for (const s of ["76a914", "6a", pousse("61656c6f7261" + "02" + sans.slice(14)), pousse("61656c6f7261" + "01" + "09" + sans.slice(16)), "6a05aabb"]) assert.equal(M.lireNoteBitcoin(s), null, s);
    assert.throws(() => M.noteBitcoin({ ...point(), jeu: "autre" }));
  });
  function monde({ chaine = "BITCOIN_SIGNET", refuser = false, solde = 100_000, sansNote = false, nonConfirme = false } = {}) {
    const txs: any[] = [], envois: any[] = [], appels: string[] = [];
    let connecte = false;
    const unisat = {
      requestAccounts: async () => { connecte = true; return [moi]; },
      getAccounts: async () => (connecte ? [moi] : []),
      getChain: async () => ({ enum: chaine, name: "Bitcoin", network: "testnet" }),
      switchChain: async (c: string) => { chaine = c; return { enum: c }; },
      sendBitcoin: async (a: string, sats: number, o: any) => {
        if (refuser) throw Object.assign(new Error("User rejected the request."), { code: 4001 });
        if (nonConfirme) throw new Error("Insufficient balance.");
        envois.push({ a, sats, ...o });
        const txid = (txs.length + 1).toString(16).padStart(64, "0");
        txs.unshift({ txid, status: { confirmed: false }, vin: [{ prevout: { scriptpubkey_address: moi } }],
          vout: [{ scriptpubkey_type: "v1_p2tr", scriptpubkey_address: moi }, { scriptpubkey_type: "op_return", scriptpubkey: sansNote ? "6a00" : pousse(o.memo) }] });
        return txid;
      },
    };
    globalThis.fetch = (async (u: string) => {
      const url = String(u); appels.push(url);
      assert.ok(url.startsWith("https://mempool.space/signet/api/"), url);
      const chemin = url.slice("https://mempool.space/signet/api".length);
      if (chemin === "/v1/fees/recommended") return Response.json({ fastestFee: 3, halfHourFee: 2, hourFee: 1 });
      if (chemin === `/address/${moi}`) return Response.json({ chain_stats: { funded_txo_sum: solde, spent_txo_sum: 0 }, mempool_stats: { funded_txo_sum: 0, spent_txo_sum: 0 } });
      if (chemin === `/address/${moi}/txs`) return Response.json(txs);
      const t = txs.find((x) => chemin === "/tx/" + x.txid);
      return t ? Response.json(t) : new Response("Transaction not found", { status: 404 });
    }) as typeof fetch;
    const w: any = M.creerPortefeuille({ reseau: reseau("bitcoin-signet"), unisat } as any);
    w.pas = 0;
    return { w, envois, txs, appels, unisat };
  }
  it("546 sats à soi-même, la note en OP_RETURN ; mempool.space la retrouve ; Signet seulement", async () => {
    const { w, envois, txs } = monde();
    assert.equal(await w.adresseSiConnecte(), null);
    const etats: string[] = [];
    const r = await w.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.deepEqual(envois, [{ a: moi, sats: 546, feeRate: 2, memo: M.noteBitcoin(point({ signature: SIG })) }]);
    assert.deepEqual({ numero: r.numero, compte: r.compte }, { numero: 1, compte: moi });
    assert.equal(r.lien, "https://mempool.space/signet/tx/" + "0".repeat(63) + "1");
    assert.deepEqual(await w.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    // une note posée par quelqu'un d'autre sur cette adresse ne compte pas
    txs.unshift({ txid: "f".repeat(64), status: { confirmed: true, block_height: 9 }, vin: [{ prevout: { scriptpubkey_address: autre } }], vout: [{ scriptpubkey_type: "op_return", scriptpubkey: pousse(M.noteBitcoin(point({ empreinte: E2 }))) }] });
    assert.equal((await w.verifier(moi, point())).etat, "identique");
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("autre réseau : mauvaisReseau, puis le bouton change ; refus, solde trop bas, note absente : rien n'est inscrit", async () => {
    const a = monde({ chaine: "BITCOIN_MAINNET" });
    await assert.rejects(a.w.enregistrer(point()), (e: any) => e.code === "mauvaisReseau");
    assert.equal(a.envois.length, 0);
    await a.w.changerReseau();
    assert.equal(await a.w.surLeBonReseau(), true);
    for (const [o, code] of [[{ refuser: true }, "refuse"], [{ solde: 600 }, "pasAssez"], [{ nonConfirme: true }, "pasAssez"], [{ sansNote: true }, "chaine"]] as const) {
      const m = monde(o as any);
      await assert.rejects(m.w.enregistrer(point()), (e: any) => e.code === code, code);
      if (code !== "chaine") assert.equal(m.envois.length, 0, code);
    }
    const sans: any = M.creerPortefeuille({ reseau: reseau("bitcoin-signet") });
    delete (globalThis as any).unisat;
    assert.equal(sans.present(), false);
    await assert.rejects(sans.enregistrer(point()), (e: any) => e.code === "sansPortefeuille");
  });
});

describe("Stellar testnet : manage_data écrite puis effacée (faux Freighter, faux Horizon)", () => {
  const moi = S.compteDeCle(new Uint8Array(32).fill(7)), autre = S.compteDeCle(new Uint8Array(32).fill(9));
  /** relit une enveloppe produite par enveloppeNote (XDR) */
  function lireEnveloppe(x: string) {
    const o = Buffer.from(x, "base64"); let i = 0;
    const u = () => { const v = o.readUInt32BE(i); i += 4; return v; }, q = () => { const v = o.readBigUInt64BE(i); i += 8; return v; };
    const opaque = () => { const n = u(); const v = o.subarray(i, i + n); i += n + ((4 - (n % 4)) % 4); return v; };
    const r: any = { type: u() }; assert.equal(u(), 0); r.cle = o.subarray(i, i + 32); i += 32;
    r.frais = u(); r.seq = q(); r.cond = u(); r.min = q(); r.max = q(); r.memo = u();
    r.ops = []; for (let n = u(); n > 0; n--) { assert.equal(u(), 0); const t = u(); const nom = opaque().toString(); r.ops.push({ t, nom, valeur: u() ? opaque() : null }); }
    r.ext = u(); r.sigs = u(); r.reste = o.length - i;
    return r;
  }
  it("adresses G… (CRC16-XMODEM) ; enveloppe : 2 opérations manage_data, écrite puis effacée, sans mémo ni signature", () => {
    assert.equal(moi.length, 56); assert.match(moi, /^G/);
    assert.deepEqual(S.cleDeCompte(moi), new Uint8Array(32).fill(7));
    assert.equal(S.cleDeCompte(moi.slice(0, 55) + (moi[55] === "A" ? "B" : "A")), null);
    assert.equal(S.cleDeCompte("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7")?.length, 32); // exemple de la doc Stellar
    const { nom, valeur } = M.donneeStellar(point({ signature: SIG }));
    assert.equal(nom, "aelora:sauve:1:hunger:2:10"); assert.equal(valeur.length, 64);
    assert.equal(M.donneeStellar(point()).valeur.length, 32);
    const e = lireEnveloppe(S.enveloppeNote({ compte: moi, sequence: 101n, frais: 2000, echeance: 1_800_000_000, nom, valeur }));
    assert.deepEqual([e.type, e.frais, e.seq, e.cond, e.min, e.max, e.memo, e.ext, e.sigs, e.reste], [2, 2000, 101n, 1, 0n, 1_800_000_000n, 0, 0, 0, 0]);
    assert.deepEqual(e.cle, Buffer.alloc(32, 7));
    assert.deepEqual(e.ops.map((x: any) => [x.t, x.nom, x.valeur && x.valeur.toString("hex")]), [[10, nom, Buffer.from(valeur).toString("hex")], [10, nom, null]]);
    assert.deepEqual(M.lireDonneeStellar(nom, Buffer.from(valeur).toString("base64")), point({ signature: SIG }));
    assert.deepEqual(M.lireDonneeStellar("aelora:sauve:1:hunger:2:10", Buffer.from(E.slice(2), "hex").toString("base64")), point());
    for (const [n, v] of [["autre", "AA=="], ["aelora:sauve:1:hunger:2:10", null], ["aelora:sauve:1:hunger:2:10", "AAAA"]]) assert.equal(M.lireDonneeStellar(n, v), null);
  });
  function monde({ passe = S.PASSE_TEST, refuser = false, absent = false, compteCree = true } = {}) {
    const ops: any[] = [], envois: string[] = [], types: string[] = [];
    let autorise = false, seq = 100n;
    const freighter = async (type: string, extra: any) => {
      types.push(type);
      if (absent) return null;
      switch (type) {
        case "REQUEST_CONNECTION_STATUS": return { isConnected: true };
        case "REQUEST_ACCESS": autorise = true; return { publicKey: moi };
        case "REQUEST_ALLOWED_STATUS": return { isAllowed: autorise };
        case "REQUEST_PUBLIC_KEY": return { publicKey: autorise ? moi : "" };
        case "REQUEST_NETWORK_DETAILS": return { networkDetails: { network: "TESTNET", networkPassphrase: passe } };
        case "SUBMIT_TRANSACTION":
          if (refuser) return { apiError: { code: -4, message: "The user rejected this request." } };
          assert.equal(extra.networkPassphrase, S.PASSE_TEST); assert.equal(extra.accountToSign, moi);
          return { signedTransaction: extra.transactionXdr, signerAddress: moi };
      }
      throw new Error("inattendu : " + type);
    };
    globalThis.fetch = (async (u: string, i: any = {}) => {
      const url = String(u);
      assert.ok(url.startsWith("https://horizon-testnet.stellar.org/"), url);
      const chemin = url.slice("https://horizon-testnet.stellar.org".length);
      if (chemin === `/accounts/${moi}`) return compteCree ? Response.json({ sequence: String(seq), subentry_count: 0, balances: [{ asset_type: "native", balance: "10000.0000000" }] }) : new Response("{}", { status: 404 });
      if (chemin.startsWith(`/accounts/${moi}/operations?order=desc&limit=200`)) return Response.json({ _embedded: { records: [...ops].reverse() } });
      if (chemin === "/transactions" && i.method === "POST") {
        const x = decodeURIComponent(String(i.body).replace(/^tx=/, "")); envois.push(x);
        const e = lireEnveloppe(x); assert.equal(e.seq, seq + 1n); seq += 1n;
        const hash = (envois.length).toString(16).padStart(64, "0");
        for (const o of e.ops) ops.push({ type: "manage_data", source_account: moi, transaction_successful: true, transaction_hash: hash, paging_token: String(ops.length), name: o.nom, value: o.valeur ? o.valeur.toString("base64") : "" });
        return Response.json({ hash, successful: true, ledger: 9 });
      }
      return new Response("{}", { status: 404 });
    }) as typeof fetch;
    const w: any = M.creerPortefeuille({ reseau: reseau("stellar-testnet"), freighter } as any);
    w.pas = 0;
    return { w, envois, ops, types };
  }
  it("Freighter signe ; Horizon rend les opérations ; la note est relue ; testnet seulement", async () => {
    const { w, envois, ops } = monde();
    assert.equal(await w.adresseSiConnecte(), null);
    const etats: string[] = [];
    const r = await w.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(envois.length, 1);
    assert.deepEqual({ numero: r.numero, compte: r.compte }, { numero: 1, compte: moi });
    assert.equal(r.lien, "https://stellar.expert/explorer/testnet/tx/" + "0".repeat(63) + "1");
    assert.equal(await w.adresseSiConnecte(), moi);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    ops.push({ type: "manage_data", source_account: autre, transaction_successful: true, transaction_hash: "f".repeat(64), paging_token: "x", ...(() => { const d = M.donneeStellar(point({ empreinte: E2 })); return { name: d.nom, value: Buffer.from(d.valeur).toString("base64") }; })() });
    assert.equal((await w.verifier(moi, point())).etat, "identique");
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("réseau public : mauvaisReseau ; refus : refuse ; pas de Freighter : sansPortefeuille ; compte non créé : pasAssez — rien n'est envoyé", async () => {
    for (const [o, code] of [[{ passe: "Public Global Stellar Network ; September 2015" }, "mauvaisReseau"], [{ refuser: true }, "refuse"], [{ absent: true }, "sansPortefeuille"], [{ compteCree: false }, "pasAssez"]] as const) {
      const m = monde(o as any);
      await assert.rejects(m.w.enregistrer(point()), (e: any) => e.code === code, code);
      assert.equal(m.envois.length, 0, code);
    }
  });
});

describe("Algorand testnet : note dans un paiement de 0 ALGO à soi-même (faux Lute, faux algod, faux indexeur)", () => {
  const cle = new Uint8Array(32).fill(7), moi = A.base32([...cle, 1, 2, 3, 4]), autre = A.base32([...new Uint8Array(32).fill(9), 0, 0, 0, 0]);
  /** décodeur msgpack minimal (cartes, textes, binaires, entiers positifs) */
  function lirePack(o: Uint8Array) {
    let i = 0;
    const lit = (): any => {
      const b = o[i++];
      if (b < 0x80) return b;
      if ((b & 0xf0) === 0x80) { const r: any = {}; const ks: string[] = []; for (let n = b & 15; n > 0; n--) { const k = lit(); ks.push(k); r[k] = lit(); } r._cles = ks; return r; }
      if ((b & 0xe0) === 0xa0) { const n = b & 31; const s = Buffer.from(o.subarray(i, i + n)).toString(); i += n; return s; }
      const nb = (k: number) => { let v = 0n; for (let j = 0; j < k; j++) v = (v << 8n) | BigInt(o[i++]); return v; };
      switch (b) {
        case 0xcc: return Number(nb(1)); case 0xcd: return Number(nb(2)); case 0xce: return Number(nb(4)); case 0xcf: return nb(8);
        case 0xd9: { const n = o[i++]; const s = Buffer.from(o.subarray(i, i + n)).toString(); i += n; return s; }
        case 0xc4: { const n = o[i++]; const v = o.subarray(i, i + n); i += n; return Buffer.from(v); }
        case 0xc5: { const n = Number(nb(2)); const v = o.subarray(i, i + n); i += n; return Buffer.from(v); }
      }
      throw new Error("octet inattendu " + b);
    };
    const v = lit(); assert.equal(i, o.length, "reste des octets"); return v;
  }
  it("adresse ↔ clé ; transaction msgpack canonique : clés triées, 0 ALGO de soi à soi, note = mémo", () => {
    assert.equal(moi.length, 58); assert.deepEqual(A.cleDAdresse(moi), cle);
    for (const x of ["", moi.slice(1), moi.toLowerCase(), 42]) assert.equal(A.cleDAdresse(x as any), null);
    const memo = M.memoSauvegarde(point({ signature: SIG }));
    const t = lirePack(A.transactionNote({ cle, frais: 1000, premier: 51_234_567, dernier: 51_235_567, note: memo }));
    assert.deepEqual(t._cles, ["fee", "fv", "gen", "gh", "lv", "note", "rcv", "snd", "type"]);
    assert.deepEqual([t.fee, t.fv, t.lv, t.gen, t.type, t.note.toString()], [1000, 51_234_567, 51_235_567, "testnet-v1.0", "pay", memo]);
    assert.equal(t.gh.toString("base64"), A.GENESE_TEST.hash);
    assert.deepEqual([t.snd, t.rcv], [Buffer.from(cle), Buffer.from(cle)]);
    assert.ok(!("amt" in t));
    assert.deepEqual([...A.transactionNote({ cle, frais: 1000, premier: 5, dernier: 300, note: "x" }).subarray(0, 8)], [0x89, 0xa3, 0x66, 0x65, 0x65, 0xcd, 0x03, 0xe8]);
    assert.throws(() => A.transactionNote({ cle, frais: 1000, premier: 1, dernier: 2, note: "" }));
  });
  let decalageAlgo = 0;
  function monde({ refuser = false, solde = 10_000_000, genese = A.GENESE_TEST.hash, connecte = true } = {}) {
    const txs: any[] = [], envois: any[] = [], fenetres: string[] = [], stock = new Map<string, string>();
    if (connecte) stock.set("aelora:lute:testnet-v1.0", moi);
    const lute = (chemin: string) => {
      fenetres.push(chemin);
      return {
        fermer() {},
        async envoyer(m: any) {
          if (chemin === "/connect") { assert.deepEqual(m, { action: "network", genesisID: "testnet-v1.0" }); return [moi]; }
          if (refuser) throw Object.assign(new Error("User Rejected Request"), { code: 4100 });
          assert.equal(m.action, "sign"); assert.equal(m.txns.length, 1);
          return [Uint8Array.from(Buffer.from(m.txns[0].txn, "base64"))]; // « signée » : on garde les octets pour les relire
        },
      };
    };
    let tour = 51_000_000;
    globalThis.fetch = (async (u: string, i: any = {}) => {
      const url = String(u);
      if (url === "https://testnet-api.algonode.cloud/v2/transactions/params") return Response.json({ "genesis-hash": genese, "genesis-id": "testnet-v1.0", "last-round": tour, "min-fee": 1000, fee: 0 });
      if (url === `https://testnet-api.algonode.cloud/v2/accounts/${moi}?exclude=all`) return Response.json({ amount: solde, "min-balance": 100_000 });
      if (url === "https://testnet-api.algonode.cloud/v2/transactions" && i.method === "POST") {
        const t = lirePack(i.body); envois.push(t);
        const id = A.base32(crypto.createHash("sha256").update(i.body).digest()).slice(0, 52);
        tour += 1; txs.push({ id, sender: moi, "confirmed-round": tour, "intra-round-offset": 0, note: t.note.toString("base64"), "tx-type": "pay" });
        return Response.json({ txId: id });
      }
      if (url.startsWith("https://testnet-api.algonode.cloud/v2/transactions/pending/")) {
        const t = txs.find((x) => x.id === url.split("/").pop());
        return t ? Response.json({ "confirmed-round": t["confirmed-round"], "pool-error": "", txn: { txn: { note: t.note, snd: t.sender } } }) : new Response("{}", { status: 404 });
      }
      if (url.startsWith(`https://testnet-idx.algonode.cloud/v2/accounts/${moi}/transactions?note-prefix=${encodeURIComponent(Buffer.from("aelora:sauve:").toString("base64"))}&tx-type=pay`)) return Response.json({ transactions: [...txs].reverse() });
      throw new Error("adresse inattendue : " + url);
    }) as typeof fetch;
    const w: any = M.creerPortefeuille({ reseau: reseau("algorand-testnet"), lute, stockage: { getItem: (k: string) => stock.get(k) ?? null, setItem: (k: string, v: string) => stock.set(k, v), removeItem: (k: string) => stock.delete(k) } } as any);
    w.pas = 0; w.horloge = () => Date.now() + (++decalageAlgo) * 1e9; // préparation propre à chaque monde
    return { w, envois, txs, fenetres };
  }
  it("Lute signe ; algod confirme ; l'indexeur rend la note ; les notes des autres comptes sont ignorées", async () => {
    const { w, envois, txs, fenetres } = monde({ connecte: false });
    assert.equal(await w.adresseSiConnecte(), null);
    assert.equal(await w.connecter(), moi);
    assert.equal(await w.adresseSiConnecte(), moi);
    const etats: string[] = [];
    const r = await w.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente", "attente"]);
    assert.deepEqual(fenetres, ["/connect", "/sign"]);
    assert.equal(envois.length, 1); assert.deepEqual([envois[0].fee, envois[0].lv - envois[0].fv], [1000, 1000]);
    assert.deepEqual({ numero: r.numero, compte: r.compte }, { numero: 1, compte: moi });
    assert.equal(r.lien, "https://lora.algokit.io/testnet/transaction/" + r.hash);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    txs.push({ id: "Z".repeat(52), sender: autre, "confirmed-round": 1, note: Buffer.from(M.memoSauvegarde(point({ empreinte: E2 }))).toString("base64") });
    assert.equal((await w.verifier(moi, point())).etat, "identique");
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("refus dans Lute : refuse ; solde trop bas : pasAssez ; mauvais réseau : mauvaisReseau — rien n'est envoyé", async () => {
    for (const [o, code] of [[{ refuser: true }, "refuse"], [{ solde: 100_500 }, "pasAssez"], [{ genese: "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=" }, "mauvaisReseau"]] as const) {
      const m = monde(o as any);
      await assert.rejects(m.w.enregistrer(point()), (e: any) => e.code === code, code);
      assert.equal(m.envois.length, 0, code);
    }
  });
});

describe("Sui testnet : note dans 0x1::string::utf8 (faux Wallet Standard, faux GraphQL)", () => {
  const moi = "0x" + "a7".repeat(32), autre = "0x" + "b8".repeat(32);
  it("entrée pure (ULEB128 + octets) ; transaction JSON v2 : un seul MoveCall 0x1::string::utf8, gaz laissé au portefeuille", () => {
    assert.equal(U.pureNote("hello"), "BWhlbGxv");
    const long = "x".repeat(200), b = Buffer.from(U.pureNote(long), "base64");
    assert.deepEqual([b[0], b[1], b.length], [0xc8, 0x01, 202]);
    assert.equal(U.lirePureNote(U.pureNote(long)), long);
    for (const x of ["", "BWhlbGw=", "!!"]) assert.equal(U.lirePureNote(x), null);
    // une vraie transaction de testnet (autre application), telle que GraphQL la rend : longueur 90 puis le texte
    assert.match(U.lirePureNote("WkFEUC1BTkNIT1ItQkFUQ0gvMSBzaGEyNTY6MTIyMzYwY2M1NWI4YWNkMDAxYTcxY2RjMjc0OWEwMmUzY2U0YzJlNDAxYWI3Njk5NTE5NTgxMGZjYWZlNDkwOQ==") ?? "", /^ADP-ANCHOR-BATCH\/1 sha256:[0-9a-f]{64}$/);
    const memo = M.memoSauvegarde(point({ signature: SIG }));
    const j = JSON.parse(U.transactionSui({ expediteur: moi, note: memo }));
    assert.deepEqual([j.version, j.sender, j.expiration, j.gasData], [2, moi, null, { budget: null, price: null, owner: null, payment: null }]);
    assert.equal(U.lirePureNote(j.inputs[0].Pure.bytes), memo);
    assert.deepEqual(j.commands[0].MoveCall, { package: "0x" + "0".repeat(63) + "1", module: "string", function: "utf8", typeArguments: [], arguments: [{ $kind: "Input", Input: 0, type: "pure" }] });
    assert.throws(() => U.transactionSui({ expediteur: "0x12", note: "x" }));
  });
  function monde({ refuser = false, solde = "2000000000", absent = false, connecte = false } = {}) {
    const txs: any[] = [], envois: any[] = [];
    const compteW = { address: moi, chains: ["sui:testnet", "sui:mainnet"] };
    const wallet: any = { name: "Slush", chains: ["sui:mainnet", "sui:testnet"], accounts: connecte ? [compteW] : [], features: {
      "standard:connect": { connect: async (o: any = {}) => { if (o.silent) return { accounts: wallet.accounts }; wallet.accounts = [compteW]; return { accounts: wallet.accounts }; } },
      "sui:signAndExecuteTransaction": { signAndExecuteTransaction: async (i: any) => {
        if (refuser) throw new Error("Rejected from user");
        assert.equal(i.chain, "sui:testnet"); assert.equal(i.account.address, moi);
        const j = JSON.parse(await i.transaction.toJSON()); envois.push(j);
        const digest = "D" + String(txs.length + 1).padStart(43, "1");
        txs.push({ digest, effects: { status: "SUCCESS" }, transactionJson: { sender: j.sender, kind: { programmableTransaction: { inputs: [{ kind: "PURE", pure: j.inputs[0].Pure.bytes }], commands: [{ moveCall: { package: "0x0000000000000000000000000000000000000000000000000000000000000001", module: "string", function: "utf8", arguments: [{ kind: "INPUT", input: 0 }] } }] } } } });
        return { digest, bytes: "", signature: "", effects: "" };
      } } } };
    globalThis.fetch = (async (u: string, i: any = {}) => {
      assert.equal(String(u), "https://graphql.testnet.sui.io/graphql");
      const { query, variables } = JSON.parse(i.body);
      if (query.includes("balance(")) return Response.json({ data: { address: { balance: { totalBalance: solde } } } });
      if (query.includes("transactions(")) {
        assert.equal(variables.f, "0x1::string::utf8");
        return Response.json({ data: { transactions: { pageInfo: { hasPreviousPage: false, startCursor: null }, nodes: txs.filter((t) => t.transactionJson.sender === variables.a) } } });
      }
      if (query.includes("transaction(digest")) return Response.json({ data: { transaction: txs.find((t) => t.digest === variables.h) ?? null } });
      throw new Error("requête inattendue");
    }) as typeof fetch;
    const w: any = M.creerPortefeuille({ reseau: reseau("sui-testnet"), portefeuilles: () => (absent ? [] : [wallet]) } as any);
    w.pas = 0;
    return { w, envois, txs };
  }
  it("Slush signe ; GraphQL rend la note ; les notes des autres comptes sont ignorées", async () => {
    const { w, envois, txs } = monde();
    assert.equal(await w.adresseSiConnecte(), null);
    const etats: string[] = [];
    const r = await w.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(envois.length, 1);
    assert.deepEqual({ numero: r.numero, compte: r.compte }, { numero: 1, compte: moi });
    assert.equal(r.lien, "https://suiscan.xyz/testnet/tx/" + r.hash);
    assert.equal(await w.adresseSiConnecte(), moi);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    txs.push({ digest: "X".repeat(44), effects: { status: "SUCCESS" }, transactionJson: { ...txs[0].transactionJson, sender: autre } });
    txs.push({ digest: "Y".repeat(44), effects: { status: "FAILURE" }, transactionJson: { ...txs[0].transactionJson, kind: { programmableTransaction: { inputs: [{ kind: "PURE", pure: U.pureNote(M.memoSauvegarde(point({ empreinte: E2 }))) }], commands: txs[0].transactionJson.kind.programmableTransaction.commands } } } });
    assert.equal((await w.verifier(moi, point())).etat, "identique");
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("refus : refuse ; pas de SUI : pasAssez ; pas de portefeuille : sansPortefeuille — rien n'est envoyé", async () => {
    for (const [o, code] of [[{ refuser: true }, "refuse"], [{ solde: "1000" }, "pasAssez"], [{ absent: true }, "sansPortefeuille"]] as const) {
      const m = monde(o as any);
      await assert.rejects(m.w.enregistrer(point()), (e: any) => e.code === code, code);
      assert.equal(m.envois.length, 0, code);
    }
  });
});

describe("Aptos testnet : note dans un script Move de 21 octets (faux Petra, fausse API REST)", () => {
  const moi = "0x" + "c3".repeat(32), autre = "0x" + "d4".repeat(32);
  it("script : en-tête Move, signatures [] et [vector<u8>], code Ret ; argument U8Vector (variante 4) ; relecture", () => {
    assert.equal(P.SCRIPT_HEX, "0xa11ceb0b060000000105000400010a020001000102"); // le script exécuté avec succès sur devnet
    const memo = M.memoSauvegarde(point({ signature: SIG }));
    const arg = P.argumentNote(memo), ecrit: number[] = [];
    const s = { serializeU32AsUleb128: (n: number) => ecrit.push(n), serializeBytes: (b: Uint8Array) => { let n = b.length; do { let x = n & 0x7f; n >>>= 7; if (n) x |= 0x80; ecrit.push(x); } while (n); ecrit.push(...b); } };
    arg.serializeForScriptFunction(s);
    assert.deepEqual(ecrit.slice(0, 3), [4, memo.length & 0x7f | 0x80, memo.length >> 7]);
    assert.equal(Buffer.from(ecrit.slice(3)).toString(), memo);
    assert.equal(P.adresseAptos("0x1"), "0x" + "0".repeat(63) + "1"); assert.equal(P.adresseAptos("1"), null);
    const t = { payload: { type: "script_payload", code: { bytecode: P.SCRIPT_HEX }, type_arguments: [], arguments: [P.hexDe(Buffer.from(memo))] } };
    assert.equal(P.lireNoteAptos(t), memo);
    assert.equal(P.lireNoteAptos({ payload: { ...t.payload, code: { bytecode: "0xa11ceb0b" } } }), null);
    assert.equal(P.lireNoteAptos({ payload: { type: "entry_function_payload", arguments: t.payload.arguments } }), null);
  });
  function monde({ refuser = false, solde = "100000000", absent = false, chainId = 2 } = {}) {
    const txs: any[] = [], envois: any[] = [];
    let connecte = false;
    const wallet: any = { name: "Petra", chains: ["aptos:devnet", "aptos:testnet", "aptos:mainnet"], features: {
      "aptos:connect": { connect: async () => { connecte = true; return { status: "Approved", args: { address: { toString: () => moi }, publicKey: {} } }; } },
      "aptos:account": { account: async () => { if (!connecte) throw new Error("not connected"); return { address: { toString: () => moi } }; } },
      "aptos:network": { network: async () => ({ name: chainId === 2 ? "testnet" : "mainnet", chainId }) },
      "aptos:signAndSubmitTransaction": { signAndSubmitTransaction: async (i: any) => {
        if (refuser) return { status: "Rejected" };
        assert.equal(i.payload.bytecode, P.SCRIPT_HEX); assert.deepEqual(i.payload.typeArguments, []);
        const note = Buffer.from(i.payload.functionArguments[0]); envois.push(note.toString());
        const hash = "0x" + String(txs.length + 1).padStart(64, "0");
        txs.push({ type: "user_transaction", hash, success: true, sender: moi, payload: { type: "script_payload", code: { bytecode: P.SCRIPT_HEX }, type_arguments: [], arguments: ["0x" + note.toString("hex")] } });
        return { status: "Approved", args: { hash } };
      } } } };
    globalThis.fetch = (async (u: string) => {
      const url = String(u), B = "https://api.testnet.aptoslabs.com/v1";
      assert.ok(url.startsWith(B), url);
      const c = url.slice(B.length);
      if (c === `/accounts/${moi}/balance/0x1::aptos_coin::AptosCoin`) return new Response(solde);
      if (c === `/accounts/${moi}`) return Response.json({ sequence_number: String(txs.filter((t) => t.sender === moi).length) });
      if (c.startsWith(`/accounts/${moi}/transactions?start=`)) { const d = Number(/start=(\d+)/.exec(c)![1]); return Response.json(txs.filter((t) => t.sender === moi).slice(d, d + 100)); }
      if (c.startsWith("/transactions/by_hash/")) { const t = txs.find((x) => x.hash === c.split("/").pop()); return t ? Response.json(t) : new Response("{}", { status: 404 }); }
      throw new Error("adresse inattendue : " + url);
    }) as typeof fetch;
    const w: any = M.creerPortefeuille({ reseau: reseau("aptos-testnet"), portefeuilles: () => (absent ? [] : [wallet]) } as any);
    w.pas = 0;
    return { w, envois, txs };
  }
  it("Petra signe ; l'API REST rend la note ; les autres scripts et comptes sont ignorés", async () => {
    const { w, envois, txs } = monde();
    assert.equal(await w.adresseSiConnecte(), null);
    const etats: string[] = [];
    const r = await w.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(envois.length, 1);
    assert.deepEqual({ numero: r.numero, compte: r.compte }, { numero: 1, compte: moi });
    assert.equal(r.lien, "https://explorer.aptoslabs.com/txn/" + r.hash + "?network=testnet");
    assert.equal(await w.adresseSiConnecte(), moi);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    txs.push({ ...txs[0], hash: "0x" + "f".repeat(64), sender: autre });
    assert.equal((await w.verifier(moi, point())).etat, "identique");
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("refus : refuse ; pas d'APT : pasAssez ; réseau principal : mauvaisReseau ; pas de Petra : sansPortefeuille — rien n'est envoyé", async () => {
    for (const [o, code] of [[{ refuser: true }, "refuse"], [{ solde: "1000" }, "pasAssez"], [{ chainId: 1 }, "mauvaisReseau"], [{ absent: true }, "sansPortefeuille"]] as const) {
      const m = monde(o as any);
      await assert.rejects(m.w.enregistrer(point()), (e: any) => e.code === code, code);
      assert.equal(m.envois.length, 0, code);
    }
  });
});

describe("Cosmos (Osmosis testnet) : note dans le mémo d'un envoi à soi-même (faux Keplr, fausse API LCD)", () => {
  const moi = "osmo1" + "q".repeat(38), autre = "osmo1" + "p".repeat(38);
  // mini-lecteur protobuf : [numéro, valeur] (octets ou entier)
  function pb(o: Uint8Array) {
    const l: [number, any][] = []; let i = 0;
    const v = () => { let n = 0n, s = 0n, b; do { b = o[i++]; n |= BigInt(b & 0x7f) << s; s += 7n; } while (b & 0x80); return n; };
    while (i < o.length) { const t = Number(v()), f = t >> 3; if ((t & 7) === 0) l.push([f, v()]); else { const n = Number(v()); l.push([f, o.slice(i, i + n)]); i += n; } }
    return l;
  }
  const txt = (o: Uint8Array) => Buffer.from(o).toString();
  it("encodage protobuf : TxBody (MsgSend + mémo), AuthInfo (clé, DIRECT, séquence, frais, gaz), TxRaw", () => {
    const b = CO.corps({ de: moi, vers: moi, denom: "uosmo", montant: 1, memo: "salut" });
    const [[f1, any], [f2, memo]] = pb(b);
    assert.deepEqual([f1, f2, txt(memo)], [1, 2, "salut"]);
    const [[, type], [, envoi]] = pb(any);
    assert.equal(txt(type), "/cosmos.bank.v1beta1.MsgSend");
    const e = pb(envoi);
    assert.deepEqual([txt(e[0][1]), txt(e[1][1])], [moi, moi]);
    assert.deepEqual(pb(e[2][1]).map(([, x]) => txt(x)), ["uosmo", "1"]);
    const a = pb(CO.infosAuth({ cle: new Uint8Array(33).fill(2), sequence: 84, denom: "uosmo", frais: 10000, gaz: 200000 }));
    const sig = pb(a[0][1]), fee = pb(a[1][1]);
    assert.equal(txt(pb(sig[0][1])[0][1]), "/cosmos.crypto.secp256k1.PubKey");
    assert.deepEqual(pb(pb(sig[1][1])[0][1]), [[1, 1n]]); // single { mode: SIGN_MODE_DIRECT }
    assert.deepEqual(sig[2], [3, 84n]);
    assert.deepEqual(pb(fee[0][1]).map(([, x]) => txt(x)), ["uosmo", "10000"]); assert.deepEqual(fee[1], [2, 200000n]);
    assert.equal(pb(CO.infosAuth({ cle: new Uint8Array(33), sequence: 0, denom: "uosmo", frais: 1, gaz: 1 }))[0][1].length > 0, true);
    assert.equal(pb(pb(CO.infosAuth({ cle: new Uint8Array(33), sequence: 0, denom: "u", frais: 1, gaz: 1 }))[0][1]).length, 2); // séquence 0 non écrite
    // octets confirmés par la simulation sur osmo-test-5 (gas_used 88098) : l'envoi de 1 uosmo
    assert.equal(Buffer.from(CO.piece("uosmo", 1)).toString("hex"), "0a0575 6f736d6f120131".replace(" ", ""));
    const tx = pb(CO.txBrute(b, new Uint8Array([1]), new Uint8Array(64)));
    assert.deepEqual(tx.map(([f, x]) => [f, x.length]), [[1, b.length], [2, 1], [3, 64]]);
  });
  function monde({ refuser = false, solde = "5000000", absent = false, inconnue = false } = {}) {
    const txs: any[] = [], signes: any[] = []; let chaineConnue = !inconnue, active = false; const suggestions: any[] = [];
    const keplr: any = {
      enable: async (id: string) => { assert.equal(id, "osmo-test-5"); if (!chaineConnue) throw new Error("There is no chain info for osmo-test-5"); active = true; },
      experimentalSuggestChain: async (info: any) => { suggestions.push(info); chaineConnue = true; },
      getKey: async () => { if (!active) throw new Error("not enabled"); return { bech32Address: moi, pubKey: new Uint8Array(33).fill(3) }; },
      signDirect: async (id: string, signataire: string, doc: any, opt: any) => {
        if (refuser) throw new Error("Request rejected");
        assert.deepEqual([id, signataire, doc.chainId, doc.accountNumber, opt.preferNoSetFee, opt.preferNoSetMemo], ["osmo-test-5", moi, "osmo-test-5", 4242n, true, true]);
        signes.push(doc); return { signed: doc, signature: { signature: Buffer.alloc(64, 7).toString("base64") } };
      },
    };
    const stockage = new Map<string, string>();
    globalThis.fetch = (async (u: string, o?: any) => {
      const L = "https://lcd.osmotest5.osmosis.zone", c = String(u).slice(L.length);
      assert.ok(String(u).startsWith(L), String(u));
      if (c === `/cosmos/auth/v1beta1/accounts/${moi}`) return Response.json({ account: { account_number: "4242", sequence: String(txs.length) } });
      if (c === `/cosmos/bank/v1beta1/balances/${moi}/by_denom?denom=uosmo`) return Response.json({ balance: { denom: "uosmo", amount: solde } });
      if (c.startsWith("/cosmos/tx/v1beta1/txs?query=")) {
        const exp = decodeURIComponent(/query=([^&]+)/.exec(c)![1]), qui = /'(.+)'/.exec(exp)![1], page = Number(/page=(\d+)/.exec(c)![1]);
        return Response.json({ tx_responses: txs.filter((t) => t.tx.body.messages[0].from_address === qui).slice((page - 1) * 100, page * 100) });
      }
      if (c === "/cosmos/tx/v1beta1/txs" && o?.method === "POST") {
        const brute = pb(Buffer.from(JSON.parse(o.body).tx_bytes, "base64"));
        const corps = pb(brute[0][1]), envoi = pb(pb(corps[0][1])[1][1]);
        const txhash = String(txs.length + 1).padStart(64, "A");
        txs.push({ txhash, code: 0, tx: { body: { memo: txt(corps[1][1]), messages: [{ "@type": "/cosmos.bank.v1beta1.MsgSend", from_address: txt(envoi[0][1]), to_address: txt(envoi[1][1]) }] } } });
        return Response.json({ tx_response: { txhash, code: 0 } });
      }
      if (c.startsWith("/cosmos/tx/v1beta1/txs/")) { const t = txs.find((x) => x.txhash === c.split("/").pop()); return t ? Response.json({ tx: t.tx, tx_response: { code: t.code, txhash: t.txhash } }) : Response.json({ code: 5, message: "tx not found" }, { status: 404 }); }
      throw new Error("adresse inattendue : " + u);
    }) as typeof fetch;
    const w: any = M.creerPortefeuille({ reseau: reseau("cosmos-testnet"), keplr: absent ? undefined : keplr, stockage: { getItem: (k: string) => stockage.get(k) ?? null, setItem: (k: string, v: string) => stockage.set(k, v) } } as any);
    if (absent) w.keplr = () => null;
    w.pas = 0;
    return { w, signes, txs, suggestions };
  }
  it("Keplr signe ; le mémo est relu par l'API LCD ; Keplr qui ne connaît pas la chaîne reçoit sa description", async () => {
    const { w, signes, txs, suggestions } = monde({ inconnue: true });
    assert.equal(await w.adresseSiConnecte(), null);
    const etats: string[] = [];
    const r = await w.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(suggestions.length, 1); assert.equal(suggestions[0].chainId, "osmo-test-5"); assert.equal(suggestions[0].bech32Config.bech32PrefixAccAddr, "osmo");
    assert.equal(signes.length, 1);
    assert.deepEqual({ numero: r.numero, compte: r.compte }, { numero: 1, compte: moi });
    assert.equal(r.lien, "https://www.mintscan.io/osmosis-testnet/tx/" + r.hash);
    assert.equal(await w.adresseSiConnecte(), moi);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    txs.push({ ...txs[0], txhash: "F".repeat(64), tx: { body: { ...txs[0].tx.body, messages: [{ ...txs[0].tx.body.messages[0], from_address: autre }] } } });
    assert.equal((await w.verifier(moi, point())).etat, "identique");
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("refus : refuse ; pas de jetons : pasAssez ; pas de Keplr : sansPortefeuille — rien n'est diffusé", async () => {
    for (const [o, code] of [[{ refuser: true }, "refuse"], [{ solde: "100" }, "pasAssez"], [{ absent: true }, "sansPortefeuille"]] as const) {
      const m = monde(o as any);
      await assert.rejects(m.w.enregistrer(point()), (e: any) => e.code === code, code);
      assert.equal(m.txs.length, 0, code);
    }
  });
});

describe("Starknet Sepolia : note dans l'événement du mini-contrat NoteAelora (faux portefeuille, faux RPC)", () => {
  const moi = "0x" + "0a".repeat(32), autre = "0x" + "0b".repeat(32);
  const R = { ...reseau("starknet-sepolia"), contratNote: "0x" + "c0".repeat(32), blocDepart: 4242 }, contrat = SN.felt(R.contratNote)!;
  it("ByteArray Cairo : découpage en mots de 31 octets et relecture ; sélecteurs", () => {
    assert.deepEqual(SN.byteArray("hello"), ["0x0", "0x68656c6c6f", "0x5"]);
    assert.deepEqual(SN.byteArray(""), ["0x0", "0x0", "0x0"]);
    const memo = M.memoSauvegarde(point({ signature: SIG }));
    const b = SN.byteArray(memo);
    assert.equal(b.length, Math.floor(Buffer.byteLength(memo) / 31) + 3);
    assert.equal(SN.lireByteArray(b), memo);
    assert.equal(SN.lireByteArray(["0x1", "0x68"]), null);
    assert.equal(SN.felt("0x1"), "0x" + "0".repeat(63) + "1"); assert.equal(SN.felt("1"), null);
    assert.equal(R.idChaineStarknet, SN.CHAINE_SEPOLIA);
  });
  function monde({ refuser = false, solde = 10n ** 19n, absent = false, chaine = SN.CHAINE_SEPOLIA, annule = false } = {}) {
    const evs: any[] = [], recus = new Map<string, any>(), appels: any[] = []; let connecte = false;
    const wallet: any = { name: "Ready", request: async ({ type, params }: any) => {
      if (type === "wallet_requestAccounts") { if (params?.silent_mode && !connecte) return []; connecte = true; return [moi]; }
      if (type === "wallet_requestChainId") return chaine;
      if (type === "wallet_addInvokeTransaction") {
        if (refuser) throw Object.assign(new Error("User abort"), { code: 113 });
        const [c] = params.calls; appels.push(c);
        assert.deepEqual([c.contract_address, c.entry_point], [contrat, "noter"]);
        const transaction_hash = "0x" + (recus.size + 1).toString(16);
        const ev = { from_address: contrat, keys: [SN.SELECTEUR_NOTE, moi], data: c.calldata, transaction_hash, block_number: 100 + recus.size };
        if (!annule) evs.push(ev);
        recus.set(SN.felt(transaction_hash)!, annule ? { execution_status: "REVERTED", revert_reason: "x", events: [] } : { execution_status: "SUCCEEDED", events: [ev] });
        return { transaction_hash };
      }
      throw new Error("demande inattendue " + type);
    } };
    globalThis.fetch = (async (u: string, o: any) => {
      assert.equal(String(u), R.api);
      const { method, params } = JSON.parse(o.body);
      const ok = (result: any) => Response.json({ jsonrpc: "2.0", id: 1, result });
      if (method === "starknet_call") { assert.equal(params.request.entry_point_selector, SN.SELECTEUR_SOLDE); return ok(["0x" + (solde & ((1n << 128n) - 1n)).toString(16), "0x" + (solde >> 128n).toString(16)]); }
      if (method === "starknet_getEvents") {
        const f = params.filter; assert.equal(f.address, contrat); assert.equal(f.from_block.block_number, R.blocDepart);
        const debut = Number(f.continuation_token ?? 0), choix = evs.filter((e) => SN.felt(e.keys[1]) === SN.felt(f.keys[1][0]));
        const page = choix.slice(debut, debut + 1); // pages d'un événement, pour exercer le jeton de continuation
        return ok({ events: page, ...(debut + 1 < choix.length ? { continuation_token: String(debut + 1) } : {}) });
      }
      if (method === "starknet_getTransactionReceipt") { const r = recus.get(SN.felt(params[0])!); return r ? ok(r) : Response.json({ jsonrpc: "2.0", id: 1, error: { code: 29, message: "Transaction hash not found" } }); }
      throw new Error("méthode inattendue " + method);
    }) as typeof fetch;
    const w: any = M.creerPortefeuille({ reseau: R, portefeuilles: () => (absent ? [] : [{ cle: "starknet_argentX", nom: "Ready", w: wallet }]) } as any);
    w.pas = 0;
    return { w, evs, appels };
  }
  it("le portefeuille signe ; l'événement est relu par starknet_getEvents ; les autres auteurs et contrats sont ignorés", async () => {
    const { w, evs, appels } = monde();
    assert.equal(await w.adresseSiConnecte(), null);
    const etats: string[] = [];
    const r = await w.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(appels.length, 1);
    assert.deepEqual({ numero: r.numero, compte: r.compte }, { numero: 1, compte: moi });
    assert.equal(r.lien, "https://sepolia.voyager.online/tx/" + r.hash);
    assert.equal(await w.adresseSiConnecte(), moi);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    evs.push({ ...evs[0], from_address: "0x123", transaction_hash: "0xfff" }, { ...evs[0], keys: [SN.SELECTEUR_NOTE, autre], transaction_hash: "0xffe" });
    assert.equal((await w.verifier(moi, point())).etat, "identique");
    assert.equal((await w.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await w.verifier(moi, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("refus : refuse ; pas de STRK : pasAssez ; autre réseau : mauvaisReseau ; pas de portefeuille : sansPortefeuille ; annulée : chaine", async () => {
    for (const [o, code, envois] of [[{ refuser: true }, "refuse", 0], [{ solde: 10n ** 15n }, "pasAssez", 0], [{ chaine: "0x534e5f4d41494e" }, "mauvaisReseau", 0], [{ absent: true }, "sansPortefeuille", 0], [{ annule: true }, "chaine", 1]] as const) {
      const m = monde(o as any);
      await assert.rejects(m.w.enregistrer(point()), (e: any) => e.code === code, code);
      assert.equal(m.appels.length, envois, code);
    }
  });
});

describe("Tezos Shadownet : note en paramètre du mini-contrat NoteAelora (faux Temple, faux TzKT)", () => {
  const moi = "tz1" + "a".repeat(33), autre = "tz1" + "b".repeat(33), KT = "KT1" + "c".repeat(33);
  const R = { ...reseau("tezos-shadownet"), contratNote: KT };
  it("script Michelson, octets de la note, lecture TzKT", () => {
    assert.deepEqual(TZ.SCRIPT_NOTE.map((x: any) => x.prim), ["parameter", "storage", "code"]);
    assert.equal(TZ.versHex("Aé"), "41c3a9"); assert.equal(TZ.deHex("41c3a9"), "Aé"); assert.equal(TZ.deHex("ff"), null);
    const memo = M.memoSauvegarde(point({ signature: SIG }));
    const [op] = TZ.operationNote(KT, memo);
    assert.deepEqual([op.kind, op.to, op.amount, op.mutez, op.parameter.entrypoint], ["transaction", KT, 0, true, "default"]);
    const t = { type: "transaction", status: "applied", hash: "o" + "x".repeat(50), sender: { address: moi }, target: { address: KT }, parameter: { entrypoint: "default", value: op.parameter.value.bytes } };
    assert.equal(TZ.lireNoteTezos(t, KT, moi), memo);
    assert.equal(TZ.lireNoteTezos({ ...t, sender: { address: autre } }, KT, moi), null);
    assert.equal(TZ.lireNoteTezos({ ...t, status: "failed" }, KT, moi), null);
    assert.ok(TZ.adresseTezos(moi)); assert.ok(!TZ.adresseTezos("KT1" + "c".repeat(33))); assert.ok(TZ.contratTezos(KT));
  });
  function monde({ refuser = false, solde = 10_000_000, absent = false, rpc = "https://rpc.shadownet.teztnets.com", echec = false } = {}) {
    const ops: any[] = [], envois: any[] = []; let permis: any = null;
    const ecouteurs = new Set<any>();
    const w: any = {
      addEventListener: (_: string, f: any) => ecouteurs.add(f), removeEventListener: (_: string, f: any) => ecouteurs.delete(f),
      postMessage: (m: any) => {
        if (absent || m.type !== "TEMPLE_PAGE_REQUEST") return;
        const repondre = (payload: any, type = "TEMPLE_PAGE_RESPONSE") => queueMicrotask(() => { for (const f of [...ecouteurs]) f({ source: w, data: { type, payload, reqId: m.reqId } }); });
        const p = m.payload;
        if (p === "PING") return repondre("PONG");
        if (p.type === "GET_CURRENT_PERMISSION_REQUEST") return repondre({ type: "GET_CURRENT_PERMISSION_RESPONSE", permission: permis });
        if (p.type === "PERMISSION_REQUEST") { assert.equal(p.network, "shadownet"); permis = { pkh: moi, publicKey: "edpk", rpc }; return repondre({ type: "PERMISSION_RESPONSE", ...permis }); }
        if (p.type === "OPERATION_REQUEST") {
          if (refuser) return repondre("NOT_GRANTED", "TEMPLE_PAGE_ERROR_RESPONSE");
          assert.equal(p.sourcePkh, moi); envois.push(p.opParams);
          const [o] = p.opParams, hash = "o" + String(ops.length + 1).padStart(50, "Z");
          ops.push({ type: "transaction", status: echec ? "backtracked" : "applied", hash, sender: { address: moi }, target: { address: o.to }, parameter: { entrypoint: o.parameter.entrypoint, value: o.parameter.value.bytes } });
          return repondre({ type: "OPERATION_RESPONSE", opHash: hash });
        }
      },
    };
    globalThis.fetch = (async (u: string) => {
      const url = String(u);
      if (url.endsWith("/chains/main/chain_id")) return Response.json(url.includes("shadownet") ? "NetXsqzbfFenSTS" : "NetXdQprcVkpaWU");
      const T = "https://api.shadownet.tzkt.io"; assert.ok(url.startsWith(T), url);
      const c = url.slice(T.length);
      if (c === `/v1/accounts/${moi}/balance`) return Response.json(solde);
      if (c.startsWith("/v1/operations/transactions?")) { const q = new URL(url).searchParams; return Response.json(ops.filter((t) => t.sender.address === q.get("sender") && t.target.address === q.get("target") && t.status === "applied")); }
      if (c.startsWith("/v1/operations/")) return Response.json(ops.filter((t) => t.hash === c.split("/").pop()));
      throw new Error("adresse inattendue " + url);
    }) as typeof fetch;
    const p: any = M.creerPortefeuille({ reseau: R, fenetre: w } as any);
    p.pas = 0;
    return { p, ops, envois };
  }
  it("Temple signe ; TzKT rend la note ; les autres expéditeurs sont ignorés", async () => {
    const { p, ops, envois } = monde();
    assert.equal(await p.adresseSiConnecte(), null);
    const etats: string[] = [];
    const r = await p.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(envois.length, 1);
    assert.deepEqual({ numero: r.numero, compte: r.compte }, { numero: 1, compte: moi });
    assert.equal(r.lien, "https://shadownet.tzkt.io/" + r.hash);
    assert.equal(await p.adresseSiConnecte(), moi);
    assert.deepEqual(await p.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    ops.push({ ...ops[0], hash: "o" + "Y".repeat(50), sender: { address: autre } });
    assert.equal((await p.verifier(moi, point())).etat, "identique");
    assert.equal((await p.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await p.verifier(moi, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("refus : refuse ; pas de tez : pasAssez ; réseau principal : mauvaisReseau ; pas de Temple : sansPortefeuille ; échec : chaine", async () => {
    for (const [o, code, n] of [[{ refuser: true }, "refuse", 0], [{ solde: 1000 }, "pasAssez", 0], [{ rpc: "https://mainnet.example" }, "mauvaisReseau", 0], [{ absent: true }, "sansPortefeuille", 0], [{ echec: true }, "chaine", 1]] as const) {
      const m = monde(o as any);
      await assert.rejects(m.p.enregistrer(point()), (e: any) => e.code === code, code);
      assert.equal(m.envois.length, n, code);
    }
  });
});

describe("XRPL testnet : note en mémo d'un paiement de 1 drop vers le trou noir (faux GemWallet, faux nœud)", () => {
  const moi = "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY", autre = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
  const R = reseau("xrpl-testnet");
  it("mémo en hex, lecture account_tx, adresses", () => {
    assert.equal(XR.versHex("Aé"), "41C3A9"); assert.equal(XR.deHex("41c3a9"), "Aé"); assert.equal(XR.deHex("ff"), null);
    const memo = M.memoSauvegarde(point({ signature: SIG }));
    const p = XR.paiementNote(memo);
    assert.deepEqual([p.amount, p.destination], ["1", XR.PUITS]);
    const m = p.memos[0].memo;
    assert.deepEqual([XR.deHex(m.memoType), XR.deHex(m.memoData), XR.deHex(m.memoFormat)], ["aelora/sauve", memo, "text/plain"]);
    const tx = { TransactionType: "Payment", Account: moi, Destination: XR.PUITS, Memos: [{ Memo: { MemoType: m.memoType, MemoData: m.memoData } }], hash: "AB".repeat(32) };
    const e = { tx, meta: { TransactionResult: "tesSUCCESS" }, validated: true };
    assert.equal(XR.lireNoteXrpl(e, moi), memo);
    assert.equal(XR.lireNoteXrpl({ tx_json: tx, hash: tx.hash, meta: e.meta, validated: true }, moi), memo);
    assert.equal(XR.lireNoteXrpl(e, autre), null);
    assert.equal(XR.lireNoteXrpl({ ...e, meta: { TransactionResult: "tecUNFUNDED_PAYMENT" } }, moi), null);
    assert.equal(XR.lireNoteXrpl({ ...e, tx: { ...tx, Destination: autre } }, moi), null);
    assert.ok(XR.adresseXrpl(moi)); assert.ok(XR.adresseXrpl(XR.PUITS)); assert.ok(!XR.adresseXrpl("0x" + "a".repeat(40))); assert.ok(!XR.adresseXrpl("r0OIl" + "a".repeat(25)));
  });
  // ws : "ok" (le premier nœud répond), "premier" (le premier ne répond pas), "tous" (aucun ne répond), "sans" (navigateur sans WebSocket)
  function monde({ refuser = false, solde = 100_000_000, absent = false, reseauGem = "Testnet", echec = false, ws = "ok" } = {}) {
    const txs: any[] = [], envois: any[] = [], ouverts: string[] = [], http = { historique: 0 };
    const pages = (compte: string) => txs.filter((t) => t.Account === compte).map((t) => ({ tx: t, meta: t.meta, validated: true }));
    class FauxWS {
      onopen: any; onmessage: any; onerror: any; onclose: any;
      constructor(url: string) {
        ouverts.push(url);
        queueMicrotask(() => (ws === "tous" || (ws === "premier" && url === R.ws[0]) ? this.onerror?.({}) : this.onopen?.()));
      }
      send(texte: string) {
        const { id, command, ...q } = JSON.parse(texte);
        assert.equal(command, "account_tx");
        const corps = q.account === moi || pages(q.account).length ? { id, status: "success", type: "response", result: { transactions: pages(q.account) } } : { id, status: "error", type: "response", error: "actNotFound" };
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify(corps) }));
      }
      close() {}
    }
    const ecouteurs = new Set<any>();
    const w: any = {
      location: { origin: "http://127.0.0.1:8092" }, document: { title: "Aelora" },
      addEventListener: (_: string, f: any) => ecouteurs.add(f), removeEventListener: (_: string, f: any) => ecouteurs.delete(f),
      postMessage: (m: any) => {
        if (absent || m.source !== "GEM_WALLET_MSG_REQUEST" || m.app !== "gem-wallet") return;
        const repondre = (corps: any) => queueMicrotask(() => { for (const f of [...ecouteurs]) f({ source: w, data: { source: "GEM_WALLET_MSG_RESPONSE", messagedId: m.messageId, ...corps } }); });
        if (m.type === "REQUEST_IS_INSTALLED/V3") return repondre({ isInstalled: true });
        if (m.type === "REQUEST_GET_ADDRESS/V3") { assert.equal(m.payload.url, "http://127.0.0.1:8092"); return repondre({ result: { address: moi } }); }
        if (m.type === "REQUEST_GET_NETWORK/V3") return repondre({ result: { network: reseauGem, websocket: "wss://s.altnet.rippletest.net:51233", chain: "XRPL" } });
        if (m.type === "REQUEST_SEND_PAYMENT/V3") {
          if (refuser) return repondre({ result: undefined });
          envois.push(m.payload);
          const hash = String(txs.length + 1).padStart(64, "C");
          txs.push({ TransactionType: "Payment", Account: moi, Destination: m.payload.destination, Amount: m.payload.amount, hash,
            Memos: m.payload.memos.map((x: any) => ({ Memo: { MemoType: x.memo.memoType, MemoData: x.memo.memoData, MemoFormat: x.memo.memoFormat } })),
            meta: { TransactionResult: echec ? "tecNO_DST_INSUF_XRP" : "tesSUCCESS" } });
          return repondre({ result: { hash } });
        }
      },
    };
    globalThis.fetch = (async (u: string, init: any) => {
      assert.equal(String(u), R.rpc);
      const { method, params: [p] } = JSON.parse(init.body);
      if (method === "account_info") return Response.json({ result: p.account === moi ? { account_data: { Account: moi, Balance: String(solde), OwnerCount: 0 } } : { error: "actNotFound" } });
      if (method === "account_tx") { http.historique++; return Response.json({ result: { transactions: pages(p.account) } }); }
      if (method === "tx") { const t = txs.find((x) => x.hash === p.transaction); return Response.json({ result: t ? { ...t, validated: true } : { error: "txnNotFound" } }); }
      throw new Error("méthode inattendue " + method);
    }) as typeof fetch;
    const pf: any = M.creerPortefeuille({ reseau: R, fenetre: w } as any);
    pf.pas = 0; pf.WS = ws === "sans" ? false : FauxWS; pf.delaiWs = 50;
    return { p: pf, txs, envois, ouverts, http };
  }
  it("GemWallet signe ; le nœud rend la note ; les autres comptes sont ignorés", async () => {
    const { p, txs, envois, ouverts, http } = monde();
    assert.equal(await p.adresseSiConnecte(), null);
    const etats: string[] = [];
    const r = await p.enregistrer(point({ signature: SIG }), (e: string) => etats.push(e));
    // l'historique se lit par WebSocket sur le nœud qui garde tout ; le nœud HTTP (une heure de registres) n'est pas interrogé
    assert.deepEqual([...new Set(ouverts)], [R.ws[0]]); assert.equal(http.historique, 0);
    assert.deepEqual(await p.lire(autre), []); // compte jamais activé : actNotFound, donc aucune note
    assert.deepEqual(etats, ["connexion", "preparation", "signature", "attente"]);
    assert.equal(envois.length, 1); assert.equal(envois[0].destination, XR.PUITS); assert.equal(envois[0].amount, "1");
    assert.deepEqual({ numero: r.numero, compte: r.compte }, { numero: 1, compte: moi });
    assert.equal(r.lien, "https://testnet.xrpl.org/transactions/" + r.hash);
    assert.equal(await p.adresseSiConnecte(), moi);
    assert.deepEqual(await p.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    txs.push({ ...txs[0], hash: "D".repeat(64), Account: autre });
    assert.equal((await p.verifier(moi, point())).etat, "identique");
    assert.equal((await p.enregistrer(point({ empreinte: E2 }))).numero, 2);
    assert.deepEqual(await p.verifier(moi, point()), { etat: "modifiee", ancienne: 1, nombre: 2 });
  });
  it("refus : refuse ; pas de XRP : pasAssez ; réseau principal : mauvaisReseau ; pas de GemWallet : sansPortefeuille ; échec : chaine", async () => {
    for (const [o, code, n] of [[{ refuser: true }, "refuse", 0], [{ solde: 1_000_500 }, "pasAssez", 0], [{ reseauGem: "Mainnet" }, "mauvaisReseau", 0], [{ absent: true }, "sansPortefeuille", 0], [{ echec: true }, "chaine", 1]] as const) {
      const m = monde(o as any);
      await assert.rejects(m.p.enregistrer(point()), (e: any) => e.code === code, code);
      assert.equal(m.envois.length, n, code);
    }
  });
  it("historique : le premier nœud ne répond pas, le second est interrogé", async () => {
    assert.deepEqual(R.ws, ["wss://s.altnet.rippletest.net:51233", "wss://clio.altnet.rippletest.net:51233"]);
    const { p, ouverts, http } = monde({ ws: "premier" });
    assert.equal((await p.enregistrer(point({ signature: SIG }))).numero, 1);
    assert.deepEqual(await p.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    assert.ok(ouverts.includes(R.ws[0]) && ouverts.includes(R.ws[1])); assert.equal(http.historique, 0);
  });
  it("historique : aucun nœud ne répond → erreur « chaine », jamais « aucune sauvegarde » ; le nœud HTTP n'est pas interrogé à la place", async () => {
    const { p, http } = monde({ ws: "tous" });
    assert.equal((await p.enregistrer(point({ signature: SIG }))).numero, 1); // l'envoi n'est pas bloqué par la lecture
    await assert.rejects(p.verifier(moi, point()), (e: any) => e.code === "chaine" && /historique injoignable/.test(e.message));
    await assert.rejects(p.lire(moi), (e: any) => e.code === "chaine");
    assert.equal(http.historique, 0);
  });
  it("historique : sans WebSocket, ou catalogue sans « ws », le JSON-RPC sert comme avant", async () => {
    const a = monde({ ws: "sans" });
    await a.p.enregistrer(point({ signature: SIG }));
    assert.deepEqual(await a.p.verifier(moi, point()), { etat: "identique", nombre: 1, signature: SIG });
    assert.ok(a.http.historique > 0); assert.equal(a.ouverts.length, 0);
    const b = monde();
    b.p.reseau = { ...R, ws: undefined };
    await b.p.enregistrer(point({ signature: SIG }));
    assert.equal((await b.p.verifier(moi, point())).etat, "identique");
    assert.ok(b.http.historique > 0); assert.equal(b.ouverts.length, 0);
  });
  it("commandeWs : résultat, erreur du nœud, nœud muet, connexion refusée, réponse d'une autre demande ignorée", async () => {
    const faux = (comportement: string) => class {
      onopen: any; onmessage: any; onerror: any; onclose: any; ferme = false;
      constructor(_url: string) {
        if (comportement === "exception") throw new Error("adresse refusée");
        queueMicrotask(() => (comportement === "refus" ? this.onerror?.({}) : comportement === "ferme" ? this.onclose?.({}) : this.onopen?.()));
      }
      send(texte: string) {
        const d = JSON.parse(texte);
        assert.deepEqual([d.id, d.command, d.account], [1, "account_tx", moi]);
        if (comportement === "muet") return;
        const dire = (o: any) => queueMicrotask(() => this.onmessage?.({ data: typeof o === "string" ? o : JSON.stringify(o) }));
        if (comportement === "bruit") { dire("pas du json"); dire({ id: 7, status: "success", result: { transactions: ["autre"] } }); }
        dire(comportement === "erreur" ? { id: 1, status: "error", error: "actNotFound" } : { id: 1, status: "success", result: { transactions: [] } });
      }
      close() { this.ferme = true; }
    } as any;
    const u = "wss://exemple.invalid";
    assert.deepEqual(await XR.commandeWs(u, "account_tx", { account: moi }, { WS: faux("ok") }), { transactions: [] });
    assert.deepEqual(await XR.commandeWs(u, "account_tx", { account: moi }, { WS: faux("bruit") }), { transactions: [] });
    assert.deepEqual(await XR.commandeWs(u, "account_tx", { account: moi, id: 9, command: "autre" }, { WS: faux("ok") }), { transactions: [] }); // id et command ne se remplacent pas
    assert.deepEqual(await XR.commandeWs(u, "account_tx", { account: moi }, { WS: faux("erreur") }), { error: "actNotFound" });
    await assert.rejects(XR.commandeWs(u, "account_tx", { account: moi }, { WS: faux("muet"), delai: 20 }), /délai dépassé/);
    await assert.rejects(XR.commandeWs(u, "account_tx", { account: moi }, { WS: faux("refus") }), /connexion impossible/);
    await assert.rejects(XR.commandeWs(u, "account_tx", { account: moi }, { WS: faux("ferme") }), /connexion fermée/);
    await assert.rejects(XR.commandeWs(u, "account_tx", { account: moi }, { WS: faux("exception") }), /adresse refusée/);
  });
});
