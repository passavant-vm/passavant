// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Dépose le contrat du journal (near-journal.mjs) sur un compte implicite NEAR testnet neuf, financé par un compte de
// test. Le compte et sa clé : fichier local hors dépôt (droits 600, dossier NEAR_DOSSIER). Relancer
// est sans risque (compte gardé, contrat redéposé à l'identique) : node registre/deposer-near.mjs
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
import { createRequire } from "node:module";
import { wasmJournal } from "./near-journal.mjs";
// les paquets @near-js viennent du dossier d'assemblage Meteor (navigateur/assemblage/meteor : npm install)
const exiger = createRequire(new URL("../navigateur/assemblage/meteor/package.json", import.meta.url));
const paquet = (n) => import(exiger.resolve(n));
const [{ Account }, { JsonRpcProvider }, { KeyPairSigner }, { KeyPair }, { actionCreators }] =
  await Promise.all(["@near-js/accounts", "@near-js/providers", "@near-js/signers", "@near-js/crypto", "@near-js/transactions"].map(paquet));
// NEAR_DOSSIER (défaut ~/.pivot-near, hors dépôt) : journal-near-testnet.json (créé ici) et financeur-near-testnet.json (à fournir)
const DOSSIER = process.env.NEAR_DOSSIER ?? path.join(os.homedir(), ".pivot-near"), FICHIER = path.join(DOSSIER, "journal-near-testnet.json");
fs.mkdirSync(DOSSIER, { recursive: true, mode: 0o700 });
const rpc = new JsonRpcProvider({ url: "https://rpc.testnet.near.org" });
const wasm = wasmJournal();
if (!(await WebAssembly.validate(wasm))) throw new Error("wasm invalide");
let c;
if (fs.existsSync(FICHIER)) c = JSON.parse(fs.readFileSync(FICHIER, "utf8"));
else {
  const k = KeyPair.fromRandom("ed25519");
  const id = Buffer.from(k.getPublicKey().data).toString("hex");
  c = { account_id: id, public_key: k.getPublicKey().toString(), private_key: k.toString() };
  fs.writeFileSync(FICHIER, JSON.stringify(c, null, 2), { mode: 0o600 });
  console.log("compte du journal créé :", id);
}
const v = JSON.parse(fs.readFileSync(path.join(DOSSIER, "financeur-near-testnet.json"), "utf8"));
const financeur = new Account(v.account_id, rpc, new KeyPairSigner(KeyPair.fromString(v.private_key)));
const journal = new Account(c.account_id, rpc, new KeyPairSigner(KeyPair.fromString(c.private_key)));
const solde = async (id) => { try { return BigInt((await rpc.viewAccount({ accountId: id, blockQuery: { finality: "final" } })).amount); } catch { return 0n; } };
if ((await solde(c.account_id)) < 10n ** 22n) {
  const r = await financeur.transfer({ receiverId: c.account_id, amount: 3n * 10n ** 22n }); // 0.03 NEAR de test
  console.log("financé :", r.transaction.hash);
}
const d = await journal.deployContract(wasm);
console.log("contrat déposé :", d.transaction.hash);
const essai = await journal.signAndSendTransaction({ receiverId: c.account_id, actions: [actionCreators.functionCall("inscrire", new TextEncoder().encode("aelora:sauve:essai"), 10n ** 13n, 0n)] });
const logs = (essai.receipts_outcome ?? []).flatMap((o) => o.outcome.logs);
console.log("essai :", essai.transaction.hash, JSON.stringify(logs), Object.keys(essai.status ?? {})[0]);
console.log("contrat du journal :", c.account_id);
