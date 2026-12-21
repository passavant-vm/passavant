// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Le pont entre les jeux et le SDK officiel de Meteor (NEAR) : assemblé par esbuild en navigateur/meteor-near.mjs
// (npm run assembler, dans ce dossier). Les jeux ne chargent ce module qu au clic sur « Payer en NEAR ».
import { MeteorConnect, webpage_local_storage } from "@meteorwallet/sdk";
import { actionCreators } from "@near-js/transactions";

let mc = null, pret = null;

// Le SDK appelle Buffer (de Node) au moment de signer : Buffer.from(octets | texte, "base64" | "hex") et .toString("base64").
// Une petite version navigateur suffit ; posée seulement au premier paiement (avant, d'autres parties du SDK testent
// « typeof Buffer » au chargement et prennent leur chemin navigateur, qu'on garde).
class Octets extends Uint8Array {
  static copie(u) { const b = new Octets(u.length); b.set(u); return b; }
  static from(x, enc) {
    if (typeof x === "string") {
      if (enc === "base64") return Octets.copie(Uint8Array.from(atob(x.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)));
      if (enc === "hex") return Octets.copie(Uint8Array.from(x.match(/../g) ?? [], (h) => parseInt(h, 16)));
      return Octets.copie(new TextEncoder().encode(x));
    }
    if (x instanceof ArrayBuffer) return Octets.copie(new Uint8Array(x));
    if (ArrayBuffer.isView(x)) return Octets.copie(new Uint8Array(x.buffer, x.byteOffset, x.byteLength));
    return Octets.copie(Uint8Array.from(x));
  }
  static isBuffer(x) { return x instanceof Octets; }
  static alloc(n) { return new Octets(n); }
  static allocUnsafe(n) { return new Octets(n); }
  static allocUnsafeSlow(n) { return new Octets(n); }
  static byteLength(s) { return new TextEncoder().encode(String(s)).length; }
  static concat(l) { const b = new Octets(l.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of l) { b.set(x, i); i += x.length; } return b; }
  toString(enc) {
    if (enc === "base64") { let s = ""; for (let i = 0; i < this.length; i += 0x8000) s += String.fromCharCode(...this.subarray(i, i + 0x8000)); return btoa(s); }
    if (enc === "hex") return Array.from(this, (o) => o.toString(16).padStart(2, "0")).join("");
    return new TextDecoder().decode(this);
  }
}
const avecBuffer = () => { if (typeof globalThis.Buffer === "undefined") globalThis.Buffer = Octets; };
async function meteor() {
  if (!mc) { mc = new MeteorConnect(); pret = mc.initialize({ storage: webpage_local_storage }); }
  await pret;
  return mc;
}
/** le compte déjà connecté pour ce réseau (« testnet »), sinon null ; n ouvre rien */
export async function compteConnecte(network) {
  const a = await (await meteor()).getAccount({ blockchain: "near", network });
  return a?.identifier?.accountId ?? null;
}
/** connecte un compte (ouvre Meteor si besoin) → identifiant { blockchain, network, accountId } */
export async function connecter(network) {
  const m = await meteor();
  let a = await m.getAccount({ blockchain: "near", network });
  if (!a) a = await (await m.createAction({ id: "near::sign_in", input: { target: { blockchain: "near", network } } })).promptForExecution();
  return a.identifier;
}
/** un appel de méthode (arguments : un texte, envoyé tel quel) vers receiverId, signé et envoyé par Meteor → { compte, hash }
 *  (sauvegarde sur chaîne : la méthode « inscrire » du contrat du journal) */
export async function appeler({ network, receiverId, methodName, texte, gas = 10n ** 13n, deposit = 0n }) {
  avecBuffer();
  const m = await meteor();
  const cible = await connecter(network);
  const action = await m.createAction({ id: "near::sign_transactions", input: {
    target: cible, useFunctionCallKey: false,
    transactions: [{ receiverId, actions: [actionCreators.functionCall(methodName, new TextEncoder().encode(String(texte)), BigInt(gas), BigInt(deposit))] }],
  } });
  const sorties = await action.promptForExecution();
  const s = Array.isArray(sorties) ? sorties[0] : sorties;
  return { compte: cible.accountId, hash: s?.transaction?.hash ?? s?.transaction_outcome?.id ?? null, statut: s?.status ?? null };
}
/** un virement de yocto (chaîne) vers receiverId, signé et envoyé par Meteor → { compte, hash } */
export async function virer({ network, receiverId, yocto }) {
  avecBuffer();
  const m = await meteor();
  const cible = await connecter(network);
  const action = await m.createAction({ id: "near::sign_transactions", input: {
    target: cible, useFunctionCallKey: false,
    transactions: [{ receiverId, actions: [actionCreators.transfer(BigInt(yocto))] }],
  } });
  const sorties = await action.promptForExecution();
  const s = Array.isArray(sorties) ? sorties[0] : sorties;
  return { compte: cible.accountId, hash: s?.transaction?.hash ?? s?.transaction_outcome?.id ?? null, statut: s?.status ?? null };
}
