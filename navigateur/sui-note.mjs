// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Sui (TEST) : la note de sauvegarde dans une transaction du joueur, sans dépendance.
// Une transaction programmable, une seule commande : 0x1::string::utf8(note). La note (texte) est une entrée « pure »
// (BCS vector<u8> : longueur ULEB128 + octets) ; le String rendu est simplement jeté. Rien ne bouge sur le compte,
// seuls les frais partent. Relue sans clé par l'API GraphQL publique (transactions envoyées par le compte qui
// appellent 0x1::string::utf8).
// Signée par le portefeuille du joueur (Slush, ex-Sui Wallet) via le Wallet Standard (événements de page),
// réécrit ici d'après @wallet-standard/app et @mysten/wallet-standard. Le portefeuille complète le gaz.

export const CHAINE_TEST = "sui:testnet";
export const FONCTION_NOTE = "0x1::string::utf8";
const PAQUET_1 = "0x" + "0".repeat(63) + "1";

export const adresseSuiValide = (a) => /^0x[0-9a-f]{64}$/.test(String(a ?? ""));
export const base64 = (o) => { let s = ""; for (const b of o) s += String.fromCharCode(b); return btoa(s); };
export const deBase64 = (s) => Uint8Array.from(atob(String(s ?? "")), (c) => c.charCodeAt(0));

/** texte → octets BCS d'un vector<u8> (longueur ULEB128 puis octets), en base64 */
export function pureNote(texte) {
  const o = new TextEncoder().encode(texte);
  const l = [];
  let n = o.length;
  do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; l.push(b); } while (n);
  return base64(Uint8Array.from([...l, ...o]));
}
/** base64 d'une entrée pure vector<u8> → texte, ou null */
export function lirePureNote(b64) {
  let o;
  try { o = deBase64(b64); } catch { return null; }
  let n = 0, decal = 0, i = 0;
  for (;; i++) {
    if (i >= o.length || i > 4) return null;
    n |= (o[i] & 0x7f) << decal; decal += 7;
    if (!(o[i] & 0x80)) { i++; break; }
  }
  if (o.length - i !== n) return null;
  try { return new TextDecoder("utf-8", { fatal: true }).decode(o.subarray(i)); } catch { return null; }
}

/** la transaction au format JSON v2 du SDK Sui (Transaction.toJSON) ; le portefeuille complète le gaz */
export function transactionSui({ expediteur, note }) {
  if (!adresseSuiValide(expediteur)) throw new Error("adresse Sui invalide");
  return JSON.stringify({
    version: 2, sender: expediteur, expiration: null,
    gasData: { budget: null, price: null, owner: null, payment: null },
    inputs: [{ $kind: "Pure", Pure: { bytes: pureNote(note) } }],
    commands: [{ $kind: "MoveCall", MoveCall: { package: PAQUET_1, module: "string", function: "utf8", typeArguments: [], arguments: [{ $kind: "Input", Input: 0, type: "pure" }] } }],
  });
}

/** Wallet Standard côté page : rend la liste des portefeuilles annoncés (ceux déjà chargés et ceux qui arrivent) */
export function portefeuillesStandard(w = globalThis) {
  if (w.__aeloraWallets) return w.__aeloraWallets.liste();
  const trouves = new Set();
  const api = Object.freeze({ register: (...ws) => { for (const x of ws) trouves.add(x); return () => { for (const x of ws) trouves.delete(x); }; }, get: () => [...trouves] });
  w.addEventListener?.("wallet-standard:register-wallet", (e) => { try { e.detail?.(api); } catch { /* portefeuille fautif */ } });
  w.dispatchEvent?.(new w.CustomEvent("wallet-standard:app-ready", { detail: api }));
  w.__aeloraWallets = { liste: () => [...trouves] };
  return [...trouves];
}
