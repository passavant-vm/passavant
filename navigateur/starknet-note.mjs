// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Starknet (TEST, Sepolia) : la note de sauvegarde dans l'événement d'un mini-contrat à nous, sans dépendance.
// Starknet n'a ni mémo ni appel public qui accepte des données libres sans effet : le contrat NoteAelora (Cairo, ~10 lignes,
// source dans contracts/note-starknet/src/lib.cairo) ne stocke rien et ne détient rien ; noter(texte: ByteArray) émet
// seulement l'événement Note { auteur (clé) = l'appelant, texte }. Relu sans clé par starknet_getEvents (RPC public).
// Signé par Ready (ex-Argent X) ou Braavos via l'API des portefeuilles Starknet (request({ type: "wallet_…" })).

export const CHAINE_SEPOLIA = "0x534e5f5345504f4c4941"; // "SN_SEPOLIA"
export const SELECTEUR_NOTE = "0xfd095ee276ff9f88c60752efdf51c6ab898c80b1e26f04bd96835ca3617524"; // starknet_keccak("Note")
export const SELECTEUR_SOLDE = "0x2e4263afad30923c891518314c3c95dbe830a16874e8abc5777a9a20b54c76e"; // starknet_keccak("balanceOf")
export const JETON_STRK = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";

/** adresse ou felt normalisé (0x + 64 hexadécimaux minuscules), ou null */
export function felt(a) {
  const t = String(a ?? "").toLowerCase();
  return /^0x[0-9a-f]{1,64}$/.test(t) ? "0x" + t.slice(2).padStart(64, "0") : null;
}
const hexCourt = (n) => "0x" + n.toString(16);

/** ByteArray Cairo : [nombre de mots pleins, mots de 31 octets…, mot en cours, longueur du mot en cours] */
export function byteArray(texte) {
  const o = new TextEncoder().encode(texte), mots = [];
  const enFelt = (b) => hexCourt(b.reduce((n, x) => (n << 8n) | BigInt(x), 0n));
  let i = 0;
  for (; i + 31 <= o.length; i += 31) mots.push(enFelt(o.subarray(i, i + 31)));
  const reste = o.subarray(i);
  return [hexCourt(BigInt(mots.length)), ...mots, enFelt(reste), hexCourt(BigInt(reste.length))];
}
export function lireByteArray(felts) {
  try {
    const v = (felts ?? []).map((x) => BigInt(x));
    const n = Number(v[0]);
    if (!(n >= 0) || v.length !== n + 3) return null;
    const octets = [];
    const pousser = (x, long) => { for (let k = long - 1; k >= 0; k--) octets.push(Number((x >> BigInt(8 * k)) & 255n)); };
    for (let k = 1; k <= n; k++) { if (v[k] >> 248n) return null; pousser(v[k], 31); }
    const long = Number(v[n + 2]);
    if (long < 0 || long > 30 || v[n + 1] >> BigInt(8 * long)) return null;
    pousser(v[n + 1], long);
    return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(octets));
  } catch { return null; }
}

/** les portefeuilles Starknet injectés (window.starknet_argentX, window.starknet_braavos, …) qui parlent l'API request() */
export function portefeuillesStarknet(w = globalThis) {
  const vus = new Set(), l = [];
  // Ready / Braavos posent ces propriétés non énumérables : Object.keys ne les voit pas
  const cles = new Set(["starknet_argentX", "starknet_braavos", "starknet", ...Object.getOwnPropertyNames(w).filter((k) => /^starknet(_|$)/.test(k))]);
  for (const cle of cles) {
    const x = w[cle];
    if (x && typeof x.request === "function" && !vus.has(x)) { vus.add(x); l.push({ cle, w: x, nom: String(x.name ?? cle) }); }
  }
  return l;
}
