// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Stellar (TEST) : la note de sauvegarde dans une transaction du joueur, sans dépendance.
// Une transaction, deux opérations « manage_data » sur le compte du joueur : la 1re écrit l'entrée
//   nom    = "aelora:sauve:1:<jeu>:<emplacement>:<chapitre>"   (64 octets au plus)
//   valeur = empreinte (32 octets) [+ signature (32 octets)]   (64 octets au plus)
// la 2de l'efface aussitôt : rien ne reste dans le compte (ni réserve bloquée), mais les deux opérations restent dans
// l'historique, que Horizon rend sans clé (/accounts/<compte>/operations). Seuls les frais partent (~0.00002 XLM).
// Signée dans Freighter, par sa messagerie de page (window.postMessage), réécrite ici d'après @stellar/freighter-api.
import { crc16 } from "./ton-note.mjs";

export const PASSE_TEST = "Test SDF Network ; September 2015";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const VERSION_COMPTE = 6 << 3; // « G… »

/** adresse « G… » → clé publique (32 octets), ou null si la somme de contrôle (CRC16-XMODEM, petit-boutiste) est fausse */
export function cleDeCompte(a) {
  const t = String(a ?? "");
  if (!/^G[A-Z2-7]{55}$/.test(t)) return null;
  const o = [];
  let acc = 0, n = 0;
  for (const c of t) { acc = (acc << 5) | B32.indexOf(c); n += 5; if (n >= 8) { n -= 8; o.push((acc >> n) & 0xff); } }
  if (o.length !== 35 || o[0] !== VERSION_COMPTE) return null;
  const c = crc16(o.slice(0, 33));
  if (o[33] !== (c & 0xff) || o[34] !== c >> 8) return null;
  return Uint8Array.from(o.slice(1, 33));
}
/** clé publique (32 octets) → adresse « G… » */
export function compteDeCle(cle) {
  const o = [VERSION_COMPTE, ...cle], c = crc16(o);
  o.push(c & 0xff, c >> 8);
  let s = "", acc = 0, n = 0;
  for (const b of o) { acc = (acc << 8) | b; n += 8; while (n >= 5) { n -= 5; s += B32[(acc >> n) & 31]; } }
  return s;
}

// ── XDR (RFC 4506) : entiers gros-boutistes, opaques complétés à 4 octets
const u32 = (n) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
const u64 = (n) => { const b = BigInt(n); return [...u32(Number((b >> 32n) & 0xffffffffn)), ...u32(Number(b & 0xffffffffn))]; };
const opaqueVar = (o) => [...u32(o.length), ...o, ...new Array((4 - (o.length % 4)) % 4).fill(0)];
const b64 = (o) => btoa(String.fromCharCode(...o));
const deB64 = (t) => Uint8Array.from(atob(String(t)), (c) => c.charCodeAt(0));

/**
 * l'enveloppe non signée (base64) : compte, séquence (celle du compte + 1), frais (stroops, pour les deux opérations),
 * échéance (secondes), nom et valeur de l'entrée
 */
export function enveloppeNote({ compte, sequence, frais, echeance, nom, valeur }) {
  const cle = cleDeCompte(compte);
  if (!cle) throw new Error("compte Stellar invalide");
  const n = new TextEncoder().encode(nom);
  if (n.length < 1 || n.length > 64) throw new Error("nom de donnée invalide");
  if (valeur.length < 1 || valeur.length > 64) throw new Error("valeur invalide");
  const tx = [
    ...u32(0), ...cle, // MuxedAccount : KEY_TYPE_ED25519
    ...u32(frais), ...u64(BigInt(sequence)),
    ...u32(1), ...u64(0), ...u64(echeance), // PRECOND_TIME : [0, échéance]
    ...u32(0), // MEMO_NONE
    ...u32(2),
    ...u32(0), ...u32(10), ...opaqueVar([...n]), ...u32(1), ...opaqueVar([...valeur]), // MANAGE_DATA : écrit
    ...u32(0), ...u32(10), ...opaqueVar([...n]), ...u32(0), // MANAGE_DATA : efface
    ...u32(0), // ext
  ];
  return b64(Uint8Array.from([...u32(2), ...tx, ...u32(0)])); // ENVELOPE_TYPE_TX, sans signature
}

/** la messagerie de Freighter (page ↔ extension) ; delai : réponse par défaut (null) si l'extension ne répond pas */
export function messagerieFreighter(type, extra = {}, delai = 0) {
  return new Promise((ok) => {
    const id = Date.now() + Math.random();
    let minuteur;
    const fin = (d) => { globalThis.removeEventListener("message", ecoute); clearTimeout(minuteur); ok(d); };
    const ecoute = (e) => {
      if (e.source !== globalThis.window || e.data?.source !== "FREIGHTER_EXTERNAL_MSG_RESPONSE") return;
      if (e.data.messagedId !== id && e.data.messageId !== id) return;
      fin(e.data);
    };
    globalThis.addEventListener("message", ecoute);
    if (delai) minuteur = setTimeout(() => fin(null), delai);
    globalThis.postMessage({ source: "FREIGHTER_EXTERNAL_MSG_REQUEST", messageId: id, type, ...extra }, globalThis.location.origin);
  });
}
export { b64 as base64Stellar, deB64 as deBase64Stellar };
