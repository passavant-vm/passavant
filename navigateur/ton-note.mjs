// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// TON (réseau de TEST) sans bibliothèque : la note de sauvegarde en commentaire d'un envoi du joueur à lui-même.
// Le portefeuille (Gram Wallet, Tonkeeper, MyTonWallet…) est joint par sa passerelle TON Connect injectée dans la page
// (window.<id>.tonconnect, protocole 2) ; le jeu ne fait que lui demander d'envoyer 0.01 TON à l'adresse du joueur,
// avec le commentaire (cellule : op 0 sur 32 bits puis le texte, en « serpent » au-delà de 127 octets). Seuls les
// frais partent (~0.005 TON de test). La preuve : le message sortant du portefeuille du joueur, qu'il est seul à
// pouvoir signer ; toncenter rend les commentaires décodés. Pas d'en-tête CORS manquant : pas de relais.

export const PASSERELLES = ["gramwallet", "tonkeeper", "mytonwallet"]; // ordre de préférence (liste officielle TON Connect)
export const RESEAU_TEST = "-3";
export const ADRESSE_BRUTE = /^(-1|0):([0-9a-fA-F]{64})$/;

const hexDe = (o) => [...o].map((x) => x.toString(16).padStart(2, "0")).join("");
const deHex = (h) => Uint8Array.from(String(h).match(/../g) ?? [], (x) => parseInt(x, 16));
const b64 = (o) => { let s = ""; for (const x of o) s += String.fromCharCode(x); return btoa(s); };
const deB64 = (t) => { const s = atob(String(t).replace(/-/g, "+").replace(/_/g, "/")); return Uint8Array.from(s, (c) => c.charCodeAt(0)); };

/** CRC16-CCITT (XMODEM), celui des adresses TON */
export function crc16(o) {
  let c = 0;
  for (const b of o) { c ^= b << 8; for (let i = 0; i < 8; i++) c = ((c & 0x8000) ? (c << 1) ^ 0x1021 : c << 1) & 0xffff; }
  return c;
}
/** "0:hex" → adresse lisible (base64url, 48 caractères) ; non-rebondissante et marquée « test » par défaut */
export function adresseLisible(brute, { test = true, rebond = false } = {}) {
  const m = ADRESSE_BRUTE.exec(String(brute));
  if (!m) throw new Error("adresse TON brute invalide");
  const o = [(rebond ? 0x11 : 0x51) | (test ? 0x80 : 0), Number(m[1]) & 0xff, ...deHex(m[2].toLowerCase())];
  const c = crc16(o);
  return b64(Uint8Array.from([...o, c >> 8, c & 0xff])).replace(/\+/g, "-").replace(/\//g, "_");
}
/** adresse lisible (48 caractères) ou brute → "0:hex" en minuscules, ou null */
export function adresseBrute(a) {
  const t = String(a ?? "");
  if (ADRESSE_BRUTE.test(t)) return t.toLowerCase();
  if (!/^[A-Za-z0-9_+/-]{48}$/.test(t)) return null;
  let o;
  try { o = deB64(t); } catch { return null; }
  if (o.length !== 36) return null;
  const c = crc16(o.subarray(0, 34));
  if (o[34] !== c >> 8 || o[35] !== (c & 0xff)) return null;
  return `${o[1] === 0xff ? -1 : o[1]}:${hexDe(o.subarray(2, 34))}`;
}

/** cellule de commentaire : op 0 puis le texte, 127 octets par cellule au plus, les suivantes en référence */
export function celluleCommentaire(texte) {
  const tout = [0, 0, 0, 0, ...new TextEncoder().encode(String(texte))];
  const morceaux = [];
  for (let i = 0; i < tout.length; i += 127) morceaux.push(tout.slice(i, i + 127));
  let c = null;
  for (let i = morceaux.length - 1; i >= 0; i--) c = { octets: morceaux[i], refs: c ? [c] : [] };
  return c;
}
/** sac de cellules (BOC) d'une racine ; cellules ordinaires, données en octets entiers, sans CRC ni index */
export function boc(racine) {
  const liste = [];
  (function parcourir(c) { liste.push(c); c.refs.forEach(parcourir); })(racine);
  const n = liste.length, taille = n < 256 ? 1 : 2;
  const corps = liste.flatMap((c) => {
    const idx = c.refs.flatMap((r) => { const k = liste.indexOf(r); return taille === 1 ? [k] : [k >> 8, k & 0xff]; });
    return [c.refs.length, c.octets.length * 2, ...c.octets, ...idx];
  });
  const off = corps.length < 256 ? 1 : corps.length < 65536 ? 2 : 3;
  const nb = (x, k) => Array.from({ length: k }, (_, i) => (x >> (8 * (k - 1 - i))) & 0xff);
  return b64(Uint8Array.from([0xb5, 0xee, 0x9c, 0x72, taille, off, ...nb(n, taille), ...nb(1, taille), ...nb(0, taille), ...nb(corps.length, off), ...nb(0, taille), ...corps]));
}
/** relit un BOC produit par boc() → le commentaire (pour les essais) */
export function lireCommentaire(boc64) {
  const o = deB64(boc64);
  if (hexDe(o.subarray(0, 4)) !== "b5ee9c72") throw new Error("pas un BOC");
  const taille = o[4] & 7, off = o[5];
  const nb = (p, k) => { let x = 0; for (let i = 0; i < k; i++) x = x * 256 + o[p + i]; return x; };
  const n = nb(6, taille);
  let p = 6 + 3 * taille + off + taille;
  const cellules = [];
  for (let i = 0; i < n; i++) {
    const r = o[p], l = o[p + 1] / 2;
    cellules.push({ octets: o.subarray(p + 2, p + 2 + l), refs: Array.from({ length: r }, (_, j) => nb(p + 2 + l + j * taille, taille)) });
    p += 2 + l + r * taille;
  }
  const octets = [];
  for (let c = cellules[0]; c; c = c.refs.length ? cellules[c.refs[0]] : null) octets.push(...c.octets);
  if (octets.slice(0, 4).some((x) => x)) throw new Error("pas un commentaire");
  return new TextDecoder().decode(Uint8Array.from(octets.slice(4)));
}

/** la passerelle TON Connect injectée : { id, nom, tc } ou null */
export function passerelle() {
  for (const id of PASSERELLES) {
    const tc = globalThis[id]?.tonconnect;
    if (tc && typeof tc.connect === "function" && typeof tc.send === "function") return { id, nom: tc.deviceInfo?.appName ?? id, tc };
  }
  return null;
}
/** la requête sendTransaction (TON Connect 2) : un message vers soi-même, le commentaire en charge utile */
export function requeteEnvoi({ compte, memo, nanotons = 10_000_000n, maintenant = Date.now() }) {
  if (!ADRESSE_BRUTE.test(String(compte))) throw new Error("adresse TON brute invalide");
  return {
    valid_until: Math.floor(maintenant / 1000) + 600,
    network: RESEAU_TEST,
    from: compte,
    messages: [{ address: adresseLisible(compte, { test: true, rebond: false }), amount: String(nanotons), payload: boc(celluleCommentaire(memo)) }],
  };
}
/** hachage base64 (toncenter) → hex (explorateurs) */
export const hashHex = (h) => (/^[0-9a-f]{64}$/i.test(String(h)) ? String(h).toLowerCase() : hexDe(deB64(h)));
