// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Solana : base58 et accès au portefeuille Phantom, pour les notes de sauvegarde (programme Memo).
// Aucune bibliothèque, aucun secret : le portefeuille signe chez l'utilisateur.

export const SYSTEME = "11111111111111111111111111111111";
export const MEMO = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

// ── base58 (alphabet Bitcoin, celui de Solana)
const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function b58enc(octets) {
  const o = Uint8Array.from(octets);
  let n = 0n; for (const b of o) n = n * 256n + BigInt(b);
  let s = ""; while (n > 0n) { s = ALPHABET[Number(n % 58n)] + s; n /= 58n; }
  for (const b of o) { if (b !== 0) break; s = "1" + s; }
  return s;
}
export function b58dec(t) {
  const s = String(t);
  let n = 0n;
  for (const c of s) { const i = ALPHABET.indexOf(c); if (i < 0) throw new Error("base58 invalide"); n = n * 58n + BigInt(i); }
  const o = []; while (n > 0n) { o.unshift(Number(n % 256n)); n /= 256n; }
  for (const c of s) { if (c !== "1") break; o.unshift(0); }
  return Uint8Array.from(o);
}
export const SIGNATURE = /^[1-9A-HJ-NP-Za-km-z]{64,90}$/;
export function adresseValide(a) {
  if (typeof a !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) return false;
  try { return b58dec(a).length === 32; } catch { return false; }
}

/** le fournisseur Solana de Phantom (window.phantom.solana), ou null */
export function phantom() {
  const w = globalThis;
  const p = w.phantom?.solana ?? (w.solana?.isPhantom ? w.solana : null);
  return p && p.isPhantom ? p : null;
}
