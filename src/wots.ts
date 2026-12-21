// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Signature à usage unique à base de hachage (Winternitz), résistante à un ordinateur quantique :
// sa sûreté ne repose que sur SHA-256. C'est la référence hors chaîne ; les interpréteurs
// (opcode OTSV) font le même calcul.
//
//   n = 32 octets, w = 16 : 64 chiffres pour l'empreinte du message (quartets, poids fort d'abord),
//   3 chiffres de contrôle (somme des 15 − chiffre, sur 12 bits, poids fort d'abord) : 67 chaînes.
//   Un pas de la chaîne i au rang j : F(x, i, j) = SHA-256(x ‖ i ‖ j), i et j sur un octet.
//   Secret de la chaîne i : SHA-256(graine ‖ i). Bout de chaîne : 15 pas depuis le secret.
//   Clé publique : SHA-256(bouts de chaîne mis bout à bout).
//   Signature : pour chaque chaîne, le secret avancé de « chiffre » pas (67 mots de 32 octets).
//
// UNE CLÉ NE SIGNE QU'UN MESSAGE. Signer deux messages avec la même graine révèle de quoi en
// forger d'autres : le programme doit remplacer la clé à chaque usage.
import { createHash } from "node:crypto";

export const OTS_CHAINS = 67;
const sha = (...parts: Uint8Array[]): Buffer => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
const bytes = (hex: string): Buffer => {
  const b = Buffer.from(hex.replace(/^0x/, "").padStart(64, "0"), "hex");
  if (b.length !== 32) throw new Error("mot de 32 octets attendu");
  return b;
};
const hex = (b: Uint8Array): string => `0x${Buffer.from(b).toString("hex")}`;

/** SHA-256 de mots de 32 octets mis bout à bout (même calcul que `hash` dans un programme pivot). */
export function hashWords(words: string[]): string {
  return hex(sha(...words.map(bytes)));
}

function digits(message: string): number[] {
  const d: number[] = [];
  for (const b of bytes(message)) d.push(b >> 4, b & 15);
  const sum = d.reduce((s, x) => s + 15 - x, 0);
  return [...d, (sum >> 8) & 15, (sum >> 4) & 15, sum & 15];
}
function walk(x: Buffer, chain: number, from: number, to: number): Buffer {
  for (let j = from; j < to; j++) x = sha(x, Uint8Array.of(chain, j));
  return x;
}
const secret = (seed: string, i: number): Buffer => sha(bytes(seed), Uint8Array.of(i));

/** Clé publique (32 octets) de la graine secrète. */
export function otsPublicKey(seed: string): string {
  return hex(sha(...Array.from({ length: OTS_CHAINS }, (_, i) => walk(secret(seed, i), i, 0, 15))));
}
/** Signature (67 mots) de `message` (32 octets). Une graine ne signe qu'une fois. */
export function otsSign(seed: string, message: string): string[] {
  return digits(message).map((d, i) => hex(walk(secret(seed, i), i, 0, d)));
}
export function otsVerify(key: string, message: string, sig: string[]): boolean {
  if (sig.length !== OTS_CHAINS) return false;
  const ends = digits(message).map((d, i) => walk(bytes(sig[i]), i, d, 15));
  return hex(sha(...ends)) === hex(bytes(key));
}
