// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Aptos (TEST) : la note de sauvegarde dans une transaction du joueur, sans dépendance.
// Le framework Aptos n'a pas de fonction « mémo » : on envoie un script Move de 21 octets, écrit ici à la main, qui
// reçoit la note (vector<u8>) et s'arrête. Rien ne change sur le compte, seuls les frais partent.
// Script : fun main(_note: vector<u8>) {}  — en-tête Move v6, une table SIGNATURES ([] et [vector<u8>]),
// paramètres = signature 1, variables locales = signature 0, code = Ret.
// Relu sans clé par l'API REST publique (/accounts/<compte>/transactions : payload.code.bytecode + arguments).
// Signé par Petra via le Wallet Standard Aptos (AIP-62 : aptos:connect, aptos:network, aptos:signAndSubmitTransaction).

export const SCRIPT_NOTE = Uint8Array.from([0xa1, 0x1c, 0xeb, 0x0b, 6, 0, 0, 0, 1, 5, 0, 4, 0, 1, 0x0a, 2, 0, 1, 0, 1, 2]);
export const SCRIPT_HEX = "0x" + [...SCRIPT_NOTE].map((b) => b.toString(16).padStart(2, "0")).join("");
export const CHAINE_TEST = "aptos:testnet";
export const ID_CHAINE_TEST = 2;

export const hexDe = (o) => "0x" + [...o].map((b) => b.toString(16).padStart(2, "0")).join("");
export function deHex(h) {
  const t = String(h ?? "").replace(/^0x/, "");
  if (t.length % 2 || /[^0-9a-f]/i.test(t)) return null;
  return Uint8Array.from(t.match(/../g) ?? [], (x) => parseInt(x, 16));
}
/** adresse Aptos normalisée (0x + 64 hexadécimaux), ou null */
export function adresseAptos(a) {
  const t = String(a?.toString?.() ?? a ?? "").toLowerCase();
  return /^0x[0-9a-f]{1,64}$/.test(t) ? "0x" + t.slice(2).padStart(64, "0") : null;
}

/** l'argument vector<u8> du script : les octets de la note, qui savent aussi s'écrire en argument de script
 *  (variante U8Vector = 4, puis longueur ULEB128 et octets), comme MoveVector<U8> du SDK Aptos */
export function argumentNote(texte) {
  const o = new TextEncoder().encode(texte);
  Object.defineProperty(o, "serializeForScriptFunction", { value(s) { s.serializeU32AsUleb128(4); s.serializeBytes(o); } });
  Object.defineProperty(o, "serializeForEntryFunction", { value(s) { const t = []; let n = o.length; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; t.push(b); } while (n); s.serializeBytes(Uint8Array.from([...t, ...o])); } });
  Object.defineProperty(o, "serialize", { value(s) { s.serializeBytes(o); } });
  return o;
}

/** transaction rendue par l'API REST → texte de la note, ou null si ce n'est pas notre script */
export function lireNoteAptos(t) {
  const p = t?.payload;
  if (p?.type !== "script_payload" || String(p.code?.bytecode ?? "").toLowerCase() !== SCRIPT_HEX) return null;
  if ((p.type_arguments ?? []).length || (p.arguments ?? []).length !== 1) return null;
  const o = deHex(p.arguments[0]);
  if (!o) return null;
  try { return new TextDecoder("utf-8", { fatal: true }).decode(o); } catch { return null; }
}
