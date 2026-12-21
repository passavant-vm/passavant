// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Bitcoin Script. Bitcoin n'a PAS de contrats généraux : Script est un langage à
// pile, sans boucle (depuis 2010), sans état persistant entre transactions. Ce générateur écrit donc
// seulement une ENVELOPPE de paiement P2PKH (scriptPubKey OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY
// OP_CHECKSIG) pour le module, à clé déterministe de démonstration, et bloque tous les points
// d'entrée : leur logique n'est pas traduisible en Script. Le juge hors ligne (run-btc) assemble une
// dépense P2PKH complète (scriptSig signé) et la valide avec la mini-VM : voir test/gen-btc.test.ts.
//
// La clé privée de démonstration est sha256("pivot-btc-demo:" + nom du module) : elle ne protège
// rien, elle sert uniquement à signer la dépense de test du juge.
import { SigningKey, sha256, ripemd160 } from "ethers";
import type { PivotModule } from "./ir.ts";

export interface BtcProject {
  files: Record<string, string>;
  contractName: string;
  /** scriptPubKey P2PKH, en hexadécimal */
  scriptPubKeyHex: string;
  /** hash160 de la clé publique compressée de démonstration */
  pubKeyHashHex: string;
  stats: { entrypoints: number; blocked: number; blockedNames: string[]; reasons: Record<string, string[]> };
}

/** Clé privée de démonstration déterministe (NE PROTÈGE RIEN : juge hors ligne uniquement). */
export function demoPrivateKey(moduleName: string): string {
  return sha256("0x" + Buffer.from("pivot-btc-demo:" + moduleName, "utf8").toString("hex"));
}

/** Clé publique compressée (33 octets hex) de la clé de démonstration. */
export function demoPublicKey(moduleName: string): string {
  return SigningKey.computePublicKey(demoPrivateKey(moduleName), true).toLowerCase();
}

/** scriptPubKey P2PKH : OP_DUP OP_HASH160 <20 octets> OP_EQUALVERIFY OP_CHECKSIG. */
export function p2pkhScriptPubKey(moduleName: string): { hex: string; hash160: string } {
  const hash160 = hash160OfPubKey(demoPublicKey(moduleName));
  const hex = "76a914" + hash160 + "88ac"; // OP_DUP OP_HASH160 <push 20> OP_EQUALVERIFY OP_CHECKSIG
  return { hex, hash160 };
}

const BLOCKED_REASON = "Bitcoin Script n'a pas de machine virtuelle générale (pas d'état, pas de boucle) : seule l'enveloppe de paiement P2PKH du module est écrite";

export function generateBtc(m: PivotModule): BtcProject {
  const { hex, hash160 } = p2pkhScriptPubKey(m.name);
  const blockedNames = m.entrypoints.map((e) => e.name);
  const reasons: Record<string, string[]> = Object.fromEntries(blockedNames.map((n) => [n, [BLOCKED_REASON]]));
  const notes = [
    `# ${m.name} — enveloppe Bitcoin Script (P2PKH)`,
    "",
    "Généré par `src/gen-btc.ts` depuis le format pivot. NON AUDITÉ — démo de juge hors ligne.",
    "",
    `- scriptPubKey (hex) : \`${hex}\``,
    `- hash160 de la clé de démonstration : \`${hash160}\``,
    `- Points d'entrée bloqués (${blockedNames.length}) : ${blockedNames.join(", ") || "(aucun)"} — ${BLOCKED_REASON}.`,
    "- Juge : `test/gen-btc.test.ts` signe une dépense P2PKH avec la clé de démonstration et la valide",
    "  avec la mini-VM `src/run-btc.ts` (OP_CHECKSIG secp256k1 réel).",
    "",
  ].join("\n");
  return {
    files: { [`${m.name}.scriptpubkey.hex`]: hex + "\n", [`${m.name}.btc.md`]: notes },
    contractName: m.name,
    scriptPubKeyHex: hex,
    pubKeyHashHex: hash160,
    stats: { entrypoints: m.entrypoints.length, blocked: blockedNames.length, blockedNames, reasons },
  };
}

/** hash160 d'une clé publique compressée hex (réexport pour le juge). */
export function hash160OfPubKey(pubHex: string): string {
  return ripemd160(sha256("0x" + Buffer.from(pubHex.replace(/^0x/, ""), "hex").toString("hex"))).slice(2);
}
