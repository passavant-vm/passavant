// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Passavant — ce que la vitrine exécute dans le navigateur : la machine de référence (src/vm.ts, via src/scenario.ts),
// le compilateur en code d'octets (src/bytecode.ts) et le registre de sauvegardes (registre/registre.ts).
// Assemblé par vitrine/construire.mjs en vitrine/moteur.js. Aucun appel réseau.
export { registre, EMPLACEMENTS, JEUX, HISTORIQUE } from "../../registre/registre.ts";
export { runOnVm } from "../../src/scenario.ts";
export { compileProgram } from "../../src/bytecode.ts";
export { validate } from "../../src/validate.ts";
import { sha256 } from "@noble/hashes/sha2";
/** SHA-256 d'un texte (UTF-8) → "0x" + 64 hexadécimaux */
export const empreinteTexte = (t: string): string => "0x" + Array.from(sha256(new TextEncoder().encode(t)), (b) => b.toString(16).padStart(2, "0")).join("");
