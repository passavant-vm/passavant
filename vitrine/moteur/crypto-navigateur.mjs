// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Remplace node:crypto dans le navigateur : seulement createHash("sha256" | "sha512"), synchrone (@noble/hashes).
import { sha256, sha512 } from "@noble/hashes/sha2";
const ALGOS = { sha256, sha512 };
const octets = (x) => (typeof x === "string" ? new TextEncoder().encode(x) : new Uint8Array(x.buffer ?? x, x.byteOffset ?? 0, x.byteLength ?? x.length));
export function createHash(nom) {
  const f = ALGOS[nom];
  if (!f) throw new Error(`hachage ${nom} absent de la vitrine`);
  const h = f.create();
  const o = {
    update(x) { h.update(octets(x)); return o; },
    digest(enc) { const d = globalThis.Buffer.from(h.digest()); return enc ? d.toString(enc) : d; },
  };
  return o;
}
export default { createHash };
