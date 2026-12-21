// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Le contrat NEAR du journal des sauvegardes : une seule méthode, « inscrire », qui recopie ses arguments (le mémo
// « aelora:sauve:… ») dans le journal (logs) de la transaction. Rien n'est stocké ; la preuve est la transaction elle-même,
// signée par le joueur (signer_id). Écrit directement en WebAssembly (≈ 140 octets) : pas de chaîne de compilation Rust.
//   node registre/near-journal.mjs > journal.wasm   (ou import { wasmJournal })
const uleb = (n) => { const o = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; o.push(b); } while (n); return o; };
const nom = (s) => { const b = [...new TextEncoder().encode(s)]; return [...uleb(b.length), ...b]; };
const section = (id, contenu) => [id, ...uleb(contenu.length), ...contenu];
const vec = (elements) => [...uleb(elements.length), ...elements.flat()];
const I64 = 0x7e, FONC = 0x60;

export function wasmJournal() {
  const types = vec([
    [FONC, 1, I64, 0],          // 0 : (i64) → ()        input
    [FONC, 1, I64, 1, I64],     // 1 : (i64) → i64       register_len
    [FONC, 2, I64, I64, 0],     // 2 : (i64, i64) → ()   read_register, log_utf8
    [FONC, 0, 0],               // 3 : () → ()           inscrire
  ]);
  const imports = vec([["input", 0], ["register_len", 1], ["read_register", 2], ["log_utf8", 2]].map(([n, t]) => [...nom("env"), ...nom(n), 0x00, t]));
  const corps = [0x00,              // aucune variable locale
    0x42, 0x00, 0x10, 0x00,         // input(0) : les arguments dans le registre 0
    0x42, 0x00, 0x42, 0x00, 0x10, 0x02, // read_register(0, adresse 0)
    0x42, 0x00, 0x10, 0x01, 0x42, 0x00, 0x10, 0x03, // log_utf8(register_len(0), adresse 0)
    0x0b];
  return Uint8Array.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, types), ...section(2, imports), ...section(3, vec([[3]])),
    ...section(5, vec([[0x00, 0x01]])),                       // une page de mémoire (64 Kio), comme un contrat Rust
    ...section(7, vec([[...nom("inscrire"), 0x00, 4], [...nom("memory"), 0x02, 0]])),
    ...section(10, vec([[...uleb(corps.length), ...corps]]))]);
}
if (import.meta.url === `file://${process.argv[1]}`) process.stdout.write(wasmJournal());
