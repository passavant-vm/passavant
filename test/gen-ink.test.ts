// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Polkadot (ink! 5). La chaîne d'outils est optionnelle :
//   PIVOT_INK=1 node --test test/gen-ink.test.ts
// Avec le drapeau : les projets générés sont compilés par `cargo contract check` (chaîne 1.85.0,
// CARGO_NET_OFFLINE=true, jamais de réseau). Sans drapeau, ces essais sont sautés, ils n'échouent pas.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import { generateInk } from "../src/gen-ink.ts";
import { PIVOT_VERSION, type Entrypoint, type Expr, type PivotModule, type Stmt, type Type } from "../src/ir.ts";
import { validate } from "../src/validate.ts";
import { calc, vault } from "./corpus.ts";
import { atelier } from "./fixture-atelier.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256 } from "./fixture-int256.ts";
import { compteur, fiches, soldes } from "./fixture-petit.ts";
import { wrapping } from "./fixture-wrap.ts";

const tools = process.env.PIVOT_INK === "1";
const skip = tools ? false : "PIVOT_INK=1 pour compiler les contrats générés";
const T = { timeout: 3_600_000, skip };
const target = process.env.PIVOT_INK_GEN_TARGET ?? path.join(os.tmpdir(), "pivot-ink-gen-target");

const u8: Type = { k: "uint", bits: 8 };
const u64: Type = { k: "uint", bits: 64 };
const i64: Type = { k: "int", bits: 64 };
const v = (name: string): Expr => ({ k: "var", name });
const n = (value: number | string, type: Type = u64): Expr => ({ k: "lit", type, value: String(value) });
const st = (state: string): Expr => ({ k: "stateVal", state });
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });

function mod(over: Partial<PivotModule> & Pick<PivotModule, "name" | "state" | "entrypoints">): PivotModule {
  return { pivot: PIVOT_VERSION, source: { chain: "pivot" }, types: [], keyFns: [], events: [], errors: [], consts: [], notes: [], warnings: [], ...over };
}
/** Un module d'un seul point d'entrée, sur un état `total: u64`, `petit: u8`, `qui: address`. */
const one = (ep: Partial<Entrypoint> & { body: Stmt[] }): PivotModule =>
  mod({
    name: "essai",
    state: [
      { name: "total", layout: "value", value: u64 },
      { name: "petit", layout: "value", value: u8 },
      { name: "qui", layout: "value", value: { k: "address" } },
    ],
    entrypoints: [{ name: "f", params: [], ...ep }],
  });

/** `cargo contract check` hors ligne, comme le juge du lecteur 28 (src/run-original.ts). */
function inkCheck(files: Record<string, string>, dir: string): string | undefined {
  fs.rmSync(dir, { recursive: true, force: true });
  for (const [f, c] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), c);
  }
  fs.mkdirSync(target, { recursive: true });
  const r = spawnSync("rustup", ["run", process.env.PIVOT_INK_TOOLCHAIN ?? "1.85.0", "cargo", "contract", "check"], {
    cwd: dir,
    encoding: "utf8",
    maxBuffer: 64 << 20,
    timeout: 3_000_000,
    env: { ...process.env, CARGO_TARGET_DIR: target, CARGO_NET_OFFLINE: "true" },
  });
  if (r.error) return `cargo contract check n'a pas pu être lancé : ${r.error.message}`;
  return r.status === 0 ? undefined : `${r.stdout ?? ""}\n${r.stderr ?? ""}`.replace(/\x1b\[[0-9;]*m/g, "").slice(-4000);
}

describe("génération Polkadot (ink! 5)", () => {
  it("petit compteur : tout est traduit, chaque calcul dans SON type, chaque erreur nommée", () => {
    const m = compteur();
    assert.deepEqual(validate(m), []);
    const p = generateInk(m);
    assert.deepEqual([p.stats.entrypoints, p.stats.blocked, p.stats.blockedNames], [12, 0, []]);
    const src = p.files["src/lib.rs"]!;
    for (const f of ["Cargo.toml", "src/lib.rs", "PORTING_NOTES.md"]) assert.ok(p.files[f], f);
    assert.match(p.files["Cargo.toml"]!, /ink = \{ version = "=5\.1\.1"/);
    assert.match(src, /#\[ink\(storage\)\]/);
    // un uint8 du pivot est un u8 : 200 + 100 déborde, comme dans la machine de référence
    assert.match(src, /pub petit: u8,/);
    assert.match(src, /\(match \(self\.petit\)\.checked_add\(n\) \{ Some\(v\) => v, None => return Err\(Error::ArithmeticOverflow\) \}\)/);
    assert.match(src, /if d == 0 \{ return Err\(Error::DivisionByZero\) \}/);
    assert.match(src, /return Err\(Error::Zero\)/);
    assert.match(src, /return Err\(Error::TropGrand\)/);
    assert.match(src, /const PLAFOND: u64 = 1000u64;/);
    // `&self` pour une lecture, `&mut self` pour une écriture
    assert.match(src, /#\[ink\(message\)\]\n\s+pub fn lire\(&self\) -> Result<u64, Error>/);
    assert.match(src, /pub fn ajouter\(&mut self, n: u64\) -> Result<\(\), Error>/);
    // une fonction sans `return` final rend Ok(())
    assert.match(src, /self\.ferme = next;\n\s+return Ok\(\(\)\);/);
    assert.doesNotMatch(src, /NotPorted\)\n/);
    assert.deepEqual(p.methods.lire, { method: "lire", mode: "view" });
  });

  it("petite table : Mapping<AccountId, u64>, clé absente = zéro, appelant = env().caller()", () => {
    const p = generateInk(soldes());
    assert.deepEqual(p.stats.blockedNames, []);
    const src = p.files["src/lib.rs"]!;
    assert.match(src, /pub soldes: ink::storage::Mapping<ink::primitives::AccountId, u64>,/);
    assert.match(src, /self\.env\(\)\.caller\(\)/);
    assert.match(src, /\.get\(&\(self\.env\(\)\.caller\(\)\)\)\.unwrap_or\(0\)/);
    assert.match(src, /\.insert\(&\(k\), &\(v\)\);/);
    assert.match(src, /return Err\(Error::Insuffisant\)/);
  });

  it("le séquestre est entièrement bloqué, avec les raisons, et chaque message rend NotPorted", () => {
    const p = generateInk(escrow());
    assert.deepEqual([p.stats.entrypoints, p.stats.blocked], [3, 3]);
    assert.deepEqual(p.stats.blockedNames, ["escrow_create", "escrow_finish", "escrow_cancel"]);
    assert.match(p.stats.reasons.escrow_create!.join(" "), /montant natif joint/);
    const src = p.files["src/lib.rs"]!;
    assert.equal(src.match(/return Err\(Error::NotPorted\)/g)?.length, 3);
    const f = generateInk(fiches());
    assert.equal(f.stats.blocked, f.stats.entrypoints);
  });

  it("ne jamais deviner : ce qui ne se traduit pas fidèlement bloque le point d'entrée", () => {
    const refused: [string, Partial<Entrypoint> & { body: Stmt[] }, RegExp][] = [
      ["largeurs mêlées à l'écriture", { params: [{ name: "a", type: u64 }], body: [{ k: "assign", target: st("petit"), value: bin("+", st("petit"), v("a")) }] }, /uint64 employé comme uint8/],
      ["littéral hors de son type", { body: [{ k: "assign", target: st("petit"), value: n(300) }] }, /littéral 300 hors des bornes de uint8/],
      ["uint256", { params: [{ name: "a", type: { k: "uint", bits: 256 } }], body: [] }, /uint256/],
      ["transfert", { params: [{ name: "a", type: u64 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("a") }] }, /transfert/],
      ["montant joint", { payable: true, body: [] }, /montant natif joint/],
      ["heure", { body: [{ k: "assign", target: st("total"), value: { k: "now" } }] }, /heure du bloc/],
      ["événement", { body: [{ k: "emit", event: "E", args: [] }] }, /événement/],
    ];
    for (const [name, ep, why] of refused) {
      const p = generateInk(one(ep));
      assert.deepEqual(p.stats.blockedNames, ["f"], name);
      assert.match(p.stats.reasons.f!.join(" "), why, name);
      assert.match(p.files["src/lib.rs"]!, /\/\/ TODO\(port\): [^\n]+\n\s+return Err\(Error::NotPorted\)/, name);
    }
  });

  it("compilé pour de vrai : cargo contract check hors ligne des projets générés", T, () => {
    const cases: [string, PivotModule][] = [
      ["compteur", compteur()],
      ["soldes", soldes()],
      ["fiches", fiches()],
      ["sequestre", escrow()],
      ["calculs", calc()],
      ["jetons", vault()],
      ["atelier", atelier()],
      ["int256", signed256()],
      ["wrap", wrapping()],
      ["vide", mod({ name: "vide", state: [], entrypoints: [] })],
    ];
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-ink-gen-check-"));
    try {
      for (const [name, m] of cases) {
        const err = inkCheck(generateInk(m).files, path.join(work, name));
        assert.equal(err, undefined, `${name} ne compile pas :\n${err}`);
      }
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  });
});
