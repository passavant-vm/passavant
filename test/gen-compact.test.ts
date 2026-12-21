// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Compact (Midnight) : sous-ensemble déclaré (ledger Uint/Boolean, circuits
// simples), le reste bloqué avec sa raison.
//   node --test test/gen-compact.test.ts              — sans outil externe
//   PIVOT_MIDNIGHT=1 node --test test/gen-compact.test.ts — compile en plus avec compactc (hors ligne)
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import { generateCompact } from "../src/gen-compact.ts";
import { validate } from "../src/validate.ts";
import type { PivotModule } from "../src/ir.ts";

const tools = process.env.PIVOT_MIDNIGHT === "1";
const T = { timeout: 600_000, skip: tools ? false : "PIVOT_MIDNIGHT=1 pour compiler avec compactc" };

const compteur = (): PivotModule => ({
  pivot: "0.1" as const,
  name: "compteur",
  source: { chain: "evm", framework: "solidity" },
  types: [],
  state: [{ name: "count", layout: "value", value: { k: "uint", bits: 64 } }],
  keyFns: [],
  events: [],
  errors: [{ name: "TooMuch" }],
  consts: [],
  entrypoints: [
    {
      name: "increment",
      params: [{ name: "n", type: { k: "uint", bits: 64 } }],
      returns: { k: "uint", bits: 64 },
      body: [
        { k: "require", cond: { k: "bin", op: "<", l: { k: "var", name: "n" }, r: { k: "lit", type: { k: "uint", bits: 64 }, value: "101" } }, error: "TooMuch" },
        { k: "assign", target: { k: "stateVal", state: "count" }, value: { k: "var", name: "n" } },
        { k: "return", value: { k: "stateVal", state: "count" } },
      ],
    },
  ],
  notes: [],
  warnings: [],
});

const avecMap = (): PivotModule => ({
  ...compteur(),
  name: "registre",
  state: [{ name: "solde", layout: "map", key: { k: "address" }, value: { k: "uint", bits: 64 } }],
});

describe("génération Compact (Midnight)", () => {
  it("compteur : ledger Uint<64>, circuit init + export circuit traduits", () => {
    const m = compteur();
    assert.deepEqual(validate(m), []);
    const p = generateCompact(m);
    const src = p.files["compteur.compact"]!;
    assert.match(src, /module Compteur \{/);
    assert.match(src, /ledger count: Uint<64>;/);
    assert.match(src, /circuit init\(\): Uint<64>/);
    assert.match(src, /export circuit increment\(n: Uint<64>\): Uint<64>/);
    assert.match(src, /assert\(\(n < 101\), "TooMuch"\);/);
    assert.deepEqual(p.stats.translatedNames, ["increment"]);
    assert.deepEqual(p.stats.blockedNames, []);
  });

  it("un état map bloque le point d'entrée avec sa raison", () => {
    const p = generateCompact(avecMap());
    assert.deepEqual(p.stats.blockedNames, ["increment"]);
    assert.match(p.stats.reasons["increment"]![0]!, /layout map/);
  });

  it("compilé pour de vrai par compactc (hors ligne)", T, () => {
    const bin = process.env.PIVOT_MIDNIGHT_COMPACTC ?? path.join(os.homedir(), ".cache/pivot-tools/midnight/toolchain/versions/0.37.0/x86_64-unknown-linux-musl/compactc.bin");
    if (!fs.existsSync(bin)) throw new Error(`compactc introuvable : ${bin}`);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-compact-gen-"));
    try {
      const src = path.join(dir, "compteur.compact");
      fs.writeFileSync(src, generateCompact(compteur()).files["compteur.compact"]!);
      const r = spawnSync(bin, [src, path.join(dir, "out")], { encoding: "utf8", maxBuffer: 32 << 20, timeout: 600_000 });
      assert.equal(r.status, 0, `${r.stdout ?? ""}\n${r.stderr ?? ""}`.slice(-4000));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
