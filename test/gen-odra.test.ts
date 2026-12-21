// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Casper (Odra). La compilation Rust est optionnelle :
//   PIVOT_CARGO=1 [PIVOT_CARGO_LOCK=/chemin/Cargo.lock] npm test
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateOdra } from "../src/gen-odra.ts";
import type { PivotModule } from "../src/ir.ts";
import { escrow } from "./fixture-escrow.ts";

describe("génération Casper (Odra)", () => {
  const p = generateOdra(escrow());
  const src = p.files["src/native_escrow.rs"];

  it("produit un projet Odra complet", () => {
    for (const f of ["Cargo.toml", "Odra.toml", "rust-toolchain.toml", "build.rs", "bin/build_contract.rs", "bin/build_schema.rs", "src/lib.rs", "src/native_escrow.rs", "PORTING_NOTES.md"]) assert.ok(p.files[f], f);
    assert.match(p.files["Odra.toml"], /fqn = "native_escrow::NativeEscrowContract"/);
    assert.match(p.files["Cargo.toml"], /overflow-checks = true/);
    assert.match(p.files["PORTING_NOTES.md"], /Licence du programme d'origine : \*\*MIT\*\*/);
  });

  it("records → Mapping<[u8; 32], Option<T>> ; clés → blake2b", () => {
    assert.match(src, /escrow: Mapping<\[u8; 32\], Option<Escrow>>,/);
    assert.match(src, /pub fn derive_escrow_key\(&self, payer: Address, seq: u32\) -> \[u8; 32\]/);
    assert.match(src, /self\.env\(\)\.hash\(data\)/);
    assert.match(src, /self\.escrow\.set\(&escrow_key, None\);/);
  });

  it("monnaie native : payable à l'entrée, transfer_tokens à la sortie, garde de réentrance", () => {
    assert.match(src, /#\[odra\(payable\)\]\n\s+pub fn escrow_create\(&mut self, payee: Address, seq: u32, finish_after: u64\)/);
    assert.match(src, /#\[odra\(non_reentrant\)\]\n\s+pub fn escrow_finish\(&mut self, escrow_key: \[u8; 32\]\)/);
    assert.match(src, /self\.env\(\)\.transfer_tokens\(&payee, &u256_to_u512\(amount\)\);/);
    assert.match(src, /self\.env\(\)\.get_block_time_secs\(\)/);
  });

  it("un élément opaque bloque la fonction (NotPorted) au lieu d'être deviné", () => {
    assert.match(src, /pub fn escrow_cancel\(&mut self\) \{\n\s+self\.env\(\)\.revert\(Error::NotPorted\);/);
    assert.deepEqual(p.stats, { entrypoints: 3, blocked: 1, blockedNames: ["escrow_cancel"] });
  });

  it("ce que Casper ne sait pas représenter est bloqué, pas approximé", () => {
    const m: PivotModule = escrow();
    m.entrypoints.push({
      name: "weird",
      params: [{ name: "x", type: { k: "int", bits: 128 } }, { name: "to", type: { k: "address" } }],
      body: [
        { k: "let", name: "y", init: { k: "bin", op: "+", l: { k: "var", name: "x" }, r: { k: "lit", type: { k: "int", bits: 128 }, value: "1" } } },
        { k: "transfer", asset: { kind: "native" }, from: { k: "address", expr: { k: "var", name: "to" } }, to: { k: "contract" }, amount: { k: "lit", type: { k: "uint", bits: 64 }, value: "1" } },
      ],
    });
    const q = generateOdra(m);
    assert.ok(q.stats.blockedNames.includes("weird"));
    assert.match(q.files["src/native_escrow.rs"], /TODO\(port\): transfert natif depuis un tiers/);
    assert.match(q.files["PORTING_NOTES.md"], /entier signé de 128 bits/);
  });

  it("octets dynamiques → Bytes (Vec<u8> est refusé par casper-types à l'exécution)", () => {
    const m: PivotModule = escrow();
    m.types[0].fields!.push({ name: "memo", type: { k: "bytes" } });
    assert.match(generateOdra(m).files["src/native_escrow.rs"], /pub memo: Bytes,/);
  });

  it("uint16 est élargi à u32 et signalé", () => {
    const m: PivotModule = escrow();
    m.types[0].fields!.push({ name: "fee_bps", type: { k: "uint", bits: 16 } });
    const q = generateOdra(m);
    assert.match(q.files["src/native_escrow.rs"], /pub fee_bps: u32,/);
    assert.match(q.files["PORTING_NOTES.md"], /uint16 est élargi à u32/);
  });

  /** Écrit le projet, y ajoute le test de comportement Rust, lance `cargo test`. */
  const cargoTest = (files: Record<string, string>, rustTest: string): string => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-odra-"));
    for (const [rel, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), content);
    }
    fs.mkdirSync(path.join(dir, "tests"));
    fs.copyFileSync(new URL(`./odra/${rustTest}`, import.meta.url), path.join(dir, "tests/flow.rs"));
    const lock = process.env.PIVOT_CARGO_LOCK;
    if (lock) fs.copyFileSync(lock, path.join(dir, "Cargo.lock"));
    const env = { ...process.env, CARGO_TARGET_DIR: process.env.PIVOT_CARGO_TARGET ?? path.join(os.tmpdir(), "pivot-odra-target") };
    return execFileSync("cargo", ["test", ...(lock ? ["--offline"] : [])], { cwd: dir, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  };
  const cargoOff = !process.env.PIVOT_CARGO;

  it("compile et se comporte correctement sur la VM de test Odra (PIVOT_CARGO=1)", { skip: cargoOff }, () => {
    assert.match(cargoTest(p.files, "native_escrow_flow.rs"), /test escrow_pays_only_after_the_date \.\.\. ok/);
  });

  // Solana → pivot → Casper, exécuté : les programmes d'exemple de sol2evm.
  const solCli = new URL("../../05-solana-to-evm-porter/src/cli.ts", import.meta.url).pathname;
  const solEx = (n: string) => new URL(`../../05-solana-to-evm-porter/examples/${n}`, import.meta.url).pathname;
  for (const [ex, testName] of [["counter", "counter_keeps_the_rules_of_the_solana_program"], ["vault", "vault_deposit_withdraw_close"]] as const) {
    it(`Solana ${ex} → Casper : compile et garde les règles du programme d'origine (PIVOT_CARGO=1)`, { skip: cargoOff || !fs.existsSync(solCli) }, () => {
      const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "pivot-sol-")), `${ex}.pivot.json`);
      execFileSync(process.execPath, [solCli, "pivot", solEx(ex), "-o", f], { stdio: "ignore" });
      const q = generateOdra(JSON.parse(fs.readFileSync(f, "utf8")) as PivotModule);
      assert.equal(q.stats.blocked, 0);
      assert.match(cargoTest(q.files, `${ex}_flow.rs`), new RegExp(`test ${testName} \\.\\.\\. ok`));
    });
  }

  // XRPL → pivot → Casper, exécuté : séquestre et chèque natifs de dareskro-xrpl.
  const xrplCli = new URL("../../07-xrpl-to-evm-porter/src/cli.ts", import.meta.url).pathname;
  it("XRPL dareskro → Casper : séquestre et chèque gardent leurs règles (PIVOT_CARGO=1)", { skip: cargoOff || !fs.existsSync(xrplCli) }, () => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-xrpl-"));
    execFileSync(process.execPath, [xrplCli, "pivot", new URL("../../07-xrpl-to-evm-porter/examples/dareskro-xrpl", import.meta.url).pathname, "-o", out], { stdio: "ignore" });
    const f = fs.readdirSync(out, { recursive: true }).map(String).find((x) => x.endsWith("dareskro.pivot.json"));
    assert.ok(f, "pivot dareskro introuvable");
    const q = generateOdra(JSON.parse(fs.readFileSync(path.join(out, f), "utf8")) as PivotModule);
    // un paramètre « amount » d'une fonction payable serait écrasé par le montant joint : il est renommé
    assert.match(q.files["src/dareskro.rs"], /amount_arg: U256/);
    const res = cargoTest(q.files, "xrpl_dareskro_flow.rs");
    assert.match(res, /test escrow_is_refunded_only_after_cancel_date \.\.\. ok/);
    assert.match(res, /test check_is_cashed_by_its_destination_only \.\.\. ok/);
  });
});
