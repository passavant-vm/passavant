// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du format pivot : analyseur Rust, conversion, validation, génération Solidity.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { compileSolidity } from "../../05-solana-to-evm-porter/src/compile.ts";
import { generateSolidity } from "../src/gen-solidity.ts";
import { escrow } from "./fixture-escrow.ts";
import { Lowerer, type Hooks } from "../src/lower.ts";
import { parseBody, parseExpr } from "../src/rust-ast.ts";
import { validate } from "../src/validate.ts";

describe("analyseur Rust", () => {
  it("découpe un corps Anchor en instructions typées", () => {
    const b = parseBody(`
      require!(amount > 0, VaultError::ZeroAmount);
      let vault = &mut ctx.accounts.vault;
      vault.total = vault.total.checked_add(amount).ok_or(VaultError::Overflow)?;
      emit!(Deposited { owner: vault.owner, amount });
      Ok(())`);
    assert.deepEqual(b.map((s) => s.k), ["expr", "let", "assign", "expr", "expr"]);
  });
  it("ne casse pas sur `<` de comparaison, les tranches [..] et les constructions non prises en charge", () => {
    assert.equal(parseExpr("fee < 10000").k, "bin");
    const b = parseBody(`let s = &[&seeds[..]]; for i in 0..3 { x += i; } let y = 1;`);
    assert.deepEqual(b.map((s) => s.k), ["let", "raw", "let"]);
  });
});

const hooks: Hooks = {
  error: (segs) => (segs[segs.length - 1] === "ZeroAmount" || segs[segs.length - 1] === "Overflow" ? segs[segs.length - 1] : undefined),
  type: (r) => (r === "u64" ? { k: "uint", bits: 64 } : { k: "opaque", text: r }),
};

describe("conversion Rust → pivot", () => {
  it("checked_add + ok_or → affectation vérifiée ; require! → require ; Ok(()) final ignoré", () => {
    const L = new Lowerer({ events: [], types: [], errors: [{ name: "ZeroAmount" }, { name: "Overflow" }], consts: new Set(), params: new Map([["amount", { k: "uint", bits: 64 }], ["total", { k: "uint", bits: 64 }]]) }, hooks);
    L.locals.set("total", { k: "uint", bits: 64 });
    const out = L.stmts(parseBody(`require!(amount > 0, ErrorCode::ZeroAmount); total = total.checked_sub(amount).ok_or(MyErr::Overflow)?; Ok(())`));
    assert.deepEqual(out.map((s) => s.k), ["require", "require", "assign"]);
    assert.equal(out[2].k === "assign" && out[2].op, "-");
    assert.equal(L.opaque, 0);
  });
  it("ce qui n'est pas reconnu devient opaque (jamais deviné)", () => {
    const L = new Lowerer({ events: [], types: [], errors: [], consts: new Set(), params: new Map() }, hooks);
    const out = L.stmts(parseBody(`some_cpi::do_magic(ctx)?; match x { _ => {} }`));
    assert.deepEqual(out.map((s) => s.k), ["opaque", "opaque"]);
  });
});

describe("validation", () => {
  it("accepte un module correct", () => assert.deepEqual(validate(escrow()), []));
  it("signale variables, états, erreurs et events inconnus", () => {
    const m = escrow();
    m.entrypoints[1].body.push({ k: "require", cond: { k: "var", name: "ghost" }, error: "Nope" }, { k: "emit", event: "Missing", args: [] }, { k: "delete", state: "nope", key: { k: "var", name: "escrow_key" } });
    const msgs = validate(m).map((i) => i.message).join(" | ");
    assert.match(msgs, /variable inconnue « ghost »/);
    assert.match(msgs, /erreur inconnue « Nope »/);
    assert.match(msgs, /event inconnu « Missing »/);
    assert.match(msgs, /« nope » n'est pas un état records/);
  });
});

describe("génération Solidity", () => {
  const src = generateSolidity(escrow(), { contractName: "NativeEscrow" });
  it("compile (solc 0.8.28, viaIR)", () => {
    const r = compileSolidity("C.sol", src);
    assert.equal(r.ok, true, r.errors.map((e) => e.message).join("\n"));
  });
  it("monnaie native : payable à l'entrée, envoi vérifié à la sortie, garde de réentrance", () => {
    assert.match(src, /function escrowCreate\(address payee, uint32 seq, uint64 finishAfter\) external payable/);
    assert.match(src, /function escrowFinish\(bytes32 escrowKey\) external nonReentrant/);
    assert.match(src, /payable\(payee\)\.call\{value: amount\}\(""\)/);
    assert.match(src, /keccak256\(abi\.encode\(bytes32\("escrow"\), payer, seq\)\)/);
  });
  it("un élément opaque bloque la fonction (revert NotPorted) au lieu d'être deviné", () => {
    assert.match(src, /function escrowCancel\(\) external \{\n\s+revert NotPorted\("escrow_cancel"\)/);
  });
});
