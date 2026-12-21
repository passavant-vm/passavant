// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests de la machine de référence (src/vm.ts) : elle définit le comportement d'un module pivot.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { PivotModule, Stmt } from "../src/ir.ts";
import { PivotVM } from "../src/vm.ts";
import { escrow } from "./fixture-escrow.ts";

describe("machine de référence : séquestre natif", () => {
  const start = () => {
    const vm = new PivotVM(escrow());
    vm.fund("alice", 100n);
    vm.time = 500n;
    return vm;
  };
  const create = (vm: PivotVM) => vm.call("escrow_create", { payee: "bob", seq: 7, finish_after: 1000 }, { caller: "alice", value: 30n });

  it("création : l'argent joint passe au contrat et l'enregistrement est écrit", () => {
    const vm = start();
    assert.equal(create(vm).ok, true);
    assert.equal(vm.balanceOf("alice"), 70n);
    assert.equal(vm.balanceOf(vm.self), 30n);
    assert.deepEqual(vm.get("escrow", vm.key("escrow", ["alice", 7n])), { payer: "alice", payee: "bob", amount: 30n, finish_after: 1000n });
  });

  it("un appel qui échoue ne change rien (atomicité)", () => {
    const vm = start();
    create(vm);
    const before = JSON.stringify(vm.snapshot(), (_, v) => (typeof v === "bigint" ? `${v}n` : v));
    assert.deepEqual(create(vm), { ok: false, error: "AlreadyExists" });
    assert.equal(vm.balanceOf("alice"), 70n);
    assert.equal(JSON.stringify(vm.snapshot(), (_, v) => (typeof v === "bigint" ? `${v}n` : v)), before);
  });

  it("libération : refusée avant l'échéance, payée après, avec événement et transfert", () => {
    const vm = start();
    create(vm);
    const key = vm.key("escrow", ["alice", 7n]);
    vm.time = 999n;
    assert.deepEqual(vm.call("escrow_finish", { escrow_key: key }, { caller: "bob" }), { ok: false, error: "TooEarly" });
    vm.time = 1000n;
    const r = vm.call("escrow_finish", { escrow_key: key }, { caller: "bob" });
    assert.deepEqual(r, { ok: true, events: [{ name: "EscrowFinished", args: { payee: "bob", amount: 30n } }], transfers: [{ asset: "native", from: "contract", to: "bob", amount: 30n }] });
    assert.equal(vm.balanceOf("bob"), 30n);
    assert.equal(vm.get("escrow", key), undefined);
    assert.deepEqual(vm.call("escrow_finish", { escrow_key: key }, { caller: "bob" }), { ok: false, error: "NotFound" });
  });

  it("un point d'entrée non payable refuse l'argent joint ; un élément opaque → NotPorted", () => {
    const vm = start();
    assert.deepEqual(vm.call("escrow_finish", { escrow_key: "0x00" }, { caller: "alice", value: 1n }), { ok: false, error: "NotPayable" });
    assert.deepEqual(vm.call("escrow_cancel", {}, { caller: "alice" }), { ok: false, error: "NotPorted" });
    assert.equal(vm.balanceOf("alice"), 100n);
  });

  it("joindre plus que son solde échoue", () => {
    const vm = start();
    assert.deepEqual(vm.call("escrow_create", { payee: "bob", seq: 1, finish_after: 0 }, { caller: "alice", value: 101n }), { ok: false, error: "InsufficientBalance" });
  });
});

describe("machine de référence : règles générales", () => {
  const u64 = { k: "uint", bits: 64 } as const;
  const x = { k: "var", name: "x" } as const;
  const total = { k: "stateVal", state: "total" } as const;
  const mod = (body: Stmt[], more: Partial<PivotModule["entrypoints"][0]> = {}): PivotVM => {
    const m = escrow();
    m.state.push({ name: "total", layout: "value", value: u64 }, { name: "scores", layout: "map", key: { k: "address" }, value: u64 });
    m.entrypoints.push({ name: "f", params: [{ name: "x", type: u64 }, { name: "who", type: { k: "address" } }], body, ...more });
    return new PivotVM(m);
  };
  const run = (vm: PivotVM, xv: bigint | number, opts: { value?: bigint; signers?: string[]; caller?: string } = {}) => vm.call("f", { x: xv, who: "carol" }, { caller: "alice", ...opts });

  it("dépassement d'entier → ArithmeticOverflow (dans les deux sens)", () => {
    const vm = mod([{ k: "assign", target: total, op: "-", value: x }]);
    assert.deepEqual(run(vm, 1), { ok: false, error: "ArithmeticOverflow" });
    const vm2 = mod([{ k: "assign", target: total, value: { k: "bin", op: "+", l: x, r: x } }]);
    assert.deepEqual(run(vm2, (1n << 63n) + 1n), { ok: false, error: "ArithmeticOverflow" });
    assert.equal(run(vm2, 21).ok, true);
    assert.equal(vm2.get("total"), 42n);
  });

  it("l'erreur choisie par le contrat remplace ArithmeticOverflow quand elle est donnée", () => {
    const vm = mod([{ k: "assign", target: total, op: "-", value: x, checked: { error: "TooEarly" } }]);
    assert.deepEqual(run(vm, 1), { ok: false, error: "TooEarly" });
  });

  it("division par zéro ; conversion repliée en complément à deux", () => {
    assert.deepEqual(run(mod([{ k: "assign", target: total, value: { k: "bin", op: "/", l: x, r: total } }]), 5), { ok: false, error: "DivisionByZero" });
    const vm = mod([{ k: "return", value: { k: "cast", to: { k: "uint", bits: 8 }, e: x } }]);
    assert.deepEqual(run(vm, 300), { ok: true, returned: 44n, events: [], transfers: [] });
    const vm2 = mod([{ k: "return", value: { k: "cast", to: { k: "int", bits: 64 }, e: x } }]);
    assert.equal((run(vm2, (1n << 64n) - 1n) as { returned: bigint }).returned, -1n);
  });

  it("map : valeur nulle si jamais écrite ; record absent → RecordMissing", () => {
    const who = { k: "var", name: "who" } as const;
    const vm = mod([{ k: "assign", target: { k: "mapGet", state: "scores", key: who }, op: "+", value: x }]);
    run(vm, 3);
    run(vm, 4);
    assert.equal(vm.get("scores", "carol"), 7n);
    assert.equal(vm.get("scores", "dave"), 0n);
    const rec = { k: "record", state: "escrow", key: { k: "key", fn: "escrow", args: [who, { k: "lit", type: { k: "uint", bits: 32 }, value: "1" }] } } as const;
    assert.deepEqual(run(mod([{ k: "assign", target: { k: "field", of: rec, name: "amount" }, value: { k: "cast", to: { k: "uint", bits: 256 }, e: x } }]), 1), { ok: false, error: "RecordMissing" });
  });

  it("if / else, variables locales et retour anticipé", () => {
    const five = { k: "lit", type: u64, value: "5" } as const;
    const vm = mod([
      { k: "let", name: "y", init: x },
      { k: "if", cond: { k: "bin", op: ">", l: x, r: five }, then: [{ k: "assign", target: { k: "var", name: "y" }, op: "*", value: { k: "lit", type: u64, value: "2" } }], else: [{ k: "return", value: { k: "lit", type: u64, value: "0" } }] },
      { k: "assign", target: total, value: { k: "var", name: "y" } },
      { k: "return", value: total },
    ]);
    assert.equal((run(vm, 3) as { returned: bigint }).returned, 0n);
    assert.equal(vm.get("total"), 0n);
    assert.equal((run(vm, 6) as { returned: bigint }).returned, 12n);
  });

  it("jetons : seuls l'appelant et le programme paient, un cosignataire non ; solde insuffisant refusé", () => {
    const tok = { kind: "fungible", token: { k: "lit", type: { k: "address" }, value: "TOK" } } as const;
    const body: Stmt[] = [{ k: "transfer", asset: tok, from: { k: "address", expr: { k: "var", name: "who" } }, to: { k: "contract" }, amount: x }];
    const vm = mod(body);
    vm.fund("carol", 10n, "TOK");
    assert.deepEqual(run(vm, 4), { ok: false, error: "MissingAuthorization" });
    // cosigner l'appel n'est pas un accord de paiement : aucun interpréteur en chaîne ne débite un cosignataire
    assert.deepEqual(run(vm, 4, { signers: ["carol"] }), { ok: false, error: "MissingAuthorization" });
    assert.equal(vm.balanceOf("carol", "TOK"), 10n);
    // seul le compte lui-même, en appelant, paie de sa poche
    assert.deepEqual(run(vm, 11, { caller: "carol" }), { ok: false, error: "InsufficientBalance" });
    assert.equal(run(vm, 4, { caller: "carol" }).ok, true);
    assert.equal(vm.balanceOf("carol", "TOK"), 6n);
    assert.equal(vm.balanceOf(vm.self, "TOK"), 4n);
  });

  it("natif « appelant → contrat » : le montant joint doit être exact", () => {
    const body: Stmt[] = [{ k: "transfer", asset: { kind: "native" }, from: { k: "address", expr: { k: "caller" } }, to: { k: "contract" }, amount: x }];
    const vm = mod(body);
    vm.fund("alice", 50n);
    assert.deepEqual(run(vm, 10, { value: 9n }), { ok: false, error: "IncorrectNativeAmount" });
    assert.equal(run(vm, 10, { value: 10n }).ok, true);
    assert.equal(vm.balanceOf(vm.self), 10n);
    assert.equal(vm.balanceOf("alice"), 40n);
  });
});
