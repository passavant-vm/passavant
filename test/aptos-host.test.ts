// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Aptos (aptos-host/, Move) : le corpus de conformité (test/corpus.ts) rejoué dans la
// machine Move locale de l'outil Aptos (`aptos move test`) et comparé à la machine de référence ;
// puis de vraies transactions dans la chaîne locale simulée de l'outil (`aptos move sim`) pour le
// gaz, les limites et le code d'interruption. Aucun nœud, aucun réseau, aucun profil ni clé gardée.
//
//   PIVOT_APTOS=1 node --test test/aptos-host.test.ts          (PIVOT_SHOW_GAS=1 : gaz et tailles)
//
// Outil : ~/.cache/pivot-tools/aptos/aptos (ou PIVOT_APTOS_BIN). Voir src/run-aptos.ts.
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import { errorSelector } from "../src/bytecode.ts";
import type { PivotModule, Stmt } from "../src/ir.ts";
import { APTOS_MAX_COSIGNERS, aptosGasSchedule, aptosHostErrors, aptosMoveTest, runOnAptosHost, simulateOnAptos } from "../src/run-aptos.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { CORPUS, council, FEE, KNOWN_GAPS } from "./corpus.ts";
import { escrow } from "./fixture-escrow.ts";

const C = { timeout: 1_800_000 };
const show = (...x: unknown[]) => process.env.PIVOT_SHOW_GAS && console.log(...x);

/**
 * Écarts propres à Aptos, par cas du corpus : numéros des étapes où l'interpréteur ne peut pas
 * répondre comme la référence, l'erreur qu'il rend, et pourquoi. Tout le reste doit être identique.
 * Vide : les 17 cas du corpus donnent la même trace que la machine de référence.
 */
const APTOS_GAPS: Record<string, { steps(sc: Scenario): number[]; error: string; why: string }> = {};

/**
 * Limites lues dans le barème de gaz de la genèse locale de l'outil (Aptos CLI 9.6.0, barème
 * version 54) : ce sont ces valeurs que src/limits.ts cite. Si l'outil change, ce test le dit.
 */
const APTOS_SCHEDULE: Record<string, string> = {
  "txn.maximum_number_of_gas_units": "20000000",
  "txn.gas_unit_scaling_factor": "1000000",
  "txn.max_execution_gas": "9200000000",
  "txn.max_io_gas": "10000000000",
  "txn.max_storage_fee": "2000000000",
  "txn.min_price_per_gas_unit": "100",
  "txn.max_transaction_size_in_bytes": "65536",
  "txn.max_bytes_per_write_op": "1048576",
  "txn.max_bytes_all_write_ops_per_transaction": "10485760",
  "txn.max_write_ops_per_transaction": "8192",
  "txn.max_bytes_per_event": "1048576",
  "txn.max_bytes_all_events_per_transaction": "10485760",
  "txn.storage_fee_per_state_slot": "400000",
  "txn.storage_fee_per_state_byte": "400",
};
/** Gaz d'exécution par transaction, en unités de gaz : max_execution_gas / gas_unit_scaling_factor. */
const APTOS_EXECUTION_UNITS = 9200;

/** Module minimal avec un seul point d'entrée `f(token, who, amount)`. */
function one(body: Stmt[], returns?: { k: "uint"; bits: number }): PivotModule {
  const addr = { k: "address" } as const;
  return { ...escrow(), name: "probe", types: [], state: [], keyFns: [], events: [], errors: [], entrypoints: [{ name: "f", params: [{ name: "token", type: addr }, { name: "who", type: addr }, { name: "amount", type: { k: "uint", bits: 256 } }], ...(returns ? { returns } : {}), body }] };
}
const v = (name: string) => ({ k: "var", name }) as const;
const u64 = { k: "uint", bits: 64 } as const;
const n64 = (x: number) => ({ k: "lit", type: u64, value: String(x) }) as const;

/** Une boucle de `n` tours (9 instructions pivot par tour), après une écriture dans l'état. */
const spinner = (): PivotModule => ({
  ...escrow(),
  name: "boucle",
  types: [],
  keyFns: [],
  events: [],
  errors: [],
  state: [{ name: "last", layout: "value", value: u64 }],
  entrypoints: [
    { name: "noop", params: [], body: [] },
    {
      name: "spin",
      params: [{ name: "n", type: u64 }],
      returns: u64,
      body: [
        { k: "assign", target: { k: "stateVal", state: "last" }, value: v("n") },
        { k: "let", name: "i", type: u64, init: n64(0) },
        { k: "while", cond: { k: "bin", op: "<", l: v("i"), r: v("n") }, body: [{ k: "assign", target: v("i"), value: { k: "bin", op: "+", l: v("i"), r: n64(1) } }] },
        { k: "return", value: v("i") },
      ],
    },
  ],
});

describe("interpréteur en chaîne Aptos (aptos-host, machine Move locale)", { skip: process.env.PIVOT_APTOS !== "1" && "PIVOT_APTOS=1 pour l'activer" }, () => {
  it("la liste des écarts ne nomme que des cas du corpus", () => {
    for (const name of Object.keys(APTOS_GAPS)) assert.ok(CORPUS.some((c) => c.name === name), name);
  });

  it("les codes d'interruption de l'hôte sont les sélecteurs des erreurs", () => {
    const codes = aptosHostErrors();
    assert.ok(codes.size >= 17);
    for (const [name, code] of codes) assert.equal(code, Number.parseInt(errorSelector(name), 16), name);
    for (const name of ["NotPorted", "NotPayable", "RecordMissing", "DivisionByZero", "IncorrectNativeAmount", "MissingAuthorization", "InsufficientBalance", "UnknownProgram", "UnknownEntry", "BadArguments", "CallTooDeep", "TextTooLong", "IndexOutOfBounds"]) assert.ok(codes.has(name), name);
  });

  it("tests Move du paquet : les vraies entrées `deploy` et `call` ; un échec interrompt avec le sélecteur", C, async () => {
    const r = await aptosMoveTest(fileURLToPath(new URL("../aptos-host/", import.meta.url)));
    const tally = /Test result: OK\. Total tests: (\d+); passed: (\d+); failed: 0/.exec(r.output);
    assert.ok(r.ok && tally, r.output.slice(-3000));
    assert.ok(Number(tally[1]) >= 17 && tally[1] === tally[2], tally[0]);
  });

  for (const c of CORPUS) {
    const gap = APTOS_GAPS[c.name];
    it(`${c.name} — ${c.title}${gap ? " [écart Aptos]" : ""}`, C, async () => {
      const b = c.build();
      const opts = { ...(b.opts ?? {}), ...(b.neighbour ? { neighbour: b.neighbour } : {}) };
      const ref = await runOnVm(b.m, b.sc, b.neighbour ? { neighbour: b.neighbour } : {});
      const want = c.expected ? c.expected(ref, b) : ref;
      const h = await runOnAptosHost(b.m, b.sc, opts);
      // seuls les points d'entrée que le cas attend bloqués le sont
      const called = new Set(b.sc.steps.flatMap((s) => ("call" in s ? [s.call] : [])));
      assert.deepEqual(h.program.entries.filter((e) => e.blocked && called.has(e.name)).map((e) => e.name).sort(), [...(c.blocked ?? [])].filter((n) => called.has(n)).sort());
      assert.equal(h.feesAccrued, (b.opts?.fee ?? 0n) * BigInt(h.trace.filter((t) => t.ok === true).length));
      show(`Aptos ${c.name} : ${h.trace.length} étapes, programme ${h.sizes.program} octets, plus gros appel ${h.sizes.largestArgs} octets d'arguments, ${h.seconds.toFixed(0)} s`);
      if (!gap) return assert.deepEqual(compare(want, h.trace), []);
      // écart déclaré : ces étapes-là échouent avec l'erreur annoncée, sans rien changer aux soldes ; les autres sont identiques
      const steps = gap.steps(b.sc);
      assert.ok(steps.length > 0, "l'écart déclaré ne correspond plus à aucune étape du cas");
      for (const i of steps) {
        assert.deepEqual([h.trace[i].ok, h.trace[i].error], [false, gap.error], `${h.trace[i].step} : ${gap.why}`);
        assert.deepEqual(h.trace[i].balances, want[i].balances);
      }
      const keep = (_: unknown, i: number) => !steps.includes(i);
      assert.deepEqual(compare(want.filter(keep), h.trace.filter(keep)), []);
    });
  }

  for (const c of KNOWN_GAPS) {
    it(`écart connu de la référence, joué pour mémoire : ${c.name}`, C, async () => {
      const b = c.build();
      const h = await runOnAptosHost(b.m, b.sc, b.opts ?? {});
      // comme les autres interpréteurs : jamais de prélèvement chez un tiers, même cosignataire
      const pulls = b.sc.steps.flatMap((s, i) => ("call" in s && s.call === "pull" ? [i] : []));
      for (const i of pulls) assert.deepEqual([h.trace[i].ok, h.trace[i].error], [false, "MissingAuthorization"]);
    });
  }

  it("commission par appel : perçue sur les appels réussis seulement", C, async () => {
    const b = CORPUS.find((x) => x.name === "commission")!.build();
    const ref = await runOnVm(b.m, b.sc);
    const h = await runOnAptosHost(b.m, b.sc, { fee: FEE });
    const paidBy: Record<string, bigint> = {};
    b.sc.steps.forEach((st, i) => {
      if ("call" in st && ref[i].ok === true) paidBy[`@${st.from}`] = (paidBy[`@${st.from}`] ?? 0n) + FEE;
    });
    assert.deepEqual({ ...paidBy }, { "@alice": 3n, "@carol": 6n });
    assert.equal(h.feesAccrued, 9n);
    for (const [i, t] of h.trace.entries()) assert.deepEqual([t.ok, t.error, t.events, t.read], [ref[i].ok, ref[i].error, ref[i].events, ref[i].read], t.step);
    const want = Object.fromEntries(Object.entries(ref[ref.length - 1].balances.native).map(([k, x]) => [k, String(BigInt(x) - (paidBy[k] ?? 0n))]));
    assert.deepEqual(h.trace[h.trace.length - 1].balances.native, want);
  });

  it("cloisonnement : ni l'argent d'un autre programme, ni les jetons d'un tiers, même cosignataire", C, async () => {
    const native = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const a = await runOnAptosHost(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([a.trace[0].ok, a.trace[0].error, a.trace[0].balances.native["@bob"], a.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const b = await runOnAptosHost(token, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
    assert.deepEqual([b.trace[0].ok, b.trace[0].error, b.trace[0].balances.$TOK["@alice"]], [false, "MissingAuthorization", "50"]);
  });

  it("jetons : une adresse qui n'est pas un actif fongible est refusée (`UnknownAddress`), rien n'est inventé", C, async () => {
    const u256 = { k: "uint", bits: 256 } as const;
    const fungible = { kind: "fungible", token: v("token") } as const;
    const m: PivotModule = {
      ...one([{ k: "transfer", asset: fungible, from: { k: "address", expr: { k: "caller" } }, to: { k: "contract" }, amount: v("amount") }]),
      entrypoints: [
        { name: "pull", params: [{ name: "token", type: { k: "address" } }, { name: "amount", type: u256 }], body: [{ k: "transfer", asset: fungible, from: { k: "address", expr: { k: "caller" } }, to: { k: "contract" }, amount: v("amount") }] },
        { name: "of", params: [{ name: "token", type: { k: "address" } }, { name: "who", type: { k: "address" } }], returns: u256, body: [{ k: "return", value: { k: "call", fn: "balance", args: [v("who")], asset: fungible } }] },
        { name: "digits", params: [{ name: "token", type: { k: "address" } }], returns: { k: "uint", bits: 8 }, body: [{ k: "return", value: { k: "call", fn: "decimals", args: [], asset: fungible } }] },
      ],
    };
    const h = await runOnAptosHost(m, {
      name: "faux jeton",
      accounts: { alice: 10 },
      tokens: { TOK: { alice: 50 } },
      steps: [
        { call: "pull", from: "alice", args: { token: "@alice", amount: 1 } },
        { call: "of", from: "alice", args: { token: "@alice", who: "@alice" } },
        { call: "digits", from: "alice", args: { token: "@0" } },
        // un vrai actif fongible : servi ; un montant qui dépasse 64 bits ne peut pas être détenu
        { call: "digits", from: "alice", args: { token: "$TOK" } },
        { call: "pull", from: "alice", args: { token: "$TOK", amount: (1n << 64n).toString() } },
        { call: "pull", from: "alice", args: { token: "$TOK", amount: 20 } },
        { call: "of", from: "alice", args: { token: "$TOK", who: "@alice" } },
      ],
    });
    assert.deepEqual(h.trace.map((t) => t.error ?? t.returned ?? "ok"), ["UnknownAddress", "UnknownAddress", "UnknownAddress", "0", "InsufficientBalance", "ok", "30"]);
    assert.deepEqual(h.trace[6].balances.$TOK, { "@alice": "30", "@contract": "20" });
  });

  it("refus avant toute exécution : trop de cosignataires, heure qui recule, montant de plus de 64 bits", C, async () => {
    const many = Array.from({ length: APTOS_MAX_COSIGNERS + 1 }, (_, i) => `s${i}`);
    await assert.rejects(runOnAptosHost(council(), { name: "foule", accounts: { alice: 0 }, steps: [{ call: "decide", from: "alice", signers: many, args: { id: 1, members: [], threshold: 0 } }] }), /cosignataires, 4 au plus/);
    const sc: Scenario = { name: "recul", accounts: { alice: 100 }, steps: [{ call: "escrow_create", from: "alice", args: { payee: "@alice", seq: 1, finish_after: 0 }, value: 1, at: 10 }, { call: "escrow_create", from: "alice", args: { payee: "@alice", seq: 2, finish_after: 0 }, value: 1, at: 5 }] };
    await assert.rejects(runOnAptosHost(escrow(), sc), /ne peut pas reculer/);
    await assert.rejects(runOnAptosHost(escrow(), { name: "trop", accounts: { alice: (1n << 64n).toString() }, steps: [] }), /ne tient pas sur 64 bits/);
  });

  it("vraies transactions (chaîne locale simulée) : mêmes réussites et erreurs par l'entrée `call`, gaz mesuré", C, async () => {
    const c = CORPUS.find((x) => x.name === "commission")!;
    const b = c.build();
    const ref = await runOnVm(b.m, b.sc);
    const h = await simulateOnAptos(b.m, b.sc, { fee: FEE });
    assert.ok(h.calls.length > 5);
    for (const x of h.calls) {
      // dans la simulation chaque compte a de quoi payer son gaz : un compte à sec ne l'est plus, et
      // l'appel va plus loin que « fonds insuffisants » (il échoue quand même, pour la raison suivante)
      if (ref[x.step].error === "InsufficientBalance") assert.equal(x.ok, false, ref[x.step].step);
      else assert.deepEqual([x.ok, x.error], [ref[x.step].ok, ref[x.step].error], ref[x.step].step);
      assert.ok(x.gas > 0 && x.gas < 100_000, `${ref[x.step].step} : ${x.gas}`);
    }
    // l'APT du programme et les commissions, relus sur la chaîne simulée
    assert.equal(h.native.toString(), ref[ref.length - 1].balances.native["@contract"]);
    assert.equal(h.feesAccrued, FEE * BigInt(ref.filter((t) => t.ok === true).length));
    assert.ok(h.publish.packageBytes > 10_000 && h.publish.packageBytes < 65_536, String(h.publish.packageBytes));
    for (const [k, want] of Object.entries(APTOS_SCHEDULE)) assert.equal(h.schedule[k], want, k);
    show(`Aptos, transactions simulées (prix ${h.gasUnitPrice} octas l'unité) : publication du module ${h.publish.gas} unités (paquet de ${h.publish.packageBytes} octets) ; dépôt du séquestre ${h.deploy.gas} (${h.deploy.bytes} octets) ; appels : ${h.calls.map((x) => `${x.ok ? "ok" : x.error} ${x.gas}`).join(" ; ")}`);
  });

  it("limite d'exécution : une boucle trop longue échoue (EXECUTION_LIMIT_REACHED) ; coût mesuré par tour de boucle", C, async () => {
    const spin = (n: number) => ({ call: "spin", from: "alice", args: { n } });
    const sc = { name: "boucle", accounts: { alice: 0 }, steps: [{ call: "noop", from: "alice" }, { call: "noop", from: "alice" }, spin(10), spin(10), spin(1010), spin(100_000), spin(10)] };
    const h = await simulateOnAptos(spinner(), sc);
    assert.deepEqual(h.calls.map((x) => (x.ok ? "ok" : x.error)), ["ok", "ok", "ok", "ok", "ok", "Miscellaneous error: EXECUTION_LIMIT_REACHED", "ok"]);
    const [, empty, , small, big, over] = h.calls.map((x) => x.gas);
    // la transaction arrêtée a payé tout le gaz d'exécution permis
    assert.ok(over >= APTOS_EXECUTION_UNITS && over < APTOS_EXECUTION_UNITS + 200, String(over));
    // un tour de boucle = 9 instructions pivot (2 LOADL, CMP, JZ, LOADL, PUSH1, ARITH, STOREL, JUMP)
    const perTurn = (big - small) / 1000;
    assert.ok(perTurn > 1 && perTurn < 12, `gaz par tour : ${perTurn}`);
    assert.ok(empty > 20 && empty < 400, `gaz d'un appel vide : ${empty}`);
    show(`gaz Aptos : appel vide ${empty} unités ; tour de boucle ${perTurn} (≈ ${(perTurn / 9).toFixed(2)} par instruction pivot) ; ≈ ${Math.floor((APTOS_EXECUTION_UNITS - small) / perTurn)} tours par transaction (${APTOS_EXECUTION_UNITS} unités d'exécution)`);
    // le même module, la même boucle, par le test Move : mêmes valeurs renvoyées, et l'état écrit avant la boucle
    const t = await runOnAptosHost(spinner(), { name: "boucle", accounts: { alice: 0 }, steps: [spin(10), spin(1010), { read: "last" }] });
    assert.deepEqual(t.trace.map((x) => x.returned ?? x.read), ["10", "1010", "1010"]);
  });

  it("barème de la genèse locale de l'outil : les limites citées sont celles-là", C, async () => {
    const g = await aptosGasSchedule();
    for (const [k, want] of Object.entries(APTOS_SCHEDULE)) assert.equal(g.entries[k], want, k);
    assert.equal(Number(g.entries["txn.max_execution_gas"]) / Number(g.entries["txn.gas_unit_scaling_factor"]), APTOS_EXECUTION_UNITS);
    show(`barème Aptos version ${g.featureVersion} : ${Object.keys(APTOS_SCHEDULE).map((k) => `${k.slice(4)} = ${g.entries[k]}`).join(" ; ")}`);
  });
});
