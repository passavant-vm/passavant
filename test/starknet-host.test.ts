// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur StarkNet (starknet-host/, Cairo) : le corpus de conformité (test/corpus.ts) rejoué
// dans la machine de test de Cairo (`scarb cairo-test`, livrée avec Scarb) et comparé à la machine
// de référence. Aucun nœud, aucun réseau. Chaque scénario relance Scarb (quelques secondes).
//
//   PIVOT_STARKNET=1 node --test test/starknet-host.test.ts     (PIVOT_SHOW_GAS=1 : gaz de chaque cas)
//   PIVOT_SCARB=/chemin/vers/scarb si Scarb n'est ni dans ~/.cache/pivot-tools/scarb/bin ni dans PATH
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { compileProgram, errorSelector } from "../src/bytecode.ts";
import type { PivotModule, Stmt } from "../src/ir.ts";
import { compare, runOnVm } from "../src/scenario.ts";
import { calc, CORPUS, council, FEE, KNOWN_GAPS } from "./corpus.ts";
import { escrow } from "./fixture-escrow.ts";

const C = { timeout: 1_800_000 };
// chargé à la demande : sans PIVOT_STARKNET=1 ce fichier ne lance jamais Scarb
const driver = () => import("../src/run-starknet.ts");

/**
 * Gaz Sierra accordé à l'exécution d'une transaction (`execute_max_sierra_gas`) : 1,0 milliard
 * dans les constantes de StarkNet 0.13.4 à 0.14.0, 1,1 puis 1,11 milliard ensuite (constantes de
 * blockifier embarquées dans snforge 0.65.0). On garde la plus basse.
 */
const STARKNET_GAS_LIMIT = 1_000_000_000;

/**
 * Cas du corpus que l'interpréteur StarkNet ne joue pas comme la référence, et pourquoi.
 * Il n'y en a aucun : les jetons s'appellent de façon synchrone, le solde d'un tiers et celui de
 * l'adresse nulle se lisent, et le plus gros appel du corpus tient dans une transaction.
 */
const STARKNET_GAPS: Record<string, { why: string }> = {};

/** Module minimal avec un seul point d'entrée `f(token, who, amount)`. */
function one(body: Stmt[]): PivotModule {
  const addr = { k: "address" } as const;
  return { ...escrow(), name: "probe", types: [], state: [], keyFns: [], events: [], errors: [], entrypoints: [{ name: "f", params: [{ name: "token", type: addr }, { name: "who", type: addr }, { name: "amount", type: { k: "uint", bits: 256 } }], body }] };
}
const v = (name: string) => ({ k: "var", name }) as const;
const bytesOf = (m: PivotModule) => Buffer.from(compileProgram(m).code.slice(2), "hex");

describe("interpréteur en chaîne StarkNet (starknet-host, machine de test de Cairo)", { skip: process.env.PIVOT_STARKNET !== "1" && "PIVOT_STARKNET=1 pour l'activer" }, () => {
  it("la liste des écarts ne nomme que des cas du corpus", () => {
    for (const name of Object.keys(STARKNET_GAPS)) assert.ok(CORPUS.some((c) => c.name === name), name);
  });

  for (const c of CORPUS) {
    it(`${c.name} — ${c.title}`, C, async () => {
      const { runOnStarknetHost } = await driver();
      assert.equal(STARKNET_GAPS[c.name], undefined, "écart déclaré : ce test ne sait jouer que les cas identiques");
      const b = c.build();
      const opts = { ...(b.opts ?? {}), ...(b.neighbour ? { neighbour: b.neighbour } : {}) };
      const ref = await runOnVm(b.m, b.sc, b.neighbour ? { neighbour: b.neighbour } : {});
      const want = c.expected ? c.expected(ref, b) : ref;
      const h = await runOnStarknetHost(b.m, b.sc, opts);
      // seuls les points d'entrée que le cas attend bloqués le sont
      const called = new Set(b.sc.steps.flatMap((s) => ("call" in s ? [s.call] : [])));
      assert.deepEqual(h.program.entries.filter((e) => e.blocked && called.has(e.name)).map((e) => e.name).sort(), [...(c.blocked ?? [])].filter((n) => called.has(n)).sort());
      if (process.env.PIVOT_SHOW_GAS) console.log(`gaz StarkNet ${c.name} : max ${Math.max(0, ...h.cost)}, total ${h.cost.reduce((a, x) => a + x, 0)} sur ${h.cost.length} appels ; dépôt ${h.deploy.gas} (${h.deploy.bytes} octets, ${h.deploy.words} cases) ; appel le plus gros : ${Math.max(0, ...h.calldata)} éléments ; ${h.stats.ms} ms`);
      assert.deepEqual(compare(want, h.trace), []);
      assert.equal(h.feesAccrued, (b.opts?.fee ?? 0n) * BigInt(want.filter((t) => t.ok === true).length));
      // chaque appel tient dans une transaction, et ses données dans la limite de la passerelle (5 000 éléments)
      for (const g of h.cost) assert.ok(g < STARKNET_GAS_LIMIT, `un appel dépasse le gaz d'une transaction (${g})`);
      for (const n of h.calldata) assert.ok(n < 4000, `données d'appel : ${n} éléments`);
    });
  }

  for (const c of KNOWN_GAPS) {
    it(`écart connu de la référence, joué pour mémoire : ${c.name}`, C, async () => {
      const { runOnStarknetHost } = await driver();
      const b = c.build();
      const h = await runOnStarknetHost(b.m, b.sc, b.opts ?? {});
      const pulls = b.sc.steps.flatMap((s, i) => ("call" in s && s.call === "pull" ? [i] : []));
      for (const i of pulls) assert.deepEqual([h.trace[i].ok, h.trace[i].error], [false, "MissingAuthorization"]);
    });
  }

  it("commission par appel : perçue sur les appels réussis seulement", C, async () => {
    const { runOnStarknetHost } = await driver();
    const b = CORPUS.find((x) => x.name === "commission")!.build();
    const ref = await runOnVm(b.m, b.sc);
    const h = await runOnStarknetHost(b.m, b.sc, { fee: FEE });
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

  it("cloisonnement : ni l'argent d'un autre programme, ni les jetons d'un tiers, ni l'état d'un autre exemplaire", C, async () => {
    const { runOnStarknetHost } = await driver();
    const native = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const a = await runOnStarknetHost(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([a.trace[0].ok, a.trace[0].error, a.trace[0].balances.native["@bob"], a.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
    // alice a autorisé l'hôte (comme tout compte du scénario) et cosigne : le programme ne peut quand même pas la débiter
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const b = await runOnStarknetHost(token, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
    assert.deepEqual([b.trace[0].ok, b.trace[0].error, b.trace[0].balances.$TOK["@alice"]], [false, "MissingAuthorization", "50"]);
    // deux exemplaires du même programme : mêmes cases vues de chacun, états distincts
    const c = await runOnStarknetHost(calc(), { name: "double", accounts: { alice: 0 }, steps: [{ read: "acc" }, { call: "accumulate", from: "alice", args: { x: 10 } }, { read: "acc" }] }, { neighbour: { m: calc(), steps: [{ call: "accumulate", from: "alice", args: { x: 10 } }] } });
    assert.deepEqual(c.trace.map((t) => t.read ?? t.returned), ["0", "2", "2"]);
  });

  it("montant joint : prélevé chez l'appelant seulement s'il a autorisé l'hôte (pas de valeur attachée sur StarkNet)", C, async () => {
    const { accountWord, CMD, OWNER, outcomeOf, replay, starknetWorld, hostErrorSelectors } = await driver();
    const w = starknetWorld();
    const [alice, bob] = [accountWord("@alice"), accountWord("@bob")];
    const program = compileProgram(escrow());
    const create = { caller: alice, program: 1, entry: program.entries.find((e) => e.name === "escrow_create")!.index, attached: 30n, args: [bob, 1n, 0n] };
    const r = replay([
      ...CMD.host(0n, OWNER),
      ...CMD.fund(w.native, alice, 100n),
      ...CMD.program(bytesOf(escrow())),
      // l'autorisation est retirée : l'appel échoue et rien ne bouge
      ...CMD.allow(w.native, alice, 0n),
      ...CMD.call(1, create),
      ...CMD.balance(w.native, alice),
      // autorisation exacte (ce qu'un compte ferait dans la même transaction) : le montant passe à l'hôte, au compte du programme
      ...CMD.allow(w.native, alice, 30n),
      ...CMD.call(1, create),
      ...CMD.balance(w.native, alice),
      ...CMD.balance(w.native, w.host),
      ...CMD.nativeOf(1),
      // l'autorisation est épuisée : un second versement est refusé
      ...CMD.call(1, { ...create, args: [bob, 2n, 0n] }),
    ]);
    const sel = hostErrorSelectors();
    assert.deepEqual([outcomeOf(r[4]).ok, outcomeOf(r[4]).selector, r[5].fields[0]], [false, sel.get("FeeRequired"), "100"]);
    assert.deepEqual([outcomeOf(r[7]).ok, r[8].fields[0], r[9].fields[0], r[10].fields[0]], [true, "70", "30", "30"]);
    assert.deepEqual([outcomeOf(r[11]).ok, outcomeOf(r[11]).selector], [false, sel.get("FeeRequired")]);
  });

  it("cosignataires : un accord vaut pour un appel précis d'un appelant précis, et une seule fois ; l'exploitant seul retire les commissions", C, async () => {
    const { accountWord, CMD, OWNER, outcomeOf, replay, hostErrorSelectors } = await driver();
    const [alice, bob, carol] = [accountWord("@alice"), accountWord("@bob"), accountWord("@carol")];
    const program = compileProgram(council());
    const entry = program.entries.find((e) => e.name === "decide")!.index;
    // decide(id, members, threshold) : la liste [alice, bob, carol] commence à 0 et a 3 éléments
    const decide = (caller: bigint, n: bigint, cosigners: bigint[] = []) => ({ caller, program: 1, entry, attached: 0n, args: [n, 3n, 2n], lists: [alice, bob, carol], cosigners });
    const r = replay([
      ...CMD.host(0n, OWNER),
      ...CMD.program(bytesOf(council())),
      ...CMD.call(1, decide(alice, 1n, [bob])), // 2 : accord de bob donné, puis l'appel → 2 signataires
      ...CMD.call(1, decide(alice, 1n, [bob]), false), // 3 : le même appel sans nouvel accord
      ...CMD.call(1, decide(alice, 1n)), // 4 : sans cosignataire
      ...CMD.approve(bob, decide(alice, 2n)), // 5 : accord pour l'appel de alice, id = 2
      ...CMD.call(1, decide(carol, 2n, [bob]), false), // 6 : il ne sert pas à carol
      ...CMD.call(1, decide(alice, 3n, [bob]), false), // 7 : ni à alice pour d'autres arguments
      ...CMD.call(1, decide(alice, 2n, [bob]), false), // 8 : il sert à l'appel prévu (les échecs ne l'ont pas consommé)
      ...CMD.call(1, decide(alice, 2n, [bob]), false), // 9 : une seule fois
      ...CMD.withdrawFees(alice, alice), // 10
      ...CMD.withdrawFees(OWNER, alice), // 11
    ]);
    const sel = hostErrorSelectors();
    const out = (i: number) => {
      const x = outcomeOf(r[i]);
      return x.ok ? x.result : x.selector;
    };
    const notEnough = errorSelector("NotEnoughSignatures");
    assert.equal(program.errors[notEnough], "NotEnoughSignatures");
    assert.deepEqual([2, 3, 4, 6, 7, 8, 9].map(out), [2n, sel.get("BadSignature"), notEnough, sel.get("BadSignature"), sel.get("BadSignature"), 2n, sel.get("BadSignature")]);
    assert.equal(r[10].fields[0], "err");
    assert.ok(r[10].fields[1].split(",").includes(String(Number.parseInt(sel.get("NotOwner")!, 16))));
    assert.equal(r[11].fields[0], "ok");
  });

  it("coût mesuré : appel vide, tour de boucle, chargement du programme par octet", C, async () => {
    const { runOnStarknetHost } = await driver();
    const u64 = { k: "uint", bits: 64 } as const;
    const n64 = (x: number) => ({ k: "lit", type: u64, value: String(x) }) as const;
    // `big` ne sert qu'à grossir le programme : chaque appel recharge tous ses octets
    const mod = (padding: number): PivotModule => ({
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
            { k: "let", name: "i", type: u64, init: n64(0) },
            { k: "while", cond: { k: "bin", op: "<", l: v("i"), r: v("n") }, body: [{ k: "assign", target: v("i"), value: { k: "bin", op: "+", l: v("i"), r: n64(1) } }] },
            { k: "return", value: v("i") },
          ],
        },
        { name: "big", params: [], body: Array.from({ length: padding }, (): Stmt => ({ k: "assign", target: { k: "stateVal", state: "last" }, value: n64(70000) })) },
      ],
    });
    const spin = (n: number) => ({ call: "spin", from: "alice", args: { n } });
    const sc = { name: "boucle", accounts: { alice: 0 }, steps: [{ call: "noop", from: "alice" }, spin(10), spin(110), spin(2500)] };
    const small = await runOnStarknetHost(mod(0), sc);
    const large = await runOnStarknetHost(mod(100), sc);
    assert.deepEqual(small.trace.map((t) => t.returned ?? "ok"), ["ok", "10", "110", "2500"]);
    // un tour de boucle = 9 instructions pivot (2 LOADL, CMP, JZ, LOADL, PUSH1, ARITH, STOREL, JUMP)
    const perTurn = (small.cost[2] - small.cost[1]) / 100;
    assert.ok(perTurn > 100_000 && perTurn < 800_000, `gaz par tour : ${perTurn}`);
    assert.ok(small.cost[0] > 200_000 && small.cost[0] < 2_000_000, `gaz d'un appel vide : ${small.cost[0]}`);
    // 2 500 tours tiennent dans une transaction ; le coût est linéaire
    assert.ok(small.cost[3] < STARKNET_GAS_LIMIT, String(small.cost[3]));
    assert.ok(Math.abs(small.cost[3] - small.cost[1] - 2490 * perTurn) < perTurn, "coût non linéaire");
    const perByte = (large.cost[0] - small.cost[0]) / (large.deploy.bytes - small.deploy.bytes);
    assert.ok(perByte > 1_000 && perByte < 10_000, `gaz de chargement par octet : ${perByte}`);
    if (process.env.PIVOT_SHOW_GAS) console.log(`gaz StarkNet : appel vide ${small.cost[0]} (programme de ${small.deploy.bytes} octets) ; tour de boucle ${perTurn} (≈ ${Math.round(perTurn / 9)} par instruction pivot) ; ≈ ${Math.floor((STARKNET_GAS_LIMIT - small.cost[0]) / perTurn)} tours par transaction ; chargement ≈ ${Math.round(perByte)} par octet de programme, à chaque appel ; dépôt ${small.deploy.gas} pour ${small.deploy.bytes} octets, ${large.deploy.gas} pour ${large.deploy.bytes}`);
  });
});
