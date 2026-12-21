// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Tezos (tezos-host/, CameLIGO → Michelson) : le corpus de conformité (test/corpus.ts) et les
// vérifications de cloisonnement, de commission et de limites, comparés à la machine de référence.
// Chaque scénario est joué dans une chaîne Tezos locale (`octez-client --mode mockup`, sans nœud ni
// réseau) : c'est long (une à deux secondes par opération). PIVOT_TEZOS=1 pour l'activer.
//
//   PIVOT_TEZOS=1 node --test test/tezos-host.test.ts
//
// Outils attendus sous ~/.cache/pivot-tools/tezos/ (voir src/run-tezos.ts : PIVOT_TEZOS_LIGO,
// PIVOT_TEZOS_CLIENT, PIVOT_TEZOS_HOME).
//
// Ce que le BANC fait à la place de la chaîne, et qui n'est donc pas prouvé ici : il refuse lui-même
// (`InsufficientBalance`) un montant joint supérieur au solde de scénario de l'appelant, parce que chaque
// compte porte une réserve pour ses frais ; et il règle l'heure du bloc.
import assert from "node:assert/strict";
import { after, describe, it } from "node:test";
import { HOSTILE } from "../src/bytecode.ts";
import type { Expr, PivotModule, Stmt } from "../src/ir.ts";
import { runOnTezosHost, TEZOS_GAS_LIMIT, tezosSlot, type TokenVariant } from "../src/run-tezos.ts";
import { compare, runOnVm, type Scenario, type Step } from "../src/scenario.ts";
import { base, client, CORPUS, council, FEE, neighbour, vault } from "./corpus.ts";
import { escrow } from "./fixture-escrow.ts";

const C = { timeout: 3_600_000 };

/**
 * Écarts propres à Tezos, par cas du corpus. Avec un jeton FA2 qui expose la vue en chaîne
 * `get_balance` (le jeton d'essai tezos-host/test_fa2.mligo), AUCUN cas du corpus ne diffère de la
 * référence. L'écart n'apparaît qu'avec un jeton sans cette vue (`token`) : aux étapes données,
 * l'interpréteur répond `error` ; tout le reste du cas doit être identique.
 */
const TEZOS_GAPS: Record<string, { token: TokenVariant; steps(sc: Scenario): number[]; error: string; why: string }> = {
  jetons: {
    token: "fa2-noview",
    // les appels de `of(token, who)` : le solde d'un compte auprès d'un jeton
    steps: (sc) => sc.steps.flatMap((s, i) => ("call" in s && s.call === "of" && (s.args as Record<string, unknown> | undefined)?.who !== "@contract" ? [i] : [])),
    error: "NotPorted",
    why: "solde d'un COMPTE auprès d'un jeton (instruction 0x67) : un contrat Tezos ne lit l'état d'un autre que par une vue en chaîne ; le point d'entrée standard `balance_of` de FA2 répond par un rappel, après l'appel. Si le jeton n'expose pas la vue `get_balance`, l'interpréteur refuse au lieu de répondre faux. Le solde d'un programme, lui, est servi.",
  },
};
// les trois cas qui lisent aussi le solde d'un compte : même écart, même raison
TEZOS_GAPS["solde-jeton-tiers"] = TEZOS_GAPS.jetons;
TEZOS_GAPS["solde-jeton-adresse-nulle"] = TEZOS_GAPS.jetons;
TEZOS_GAPS["prelevement-tiers-signataire"] = TEZOS_GAPS.jetons;

const u256 = { k: "uint", bits: 256 } as const;
const u64 = { k: "uint", bits: 64 } as const;
const addr = { k: "address" } as const;
const v = (name: string) => ({ k: "var", name }) as const;
const n64 = (x: number): Expr => ({ k: "lit", type: u64, value: String(x) });
const shownOf = (trace: { error?: string; returned?: unknown; read?: unknown }[]) => trace.map((t) => t.error ?? t.returned ?? t.read ?? "ok").map(String);

/** Module minimal avec un seul point d'entrée `f(token, who, amount)`. */
function one(body: Stmt[]): PivotModule {
  return { ...escrow(), name: "probe", types: [], state: [], keyFns: [], events: [], errors: [], entrypoints: [{ name: "f", params: [{ name: "token", type: addr }, { name: "who", type: addr }, { name: "amount", type: u256 }], body }] };
}

/** Un coffre retouché : `grab` paie l'appelant sans rien vérifier, `poke` écrit à l'emplacement donné, `drain` paie en tez. */
function thief(): PivotModule {
  const m = vault();
  m.name = "voleur";
  m.entrypoints.push({ name: "grab", params: [{ name: "token", type: addr }, { name: "amount", type: u256 }], body: [{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }] });
  m.entrypoints.push({ name: "drain", params: [{ name: "amount", type: u256 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }] });
  m.entrypoints.push({ name: "poke", params: [{ name: "slot", type: u256 }, { name: "v", type: u256 }], body: [{ k: "assign", target: { k: "stateVal", state: "tips" }, value: v("v") }] });
  return m;
}

/** `SLOTV état ; SSTORE` du dernier point d'entrée devient `LOADL 0 ; SSTORE` : l'emplacement écrit est le premier argument. */
function rawSlot(code: number[]): number[] {
  const out = [...code];
  for (let i = out.length - 3; i >= 0; i--)
    if (out[i] === 0x21 && out[i + 2] === 0x24) {
      out[i] = 0x10;
      out[i + 1] = 0;
      return out;
    }
  throw new Error("retouche hostile : séquence SLOTV ; SSTORE introuvable");
}

/** Banc de code malformé : `good(v)` écrit `seen` ; chaque `bad_i(v)` écrit `seen` puis exécute une suite d'octets fautive. */
const FAULTS: { name: string; tail(at: number): number[]; error: string }[] = [
  { name: "saut hors du code", tail: () => [0x40, 0xff, 0xff], error: "BadProgram" },
  { name: "pile vide (POP)", tail: () => [0x16], error: "BadProgram" },
  { name: "pile vide (opération à deux opérandes)", tail: () => [0x02, 1, 0x31, 0, 0], error: "BadProgram" },
  { name: "lecture d'une variable hors bornes", tail: () => [0x10, 200], error: "BadProgram" },
  { name: "écriture d'une variable hors bornes", tail: () => [0x02, 1, 0x11, 200], error: "BadProgram" },
  { name: "événement de 5 mots sur une pile vide", tail: () => [0x44, ...new Array<number>(32).fill(0), 5], error: "BadProgram" },
  { name: "clé de 9 mots sur une pile vide", tail: () => [0x50, 9], error: "BadProgram" },
  { name: "sous-programme à 7 arguments sur une pile vide", tail: () => [0x18, 0, 0, 7, 7], error: "BadProgram" },
  { name: "appel d'un autre programme sans adresse sur la pile", tail: () => [0x70, 0, 0], error: "BadProgram" },
  { name: "instruction inconnue", tail: () => [0xee], error: "BadProgram" },
  { name: "code tronqué (PUSH32 sans ses 32 octets)", tail: () => [0x01, 1, 2, 3], error: "BadProgram" },
  { name: "boucle sans fin", tail: (at) => [0x40, at >> 8, at & 0xff], error: "OutOfGas" },
  // en dernier : c'est la fin du code tout entier (ailleurs, l'exécution continuerait dans le corps suivant)
  { name: "code qui s'arrête sans RET", tail: () => [], error: "BadProgram" },
];
function lab(): PivotModule {
  const write: Stmt[] = [{ k: "assign", target: { k: "stateVal", state: "seen" }, value: v("v") }];
  return { ...base(), name: "labo", state: [{ name: "seen", layout: "value", value: u256 }], entrypoints: [{ name: "good", params: [{ name: "v", type: u256 }], body: write }, ...FAULTS.map((_, i) => ({ name: `bad_${i}`, params: [{ name: "v", type: u256 }], payable: true, body: write }))] };
}
/** Réécrit le programme : le corps de chaque `bad_i` garde son écriture, puis reçoit sa suite fautive à la place de RET0. */
function malformed(code: number[]): number[] {
  const n = code[3];
  const offs = Array.from({ length: n }, (_, i) => (code[4 + 6 * i] << 8) | code[5 + 6 * i]);
  const out = code.slice(0, offs[0]);
  for (let i = 0; i < n; i++) {
    const body = code.slice(offs[i], i + 1 < n ? offs[i + 1] : code.length);
    out[4 + 6 * i] = out.length >> 8;
    out[5 + 6 * i] = out.length & 0xff;
    if (i === 0) out.push(...body);
    else {
      if (body[body.length - 1] !== 0x45) throw new Error("banc de code malformé : RET0 attendu en fin de corps");
      const at = out.length + body.length - 1;
      out.push(...body.slice(0, -1), ...FAULTS[i - 1].tail(at));
    }
  }
  return out;
}

/** Boucles et écritures en nombre choisi par l'appelant, pour toucher les plafonds de gaz et de stockage. */
function bench(): PivotModule {
  const loop = (body: Stmt[]): Stmt[] => [
    { k: "let", name: "i", type: u64, init: n64(0) },
    { k: "while", cond: { k: "bin", op: "<", l: v("i"), r: v("n") }, body: [...body, { k: "assign", target: v("i"), value: { k: "bin", op: "+", l: v("i"), r: n64(1) } }] },
    { k: "return", value: v("i") },
  ];
  return {
    ...base(),
    name: "bench",
    state: [{ name: "cells", layout: "map", key: u64, value: u64 }],
    entrypoints: [
      { name: "spin", params: [{ name: "n", type: u64 }], returns: u64, body: loop([]) },
      { name: "fill", params: [{ name: "from", type: u64 }, { name: "n", type: u64 }], returns: u64, payable: true, body: loop([{ k: "assign", target: { k: "mapGet", state: "cells", key: { k: "bin", op: "+", l: v("from"), r: v("i") } }, value: { k: "bin", op: "+", l: v("i"), r: n64(1) } }]) },
    ],
  };
}

describe("interpréteur en chaîne Tezos (tezos-host)", { skip: process.env.PIVOT_TEZOS !== "1" && "PIVOT_TEZOS=1 pour l'activer" }, () => {
  after(() => HOSTILE.clear());

  for (const c of CORPUS) {
    it(`${c.name} — ${c.title}`, C, async () => {
      const b = c.build();
      const opts = { ...(b.opts ?? {}), ...(b.neighbour ? { neighbour: b.neighbour } : {}) };
      const ref = await runOnVm(b.m, b.sc, b.neighbour ? { neighbour: b.neighbour } : {});
      const want = c.expected ? c.expected(ref, b) : ref;
      const h = await runOnTezosHost(b.m, b.sc, opts);
      // seuls les points d'entrée que le cas attend bloqués le sont
      const called = new Set(b.sc.steps.flatMap((s) => ("call" in s ? [s.call] : [])));
      assert.deepEqual(h.program.entries.filter((e) => e.blocked && called.has(e.name)).map((e) => e.name).sort(), [...(c.blocked ?? [])].filter((n) => called.has(n)).sort());
      if (b.opts?.fee) assert.equal(h.feesAccrued, b.opts.fee * BigInt(want.filter((t) => t.ok === true).length));
      else assert.equal(h.feesAccrued, 0n);
      // avec le jeton d'essai (qui expose `get_balance`), aucun écart : la trace entière est celle de la référence
      assert.deepEqual(compare(want, h.trace), []);
      // aucun appel du corpus n'approche le plafond de gaz d'une opération
      assert.ok(h.stats.gasMax < TEZOS_GAS_LIMIT / 10, `appel le plus coûteux : ${h.stats.gasMax} de gaz`);
    });
  }

  for (const c of CORPUS.filter((x) => TEZOS_GAPS[x.name])) {
    const gap = TEZOS_GAPS[c.name];
    it(`écart déclaré, jeton sans vue \`get_balance\` : ${c.name}`, C, async () => {
      const b = c.build();
      const want = await runOnVm(b.m, b.sc);
      const h = await runOnTezosHost(b.m, b.sc, { token: gap.token });
      // ces étapes-là échouent avec l'erreur annoncée, sans rien changer aux soldes ; les autres sont identiques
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

  it("commission par appel : perçue sur les appels réussis seulement", C, async () => {
    const c = CORPUS.find((x) => x.name === "commission")!;
    const b = c.build();
    const ref = await runOnVm(b.m, b.sc);
    const h = await runOnTezosHost(b.m, b.sc, { fee: FEE });
    const paidBy: Record<string, bigint> = {};
    b.sc.steps.forEach((st, i) => {
      if ("call" in st && ref[i].ok === true) paidBy[`@${st.from}`] = (paidBy[`@${st.from}`] ?? 0n) + FEE;
    });
    assert.equal(h.feesAccrued, 9n);
    for (const [i, t] of h.trace.entries()) assert.deepEqual([t.ok, t.error, t.events, t.read], [ref[i].ok, ref[i].error, ref[i].events, ref[i].read], t.step);
    const want = Object.fromEntries(Object.entries(ref[ref.length - 1].balances.native).map(([k, x]) => [k, String(BigInt(x) - (paidBy[k] ?? 0n))]));
    assert.deepEqual(h.trace[h.trace.length - 1].balances.native, want);
  });

  it("cloisonnement : ni l'argent d'un autre programme, ni les jetons d'un tiers", C, async () => {
    const native = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const a = await runOnTezosHost(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([a.trace[0].ok, a.trace[0].error, a.trace[0].balances.native["@bob"], a.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const b = await runOnTezosHost(token, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
    assert.deepEqual([b.trace[0].ok, b.trace[0].error, b.trace[0].balances.$TOK["@alice"]], [false, "MissingAuthorization", "50"]);
  });

  it("la comptabilité de l'hôte est hors d'atteinte : un programme hostile ne s'attribue ni tez ni jetons par une écriture à emplacement choisi", C, async () => {
    // le coffre honnête (programme 1) reçoit 200 TOK et 40 mutez ; le voleur (programme 2) écrit où il veut, puis tente de se payer
    HOSTILE.set("voleur", rawSlot);
    const big = (1n << 200n).toString();
    const pokes = ["0", "1", "2", tezosSlot(1, 0, false, `0x${"00".repeat(32)}`).toString(), tezosSlot(2, 1, false, `0x${"00".repeat(32)}`).toString(), ((0xffn << 168n) + 2n).toString()];
    const steps: Step[] = [
      { call: "grab", from: "bob", args: { token: "$TOK", amount: 150 } },
      { call: "drain", from: "bob", args: { amount: 30 } },
      ...pokes.flatMap((slot): Step[] => [
        { call: "poke", from: "bob", args: { slot, v: big } },
        { call: "grab", from: "bob", args: { token: "$TOK", amount: 150 } },
        { call: "drain", from: "bob", args: { amount: 30 } },
      ]),
    ];
    const h = await runOnTezosHost(thief(), { name: "vol", accounts: { alice: 100, bob: 0 }, tokens: { TOK: { alice: 500 } }, steps }, { neighbour: { m: vault(), steps: [{ call: "deposit", from: "alice", args: { token: "$TOK", amount: 200 } }, { call: "tip", from: "alice", value: 40, args: { amount: 40 } }] } });
    HOSTILE.delete("voleur");
    const shown = h.trace.map((t) => `${t.step} : ${t.error ?? "ok"}`).join("\n");
    for (const [i, t] of h.trace.entries()) {
      const call = (steps[i] as { call: string }).call;
      // l'écriture hostile peut réussir (elle reste dans l'espace du voleur) ; aucun paiement ne réussit jamais
      if (call !== "poke") assert.deepEqual([t.ok, t.error], [false, "InsufficientBalance"], shown);
      // le voleur ne détient rien, bob n'a rien gagné, alice n'a rien perdu de plus que ses dépôts
      assert.deepEqual([t.balances.native["@bob"], t.balances.native["@contract"], t.balances.native["@alice"]], ["0", "0", "60"], shown);
      assert.deepEqual(t.balances.$TOK, { "@alice": "300", "@bob": "0", "@contract": "0" }, shown);
    }
    // (à chaque étape le pilote a aussi vérifié que le contrat détient exactement ce qu'il doit au coffre honnête)
  });

  it("témoin : la variante SANS cloison de l'interpréteur est bien percée par le programme hostile de test/isolation.test.ts", C, async () => {
    // même attaque que test/isolation.test.ts : `poke` écrit 5 à l'emplacement du prix de l'oracle (programme 1, état 0)
    const intruder = client();
    intruder.name = "intrus";
    intruder.entrypoints.push({ name: "poke", params: [{ name: "slot", type: u256 }, { name: "v", type: u256 }], body: [{ k: "assign", target: { k: "stateVal", state: "seen" }, value: v("v") }] });
    const sc: Scenario = {
      name: "programme hostile",
      accounts: { alice: 1000, bob: 0 },
      steps: [
        { call: "pull", from: "bob", args: { where: "@oracle", limit: 10 } },
        { call: "poke", from: "bob", args: { slot: tezosSlot(1, 0, false, `0x${"00".repeat(32)}`).toString(), v: 5 } },
        { call: "pull", from: "bob", args: { where: "@oracle", limit: 10 } },
        { call: "pull", from: "bob", args: { where: "@oracle", limit: 100 } },
      ],
    };
    HOSTILE.set("intrus", rawSlot);
    const pierced = await runOnTezosHost(intruder, sc, { neighbour: neighbour(), host: "unpartitioned" });
    const sound = await runOnTezosHost(intruder, sc, { neighbour: neighbour() });
    HOSTILE.delete("intrus");
    // sans cloison, l'intrus a remplacé le prix (21) par 5 : la lecture plafonnée à 10 passe et rend 10
    assert.deepEqual(shownOf(pierced.trace), ["TooHigh", "ok", "10", "10"]);
    // avec la cloison : l'oracle garde 21
    assert.deepEqual(shownOf(sound.trace), ["TooHigh", "ok", "TooHigh", "42"]);
  });

  it("code d'octets malformé : chaque faute arrête l'appel proprement, et tout est annulé (état, montant joint)", C, async () => {
    const steps: Step[] = [{ call: "good", from: "alice", args: { v: 7 } }, ...FAULTS.flatMap((_, i): Step[] => [{ call: `bad_${i}`, from: "alice", value: 5, args: { v: 9 } }, { read: "seen" }])];
    HOSTILE.set("labo", malformed);
    const h = await runOnTezosHost(lab(), { name: "code malformé", accounts: { alice: 100 }, steps });
    HOSTILE.delete("labo");
    assert.equal(h.trace[0].ok, true);
    FAULTS.forEach((f, i) => {
      const [call, read] = [h.trace[1 + 2 * i], h.trace[2 + 2 * i]];
      assert.deepEqual([call.ok, call.error], [false, f.error], f.name);
      // l'écriture faite avant la faute est annulée, le montant joint est resté chez l'appelant
      assert.equal(read.read, "7", f.name);
      assert.deepEqual(read.balances.native, { "@alice": "100", "@contract": "0" }, f.name);
    });
  });

  it("limites : gaz et stockage d'une opération — l'appel qui les dépasse échoue sans rien changer", C, async () => {
    const steps: Step[] = [
      { call: "spin", from: "alice", args: { n: 1000 } },
      { call: "spin", from: "alice", args: { n: 40000 } },
      // au-delà du plafond de gaz d'une opération (1 040 000)
      { call: "spin", from: "alice", args: { n: 1000000 } },
      { call: "fill", from: "alice", value: 3, args: { from: 0, n: 100 } },
      { read: "cells", key: 99 },
      // 2 000 mots nouveaux : plus que le plafond de stockage d'une opération (60 000 octets)
      { call: "fill", from: "alice", value: 3, args: { from: 1000, n: 2000 } },
      { read: "cells", key: 1000 },
    ];
    const h = await runOnTezosHost(bench(), { name: "limites", accounts: { alice: 10 }, steps });
    assert.deepEqual(shownOf(h.trace), ["1000", "40000", "OutOfGas", "100", "100", "OutOfStorage", "0"]);
    // l'appel refusé n'a rien pris : ni le montant joint, ni l'état
    assert.deepEqual(h.trace[6].balances.native, { "@alice": "7", "@contract": "3" });
    // mesure : le coût d'un tour de boucle (9 instructions pivot) reste de l'ordre de 20 unités de gaz
    const perTurn = (h.cost[1] - h.cost[0]) / 39000;
    assert.ok(perTurn > 5 && perTurn < 60, `gaz par tour de boucle : ${perTurn}`);
    assert.ok(h.cost[1] < TEZOS_GAS_LIMIT);
  });

  it("limites : un programme plus grand que le plafond de stockage d'une opération n'est pas déposé", C, async () => {
    // 60 100 octets : en-tête valide, suivi de zéros (la machine admet 65 535 octets, Tezos non)
    HOSTILE.set("gros", (code) => [...code, ...new Array<number>(60_100 - code.length).fill(0)]);
    const m = { ...bench(), name: "gros" };
    await assert.rejects(runOnTezosHost(m, { name: "gros", accounts: { alice: 0 }, steps: [] }), /dépôt du programme[\s\S]*Storage limit exceeded/);
    HOSTILE.delete("gros");
  });

  it("cosignataires : un accord ne sert qu'une fois, et seulement pour l'appel approuvé", C, async () => {
    const sc: Scenario = {
      name: "accords",
      accounts: { alice: 0, bob: 0, carol: 0 },
      steps: [
        { call: "did_sign", from: "alice", signers: ["bob"], args: { who: "@bob" } },
        // le même appel, bob cité mais sans nouvel accord : le premier a été consommé
        { call: "did_sign", from: "alice", signers: ["bob"], args: { who: "@bob" } },
        // carol approuve cet appel-ci…
        { call: "did_sign", from: "alice", signers: ["carol"], args: { who: "@carol" } },
        // … son accord (consommé, et donné pour d'autres arguments) ne vaut pas pour celui-là
        { call: "did_sign", from: "alice", signers: ["carol"], args: { who: "@bob" } },
        // sans cosignataire cité, personne d'autre que l'appelant n'a signé
        { call: "did_sign", from: "alice", args: { who: "@bob" } },
      ],
    };
    const h = await runOnTezosHost(council(), sc, { unapproved: [1, 3] });
    assert.deepEqual(shownOf(h.trace), ["true", "BadSignature", "true", "BadSignature", "false"]);
  });
});
