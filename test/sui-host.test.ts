// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Sui (sui-host/, Sui Move) : le corpus de conformité (test/corpus.ts) rejoué dans le banc
// d'essai local de l'outil `sui` (`sui move test`, `sui::test_scenario`) et comparé à la machine de
// référence. Aucun nœud, aucun réseau, aucune clé : le pilote écrit lui-même une configuration de
// client SANS clé dans un dossier temporaire (voir src/run-sui.ts). Le cadre de Sui est téléchargé
// une fois depuis GitHub (version épinglée dans sui-host/Move.toml).
//
//   PIVOT_SUI=1 node --test test/sui-host.test.ts          (PIVOT_SHOW_GAS=1 : coûts de chaque cas)
//
// Outil : `~/.cache/pivot-tools/sui/sui` (1.85.2), ou PIVOT_SUI_BIN ; dossier de travail : PIVOT_SUI_HOME.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { PivotModule, Stmt } from "../src/ir.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { CORPUS, FEE, KNOWN_GAPS } from "./corpus.ts";
import { escrow } from "./fixture-escrow.ts";

const C = { timeout: 3_600_000 };
// chargé à la demande : sans PIVOT_SUI=1 ce fichier ne lance pas l'outil
const driver = () => import("../src/run-sui.ts");

/**
 * Écarts propres à Sui, par cas du corpus : numéros des étapes où l'interpréteur ne peut pas
 * répondre comme la référence, et pourquoi. Tout le reste du cas doit être identique.
 */
const SUI_GAPS: Record<string, { steps(sc: Scenario): number[]; error: string; why: string }> = {
  jetons: {
    // les appels de `of(token, who)` pour un compte : le solde d'un compte auprès d'un jeton
    steps: (sc) => sc.steps.flatMap((s, i) => ("call" in s && s.call === "of" && (s.args as Record<string, unknown> | undefined)?.who !== "@contract" ? [i] : [])),
    error: "NotPorted",
    why: "solde d'un COMPTE auprès d'un jeton (instruction 0x67) : sur Sui les jetons d'un compte sont des objets `Coin<T>` qui lui appartiennent ; un contrat Move ne peut ni les énumérer ni lire un solde global (seul le propriétaire les présente dans SA transaction). L'interpréteur refuse au lieu de répondre faux. Le solde d'un programme, tenu par l'hôte, est servi.",
  },
};
// les trois cas qui lisent le solde d'un compte : même écart, même raison
SUI_GAPS["solde-jeton-tiers"] = SUI_GAPS.jetons;
SUI_GAPS["solde-jeton-adresse-nulle"] = SUI_GAPS.jetons;
SUI_GAPS["prelevement-tiers-signataire"] = SUI_GAPS.jetons;

/** Module minimal avec un seul point d'entrée `f(token, who, amount)`. */
function one(body: Stmt[]): PivotModule {
  const addr = { k: "address" } as const;
  return { ...escrow(), name: "probe", types: [], state: [], keyFns: [], events: [], errors: [], entrypoints: [{ name: "f", params: [{ name: "token", type: addr }, { name: "who", type: addr }, { name: "amount", type: { k: "uint", bits: 256 } }], body }] };
}
const v = (name: string) => ({ k: "var", name }) as const;

describe("interpréteur en chaîne Sui (sui-host, banc d'essai Move local)", { skip: process.env.PIVOT_SUI !== "1" && "PIVOT_SUI=1 pour l'activer" }, () => {
  it("la liste des écarts ne nomme que des cas du corpus", () => {
    for (const name of Object.keys(SUI_GAPS)) assert.ok(CORPUS.some((c) => c.name === name), name);
  });

  it("essais Move des vraies entrées : un refus arrête la transaction avec le sélecteur pour code ; cloisonnement face à un code écrit à la main", C, async () => {
    const { runSuiUnitTests } = await driver();
    const r = runSuiUnitTests();
    assert.equal(r.failed, 0, r.out.slice(-3000));
    assert.ok(r.passed >= 32, `essais passés : ${r.passed}`);
  });

  for (const c of CORPUS) {
    const gap = SUI_GAPS[c.name];
    it(`${c.name} — ${c.title}${gap ? " [écart Sui : solde d'un compte]" : ""}`, C, async () => {
      const { runOnSuiHost, SUI_MAX_COMPUTATION } = await driver();
      const b = c.build();
      const opts = { ...(b.opts ?? {}), ...(b.neighbour ? { neighbour: b.neighbour } : {}) };
      const ref = await runOnVm(b.m, b.sc, b.neighbour ? { neighbour: b.neighbour } : {});
      const want = c.expected ? c.expected(ref, b) : ref;
      const h = await runOnSuiHost(b.m, b.sc, opts);
      // seuls les points d'entrée que le cas attend bloqués le sont
      const called = new Set(b.sc.steps.flatMap((s) => ("call" in s ? [s.call] : [])));
      assert.deepEqual(h.program.entries.filter((e) => e.blocked && called.has(e.name)).map((e) => e.name).sort(), [...(c.blocked ?? [])].filter((n) => called.has(n)).sort());
      if (process.env.PIVOT_SHOW_GAS) console.log(`Sui ${c.name} : ${h.calls.length} appels, au plus ${Math.max(0, ...h.cost)} instructions pivot, ${Math.max(0, ...h.calls.map((x) => x.touched))} mots d'état touchés et ${Math.max(0, ...h.calls.map((x) => x.argBytes))} octets d'arguments par appel ; programme ${h.deploy.bytes} octets ; ${h.test.segments} essai(s) Move, ${h.test.gas.join(" + ")} unités de calcul banc compris ; ${h.test.seconds.toFixed(0)} s`);
      // aucun appel n'a manqué de gaz, et chaque essai tient dans le plafond d'une transaction
      for (const x of h.calls) assert.notEqual(x.code, -1, "un appel dépasse le plafond de calcul d'une transaction");
      for (const g of h.test.gas) assert.ok(g < SUI_MAX_COMPUTATION, `unités de calcul d'un essai : ${g}`);
      if (!gap) {
        assert.deepEqual(compare(want, h.trace), []);
        assert.equal(h.feesAccrued, (b.opts?.fee ?? 0n) * BigInt(want.filter((t) => t.ok === true).length));
        return;
      }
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
      const { runOnSuiHost } = await driver();
      const b = c.build();
      const h = await runOnSuiHost(b.m, b.sc, b.opts ?? {});
      const pulls = b.sc.steps.flatMap((s, i) => ("call" in s && s.call === "pull" ? [i] : []));
      for (const i of pulls) assert.deepEqual([h.trace[i].ok, h.trace[i].error], [false, "MissingAuthorization"]);
    });
  }

  it("commission par appel : perçue sur les appels réussis seulement", C, async () => {
    const { runOnSuiHost } = await driver();
    const b = CORPUS.find((x) => x.name === "commission")!.build();
    const ref = await runOnVm(b.m, b.sc);
    const h = await runOnSuiHost(b.m, b.sc, { fee: FEE });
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
    const { runOnSuiHost } = await driver();
    const native = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const a = await runOnSuiHost(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([a.trace[0].ok, a.trace[0].error, a.trace[0].balances.native["@bob"], a.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const b = await runOnSuiHost(token, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
    assert.deepEqual([b.trace[0].ok, b.trace[0].error, b.trace[0].balances.$TOK["@alice"], b.trace[0].balances.$TOK["@bob"]], [false, "MissingAuthorization", "50", "0"]);
  });

  it("un appel ne joint qu'un jeton : un scénario qui en nomme deux dans le même appel est refusé avant toute exécution", C, async () => {
    const { runOnSuiHost } = await driver();
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: { k: "caller" } }, to: { k: "address", expr: v("who") }, amount: v("amount") }]);
    await assert.rejects(runOnSuiHost(token, { name: "deux jetons", accounts: { alice: 0 }, tokens: { TOK: { alice: 5 }, ALT: { alice: 5 } }, steps: [{ call: "f", from: "alice", args: { token: "$TOK", who: "$ALT", amount: 1 } }] }), /un appel ne joint qu'un jeton/);
  });

  it("scénario rejoué en plusieurs essais Move (reprise de l'état) et programme déposé par morceaux : même trace", C, async () => {
    const { runOnSuiHost } = await driver();
    for (const name of ["textes", "jetons"]) {
      const b = CORPUS.find((x) => x.name === name)!.build();
      const whole = await runOnSuiHost(b.m, b.sc, { stagedDeploy: 100 });
      const cut = await runOnSuiHost(b.m, b.sc, { segment: 4 });
      assert.equal(whole.test.segments, 1);
      assert.ok(cut.test.segments > 1);
      assert.deepEqual(compare(whole.trace, cut.trace), []);
      assert.deepEqual(cut.cost, whole.cost);
    }
  });

  it("plafond de calcul : coût mesuré par appel et par instruction pivot ; une boucle trop longue échoue en OutOfGas sans rien écrire", C, async () => {
    const { runOnSuiHost, SUI_MAX_COMPUTATION } = await driver();
    const u64 = { k: "uint", bits: 64 } as const;
    const n64 = (x: number) => ({ k: "lit", type: u64, value: String(x) }) as const;
    const m: PivotModule = {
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
    };
    const spin = (n: number) => ({ call: "spin", from: "alice", args: { n } });
    const sc = { name: "boucle", accounts: { alice: 0 }, steps: [{ call: "noop", from: "alice" }, spin(10), spin(1000), spin(4000), { read: "last" }, spin(10_000_000), { read: "last" }] };
    const h = await runOnSuiHost(m, sc, { perCall: true });
    assert.deepEqual(h.trace.map((t) => t.error ?? t.returned ?? t.read ?? "ok"), ["ok", "10", "1000", "4000", "4000", "OutOfGas", "4000"]);
    const [noop, s10, s1000, s4000] = h.calls;
    // un tour de boucle = 9 instructions pivot (2 LOADL, CMP, JZ, LOADL, PUSH1, ARITH, STOREL, JUMP)
    assert.equal((s1000.instructions - s10.instructions) / 990, 9);
    for (const x of [noop, s10, s1000, s4000]) assert.ok(x.gas !== undefined && x.gas > 0 && x.gas < SUI_MAX_COMPUTATION, `unités de calcul : ${x.gas}`);
    // le tarif Sui monte par paliers avec le nombre d'instructions Move d'une transaction : le coût par tour croît
    const early = (s1000.gas! - s10.gas!) / 990;
    const late = (s4000.gas! - s1000.gas!) / 3000;
    assert.ok(late >= early, `unités par tour : ${early} puis ${late}`);
    if (process.env.PIVOT_SHOW_GAS) console.log(`Sui, unités de calcul : appel vide ${noop.gas} ; boucle de 10 tours ${s10.gas}, de 1 000 tours ${s1000.gas}, de 4 000 tours ${s4000.gas} ; par tour ${early.toFixed(2)} puis ${late.toFixed(2)} (≈ ${(late / 9).toFixed(2)} par instruction pivot au dernier palier atteint) ; plafond d'une transaction ${SUI_MAX_COMPUTATION}`);
  });
});
