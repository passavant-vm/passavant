// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur TON (ton-host/, FunC) : le corpus de conformité (test/corpus.ts) rejoué dans
// l'émulateur TVM local `@ton/sandbox` et comparé à la machine de référence. Aucun nœud, aucun
// réseau. Les dépendances TON sont dans ton-host/ (`npm install --ignore-scripts` dans ce dossier).
//
//   PIVOT_TON=1 node --test test/ton-host.test.ts          (PIVOT_SHOW_GAS=1 : gaz de chaque cas)
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { compileProgram } from "../src/bytecode.ts";
import type { PivotModule, Stmt } from "../src/ir.ts";
import { compare, runOnVm } from "../src/scenario.ts";
import { CORPUS, council, FEE, KNOWN_GAPS } from "./corpus.ts";
import { escrow } from "./fixture-escrow.ts";

const C = { timeout: 600_000 };
// chargés à la demande : sans PIVOT_TON=1 ce fichier ne touche pas aux paquets de ton-host/node_modules
const driver = () => import("../src/run-ton.ts");
const harness = () => import("../ton-host/harness.ts");

/** Limite de gaz d'une transaction sur la chaîne de base de TON (paramètre 21 de la configuration de l'émulateur). */
const TON_GAS_LIMIT = 1_000_000;

/**
 * Cas du corpus que l'interpréteur TON ne joue pas comme la référence, et pourquoi.
 * - `refused` : le pilote refuse le programme avant tout envoi (message attendu) ;
 * - `gas` : le programme est porté et donne la même trace que la référence, mais certains appels
 *   demandent plus de gaz qu'une transaction TON n'en accorde. Vérifié des deux côtés : avec la
 *   vraie limite ces appels échouent en `OutOfGas` ; avec la limite levée (mesure, impossible sur
 *   un réseau) la trace est identique.
 */
const TON_GAPS: Record<string, { kind: "refused"; message: RegExp; why: string } | { kind: "gas"; why: string }> = {
  jetons: {
    kind: "refused",
    message: /jetons ne sont pas pris en charge/,
    why: "jetons : sur TON un jeton (jetton) est un contrat par détenteur, et tout transfert ou lecture de solde est un échange de messages asynchrone ; les opcodes TOKEN, TOKBAL, TOKBALOF et TOKDEC ne sont pas portés.",
  },
  "solde-jeton-tiers": { kind: "refused", message: /jetons ne sont pas pris en charge/, why: "jetons non portés sur TON" },
  "prelevement-tiers-signataire": { kind: "refused", message: /jetons ne sont pas pris en charge/, why: "jetons non portés sur TON" },
  "solde-jeton-adresse-nulle": { kind: "refused", message: /jetons ne sont pas pris en charge/, why: "jetons non portés sur TON" },
  "rempart-trois-styles": { kind: "gas", why: "la simulation d'un tir (boucle) demande jusqu'à ~2,5 millions de gaz ; une transaction en accorde 1 million." },
  "rempart-dix-niveaux": { kind: "gas", why: "la simulation d'un tir (boucle) demande jusqu'à ~2,6 millions de gaz ; une transaction en accorde 1 million." },
};

/** Module minimal avec un seul point d'entrée `f(token, who, amount)`. */
function one(body: Stmt[]): PivotModule {
  const addr = { k: "address" } as const;
  return { ...escrow(), name: "probe", types: [], state: [], keyFns: [], events: [], errors: [], entrypoints: [{ name: "f", params: [{ name: "token", type: addr }, { name: "who", type: addr }, { name: "amount", type: { k: "uint", bits: 256 } }], body }] };
}
const v = (name: string) => ({ k: "var", name }) as const;

describe("interpréteur en chaîne TON (ton-host, émulateur TVM local)", { skip: process.env.PIVOT_TON !== "1" && "PIVOT_TON=1 pour l'activer" }, () => {
  it("la liste des écarts ne nomme que des cas du corpus", () => {
    for (const name of Object.keys(TON_GAPS)) assert.ok(CORPUS.some((c) => c.name === name), name);
  });

  for (const c of CORPUS) {
    const gap = TON_GAPS[c.name];
    it(`${c.name} — ${c.title}${gap ? ` [écart TON : ${gap.kind === "gas" ? "gaz" : "refusé"}]` : ""}`, C, async () => {
      const { runOnTonHost } = await driver();
      const b = c.build();
      const opts = { ...(b.opts ?? {}), ...(b.neighbour ? { neighbour: b.neighbour } : {}) };
      if (gap?.kind === "refused") return void (await assert.rejects(runOnTonHost(b.m, b.sc, opts), gap.message, gap.why));
      const ref = await runOnVm(b.m, b.sc, b.neighbour ? { neighbour: b.neighbour } : {});
      const want = c.expected ? c.expected(ref, b) : ref;
      const h = await runOnTonHost(b.m, b.sc, opts);
      assert.equal(h.limits.gasLimit, BigInt(TON_GAS_LIMIT));
      // seuls les points d'entrée que le cas attend bloqués le sont
      const called = new Set(b.sc.steps.flatMap((s) => ("call" in s ? [s.call] : [])));
      assert.deepEqual(h.program.entries.filter((e) => e.blocked && called.has(e.name)).map((e) => e.name).sort(), [...(c.blocked ?? [])].filter((n) => called.has(n)).sort());
      if (process.env.PIVOT_SHOW_GAS) console.log(`gaz TON ${c.name} : max ${Math.max(0, ...h.cost)}, total ${h.cost.reduce((a, x) => a + x, 0)} sur ${h.cost.length} appels ; dépôt ${h.deploy.gasUsed} (${h.deploy.bytes} octets, ${h.deploy.cells} cellules) ; message d'appel le plus gros : ${Math.max(0, ...h.calls.map((x) => x.messageCells))} cellules`);
      if (!gap) {
        assert.deepEqual(compare(want, h.trace), []);
        assert.equal(h.feesAccrued, (b.opts?.fee ?? 0n) * BigInt(want.filter((t) => t.ok === true).length));
        for (const g of h.cost) assert.ok(g < TON_GAS_LIMIT, `un appel a épuisé le gaz (${g})`);
        return;
      }
      // écart de gaz : avec la vraie limite, des appels que la référence réussit échouent, et seulement faute de gaz
      const failed = h.trace.flatMap((t, i) => (want[i].ok === true && t.ok === false ? [t.error] : []));
      assert.ok(failed.includes("OutOfGas"), gap.why);
      // … et le premier écart avec la référence est bien un appel à court de gaz
      const first = compare(want, h.trace)[0];
      assert.equal(h.trace[first.index].error, "OutOfGas", first.step);
      // limite levée (mesure seulement) : même trace que la référence, donc seul le gaz manque
      const lifted = await runOnTonHost(b.m, b.sc, { ...opts, gasLimit: 100_000_000n });
      assert.deepEqual(compare(want, lifted.trace), []);
      const most = Math.max(...lifted.cost);
      assert.ok(most > TON_GAS_LIMIT && most < 4 * TON_GAS_LIMIT, `gaz du plus gros appel : ${most}`);
      if (process.env.PIVOT_SHOW_GAS) console.log(`gaz TON ${c.name}, limite levée : max ${most} ; ${lifted.cost.filter((g) => g > TON_GAS_LIMIT).length} appels sur ${lifted.cost.length} dépassent ${TON_GAS_LIMIT}`);
    });
  }

  it("écart connu de la référence (jetons prélevés chez un tiers cosignataire) : refusé, comme tout programme à jetons", C, async () => {
    const { runOnTonHost } = await driver();
    for (const c of KNOWN_GAPS) {
      const b = c.build();
      await assert.rejects(runOnTonHost(b.m, b.sc, b.opts ?? {}), /jetons ne sont pas pris en charge/);
    }
  });

  it("un programme qui utilise un opcode non porté est refusé avant tout envoi, avec l'opcode et le point d'entrée", C, async () => {
    const { runOnTonHost, tonUnsupported } = await driver();
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    assert.deepEqual(tonUnsupported(compileProgram(token)), ["TOKEN (transfert de jetons) dans f"]);
    // même sans jeton déclaré dans le scénario
    await assert.rejects(runOnTonHost(token, { name: "vol", accounts: { alice: 0, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@alice", amount: 50 } }] }), /n'est pas porté : TOKEN \(transfert de jetons\) dans f/);
    assert.deepEqual(tonUnsupported(compileProgram(escrow())), []);
  });

  it("commission par appel : perçue sur les appels réussis seulement", C, async () => {
    const { runOnTonHost } = await driver();
    const b = CORPUS.find((x) => x.name === "commission")!.build();
    const ref = await runOnVm(b.m, b.sc);
    const h = await runOnTonHost(b.m, b.sc, { fee: FEE });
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

  it("cloisonnement : un programme ne peut pas dépenser l'argent d'un autre programme du même hôte", C, async () => {
    const { runOnTonHost } = await driver();
    const native = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const a = await runOnTonHost(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([a.trace[0].ok, a.trace[0].error, a.trace[0].balances.native["@bob"], a.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
  });

  it("prix réels du gaz et de l'acheminement : même trace, seul le solde des comptes diffère des frais", C, async () => {
    const { runOnTonHost } = await driver();
    const b = CORPUS.find((x) => x.name === "sequestre")!.build();
    const ref = await runOnVm(b.m, b.sc);
    const h = await runOnTonHost(b.m, b.sc, { fees: "real" });
    assert.deepEqual(compare(ref, h.trace, { skipAccountNative: true }), []);
    // le paiement du séquestre sort bien de l'hôte, en entier, vers le bénéficiaire
    const paid = h.calls.flatMap((x) => x.payouts.map((p) => p.amount));
    assert.deepEqual(paid, [30n]);
    // chaque appel arrivé à l'hôte a coûté des frais à son auteur, jamais plus que la provision de gaz
    for (const x of h.calls.filter((y) => y.sent)) assert.ok(x.fees > 0n && x.fees < 100_000_000n, String(x.fees));
    const last = h.trace[h.trace.length - 1].balances.native;
    for (const a of ["@alice", "@bob", "@carol"]) assert.ok(BigInt(last[a]) < BigInt(ref[ref.length - 1].balances.native[a]), a);
    if (process.env.PIVOT_SHOW_GAS) console.log("frais réels TON (nanotons) par appel du séquestre :", h.calls.map((x) => (x.sent ? `${x.gasUsed} gaz → ${x.fees}` : "non émis")).join(" ; "));
  });

  it("limite de gaz : une boucle trop longue échoue en OutOfGas sans rien écrire ; coût mesuré par instruction pivot", C, async () => {
    const { runOnTonHost } = await driver();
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
    const sc = { name: "boucle", accounts: { alice: 0 }, steps: [{ call: "noop", from: "alice" }, spin(10), spin(60), { read: "last" }, spin(100_000), { read: "last" }] };
    const h = await runOnTonHost(m, sc);
    assert.deepEqual(h.trace.map((t) => t.error ?? t.returned ?? t.read ?? "ok"), ["ok", "10", "60", "60", "OutOfGas", "60"]);
    assert.equal(h.cost[3], TON_GAS_LIMIT);
    // un tour de boucle = 9 instructions pivot (2 LOADL, CMP, JZ, LOADL, PUSH1, ARITH, STOREL, JUMP)
    const perTurn = (h.cost[2] - h.cost[1]) / 50;
    assert.ok(perTurn > 5_000 && perTurn < 15_000, `gaz par tour : ${perTurn}`);
    assert.ok(h.cost[0] > 5_000 && h.cost[0] < 30_000, `gaz d'un appel vide : ${h.cost[0]}`);
    if (process.env.PIVOT_SHOW_GAS) console.log(`gaz TON : appel vide ${h.cost[0]} ; tour de boucle ${perTurn} (≈ ${Math.round(perTurn / 9)} par instruction pivot) ; ≈ ${Math.floor((TON_GAS_LIMIT - h.cost[0]) / perTurn)} tours par transaction`);
  });

  it("cosignataires : un accord vaut pour un appel précis d'un appelant précis, et une seule fois", C, async () => {
    const { TonHost, hostErrorCodes } = await harness();
    const codes = hostErrorCodes();
    const host = await TonHost.create();
    const [alice, bob, carol] = [await host.account("@alice", 0n), await host.account("@bob", 0n), await host.account("@carol", 0n)];
    const program = compileProgram(council());
    const { id } = await host.deploy(Buffer.from(program.code.slice(2), "hex"));
    const entry = program.entries.find((e) => e.name === "decide")!.index;
    // decide(id, members, threshold) : la liste [alice, bob, carol] commence à 0 et a 3 éléments
    const decide = (from: string, n: bigint, more: { cosigners?: string[]; preapproved?: boolean } = {}) => host.call({ from, program: id, entry, attached: 0n, args: [n, 3n, 2n], lists: [alice, bob, carol], ...more });
    const outcome = async (x: ReturnType<typeof decide>) => {
      const r = await x;
      return r.ok ? r.result : r.exitCode;
    };
    const notEnough = [...Object.entries(program.errors)].find(([, name]) => name === "NotEnoughSignatures")![0];
    const { tonErrorCode } = await driver();
    // accord de bob envoyé, puis l'appel : 2 signataires
    assert.equal(await outcome(decide("@alice", 1n, { cosigners: ["@bob"] })), 2n);
    // le même appel sans nouvel accord : l'accord a été consommé
    assert.equal(await outcome(decide("@alice", 1n, { cosigners: ["@bob"], preapproved: true })), codes.get("BadSignature"));
    // sans cosignataire : pas assez de signatures
    assert.equal(await outcome(decide("@alice", 1n)), tonErrorCode(notEnough));
    // un accord donné pour l'appel de alice (id = 2) ne sert ni à carol, ni à alice pour d'autres arguments
    const call2 = host.callCell({ from: "@alice", program: id, entry, attached: 0n, args: [2n, 3n, 2n], lists: [alice, bob, carol] });
    await host.approve("@bob", call2, "@alice");
    assert.equal(await outcome(decide("@carol", 2n, { cosigners: ["@bob"], preapproved: true })), codes.get("BadSignature"));
    assert.equal(await outcome(decide("@alice", 3n, { cosigners: ["@bob"], preapproved: true })), codes.get("BadSignature"));
    // … mais il sert bien, une fois, à l'appel prévu (les échecs précédents ne l'ont pas consommé)
    assert.equal(await outcome(decide("@alice", 2n, { cosigners: ["@bob"], preapproved: true })), 2n);
    assert.equal(await outcome(decide("@alice", 2n, { cosigners: ["@bob"], preapproved: true })), codes.get("BadSignature"));
    // l'exploitant seul retire les commissions
    assert.equal(await host.withdrawFees("@alice"), codes.get("NotOwner"));
    assert.equal(await host.withdrawFees(), 0);
  });
});
