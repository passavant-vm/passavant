// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Internet Computer (icp-host/, ic-cdk) : le corpus de conformité (test/corpus.ts) et
// les vérifications de cloisonnement que test/host.test.ts fait sur l'interpréteur Casper, comparés
// à la machine de référence. Le canister compilé en wasm est exécuté par PocketIC (binaire donné par
// POCKET_IC_BIN, à défaut ~/.cache/pivot-tools/pocketic/pocket-ic). Compile du Rust : PIVOT_ICP=1
// pour l'activer.
//
//   PIVOT_ICP=1 node --test test/icp-host.test.ts
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { PivotModule, Stmt } from "../src/ir.ts";
import { runOnIcpHost } from "../src/run-icp.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { CORPUS, FEE, KNOWN_GAPS } from "./corpus.ts";
import { escrow } from "./fixture-escrow.ts";

const C = { timeout: 1_800_000 };

/**
 * Écarts propres à Internet Computer, par cas du corpus : numéros des étapes où l'interpréteur ne peut pas
 * répondre comme la référence, et pourquoi. Tout le reste du cas doit être identique.
 */
const ICP_GAPS: Record<string, { steps(sc: Scenario): number[]; error: string; why: string }> = {
  jetons: {
    // les appels de `of(token, who)` : le solde d'un compte auprès d'un jeton
    steps: (sc) => sc.steps.flatMap((s, i) => ("call" in s && s.call === "of" && (s.args as Record<string, unknown> | undefined)?.who !== "@contract" ? [i] : [])),
    error: "NotPorted",
    why: "solde d'un COMPTE auprès d'un jeton (instruction 0x67) : sur Internet Computer c'est un appel asynchrone au canister du grand livre (`icrc1_balance_of`), et ce qui précède un appel asynchrone est validé pour de bon : le lire au milieu d'un programme lui ôterait le tout ou rien. L'interpréteur refuse (`NotPorted`) au lieu de répondre faux. Le solde d'un programme, lui, est servi.",
  },
};
// les deux cas qui ne font que lire le solde d'un tiers : même écart, même raison
ICP_GAPS["solde-jeton-tiers"] = ICP_GAPS.jetons;
ICP_GAPS["solde-jeton-adresse-nulle"] = ICP_GAPS.jetons;
ICP_GAPS["prelevement-tiers-signataire"] = ICP_GAPS.jetons;

/** Module minimal avec un seul point d'entrée `f(token, who, amount)`. */
function one(body: Stmt[]): PivotModule {
  const addr = { k: "address" } as const;
  return { ...escrow(), name: "probe", types: [], state: [], keyFns: [], events: [], errors: [], entrypoints: [{ name: "f", params: [{ name: "token", type: addr }, { name: "who", type: addr }, { name: "amount", type: { k: "uint", bits: 256 } }], body }] };
}
const v = (name: string) => ({ k: "var", name }) as const;

describe("interpréteur en chaîne Internet Computer (icp-host)", { skip: process.env.PIVOT_ICP !== "1" && "PIVOT_ICP=1 pour l'activer" }, () => {
  for (const c of CORPUS) {
    it(`${c.name} — ${c.title}`, C, async () => {
      const b = c.build();
      const opts = { ...(b.opts ?? {}), ...(b.neighbour ? { neighbour: b.neighbour } : {}) };
      const ref = await runOnVm(b.m, b.sc, b.neighbour ? { neighbour: b.neighbour } : {});
      const want = c.expected ? c.expected(ref, b) : ref;
      const h = await runOnIcpHost(b.m, b.sc, opts);
      // seuls les points d'entrée que le cas attend bloqués le sont
      const called = new Set(b.sc.steps.flatMap((s) => ("call" in s ? [s.call] : [])));
      assert.deepEqual(h.program.entries.filter((e) => e.blocked && called.has(e.name)).map((e) => e.name).sort(), [...(c.blocked ?? [])].filter((n) => called.has(n)).sort());
      if (b.opts?.fee) assert.equal(h.feesAccrued, b.opts.fee * BigInt(want.filter((t) => t.ok === true).length));
      else assert.equal(h.feesAccrued, 0n);
      const gap = ICP_GAPS[c.name];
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
      const h = await runOnIcpHost(b.m, b.sc, b.opts ?? {});
      // comme les autres interpréteurs : jamais de prélèvement chez un tiers, même cosignataire
      const pulls = b.sc.steps.flatMap((s, i) => ("call" in s && s.call === "pull" ? [i] : []));
      for (const i of pulls) assert.deepEqual([h.trace[i].ok, h.trace[i].error], [false, "MissingAuthorization"]);
    });
  }

  it("commission par appel : perçue sur les appels réussis seulement", C, async () => {
    const c = CORPUS.find((x) => x.name === "commission")!;
    const b = c.build();
    const ref = await runOnVm(b.m, b.sc);
    const h = await runOnIcpHost(b.m, b.sc, { fee: FEE });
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
    const a = await runOnIcpHost(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([a.trace[0].ok, a.trace[0].error, a.trace[0].balances.native["@bob"], a.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const b = await runOnIcpHost(token, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
    assert.deepEqual([b.trace[0].ok, b.trace[0].error, b.trace[0].balances.$TOK["@alice"]], [false, "MissingAuthorization", "50"]);
  });
});
