// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur en chaîne (contracts/PivotHost.sol) : le pivot n'est plus traduit, il est
// compilé en programme (src/bytecode.ts) et exécuté tel quel sur une EVM locale.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { validate } from "../src/validate.ts";
import { hashWords, otsVerify } from "../src/wots.ts";
import { textWord, wordText, compileProgram } from "../src/bytecode.ts";
import type { PivotModule, Stmt } from "../src/ir.ts";
import { spawnSync } from "node:child_process";
import { CARDANO_TX_LIMITS, runOnCardanoHost } from "../src/run-cardano.ts";
import { runOnCasperHost } from "../src/run-casper.ts";
import type { PlanRun } from "../src/run-plan.ts";
import { compileForPolkaVM, runOnRpc } from "../src/run-rpc.ts";
import { runOnSolanaHost } from "../src/run-solana.ts";
import { compileSolidity, EVM_CHAINS, hostSources, loadScenario, runOnHost, type EvmChain } from "../src/run-evm.ts";
import { compare, runOnVm, type Scenario, type Step } from "../src/scenario.ts";
import { base40, corpusCase, FEE, k1, k2, s1, safetyTrace, w } from "./corpus.ts";
import { escrow } from "./fixture-escrow.ts";

// Les programmes et les scénarios comparés à la machine de référence viennent du corpus de
// conformité (test/corpus.ts) : la même liste que joue src/conformance.ts sur chaque interpréteur.
// Restent ici les vérifications propres à un hôte (taille du contrat, commission, cloisonnement).
const pick = (name: string) => corpusCase(name).build();
const T = { timeout: 300_000 };
const sc = pick("sequestre").sc;

/** Module minimal avec un seul point d'entrée `f(token, who, amount)`. */
function one(body: Stmt[]): PivotModule {
  const addr = { k: "address" } as const;
  return { ...escrow(), name: "probe", types: [], state: [], keyFns: [], events: [], errors: [], entrypoints: [{ name: "f", params: [{ name: "token", type: addr }, { name: "who", type: addr }, { name: "amount", type: { k: "uint", bits: 256 } }], body }] };
}
const v = (name: string) => ({ k: "var", name }) as const;

describe("interpréteur en chaîne (PivotHost)", () => {
  it("le compilateur produit un programme et bloque ce qu'il ne sait pas représenter", () => {
    const p = compileProgram(escrow());
    assert.match(p.code, /^0x505631/); // « PV1 »
    assert.deepEqual(p.stats, { entrypoints: 3, blocked: 1, blockedNames: ["escrow_cancel"] });
    const m = escrow();
    // une liste de mots est un paramètre accepté ; une liste de listes ne l'est pas
    m.entrypoints.push({ name: "list", params: [{ name: "s", type: { k: "array", of: { k: "array", of: { k: "uint", bits: 256 } } } }], body: [] });
    assert.match(compileProgram(m).entries[3].reason ?? "", /pas un mot de 256 bits/);
    // texte court : un mot (31 octets UTF-8 au plus) ; au-delà, le point d'entrée est bloqué
    m.entrypoints.push({ name: "text", params: [{ name: "s", type: { k: "string" } }], returns: { k: "string" }, body: [{ k: "return", value: { k: "lit", type: { k: "string" }, value: "é".repeat(15) } }] });
    m.entrypoints.push({ name: "long_text", params: [], returns: { k: "string" }, body: [{ k: "return", value: { k: "lit", type: { k: "string" }, value: "x".repeat(32) } }] });
    m.entrypoints.push({ name: "too_long", params: [], returns: { k: "string" }, body: [{ k: "return", value: { k: "lit", type: { k: "string" }, value: "x".repeat(1025) } }] });
    const q = compileProgram(m);
    // texte court : dans le mot ; texte long : rangé par l'interpréteur ; au-delà de 1 024 octets : bloqué
    assert.deepEqual([q.entries[4].blocked, q.entries[5].blocked, q.entries[6].blocked], [false, false, true]);
    assert.match(q.entries[6].reason ?? "", /1024 au plus/);
    assert.equal(wordText(textWord("Coin é")), "Coin é");
    assert.equal(textWord("ab"), `0x6162${"0".repeat(58)}02`);
  });

  it("séquestre : même trace que la machine de référence, sans commission", T, async () => {
    const h = await runOnHost(escrow(), sc);
    assert.deepEqual(compare(await runOnVm(escrow(), sc), h.trace), []);
    assert.equal(h.feesAccrued, 0n);
  });

  it("le contrat interpréteur tient dans la taille maximale d'un contrat EVM (24 576 octets)", T, () => {
    for (const version of ["cancun", "paris"]) {
      const c = compileSolidity(hostSources(), version);
      for (const name of ["PivotHost", "PivotHostStorage"]) assert.ok(c[name].deployedSize > 1000 && c[name].deployedSize < 24576, `${name} ${version} : ${c[name].deployedSize}`);
    }
  });

  // Appels entre programmes : « oracle » tient un prix et note qui l'a lu ; « client » l'appelle.
  const client = () => pick("appel-entre-programmes").m;
  const duo = pick("appel-entre-programmes").sc;
  const neighbour = () => pick("appel-entre-programmes").neighbour!;

  it("appel entre programmes : valeur renvoyée, appelant vu par l'appelé, échec propagé, paiement d'un programme à l'autre", T, async () => {
    const ref = await runOnVm(client(), duo, { neighbour: neighbour() });
    assert.deepEqual(ref.map((t) => ("ok" in t ? (t.ok ? (t.returned ?? "ok") : t.error) : t.read)), ["42", "TooHigh", "42", "@contract", "@contract", "UnknownProgram", "InsufficientBalance", "ok", "InsufficientBalance", "ok"]);
    assert.deepEqual(ref[0].events, [{ name: "Doubled", args: ["42"] }]);
    assert.equal(ref[9].balances.native["@bob"], "300");
    const h = await runOnHost(client(), duo, { neighbour: neighbour() });
    assert.equal(h.program.stats.blocked, 0);
    assert.deepEqual(compare(ref, h.trace), []);
  });

  it("appel entre programmes sur l'interpréteur Casper : même trace que la machine de référence", { timeout: 1_800_000, skip: process.env.PIVOT_CARGO !== "1" && "PIVOT_CARGO=1 pour l'activer" }, async () => {
    const ref = await runOnVm(client(), duo, { neighbour: neighbour() });
    const h = await runOnCasperHost(client(), duo, { neighbour: neighbour() });
    assert.equal(h.program.stats.blocked, 0);
    assert.deepEqual(compare(ref, h.trace), []);
  });

  it("appel entre programmes sur l'interpréteur Solana : même trace que la machine de référence", { timeout: 1_800_000, skip: process.env.PIVOT_SOLANA !== "1" && "PIVOT_SOLANA=1 pour l'activer" }, async () => {
    const ref = await runOnVm(client(), duo, { neighbour: neighbour() });
    const h = await runOnSolanaHost(client(), duo, { neighbour: neighbour() });
    assert.equal(h.program.stats.blocked, 0);
    assert.deepEqual(compare(ref, h.trace), []);
  });

  it("appel entre programmes : sans lien de compilation le point d'entrée est bloqué ; la profondeur est bornée", T, async () => {
    assert.deepEqual(compileProgram(client()).stats.blockedNames, ["pull", "who_read", "take"]);
    // un programme qui se rappelle lui-même sans fin
    // un programme qui se rappelle lui-même sans fin
    const { m: loop, sc, neighbour: self } = pick("recursion");
    const ref = await runOnVm(loop, sc);
    assert.equal(ref[0].error, "CallTooDeep");
    assert.deepEqual(compare(ref, (await runOnHost(loop, sc, { neighbour: self })).trace), []);
  });

  // Textes longs : un carnet garde un préfixe, y accole un numéro et un suffixe.
  const notebook = () => pick("textes").m;
  const texts = pick("textes").sc;

  it("textes longs : littéral, argument, concaténation, nombre en texte, longueur, égalité, plafond de 1 024 octets", T, async () => {
    const ref = await runOnVm(notebook(), texts);
    assert.equal(ref[7].returned, `${base40}123456789.json`);
    assert.deepEqual(ref[7].events, [{ name: "Labelled", args: ["123456789", `${base40}123456789.json`] }]);
    assert.deepEqual([ref[4].returned, ref[9].returned, ref[10].returned, ref[11].returned, ref[14].returned], ["9", "53", true, false, "0"]);
    assert.deepEqual(ref.slice(15).map((t) => t.returned ?? t.error), ["190", "380", "760", "TextTooLong", "TextTooLong"]);
    const h = await runOnHost(notebook(), texts);
    assert.equal(h.program.stats.blocked, 0);
    assert.deepEqual(compare(ref, h.trace), []);
  });

  for (const [label, flag, run] of [["Casper", "PIVOT_CARGO", runOnCasperHost], ["Solana", "PIVOT_SOLANA", runOnSolanaHost], ["Cardano", "PIVOT_AIKEN", runOnCardanoHost]] as const) {
    it(`textes longs sur l'interpréteur ${label} : même trace que la machine de référence`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      const h = await run(notebook(), texts);
      assert.equal(h.program.stats.blocked, 0);
      assert.deepEqual(compare(await runOnVm(notebook(), texts), h.trace), []);
    });
  }

  // Plusieurs signataires par appel et listes en paramètre : un conseil compte ceux de ses membres qui ont signé.
  const council = () => pick("signataires").m;
  const cosigned = pick("signataires").sc;

  it("plusieurs signataires par appel, listes en paramètre : machine de référence et interpréteur EVM", T, async () => {
    const ref = await runOnVm(council(), cosigned);
    assert.deepEqual(ref.filter((t) => t.ok !== undefined).map((t) => t.returned ?? t.error), ["NotEnoughSignatures", "2", "4", "NotEnoughSignatures", "2", "0", "3", true, false, true, false, "@carol", "IndexOutOfBounds", "NotEnoughSignatures"]);
    assert.equal(ref[15].read, "7");
    const h = await runOnHost(council(), cosigned);
    assert.equal(h.program.stats.blocked, 0);
    assert.deepEqual(compare(ref, h.trace), []);
  });

  // Sous-programmes : du code partagé par plusieurs points d'entrée, avec ses propres variables.
  const shared = () => pick("sous-programmes").m;
  const sharing = pick("sous-programmes").sc;

  it("sous-programmes : appels imbriqués, retour anticipé, variables propres, listes transmises", T, async () => {
    assert.deepEqual(validate(shared()), []);
    const ref = await runOnVm(shared(), sharing);
    assert.deepEqual(ref.map((t) => t.returned ?? t.error ?? t.read), ["NotEnoughSignatures", "4", "8", "22", "122", "502"]);
    const h = await runOnHost(shared(), sharing);
    assert.equal(h.program.stats.blocked, 0);
    assert.deepEqual(compare(ref, h.trace), []);
    // un sous-programme n'appelle que ceux déclarés avant lui
    const bad = shared();
    bad.functions!.reverse();
    assert.match(JSON.stringify(validate(bad)), /appelé avant sa déclaration/);
    assert.equal(compileProgram(bad).stats.blocked, 2);
  });

  for (const [label, flag, run] of [["Casper", "PIVOT_CARGO", runOnCasperHost], ["Solana", "PIVOT_SOLANA", runOnSolanaHost], ["Cardano", "PIVOT_AIKEN", runOnCardanoHost]] as const) {
    it(`sous-programmes sur l'interpréteur ${label} : même trace que la machine de référence`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      const h = await run(shared(), sharing);
      assert.equal(h.program.stats.blocked, 0);
      assert.deepEqual(compare(await runOnVm(shared(), sharing), h.trace), []);
    });
  }

  // Signature à usage unique à base de hachage (résistante au quantique) : un coffre dont le
  // retrait exige, en plus de l'appelant, une signature WOTS ; la clé est remplacée à chaque usage.
  const safe = () => pick("signature-usage-unique").m;
  const safety = pick("signature-usage-unique").sc;

  it("signature à usage unique à base de hachage et coup caché : référence, machine pivot et EVM", T, async () => {
    assert.equal(otsVerify(k1, hashWords([w(40), k2]), s1), true);
    assert.equal(otsVerify(k1, hashWords([w(41), k2]), s1), false);
    const ref = await runOnVm(safe(), safety);
    assert.deepEqual(ref.map((t) => t.error ?? t.returned ?? t.read ?? "ok"), safetyTrace);
    const h = await runOnHost(safe(), safety);
    assert.equal(h.program.stats.blocked, 0);
    assert.deepEqual(compare(ref, h.trace), []);
    if (process.env.PIVOT_SHOW_GAS) console.log("gaz paiement signé:", h.gas[9], "refusé:", h.gas[3]);
  });

  for (const [label, flag, run] of [["Casper", "PIVOT_CARGO", runOnCasperHost], ["Solana", "PIVOT_SOLANA", runOnSolanaHost], ["Cardano", "PIVOT_AIKEN", runOnCardanoHost]] as const) {
    it(`signature à usage unique sur l'interpréteur ${label} : même trace que la machine de référence`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      const h = await run(safe(), safety);
      assert.equal(h.program.stats.blocked, 0);
      assert.deepEqual(compare(await runOnVm(safe(), safety), h.trace), []);
    });
  }

  it("cosignatures sur EVM : une signature ne sert qu'une fois, et seulement pour l'appel signé", T, async () => {
    const decide = (from: string, id: number, signers?: string[]): Step => ({ call: "decide", from, ...(signers ? { signers } : {}), args: { id, members: ["@alice", "@bob", "@carol"], threshold: 2 } });
    const sc: Scenario = { name: "cosignatures", accounts: { alice: 1000, bob: 1000, carol: 1000 }, steps: [decide("alice", 1, ["bob"]), decide("alice", 1), decide("alice", 2), decide("carol", 1), decide("alice", 1), decide("alice", 1, ["bob"]), decide("alice", 1, ["bob"])] };
    let bobs: string[] = [];
    const h = await runOnHost(council(), sc, {
      cosign: (call, records) => {
        if (call === 0) bobs = records; // la cosignature de bob pour l'appel n° 0
        if (call === 5) return [records[0].slice(0, -2) + "00"]; // signature abîmée
        if (call === 6) return [records[0], records[0]]; // la même, deux fois dans l'appel
        return call === 0 ? records : bobs; // rejouée telle quelle
      },
    });
    assert.deepEqual(
      h.trace.map((t) => t.returned ?? t.error),
      // acceptée ; rejouée à l'identique ; pour d'autres arguments ; par un autre appelant ; rejouée encore ; abîmée ; doublée
      ["2", "BadSignature", "NotEnoughSignatures", "NotEnoughSignatures", "BadSignature", "BadSignature", "BadSignature"],
    );
  });

  for (const [label, flag, run] of [["Casper", "PIVOT_CARGO", runOnCasperHost], ["Solana", "PIVOT_SOLANA", runOnSolanaHost], ["Cardano", "PIVOT_AIKEN", runOnCardanoHost]] as const) {
    it(`plusieurs signataires sur l'interpréteur ${label} : même trace que la machine de référence`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      const h = await run(council(), cosigned);
      assert.equal(h.program.stats.blocked, 0);
      assert.deepEqual(compare(await runOnVm(council(), cosigned), h.trace), []);
    });
  }

  // Famille EVM : le même contrat, compilé sans instruction postérieure à « paris », sous l'identifiant de chaque chaîne.
  for (const chain of Object.keys(EVM_CHAINS).filter((c) => c !== "ethereum") as EvmChain[]) {
    it(`${EVM_CHAINS[chain].label} : même trace que la machine de référence`, T, async () => {
      const h = await runOnHost(escrow(), sc, { chain });
      assert.deepEqual(compare(await runOnVm(escrow(), sc), h.trace), []);
    });
  }

  it("commission par appel : perçue sur les appels réussis seulement, rien d'autre ne change", T, async () => {
    const fee = FEE;
    const rich = pick("commission").sc;
    const ref = await runOnVm(escrow(), rich);
    const h = await runOnHost(escrow(), rich, { fee });
    // qui a réussi combien d'appels (les lectures ne sont pas des appels)
    const paidBy: Record<string, bigint> = {};
    rich.steps.forEach((st, i) => {
      if ("call" in st && ref[i].ok === true) paidBy[`@${st.from}`] = (paidBy[`@${st.from}`] ?? 0n) + fee;
    });
    assert.deepEqual(paidBy, { "@alice": 3n, "@carol": 6n });
    assert.equal(h.feesAccrued, 9n);
    // mêmes réussites, erreurs, événements et lectures ; seuls les soldes natifs des payeurs baissent de la commission
    for (const [i, t] of h.trace.entries()) assert.deepEqual([t.ok, t.error, t.events, t.read], [ref[i].ok, ref[i].error, ref[i].events, ref[i].read], t.step);
    const last = h.trace[h.trace.length - 1].balances.native;
    const want = Object.fromEntries(Object.entries(ref[ref.length - 1].balances.native).map(([k, x]) => [k, String(BigInt(x) - (paidBy[k] ?? 0n))]));
    assert.deepEqual(last, want);
  });

  it("sans la commission, l'appel est refusé", T, async () => {
    // dave n'a rien : il ne peut même pas payer la commission
    const h = await runOnHost(escrow(), { ...sc, steps: [{ call: "escrow_cancel", from: "dave" }] }, { fee: 5n });
    assert.equal(h.trace[0].ok, false);
    assert.equal(h.feesAccrued, 0n);
  });

  it("cloisonnement : un programme ne peut pas dépenser l'argent d'un autre programme", T, async () => {
    // le voisin (séquestre) détient 30 ; le programme sonde essaie de se payer 30 depuis l'hôte
    const thief = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const h = await runOnHost(thief, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([h.trace[0].ok, h.trace[0].error], [false, "InsufficientBalance"]);
    assert.equal(h.trace[0].balances.native["@bob"], "0");
  });

  it("cloisonnement : un programme ne peut pas prélever les jetons d'un tiers qui a approuvé l'hôte", T, async () => {
    const thief = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    // alice a approuvé l'hôte (elle est « signataire » de l'étape), bob appelle
    const h = await runOnHost(thief, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
    assert.deepEqual([h.trace[0].ok, h.trace[0].error], [false, "MissingAuthorization"]);
    assert.equal(h.trace[0].balances.$TOK["@alice"], "50");
  });
});

// Le même programme, exécuté par les interpréteurs écrits en Rust, dans la machine de test de
// leur chaîne. Compile du Rust : PIVOT_CARGO=1 pour Casper (Odra), PIVOT_SOLANA=1 pour Solana
// (cargo-build-sbf + LiteSVM).
type Runner = (m: PivotModule, sc: Scenario, opts?: { fee?: bigint; neighbour?: { m: PivotModule; steps: Scenario["steps"] } }) => Promise<PlanRun>;
const RUST_HOSTS: [string, string, Runner][] = [
  ["Casper (casper-host)", "PIVOT_CARGO", runOnCasperHost],
  ["Solana (solana-host)", "PIVOT_SOLANA", runOnSolanaHost],
];
for (const [label, flag, runOn] of RUST_HOSTS) {
  describe(`interpréteur en chaîne ${label}`, { skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, () => {
    const C = { timeout: 1_800_000 };

    it("séquestre : même trace que la machine de référence, sans commission", C, async () => {
      const h = await runOn(escrow(), sc);
      assert.deepEqual(compare(await runOnVm(escrow(), sc), h.trace), []);
      assert.equal(h.feesAccrued, 0n);
    });

    it("commission par appel : perçue sur les appels réussis seulement", C, async () => {
      const fee = FEE;
      const rich = pick("commission").sc;
      const ref = await runOnVm(escrow(), rich);
      const h = await runOn(escrow(), rich, { fee });
      const paidBy: Record<string, bigint> = {};
      rich.steps.forEach((st, i) => {
        if ("call" in st && ref[i].ok === true) paidBy[`@${st.from}`] = (paidBy[`@${st.from}`] ?? 0n) + fee;
      });
      assert.equal(h.feesAccrued, 9n);
      for (const [i, t] of h.trace.entries()) assert.deepEqual([t.ok, t.error, t.events, t.read], [ref[i].ok, ref[i].error, ref[i].events, ref[i].read], t.step);
      const want = Object.fromEntries(Object.entries(ref[ref.length - 1].balances.native).map(([k, x]) => [k, String(BigInt(x) - (paidBy[k] ?? 0n))]));
      assert.deepEqual(h.trace[h.trace.length - 1].balances.native, want);
    });

    it("cloisonnement : ni l'argent d'un autre programme, ni les jetons d'un tiers", C, async () => {
      const native = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
      const a = await runOn(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
      assert.deepEqual([a.trace[0].ok, a.trace[0].error, a.trace[0].balances.native["@bob"], a.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
      const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
      const b = await runOn(token, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
      assert.deepEqual([b.trace[0].ok, b.trace[0].error, b.trace[0].balances.$TOK["@alice"]], [false, "MissingAuthorization", "50"]);
    });
  });
}

// Polkadot : le même interpréteur Solidity (variante PivotHostStorage), compilé en PolkaVM par
// resolc et déployé sur un VRAI nœud Asset Hub local, par sa passerelle RPC (voir RELAIS.md).
// PIVOT_POLKADOT_RPC=http://127.0.0.1:8545, PIVOT_RESOLC et PIVOT_SOLC pour l'activer.
describe("interpréteur en chaîne Polkadot (PolkaVM, nœud Asset Hub local)", { skip: !process.env.PIVOT_POLKADOT_RPC && "PIVOT_POLKADOT_RPC pour l'activer" }, () => {
  it("séquestre en monnaie native : même trace que la machine de référence rejouée aux mêmes heures", { timeout: 900_000 }, async () => {
    const tip = loadScenario(new URL("./scenarios/native_tip.json", import.meta.url).pathname);
    const h = await runOnRpc(escrow(), tip, { url: process.env.PIVOT_POLKADOT_RPC!, ...compileForPolkaVM(), hostContract: "PivotHostStorage", gasMoney: 10n ** 21n });
    const timed: Scenario = { ...tip, steps: tip.steps.map((st, i) => ("call" in st ? { ...st, at: h.times[i] } : st)) };
    assert.deepEqual(compare(await runOnVm(escrow(), timed), h.trace, { skipAccountNative: true }), []);
    assert.equal(h.trace.filter((t) => t.ok === true).length, 2);
  });
});

// Cardano : la même machine écrite en Aiken (cardano-host/), exécutée par `aiken check`.
// PIVOT_AIKEN=1 [PIVOT_AIKEN_BIN=…] pour l'activer.
describe("interpréteur en chaîne Cardano (cardano-host, Aiken)", { skip: process.env.PIVOT_AIKEN !== "1" && "PIVOT_AIKEN=1 pour l'activer" }, () => {
  const C = { timeout: 900_000 };

  it("le validateur accepte les transactions conformes et refuse les autres (tests Aiken)", C, () => {
    const r = spawnSync(process.env.PIVOT_AIKEN_BIN ?? "aiken", ["check", "-m", "pivot_host.{..}"], { cwd: new URL("../cardano-host/", import.meta.url).pathname, encoding: "utf8", maxBuffer: 1 << 26 });
    const report = JSON.parse(r.stdout.slice(r.stdout.indexOf("{"))) as { modules: { tests: { title: string; status: string }[] }[] };
    const tests = report.modules.flatMap((x) => x.tests);
    assert.equal(tests.length, 17);
    assert.deepEqual(tests.filter((t) => t.status !== "pass").map((t) => t.title), []);
  });

  it("séquestre : même trace que la machine de référence, et chaque appel tient dans une transaction", C, async () => {
    const h = await runOnCardanoHost(escrow(), sc);
    assert.deepEqual(compare(await runOnVm(escrow(), sc), h.trace), []);
    assert.ok(h.cost.length > 0);
    for (const c of h.cost) assert.ok(c.mem < CARDANO_TX_LIMITS.mem / 2 && c.cpu < CARDANO_TX_LIMITS.cpu / 2, JSON.stringify(c));
  });

  it("cloisonnement : ni l'argent d'un autre programme, ni les jetons d'un tiers", C, async () => {
    const native = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const a = await runOnCardanoHost(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([a.trace[0].ok, a.trace[0].error, a.trace[0].balances.native["@bob"], a.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const b = await runOnCardanoHost(token, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
    assert.deepEqual([b.trace[0].ok, b.trace[0].error, b.trace[0].balances.$TOK["@alice"]], [false, "MissingAuthorization", "50"]);
  });
});
