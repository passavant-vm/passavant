// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur Algorand (algorand-host/pivot_host.teal) : le corpus de conformité (test/corpus.ts),
// la commission, le cloisonnement et les plafonds, sur un réseau Algorand PRIVÉ et local (un nœud
// algod de go-algorand en mode développeur, lancé par l'essai sur 127.0.0.1 et arrêté à la fin).
// Aucun réseau public. Il faut les binaires de go-algorand (voir algorand-host/node.ts) :
// PIVOT_ALGORAND=1 pour l'activer.
//
//   PIVOT_ALGORAND=1 node --test test/algorand-host.test.ts
import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { errorSelector, listBlob } from "../src/bytecode.ts";
import type { PivotModule, Stmt } from "../src/ir.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { CORPUS, FEE, KNOWN_GAPS } from "./corpus.ts";
import { escrow } from "./fixture-escrow.ts";

const ON = process.env.PIVOT_ALGORAND === "1";
const C = { timeout: 1_800_000 };

/**
 * Écarts propres à Algorand, par cas du corpus : numéros des étapes où l'interpréteur ne peut pas
 * répondre comme la référence, l'erreur qu'il rend à la place, et pourquoi. Tout le reste du cas
 * doit être identique. La table est vide : les 17 cas du corpus sont identiques à la référence.
 * Les plafonds qui ne touchent aucun cas du corpus sont vérifiés plus bas (« plafonds »).
 */
const ALGORAND_GAPS: Record<string, { steps(sc: Scenario): number[]; error: string; why: string }> = {};

/** Ce que les essais de plafonds mesurent, et qui doit rester vrai (budget en opcodes de l'AVM). */
const MEASURED = {
  /** octets de code par transaction « x » et transactions « x » d'un dépôt : le plus grand programme d'un seul groupe */
  largestProgram: 14 * 2047,
  /** mots d'arguments d'un appel (2 048 octets d'arguments, moins « i », l'en-tête de 7 octets) */
  maxParams: 63,
  /** octets de textes longs et de listes d'un appel : une valeur de l'AVM (4 096 octets) */
  maxBlobBytes: 4096,
  /** éléments d'une liste seule dans l'appel : (4 096 − 4) / 32 */
  maxListItems: 127,
  /** événements sans argument d'un appel : (1 024 − 40) / 36 */
  maxEmptyEvents: 27,
};

/** Programme écrit à la main : un seul point d'entrée, `code` commence à l'octet 10. */
function raw(code: number[], o: { params?: number; locals?: number; flags?: number } = {}): Uint8Array {
  const params = o.params ?? 0;
  return Uint8Array.from([0x50, 0x56, 0x31, 1, 0, 10, params, Math.max(o.locals ?? 0, params), o.flags ?? 4, 0, ...code]);
}
const sel = (name: string) => [...Buffer.from(errorSelector(name), "hex")];
const word = (w: bigint) => [...Buffer.from(w.toString(16).padStart(64, "0"), "hex")];

/** Module minimal avec un seul point d'entrée `f(token, who, amount)`. */
function one(body: Stmt[]): PivotModule {
  const addr = { k: "address" } as const;
  return { ...escrow(), name: "probe", types: [], state: [], keyFns: [], events: [], errors: [], entrypoints: [{ name: "f", params: [{ name: "token", type: addr }, { name: "who", type: addr }, { name: "amount", type: { k: "uint", bits: 256 } }], body }] };
}
const v = (name: string) => ({ k: "var", name }) as const;

describe("interpréteur en chaîne Algorand (algorand-host)", { skip: !ON && "PIVOT_ALGORAND=1 pour l'activer" }, () => {
  // chargés à la demande : sans PIVOT_ALGORAND rien d'Algorand n'est importé
  let drv: typeof import("../src/run-algorand.ts");
  let bench: typeof import("../algorand-host/harness.ts");
  let node: Awaited<ReturnType<typeof import("../algorand-host/node.ts").acquireNode>>;
  before(async () => {
    drv = await import("../src/run-algorand.ts");
    bench = await import("../algorand-host/harness.ts");
    // un seul nœud pour tout le fichier ; chaque essai y dépose son propre interpréteur
    node = await drv.acquireNode();
  });
  after(async () => {
    if (drv) await drv.releaseNode();
  });

  /** Un interpréteur neuf, un compte « @a » (1 000 000 de microalgos dépensables) et les programmes bruts donnés. */
  const fresh = async (programs: Uint8Array[], fee = 0n) => {
    const host = await bench.AlgoHost.create(node, { fee });
    await host.account("@a", 1_000_000n);
    const ids: number[] = [];
    for (const p of programs) ids.push((await host.deploy(p)).id);
    const call = (program: number, args: bigint[] = [], o: { attached?: bigint; blob?: Uint8Array; deposit?: bigint } = {}) =>
      host.call({ from: "@a", program, entry: 0, attached: o.attached ?? 0n, args, blob: o.blob ?? new Uint8Array(), cosigners: [] }, o.deposit !== undefined ? { deposit: o.deposit } : {});
    return { host, ids, call, errors: drv.algorandHostErrors() };
  };

  it("la liste des écarts ne nomme que des cas du corpus", () => {
    for (const name of Object.keys(ALGORAND_GAPS)) assert.ok(CORPUS.some((c) => c.name === name), name);
  });

  for (const c of CORPUS) {
    it(`${c.name} — ${c.title}`, C, async () => {
      const b = c.build();
      const opts = { ...(b.opts ?? {}), ...(b.neighbour ? { neighbour: b.neighbour } : {}) };
      const ref = await runOnVm(b.m, b.sc, b.neighbour ? { neighbour: b.neighbour } : {});
      const want = c.expected ? c.expected(ref, b) : ref;
      const h = await drv.runOnAlgorandHost(b.m, b.sc, opts);
      // seuls les points d'entrée que le cas attend bloqués le sont
      const called = new Set(b.sc.steps.flatMap((s) => ("call" in s ? [s.call] : [])));
      assert.deepEqual(h.program.entries.filter((e) => e.blocked && called.has(e.name)).map((e) => e.name).sort(), [...(c.blocked ?? [])].filter((n) => called.has(n)).sort());
      if (b.opts?.fee) assert.equal(h.feesAccrued, b.opts.fee * BigInt(want.filter((t) => t.ok === true).length));
      else assert.equal(h.feesAccrued, 0n);
      const gap = ALGORAND_GAPS[c.name];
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
      const h = await drv.runOnAlgorandHost(b.m, b.sc, b.opts ?? {});
      const pulls = b.sc.steps.flatMap((s, i) => ("call" in s && s.call === "pull" ? [i] : []));
      for (const i of pulls) assert.deepEqual([h.trace[i].ok, h.trace[i].error], [false, "MissingAuthorization"]);
    });
  }

  it("commission par appel : perçue sur les appels réussis seulement", C, async () => {
    const c = CORPUS.find((x) => x.name === "commission")!;
    const b = c.build();
    const ref = await runOnVm(b.m, b.sc);
    const h = await drv.runOnAlgorandHost(b.m, b.sc, { fee: FEE });
    const paidBy: Record<string, bigint> = {};
    b.sc.steps.forEach((st, i) => {
      if ("call" in st && ref[i].ok === true) paidBy[`@${st.from}`] = (paidBy[`@${st.from}`] ?? 0n) + FEE;
    });
    assert.equal(h.feesAccrued, 9n);
    for (const [i, t] of h.trace.entries()) assert.deepEqual([t.ok, t.error, t.events, t.read], [ref[i].ok, ref[i].error, ref[i].events, ref[i].read], t.step);
    const want = Object.fromEntries(Object.entries(ref[ref.length - 1].balances.native).map(([k, x]) => [k, String(BigInt(x) - (paidBy[k] ?? 0n))]));
    assert.deepEqual(h.trace[h.trace.length - 1].balances.native, want);
  });

  it("commission : sans elle l'appel est refusé ; seul l'exploitant la règle et l'encaisse", C, async () => {
    const { host, ids, call, errors } = await fresh([raw([0x02, 7, 0x46])], 5n);
    const ok = await call(ids[0]);
    assert.deepEqual([ok.ok, ok.result, await host.feesAccrued(), await host.owed()], [true, 7n, 5n, 5n]);
    // un appel qui échoue ne paie rien : le groupe entier est refusé, paiement compris
    const before = (await host.balanceOf("@a")).native;
    const ko = await call(ids[0], [1n]);
    assert.deepEqual([ko.ok, errors.get(ko.selector ?? ""), (await host.balanceOf("@a")).native, await host.feesAccrued()], [false, "BadArguments", before, 5n]);
    // paiement inférieur à la commission
    host.fee = 4n;
    const low = await call(ids[0]);
    assert.deepEqual([low.ok, errors.get(low.selector ?? "")], [false, "FeeRequired"]);
    host.fee = 5n;
    for (const m of ["f", "t"] as const) {
      const r = await host.admin(m, 1n, "@a");
      assert.deepEqual([r.ok, errors.get(r.selector ?? "")], [false, "NotOwner"], m);
    }
    const high = await host.admin("f", 1_000_001n);
    assert.deepEqual([high.ok, errors.get(high.selector ?? "")], [false, "FeeTooHigh"]);
    const owner = async () => (await host.algod.accountInformation(host.owner.addr).do()).amount;
    const had = await owner();
    assert.equal((await host.admin("t")).ok, true);
    assert.deepEqual([await host.feesAccrued(), await host.owed(), (await owner()) - had], [0n, 0n, 5n]);
  });

  it("cloisonnement : ni l'argent d'un autre programme, ni les jetons d'un tiers", C, async () => {
    const native = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const a = await drv.runOnAlgorandHost(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([a.trace[0].ok, a.trace[0].error, a.trace[0].balances.native["@bob"], a.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const b = await drv.runOnAlgorandHost(token, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
    assert.deepEqual([b.trace[0].ok, b.trace[0].error, b.trace[0].balances.$TOK["@alice"]], [false, "MissingAuthorization", "50"]);
  });

  it("cloisonnement : un emplacement choisi par le programme reste dans SES boîtes ; la comptabilité de l'hôte est hors d'atteinte", C, async () => {
    // f(slot, v) : écrit v à l'emplacement brut `slot` ; g : lit l'emplacement brut passé en argument
    const poke = raw([0x10, 1, 0x10, 0, 0x24, 0x45], { params: 2 });
    const peek = raw([0x10, 0, 0x23, 0x46], { params: 1 });
    const { host, ids, call } = await fresh([poke, peek, poke]);
    const [p1, reader, p3] = ids;
    const slot = 0x1234n;
    assert.equal((await call(p1, [slot, 77n])).ok, true);
    // le programme 2 lit le même emplacement : rien ; le programme 3 y écrit : celui du programme 1 ne bouge pas
    assert.equal((await call(reader, [slot])).result, 0n);
    assert.equal((await call(p3, [slot, 99n])).ok, true);
    assert.deepEqual([await host.peekSlot(p1, slot), await host.peekSlot(reader, slot), await host.peekSlot(p3, slot)], [77n, 0n, 99n]);
    // les boîtes de l'application : le code des trois programmes, et deux mots d'état — rien d'autre
    const names = (await host.algod.getApplicationBoxes(host.appId).do()).boxes.map((b) => Buffer.from(b.name));
    assert.deepEqual(names.map((n) => `${String.fromCharCode(n[0])}${n.readUInt32BE(1)}:${n.length}`).sort(), ["p1:5", "p2:5", "p3:5", "s1:37", "s3:37"]);
    // toute boîte d'état porte 37 octets de nom (« s », programme, emplacement) : jamais le nom d'une boîte de comptabilité (5, 13 ou 41 octets)
    assert.deepEqual([await host.owed(), await host.programCount()], [0n, 3n]);
  });

  it("code d'octets mal formé : refus net, à la pose ou à l'appel, sans rien changer", C, async () => {
    const callee = raw([0x16, 0x16, 0x45], { flags: 0 }); // dépile deux fois ce qui n'est pas à lui
    const { host, ids, call, errors } = await fresh([callee, raw([0x99, 0x45]), raw([0x16, 0x45]), raw([0x40, 0xff, 0xf0]), raw([0x45], { flags: 1 })]);
    const count = await host.programCount();
    // en-tête faux, table des points d'entrée plus longue que le programme, taille annoncée fausse
    for (const bad of [Uint8Array.from([0x50, 0x56, 0x32, 1, 0, 10, 0, 0, 0, 0, 0x45]), Uint8Array.from([0x50, 0x56, 0x31, 9, 0, 10, 0, 0, 0, 0, 0x45])]) {
      const r = await host.tryDeploy(bad);
      assert.deepEqual([r.ok, errors.get(r.selector ?? "")], [false, "BadProgram"]);
    }
    assert.equal(await host.programCount(), count);
    const [, unknownOp, underflow, wildJump, payable] = ids;
    // ce que l'appelant peut dépenser, ce que l'hôte doit, et ce que l'hôte détient au-delà de son solde minimal
    const funds = async () => {
      const held = await host.hostAccount();
      return [(await host.balanceOf("@a")).native, await host.owed(), held.amount - held.min];
    };
    const start = await funds();
    // opcode inconnu : erreur pivot BadProgram ; pile vide, saut hors du programme : refus de l'AVM
    const r1 = await call(unknownOp, [], { attached: 0n });
    assert.deepEqual([r1.ok, errors.get(r1.selector ?? "")], [false, "BadProgram"]);
    const r2 = await call(underflow);
    assert.equal(r2.ok, false);
    assert.match(r2.message ?? "", /stack underflow/);
    const r3 = await call(wildJump);
    assert.equal(r3.ok, false);
    assert.match(r3.message ?? "", /logic eval error/);
    // programme et point d'entrée inconnus, montant joint à un point d'entrée qui n'en veut pas
    assert.equal(errors.get((await call(99)).selector ?? ""), "UnknownProgram");
    assert.equal(errors.get((await host.call({ from: "@a", program: unknownOp, entry: 3, attached: 0n, args: [], blob: new Uint8Array(), cosigners: [] })).selector ?? ""), "UnknownEntry");
    assert.equal(errors.get((await call(unknownOp, [], { attached: 5n })).selector ?? ""), "NotPayable");
    assert.deepEqual(await funds(), start);
    // un programme appelé ne peut pas dépiler le cadre de son appelant : la sentinelle arrête l'AVM
    const caller = await host.deploy(raw([0x01, ...word(host.programWord(ids[0])), 0x70, 0, 0, 0x45]));
    const r4 = await call(caller.id);
    assert.equal(r4.ok, false);
    assert.equal(r4.selector, undefined);
    assert.match(r4.message ?? "", /logic eval error/);
    assert.deepEqual(await funds(), start);
    // et un montant joint accepté est bien dû au programme, couvert par le compte de l'application
    assert.equal((await call(payable, [], { attached: 40n })).ok, true);
    const held = await host.hostAccount();
    assert.deepEqual([await host.nativeBalance(payable), await host.owed(), held.amount - held.min >= 40n], [40n, 40n, true]);
  });

  it("stockage : le solde minimal d'une boîte est payé par l'appel qui la crée, sinon l'appel est refusé", C, async () => {
    const { host, ids, call } = await fresh([raw([0x10, 1, 0x10, 0, 0x24, 0x45], { params: 2 })]);
    const surplus = async () => {
      const a = await host.hostAccount();
      return a.amount - a.min - (await host.owed());
    };
    assert.equal(await surplus(), 0n);
    // sans dépôt : le compte de l'application passerait sous ce qu'il doit, l'appel est refusé
    const bare = await call(ids[0], [1n, 5n], { deposit: 0n });
    assert.equal(bare.ok, false);
    assert.match(bare.message ?? "", /would result negative|below min/);
    // avec le dépôt que la simulation demande : 2 500 + 400 × (37 octets de nom + 32 de valeur)
    const paid = await call(ids[0], [1n, 5n]);
    assert.deepEqual([paid.ok, paid.shape.deposit, await surplus()], [true, 30_100n, 0n]);
    // réécrire ne coûte rien ; effacer (mot nul) libère le solde minimal, qui reste à l'hôte en réserve de stockage
    assert.deepEqual([(await call(ids[0], [1n, 6n])).shape.deposit, (await call(ids[0], [1n, 0n])).shape.deposit, await surplus()], [0n, 0n, 30_100n]);
    // la réserve sert la boîte suivante : pas de nouveau dépôt
    assert.deepEqual([(await call(ids[0], [2n, 6n])).shape.deposit, await surplus()], [0n, 0n]);
  });

  it("plafonds : constantes de l'AVM vérifiées sur le nœud essayé", C, async () => {
    const consensus = await node.consensus();
    const p = (await import("../algorand-host/node.ts")).AlgoNode.protocols()[consensus];
    assert.ok(p, `paramètres de ${consensus} inconnus de goal`);
    const L = bench.PROTOCOL;
    assert.deepEqual(
      [p.MaxAppProgramCost, p.EnableAppCostPooling, p.MaxTxGroupSize, p.MaxInnerTransactions, p.EnableInnerTransactionPooling, p.MaxAppTotalTxnReferences, p.BytesPerBoxReference, p.MaxAppTotalArgLen, p.MaxBoxSize, p.MaxAppProgramLen, p.MaxExtraAppProgramPages, p.MinTxnFee, p.MinBalance, p.BoxFlatMinBalance, p.BoxByteMinBalance],
      [L.budgetPerCall, true, L.groupSize, L.innerPerTxn, true, L.refsPerTxn, L.bytesPerBoxRef, L.argBytes, L.boxSize, L.programPage, L.extraPages, L.minFee, L.minBalance, L.boxFlat, L.boxByte],
    );
    // ce qui n'est pas un paramètre de consensus : essayé sur l'AVM du nœud
    const probe = async (body: string) => (await node.probe(`#pragma version 13\n${body}\nint 1\nreturn\n`)).ok;
    const rep = (s: string, n: number) => Array.from({ length: n }, () => s).join("\n");
    assert.deepEqual([await probe("int 4096; bzero; pop"), await probe("int 4096; int 1; +; bzero; pop")], [true, false], "valeur d'octets : 4 096 au plus");
    assert.deepEqual([await probe(rep("int 7", 999)), await probe(rep("int 7", 1000))], [true, false], "pile : 1 000 valeurs");
    assert.deepEqual([await probe(rep("byte 0x; log", 32)), await probe(rep("byte 0x; log", 33))], [true, false], "32 journaux par appel");
    assert.deepEqual([await probe("int 1024; bzero; log"), await probe("int 1025; bzero; log")], [true, false], "1 024 octets de journaux par appel");
    assert.deepEqual([await probe("int 64; bzero; int 64; bzero; b+; pop"), await probe("int 65; bzero; int 64; bzero; b+; pop")], [true, false], "calcul sur octets : opérandes de 64 octets au plus");
  });

  it("plafonds : budget mesuré par instruction pivot, boucle trop longue refusée en OutOfGas", C, async () => {
    const add = [0x30, 0, 0, ...sel("ArithmeticOverflow")];
    const patterns: Record<string, number[]> = {
      "PUSH1 ; POP": [0x02, 1, 0x16],
      "PUSH32 ; POP": [0x01, ...word(5n), 0x16],
      "LOADL ; STOREL": [0x10, 0, 0x11, 0],
      "PUSH1 ×2 ; ADD ; POP": [0x02, 1, 0x02, 2, ...add, 0x16],
      "PUSH1 ×2 ; MUL ; POP": [0x02, 3, 0x02, 2, 0x30, 2, 0, ...sel("ArithmeticOverflow"), 0x16],
      "PUSH1 ×2 ; DIV ; POP": [0x02, 9, 0x02, 2, 0x30, 3, 0, ...sel("ArithmeticOverflow"), 0x16],
      "PUSH1 ×2 ; CMP < ; POP": [0x02, 1, 0x02, 2, 0x31, 2, 0, 0x16],
      "SLOTV ; SLOAD ; POP": [0x21, 0, 0x23, 0x16],
      "PUSH1 ; SLOTV ; SSTORE": [0x02, 5, 0x21, 0, 0x24],
      "PUSH1 ×2 ; HASH 2 ; POP": [0x02, 1, 0x02, 2, 0x19, 2, 0x16],
    };
    const K = 20;
    const programs = [raw([0x45], { locals: 1 }), ...Object.values(patterns).map((x) => raw([...Array.from({ length: K }, () => x).flat(), 0x45], { locals: 1 }))];
    const { ids, call } = await fresh(programs);
    const base = await call(ids[0]);
    assert.equal(base.ok, true);
    const per: Record<string, number> = {};
    for (const [i, name] of Object.keys(patterns).entries()) {
      const r = await call(ids[i + 1]);
      assert.equal(r.ok, true, `${name} : ${r.message}`);
      per[name] = (r.budget - base.budget) / K;
    }
    console.log(`# Algorand, budget AVM : appel vide ${base.budget} ; par séquence pivot ${JSON.stringify(per)}`);
    // une instruction pivot coûte au moins sa lecture et son aiguillage, et aucune séquence simple n'approche le budget d'une transaction
    for (const [name, cost] of Object.entries(per)) assert.ok(cost >= 20 && cost < 350, `${name} : ${cost}`);
    assert.ok(base.budget < bench.PROTOCOL.budgetPerCall, `un appel vide tient dans une transaction : ${base.budget}`);

    // boucle : n fois (LOADL ; JZ ; LOADL ; PUSH1 ; SUB ; STOREL ; JUMP), puis écrit 1 dans son état
    const loop = raw([0x10, 0, 0x41, 0, 31, 0x10, 0, 0x02, 1, 0x30, 1, 0, ...sel("ArithmeticOverflow"), 0x11, 0, 0x40, 0, 10, 0x02, 1, 0x21, 0, 0x24, 0x45], { params: 1 });
    const l = await fresh([loop]);
    const a = await l.call(l.ids[0], [100n]);
    const b = await l.call(l.ids[0], [200n]);
    assert.deepEqual([a.ok, b.ok], [true, true], b.message);
    const perTurn = (b.budget - a.budget) / 100;
    // le plus grand groupe : 14 appels d'application (700 chacun) et 256 relances internes
    const ceiling = 14 * bench.PROTOCOL.budgetPerCall + 256 * bench.PROTOCOL.budgetPerCall;
    const turns = Math.floor((ceiling * 0.93 - a.budget) / perTurn) + 100;
    const big = await l.call(l.ids[0], [BigInt(turns)]);
    console.log(`# Algorand, boucle : ${perTurn} par tour (7 instructions pivot) ; ${turns} tours acceptés avec un budget de ${big.budget} (groupe de ${big.shape.txns} transactions, ${big.shape.opups} relances) ; plafond théorique ${ceiling}`);
    assert.equal(big.ok, true, big.message);
    assert.equal(big.shape.txns, bench.PROTOCOL.groupSize);
    assert.ok(big.budget > 150_000);
    // au-delà : le groupe le plus grand possible est envoyé, et algod le refuse pour budget épuisé
    const over = await l.call(l.ids[0], [BigInt(turns * 3)]);
    assert.deepEqual([over.ok, drv.algorandError(over, l.errors)], [false, "OutOfGas"], over.message);
  });

  it("plafonds : le plus grand programme, le plus grand appel, les journaux", C, async () => {
    // programme : 14 transactions « x » de 2 047 octets dans le groupe de dépôt
    const pad = (n: number) => raw([0x02, 7, 0x46, ...new Array<number>(n - 13).fill(0)]);
    const wide = raw([0x10, MEASURED.maxParams - 1, 0x46], { params: MEASURED.maxParams });
    const alen = raw([0x10, 0, 0x75, 0x46], { params: 1 });
    const events = raw([0x10, 0, 0x41, 0, 65, ...[0x44, ...word(9n), 0], 0x10, 0, 0x02, 1, 0x30, 1, 0, ...sel("ArithmeticOverflow"), 0x11, 0, 0x40, 0, 10, 0x45], { params: 1 });
    const { host, ids, call, errors } = await fresh([pad(MEASURED.largestProgram), wide, alen, events]);
    assert.equal(bench.AlgoHost.DEPLOY_CHUNK * 14, MEASURED.largestProgram);
    const [big, wideId, alenId, eventsId] = ids;
    const r = await call(big);
    console.log(`# Algorand, programme de ${MEASURED.largestProgram} octets : appel en ${r.shape.txns} transactions, ${r.shape.boxes + r.shape.extraBoxRefs} références de boîtes`);
    assert.deepEqual([r.ok, r.result], [true, 7n], r.message);
    const tooBig = await host.tryDeploy(pad(MEASURED.largestProgram + 1));
    assert.equal(tooBig.ok, false);
    assert.match(tooBig.message ?? "", /16 au plus/);

    // arguments : 63 mots dans la transaction de l'appel ; 64 ne tiennent pas dans ses 2 048 octets d'arguments
    const args = Array.from({ length: MEASURED.maxParams }, (_, i) => BigInt(i + 1));
    assert.deepEqual([(await call(wideId, args)).result], [BigInt(MEASURED.maxParams)]);
    await assert.rejects(() => call(wideId, [...args, 0n]), /ne tiennent pas/);

    // listes et textes longs : assemblés en une valeur de l'AVM, 4 096 octets au plus → 127 éléments pour une liste seule
    const list = (n: number) => new Uint8Array(Buffer.from(listBlob([{ index: 0, words: Array.from({ length: n }, (_, i) => `0x${(i + 1).toString(16).padStart(64, "0")}`) }]), "hex"));
    assert.ok(list(MEASURED.maxListItems).length <= MEASURED.maxBlobBytes && list(MEASURED.maxListItems + 1).length > MEASURED.maxBlobBytes);
    const fits = await call(alenId, [0n], { blob: list(MEASURED.maxListItems) });
    assert.deepEqual([fits.ok, fits.result], [true, BigInt(MEASURED.maxListItems)], fits.message);
    const over = await call(alenId, [0n], { blob: list(MEASURED.maxListItems + 1) });
    assert.equal(over.ok, false);
    assert.match(over.message ?? "", /concat produced a too big|> 4096/);

    // journaux : 1 024 octets par appel, dont 40 pour la valeur renvoyée → 27 événements sans argument
    const most = await call(eventsId, [BigInt(MEASURED.maxEmptyEvents)]);
    assert.deepEqual([most.ok, most.events.length, most.logBytes], [true, MEASURED.maxEmptyEvents, 36 * MEASURED.maxEmptyEvents + 40], most.message);
    const tooMany = await call(eventsId, [BigInt(MEASURED.maxEmptyEvents + 1)]);
    assert.deepEqual([tooMany.ok, drv.algorandError(tooMany, errors)], [false, "OutOfLogs"], tooMany.message);
  });
});
