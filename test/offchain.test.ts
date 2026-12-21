// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Pivot hors chaîne avec comité : les programmes (ici les deux jeux) tournent dans le moteur hors
// chaîne ; la chaîne n'exécute que l'ancre. De bout en bout : dépôts sur la chaîne, parties hors
// chaîne, contrôle par chaque membre, point de contrôle cosigné, retraits payés par l'ancre.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ancre, EXIT_DELAY } from "../examples/ancre/ancre.ts";
import { breche, commitOf } from "../examples/breche/breche.ts";
import { rempart } from "../examples/rempart/rempart.ts";
import { accountFromSeed, canon, Ledger, Member, type Batch, type ChainView, type Checkpoint, type Deposit, type Genesis, type Proposal, type SignedTx, type Tx } from "../src/offchain.ts";
import { runOnCardanoHost } from "../src/run-cardano.ts";
import { runOnCasperHost } from "../src/run-casper.ts";
import { runOnHost } from "../src/run-evm.ts";
import { runOnSolanaHost } from "../src/run-solana.ts";
import { compare, runOnVm, type Scenario, type Step } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";

const genesis: Genesis = { programs: [{ name: "breche", module: breche() }, { name: "rempart", module: rempart() }], chains: ["evm"] };
const alice = accountFromSeed("a1".repeat(32));
const bob = accountFromSeed("b0".repeat(32));
const salt = (k: number) => `0x${String(k).repeat(64).slice(0, 64)}`;

// ce qui existe vraiment sur la chaîne : deux dépôts à l'ancre
const onChain: Deposit[] = [
  { chain: "evm", seq: 1, account: alice.id, amount: "500" },
  { chain: "evm", seq: 2, account: bob.id, amount: "500" },
];
const view: ChainView = (chain, seq) => onChain.find((d) => d.chain === chain && d.seq === seq);

/** numérote et signe les transactions d'un compte */
function signer(account: typeof alice) {
  let nonce = 0;
  return {
    call: (program: string, entry: string, args: Record<string, unknown>, value = "0"): SignedTx => account.sign({ kind: "call", from: account.publicKey, nonce: nonce++, program, entry, args, value }, genesis),
    withdraw: (to: string, amount: string): SignedTx => account.sign({ kind: "withdraw", from: account.publicKey, nonce: nonce++, chain: "evm", to, amount }, genesis),
  };
}

/** Le premier lot : un duel de Brèche à 100 la mise, six tirs de Rempart, un retrait. */
function firstBatch(): Batch {
  const a = signer(alice);
  const b = signer(bob);
  return {
    time: 5000,
    deposits: onChain,
    txs: [
      a.call("breche", "open", { id: "1", commit: commitOf(5, salt(1)) }, "100"),
      b.call("breche", "join", { id: "1", commit: commitOf(2, salt(2)) }, "100"),
      a.call("breche", "reveal", { id: "1", force: "5", salt: salt(1) }),
      b.call("breche", "reveal", { id: "1", force: "2", salt: salt(2) }), // 5 contre 2 : brèche, bob gagne
      a.call("rempart", "start", {}),
      ...[[3, 9, 1], [2, 9, 1], [4, 9, 2], [3, 9, 1], [5, 10, 1]].map(([angle, power, kind]) => a.call("rempart", "shoot", { angle: String(angle), power: String(power), kind: String(kind) })),
      a.call("rempart", "shoot", { angle: "3", power: "9", kind: "1" }), // partie finie : échoue, reste dans le lot
      b.withdraw("@bob", "550"),
      a.withdraw("@alice", "401"), // plus que son solde : refusé
    ],
  };
}
const committee = () => ["m1", "m2", "m3"].map((name) => new Member(name, genesis, view));

describe("pivot hors chaîne avec comité", () => {
  it("le moteur exécute les jeux ; deux copies indépendantes donnent la même empreinte", () => {
    const [x, y] = [new Ledger(genesis), new Ledger(genesis)];
    const receipts = x.apply(firstBatch());
    y.apply(firstBatch());
    assert.equal(x.root(), y.root());
    assert.deepEqual(receipts.map((r) => (r.ok ? (r.returned ?? "ok") : r.error)), ["ok", "ok", '"0"', '"2"', "ok", '"4"', '"4"', '"4"', '"4"', '"9"', "NotPlaying", "ok", "InsufficientBalance"]);
    // alice a perdu sa mise, bob a gagné le pot puis retiré 550
    assert.deepEqual([x.balanceOf(alice.address), x.balanceOf(bob.address)], [400n, 50n]);
    assert.equal(x.read("rempart", "score", alice.address), 150n);
    // l'empreinte dépend de tout : une transaction de moins, même refusée, la change
    const z = new Ledger(genesis);
    const other = firstBatch();
    other.txs.pop();
    z.apply(other);
    assert.notEqual(z.root(), x.root());
  });

  it("chaque membre rejoue et ne cosigne que ce que son propre calcul confirme", () => {
    const [m1, m2, m3] = committee();
    const p = m1.propose(firstBatch(), ["evm"]);
    assert.deepEqual(p.checkpoints.map((c) => [c.epoch, c.depositsSeen, c.payTo, c.payAmount]), [[1, 2, ["@bob"], ["550"]]]);
    assert.deepEqual([m2.review(p), m3.review(p)], [{ approve: true }, { approve: true }]);

    // un proposant malhonnête : il se paie, gonfle un retrait, invente un dépôt, falsifie une transaction
    const tamper = (f: (q: Proposal) => void): Proposal => {
      const q = JSON.parse(JSON.stringify({ batch: p.batch, checkpoints: p.checkpoints })) as Proposal;
      f(q);
      return q;
    };
    const refused = (q: Proposal) => {
      const v = m2.review(q);
      return v.approve ? "accepté" : v.reason;
    };
    assert.equal(refused(tamper((q) => (q.checkpoints[0].payTo = ["@m1"]))), "mon calcul ne donne pas ce point de contrôle");
    assert.equal(refused(tamper((q) => (q.checkpoints[0].payAmount = ["900"]))), "mon calcul ne donne pas ce point de contrôle");
    assert.equal(refused(tamper((q) => (q.checkpoints[0].root = `0x${"00".repeat(32)}`))), "mon calcul ne donne pas ce point de contrôle");
    assert.equal(refused(tamper((q) => (q.batch.deposits[1].amount = "5000"))), "dépôt evm n° 2 : absent de la chaîne ou différent");
    assert.equal(refused(tamper((q) => q.batch.deposits.push({ chain: "evm", seq: 3, account: bob.id, amount: "1" }))), "dépôt evm n° 3 : absent de la chaîne ou différent");
    assert.equal(refused(tamper((q) => ((q.batch.txs[11].tx as Extract<Tx, { kind: "withdraw" }>).amount = "600"))), "signature d'une transaction invalide");
    assert.equal(refused(tamper((q) => q.batch.txs.push(q.batch.txs[0]))), "rang de transaction 0 : 10 attendu");
    assert.equal(refused(tamper((q) => q.batch.txs.splice(3, 1))), "rang de transaction 2 : 1 attendu");

    // lot suivant : il part de l'histoire acceptée ; un membre qui n'a pas vu le premier lot ne suit pas
    for (const m of [m1, m2]) m.accept(p);
    const a = signer(alice);
    for (let i = 0; i < 10; i++) a.call("rempart", "start", {}); // rangs déjà consommés par le premier lot
    const next = m1.propose({ time: 6000, deposits: [], txs: [a.call("rempart", "start", {}), a.withdraw("@alice", "400")] }, ["evm"]);
    assert.deepEqual(next.checkpoints.map((c) => [c.epoch, c.payTo, c.payAmount]), [[2, ["@alice"], ["400"]]]);
    assert.deepEqual(m2.review(next), { approve: true });
    assert.equal(m3.review(next).approve, false);
    assert.equal(refused({ batch: { ...next.batch, time: 10 }, checkpoints: next.checkpoints }), "l'heure du lot recule");
  });

  const args = (c: Checkpoint, ix: number[]) => ({ next_epoch: c.epoch, new_root: c.root, new_exit_root: c.exitRoot, deposits_seen: c.depositsSeen, signer_ix: ix, pay_to: c.payTo, pay_amount: c.payAmount.map(Number) });

  // Côté chaîne : l'ancre. Les membres qui approuvent cosignent l'appel `checkpoint`.
  const chainScenario = (): { sc: Scenario; cp: Checkpoint } => {
    const [m1, m2] = committee();
    const p = m1.propose(firstBatch(), ["evm"]);
    assert.equal(m2.review(p).approve, true);
    const cp = p.checkpoints[0];
    const steps: Step[] = [
      { call: "deposit", from: "alice", value: 500, args: { account: alice.id } },
      { call: "init", from: "m1", args: { committee: ["@m1", "@m2", "@m3"], needed: 4 } },
      { call: "init", from: "m1", args: { committee: ["@m1", "@m2", "@m3"], needed: 2 } },
      { call: "init", from: "mallory", args: { committee: ["@mallory"], needed: 1 } },
      { call: "deposit", from: "alice", value: 500, args: { account: alice.id } },
      { call: "deposit", from: "bob", value: 500, args: { account: bob.id } },
      { call: "deposit", from: "bob", value: 0, args: { account: bob.id } },
      { read: "dep_account", key: 2 },
      { read: "dep_amount", key: 2 },
      // le proposant seul, avec un point de contrôle qui le paie : pas assez de signatures
      { call: "checkpoint", from: "m1", args: args({ ...cp, payTo: ["@m1"] }, [0]) },
      // il cite un membre qui n'a pas signé, se cite deux fois, cite un rang inconnu
      { call: "checkpoint", from: "m1", args: args({ ...cp, payTo: ["@m1"] }, [0, 1]) },
      { call: "checkpoint", from: "m1", args: args({ ...cp, payTo: ["@m1"] }, [0, 0]) },
      { call: "checkpoint", from: "m1", args: args({ ...cp, payTo: ["@m1"] }, [0, 7]) },
      // un inconnu, même avec deux signatures qui ne sont pas celles de membres
      { call: "checkpoint", from: "mallory", signers: ["bob"], args: args(cp, [0, 1]) },
      // mauvaise époque, dépôts inexistants, retraits au-delà de la caisse
      { call: "checkpoint", from: "m1", signers: ["m2"], args: args({ ...cp, epoch: 2 }, [0, 1]) },
      { call: "checkpoint", from: "m1", signers: ["m2"], args: args({ ...cp, depositsSeen: 3 }, [0, 1]) },
      { call: "checkpoint", from: "m1", signers: ["m2"], args: args({ ...cp, payAmount: ["5000"] }, [0, 1]) },
      // le vrai : m1 et m2 l'ont recalculé, ils cosignent ; bob est payé
      { call: "checkpoint", from: "m1", signers: ["m2"], args: args(cp, [0, 1]) },
      { read: "epoch" },
      { read: "root" },
      { read: "seen" },
      // rejouer le même point de contrôle : refusé
      { call: "checkpoint", from: "m1", signers: ["m2"], args: args(cp, [0, 1]) },
      // n'importe qui peut porter l'appel si deux membres le cosignent
      { call: "checkpoint", from: "carol", signers: ["m3", "m2"], args: args({ ...cp, epoch: 2, payTo: ["@alice"], payAmount: ["400"] }, [1, 2]) },
      // changement de comité : il faut l'accord du comité en place
      { call: "rotate", from: "mallory", args: { rotation: 1, committee: ["@mallory"], needed: 1, signer_ix: [0] } },
      { call: "rotate", from: "m1", signers: ["m2"], args: { rotation: 2, committee: ["@m2", "@m3", "@carol"], needed: 2, signer_ix: [0, 1] } },
      { call: "rotate", from: "m1", signers: ["m2"], args: { rotation: 1, committee: ["@m2", "@m3", "@carol"], needed: 4, signer_ix: [0, 1] } },
      { call: "rotate", from: "m1", signers: ["m2"], args: { rotation: 1, committee: ["@m2", "@m3", "@carol"], needed: 2, signer_ix: [0, 1] } },
      // l'ancien couple m1 + m2 ne suffit plus ; le nouveau comité, si
      { call: "checkpoint", from: "m1", signers: ["m2"], args: args({ ...cp, epoch: 3, payTo: [], payAmount: [] }, [0, 1]) },
      { call: "checkpoint", from: "carol", signers: ["m3"], args: args({ ...cp, epoch: 3, payTo: [], payAmount: [] }, [1, 2]) },
      { read: "rotations" },
    ];
    return { sc: { name: "ancre", accounts: { alice: 1000, bob: 1000, carol: 1000, mallory: 1000, m1: 100, m2: 100, m3: 100 }, steps }, cp };
  };

  it("l'ancre : un point de contrôle ne passe que cosigné par le seuil ; elle paie les retraits", async () => {
    assert.deepEqual(validate(ancre()), []);
    const { sc, cp } = chainScenario();
    const t = await runOnVm(ancre(), sc);
    assert.deepEqual(
      t.map((x) => x.error ?? x.returned ?? x.read ?? "ok"),
      ["NotReady", "BadThreshold", "ok", "AlreadyReady", "1", "2", "NoAmount", bob.id, "500", "NotEnoughSignatures", "MissingSignature", "SignersNotSorted", "NotAMember", "MissingSignature", "BadEpoch", "BadDeposits", "InsufficientBalance", "ok", "1", cp.root, "2", "BadEpoch", "ok", "MissingSignature", "BadRotation", "BadThreshold", "ok", "MissingSignature", "ok", "1"],
    );
    assert.deepEqual(t.at(-1)!.balances.native, { "@alice": "900", "@bob": "1050", "@carol": "1000", "@mallory": "1000", "@m1": "100", "@m2": "100", "@m3": "100", "@contract": "50" });
    const h = await runOnHost(ancre(), sc);
    assert.equal(h.program.stats.blocked, 0);
    assert.deepEqual(compare(t, h.trace), []);
  });

  for (const [label, flag, run] of [["Casper", "PIVOT_CARGO", runOnCasperHost], ["Solana", "PIVOT_SOLANA", runOnSolanaHost], ["Cardano", "PIVOT_AIKEN", runOnCardanoHost]] as const) {
    it(`l'ancre sur l'interpréteur ${label} : même trace que la machine de référence`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      const { sc } = chainScenario();
      const h = await run(ancre(), sc);
      assert.deepEqual(compare(await runOnVm(ancre(), sc), h.trace), []);
    });
  }

  // Sortie de secours : le comité se tait sept jours ; chacun reprend son argent sans lui.
  const rescue = (): Scenario => {
    const ledger = new Ledger(genesis);
    ledger.apply(firstBatch());
    const cp = ledger.checkpoint("evm");
    const [pa, pb] = [ledger.exitProof(alice.id)!, ledger.exitProof(bob.id)!];
    assert.deepEqual([pa.amount, pb.amount], ["400", "50"]);
    const exit = (p: typeof pa, amount = Number(p.amount)) => ({ account: p.account, amount, index: p.index, proof: p.proof });
    const carolId = accountFromSeed("c0".repeat(32)).id;
    const late = 200 + EXIT_DELAY + 1;
    const steps: Step[] = [
      { call: "init", from: "m1", args: { committee: ["@m1", "@m2", "@m3"], needed: 2 }, at: 100 },
      { call: "deposit", from: "alice", value: 500, args: { account: alice.id }, at: 110 },
      { call: "deposit", from: "bob", value: 500, args: { account: bob.id }, at: 120 },
      // l'adresse de sortie d'un compte est celle qu'il désigne par sa signature — pas celle d'un autre dépôt, ni d'une annonce
      { call: "bind", from: "mallory", args: { ...alice.bind("pivot", 1, 0), seq: 2 } as never, at: 125 },
      { call: "announce", from: "mallory", args: { account: alice.id }, at: 126 },
      { call: "bind", from: "mallory", args: { ...alice.bind("pivot", 1, 0), mark: true } as never, at: 127 },
      { call: "bind", from: "mallory", args: alice.bind("pivot", 1, 0) as never, at: 128 },
      { call: "bind", from: "bob", args: bob.bind("pivot", 2, 0) as never, at: 129 },
      { call: "checkpoint", from: "m1", signers: ["m2"], args: args(cp, [0, 1]), at: 200 },
      { call: "deposit", from: "carol", value: 70, args: { account: carolId }, at: 300 },
      // trop tôt : le comité peut encore répondre
      { call: "refund", from: "carol", args: { seq: 3 }, at: 400 },
      { call: "exit", from: "alice", args: exit(pa), at: 200 + EXIT_DELAY },
      // sept jours de silence
      { call: "refund", from: "alice", args: { seq: 1 }, at: late }, // déjà pris en compte hors chaîne
      { call: "refund", from: "mallory", args: { seq: 3 }, at: late },
      { call: "refund", from: "carol", args: { seq: 3 }, at: late },
      { call: "refund", from: "carol", args: { seq: 3 }, at: late },
      { call: "exit", from: "mallory", args: exit(pa), at: late + 1 },
      { call: "exit", from: "alice", args: exit(pa, 401), at: late + 1 },
      { call: "exit", from: "alice", args: { ...exit(pa), index: pa.index ^ 1 }, at: late + 1 },
      { call: "exit", from: "alice", args: exit(pa), at: late + 1 },
      { call: "exit", from: "alice", args: exit(pa), at: late + 2 },
      { call: "exit", from: "bob", args: exit(pb), at: late + 3 },
      // l'ancre est arrêtée pour de bon
      { call: "checkpoint", from: "m1", signers: ["m2"], args: args({ ...cp, epoch: 2, payTo: ["@m1"], payAmount: ["1"] }, [0, 1]), at: late + 4 },
      { call: "deposit", from: "carol", value: 5, args: { account: carolId }, at: late + 5 },
      { call: "rotate", from: "m1", signers: ["m2"], args: { rotation: 1, committee: ["@m1"], needed: 1, signer_ix: [0, 1] }, at: late + 6 },
      { read: "halted" },
    ];
    return { name: "secours", accounts: { alice: 1000, bob: 1000, carol: 1000, mallory: 1000, m1: 100, m2: 100, m3: 100 }, steps };
  };

  it("sortie de secours : après sept jours de silence, dépôts non vus et soldes prouvés sortent sans le comité", async () => {
    const sc = rescue();
    const t = await runOnVm(ancre(), sc);
    assert.deepEqual(
      t.map((x) => x.error ?? x.returned ?? x.read ?? "ok"),
      ["ok", "1", "2", "BadBinding", "1", "BadBinding", "ok", "ok", "ok", "3", "TooEarly", "TooEarly", "NotRefundable", "NotYours", "ok", "AlreadyDone", "NotYours", "BadProof", "BadProof", "ok", "AlreadyDone", "ok", "Halted", "Halted", "Halted", true],
    );
    // chacun a retrouvé exactement son dû, l'ancre est vide
    assert.deepEqual(t.at(-1)!.balances.native, { "@alice": "900", "@bob": "1100", "@carol": "1000", "@mallory": "1000", "@m1": "100", "@m2": "100", "@m3": "100", "@contract": "0" });
    assert.deepEqual(compare(t, (await runOnHost(ancre(), sc)).trace), []);
  });

  for (const [label, flag, run] of [["Casper", "PIVOT_CARGO", runOnCasperHost], ["Solana", "PIVOT_SOLANA", runOnSolanaHost], ["Cardano", "PIVOT_AIKEN", runOnCardanoHost]] as const) {
    it(`sortie de secours sur l'interpréteur ${label} : même trace que la machine de référence`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      const h = await run(ancre(), rescue());
      assert.deepEqual(compare(await runOnVm(ancre(), rescue()), h.trace), []);
    });
  }

  it("canon : même texte quel que soit l'ordre des clés", () => {
    assert.equal(canon({ b: 1n, a: [true, { z: "x", y: null }] }), canon({ a: [true, { y: null, z: "x" }], b: 1n }));
  });
});
