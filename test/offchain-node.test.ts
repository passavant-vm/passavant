// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Le comité en processus séparés : trois membres, chacun son processus, sa clé, sa vue de la
// chaîne ; ils ne se parlent que par le réseau (HTTP local).
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { breche, commitOf } from "../examples/breche/breche.ts";
import { rempart } from "../examples/rempart/rempart.ts";
import { countApprovals, type Approval, type NodeConfig, type ProposeResult } from "../src/offchain-node.ts";
import { accountFromSeed, Ledger, memberKey, stepTree, type ChainView, type Genesis, type Deposit, type Proposal, type SignedTx } from "../src/offchain.ts";
import { Watcher, type Publication } from "../src/watcher.ts";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-comite-"));
const base = 20000 + Math.floor(Math.random() * 20000);
const seeds = { m1: "11".repeat(32), m2: "22".repeat(32), m3: "33".repeat(32) };
const members = Object.entries(seeds).map(([name, seed], i) => ({ name, url: `http://127.0.0.1:${base + i}`, publicKey: memberKey(seed).publicKey }));
const genesis: Genesis = { programs: [{ name: "breche", module: breche() }, { name: "rempart", module: rempart() }], chains: ["evm"] };
const alice = accountFromSeed("a1".repeat(32));
const bob = accountFromSeed("b0".repeat(32));
const salt = (k: number) => `0x${String(k).repeat(64)}`;
const onChain: Deposit[] = [
  { chain: "evm", seq: 1, account: alice.id, amount: "500" },
  { chain: "evm", seq: 2, account: bob.id, amount: "500" },
];
const procs: ChildProcess[] = [];
const post = async (url: string, body: unknown): Promise<any> => (await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).json();
const get = async (url: string): Promise<any> => (await fetch(url)).json();
const depositsFile = (name: string) => path.join(dir, `${name}.deposits.json`);

describe("comité en processus séparés", { timeout: 120_000 }, () => {
  before(async () => {
    const programs = [["breche", breche()], ["rempart", rempart()]].map(([name, module]) => {
      const file = path.join(dir, `${name as string}.pivot.json`);
      fs.writeFileSync(file, JSON.stringify(module));
      return { name: name as string, file };
    });
    for (const [i, m] of members.entries()) {
      // m3 est en retard sur la chaîne : il n'a encore vu que le premier dépôt
      fs.writeFileSync(depositsFile(m.name), JSON.stringify(m.name === "m3" ? onChain.slice(0, 1) : onChain));
      const cfg: NodeConfig = { name: m.name, seed: seeds[m.name as keyof typeof seeds], port: base + i, members, threshold: 2, chains: ["evm"], programs, deposits: depositsFile(m.name) };
      const file = path.join(dir, `${m.name}.json`);
      fs.writeFileSync(file, JSON.stringify(cfg));
      const p = spawn(process.execPath, ["src/offchain-node.ts", file], { stdio: ["ignore", "pipe", "inherit"] });
      procs.push(p);
      await new Promise<void>((ok, ko) => {
        p.stdout!.once("data", () => ok());
        p.once("exit", (c) => ko(new Error(`${m.name} s'est arrêté (${c})`)));
      });
    }
  });
  after(() => {
    for (const p of procs) p.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  let first: ProposeResult;
  it("un lot proposé par m1 est rejoué par les autres ; le membre en retard refuse, le seuil suffit", async () => {
    let na = 0;
    let nb = 0;
    const a = (entry: string, args: Record<string, unknown>, value = "0", program = "breche"): SignedTx => alice.sign({ kind: "call", from: alice.publicKey, nonce: na++, program, entry, args, value }, genesis);
    const b = (entry: string, args: Record<string, unknown>, value = "0"): SignedTx => bob.sign({ kind: "call", from: bob.publicKey, nonce: nb++, program: "breche", entry, args, value }, genesis);
    const txs = [
      a("open", { id: "1", commit: commitOf(5, salt(1)) }, "100"),
      b("join", { id: "1", commit: commitOf(2, salt(2)) }, "100"),
      a("reveal", { id: "1", force: "5", salt: salt(1) }),
      b("reveal", { id: "1", force: "2", salt: salt(2) }),
      a("start", {}, "0", "rempart"),
      a("shoot", { angle: "3", power: "9", kind: "1" }, "0", "rempart"),
      bob.sign({ kind: "withdraw", from: bob.publicKey, nonce: nb++, chain: "evm", to: "@bob", amount: "550" }, genesis),
    ];
    for (const tx of txs) await post(`${members[0].url}/tx`, tx);
    first = (await post(`${members[0].url}/propose`, { time: 5000 })) as ProposeResult;
    assert.equal(first.accepted, true);
    assert.deepEqual(first.approvals.map((x) => x.member).sort(), ["m1", "m2"]);
    assert.deepEqual(first.refusals, [{ member: "m3", reason: "dépôt evm n° 2 : absent de la chaîne ou différent" }]);
    assert.deepEqual(first.proposal.checkpoints.map((c) => [c.epoch, c.depositsSeen, c.payTo, c.payAmount]), [[1, 2, ["@bob"], ["550"]]]);
    assert.equal(countApprovals(first.proposal, first.approvals, members), 2);
    // le même calcul, fait ici sans réseau, donne le même point de contrôle
    const mine = new Ledger(genesis);
    mine.apply(first.proposal.batch);
    assert.deepEqual(mine.checkpoint("evm"), first.proposal.checkpoints[0]);
    const s = await Promise.all(members.map((m) => get(`${m.url}/status`)));
    assert.deepEqual(s.map((x) => x.batches), [1, 1, 0]);
    assert.equal(s[0].root, s[1].root);
    assert.notEqual(s[2].root, s[0].root);
  });

  it("un veilleur extérieur relit le lot publié par un membre et n'y trouve rien à redire ; falsifié, il le conteste", async () => {
    const pub = (await get(`${members[0].url}/publication?n=1`)) as Publication;
    const view: ChainView = (chain, seq) => onChain.find((d) => d.chain === chain && d.seq === seq);
    const w = new Watcher(genesis, { chain: "evm", view, bond: 10 });
    assert.equal(pub.leaves.length, 9);
    assert.deepEqual(w.inspect(pub, 1), []);
    const bad: Publication = JSON.parse(JSON.stringify(pub));
    bad.leaves[5].root = bad.leaves[4].root;
    bad.checkpoint.traceRoot = stepTree(bad.leaves).root;
    assert.deepEqual(w.inspect(bad, 1).map((a) => a.call).filter((c, i, all) => all.indexOf(c) === i), ["case_new", "load", "run_breche_reveal", "settle", "verdict"]);
    assert.equal((await fetch(`${members[0].url}/publication?n=2`)).status, 404);
  });

  it("un membre ne croit ni un point de contrôle falsifié ni des approbations forgées", async () => {
    const forged: Proposal = JSON.parse(JSON.stringify(first.proposal));
    forged.checkpoints[0].payTo = ["@m1"];
    // lot déjà accepté : le rejouer par-dessus l'histoire est refusé ; falsifié, il l'est aussi
    for (const p of [forged, first.proposal]) assert.equal((await post(`${members[1].url}/review`, p)).approve, false);
    // approbations : celles du vrai lot ne valent rien pour le faux ; un inconnu ou un doublon ne comptent pas
    assert.equal(countApprovals(forged, first.approvals, members), 0);
    const twice: Approval[] = [first.approvals[0], first.approvals[0], { member: "mallory", sig: first.approvals[0].sig }];
    assert.equal(countApprovals(first.proposal, twice, members), 1);
    assert.deepEqual(await post(`${members[2].url}/accept`, { proposal: forged, approvals: first.approvals }), { accepted: false, reason: "pas assez d'approbations valides" });
    assert.deepEqual(await post(`${members[2].url}/accept`, { proposal: first.proposal, approvals: twice }), { accepted: false, reason: "pas assez d'approbations valides" });
  });

  it("le membre en retard rattrape quand sa vue de la chaîne avance ; un proposant seul n'obtient rien", async () => {
    fs.writeFileSync(depositsFile("m3"), JSON.stringify(onChain));
    // il rattrape seul, auprès des autres, le lot qu'il avait refusé
    assert.deepEqual(await post(`${members[2].url}/catchup`, {}), { batches: 1 });
    assert.deepEqual(await post(`${members[2].url}/accept`, { proposal: first.proposal, approvals: first.approvals }), { accepted: true });
    const s = await Promise.all(members.map((m) => get(`${m.url}/status`)));
    assert.deepEqual([s[2].batches, s[2].root === s[0].root], [1, true]);
    // m2 et m3 s'arrêtent : m1 propose seul, le seuil n'est pas atteint, rien n'entre dans l'histoire
    procs[1].kill();
    procs[2].kill();
    await new Promise((ok) => procs[2].once("exit", ok));
    await post(`${members[0].url}/tx`, alice.sign({ kind: "withdraw", from: alice.publicKey, nonce: 4, chain: "evm", to: "@alice", amount: "400" }, genesis));
    const alone = (await post(`${members[0].url}/propose`, { time: 6000 })) as ProposeResult;
    assert.equal(alone.accepted, false);
    assert.equal(alone.approvals.length, 1);
    assert.equal(alone.refusals.length, 2);
    assert.equal((await get(`${members[0].url}/status`)).batches, 1);
  });
});
