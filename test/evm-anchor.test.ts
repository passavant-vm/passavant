// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'ancre-tribunal sur un vrai nœud EVM local (anvil), par le réseau : dépôts, point de contrôle
// cosigné, ronde du veilleur, fraude prouvée par des transactions, mode secours.
// Sur demande : PIVOT_ANVIL=1 (anvil doit être installé). Rien ne sort de la machine.
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { breche, commitOf } from "../examples/breche/breche.ts";
import { rempart } from "../examples/rempart/rempart.ts";
import { courtAnchor, COURT_DEFAULTS } from "../src/court.ts";
import { deployAnchor, EvmAnchor, viewOf, type AnchorAddress } from "../src/evm-anchor.ts";
import type { NodeConfig, ProposeResult } from "../src/offchain-node.ts";
import type { WatchConfig } from "../src/watch.ts";
import { accountFromSeed, addressOf, memberKey, Ledger, SPACE, stepTree, word, type Batch, type Genesis, type SignedTx } from "../src/offchain.ts";
import { checkpointArgs, guard, patrol, publish, Watcher, type Publication } from "../src/watcher.ts";
import { hashWords } from "../src/wots.ts";
import { Wallet } from "ethers";

const PORT = 8599;
const RPC = `http://127.0.0.1:${PORT}`;
const genesis: Genesis = { programs: [{ name: "breche", module: breche() }, { name: "rempart", module: rempart() }], chains: ["evm"] };
const module = courtAnchor({ programs: genesis.programs, chain: "evm", keyHeight: 3 });
const { window: WINDOW, bond: BOND } = COURT_DEFAULTS;
const STAKE = 300;
const keyOf = (name: string) => `0x${createHash("sha256").update(`pivot-anvil:${name}`).digest("hex")}`;
const alice = accountFromSeed("a1".repeat(32), 3);
const bob = accountFromSeed("b0".repeat(32), 3);
const salt = (k: number) => `0x${String(k).repeat(64)}`;
const call = (who: typeof alice, nonce: number, program: string, entry: string, args: Record<string, unknown>, value = "0") => who.sign({ kind: "call", from: who.publicKey, nonce, program, entry, args, value }, genesis);
const txs: SignedTx[] = [
  call(alice, 0, "breche", "open", { id: "1", commit: commitOf(5, salt(1)) }, "100"),
  call(bob, 0, "breche", "join", { id: "1", commit: commitOf(2, salt(2)) }, "100"),
  call(alice, 1, "breche", "reveal", { id: "1", force: "5", salt: salt(1) }),
  call(bob, 1, "breche", "reveal", { id: "1", force: "2", salt: salt(2) }),
  call(alice, 2, "rempart", "start", {}),
  call(alice, 3, "rempart", "shoot", { angle: "3", power: "9", kind: "1" }),
  bob.sign({ kind: "withdraw", from: bob.publicKey, nonce: 2, chain: "evm", to: "@bob", amount: "550" }, genesis),
  alice.sign({ kind: "withdraw", from: alice.publicKey, nonce: 4, chain: "evm", to: "@alice", amount: "401" }, genesis),
];

const deposits = [{ chain: "evm", seq: 1, account: alice.id, amount: "500" }, { chain: "evm", seq: 2, account: bob.id, amount: "500" }];
const NAMES = ["deployer", "m1", "m2", "m3", "alice", "bob", "carol", "mallory"];

const wanted = process.env.PIVOT_ANVIL === "1";
describe("ancre-tribunal sur un nœud EVM local", { skip: wanted ? false : "PIVOT_ANVIL=1 pour lancer anvil", timeout: 1_800_000 }, () => {
  let node: ChildProcess;
  const open: EvmAnchor[] = [];
  const rpc = async (method: string, params: unknown[] = []): Promise<any> => (await (await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json()).result;
  const later = async (seconds: number) => {
    await rpc("evm_increaseTime", [seconds]);
    await rpc("evm_mine");
  };
  type Who = Record<string, EvmAnchor>;
  /** Une ancre neuve : comité m1, m2, m3 (seuil 2), dépôts d'alice et de bob. */
  async function fresh(): Promise<Who> {
    const where: AnchorAddress = await deployAnchor(RPC, keyOf("deployer"), module);
    const who: Who = Object.fromEntries(NAMES.map((n) => [n, new EvmAnchor(where, module, keyOf(n))]));
    open.push(...Object.values(who));
    assert.equal((await who.m1.send("init", { committee: [who.m1.address, who.m2.address, who.m3.address], needed: 2 }, STAKE)).ok, true);
    assert.equal((await who.alice.send("deposit", { account: alice.id }, 500)).returned, 1n);
    assert.equal((await who.alice.send("bind", alice.bind("evm", 1, 0))).error, undefined);
    assert.equal((await who.bob.send("deposit", { account: bob.id }, 500)).returned, 2n);
    assert.equal((await who.bob.send("bind", bob.bind("evm", 2, 0))).error, undefined);
    return who;
  }
  /** Le comité (m1, cosigné par m2) inscrit un point de contrôle. */
  async function inscribe(who: Who, pub: Publication) {
    const args = checkpointArgs(pub.checkpoint, [0, 1]);
    return who.m1.send("checkpoint", args, 0, [await who.m2.cosign("checkpoint", args, who.m1.address)]);
  }
  before(async () => {
    node = spawn("anvil", ["--port", String(PORT), "--silent"], { stdio: "ignore" });
    for (let i = 0; i < 100; i++) {
      try {
        if (await rpc("eth_chainId")) break;
      } catch {
        await new Promise((ok) => setTimeout(ok, 100));
      }
    }
    for (const n of NAMES) await rpc("anvil_setBalance", [new Wallet(keyOf(n)).address, "0x8AC7230489E80000"]);
  });
  after(() => {
    for (const a of open) a.close();
    node?.kill();
  });

  it("lot honnête puis lot faux : le veilleur prouve la fraude par des transactions, puis chacun sort", async () => {
    const who = await fresh();
    // les dépôts sont relus sur la chaîne
    const seen = await who.carol.deposits("evm");
    assert.deepEqual(seen, deposits);
    const w = new Watcher(genesis, { chain: "evm", view: viewOf(seen), bond: BOND });
    const ledger = new Ledger(genesis);
    const first = publish(ledger, { time: await who.m1.now(), deposits, txs }, "evm");
    // un membre seul n'inscrit rien ; avec la cosignature de m2, si
    assert.deepEqual(await who.m1.send("checkpoint", checkpointArgs(first.checkpoint, [0, 1])), { ok: false, error: "MissingSignature" });
    assert.equal((await inscribe(who, first)).ok, true);
    const pubs = new Map<number, Publication>([[1, first]]);
    const fetchPub = async (e: number) => pubs.get(e);
    assert.deepEqual((await patrol(w, who.carol, fetchPub)).map((r) => [r.epoch, r.outcome, r.calls.length]), [[1, "ok", 0]]);
    assert.equal(w.checked, 1);
    // mallory exige la publication d'une étape, accuse une autre : un membre honnête répond aux deux
    assert.equal((await who.mallory.send("demand", { e: 1, k: 6 }, BOND)).ok, true);
    const l = first.leaves[5];
    assert.equal((await who.mallory.send("accuse", { e: 1, k: 5, tx: l.tx, ok: l.ok, post: l.root, proof: stepTree(first.leaves).proof(5) }, BOND)).ok, true);
    assert.equal(await who.carol.read("blocks", 1), 2n);
    const answers = await guard(w, who.m3, (e) => pubs.get(e));
    assert.deepEqual(answers.map((a) => [a.epoch, a.k, a.against, a.calls.every((c) => c.result.ok)]), [[1, 5, "accuse", true], [1, 6, "demand", true]]);
    assert.equal(await who.carol.read("blocks", 1), 0n);
    assert.equal(await who.carol.read("fraud"), false);
    // la fenêtre passe, l'époque 1 devient définitive
    assert.equal((await who.carol.send("finalize", {})).error, "TooEarly");
    await later(WINDOW + 10);
    assert.equal((await who.carol.send("finalize", {})).ok, true);
    // époque 2 : le comité annonce un autre résultat pour un tir d'alice
    const second = publish(ledger, { time: await who.m1.now(), deposits: [], txs: [call(alice, 5, "rempart", "shoot", { angle: "4", power: "8", kind: "1" })] }, "evm");
    assert.equal(second.leaves[0].ok, true);
    const forged: Publication = structuredClone(second);
    forged.leaves[0].root = hashWords([word(4242)]);
    forged.checkpoint.traceRoot = stepTree(forged.leaves).root;
    forged.checkpoint.finalRoot = forged.leaves[0].root;
    assert.equal((await inscribe(who, forged)).ok, true);
    pubs.set(2, forged);
    const [report] = await patrol(w, who.carol, fetchPub);
    assert.deepEqual([report.epoch, report.outcome, report.why], [2, "fraud", "résultat annoncé faux"]);
    assert.deepEqual(report.calls.map((c) => [c.call, c.result.ok]).filter(([c]) => c !== "load" && c !== "settle"), [["case_new", true], ["run_rempart_shoot", true], ["verdict", true]]);
    assert.equal(await who.carol.read("fraud"), true);
    assert.deepEqual([await who.carol.read("head"), await who.carol.read("finalized"), await who.carol.read("stake")], [1n, 1n, 0n]);
    assert.deepEqual(await inscribe(who, second), { ok: false, error: "Halted" });
    // mode secours sur l'état définitif (époque 1) : alice sort ses 400, bob ses 50, le retrait de bob reste dû
    for (const a of w.rescue([{ space: SPACE.balance, key: BigInt(addressOf(alice.publicKey)) }, { space: SPACE.balance, key: BigInt(addressOf(bob.publicKey)) }])) assert.equal((await who.carol.send(a.call, a.args)).ok, true, a.why);
    assert.equal((await who.mallory.send("leave", { account: alice.id, amount: 400 })).error, "NotYours");
    assert.equal((await who.alice.send("leave", { account: alice.id, amount: 401 })).error, "InsufficientBalance");
    assert.equal((await who.alice.send("leave", { account: alice.id, amount: 400 })).ok, true);
    assert.equal((await who.bob.send("leave", { account: bob.id, amount: 50 })).ok, true);
    const before = await who.bob.provider.getBalance(who.bob.address);
    assert.equal((await who.carol.send("claim", { e: 1, k: 8, from: bob.id, nonce: 2, amount: 550, to_word: `0x${createHash("sha256").update("pivot-to:@bob").digest("hex")}`, post: first.leaves[8].root, proof: stepTree(first.leaves).proof(8) })).ok, true);
    assert.equal((await who.bob.provider.getBalance(who.bob.address)) - before, 550n);
  });

  it("lot inscrit mais non publié : demandes de publication ; publié, tout rentre dans l'ordre ; jamais publié, fraude", async () => {
    for (const published of [true, false]) {
      const who = await fresh();
      const w = new Watcher(genesis, { chain: "evm", view: viewOf(await who.carol.deposits("evm")), bond: BOND });
      const first = publish(new Ledger(genesis), { time: await who.m1.now(), deposits, txs }, "evm");
      assert.equal((await inscribe(who, first)).ok, true);
      const waiting: Parameters<typeof patrol>[3] = [];
      const [report] = await patrol(w, who.carol, async () => undefined, waiting);
      assert.deepEqual([report.outcome, report.calls.length, report.calls.every((c) => c.call === "demand" && c.result.ok)], ["unpublished", 8, true]);
      assert.equal(await who.carol.read("blocks", 1), 8n);
      if (published) {
        // un membre honnête publie les huit étapes sur la chaîne
        const answers = await guard(new Watcher(genesis, { chain: "evm", view: viewOf(deposits), bond: BOND }), who.m3, () => first);
        assert.deepEqual([answers.length, answers.every((a) => a.against === "demand" && a.calls.every((c) => c.result.ok))], [8, true]);
        assert.equal(await who.carol.read("blocks", 1), 0n);
        assert.deepEqual((await patrol(w, who.carol, async () => first, waiting)).map((r) => r.outcome), ["ok"]);
        assert.equal(await who.carol.read("fraud"), false);
      } else {
        assert.deepEqual(await patrol(w, who.carol, async () => undefined, waiting), [{ epoch: 1, outcome: "unpublished", why: "aucun lot publié pour cette époque", calls: [] }]);
        await later(COURT_DEFAULTS.answer + 10);
        const reports = await patrol(w, who.carol, async () => undefined, waiting);
        assert.deepEqual([reports[0].outcome, reports[0].calls[0].call], ["fraud", "convict_silent"]);
        assert.equal(await who.carol.read("fraud"), true);
        assert.equal((await who.alice.send("refund", { seq: 1 })).ok, true);
      }
    }
  });

  it("trois membres en processus séparés inscrivent un lot à l'ancre ; le veilleur, en processus aussi, le contrôle", async () => {
    const who = await fresh();
    const where = who.m1.where;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-anvil-"));
    const programs = genesis.programs.map((g) => {
      const file = path.join(dir, `${g.name}.pivot.json`);
      fs.writeFileSync(file, JSON.stringify(g.module));
      return { name: g.name, file };
    });
    const seeds = { m1: "11".repeat(32), m2: "22".repeat(32), m3: "33".repeat(32) };
    const members = Object.entries(seeds).map(([name, seed], i) => ({ name, url: `http://127.0.0.1:${PORT + 1 + i}`, publicKey: memberKey(seed).publicKey }));
    const anchor = { ...where, chain: "evm", keyEnv: "PIVOT_CHAIN_KEY", court: { keyHeight: 3 } };
    const procs: ChildProcess[] = [];
    try {
      for (const [i, m] of members.entries()) {
        const cfg: NodeConfig = { name: m.name, seed: seeds[m.name as keyof typeof seeds], port: PORT + 1 + i, members, threshold: 2, chains: ["evm"], programs, anchor };
        const file = path.join(dir, `${m.name}.json`);
        fs.writeFileSync(file, JSON.stringify(cfg));
        // la clé du compte sur la chaîne passe par l'environnement, pas par le fichier
        const p = spawn(process.execPath, ["src/offchain-node.ts", file], { stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, PIVOT_CHAIN_KEY: keyOf(m.name) } });
        procs.push(p);
        await new Promise<void>((ok, ko) => {
          p.stdout!.once("data", () => ok());
          p.once("exit", (c) => ko(new Error(`${m.name} s'est arrêté (${c})`)));
        });
      }
      const post = async (url: string, body: unknown): Promise<any> => (await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).json();
      for (const tx of txs) await post(`${members[2].url}/tx`, tx);
      // m3 propose : les dépôts sont relus sur la chaîne, m1 cosigne, l'ancre inscrit
      const r = (await post(`${members[2].url}/propose`, {})) as ProposeResult;
      assert.deepEqual([r.accepted, r.refusals], [true, []]);
      assert.deepEqual(r.proposal.batch.deposits, deposits);
      assert.deepEqual([await who.carol.read("head"), String(await who.carol.read("cp_trace", 1))], [1n, r.proposal.checkpoints[0].traceRoot]);
      const status = await Promise.all(members.map(async (m) => (await fetch(`${m.url}/status`)).json() as Promise<{ batches: number; root: string }>));
      assert.deepEqual(status.map((x) => x.batches), [1, 1, 1]);
      // le veilleur, lancé une fois
      const wcfg: WatchConfig = { ...where, chain: "evm", keyEnv: "PIVOT_CHAIN_KEY", member: members[0].url, programs, court: { keyHeight: 3 } };
      fs.writeFileSync(path.join(dir, "watch.json"), JSON.stringify(wcfg));
      const out = spawnSync(process.execPath, ["src/watch.ts", path.join(dir, "watch.json"), "--once"], { encoding: "utf8", env: { ...process.env, PIVOT_CHAIN_KEY: keyOf("carol") } });
      assert.deepEqual(out.stdout.trim().split("\n").map((l) => JSON.parse(l)), [{ epoch: 1, outcome: "ok", calls: [] }], out.stderr);
      // le membre qui publie s'arrête : pour le veilleur, le lot n'est plus publié, il exige les étapes
      procs[0].kill();
      await new Promise((ok) => procs[0].once("exit", ok));
      const blind = spawnSync(process.execPath, ["src/watch.ts", path.join(dir, "watch.json"), "--once"], { encoding: "utf8", env: { ...process.env, PIVOT_CHAIN_KEY: keyOf("carol") } });
      const [line] = blind.stdout.trim().split("\n").map((l) => JSON.parse(l));
      assert.deepEqual([line.outcome, line.calls.length, line.calls.every((c: { ok: boolean }) => c.ok)], ["unpublished", 8, true], blind.stderr);
      assert.equal(await who.carol.read("blocks", 1), 8n);
    } finally {
      for (const p of procs) p.kill();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
export type { Batch };
