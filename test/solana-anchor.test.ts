// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'ancre-tribunal sur un vrai validateur Solana local (solana-test-validator), par le réseau :
// dépôts, point de contrôle cosigné, ronde du veilleur, réponses d'un membre, fraude prouvée par
// des transactions, mode secours. Sur demande : PIVOT_VALIDATOR=1. Rien ne sort de la machine.
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { Connection, Keypair, LAMPORTS_PER_SOL } from "@solana/web3.js";
import { breche, commitOf } from "../examples/breche/breche.ts";
import { rempart } from "../examples/rempart/rempart.ts";
import { courtAnchor } from "../src/court.ts";
import { viewOf } from "../src/evm-anchor.ts";
import type { NodeConfig, ProposeResult } from "../src/offchain-node.ts";
import type { WatchConfig } from "../src/watch.ts";
import { accountFromSeed, addressOf, memberKey, Ledger, SPACE, stepTree, toWordOf, word, type Genesis, type SignedTx } from "../src/offchain.ts";
import { buildSolanaHost } from "../src/run-solana.ts";
import { deploySolanaAnchor, SolanaAnchor } from "../src/solana-anchor.ts";
import { checkpointArgs, guard, patrol, publish, sweepOf, Watcher, type Publication } from "../src/watcher.ts";
import { hashWords } from "../src/wots.ts";

const PORT = 8799;
const RPC = `http://127.0.0.1:${PORT}`;
const CHAIN = "solana";
const WINDOW = 8;
const BOND = 10;
const STAKE = 300;
const genesis: Genesis = { programs: [{ name: "breche", module: breche() }, { name: "rempart", module: rempart() }], chains: [CHAIN] };
const module = courtAnchor({ programs: genesis.programs, chain: CHAIN, keyHeight: 3, window: WINDOW, answer: WINDOW, bond: BOND });
const keyOf = (name: string) => Keypair.fromSeed(createHash("sha256").update(`pivot-validator:${name}`).digest());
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
  bob.sign({ kind: "withdraw", from: bob.publicKey, nonce: 2, chain: CHAIN, to: "@bob", amount: "550" }, genesis),
  alice.sign({ kind: "withdraw", from: alice.publicKey, nonce: 4, chain: CHAIN, to: "@alice", amount: "401" }, genesis),
];
const deposits = [{ chain: CHAIN, seq: 1, account: alice.id, amount: "500" }, { chain: CHAIN, seq: 2, account: bob.id, amount: "500" }];
const NAMES = ["deployer", "m1", "m2", "m3", "alice", "bob", "carol", "mallory"];
const wait = (seconds: number) => new Promise((ok) => setTimeout(ok, seconds * 1000));

describe("ancre-tribunal sur un validateur Solana local", { skip: process.env.PIVOT_VALIDATOR === "1" ? false : "PIVOT_VALIDATOR=1 pour lancer solana-test-validator", timeout: 1_800_000 }, () => {
  let node: ChildProcess;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-validator-"));
  const host = keyOf("host").publicKey.toBase58();
  before(async () => {
    const so = buildSolanaHost();
    node = spawn("solana-test-validator", ["--ledger", path.join(dir, "ledger"), "--reset", "--quiet", "--bind-address", "127.0.0.1", "--rpc-port", String(PORT), "--faucet-port", String(PORT - 1), "--bpf-program", host, so], { stdio: "ignore", env: { ...process.env, PATH: `${path.join(os.homedir(), ".local/share/solana/install/active_release/bin")}${path.delimiter}${process.env.PATH ?? ""}` } });
    const c = new Connection(RPC, "confirmed");
    for (let i = 0; ; i++) {
      try {
        await c.getLatestBlockhash();
        break;
      } catch (e) {
        if (i > 300) throw e;
        await wait(0.2);
      }
    }
    for (const n of NAMES) await c.confirmTransaction(await c.requestAirdrop(keyOf(n).publicKey, 100 * LAMPORTS_PER_SOL), "confirmed");
  });
  after(() => {
    node?.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("lot honnête, réponses d'un membre, lot faux prouvé frauduleux par des transactions, sortie en mode secours", async () => {
    const where = await deploySolanaAnchor(RPC, host, keyOf("deployer"), module);
    const who = Object.fromEntries(NAMES.map((n) => [n, new SolanaAnchor(where, module, keyOf(n))]));
    assert.equal((await who.m1.send("init", { committee: [who.m1.address, who.m2.address, who.m3.address], needed: 2 }, STAKE)).ok, true);
    assert.equal((await who.alice.send("deposit", { account: alice.id }, 500)).returned, 1n);
    assert.equal((await who.alice.send("bind", alice.bind(CHAIN, 1, 0))).error, undefined);
    assert.equal((await who.bob.send("deposit", { account: bob.id }, 500)).returned, 2n);
    assert.equal((await who.bob.send("bind", bob.bind(CHAIN, 2, 0))).error, undefined);
    const seen = await who.carol.deposits(CHAIN);
    assert.deepEqual(seen, deposits);
    const w = new Watcher(genesis, { chain: CHAIN, view: viewOf(seen), bond: BOND });
    const inscribe = (pub: Publication) => who.m1.send("checkpoint", checkpointArgs(pub.checkpoint, [0, 1]), 0, { signers: [keyOf("m2")] });
    const ledger = new Ledger(genesis);
    const first = publish(ledger, { time: await who.m1.now(), deposits, txs }, CHAIN);
    // un membre seul n'inscrit rien ; avec la signature de m2 dans la transaction, si
    assert.deepEqual(await who.m1.send("checkpoint", checkpointArgs(first.checkpoint, [0, 1])), { ok: false, error: "MissingSignature" });
    assert.equal((await inscribe(first)).ok, true);
    const inscribedAt = Date.now();
    const pubs = new Map<number, Publication>([[1, first]]);
    const fetchPub = async (e: number) => pubs.get(e);
    assert.deepEqual((await patrol(w, who.carol, fetchPub)).map((r) => [r.epoch, r.outcome, r.calls.length]), [[1, "ok", 0]]);
    // mallory exige la publication d'une étape et en accuse une autre : un membre honnête répond aux deux.
    // La réponse à l'accusation porte une signature à usage unique (2 144 octets) : elle passe par le tampon.
    assert.equal((await who.mallory.send("demand", { e: 1, k: 6 }, BOND)).ok, true);
    const l = first.leaves[5];
    assert.equal((await who.mallory.send("accuse", { e: 1, k: 5, tx: l.tx, ok: l.ok, post: l.root, proof: stepTree(first.leaves).proof(5) }, BOND)).ok, true);
    assert.equal(await who.carol.read("blocks", 1), 2n);
    const answers = await guard(w, who.m3, (e) => pubs.get(e));
    assert.deepEqual(answers.map((a) => [a.epoch, a.k, a.against, a.calls.map((c) => c.result.error).filter(Boolean)]), [[1, 5, "accuse", []], [1, 6, "demand", []]]);
    assert.equal(await who.carol.read("blocks", 1), 0n);
    assert.equal(await who.carol.read("fraud"), false);
    // les réponses du membre ont fait le ménage de leurs dossiers ; une contestation laissée telle quelle occupe l'état, son ménage le libère
    assert.ok(answers[0].calls.some((c) => c.call === "sweep"));
    const idle = await who.carol.stateWords();
    const probe = w.challenge(first, 5, Number(await who.carol.read("cases")) + 1);
    for (const a of probe) assert.equal((await who.mallory.send(a.call, a.args)).error, undefined, a.call);
    const full = await who.carol.stateWords();
    for (const a of sweepOf(probe)) assert.equal((await who.carol.send(a.call, a.args)).error, undefined, a.call);
    const swept = await who.carol.stateWords();
    assert.ok(full > idle + 40 && swept < idle + 15, `mots d'état : ${idle} au repos, ${full} dossier ouvert, ${swept} après ménage`);
    // la fenêtre passe (temps réel), l'époque 1 devient définitive
    await wait(Math.max(0, WINDOW + 3 - (Date.now() - inscribedAt) / 1000));
    assert.equal((await who.carol.send("finalize", {})).ok, true);
    // époque 2 : le comité annonce un autre résultat pour un tir d'alice
    const second = publish(ledger, { time: await who.m1.now(), deposits: [], txs: [call(alice, 5, "rempart", "shoot", { angle: "4", power: "8", kind: "1" })] }, CHAIN);
    const forged: Publication = structuredClone(second);
    forged.leaves[0].root = hashWords([word(4242)]);
    forged.checkpoint.traceRoot = stepTree(forged.leaves).root;
    forged.checkpoint.finalRoot = forged.leaves[0].root;
    assert.equal((await inscribe(forged)).ok, true);
    pubs.set(2, forged);
    const [report] = await patrol(w, who.carol, fetchPub);
    assert.deepEqual([report.epoch, report.outcome, report.why, report.calls.map((c) => c.result.error).filter(Boolean)], [2, "fraud", "résultat annoncé faux", []]);
    assert.equal(await who.carol.read("fraud"), true);
    assert.deepEqual([await who.carol.read("head"), await who.carol.read("finalized"), await who.carol.read("stake")], [1n, 1n, 0n]);
    assert.deepEqual(await inscribe(second), { ok: false, error: "Halted" });
    // mode secours sur l'état définitif : alice sort ses 400, bob ses 50, le retrait de bob reste dû
    for (const a of w.rescue([{ space: SPACE.balance, key: BigInt(addressOf(alice.publicKey)) }, { space: SPACE.balance, key: BigInt(addressOf(bob.publicKey)) }])) assert.deepEqual((await who.carol.send(a.call, a.args)).error, undefined, a.why);
    assert.equal((await who.mallory.send("leave", { account: alice.id, amount: 400 })).error, "NotYours");
    assert.equal((await who.alice.send("leave", { account: alice.id, amount: 401 })).error, "InsufficientBalance");
    assert.equal((await who.alice.send("leave", { account: alice.id, amount: 400 })).ok, true);
    assert.equal((await who.bob.send("leave", { account: bob.id, amount: 50 })).ok, true);
    const before = await who.carol.balance(who.bob.address);
    assert.equal((await who.carol.send("claim", { e: 1, k: 8, from: bob.id, nonce: 2, amount: 550, to_word: toWordOf("@bob"), post: first.leaves[8].root, proof: stepTree(first.leaves).proof(8) })).ok, true);
    assert.equal((await who.carol.balance(who.bob.address)) - before, 550n);
  });

  it("trois membres en processus séparés cosignent et inscrivent un lot à l'ancre Solana ; le veilleur en processus le contrôle", async () => {
    const where = await deploySolanaAnchor(RPC, host, keyOf("deployer"), module);
    const who = Object.fromEntries(NAMES.map((n) => [n, new SolanaAnchor(where, module, keyOf(n))]));
    assert.equal((await who.m1.send("init", { committee: [who.m1.address, who.m2.address, who.m3.address], needed: 2 }, STAKE)).ok, true);
    assert.equal((await who.alice.send("deposit", { account: alice.id }, 500)).ok, true);
    assert.equal((await who.bob.send("deposit", { account: bob.id }, 500)).ok, true);
    const programs = genesis.programs.map((g) => {
      const file = path.join(dir, `${g.name}.pivot.json`);
      fs.writeFileSync(file, JSON.stringify(g.module));
      return { name: g.name, file };
    });
    const seedOf = (name: string) => createHash("sha256").update(`pivot-validator:${name}`).digest("hex");
    const seeds = { m1: "11".repeat(32), m2: "22".repeat(32), m3: "33".repeat(32) };
    const members = Object.entries(seeds).map(([name, seed], i) => ({ name, url: `http://127.0.0.1:${8850 + i}`, publicKey: memberKey(seed).publicKey }));
    const court = { keyHeight: 3, window: WINDOW, answer: WINDOW, bond: BOND };
    const anchor = { kind: "solana" as const, ...where, chain: CHAIN, keyEnv: "PIVOT_CHAIN_KEY", court };
    const procs: ChildProcess[] = [];
    try {
      for (const [i, m] of members.entries()) {
        const cfg: NodeConfig = { name: m.name, seed: seeds[m.name as keyof typeof seeds], port: 8850 + i, members, threshold: 2, chains: [CHAIN], programs, anchor };
        const file = path.join(dir, `${m.name}.json`);
        fs.writeFileSync(file, JSON.stringify(cfg));
        const p = spawn(process.execPath, ["src/offchain-node.ts", file], { stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, PIVOT_CHAIN_KEY: seedOf(m.name) } });
        procs.push(p);
        await new Promise<void>((ok, ko) => {
          p.stdout!.once("data", () => ok());
          p.once("exit", (c) => ko(new Error(`${m.name} s'est arrêté (${c})`)));
        });
      }
      const post = async (url: string, body: unknown): Promise<any> => (await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).json();
      for (const tx of txs) await post(`${members[2].url}/tx`, tx);
      // m3 propose : dépôts relus sur la chaîne, m1 signe la transaction de son côté, l'ancre inscrit
      const r = (await post(`${members[2].url}/propose`, {})) as ProposeResult;
      assert.deepEqual([r.accepted, r.refusals], [true, []]);
      assert.deepEqual(r.proposal.batch.deposits, deposits);
      assert.deepEqual([await who.carol.read("head"), String(await who.carol.read("cp_trace", 1))], [1n, r.proposal.checkpoints[0].traceRoot]);
      // un cosignataire refuse de signer autre chose que l'appel attendu
      const other = await who.m3.cosignRequest("checkpoint", checkpointArgs({ ...r.proposal.checkpoints[0], epoch: 2 }, [0, 2]), [who.m1.address]);
      assert.throws(() => who.m1.cosignAnswer("checkpoint", checkpointArgs({ ...r.proposal.checkpoints[0], epoch: 3 }, [0, 2]), other), /pas l'appel attendu/);
      // le veilleur, lancé une fois
      const wcfg: WatchConfig = { kind: "solana", ...where, chain: CHAIN, keyEnv: "PIVOT_CHAIN_KEY", member: members[0].url, programs, court };
      fs.writeFileSync(path.join(dir, "watch.json"), JSON.stringify(wcfg));
      const out = spawnSync(process.execPath, ["src/watch.ts", path.join(dir, "watch.json"), "--once"], { encoding: "utf8", env: { ...process.env, PIVOT_CHAIN_KEY: seedOf("carol") } });
      assert.deepEqual(out.stdout.trim().split("\n").map((l) => JSON.parse(l)), [{ epoch: 1, outcome: "ok", calls: [] }], out.stderr);
    } finally {
      for (const p of procs) p.kill();
    }
  });
});
export type { Publication };
