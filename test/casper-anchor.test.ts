// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'ancre-tribunal sur un vrai réseau Casper local (cctl), par le réseau : dépôts, point de
// contrôle cosigné par trois membres en processus séparés, ronde du veilleur.
// Sur demande : PIVOT_CASPER=1. Il faut le réseau compilé (voir RELAIS.md : ~/.cache/pivot-tools/casper-net)
// et le pilote (cargo build --features livenet --bin pivot_host_casper_livenet). Rien ne sort de la machine.
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { breche, commitOf } from "../examples/breche/breche.ts";
import { rempart } from "../examples/rempart/rempart.ts";
import { CasperAnchor, deployCasperAnchor, type CasperAnchorAddress, type CasperNode } from "../src/casper-anchor.ts";
import { courtAnchor } from "../src/court.ts";
import type { NodeConfig, ProposeResult } from "../src/offchain-node.ts";
import { accountFromSeed, memberKey, type Genesis, type SignedTx } from "../src/offchain.ts";
import type { WatchConfig } from "../src/watch.ts";

const NET = process.env.PIVOT_CASPER_NET ?? path.join(os.homedir(), ".cache/pivot-tools/casper-net");
const DRIVER = process.env.PIVOT_CASPER_DRIVER ?? path.join(os.homedir(), ".cache/pivot-tools/odra/_target/debug/pivot_host_casper_livenet");
const RPC = "http://127.0.0.1:21101";
const PORT = 8950;
const keyFile = (n: number) => path.join(NET, `cctl/assets/users/user-${n}/secret_key.pem`);
const nodeOf = (n: number): CasperNode => ({ node: RPC, chainName: "cspr-dev-cctl", events: "http://127.0.0.1:14101/events", secretKeyPath: keyFile(n), driver: DRIVER });
const genesis: Genesis = { programs: [{ name: "breche", module: breche() }, { name: "rempart", module: rempart() }], chains: ["casper"] };
const module = courtAnchor({ programs: genesis.programs, chain: "casper", keyHeight: 3 });
const alice = accountFromSeed("a1".repeat(32), 3);
const bob = accountFromSeed("b0".repeat(32), 3);
const salt = (k: number) => `0x${String(k).repeat(64)}`;
const call = (who: typeof alice, nonce: number, program: string, entry: string, args: Record<string, unknown>, value = "0") => who.sign({ kind: "call", from: who.publicKey, nonce, program, entry, args, value }, genesis);
const txs: SignedTx[] = [
  call(alice, 0, "breche", "open", { id: "1", commit: commitOf(5, salt(1)) }, "100"),
  call(bob, 0, "breche", "join", { id: "1", commit: commitOf(2, salt(2)) }, "100"),
  call(alice, 1, "rempart", "start", {}),
  call(alice, 2, "rempart", "shoot", { angle: "3", power: "9", kind: "1" }),
];
const deposits = [{ chain: "casper", seq: 1, account: alice.id, amount: "500" }, { chain: "casper", seq: 2, account: bob.id, amount: "500" }];
const status = async (): Promise<number> => {
  try {
    const r = await fetch(`${RPC}/rpc`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "info_get_status" }) });
    return Number(((await r.json()) as { result?: { last_added_block_info?: { height?: number } } }).result?.last_added_block_info?.height ?? -1);
  } catch {
    return -1;
  }
};

const wanted = process.env.PIVOT_CASPER === "1";
describe("ancre-tribunal sur un réseau Casper local", { skip: wanted ? false : "PIVOT_CASPER=1 pour lancer le réseau Casper local", timeout: 3_600_000 }, () => {
  const open: CasperAnchor[] = [];
  let where: CasperAnchorAddress;
  before(async () => {
    // PIVOT_CASPER_KEEP=1 : garde le réseau entre deux lancements (il met une minute à démarrer)
    if ((await status()) < 0) {
      const started = spawnSync(path.join(NET, "net.sh"), ["start"], { encoding: "utf8" });
      assert.equal(started.status, 0, started.stderr);
      spawnSync(path.join(NET, "fix-sidecars.sh"), [], { encoding: "utf8" });
    }
    for (let i = 0; i < 180 && (await status()) < 2; i++) await new Promise((ok) => setTimeout(ok, 1000));
    assert.ok((await status()) >= 2, "le réseau Casper local ne produit pas de blocs");
    where = await deployCasperAnchor(nodeOf(1), module);
  });
  after(() => {
    for (const a of open) a.close();
    if (process.env.PIVOT_CASPER_KEEP !== "1") spawnSync(path.join(NET, "net.sh"), ["stop"]);
  });
  const anchorOf = (n: number): CasperAnchor => {
    const a = new CasperAnchor(nodeOf(n), where, module);
    open.push(a);
    return a;
  };

  it("trois membres en processus séparés inscrivent un lot à l'ancre ; le veilleur, en processus aussi, le contrôle", async () => {
    const deployer = anchorOf(1);
    const committee = [await anchorOf(2).me(), await anchorOf(3).me(), await anchorOf(4).me()];
    assert.deepEqual(await deployer.send("init", { committee, needed: 2 }, 300), { ok: true });
    for (const d of deposits) assert.equal((await deployer.send("deposit", { account: d.account }, Number(d.amount))).ok, true);
    assert.deepEqual(await deployer.deposits("casper"), deposits);
    // un appel refusé rend le nom de l'erreur de l'ancre (c'est une transaction payée : pas de simulation)
    assert.deepEqual(await deployer.send("finalize", {}), { ok: false, error: "NothingPending" });

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-casper-"));
    const programs = genesis.programs.map((g) => {
      const file = path.join(dir, `${g.name}.pivot.json`);
      fs.writeFileSync(file, JSON.stringify(g.module));
      return { name: g.name, file };
    });
    const seeds = { m1: "11".repeat(32), m2: "22".repeat(32), m3: "33".repeat(32) };
    const members = Object.entries(seeds).map(([name, seed], i) => ({ name, url: `http://127.0.0.1:${PORT + 1 + i}`, publicKey: memberKey(seed).publicKey }));
    const casper = { chainName: "cspr-dev-cctl", events: "http://127.0.0.1:14101/events", driver: DRIVER };
    const anchor = { kind: "casper" as const, rpc: RPC, host: where.host, id: where.id, chain: "casper", keyEnv: "PIVOT_CHAIN_KEY", court: { keyHeight: 3 }, casper };
    const procs: ChildProcess[] = [];
    try {
      for (const [i, m] of members.entries()) {
        const cfg: NodeConfig = { name: m.name, seed: seeds[m.name as keyof typeof seeds], port: PORT + 1 + i, members, threshold: 2, chains: ["casper"], programs, anchor };
        const file = path.join(dir, `${m.name}.json`);
        fs.writeFileSync(file, JSON.stringify(cfg));
        // l'environnement nomme le fichier de la clé du compte ; la clé elle-même n'est lue que par le pilote
        const p = spawn(process.execPath, ["src/offchain-node.ts", file], { stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, PIVOT_CHAIN_KEY: keyFile(2 + i) } });
        procs.push(p);
        await new Promise<void>((ok, ko) => {
          p.stdout!.once("data", () => ok());
          p.once("exit", (c) => ko(new Error(`${m.name} s'est arrêté (${c})`)));
        });
      }
      const post = async (url: string, body: unknown): Promise<any> => (await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).json();
      for (const tx of txs) await post(`${members[2].url}/tx`, tx);
      // m3 propose : les dépôts sont relus sur la chaîne, m1 cosigne avec sa clé Casper, l'ancre inscrit
      const r = (await post(`${members[2].url}/propose`, {})) as ProposeResult;
      assert.deepEqual([r.accepted, r.refusals], [true, []]);
      assert.deepEqual(r.proposal.batch.deposits, deposits);
      assert.deepEqual([await deployer.read("head"), String(await deployer.read("cp_trace", 1))], [1n, r.proposal.checkpoints[0].traceRoot]);
      // le veilleur, lancé une fois
      const wcfg: WatchConfig = { kind: "casper", rpc: RPC, host: where.host, id: where.id, chain: "casper", keyEnv: "PIVOT_CHAIN_KEY", member: members[0].url, programs, court: { keyHeight: 3 }, casper };
      fs.writeFileSync(path.join(dir, "watch.json"), JSON.stringify(wcfg));
      const out = spawnSync(process.execPath, ["src/watch.ts", path.join(dir, "watch.json"), "--once"], { encoding: "utf8", env: { ...process.env, PIVOT_CHAIN_KEY: keyFile(5) } });
      assert.deepEqual(out.stdout.trim().split("\n").filter((l) => l.startsWith("{")).map((l) => JSON.parse(l)), [{ epoch: 1, outcome: "ok", calls: [] }], out.stderr);
    } finally {
      for (const p of procs) p.kill();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
