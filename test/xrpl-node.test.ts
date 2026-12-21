// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'ancre XRPL sur un vrai nœud local autonome (rippled -a) : mise en place du compte à
// signataires multiples, dépôt, point de contrôle signé à plusieurs, refus du nœud comparés au
// contrôle local. Sur demande : PIVOT_RIPPLED=chemin du binaire rippled (le test lance le nœud), ou
// PIVOT_XRPL_RPC=http://127.0.0.1:port d'un nœud autonome déjà lancé (XRPL ou Xahau), au registre vide.
// Rien ne sort de la machine.
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { encode, decode, Wallet, type ECDSA } from "xrpl";
import { breche } from "../examples/breche/breche.ts";
import { accountFromSeed, Ledger, type Genesis } from "../src/offchain.ts";
import { checkMultisig, checkpointTxs, combine, depositTx, memberSign, memberWallet, setupTxs, type SignerList } from "../src/xrpl-anchor.ts";
import { XrplNode } from "../src/xrpl-node.ts";

const BIN = process.env.PIVOT_RIPPLED;
const RUNNING = process.env.PIVOT_XRPL_RPC;
const PORT = 5105;
// compte d'origine d'un nœud autonome : sa graine est publique et documentée, elle ne vaut que là
const origin = Wallet.fromSeed("snoPBrXtMeMyMHUVTgbuqAfg1SUTb", { algorithm: "ecdsa-secp256k1" as ECDSA });
const [m1, m2, m3, mallory, anchorKey, user] = ["m1", "m2", "m3", "mallory", "ancre", "alice"].map(memberWallet);
const anchor = anchorKey.classicAddress;
const list: SignerList = { quorum: 2, signers: [m1, m2, m3].map((w) => ({ account: w.classicAddress, weight: 1 })) };
const alice = accountFromSeed("a1".repeat(32));
const genesis: Genesis = { programs: [{ name: "breche", module: breche() }], chains: ["xrpl"] };

describe("ancre XRPL sur un nœud local autonome", { skip: BIN || RUNNING ? false : "PIVOT_RIPPLED=chemin de rippled pour lancer un nœud", timeout: 300_000 }, () => {
  let proc: ChildProcess;
  let dir: string;
  const node = new XrplNode(RUNNING ?? `http://127.0.0.1:${PORT}`);
  const send = async (blob: string): Promise<string> => {
    const r = await node.submit(blob);
    await node.accept();
    return r;
  };
  const seq = async (address: string): Promise<number> => (await node.account(address))!.sequence;

  before(async () => {
    if (!RUNNING) {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-rippled-"));
    const cfg = path.join(dir, "rippled.cfg");
    fs.writeFileSync(cfg, `[server]\nport_rpc\n\n[port_rpc]\nport = ${PORT}\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = http\n\n[node_db]\ntype = NuDB\npath = ${dir}/nudb\n\n[database_path]\n${dir}/db\n\n[debug_logfile]\n${dir}/debug.log\n\n[node_size]\ntiny\n`);
    proc = spawn(BIN!, ["-a", "--start", "--conf", cfg, "--silent"], { stdio: "ignore" });
    }
    for (let i = 0; i < 100; i++) {
      if (await node.rpc("server_info").then((r) => Boolean(r.info), () => false)) break;
      await new Promise((ok) => setTimeout(ok, 300));
    }
    // chaque compte reçoit 1 000 XRP du compte d'origine
    let s = await seq(origin.classicAddress);
    for (const w of [anchorKey, user, m1, m2, m3, mallory]) assert.equal(await node.submit(origin.sign({ TransactionType: "Payment", Account: origin.classicAddress, Destination: w.classicAddress, Amount: "1000000000", Sequence: s++, Fee: "10" } as never).tx_blob), "tesSUCCESS");
    await node.accept();
  });
  after(() => {
    proc?.kill();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  });

  it("mise en place, dépôt, point de contrôle à deux sur trois, et les refus du nœud", async () => {
    // mise en place : liste de signataires, puis clé maîtresse désactivée
    // les frais sont ceux que le nœud demande (fixes sur XRPL, selon la transaction sur Xahau)
    let paid = 0n;
    const priced = async (tx: Record<string, unknown>, signers = 0): Promise<Record<string, unknown>> => ({ ...tx, Fee: await node.fee(tx, signers) });
    const first = await seq(anchor);
    for (const raw of setupTxs(anchor, list, first)) {
      const tx = await priced(raw);
      paid += BigInt(String(tx.Fee));
      assert.equal(await send(anchorKey.sign(tx as never).tx_blob), "tesSUCCESS");
    }
    const byAccount = (a: { account: string }, b: { account: string }) => (a.account < b.account ? -1 : 1);
    const onLedger = (await node.signerList(anchor))!;
    assert.deepEqual({ quorum: onLedger.quorum, signers: [...onLedger.signers].sort(byAccount) }, { quorum: 2, signers: [...list.signers].sort(byAccount) });
    // la clé du compte ne peut plus rien signer seule
    assert.equal(await send(anchorKey.sign({ TransactionType: "AccountSet", Account: anchor, Sequence: await seq(anchor), Fee: "10" } as never).tx_blob), "tefMASTER_DISABLED");

    // dépôt d'un utilisateur, relu sur le registre
    assert.equal(await send(user.sign((await priced(depositTx(user.classicAddress, anchor, alice.id, "5000000", await seq(user.classicAddress)))) as never).tx_blob), "tesSUCCESS");
    const deposits = await node.deposits(anchor);
    assert.deepEqual(deposits, [{ chain: "xrpl", seq: 1, account: alice.id, amount: "5000000" }]);

    // un lot hors chaîne : deux retraits
    const ledger = new Ledger(genesis);
    ledger.apply({
      time: 100,
      deposits,
      txs: [
        alice.sign({ kind: "withdraw", from: alice.publicKey, nonce: 0, chain: "xrpl", to: user.classicAddress, amount: "2000000" }, genesis),
        alice.sign({ kind: "withdraw", from: alice.publicKey, nonce: 1, chain: "xrpl", to: mallory.classicAddress, amount: "1000000" }, genesis),
      ],
    });
    const cp = ledger.checkpoint("xrpl");
    const txs = await Promise.all(checkpointTxs(cp, anchor, await seq(anchor), 2).map((tx) => priced(tx, 2)));
    const verdict = (blob: string) => {
      const r = checkMultisig(blob, list);
      return r.ok ? "accepté" : "refusé";
    };
    // refus : le nœud et le contrôle local sont d'accord
    const alone = memberSign(m1, txs[0]);
    assert.deepEqual([await send(alone), verdict(alone)], ["tefBAD_QUORUM", "refusé"]);
    const stranger = combine([memberSign(m1, txs[0]), memberSign(mallory, txs[0])]);
    assert.deepEqual([await send(stranger), verdict(stranger)], ["tefBAD_SIGNATURE", "refusé"]);
    const good = decode(combine([memberSign(m1, txs[0]), memberSign(m2, txs[0])])) as Record<string, unknown>;
    const altered = encode({ ...good, Destination: mallory.classicAddress } as never);
    assert.equal(verdict(altered), "refusé");
    assert.notEqual(await send(altered), "tesSUCCESS");

    // accepté : deux membres sur trois, un paiement par retrait
    const before = (await node.account(user.classicAddress))!.balance;
    for (const tx of txs) {
      const blob = combine([memberSign(m3, tx), memberSign(m1, tx)]);
      assert.deepEqual([verdict(blob), await send(blob)], ["accepté", "tesSUCCESS"]);
      paid += BigInt(String(tx.Fee));
    }
    assert.equal((await node.account(user.classicAddress))!.balance - before, 2_000_000n);
    assert.deepEqual(await node.checkpoints(anchor), [1, 2].map((part) => ({ epoch: 1, root: cp.root, exitRoot: cp.exitRoot, depositsSeen: 1, part, parts: 2 })));
    // l'ancre a payé les retraits et les frais de ses propres transactions
    assert.equal((await node.account(anchor))!.balance, 1_000_000_000n + 5_000_000n - 3_000_000n - paid);
  });
});
