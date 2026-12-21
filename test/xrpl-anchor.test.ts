// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Ancre XRPL par compte à signataires multiples : construction, signature par les membres et
// contrôle LOCAL de la règle. Aucun réseau ici : la soumission à un nœud est dans test/xrpl-node.test.ts.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { decode, encode, verifySignature } from "xrpl";
import { breche } from "../examples/breche/breche.ts";
import { accountFromSeed, Ledger, type Checkpoint, type Genesis } from "../src/offchain.ts";
import { checkMultisig, checkpointTxs, combine, depositTx, memberSign, memberWallet, multisigFee, readCheckpointMemo, setupTxs, type SignerList } from "../src/xrpl-anchor.ts";

const [m1, m2, m3, mallory, anchorKey, user] = ["m1", "m2", "m3", "mallory", "ancre", "alice"].map(memberWallet);
const anchor = anchorKey.classicAddress;
const list: SignerList = { quorum: 2, signers: [m1, m2, m3].map((w) => ({ account: w.classicAddress, weight: 1 })) };
const alice = accountFromSeed("a1".repeat(32));
const genesis: Genesis = { programs: [{ name: "breche", module: breche() }], chains: ["xrpl"] };

function checkpoint(): Checkpoint {
  const ledger = new Ledger(genesis);
  ledger.apply({
    time: 100,
    deposits: [{ chain: "xrpl", seq: 1, account: alice.id, amount: "5000000" }],
    txs: [
      alice.sign({ kind: "withdraw", from: alice.publicKey, nonce: 0, chain: "xrpl", to: user.classicAddress, amount: "2000000" }, genesis),
      alice.sign({ kind: "withdraw", from: alice.publicKey, nonce: 1, chain: "xrpl", to: m3.classicAddress, amount: "1" }, genesis),
    ],
  });
  return ledger.checkpoint("xrpl");
}

describe("ancre XRPL à signataires multiples (hors ligne)", () => {
  it("mise en place et dépôt : transactions bien formées, signées par leur compte", () => {
    const setup = setupTxs(anchor, list, 1).map((tx) => anchorKey.sign(tx as never).tx_blob);
    assert.deepEqual(setup.map((b) => [(decode(b) as any).TransactionType, verifySignature(b)]), [["SignerListSet", true], ["AccountSet", true]]);
    const dep = decode(user.sign(depositTx(user.classicAddress, anchor, alice.id, "5000000", 7) as never).tx_blob) as any;
    assert.deepEqual([dep.Destination, dep.Amount, `0x${dep.Memos[0].Memo.MemoData.toLowerCase()}`], [anchor, "5000000", alice.id]);
  });

  it("un point de contrôle : un paiement par retrait, accepté avec deux membres sur trois", () => {
    const cp = checkpoint();
    const txs = checkpointTxs(cp, anchor, 3, 2);
    assert.deepEqual(txs.map((t) => [t.TransactionType, t.Destination, t.Amount, t.Sequence, t.Fee]), [["Payment", user.classicAddress, "2000000", 3, multisigFee(2)], ["Payment", m3.classicAddress, "1", 4, "30"]]);
    for (const [i, tx] of txs.entries()) {
      const blob = combine([memberSign(m3, tx), memberSign(m1, tx)]);
      assert.deepEqual(checkMultisig(blob, list), { ok: true, weight: 2 });
      assert.deepEqual(readCheckpointMemo(blob), { epoch: 1, root: cp.root, exitRoot: cp.exitRoot, depositsSeen: 1, part: i + 1, parts: 2 });
    }
    // sans retrait : une transaction sans effet porte tout de même l'empreinte
    const empty = checkpointTxs({ ...cp, epoch: 2, payTo: [], payAmount: [] }, anchor, 5, 2);
    assert.deepEqual(empty.map((t) => t.TransactionType), ["AccountSet"]);
  });

  it("refusés : un seul membre, un inconnu, une transaction modifiée après signature, des signatures d'une autre transaction", () => {
    const [tx, other] = checkpointTxs(checkpoint(), anchor, 3, 2);
    const reason = (blob: string) => {
      const r = checkMultisig(blob, list);
      return r.ok ? "accepté" : r.reason;
    };
    assert.equal(reason(memberSign(m1, tx)), "poids 1 sous le quorum 2");
    assert.equal(reason(combine([memberSign(m1, tx), memberSign(mallory, tx)])), `${mallory.classicAddress} n'est pas dans la liste`);
    const good = decode(combine([memberSign(m1, tx), memberSign(m2, tx)])) as any;
    assert.match(reason(encode({ ...good, Destination: mallory.classicAddress })), /^signature invalide de /);
    assert.match(reason(encode({ ...good, Amount: "4000000" })), /^signature invalide de /);
    assert.match(reason(encode({ ...good, Memos: (decode(memberSign(m1, other)) as any).Memos })), /^signature invalide de /);
    // un membre cité deux fois, ou qui prête sa place à une autre clé
    assert.equal(reason(encode({ ...good, Signers: [good.Signers[0], good.Signers[0]] })), "signataires non triés ou en double");
    const lent = decode(memberSign(mallory, tx)) as any;
    assert.equal(reason(encode({ ...good, Signers: [{ Signer: { ...lent.Signers[0].Signer, Account: m1.classicAddress } }, { Signer: { ...lent.Signers[0].Signer, Account: m2.classicAddress } }].sort((a, b) => (a.Signer.Account === good.Signers[0].Signer.Account ? -1 : 1)) })), `clé étrangère au compte ${good.Signers[0].Signer.Account}`);
  });
});
