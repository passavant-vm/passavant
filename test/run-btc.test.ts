// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests de la mini-VM Bitcoin Script (hors ligne, secp256k1 réel via ethers).
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SigningKey, Wallet, sha256, ripemd160 } from "ethers";
import { runScript, type BtcTx } from "../src/run-btc.ts";

const hex = (b: Uint8Array | string) => (typeof b === "string" ? b : Buffer.from(b).toString("hex"));
const unhex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));

/** scriptPubKey P2PKH d'une clé publique compressée. */
function p2pkh(pubCompressed: string): number[] {
  const h160 = ripemd160(sha256("0x" + pubCompressed)).slice(2);
  return [0x76, 0xa9, 0x14, ...unhex(h160), 0x88, 0xac];
}
/** scriptSig d'une dépense P2PKH : <sig65> <pubkey33>. */
function p2pkhSig(txHash: string, priv: string): number[] {
  const digest = sha256("0x" + txHash);
  const sig = new SigningKey("0x" + priv).sign(digest);
  const sig65 = unhex(sig.r.slice(2).padStart(64, "0") + sig.s.slice(2).padStart(64, "0") + (sig.v - 27).toString(16).padStart(2, "0"));
  const pub = SigningKey.computePublicKey("0x" + priv, true).slice(2);
  return [0x41, ...sig65, 0x21, ...unhex(pub)];
}

const TX: BtcTx = { txHash: "ab".repeat(32), inputIndex: 0, amount: 100000n };

describe("mini-VM Bitcoin Script (hors ligne)", () => {
  it("P2PKH : une dépense correctement signée passe, une fausse échoue", () => {
    const w = Wallet.createRandom();
    const pub = SigningKey.computePublicKey(w.signingKey.privateKey, true).slice(2);
    const spk = p2pkh(pub);
    const good = runScript(p2pkhSig(TX.txHash, w.signingKey.privateKey.slice(2)), spk, TX);
    assert.equal(good.ok, true, good.error);
    const bad = runScript(p2pkhSig("cd".repeat(32), w.signingKey.privateKey.slice(2)), spk, TX);
    assert.equal(bad.ok, false);
  });

  it("OP_EQUALVERIFY protège le hachage de la clé", () => {
    const w = Wallet.createRandom();
    const other = Wallet.createRandom();
    const spk = p2pkh(SigningKey.computePublicKey(other.signingKey.privateKey, true).slice(2));
    const r = runScript(p2pkhSig(TX.txHash, w.signingKey.privateKey.slice(2)), spk, TX);
    assert.equal(r.ok, false);
    assert.match(r.error!, /EQUALVERIFY/);
  });

  it("OP_RETURN invalide la dépense", () => {
    const r = runScript([], [0x6a, 0x00], TX);
    assert.equal(r.ok, false);
    assert.match(r.error!, /OP_RETURN/);
  });

  it("branchements OP_IF/ELSE/ENDIF", () => {
    // scriptPubKey : OP_IF OP_1 OP_ELSE OP_0 OP_ENDIF  → vrai ; scriptSig : OP_1
    const r = runScript([0x51], [0x61, 0x51, 0x63, 0x00, 0x68], TX);
    assert.equal(r.ok, true, r.error);
    const r2 = runScript([0x00], [0x61, 0x51, 0x63, 0x00, 0x68], TX);
    assert.equal(r2.ok, false);
  });
});
