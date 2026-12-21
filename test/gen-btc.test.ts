// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Bitcoin Script (enveloppe P2PKH) : la forme produite, le blocage explicite des
// points d'entrée, et le juge hors ligne (dépense signée validée par la mini-VM run-btc).
//   node --test test/gen-btc.test.ts   — toujours, 100 % hors ligne
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SigningKey, sha256 } from "ethers";
import { generateBtc, p2pkhScriptPubKey, demoPrivateKey } from "../src/gen-btc.ts";
import { runScript } from "../src/run-btc.ts";
import { validate } from "../src/validate.ts";
import type { PivotModule } from "../src/ir.ts";

const compteur = (): PivotModule => ({
  pivot: "0.1" as const,
  name: "compteur",
  source: { chain: "evm", framework: "solidity" },
  types: [],
  state: [{ name: "count", layout: "value", value: { k: "uint", bits: 64 } }],
  keyFns: [],
  events: [],
  errors: [{ name: "TooMuch" }],
  consts: [],
  entrypoints: [
    {
      name: "increment",
      params: [{ name: "n", type: { k: "uint", bits: 64 } }],
      returns: { k: "uint", bits: 64 },
      body: [
        { k: "require", cond: { k: "bin", op: "<", l: { k: "var", name: "n" }, r: { k: "lit", type: { k: "uint", bits: 64 }, value: "101" } }, error: "TooMuch" },
        { k: "assign", target: { k: "stateVal", state: "count" }, value: { k: "var", name: "n" } },
        { k: "return", value: { k: "stateVal", state: "count" } },
      ],
    },
  ],
  notes: [],
  warnings: [],
});

/** Assemble une dépense P2PKH signée (scriptSig) pour le module, avec la clé de démonstration. */
function signedSpend(moduleName: string, wrongKey = false): { scriptSig: number[]; scriptPubKey: number[]; txHash: string } {
  const { hex } = p2pkhScriptPubKey(moduleName);
  const scriptPubKey = [...Buffer.from(hex, "hex")];
  const key = new SigningKey(demoPrivateKey(wrongKey ? moduleName + "x" : moduleName));
  const txHash = sha256("0x" + Buffer.from("pivot-btc-juge:" + moduleName, "utf8").toString("hex")).slice(2);
  const sig = key.sign(sha256("0x" + txHash));
  const der = Buffer.from(sig.r.slice(2) + sig.s.slice(2), "hex");
  const pub = Buffer.from(key.compressedPublicKey.slice(2), "hex");
  const scriptSig = [der.length + 1, ...der, sig.v - 27, pub.length, ...pub];
  return { scriptSig, scriptPubKey, txHash };
}

describe("génération Bitcoin Script (P2PKH)", () => {
  it("scriptPubKey P2PKH bien formée, points d'entrée bloqués avec leur raison", () => {
    const m = compteur();
    assert.deepEqual(validate(m), []);
    const p = generateBtc(m);
    assert.match(p.scriptPubKeyHex, /^76a914[0-9a-f]{40}88ac$/);
    assert.equal(p.files["compteur.scriptpubkey.hex"]!.trim(), p.scriptPubKeyHex);
    assert.deepEqual(p.stats.blockedNames, ["increment"]);
    assert.match(p.stats.reasons["increment"]![0]!, /pas de machine virtuelle générale/);
  });

  it("juge hors ligne : la dépense signée est validée par la mini-VM, une mauvaise clé est rejetée", () => {
    const good = signedSpend("compteur");
    const ok = runScript(good.scriptSig, good.scriptPubKey, { txHash: good.txHash, inputIndex: 0, amount: 1000n });
    assert.equal(ok.ok, true, ok.error);
    const bad = signedSpend("compteur", true);
    const ko = runScript(bad.scriptSig, bad.scriptPubKey, { txHash: bad.txHash, inputIndex: 0, amount: 1000n });
    assert.equal(ko.ok, false);
  });
});
