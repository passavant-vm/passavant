// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Un Hook généré depuis le pivot, compilé, installé et exécuté sur un vrai nœud Xahau local.
//
// Sur demande : PIVOT_XAHAU_RPC=http://127.0.0.1:5115 (nœud autonome déjà lancé) et
// PIVOT_ZIG=chemin du binaire zig (compilateur C vers WebAssembly). Rien ne sort de la machine.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { decodeAccountID, Wallet, type ECDSA } from "xrpl";
import { generateXrpl } from "../src/gen-xrpl.ts";
import { buildHook, cleanHook, hookParam, setHookTx, xahauClient } from "../src/xahau-hook.ts";
import { escrow } from "./fixture-escrow.ts";

const RPC = process.env.PIVOT_XAHAU_RPC;
const ZIG = process.env.PIVOT_ZIG;

describe("nettoyage d'un binaire de Hook", () => {
  it("retire les sections annexes et les exportations autres que hook et cbak", () => {
    const name = (s: string) => [s.length, ...Buffer.from(s)];
    const section = (id: number, body: number[]) => [id, body.length, ...body];
    const wasm = Uint8Array.from([
      0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
      ...section(1, [1, 0x60, 1, 0x7f, 1, 0x7e]), // type : (i32) -> i64
      ...section(3, [1, 0]),
      ...section(5, [1, 0, 1]),
      ...section(7, [2, ...name("memory"), 2, 0, ...name("hook"), 0, 0]),
      ...section(10, [1, 4, 0, 0x42, 0, 0x0b]), // corps : i64.const 0
      ...section(0, [...name("name"), 1, 2, 3]),
    ]);
    const clean = cleanHook(wasm);
    assert.deepEqual(WebAssembly.Module.exports(new WebAssembly.Module(clean as BufferSource)), [{ name: "hook", kind: "function" }]);
    assert.equal(WebAssembly.Module.customSections(new WebAssembly.Module(clean as BufferSource), "name").length, 0);
    assert.throws(() => cleanHook(Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8])), /WebAssembly/);
  });
});

describe("Hook de séquestre sur un nœud Xahau", { skip: RPC && ZIG ? false : "PIVOT_XAHAU_RPC et PIVOT_ZIG pour l'essayer sur un nœud", timeout: 300_000 }, () => {
  it("installation, création, refus (doublon, trop tôt, inconnu) et paiement émis au bénéficiaire", async () => {
    const node = await xahauClient(RPC!);
    const origin = Wallet.fromSeed("snoPBrXtMeMyMHUVTgbuqAfg1SUTb", { algorithm: "ecdsa-secp256k1" as ECDSA });
    // comptes neufs à chaque passage : l'essai se rejoue sur un registre déjà utilisé
    const run = String(Date.now());
    const [hook, payer, payee] = ["hook", "payer", "payee"].map((n) => Wallet.fromEntropy(createHash("sha256").update(`${n}:${run}`).digest().subarray(0, 16)));
    for (const w of [hook, payer, payee]) assert.equal((await node.send(origin, { TransactionType: "Payment", Destination: w.classicAddress, Amount: "1000000000" })).result, "tesSUCCESS");

    const project = generateXrpl(escrow());
    assert.deepEqual(project.stats.blockedNames, ["escrow_cancel"]);
    const wasm = buildHook(project.files["native_escrow.hook.c"], ZIG);
    assert.equal((await node.send(hook, setHookTx(wasm, createHash("sha256").update("pivot").digest("hex")))).result, "tesSUCCESS");

    const id20 = (a: string) => Buffer.from(decodeAccountID(a)).toString("hex");
    const int = (n: number, bytes: number) => n.toString(16).padStart(bytes * 2, "0");
    const now = Math.floor(Date.now() / 1000);
    const create = (seq: number, amount: string, finishAfter: number) => node.send(payer, { TransactionType: "Payment", Destination: hook.classicAddress, Amount: amount, HookParameters: [hookParam("EP", "00"), hookParam("payee", id20(payee.classicAddress)), hookParam("seq", int(seq, 4)), hookParam("finish_after", int(finishAfter, 8))] });
    // clé du séquestre, comme le programme la calcule : SHA-512Half("escrow" sur 32 octets ‖ payeur ‖ numéro)
    const key = (seq: number) => createHash("sha512").update(Buffer.concat([Buffer.alloc(32, 0).fill("escrow", 0, 6), Buffer.from(id20(payer.classicAddress), "hex"), Buffer.from(int(seq, 4), "hex")])).digest("hex").slice(0, 64);
    const finish = (seq: number) => node.send(payee, { TransactionType: "Invoke", Destination: hook.classicAddress, HookParameters: [hookParam("EP", "01"), hookParam("escrow_key", key(seq))] });

    const start = (await node.account(hook.classicAddress)).balance;
    assert.deepEqual(await create(1, "7000000", now - 10), { result: "tesSUCCESS", code: 0, text: "escrow_create", emitted: 0 });
    assert.deepEqual(await create(2, "5000000", now + 3600), { result: "tesSUCCESS", code: 0, text: "escrow_create", emitted: 0 });
    assert.deepEqual(await create(1, "1", now), { result: "tecHOOK_REJECTED", code: 2, text: "AlreadyExists", emitted: 0 });
    assert.equal((await node.account(hook.classicAddress)).balance, start + 12_000_000n);

    assert.deepEqual(await finish(2), { result: "tecHOOK_REJECTED", code: 1, text: "TooEarly", emitted: 0 });
    const before = (await node.account(payee.classicAddress)).balance;
    assert.deepEqual(await finish(1), { result: "tesSUCCESS", code: 0, text: "escrow_finish", emitted: 1 });
    await node.accept();
    await node.accept();
    // le paiement émis par le Hook est arrivé : 7 XAH, moins les frais de l'appel payés par le bénéficiaire
    const got = (await node.account(payee.classicAddress)).balance - before;
    assert.ok(got > 6_990_000n && got < 7_000_000n, String(got));
    const left = (await node.account(hook.classicAddress)).balance - start;
    assert.ok(left <= 5_000_000n && left > 4_990_000n, String(left));
    assert.deepEqual(await finish(1), { result: "tecHOOK_REJECTED", code: 3, text: "NotFound", emitted: 0 });
  });
});
