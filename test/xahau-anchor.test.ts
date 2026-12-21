// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'ancre du pivot hors chaîne (examples/ancre) traduite en Hook Xahau : listes en paramètre,
// boucles bornées par des gardes, sous-programme déplié, cosignataires.
//
// Sans outil : ce que le générateur écrit. Avec PIVOT_ZIG : le binaire respecte les règles du
// nœud. Avec PIVOT_XAHAU_RPC en plus (nœud autonome déjà lancé) : l'ancre s'exécute sur le nœud.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { decodeAccountID, Wallet, type ECDSA } from "xrpl";
import { ancre } from "../examples/ancre/ancre.ts";
import { generateXrpl } from "../src/gen-xrpl.ts";
import { sha256 } from "../src/hook-hashes.ts";
import { inlineFunctions } from "../src/inline.ts";
import { E, T, walkStmts, type PivotModule } from "../src/ir.ts";
import { buildHook, cosignature, cosignDigest, encodeHookCall, hookParam, inspectHook, registerCosignKeyTx, setHookTx, xahauClient, type HookManifest } from "../src/xahau-hook.ts";

const RPC = process.env.PIVOT_XAHAU_RPC;
const ZIG = process.env.PIVOT_ZIG;

describe("ancre → Hook : ce que le générateur écrit", () => {
  const p = generateXrpl(ancre());
  const c = p.files["ancre.hook.c"];
  const manifest = JSON.parse(p.files["ancre.hook.json"]);

  it("cinq points d'entrée sur six ; la sortie par preuve de Merkle dépasse le plafond d'un Hook", () => {
    // la désignation d'adresse (vérification d'une signature à usage unique) dépasse elle aussi ce plafond : sans elle, pas de sortie de secours non plus
    assert.deepEqual(p.stats.blockedNames, ["bind", "exit"]);
    assert.match(p.entrypoints.find((e) => e.name === "exit")!.todos.join(" "), /plafond d'un Hook/);
    // le corps d'un point d'entrée bloqué n'est pas compilé
    assert.match(c, /ROLLBACK\(E_NotPorted\);[\s\S]{0,400}#if 0/);
  });

  it("listes : éléments bout à bout, longueur vérifiée, indice borné", () => {
    assert.match(c, /uint8_t v_committee\[256\]; uint64_t v_committee_len = 0;/);
    assert.match(c, /% 20\) ROLLBACK\(E_BadParameter\)/);
    assert.match(c, /ROLLBACK\(E_IndexOutOfRange\)/);
    const cp = manifest.entrypoints.find((e: { name: string }) => e.name === "checkpoint");
    assert.deepEqual(cp.params.filter((x: { max?: number }) => x.max).map((x: { name: string; bytes: number; max: number }) => [x.name, x.bytes, x.max]), [["signer_ix", 8, 32], ["pay_to", 20, 12], ["pay_amount", 32, 8]]);
    assert.equal(cp.cosigners, 8);
  });

  it("boucles : testées en fin de tour, la garde en première instruction, bornée par la taille de la liste", () => {
    const loops = [...c.matchAll(/do \{ \/\* au plus (\d+) tour\(s\) \*\/\n\s*_g\((\d+), (\d+)\);/g)].map((m) => [Number(m[1]), Number(m[3])]);
    assert.ok(loops.length >= 5, String(loops.length));
    for (const [bound, guard] of loops) assert.equal(guard, bound);
    // paiements dans une boucle : la réserve d'émission couvre tous les tours
    assert.match(c, /etxn_reserve\(12\)/);
  });

  it("sous-programme déplié, cosignataires lus dans les paramètres S0…", () => {
    assert.match(c, /sous-programme quorum/);
    assert.match(c, /util_verify\(/);
    assert.match(c, /#define _signed\(w\)/);
    assert.equal(manifest.cosign.registerEp, 255);
    assert.match(p.warnings.join("\n"), /Cosignataires/);
  });
});

describe("dépliage des sous-programmes", () => {
  const u64 = T.u(64);
  const m: PivotModule = {
    ...ancre(),
    functions: [
      { name: "twice", params: [{ name: "x", type: u64 }], returns: u64, body: [{ k: "let", name: "y", type: u64, init: E.bin("+", E.v("x"), E.v("x")) }, { k: "return", value: E.v("y") }] },
      { name: "early", params: [{ name: "x", type: u64 }], returns: u64, body: [{ k: "if", cond: E.bin(">", E.v("x"), E.lit(1, u64)), then: [{ k: "return", value: E.v("x") }] }, { k: "return", value: E.lit(0, u64) }] },
    ],
    entrypoints: [
      { name: "a", params: [{ name: "n", type: u64 }], body: [{ k: "let", name: "y", type: u64, init: { k: "icall", fn: "twice", args: [{ k: "icall", fn: "twice", args: [E.v("n")] }] } }, { k: "assign", target: { k: "stateVal", state: "epoch" }, value: E.v("y") }] },
      { name: "b", params: [{ name: "n", type: u64 }], body: [{ k: "assign", target: { k: "stateVal", state: "epoch" }, value: { k: "icall", fn: "early", args: [E.v("n")] } }] },
    ],
  };
  it("valeur rendue, appels emboîtés, variables renommées ; plusieurs return : laissé tel quel", () => {
    const out = inlineFunctions(m);
    const count = (name: string): number => {
      let n = 0;
      walkStmts(out.entrypoints.find((e) => e.name === name)!.body, (s) => JSON.stringify(s).includes('"icall"') && n++);
      return n;
    };
    assert.equal(count("a"), 0);
    assert.equal(count("b"), 1);
    const lets = out.entrypoints[0].body.filter((s) => s.k === "let").map((s) => (s as { name: string }).name);
    assert.equal(new Set(lets).size, lets.length);
    assert.ok(lets.includes("y"));
    const r = generateXrpl(m);
    assert.deepEqual(r.stats.blockedNames, ["b"]);
  });
});

describe("SHA-256 du Hook", () => {
  it("le portage TypeScript (mêmes tables que le C) rend ce que rend node:crypto", () => {
    for (const n of [0, 1, 32, 55, 56, 63, 64, 65, 96, 119, 120, 200]) {
      const b = randomBytes(n);
      assert.equal(Buffer.from(sha256(b)).toString("hex"), createHash("sha256").update(b).digest("hex"), `longueur ${n}`);
    }
  });
});

describe("ancre → Hook : le binaire", { skip: ZIG ? false : "PIVOT_ZIG pour compiler" }, () => {
  it("respecte les règles du nœud vérifiables hors nœud : gardes en tête de boucle, moins de 16 niveaux", () => {
    const wasm = buildHook(generateXrpl(ancre()).files["ancre.hook.c"], ZIG);
    const i = inspectHook(wasm);
    assert.equal(i.unguarded, 0);
    assert.ok(i.loops >= 5 && i.depth < 16, JSON.stringify(i));
    assert.deepEqual(WebAssembly.Module.exports(new WebAssembly.Module(wasm as BufferSource)), [{ name: "hook", kind: "function" }]);
  });
});

describe("ancre → Hook sur un nœud Xahau", { skip: RPC && ZIG ? false : "PIVOT_XAHAU_RPC et PIVOT_ZIG pour l'essayer sur un nœud", timeout: 300_000 }, () => {
  it("comité, dépôt, points de contrôle cosignés et payés, refus, changement de comité", async () => {
    const node = await xahauClient(RPC!);
    const origin = Wallet.fromSeed("snoPBrXtMeMyMHUVTgbuqAfg1SUTb", { algorithm: "ecdsa-secp256k1" as ECDSA });
    const run = String(Date.now());
    const [hook, op, m1, m2, m3, user, payee] = ["hook", "op", "m1", "m2", "m3", "user", "payee"].map((n) => Wallet.fromEntropy(createHash("sha256").update(`${n}:${run}`).digest().subarray(0, 16), { algorithm: "ecdsa-secp256k1" as ECDSA }));
    for (const w of [hook, op, m1, m2, m3, user, payee]) assert.equal((await node.send(origin, { TransactionType: "Payment", Destination: w.classicAddress, Amount: "1000000000" })).result, "tesSUCCESS");

    const p = generateXrpl(ancre());
    const manifest = JSON.parse(p.files["ancre.hook.json"]) as HookManifest & { state: { name: string; index: number }[] };
    assert.equal((await node.send(hook, setHookTx(buildHook(p.files["ancre.hook.c"], ZIG), "00".repeat(32)))).result, "tesSUCCESS");

    const id20 = (a: string) => Buffer.from(decodeAccountID(a)).toString("hex");
    const call = async (w: Wallet, name: string, args: Record<string, unknown>, o: { value?: bigint; cosigners?: Wallet[]; forge?: boolean } = {}) => {
      const c = await encodeHookCall(manifest, name, args);
      const sequence = (await node.account(w.classicAddress)).sequence;
      // « forgée » : signée pour une autre transaction du même appelant (numéro suivant)
      const digest = cosignDigest({ hook: id20(hook.classicAddress), caller: id20(w.classicAddress), sequence: o.forge ? sequence + 1 : sequence, ep: c.ep, value: o.value, params: c.raw });
      const sigs = await Promise.all((o.cosigners ?? []).map(async (s, j) => hookParam(`S${j}`, await cosignature(digest, s))));
      const r = await node.send(w, { TransactionType: o.value ? "Payment" : "Invoke", Destination: hook.classicAddress, ...(o.value ? { Amount: String(o.value) } : {}), HookParameters: [...c.parameters, ...sigs] });
      return r.result === "tesSUCCESS" ? `ok ${r.code}` : r.text;
    };
    const value = async (state: string): Promise<bigint> => {
      const index = manifest.state.find((s) => s.name === state)!.index;
      const r = await node.rpc("ledger_entry", { hook_state: { account: hook.classicAddress, key: `FF${index.toString(16).padStart(2, "0")}${"00".repeat(30)}`.toUpperCase(), namespace_id: "00".repeat(32) } });
      return BigInt(`0x${r.node.HookStateData}`);
    };

    // chaque membre enregistre sa clé de cosignature (dépôt exigé)
    assert.equal((await node.send(m1, registerCosignKeyTx(hook.classicAddress, { deposit: 10 }))).text, "BadKeyRegistration");
    for (const w of [m1, m2, m3]) assert.equal((await node.send(w, registerCosignKeyTx(hook.classicAddress))).text, "cosign_key");

    const committee = [m1, m2, m3].map((w) => w.classicAddress);
    assert.equal(await call(op, "init", { committee, needed: 2 }), "ok 0");
    assert.equal(await call(op, "init", { committee, needed: 2 }), "AlreadyReady");
    assert.equal(await call(user, "deposit", { account: "ab".repeat(32) }, { value: 5_000_000n }), "ok 1");

    const cp = (epoch: number, ix: number[], pays: [string, number][]) => ({ next_epoch: epoch, new_root: "11".repeat(32), new_exit_root: "22".repeat(32), deposits_seen: 1, signer_ix: ix, pay_to: pays.map((x) => x[0]), pay_amount: pays.map((x) => x[1]) });
    const out: [string, number][] = [[payee.classicAddress, 3_000_000]];
    const before = (await node.account(payee.classicAddress)).balance;
    assert.equal(await call(op, "checkpoint", cp(1, [0, 2], out)), "MissingSignature");
    assert.equal(await call(op, "checkpoint", cp(1, [0], out), { cosigners: [m1] }), "NotEnoughSignatures");
    assert.equal(await call(op, "checkpoint", cp(1, [0, 2], out), { cosigners: [m1, m3], forge: true }), "BadCosignature");
    assert.equal(await call(op, "checkpoint", cp(1, [0, 2], out), { cosigners: [m1, user] }), "BadCosignature"); // clé jamais enregistrée
    assert.equal(await call(op, "checkpoint", cp(1, [2, 0], out), { cosigners: [m1, m3] }), "SignersNotSorted");
    assert.equal(await call(op, "checkpoint", cp(1, [0, 2], out), { cosigners: [m1, m3] }), "ok 0");
    await node.accept();
    await node.accept();
    assert.equal((await node.account(payee.classicAddress)).balance - before, 3_000_000n);
    assert.equal(await value("epoch"), 1n);
    assert.equal(await call(op, "checkpoint", cp(1, [0, 2], []), { cosigners: [m1, m3] }), "BadEpoch");
    // un membre qui envoie lui-même l'appel compte comme signataire
    assert.equal(await call(m2, "checkpoint", cp(2, [1, 2], []), { cosigners: [m3] }), "ok 0");

    assert.equal(await call(op, "rotate", { rotation: 1, committee: [m1.classicAddress, user.classicAddress], needed: 1, signer_ix: [0, 1] }, { cosigners: [m2, m1] }), "ok 0");
    assert.equal(await call(user, "checkpoint", cp(3, [1], [])), "ok 0");
    assert.equal(await call(m3, "checkpoint", cp(4, [1], [])), "MissingSignature");
    assert.deepEqual([await value("epoch"), await value("members"), await value("threshold"), await value("rotations")], [3n, 2n, 1n, 1n]);

    assert.equal(await call(user, "refund", { seq: 1 }), "TooEarly");
    assert.equal(await call(user, "exit", { account: "ab".repeat(32), amount: 5, index: 0, proof: ["33".repeat(32)] }), "NotPorted");
  });
});
