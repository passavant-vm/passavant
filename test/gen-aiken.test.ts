// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Cardano (Aiken). Ils vérifient la forme du code produit ;
// la compilation (`aiken check`) est optionnelle : PIVOT_AIKEN=1 npm test
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateAiken } from "../src/gen-aiken.ts";
import type { PivotModule } from "../src/ir.ts";
import { escrow } from "./fixture-escrow.ts";

describe("génération Cardano (Aiken)", () => {
  const p = generateAiken(escrow());
  const src = p.files["validators/native_escrow.ak"];

  it("produit un projet Aiken complet, avec le rappel de licence", () => {
    for (const f of ["aiken.toml", "validators/native_escrow.ak", "PORTING_NOTES.md"]) assert.ok(p.files[f], f);
    assert.match(p.files["aiken.toml"], /name = "aiken-lang\/stdlib"/);
    assert.match(p.files["PORTING_NOTES.md"], /Licence du programme d'origine : \*\*MIT\*\*/);
    assert.match(p.files["PORTING_NOTES.md"], /un seul appel par bloc/);
  });

  it("l'état est un datum ; les enregistrements sont des paires ; les clés du blake2b", () => {
    assert.match(src, /pub type State \{\n  escrow: Pairs<ByteArray, Escrow>,\n\}/);
    assert.match(src, /pub fn key_escrow\(payer: ByteArray, seq: Int\) -> ByteArray \{\n  builtin\.blake2b_256\(/);
    assert.match(src, /let st = State \{ \.\.st, escrow: pairs_del\(st\.escrow, escrow_key\) \}/);
  });

  it("un point d'entrée devient une action du redeemer et une fonction de transition", () => {
    assert.match(src, /DoEscrowCreate \{ payee: ByteArray, seq: Int, finish_after: Int \}/);
    assert.match(src, /DoEscrowCreate \{ payee, seq, finish_after \} -> settle_payable\(env, ep_escrow_create\(st, env, fx, payee, seq, finish_after\)\)/);
    assert.match(src, /DoEscrowFinish \{ escrow_key \} -> settle_none\(env, ep_escrow_finish\(/);
    assert.match(src, /let fx = pay\(env, fx, #"", payee, amount\)/);
    assert.match(src, /expect require\(now\(env\) >= pairs_get\(st\.escrow, escrow_key\)\.finish_after, @"TooEarly"\)/);
  });

  it("le validateur exige le jeton d'état, le nouvel état calculé et les paiements", () => {
    assert.match(src, /validator native_escrow\(seed: OutputReference\)/);
    assert.match(src, /require\(out_st == new_st, @"WrongNewState"\)/);
    assert.match(src, /require\(value_ok\(own_input\.output\.value, out\.value, fx\.delta\), @"WrongContractValue"\)/);
    assert.match(src, /require\(pays_ok\(self\.outputs, fx\.pays\), @"MissingPayment"\)/);
    assert.match(src, /list\.has\(self\.extra_signatories, call\.caller\)/);
  });

  it("un élément opaque bloque la fonction (NotPorted) au lieu d'être deviné", () => {
    assert.match(src, /DoEscrowCancel -> fail @"NotPorted"/);
    assert.deepEqual(p.stats, { entrypoints: 3, blocked: 1, blockedNames: ["escrow_cancel"], offchain: [] });
  });

  const extra = (body: PivotModule["entrypoints"][0]["body"], more: Partial<PivotModule["entrypoints"][0]> = {}) => {
    const m = escrow();
    m.state.push({ name: "total", layout: "value", value: { k: "uint", bits: 64 } }, { name: "owner", layout: "value", value: { k: "address" } });
    m.entrypoints.push({ name: "extra", params: [{ name: "x", type: { k: "uint", bits: 64 } }, { name: "who", type: { k: "address" } }], body, ...more });
    return generateAiken(m);
  };
  const total = { k: "stateVal", state: "total" } as const;
  const x = { k: "var", name: "x" } as const;

  it("les bornes des entiers d'origine sont revérifiées (Int est sans limite sur Cardano)", () => {
    const q = extra([{ k: "assign", target: total, op: "-", value: x }]);
    assert.match(q.files["validators/native_escrow.ak"], /let st = State \{ \.\.st, total: chk\(st\.total - x, 0, max_u64\) \}/);
  });

  it("un if qui modifie l'état renvoie le nouvel état ; un retour anticipé devient un if/else", () => {
    const q = extra([
      { k: "if", cond: { k: "bin", op: ">", l: x, r: { k: "lit", type: { k: "uint", bits: 64 }, value: "5" } }, then: [{ k: "assign", target: total, value: x }] },
      { k: "if", cond: { k: "bin", op: "==", l: x, r: { k: "lit", type: { k: "uint", bits: 64 }, value: "0" } }, then: [{ k: "return" }] },
      { k: "assign", target: { k: "stateVal", state: "owner" }, value: { k: "var", name: "who" } },
    ]);
    const s = q.files["validators/native_escrow.ak"];
    assert.match(s, /let st =\n    if x > 5 \{\n      let st = State \{ \.\.st, total: x \}\n      st\n    \} else \{\n      st\n    \}/);
    assert.match(s, /if x == 0 \{\n    \(st, fx\)\n  \} else \{\n    let st = State \{ \.\.st, owner: who \}\n    \(st, fx\)\n  \}/);
  });

  it("modifier un champ d'enregistrement reconstruit l'enregistrement puis l'état", () => {
    const key = { k: "key", fn: "escrow", args: [{ k: "caller" }, x] } as const;
    const r = extra([{ k: "assign", target: { k: "field", of: { k: "record", state: "escrow", key }, name: "amount" }, op: "+", value: x }]);
    const s = r.files["validators/native_escrow.ak"];
    assert.match(s, /let tmp_0 = pairs_get\(st\.escrow, key_escrow\(env\.caller, x\)\)/);
    assert.match(s, /pairs_put\(st\.escrow, key_escrow\(env\.caller, x\), Escrow \{ \.\.tmp_0, amount: chk\(/);
  });

  it("dépôts : ADA joint par l'appelant, jetons versés par un signataire", () => {
    const q = extra([
      { k: "transfer", asset: { kind: "native" }, from: { k: "address", expr: { k: "caller" } }, to: { k: "contract" }, amount: x },
      { k: "transfer", asset: { kind: "fungible", token: { k: "var", name: "who" } }, from: { k: "address", expr: { k: "caller" } }, to: { k: "contract" }, amount: x },
    ]);
    const s = q.files["validators/native_escrow.ak"];
    assert.match(s, /let fx = receive_attached\(fx, x\)/);
    assert.match(s, /let fx = receive\(env, fx, who, env\.caller, x\)/);
    assert.match(s, /DoExtra \{ x, who \} -> settle_exact\(env, ep_extra\(/);
  });

  it("ce que Cardano ne sait pas représenter est bloqué, pas approximé", () => {
    const q = extra([{ k: "transfer", asset: { kind: "native" }, from: { k: "address", expr: { k: "var", name: "who" } }, to: { k: "contract" }, amount: x }]);
    assert.ok(q.stats.blockedNames.includes("extra"));
    assert.match(q.files["PORTING_NOTES.md"], /`extra` bloqué : transfert natif depuis un tiers/);
  });

  it("et bit à bit, hash et index d'octets sont écrits", () => {
    const raw = { k: "var", name: "raw" } as const;
    const q = extra(
      [
        { k: "let", name: "y", init: { k: "bin", op: "&", l: x, r: x } },
        { k: "let", name: "h", init: { k: "call", fn: "hash", args: [x] } },
        { k: "let", name: "b", init: { k: "index", of: raw, index: { k: "lit", type: { k: "uint", bits: 64 }, value: "0" } } },
      ],
      { params: [{ name: "x", type: { k: "uint", bits: 64 } }, { name: "who", type: { k: "address" } }, { name: "raw", type: { k: "bytes" } }] },
    );
    assert.ok(!q.stats.blockedNames.includes("extra"), q.files["PORTING_NOTES.md"]);
    const s = q.files["validators/native_escrow.ak"];
    assert.match(s, /band\(x, x\)/);
    assert.match(s, /hash_words\(\[word32\(x\)\]\)/);
    assert.match(s, /byte_at\(raw, 0\)/);
  });

  it("les lectures (view) ne deviennent pas des transactions", () => {
    const q = extra([{ k: "return", value: total }], { view: true, returns: { k: "uint", bits: 64 } });
    assert.deepEqual(q.stats.offchain, ["extra"]);
    assert.doesNotMatch(q.files["validators/native_escrow.ak"], /DoExtra/);
    assert.match(q.files["PORTING_NOTES.md"], /à lire hors chaîne dans le datum : `extra`/);
  });

  it("séquestre exécuté par le vrai validateur : 15 scénarios (optionnel : PIVOT_AIKEN=1)", { skip: !process.env.PIVOT_AIKEN, timeout: 600_000 }, () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-aiken-"));
    for (const [rel, content] of Object.entries(p.files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), content);
    }
    fs.appendFileSync(path.join(dir, "validators/native_escrow.ak"), fs.readFileSync(new URL("./aiken/native_escrow_flow.ak", import.meta.url), "utf8"));
    const out = execFileSync(process.env.PIVOT_AIKEN_BIN ?? "aiken", ["check"], { cwd: dir, stdio: ["ignore", "pipe", "ignore"] }).toString();
    const sum = JSON.parse(out).summary;
    assert.deepEqual([sum.total, sum.passed, sum.failed], [15, 15, 0]);
  });
});
