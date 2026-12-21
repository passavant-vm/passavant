// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur Cardano (Aiken) : sous-programmes, boucles, cosignataires, textes.
// Sans outil : forme du code produit et refus explicites. Avec `PIVOT_AIKEN=1` (et PIVOT_AIKEN_BIN) :
// le code produit est EXÉCUTÉ par `aiken check` et comparé, appel par appel, à la machine de
// référence (voir test/aiken-diff.ts) — sur un module écrit à la main, puis sur des contrats lus
// par les lecteurs voisins (Aiken → pivot → Aiken, Rust natif Solana → pivot → Aiken).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { generateAiken } from "../src/gen-aiken.ts";
import type { PivotModule } from "../src/ir.ts";
import { validate } from "../src/validate.ts";
import { aikenCheck, aikenDifferential, type DiffScenario } from "./aiken-diff.ts";
import { atelier, atelierScenario, refused } from "./fixture-atelier.ts";

const root = path.resolve(import.meta.dirname, "../..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-aiken-diff-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const withAiken = { skip: !process.env.PIVOT_AIKEN && "PIVOT_AIKEN non défini : code produit non exécuté", timeout: 1_800_000 };

/** Joue le scénario sur la référence, écrit les tests Aiken, les exécute : tous doivent passer. */
function proven(m: PivotModule, sc: DiffScenario, dir: string): { accepted: number; refused: number; controls: number } {
  const d = aikenDifferential(m, sc);
  const r = aikenCheck(path.join(tmp, dir), d.files);
  assert.deepEqual([r.total, r.passed, r.failed], [d.tests, d.tests, 0], `aiken check : ${r.detail}`);
  return { accepted: d.accepted, refused: d.refused, controls: d.controls };
}

describe("génération Aiken : sous-programmes, boucles, cosignataires", () => {
  const m = atelier();
  const p = generateAiken(m);
  const src = p.files["validators/atelier.ak"];

  it("le module d'essai est un pivot valide, traduit en entier", () => {
    assert.deepEqual(validate(m), []);
    assert.deepEqual(p.stats, { entrypoints: 7, blocked: 0, blockedNames: [], offchain: [] });
  });

  it("un sous-programme devient une fonction qui reçoit et rend l'état et les effets", () => {
    assert.match(src, /fn sub_fee\(st: State, env: Env, fx: Fx, amount: Int\) -> \(State, Fx, Int\) \{\n  if amount < 100 \{\n    \(st, fx, 0\)\n  \} else \{\n    \(st, fx, amount \/ 10\)\n  \}\n\}/);
    assert.match(src, /fn sub_credit\(st: State, env: Env, fx: Fx, who: ByteArray, amount: Int\) -> \(State, Fx\) \{/);
    // appelé comme instruction ; appelé pour sa valeur : sorti de l'expression, juste avant l'instruction
    assert.match(src, /let \(st, fx\) = sub_credit\(st, env, fx, who, amount\)\n  let \(st, fx, tmp_0\) = sub_next_id\(st, env, fx\)\n  let id = tmp_0/);
    assert.match(src, /let \(st, fx, tmp_0\) = sub_fee\(st, env, fx, amount\)\n  let st = State \{ \.\.st, balances: pairs_put\(st\.balances, who, chk\(pairs_get_or\(st\.balances, who, 0\) \+ chk\(amount - tmp_0, 0, max_u64\), 0, max_u64\)\) \}/);
  });

  it("une boucle devient une fonction récursive, avec le plafond de tours de la référence", () => {
    assert.match(src, /const max_loop_turns: Int = 100000/);
    assert.match(src, /let \(acc, i, tmp_0\) = loop_sum_to_0\(st, env, fx, n, i, acc, max_loop_turns\)\n  expect tmp_0/);
    assert.match(src, /fn loop_sum_to_0\(st: State, env: Env, fx: Fx, n: Int, i: Int, acc: Int, fuel: Int\) \{\n  if i < n \{\n    expect require\(fuel > 0, @"OutOfGas"\)\n    let i = chk\(i \+ 1, 0, max_u64\)\n    let acc = chk\(acc \+ i, 0, max_u64\)\n    loop_sum_to_0\(st, env, fx, n, i, acc, fuel - 1\)\n  \} else \{\n    \(acc, i, True\)\n  \}\n\}/);
    // une boucle qui appelle un sous-programme et paie rend aussi l'état et les effets
    assert.match(src, /let \(st, fx, i, tmp_\d\) = loop_payout_\d\(st, env, fx, to, amounts, i, max_loop_turns\)/);
  });

  it("`signed` : l'appelant ou un signataire de la transaction (extra_signatories)", () => {
    assert.match(src, /fn cosigned\(env: Env, who: ByteArray\) -> Bool \{\n  who == env\.caller \|\| list\.has\(env\.tx\.extra_signatories, who\)\n\}/);
    assert.match(src, /if cosigned\(env, who\) \{/);
  });

  it("textes : concat (plafond de longueur) et écriture décimale", () => {
    assert.match(src, /let st = State \{ \.\.st, note: text_concat\(\[#"6465706f742023", text_of_int\(id\)\]\) \}/);
  });

  it("ce qui changerait l'ordre ou le nombre des appels est refusé, pas approximé", () => {
    const q = generateAiken(atelier(refused.map((r) => ({ name: r.name, params: [{ name: "x", type: { k: "uint", bits: 64 } }], body: r.body }))));
    assert.deepEqual(q.stats.blockedNames, refused.map((r) => r.name));
    for (const r of refused) assert.match(q.files["PORTING_NOTES.md"], new RegExp(`\`${r.name}\` bloqué : .*${r.why.source}`));
    // un `return` dans une boucle, un appel vers un autre contrat : bloqués avec leur raison
    const more = generateAiken(
      atelier([
        { name: "early", params: [], body: [{ k: "while", cond: { k: "lit", type: { k: "bool" }, value: "true" }, body: [{ k: "return" }] }] },
        { name: "far", params: [{ name: "x", type: { k: "address" } }], body: [{ k: "assign", target: { k: "stateVal", state: "total" }, value: { k: "xcall", target: { k: "var", name: "x" }, iface: "IFeed", fn: "latest", args: [], returns: { k: "uint", bits: 64 } } }] },
      ]),
    );
    assert.deepEqual(more.stats.blockedNames, ["early", "far"]);
    assert.match(more.files["PORTING_NOTES.md"], /`early` bloqué : `return` dans une boucle/);
    assert.match(more.files["PORTING_NOTES.md"], /`far` bloqué : appel à un autre contrat \(xcall IFeed\.latest\)/);
  });

  it("adresse littérale : 28 octets écrits tels quels, toute autre longueur refusée", () => {
    const withLit = (value: string) => generateAiken(atelier([{ name: "pin", params: [], body: [{ k: "assign", target: { k: "stateVal", state: "owner" }, value: { k: "lit", type: { k: "address" }, value } }] }]));
    assert.match(withLit(`0x${"ab".repeat(28)}`).files["validators/atelier.ak"], new RegExp(`let st = State \\{ \\.\\.st, owner: #"${"ab".repeat(28)}" \\}`));
    assert.deepEqual(withLit(`0x${"ab".repeat(20)}`).stats.blockedNames, ["pin"]);
  });

  it("module d'essai exécuté et comparé à la référence : 18 appels", withAiken, () => {
    assert.deepEqual(proven(m, atelierScenario, "atelier"), { accepted: 11, refused: 7, controls: 10 });
  });
});

// ───────────────────────────── contrats lus par les lecteurs voisins

function pivotOf(reader: string, args: string[], out: string): PivotModule {
  const dst = path.join(tmp, out);
  execFileSync(process.execPath, ["src/cli.ts", "pivot", ...args, "-o", dst], { cwd: path.join(root, reader), stdio: "pipe" });
  return JSON.parse(fs.readFileSync(dst, "utf8")) as PivotModule;
}
const has = (reader: string, ...p: string[]) => fs.existsSync(path.join(root, reader, "src/cli.ts")) && fs.existsSync(path.join(root, reader, ...p));
const AIKEN = "10-cardano-aiken-reader";
const NATIVE = "09-solana-native-reader";

describe("aller-retour Aiken → pivot → Aiken, exécuté", { skip: !has(AIKEN, "examples/coffre") && "lecteur Aiken absent" }, () => {
  const read = (n: string) => pivotOf(AIKEN, [`examples/${n}/validators/${n}.ak`], `${n}.pivot.json`);

  it("les quatre exemples sont traduits en entier (14 points d'entrée)", () => {
    const stats = ["coffre", "hello_world", "tirelire", "vente"].map((n) => generateAiken(read(n)).stats);
    assert.deepEqual(stats.map((s) => [s.entrypoints, s.blocked]), [[5, 0], [2, 0], [3, 0], [4, 0]]);
  });

  it("coffre : « la transaction est signée par X » redevient un test sur extra_signatories", withAiken, () => {
    const m = read("coffre");
    assert.match(generateAiken(m).files["validators/coffre.ak"], /expect require\(cosigned\(env, pairs_get_or\(st\.datum_owner, id, #""\)\) && \{ !pairs_get_or\(st\.datum_frozen, id, False\) \}, @"ValidatorRejected"\)/);
    const lock = (id: number, frozen = false) => ({ call: "lock", from: "alice", value: 1000 * id, args: { id, owner: "@alice", heir: "@bob", unlock_at: 5_000_000, code: 42, frozen }, expect: "ok" }) as const;
    const r = proven(
      m,
      {
        accounts: { alice: 1_000_000, bob: 0, carol: 0 },
        steps: [
          lock(1),
          { ...lock(1), expect: "AlreadyLocked" },
          lock(2),
          lock(3, true),
          lock(4),
          lock(5),
          // retrait : le propriétaire doit avoir signé ; il peut n'être que cosignataire
          { call: "spend_withdraw", from: "bob", args: { id: 1 }, expect: "ValidatorRejected" },
          { call: "spend_withdraw", from: "carol", signers: ["alice"], args: { id: 1 }, expect: "ok" },
          { call: "spend_withdraw", from: "alice", args: { id: 1 }, expect: "NoSuchOutput" },
          { call: "spend_withdraw", from: "alice", args: { id: 3 }, expect: "ValidatorRejected" },
          // héritage : l'héritier signe, après l'échéance (en millisecondes dans le datum)
          { call: "spend_inherit", from: "bob", at: 4999, args: { id: 2 }, expect: "ValidatorRejected" },
          { call: "spend_inherit", from: "alice", at: 6000, args: { id: 2 }, expect: "ValidatorRejected" },
          { call: "spend_inherit", from: "bob", at: 6000, args: { id: 2 }, expect: "ok" },
          // secours : les deux signatures et le code ; ou une seule, un code doublé et un jour de plus
          { call: "spend_rescue", from: "alice", args: { id: 4, code: 42, bonus: 0 }, expect: "ExpectFailed" },
          { call: "spend_rescue", from: "alice", signers: ["bob"], args: { id: 4, code: 41, bonus: 0 }, expect: "ValidatorRejected" },
          { call: "spend_rescue", from: "alice", signers: ["bob"], args: { id: 4, code: 42, bonus: 0 }, expect: "ok" },
          { call: "spend_rescue", from: "bob", at: 100_000, args: { id: 5, code: 80, bonus: 4 }, expect: "ok" },
          { call: "spend_sweep", from: "alice", args: { id: 3 }, expect: "ValidatorRejected" },
        ],
      },
      "coffre",
    );
    assert.deepEqual([r.accepted, r.refused], [9, 9]);
  });

  it("vente et tirelire : boucles sur les sorties de la transaction, paiements à chaque tour", withAiken, () => {
    const vente = read("vente");
    const next = { next_id: 0, next_amount: 0, next_seller: "@0", next_price: 0, next_royalty_to: "@0", next_royalty: 0 };
    const r = proven(
      vente,
      {
        accounts: { alice: 1_000_000, bob: 1_000_000, carol: 0 },
        steps: [
          { call: "lock", from: "alice", value: 100, args: { id: 1, seller: "@alice", price: 500, royalty_to: "@carol", royalty: 50 }, expect: "ok" },
          // achat : le vendeur reçoit au moins le prix, l'ayant droit au moins sa part (deux boucles de contrôle, une de paiement)
          { call: "spend_buy", from: "bob", value: 500, args: { id: 1, pay_to: ["@alice", "@carol"], pay_amount: [500, 40], ...next }, expect: "ValidatorRejected" },
          { call: "spend_buy", from: "bob", value: 500, args: { id: 1, pay_to: ["@alice", "@carol"], pay_amount: [500, 500], ...next }, expect: "OutputsExceedInputs" },
          { call: "spend_buy", from: "bob", value: 500, args: { id: 1, pay_to: ["@alice", "@carol", "@carol"], pay_amount: [500, 20, 30], ...next }, expect: "ok" },
          { call: "spend_buy", from: "bob", value: 500, args: { id: 1, pay_to: ["@alice"], pay_amount: [500], ...next }, expect: "NoSuchOutput" },
          { call: "lock", from: "alice", value: 100, args: { id: 2, seller: "@alice", price: 500, royalty_to: "@carol", royalty: 50 }, expect: "ok" },
          // changement de prix : signé par le vendeur, au plus trois sorties, la suite du contrat recréée
          { call: "spend_reprice", from: "bob", args: { id: 2, tip: 5, pay_to: [], pay_amount: [], ...next, next_id: 3, next_amount: 100, next_seller: "@alice", next_price: 700 }, expect: "ValidatorRejected" },
          { call: "spend_reprice", from: "alice", args: { id: 2, tip: 5, pay_to: ["@alice"], pay_amount: [4], ...next, next_id: 3, next_amount: 96, next_seller: "@alice", next_price: 700 }, expect: "ValidatorRejected" },
          { call: "spend_reprice", from: "alice", args: { id: 2, tip: 5, pay_to: ["@alice"], pay_amount: [5], ...next, next_id: 3, next_amount: 95, next_seller: "@alice", next_price: 700 }, expect: "ok" },
          { call: "spend_cancel", from: "bob", args: { id: 3 }, expect: "ValidatorRejected" },
          { call: "spend_cancel", from: "bob", signers: ["alice"], args: { id: 3 }, expect: "ok" },
        ],
      },
      "vente",
    );
    assert.deepEqual([r.accepted, r.refused], [5, 6]);
    const tirelire = read("tirelire");
    const t = proven(
      tirelire,
      {
        accounts: { alice: 1_000_000, bob: 1_000_000 },
        steps: [
          { call: "lock", from: "alice", value: 100, args: { id: 1, owner: "@alice", deposits: 0, goal: 2, step: 10 }, expect: "ok" },
          { call: "spend_break", from: "alice", args: { id: 1 }, expect: "ValidatorRejected" },
          { call: "spend_deposit", from: "bob", value: 9, args: { id: 1, pay_to: [], pay_amount: [], next_id: 2, next_amount: 109, next_owner: "@alice", next_deposits: 1, next_goal: 2, next_step: 10 }, expect: "ValidatorRejected" },
          { call: "spend_deposit", from: "bob", value: 10, args: { id: 1, pay_to: [], pay_amount: [], next_id: 2, next_amount: 110, next_owner: "@alice", next_deposits: 1, next_goal: 2, next_step: 10 }, expect: "ok" },
          { call: "spend_deposit", from: "alice", value: 15, args: { id: 2, pay_to: ["@bob"], pay_amount: [5], next_id: 3, next_amount: 120, next_owner: "@alice", next_deposits: 2, next_goal: 2, next_step: 10 }, expect: "ok" },
          { call: "spend_break", from: "bob", args: { id: 3 }, expect: "ValidatorRejected" },
          { call: "spend_break", from: "alice", args: { id: 3 }, expect: "ok" },
        ],
      },
      "tirelire",
    );
    assert.deepEqual([t.accepted, t.refused], [4, 3]);
  });
});

describe("Rust natif Solana → pivot → Aiken, exécuté", { skip: !has(NATIVE, "examples/tally") && "lecteur Solana natif absent" }, () => {
  it("tally : `is_signer` d'un compte → signataire de la transaction Cardano", withAiken, () => {
    const m = pivotOf(NATIVE, ["examples/tally", "--name", "tally"], "tally.pivot.json");
    assert.equal(generateAiken(m).stats.blocked, 0);
    const r = proven(
      m,
      {
        accounts: { alice: 10_000_000, bob: 10_000_000, tally: 10_000_000 },
        steps: [
          // le compte de données : 53 octets, loyer payé
          { call: "create_account", from: "tally", value: 2_000_000, args: { space: 53 }, expect: "ok" },
          { call: "open", from: "alice", args: { tally: "@tally", owner: "@alice" }, expect: "ok" },
          { call: "open", from: "alice", args: { tally: "@tally", owner: "@alice" }, expect: "AlreadyOpen" },
          { call: "add", from: "bob", args: { tally: "@tally", owner: "@alice", amount: 7 }, expect: "MissingRequiredSignature" },
          { call: "add", from: "bob", args: { tally: "@tally", owner: "@bob", amount: 7 }, expect: "IllegalOwner" },
          { call: "add", from: "bob", signers: ["alice"], args: { tally: "@tally", owner: "@alice", amount: 7 }, expect: "ok" },
          { call: "add", from: "alice", args: { tally: "@tally", owner: "@alice", amount: 5 }, expect: "ok" },
          { call: "add", from: "alice", args: { tally: "@tally", owner: "@alice", amount: 990 }, expect: "CapExceeded" },
          { call: "reset", from: "bob", args: { tally: "@tally", owner: "@alice", confirm: true }, expect: "MissingRequiredSignature" },
          { call: "reset", from: "alice", args: { tally: "@tally", owner: "@alice", confirm: false }, expect: "ok" },
          { call: "reset", from: "alice", args: { tally: "@tally", owner: "@alice", confirm: true }, expect: "ok" },
        ],
      },
      "tally",
    );
    assert.deepEqual([r.accepted, r.refused], [6, 5]);
  });

  it("SPL Token : `validate_owner` (sous-programme, boucle sur les signataires d'un multisig, signatures)", { ...withAiken, skip: withAiken.skip || (!has(NATIVE, "examples/spl-token") && "exemple spl-token absent") }, () => {
    const files = ["program/src/processor.rs", "program/src/lib.rs", "interface/src/state.rs", "interface/src/instruction.rs", "interface/src/error.rs", "interface/src/native_mint.rs"].map((f) => `examples/spl-token/${f}`);
    const m = pivotOf(NATIVE, [...files, "--name", "spl_token", "--license", "Apache-2.0"], "spl.pivot.json");
    const src = generateAiken(m).files["validators/spl_token.ak"];
    assert.match(src, /fn sub_validate_owner\(st: State, env: Env, fx: Fx, expected_owner: ByteArray, owner_account: ByteArray, signers: List<ByteArray>\) -> \(State, Fx\) \{/);
    assert.match(src, /fn loop_validate_owner_0\(/);
    const rent = (space: number) => (128 + space) * 6960;
    const authority = (who: string, signers: string[], cosigners: string[], expect: string, from = "payer") =>
      ({ call: "set_authority", from, signers: cosigners, args: { account: "@mint", authority: who, remaining_accounts: signers, authority_type: "FreezeAccount", new_authority_set: true, new_authority: "@carol" }, expect }) as const;
    const r = proven(
      m,
      {
        accounts: { payer: 100_000_000, mint: 10_000_000, multi: 10_000_000, alice: 0, bob: 0, carol: 0, dave: 0 },
        steps: [
          { call: "create_account", from: "mint", value: rent(82), args: { space: 82 }, expect: "ok" },
          { call: "create_account", from: "multi", value: rent(355), args: { space: 355 }, expect: "ok" },
          // multisig 2 sur 3 : la boucle range les signataires
          { call: "initialize_multisig2", from: "payer", args: { multisig: "@multi", remaining_accounts: ["@alice", "@bob", "@carol"], m: 2 }, expect: "ok" },
          { call: "initialize_multisig2", from: "payer", args: { multisig: "@multi", remaining_accounts: ["@alice", "@bob", "@carol"], m: 2 }, expect: "AlreadyInUse" },
          // le multisig est l'autorité de gel du mint ; dave son autorité d'émission
          { call: "initialize_mint2", from: "payer", args: { mint: "@mint", decimals: 6, mint_authority: "@dave", freeze_authority_set: true, freeze_authority: "@multi" }, expect: "ok" },
          // autorité simple : elle doit avoir signé (appelante ou cosignataire)
          { call: "set_authority", from: "payer", args: { account: "@mint", authority: "@dave", remaining_accounts: [], authority_type: "MintTokens", new_authority_set: true, new_authority: "@alice" }, expect: "MissingRequiredSignature" },
          { call: "set_authority", from: "payer", signers: ["dave"], args: { account: "@mint", authority: "@dave", remaining_accounts: [], authority_type: "MintTokens", new_authority_set: true, new_authority: "@alice" }, expect: "ok" },
          // multisig : il faut deux signataires connus, qui ont réellement signé
          authority("@multi", ["@alice"], ["alice"], "MissingRequiredSignature"),
          authority("@multi", ["@alice", "@bob"], ["alice"], "MissingRequiredSignature"),
          authority("@multi", ["@alice", "@dave"], ["alice", "dave"], "MissingRequiredSignature"),
          authority("@bob", ["@alice", "@bob"], ["alice", "bob"], "OwnerMismatch"),
          authority("@multi", ["@carol", "@alice"], ["alice", "carol"], "ok"),
        ],
      },
      "spl_token",
    );
    assert.deepEqual([r.accepted, r.refused], [6, 6]);
  });
});
