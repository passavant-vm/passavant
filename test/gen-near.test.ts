// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur NEAR (near-sdk). La compilation Rust est optionnelle :
//   PIVOT_NEAR=1 [PIVOT_NEAR_TARGET=/dossier/target] [PIVOT_NEAR_LOCK=/chemin/Cargo.lock] node --test test/gen-near.test.ts
// Avec PIVOT_NEAR=1, le projet généré est compilé (dossier `target` hors du dépôt) et le scénario
// est rejoué sur le contrat GÉNÉRÉ, dans l'environnement de test de near-sdk ; sa trace doit être
// celle de la machine de référence.
import assert from "node:assert/strict";
import fs from "node:fs";
import { describe, it } from "node:test";
import { generateNear } from "../src/gen-near.ts";
import type { PivotModule } from "../src/ir.ts";
import { nearCargo, nearError, nearHarness, nearMethods, runOnGeneratedNear, writeNearProject } from "../src/near-replay.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { calc, corpusCase, escrowScenario, notebook, vault } from "./corpus.ts";
import { atelier, atelierScenario, refused } from "./fixture-atelier.ts";
import { ordered, readWith, SPL_SCENARIOS, splScenario, splToken, tally, tallying, TALLYING_RESULTS } from "./fixture-calls.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256, signed256Scenario } from "./fixture-int256.ts";

const cargo = process.env.PIVOT_NEAR === "1";
const T = { timeout: 1_800_000 };

describe("génération NEAR (near-sdk)", () => {
  const p = generateNear(escrow());
  const src = p.files["src/lib.rs"];

  it("produit une caisse near-sdk complète", () => {
    for (const f of ["Cargo.toml", "rust-toolchain.toml", "src/lib.rs", ".gitignore", "PORTING_NOTES.md"]) assert.ok(p.files[f], f);
    assert.match(p.files["Cargo.toml"], /near-sdk = "=5\.28\.0"/);
    assert.match(p.files["Cargo.toml"], /overflow-checks = true/);
    assert.match(p.files["rust-toolchain.toml"], /channel = "1\.94\.0"/);
    assert.equal(p.contractName, "NativeEscrow");
    assert.match(src, /#\[near\(contract_state\)\]\npub struct NativeEscrow \{/);
    assert.match(src, /#\[near\]\nimpl NativeEscrow \{/);
  });

  it("records → LookupMap<CryptoHash, T> ; clés → SHA-256 des parties (borsh)", () => {
    assert.match(src, /escrow: LookupMap<CryptoHash, Escrow>,/);
    assert.match(src, /pub fn derive_escrow_key\(&self, payer: AccountId, seq: u32\) -> Base58CryptoHash/);
    assert.match(src, /env::sha256_array\(&borsh::to_vec\(&\("escrow", payer, seq\)\)\.unwrap\(\)\)/);
    assert.match(src, /require!\(!self\.escrow\.contains_key\(&escrow_key\), "AlreadyExists"\);/);
    assert.match(src, /self\.escrow\.remove\(&escrow_key\);/);
  });

  it("monnaie native : #[payable] à l'entrée, Promise à la sortie, heure en secondes", () => {
    assert.match(src, /#\[payable\]\n\s+pub fn escrow_create\(&mut self, payee: AccountId, seq: u32, finish_after: u64\)/);
    assert.doesNotMatch(src, /#\[payable\]\n\s+pub fn escrow_finish/);
    assert.match(src, /require!\(U256::from\(env::account_balance\(\)\.as_yoctonear\(\)\) >= amount_, "InsufficientBalance"\);/);
    assert.match(src, /Promise::new\(payee\.clone\(\)\)\.transfer\(NearToken::from_yoctonear\(amount_\.low_u128\(\)\)\)\.detach\(\);/);
    assert.match(src, /env::block_timestamp\(\) \/ 1_000_000_000/);
    assert.match(src, /U256::from\(env::attached_deposit\(\)\.as_yoctonear\(\)\)/);
  });

  it("événements NEP-297, erreurs = arrêt avec un message stable", () => {
    assert.match(src, /#\[near\(event_json\(standard = "native_escrow"\)\)\]\npub enum Event \{/);
    assert.match(src, /Event::EscrowFinished \{ payee: payee\.clone\(\), amount: amount \}\.emit\(\);/);
    assert.match(src, /require!\(self\.escrow\.contains_key\(&escrow_key\), "NotFound"\);/);
    assert.match(src, /"TooEarly"\);/);
  });

  it("un élément opaque bloque la fonction (NotPorted) au lieu d'être deviné", () => {
    assert.match(src, /pub fn escrow_cancel\(&mut self\) \{\n\s+env::panic_str\("NotPorted"\);/);
    assert.equal(p.stats.entrypoints, 3);
    assert.equal(p.stats.blocked, 1);
    assert.deepEqual(p.stats.blockedNames, ["escrow_cancel"]);
    assert.deepEqual(p.stats.translatedNames, ["escrow_create", "escrow_finish"]);
    assert.match(p.stats.reasons.escrow_cancel.join(" "), /EscrowCancel/);
  });

  it("d'autres modules du corpus : calculs et textes entièrement traduits", () => {
    for (const [m, n] of [[calc(), 7], [notebook(), 6]] as [PivotModule, number][]) {
      assert.deepEqual(validate(m), []);
      const g = generateNear(m);
      assert.deepEqual([g.stats.entrypoints, g.stats.blocked], [n, 0], m.name);
      assert.match(g.files["src/lib.rs"], /#\[near\(contract_state\)\]/);
      assert.ok(nearMethods(g.files["src/lib.rs"]).length >= n);
    }
    const reg = generateNear(corpusCase("formes").build().m);
    assert.deepEqual([reg.stats.entrypoints, reg.stats.blockedNames], [9, ["legacy"]]);
  });

  it("jetons NEP-141 : bloqués avec leur raison (asynchrone, pas d'autorisation), jamais imités", () => {
    const g = generateNear(vault());
    assert.equal(g.stats.entrypoints, 9);
    assert.deepEqual(g.stats.blockedNames, ["deposit", "withdraw", "pull", "give", "held", "of"]);
    assert.match(g.stats.reasons.deposit.join(" "), /pas d'autorisation \(allowance\)/);
    assert.match(g.stats.reasons.withdraw.join(" "), /asynchrone \(`ft_transfer`\)/);
    assert.match(g.stats.reasons.held.join(" "), /`ft_balance_of` par promesse/);
    assert.doesNotMatch(g.files["src/lib.rs"], /ft_transfer\(|ft_balance_of\(/);
    for (const n of g.stats.blockedNames) assert.match(g.files["src/lib.rs"], new RegExp(`pub fn ${n}\\(&(mut )?self[^\\n]*\\{\\n\\s+env::panic_str\\("NotPorted"\\);`), n);
  });

  it("ce que NEAR ne sait pas faire pendant l'appel est bloqué : autre programme, solde d'un tiers", () => {
    const client = generateNear(corpusCase("appel-entre-programmes").build().m);
    assert.match(client.stats.reasons.pull.join(" "), /`xcall`.*asynchrone/);

    const m: PivotModule = escrow();
    m.entrypoints.push({ name: "peek", params: [{ name: "who", type: { k: "address" } }], returns: { k: "uint", bits: 256 }, body: [{ k: "return", value: { k: "call", fn: "balance", args: [{ k: "var", name: "who" }], asset: { kind: "native" } } }] });
    const g = generateNear(m);
    assert.ok(g.stats.blockedNames.includes("peek"), JSON.stringify(g.stats));
  });

  it("cosignataires : paramètre `cosignatures`, vérification ed25519 en tête, usage unique", () => {
    const g = generateNear(corpusCase("signataires").build().m);
    assert.equal(g.stats.blocked, 0);
    const lib = g.files["src/lib.rs"];
    assert.match(lib, /pub fn decide\(&mut self, [^)]*cosignatures: Option<Vec<Cosignature>>\)/);
    assert.match(lib, /let cosigners_: Vec<AccountId> = cosigners\("decide", &args_, cosignatures\);/);
    assert.match(lib, /signed_by\(&/);
    assert.match(lib, /if env::storage_has_key\(&once\) \|\| !env::ed25519_verify\(&signature, &message, &key\) \{\n\s+env::panic_str\("BadSignature"\)/);
    assert.match(lib, /env::storage_write\(&once, &\[1\]\);/);
    assert.match(g.files["PORTING_NOTES.md"], /compte IMPLICITE de sa clé/);
    // un module sans `signed` n'en porte aucune trace
    assert.doesNotMatch(src, /Cosignature|cosigners/);
  });

  it("sous-programmes : dépliés ; ce qui changerait l'ordre ou le nombre des appels est bloqué avec la raison", () => {
    const a = generateNear(atelier());
    assert.deepEqual(a.stats.blockedNames, []);
    assert.doesNotMatch(a.files["src/lib.rs"], /non déplié/);
    const r = generateNear({ ...atelier(refused.map((x) => ({ name: x.name, params: [{ name: "x", type: { k: "uint", bits: 64 } }], body: x.body }))), name: "atelier_refus" });
    assert.deepEqual(r.stats.blockedNames, refused.map((x) => x.name));
    for (const x of refused) assert.match(r.stats.reasons[x.name].join(" "), x.why, x.name);
    // `ordered` : un appel qui modifie l'état au milieu d'une expression ne se déplie pas sans changer l'ordre
    const o = generateNear(ordered());
    assert.deepEqual(o.stats.blockedNames, ["before", "twice", "nested"]);
    for (const n of o.stats.blockedNames) assert.match(o.stats.reasons[n].join(" "), /au milieu d'une expression/, n);
  });

  it("entiers signés de 256 bits : type I256, arithmétique vérifiée, JSON en chaîne décimale", () => {
    const g = generateNear(signed256());
    assert.equal(g.stats.blocked, 0);
    const lib = g.files["src/lib.rs"];
    assert.match(lib, /pub struct I256\(pub U256\);/);
    assert.match(lib, /pub fn div\(&mut self, a: I256, b: I256\) -> I256 \{\n\s+return div_i256\(a, b\);/);
    assert.match(lib, /fn div_i256\(a: I256, b: I256\) -> I256 \{\n\s+require!\(b != I256::zero\(\), "DivisionByZero"\);/);
    assert.match(lib, /seen: LookupMap<I256, I256>,/);
    assert.match(g.files["Cargo.toml"], /uint = /);
  });

  it("le banc lit les méthodes dans le code généré ; les messages d'arrêt redeviennent des noms d'erreur", () => {
    const ms = nearMethods(src);
    assert.deepEqual(ms.map((m) => [m.name, m.mutates, m.payable]), [["derive_escrow_key", false, false], ["get_escrow", false, false], ["escrow_create", true, true], ["escrow_finish", true, false], ["escrow_cancel", true, true]]);
    assert.match(nearHarness(p), /"escrow_finish" => \{ if deposit != 0 \{ env::panic_str\("Method escrow_finish doesn't accept deposit"\) \}/);
    assert.equal(nearError('called `Result::unwrap()` on an `Err` value: HostError(GuestPanic { panic_msg: "NotPorted" })'), "NotPorted");
    assert.equal(nearError("Method escrow_finish doesn't accept deposit"), "NotPayable");
    assert.equal(nearError("TooEarly"), "TooEarly");
  });
});

describe("contrat NEAR généré, compilé et rejoué (PIVOT_NEAR=1)", { skip: !cargo && "PIVOT_NEAR=1 pour compiler avec cargo" }, () => {
  it("séquestre : la caisse générée se compile pour wasm32", T, () => {
    const dir = writeNearProject(generateNear(escrow()));
    const r = nearCargo(dir, ["build", "--lib", "--target", "wasm32-unknown-unknown", "--release"]);
    assert.ok(r.ok, r.log.slice(-3000));
  });

  it("séquestre : même trace que la machine de référence", T, async () => {
    const [m, sc] = [escrow(), escrowScenario()];
    const ref = await runOnVm(m, sc);
    const r = runOnGeneratedNear(m, sc);
    assert.deepEqual(compare(ref, r.trace), []);
    // la trace n'est pas vide de sens : un paiement, un événement, des refus nommés
    assert.deepEqual(r.trace.map((t) => t.error).filter(Boolean), ["AlreadyExists", "InsufficientBalance", "TooEarly", "NotPayable", "InsufficientBalance", "NotFound", "NotPorted"]);
    assert.deepEqual(r.trace[7].events, [{ name: "EscrowFinished", args: ["@bob", "30"] }]);
    assert.equal(r.trace[7].balances.native["@bob"], "30");
  });

  for (const name of ["calculs", "formes", "textes"]) {
    it(`corpus « ${name} » : même trace que la machine de référence`, T, async () => {
      const { m, sc } = corpusCase(name).build();
      const ref = await runOnVm(m, sc);
      const r = runOnGeneratedNear(m, sc);
      assert.deepEqual(compare(ref, r.trace), []);
      assert.equal(r.trace.length, sc.steps.length);
    });
  }
  it("entiers signés de 256 bits (I256) : même trace que la machine de référence, bornes et signes compris", T, async () => {
    const m = signed256();
    const ref = await runOnVm(m, signed256Scenario);
    const r = runOnGeneratedNear(m, signed256Scenario);
    assert.deepEqual(compare(ref, r.trace), []);
    assert.ok(r.trace.filter((t) => t.error === "ArithmeticOverflow").length >= 9);
    assert.ok(r.trace.filter((t) => t.error === "DivisionByZero").length === 2);
  });

  // l'atelier : sous-programmes (sortie anticipée, effet, appel imbriqué), boucles, listes, textes, cosignataires.
  // Sans les deux étapes du plafond de tours : il est propre à la machine de référence (sur NEAR, le gaz borne une boucle).
  const atelierSteps: Scenario = { name: "atelier", accounts: Object.fromEntries(Object.entries(atelierScenario.accounts).map(([k, v]) => [k, v.toString()])), steps: atelierScenario.steps.filter((s) => s.call !== "spin") as Scenario["steps"] };

  it("atelier : sous-programmes dépliés, boucles et cosignataires — même trace que la machine de référence", T, async () => {
    const m = atelier();
    const ref = await runOnVm(m, atelierSteps);
    const r = runOnGeneratedNear(m, atelierSteps);
    assert.deepEqual(compare(ref, r.trace), []);
    assert.deepEqual(r.trace.map((t) => t.error ?? "ok"), atelierSteps.steps.map((s) => (s as { expect?: string }).expect));
  });

  it("conseil (corpus « signataires ») : même trace que la machine de référence", T, async () => {
    const { m, sc } = corpusCase("signataires").build();
    const ref = await runOnVm(m, sc);
    const r = runOnGeneratedNear(m, sc);
    assert.deepEqual(compare(ref, r.trace), []);
  });

  const t = tally();
  it("tally (Rust natif Solana, lu par 09-solana-native-reader) : signature du propriétaire, par l'appelant ou un cosignataire", { ...T, skip: !t && "09-solana-native-reader absent" }, async () => {
    const ref = await runOnVm(t!, tallying);
    const r = runOnGeneratedNear(t!, tallying);
    assert.deepEqual(compare(ref, r.trace), []);
    assert.deepEqual(r.trace.filter((x) => x.ok !== undefined).map((x) => x.error ?? "ok"), TALLYING_RESULTS);
  });

  it("tally : une cosignature ne sert qu'une fois, et ne vaut que pour l'appelant qu'elle nomme (BadSignature)", { ...T, skip: !t && "09-solana-native-reader absent" }, async () => {
    const cosigned = tallying.steps[7];
    const sc: Scenario = { ...tallying, steps: [...tallying.steps.slice(0, 7), cosigned, cosigned, cosigned, cosigned, { read: "tallys", key: "@t1" }] };
    const ref = await runOnVm(t!, sc);
    // étapes 7 et 8 : même nonce (rejeu) ; étape 9 : nonce neuf mais signée pour un autre appelant ; étape 10 : nonce neuf, bon appelant
    const fixed = new Uint8Array(32).fill(7);
    const r = runOnGeneratedNear(t!, sc, { cosign: (i) => (i === 7 || i === 8 ? { nonce: fixed } : i === 9 ? { caller: "alice" } : undefined) });
    assert.deepEqual(ref.slice(7, 11).map((x) => x.error ?? "ok"), ["ok", "ok", "ok", "ok"]);
    assert.deepEqual(r.trace.slice(7, 11).map((x) => x.error ?? "ok"), ["ok", "BadSignature", "BadSignature", "ok"]);
    // les deux appels refusés n'ont rien écrit : 700 + 1 + 1
    assert.equal((r.trace[11].read as { count: string }).count, "702");
  });

  const spl = splToken();
  for (const name of SPL_SCENARIOS) {
    it(`SPL Token (lu par 09-solana-native-reader), scénario ${name} : même trace que la référence, points d'entrée bloqués compris (NotPorted des deux côtés)`, { ...T, skip: !spl && "09-solana-native-reader absent" }, async () => {
      const g = generateNear(spl!);
      // la référence joue le module tel que NEAR le porte : un point d'entrée bloqué y est un élément opaque
      const ported: PivotModule = { ...spl!, entrypoints: spl!.entrypoints.map((ep) => (g.stats.blockedNames.includes(ep.name) ? { ...ep, body: [{ k: "opaque", lang: "pivot", text: "bloqué pour NEAR" }] } : ep)) };
      const sc = splScenario(name);
      const ref = await runOnVm(ported, sc);
      const r = runOnGeneratedNear(spl!, sc, { project: g });
      assert.deepEqual(compare(ref, r.trace), []);
      console.log(`  SPL ${name} sur NEAR : ${r.trace.filter((x) => x.ok).length} appels réussis, ${r.trace.filter((x) => x.error === "NotPorted").length} NotPorted, ${r.trace.filter((x) => x.ok === false && x.error !== "NotPorted").length} autres refus`);
    });
  }

  for (const [ex, sc] of [["counter", "counter"], ["escrow", "escrow"], ["escrow", "escrow_refund"], ["jar", "jar"]]) {
    const root = new URL("../../14-ton-reader/", import.meta.url).pathname;
    const m = readWith("14-ton-reader", [`${root}examples/${ex}.fc`]);
    it(`FunC ${ex}.fc (lu par 14-ton-reader), scénario ${sc} : entiers de la TVM en I256, même trace que la référence`, { ...T, skip: !m && "14-ton-reader absent" }, async () => {
      const scenario = JSON.parse(fs.readFileSync(`${root}test/scenarios/${sc}.json`, "utf8")) as Scenario;
      const ref = await runOnVm(m!, scenario);
      const r = runOnGeneratedNear(m!, scenario);
      assert.equal(r.project.stats.blocked, 0);
      assert.deepEqual(compare(ref, r.trace), []);
    });
  }
});
