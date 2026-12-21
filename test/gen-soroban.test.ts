// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Stellar (Soroban). La compilation Rust est optionnelle :
//   PIVOT_SOROBAN=1 [PIVOT_SOROBAN_TARGET=/dossier/target] node --test test/gen-soroban.test.ts
// Avec le drapeau, chaque contrat généré est compilé en natif, puis le scénario est rejoué sur le
// contrat GÉNÉRÉ dans la machine de test du SDK et sa trace comparée à la machine de référence.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateSoroban } from "../src/gen-soroban.ts";
import type { PivotModule } from "../src/ir.ts";
import { buildSoroban, runOnGeneratedSoroban } from "../src/run-gen-soroban.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { corpusCase } from "./corpus.ts";
import { atelier, atelierScenario, refused } from "./fixture-atelier.ts";
import { minting, nativeMint, ordered, readWith as readSibling, spinner, spinning, SPL_SCENARIOS, splScenario, splToken, tally, tallying, TALLYING_RESULTS } from "./fixture-calls.ts";
import { escrow } from "./fixture-escrow.ts";
import { signed256, signed256Scenario } from "./fixture-int256.ts";
import { wrapping, wrappingScenario } from "./fixture-wrap.ts";
import { shapes } from "./soroban/fixture-shapes.ts";

const here = (p: string) => new URL(p, import.meta.url).pathname;
const scenario = (p: string) => JSON.parse(fs.readFileSync(here(p), "utf8")) as Scenario;

/** Module pivot lu par un autre lecteur du dépôt (Solana, Casper, XRPL), ou undefined s'il n'est pas là. */
function readWith(cli: string, input: string, find?: string): PivotModule | undefined {
  if (!fs.existsSync(here(cli))) return undefined;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-soroban-src-"));
  const out = find ? dir : path.join(dir, "m.pivot.json");
  execFileSync(process.execPath, [here(cli), "pivot", here(input), "-o", out], { stdio: "ignore" });
  const f = find ? path.join(dir, fs.readdirSync(dir, { recursive: true }).map(String).find((x) => x.endsWith(find))!) : out;
  return JSON.parse(fs.readFileSync(f, "utf8")) as PivotModule;
}

describe("génération Stellar (Soroban)", () => {
  const p = generateSoroban(escrow());
  const src = p.files["src/lib.rs"];

  it("produit un crate soroban-sdk complet", () => {
    for (const f of ["Cargo.toml", "src/lib.rs", "PORTING_NOTES.md", ".gitignore"]) assert.ok(p.files[f], f);
    assert.match(p.files["Cargo.toml"], /soroban-sdk = \{ version = "30" \}/);
    assert.match(p.files["Cargo.toml"], /overflow-checks = true/);
    assert.match(p.files["PORTING_NOTES.md"], /Licence du programme d'origine : \*\*MIT\*\*/);
    assert.match(src, /#!\[no_std\]/);
    assert.match(src, /#\[contract\]\npub struct NativeEscrowContract;/);
    assert.match(src, /#\[contractimpl\]\nimpl NativeEscrowContract \{/);
    assert.equal(p.crateName, "native_escrow_soroban");
  });

  it("records → persistent() sous DataKey ; clés → SHA-256 ; erreurs → #[contracterror]", () => {
    assert.match(src, /#\[contracttype\]\n#\[derive\(Clone, Debug, Eq, PartialEq\)\]\npub enum DataKey \{[^}]*Escrow\(BytesN<32>\),/);
    assert.match(src, /pub fn derive_escrow_key\(env: Env, payer: Address, seq: u32\) -> BytesN<32>/);
    assert.match(src, /env\.crypto\(\)\.sha256\(&data\)\.into\(\)/);
    assert.match(src, /env\.storage\(\)\.persistent\(\)\.remove\(&DataKey::Escrow\(escrow_key\.clone\(\)\)\);/);
    assert.match(src, /#\[contracterror\][^{]*pub enum Error \{\n\s+TooEarly = 1,/);
    assert.equal(p.abi.errors[1], "TooEarly");
    assert.ok(Object.values(p.abi.errors).includes("NotPorted"));
  });

  it("pas d'appelant implicite ni de montant joint : `caller` autorise, `attached` est prélevé sur le jeton natif", () => {
    assert.match(src, /pub fn escrow_create\(env: Env, caller: Address, attached: i128, payee: Address, seq: u32, finish_after: u64\) \{\n\s+caller\.require_auth\(\);/);
    assert.match(src, /token::Client::new\(&env, &native_token\(&env\)\)\.transfer\(&caller, &env\.current_contract_address\(\), &attached\);/);
    assert.match(src, /pub fn __constructor\(env: Env, native: Address\)/);
    // un point d'entrée qui ne se sert ni de l'appelant ni d'un montant n'a aucun des deux arguments
    assert.match(src, /pub fn escrow_finish\(env: Env, escrow_key: BytesN<32>\) \{/);
    assert.deepEqual(p.abi.constructor, ["native"]);
    assert.deepEqual(p.abi.entries.map((e) => [e.name, e.caller, e.attached]), [["escrow_create", true, true], ["escrow_finish", false, false], ["escrow_cancel", false, false]]);
  });

  it("entiers de 256 bits → U256 ; montants de jeton → i128, jamais tronqués ; events → publish", () => {
    assert.match(src, /pub amount: U256,/);
    assert.match(src, /amount: U256::from_u128\(&env, \(attached as u128\)\)/);
    assert.match(src, /let pay_1: i128 = u256_to_i128\(&env, &amount\);/);
    assert.match(src, /panic_with_error!\(env, Error::AmountTooLarge\);/);
    assert.match(src, /env\.events\(\)\.publish\(\(Symbol::new\(&env, "EscrowFinished"\),\), \(payee\.clone\(\), amount\.clone\(\)\)\);/);
    assert.match(src, /env\.ledger\(\)\.timestamp\(\)/);
  });

  it("un élément opaque bloque la fonction (NotPorted) au lieu d'être deviné", () => {
    assert.match(src, /pub fn escrow_cancel\(env: Env\) \{\n\s+panic_with_error!\(&env, Error::NotPorted\);/);
    assert.deepEqual(p.stats, { entrypoints: 3, blocked: 1, blockedNames: ["escrow_cancel"], translatedNames: ["escrow_create", "escrow_finish"], reasons: { escrow_cancel: ["[xrpl] EscrowCancel (CancelAfter) (exemple d'élément non traduit)"] } });
  });

  it("ce que Soroban ne sait pas représenter est bloqué, pas approximé", () => {
    const m: PivotModule = escrow();
    const u = (bits: number) => ({ k: "uint", bits }) as const;
    m.entrypoints.push(
      // entier signé de 256 bits : I256
      { name: "wide_signed", params: [{ name: "x", type: { k: "int", bits: 256 } }], body: [{ k: "let", name: "y", init: { k: "bin", op: "+", l: { k: "var", name: "x" }, r: { k: "lit", type: { k: "int", bits: 256 }, value: "1" } } }] },
      // cosignataire : argument `cosigners`, autorisation exigée de chacun
      { name: "cosigned", params: [{ name: "who", type: { k: "address" } }], body: [{ k: "require", cond: { k: "signed", who: { k: "var", name: "who" } }, error: "NotFound" }] },
      // masquage d'un U256 vers une largeur intermédiaire
      { name: "masked", params: [{ name: "x", type: u(256) }], returns: u(160), body: [{ k: "return", value: { k: "cast", to: u(160), e: { k: "var", name: "x" } } }] },
      // nom de fonction de plus de 32 caractères
      { name: "a_very_long_entry_point_name_that_soroban_refuses", params: [], body: [] },
    );
    const q = generateSoroban(m);
    // entiers signés de 256 bits, cosignataires et masquage d'un U256 sont désormais écrits
    assert.deepEqual(q.stats.blockedNames.filter((n) => n !== "escrow_cancel"), ["a_very_long_entry_point_name_that_soroban_refuses"]);
    assert.match(q.files["src/lib.rs"], /pub fn wide_signed\(env: Env, x: I256\) \{\n\s+let y: I256 = x\.clone\(\)\.checked_add\(&I256::from_i32\(&env, 1\)\)\.unwrap_or_else/);
    assert.match(q.files["src/lib.rs"], /pub fn cosigned\(env: Env, caller: Address, cosigners: Vec<Address>, who: Address\) \{\n\s+caller\.require_auth\(\);\n.*\n\s+let mut cosigned_: Vec<Address> = Vec::new\(&env\);\n\s+for c_ in cosigners\.iter\(\) \{\n\s+if c_ != caller && !cosigned_\.contains\(&c_\) \{\n\s+c_\.require_auth\(\);/);
    assert.match(q.files["src/lib.rs"], /== caller \|\| cosigners\.contains\(&who_\d+\)/);
    assert.match(q.files["src/lib.rs"], /return x\.clone\(\)\.rem_euclid\(&U256::from_parts\(&env, 0u64, 4294967296u64, 0u64, 0u64\)\);/);
    assert.deepEqual(q.abi.entries.find((e) => e.name === "cosigned")?.cosigners, true);
    assert.match(q.files["src/lib.rs"], /TODO\(port\): point d'entrée `a_very_long_entry_point_name_that_soroban_refuses` non écrit/);
    // ce qui reste sans équivalent : une largeur signée entre 129 et 255 bits (repli), un appel à un autre contrat
    const r: PivotModule = escrow();
    r.entrypoints.push(
      { name: "odd_signed", params: [{ name: "x", type: { k: "int", bits: 256 } }], returns: { k: "int", bits: 200 }, body: [{ k: "return", value: { k: "cast", to: { k: "int", bits: 200 }, e: { k: "var", name: "x" } } }] },
      { name: "far", params: [{ name: "to", type: { k: "address" } }], body: [{ k: "let", name: "p", type: u(64), init: { k: "xcall", target: { k: "var", name: "to" }, iface: "IOracle", fn: "read", args: [], returns: u(64) } }] },
    );
    const rq = generateSoroban(r);
    assert.match(rq.stats.reasons.odd_signed.join(" "), /conversion vers int200 \(largeur sans type Soroban/);
    assert.match(rq.stats.reasons.far.join(" "), /appel à un autre contrat \(xcall\)/);
    assert.match(rq.files["PORTING_NOTES.md"], /`odd_signed` bloqué par `NotPorted`/);
  });

  it("une largeur sans type Soroban est rangée au-dessus, et sa borne reste vérifiée", () => {
    const m: PivotModule = escrow();
    m.state.push({ name: "fee_bps", layout: "value", value: { k: "uint", bits: 16 } });
    m.entrypoints.push({ name: "bump_fee", params: [{ name: "by", type: { k: "uint", bits: 16 } }], body: [{ k: "assign", target: { k: "stateVal", state: "fee_bps" }, op: "+", value: { k: "var", name: "by" } }] });
    const q = generateSoroban(m);
    const s = q.files["src/lib.rs"];
    assert.ok(!q.stats.blockedNames.includes("bump_fee"));
    assert.match(s, /let mut cur_: u32 = env\.storage\(\)\.instance\(\)\.get\(&DataKey::FeeBps\)\.unwrap_or\(0u32\);/);
    assert.match(s, /cur_\.checked_add\(by\)\.unwrap_or_else\(\|\| panic_with_error!\(&env, Error::ArithmeticOverflow\)\); if fit_ > 65535u32 \{ panic_with_error!\(&env, Error::ArithmeticOverflow\) \}/);
    assert.match(q.files["PORTING_NOTES.md"], /uint16 est rangé dans un u32/);
  });

  // ── modules lus par les autres lecteurs du dépôt
  const others: { name: string; m: PivotModule | undefined; scenario?: string; blocked: string[] }[] = [
    { name: "Solana vault", m: readWith("../../05-solana-to-evm-porter/src/cli.ts", "../../05-solana-to-evm-porter/examples/vault"), scenario: "../../05-solana-to-evm-porter/test/scenarios/vault.json", blocked: [] },
    { name: "Casper odra-tlw", m: readWith("../../06-casper-to-evm-porter/src/cli.ts", "../../06-casper-to-evm-porter/examples/odra-tlw/contract"), scenario: "../../06-casper-to-evm-porter/test/scenarios/tlw.json", blocked: [] },
    { name: "Solana counter", m: readWith("../../05-solana-to-evm-porter/src/cli.ts", "../../05-solana-to-evm-porter/examples/counter"), blocked: [] },
    { name: "XRPL dareskro", m: readWith("../../07-xrpl-to-evm-porter/src/cli.ts", "../../07-xrpl-to-evm-porter/examples/dareskro-xrpl", "dareskro.pivot.json"), blocked: ["escrow_finish", "signer_list_set", "batch"] },
  ];
  for (const o of others) {
    it(`${o.name} → Soroban : généré, bloqué seulement là où le pivot est opaque`, { skip: !o.m }, () => {
      assert.deepEqual(validate(o.m!), []);
      const q = generateSoroban(o.m!);
      assert.deepEqual(q.stats.blockedNames, o.blocked);
      assert.equal(q.stats.translatedNames.length, o.m!.entrypoints.length - o.blocked.length);
    });
  }
  it("Solana vault : jeton → token::Client, « adresse » d'un enregistrement → option hazmat-address signalée", { skip: !others[0].m }, () => {
    const q = generateSoroban(others[0].m!);
    assert.match(q.files["src/lib.rs"], /token::Client::new\(&env, &token_account_load\(&env, &vault_token_key\)\.mint\.clone\(\)\)\.transfer\(&src_1, &env\.current_contract_address\(\), &pay_1\);/);
    assert.match(q.files["Cargo.toml"], /features = \["hazmat-address"\]/);
    assert.match(q.files["PORTING_NOTES.md"], /hazmat-address/);
    // pas de monnaie native dans ce contrat : pas de constructeur, pas de convention annoncée
    assert.deepEqual(q.abi.constructor, []);
    assert.doesNotMatch(q.files["src/lib.rs"], /pivot-conventions/);
  });

  // ── avec cargo : compilation native, puis le scénario rejoué sur le contrat généré
  const cargoOff = process.env.PIVOT_SOROBAN !== "1";
  const long = { skip: cargoOff, timeout: 1_800_000 };

  it("séquestre natif : le contrat généré donne la même trace que la machine de référence (PIVOT_SOROBAN=1)", long, async () => {
    const sc = scenario("./scenarios/native_escrow.json");
    const ref = await runOnVm(escrow(), sc);
    const r = await runOnGeneratedSoroban(escrow(), sc);
    assert.ok(ref.some((t) => t.ok === true) && ref.some((t) => t.ok === false));
    assert.deepEqual(compare(ref, r.trace), []);
    // les deux seules étapes dont le résultat vient du banc et non du contrat : un montant joint à
    // escrow_finish, qui n'a pas d'argument pour le recevoir (voir run-gen-soroban.ts)
    assert.deepEqual(r.clientSide, [5, 6]);
  });

  it("formes variées (largeurs impaires, U256, décalages, listes, enum, map de structs, boucle) : tout est traduit", () => {
    assert.deepEqual(validate(shapes()), []);
    assert.deepEqual(generateSoroban(shapes()).stats.blockedNames, []);
  });

  it("formes variées : même trace que la machine de référence, à un écart connu près (PIVOT_SOROBAN=1)", long, async () => {
    const sc = scenario("./scenarios/soroban_shapes.json");
    const ref = await runOnVm(shapes(), sc);
    const r = await runOnGeneratedSoroban(shapes(), sc);
    assert.ok(ref.some((t) => t.ok === true) && ref.some((t) => t.ok === false));
    // seul écart : un montant de jeton au-delà de i128 ne peut pas être présenté au contrat du jeton ;
    // le contrat généré échoue avec AmountTooLarge là où la référence constate un solde insuffisant
    assert.deepEqual(compare(ref, r.trace).map((d) => [d.index, d.what, d.reference, d.chain]), [[24, "erreur", "InsufficientBalance", "AmountTooLarge"]]);
    assert.deepEqual(r.clientSide, []);
  });

  for (const o of others) {
    if (o.scenario)
      it(`${o.name} → Soroban : même trace que la machine de référence (PIVOT_SOROBAN=1)`, { ...long, skip: cargoOff || !o.m }, async () => {
        const sc = scenario(o.scenario!);
        const ref = await runOnVm(o.m!, sc);
        const r = await runOnGeneratedSoroban(o.m!, sc);
        assert.ok(ref.some((t) => t.ok === true) && ref.some((t) => t.ok === false));
        assert.deepEqual(compare(ref, r.trace), []);
        assert.deepEqual(r.clientSide, []);
      });
    else
      it(`${o.name} → Soroban : le crate généré compile en natif (PIVOT_SOROBAN=1)`, { ...long, skip: cargoOff || !o.m }, () => {
        buildSoroban(generateSoroban(o.m!));
      });
  }
});

// Sous-programmes, cosignataires, entiers signés de 256 bits, adresses fixes, noms réservés : ce que
// le générateur écrit, et — avec PIVOT_SOROBAN=1 — la preuve que le contrat généré se comporte comme
// la machine de référence, sur des modules d'essai et sur des programmes réels lus par les lecteurs voisins.
describe("génération Stellar (Soroban) : sous-programmes, cosignataires, entiers signés", () => {
  const cargoOff = !process.env.PIVOT_SOROBAN;
  const T = { timeout: 1_800_000 };
  const C = { ...T, skip: cargoOff && "PIVOT_SOROBAN=1 pour l'activer" };
  const noReader = (x: unknown, reader: string) => (cargoOff ? "PIVOT_SOROBAN=1 pour l'activer" : !x && `${reader} absent de cette machine`);
  const sameAsReference = async (m: PivotModule, sc: Scenario, results?: unknown[]): Promise<void> => {
    const g = generateSoroban(m);
    // la référence joue le module tel que la cible le porte : un point d'entrée bloqué y est un élément opaque
    const ported: PivotModule = { ...m, entrypoints: m.entrypoints.map((ep) => (g.stats.blockedNames.includes(ep.name) ? { ...ep, body: [{ k: "opaque", lang: "pivot", text: "bloqué pour Soroban" }] } : ep)) };
    const reference = await runOnVm(ported, sc);
    const run = await runOnGeneratedSoroban(m, sc);
    assert.deepEqual(compare(reference, run.trace), []);
    assert.equal(run.trace.length, sc.steps.length);
    assert.deepEqual(run.clientSide, []);
    if (results) assert.deepEqual(run.trace.filter((t) => t.ok !== undefined).map((t) => t.returned ?? t.error ?? "ok"), results);
  };

  it("sous-programmes : dépliés ; ce qui changerait l'ordre ou le nombre des appels est bloqué avec la raison", () => {
    const a = generateSoroban(atelier());
    // seule la concaténation de textes (`deposit`) n'a pas d'équivalent ici
    assert.deepEqual(a.stats.reasons, { deposit: ["pas encore traduit pour cette cible : fonction concat"] });
    assert.doesNotMatch(a.files["src/lib.rs"], /non déplié/);
    const r = generateSoroban({ ...atelier(refused.map((x) => ({ name: x.name, params: [{ name: "x", type: { k: "uint", bits: 64 } }], body: x.body }))), name: "atelier_refus" });
    for (const x of refused) assert.match(r.stats.reasons[x.name].join(" "), x.why, x.name);
    const o = generateSoroban(ordered());
    assert.deepEqual(o.stats.blockedNames, ["before", "twice", "nested"]);
    for (const name of o.stats.blockedNames) assert.match(o.stats.reasons[name][0], /au milieu d'une expression/, name);
  });

  it("noms que Soroban réserve : `new` (client généré) et le préfixe `__` sont renommés, et le dire", () => {
    const m: PivotModule = escrow();
    m.entrypoints.push({ name: "new", params: [], body: [] }, { name: "try_new", params: [], body: [] }, { name: "__constructor", params: [], body: [] }, { name: "mock_all_auths", params: [], body: [] });
    const g = generateSoroban(m);
    assert.deepEqual(g.abi.entries.slice(-4).map((e) => [e.name, e.rust, e.blocked]), [["new", "new_", false], ["try_new", "try_new", false], ["__constructor", "constructor", false], ["mock_all_auths", "mock_all_auths_", false]]);
    assert.match(g.files["PORTING_NOTES.md"], /`__constructor` : écrit `constructor` \(le préfixe `__` est réservé par Soroban/);
    assert.match(g.files["PORTING_NOTES.md"], /`new` : écrit `new_`/);
  });

  it("entiers signés de 256 bits : I256, reste du signe du dividende, bit à bit par les octets, littéraux", () => {
    const g = generateSoroban(signed256());
    assert.equal(g.stats.blocked, 0);
    const lib = g.files["src/lib.rs"];
    assert.match(lib, /i256_rem\(&env, &a\.clone\(\), &b\.clone\(\)\)/);
    assert.match(lib, /fn i256_rem\(env: &Env, l: &I256, r: &I256\) -> I256 \{\n\s+if \*r == I256::from_i32\(env, -1\) \{\n\s+return I256::from_i32\(env, 0\);\n\s+\}\n\s+l\.sub\(&l\.div\(r\)\.mul\(r\)\)/);
    assert.match(lib, /I256::from_be_bytes\(&env, &bits256\(&env, &a\.clone\(\)\.to_be_bytes\(\), &b\.clone\(\)\.to_be_bytes\(\), b'&'\)\)/);
    assert.match(lib, /I256::from_parts\(&env, -\d+i64, \d+u64, \d+u64, \d+u64\)/);
    assert.match(lib, /Seen\(I256\),/);
  });

  it("atelier (sous-programmes dépliés, boucles, cosignataires, plafond de tours) : même trace que la référence (PIVOT_SOROBAN=1)", C, async () => {
    const sc = { name: "atelier", ...atelierScenario } as unknown as Scenario;
    await sameAsReference(atelier(), sc);
    // `deposit` (concaténation de textes) reste bloqué : ses trois appels répondent NotPorted des deux côtés
    const run = await runOnGeneratedSoroban(atelier(), sc);
    assert.deepEqual(run.trace.map((t) => t.error ?? "ok"), atelierScenario.steps.map((s) => (s.call === "deposit" ? "NotPorted" : s.expect)));
  });

  it("conseil (corpus « signataires ») et corpus « sous-programmes » : même trace que la référence (PIVOT_SOROBAN=1)", C, async () => {
    for (const name of ["signataires", "sous-programmes"]) {
      const { m, sc } = corpusCase(name).build();
      assert.equal(generateSoroban(m).stats.blocked, 0, name);
      await sameAsReference(m, sc);
    }
  });

  it("boucles : 100 000 tours passent, le suivant arrête l'appel (OutOfGas) ; adresse littérale : comme la référence (PIVOT_SOROBAN=1)", C, async () => {
    await sameAsReference(spinner(), spinning);
    await sameAsReference(nativeMint(), minting, [true, false, false]);
  });

  it("entiers signés de 256 bits : débordements, division, reste, puissances, décalages, conversions, comme la référence (PIVOT_SOROBAN=1)", C, async () => {
    const reference = await runOnVm(signed256(), signed256Scenario);
    const errors = reference.flatMap((t) => (t.error ? [t.error] : []));
    for (const e of ["ArithmeticOverflow", "DivisionByZero", "Capped", "Negative"]) assert.ok(errors.includes(e), `le scénario devrait provoquer ${e}`);
    await sameAsReference(signed256(), signed256Scenario);
  });

  it("conversions qui replient (largeurs sans type Rust, signé ↔ non signé), index de 256 bits, décalages et divisions signés aux bornes : comme la référence (PIVOT_SOROBAN=1)", C, async () => {
    assert.equal(generateSoroban(wrapping()).stats.blocked, 0);
    const reference = await runOnVm(wrapping(), wrappingScenario);
    const errors = reference.flatMap((x) => (x.error ? [x.error] : []));
    for (const e of ["ArithmeticOverflow", "DivisionByZero", "IndexOutOfBounds"]) assert.ok(errors.includes(e), `le scénario devrait provoquer ${e}`);
    await sameAsReference(wrapping(), wrappingScenario);
  });

  const t = tally();
  it("tally (Rust natif Solana, lu par 09-solana-native-reader) : signature du propriétaire, par l'appelant ou un cosignataire (PIVOT_SOROBAN=1)", { ...T, skip: noReader(t, "09-solana-native-reader") }, async () => {
    assert.equal(generateSoroban(t!).stats.blocked, 0);
    const reference = await runOnVm(t!, tallying);
    const run = await runOnGeneratedSoroban(t!, tallying);
    assert.deepEqual(compare(reference, run.trace), []);
    assert.deepEqual(run.trace.filter((x) => x.ok !== undefined).map((x) => x.error ?? "ok"), TALLYING_RESULTS);
  });

  it("tally : sans l'autorisation du cosignataire, l'appel cosigné est refusé par Soroban (PIVOT_SOROBAN=1)", { ...T, skip: noReader(t, "09-solana-native-reader") }, async () => {
    const cosigned = tallying.steps[7];
    const six = tallying.steps[6] as Extract<Scenario["steps"][number], { call: string }>;
    const alone = { ...six, args: { ...six.args, amount: 3 } };
    const sc: Scenario = { ...tallying, steps: [...tallying.steps.slice(0, 7), cosigned, cosigned, alone, cosigned, { read: "tallys", key: "@t1" }] };
    const reference = await runOnVm(t!, sc);
    // étapes 8 et 9 : jouées avec la seule autorisation de l'appelant, pour cet appel exact (`mock_auths`).
    // 8 : bob appelle, alice est citée comme cosignataire mais n'a rien autorisé → refus de l'hôte ;
    // 9 : alice appelle seule, sa propre autorisation suffit (le mode strict ne refuse donc pas tout).
    const run = await runOnGeneratedSoroban(t!, sc, { strictAuth: [8, 9] });
    assert.deepEqual(reference.slice(7, 11).map((x) => x.error ?? "ok"), ["ok", "ok", "ok", "ok"]);
    assert.deepEqual(run.trace.slice(7, 11).map((x) => x.ok), [true, false, true, true]);
    // c'est l'hôte qui refuse (pas une erreur du contrat), et l'appel refusé n'a rien écrit : 700 + 1 + 3 + 1
    assert.match(String(run.trace[8].error), /^Revert\(/);
    assert.equal((run.trace[11].read as { count: string }).count, "705");
  });

  const spl = splToken();
  for (const name of SPL_SCENARIOS) {
    it(`SPL Token (lu par 09-solana-native-reader), scénario ${name} : même trace que la référence, points d'entrée non lus compris (PIVOT_SOROBAN=1)`, { ...T, skip: noReader(spl, "09-solana-native-reader") }, async () => {
      // seuls restent bloqués les deux points d'entrée que le LECTEUR n'a pas lus
      assert.deepEqual(generateSoroban(spl!).stats.blockedNames, ["amount_to_ui_amount", "ui_amount_to_amount"]);
      await sameAsReference(spl!, splScenario(name));
    });
  }

  for (const [ex, scName] of [["counter", "counter"], ["escrow", "escrow"], ["escrow", "escrow_refund"], ["jar", "jar"]]) {
    const root = new URL("../../14-ton-reader/", import.meta.url).pathname;
    const m = readSibling("14-ton-reader", [`${root}examples/${ex}.fc`]);
    it(`FunC ${ex}.fc (lu par 14-ton-reader), scénario ${scName} : entiers de la TVM en I256, même trace que la référence (PIVOT_SOROBAN=1)`, { ...T, skip: noReader(m, "14-ton-reader") }, async () => {
      assert.equal(generateSoroban(m!).stats.blocked, 0);
      await sameAsReference(m!, JSON.parse(fs.readFileSync(`${root}test/scenarios/${scName}.json`, "utf8")) as Scenario);
    });
  }

  // Programmes réels des autres lecteurs, avec leurs propres scénarios : entiers signés de 128 bits (Aiken, Soroban),
  // cosignataires (Aiken, Soroban counter), sous-programmes (Soroban escrow), opérations bit à bit sur 256 bits (GridDuel).
  const neighbours: [string, string, string[], string][] = [
    ...["coffre", "hello_world", "tirelire", "vente"].map((n): [string, string, string[], string] => ["Aiken", "10-cardano-aiken-reader", [`examples/${n}/validators/${n}.ak`], n]),
    ...["counter", "escrow", "timelock"].map((n): [string, string, string[], string] => ["Soroban", "13-soroban-reader", [`examples/${n}`], n]),
    ["Solidity", "08-evm-reader", ["examples/GridDuel.sol"], "grid_duel"],
  ];
  for (const [lang, reader, args, scName] of neighbours) {
    const root = new URL(`../../${reader}/`, import.meta.url).pathname;
    const m = readSibling(reader, args.map((a) => root + a));
    it(`${lang} ${scName} (lu par ${reader}) : tout est traduit, même trace que la référence (PIVOT_SOROBAN=1)`, { ...T, skip: noReader(m, reader) }, async () => {
      assert.equal(generateSoroban(m!).stats.blocked, 0);
      await sameAsReference(m!, JSON.parse(fs.readFileSync(`${root}test/scenarios/${scName}.json`, "utf8")) as Scenario);
    });
  }
});
