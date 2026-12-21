// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Structs dans le Hook Xahau produit par gen-xrpl : variables locales de type struct, états
// `value` et `map` dont la valeur est un struct, enregistrements lus et réécrits en entier.
//
// Trois niveaux, du moins au plus probant :
// 1. toujours : le C écrit, ce qui reste bloqué et pourquoi, le plafond d'un Hook ;
// 2. PIVOT_ZIG=chemin de zig : compilation, règles du nœud vérifiables hors nœud ;
// 3. PIVOT_XAHAU_RPC=http://127.0.0.1:5115 (nœud local autonome déjà lancé) et PIVOT_ZIG : le Hook est
//    installé et le scénario joué sur le nœud, puis comparé appel par appel à la machine de référence
//    (réussite, erreur, valeur entière renvoyée, lectures d'état). Rien ne sort de la machine.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { generateXrpl } from "../src/gen-xrpl.ts";
import { PIVOT_VERSION, type PivotModule, type Stmt } from "../src/ir.ts";
import { compare, runOnVm, type Scenario } from "../src/scenario.ts";
import { discoverExamples, readExample } from "../src/translation-matrix.ts";
import { validate } from "../src/validate.ts";
import { buildHook, inspectHook } from "../src/xahau-hook.ts";
import { carnet, carnetScenario } from "./fixture-xrpl-structs.ts";
import { observable, runOnXahau } from "./gen-xrpl-run.ts";

const RPC = process.env.PIVOT_XAHAU_RPC;
const ZIG = process.env.PIVOT_ZIG;
const ROOT = path.resolve(import.meta.dirname, "../..");

/** Corps C d'un point d'entrée. */
const body = (c: string, name: string): string => c.slice(c.indexOf(`EP_FN int64_t ep_${name}(`), c.indexOf("\n}\n", c.indexOf(`EP_FN int64_t ep_${name}(`)));

describe("génération XRPL : structs", () => {
  const m = carnet();
  const p = generateXrpl(m);
  const c = p.files["carnet.hook.c"];
  const manifest = JSON.parse(p.files["carnet.hook.json"]);

  it("le module est valide ; seul le renvoi d'un struct reste bloqué, avec sa raison", () => {
    assert.deepEqual(validate(m), []);
    assert.deepEqual(p.stats.blockedNames, ["get_config"]);
    assert.match(p.entrypoints.find((e) => e.name === "get_config")!.todos[0], /valeur de retour struct Config : un Hook ne renvoie qu'un code entier/);
  });

  it("état value ou map de struct : les champs bout à bout dans une entrée, sans marqueur", () => {
    const st = Object.fromEntries(manifest.state.map((s: { name: string }) => [s.name, s]));
    assert.equal(st.config.bytes, 29); // owner 20 + step 8 + paused 1
    assert.deepEqual(st.config.fields.map((f: { name: string; offset: number }) => [f.name, f.offset]), [["owner", 0], ["step", 20], ["paused", 28]]);
    assert.equal(st.comptes.bytes, 33);
    // un enregistrement garde son marqueur d'existence en tête
    assert.equal(st.fiches.bytes, 61);
    assert.equal(st.fiches.fields[0].offset, 1);
    assert.match(c, /config \[index 0\] : value de struct Config, 29 octets = owner@0\(20\) step@20\(8\) paused@28\(1\) \(entrée absente = tout à zéro\)/);
  });

  it("variable locale de type struct : un tampon, copie de l'état, champs lus et écrits à décalage fixe", () => {
    const b = body(c, "set_step");
    assert.match(b, /uint8_t v_c\[29\];/);
    assert.match(b, /RD64\(v_c \+ 20\)|EQ20\(_f\d+, g_caller\)/);
    assert.match(b, /WR64\(v_c \+ 20, /);
    // le struct entier repart dans l'état en une écriture
    assert.match(b, /state_set\(\(uint32_t\)v_c, 29, \(uint32_t\)SK_config, 32\)/);
  });

  it("struct construit : champs absents à zéro ; enregistrement remplacé seulement s'il existe", () => {
    const b = body(c, "replace");
    assert.match(b, /uint8_t _s\d+\[60\];/);
    assert.match(b, /ROLLBACK\(E_RecordMissing\)/);
    assert.match(b, /_r\d+\[0\] = 1;/);
  });

  it("une entrée d'état lue une fois sert aux instructions suivantes, tant que rien ne la périme", () => {
    // deposit : cinq accès aux champs du même compte, une seule lecture ; l'état `config` est lu une fois aussi
    const dep = body(c, "deposit");
    assert.equal(dep.match(/\bstate\(/g)?.length, 2);
    assert.equal(dep.match(/\bstate_set\(/g)?.length, 4);
    // alias : écrire par une autre clé périme la première lecture → trois lectures
    assert.equal(body(c, "alias").match(/\bstate\(/g)?.length, 3);
    // walk : la variable de clé change → deux lectures
    assert.equal(body(c, "walk").match(/\bstate\(/g)?.length, 2);
    // branch : l'écriture dans la branche périme la lecture d'avant → relue après
    assert.equal(body(c, "branch").match(/\bstate\(/g)?.length, 3);
    // spin : lue avant la boucle, relue à chaque tour (dans le corps), relue après
    assert.equal(body(c, "spin").match(/\bstate\(/g)?.length, 4);
  });

  it("ce qui reste bloqué l'est avec une raison précise", () => {
    const base = (): PivotModule => ({ ...carnet(), entrypoints: [] });
    const one = (ep: PivotModule["entrypoints"][number], patch: (m: PivotModule) => void = () => undefined): string[] => {
      const x = base();
      patch(x);
      x.entrypoints.push(ep);
      return generateXrpl(x).entrypoints[0].todos;
    };
    const cfg = { k: "named" as const, name: "Config" };
    const config = { k: "stateVal" as const, state: "config" };
    // struct en paramètre, en event, comparé : pas de forme simple dans un Hook
    assert.match(one({ name: "put", params: [{ name: "c", type: cfg }], body: [{ k: "assign", target: config, value: { k: "var", name: "c" } }] })[0], /struct Config utilisé là où une valeur simple est attendue/);
    assert.match(one({ name: "eq", params: [], returns: { k: "bool" }, body: [{ k: "return", value: { k: "bin", op: "==", l: config, r: config } }] })[0], /struct Config utilisé là où une valeur simple est attendue/);
    // un struct d'un autre type
    assert.match(one({ name: "mix", params: [], body: [{ k: "assign", target: config, value: { k: "mapGet", state: "comptes", key: { k: "caller" } } }] })[0], /Compte là où le struct Config est attendu/);
    // champ sans représentation de taille fixe : le struct entier est refusé, l'état aussi
    const withText = (x: PivotModule) => void x.types[0].fields!.push({ name: "label", type: { k: "string" } });
    const t = one({ name: "read", params: [], returns: { k: "uint", bits: 64 }, body: [{ k: "return", value: { k: "field", of: config, name: "step" } }] }, withText);
    assert.match(t.join("\n"), /struct Config, champ label : type string sans représentation de taille fixe/);
    // struct imbriqué
    const nested = (x: PivotModule) => void x.types.push({ kind: "struct", name: "Pair", fields: [{ name: "a", type: cfg }, { name: "n", type: { k: "uint", bits: 8 } }] });
    assert.match(one({ name: "pair", params: [], body: [{ k: "let", name: "p", type: { k: "named", name: "Pair" }, init: { k: "struct", name: "Pair", fields: [] } }, { k: "assign", target: { k: "field", of: { k: "var", name: "p" }, name: "n" }, value: { k: "lit", type: { k: "uint", bits: 8 }, value: "1" } }] }, nested)[0], /struct Pair, champ a : struct Config utilisé là où une valeur simple est attendue/);
    // valeur d'état de plus de 256 octets
    const big = (x: PivotModule) => {
      x.types.push({ kind: "struct", name: "Big", fields: Array.from({ length: 9 }, (_, i) => ({ name: `h${i}`, type: { k: "bytes32" as const } })) });
      x.state.push({ name: "big", layout: "value", value: { k: "named", name: "Big" } });
    };
    assert.match(one({ name: "big", params: [], body: [{ k: "assign", target: { k: "field", of: { k: "stateVal", state: "big" }, name: "h0" }, value: { k: "lit", type: { k: "bytes32" }, value: "0" } }] }, big)[0], /288 octets : dépasse la valeur d'état maximale d'un Hook \(256 octets\)/);
    // le pivot n'a pas de déclaration implicite (la machine de référence refuse aussi)
    assert.match(one({ name: "ghost", params: [], body: [{ k: "assign", target: { k: "var", name: "ghost" }, value: { k: "lit", type: { k: "uint", bits: 64 }, value: "1" } }] })[0], /affectation à `ghost`, jamais déclarée/);
    // la cause d'un échec en cascade est nommée, pas « non déclarée »
    const cascade = one({ name: "cascade", params: [], body: [{ k: "let", name: "s", type: { k: "string" }, init: { k: "lit", type: { k: "string" }, value: "x" } }, { k: "assign", target: { k: "var", name: "s" }, value: { k: "lit", type: { k: "string" }, value: "y" } }] });
    assert.match(cascade[0], /type string sans représentation de taille fixe/);
    assert.match(cascade[1], /`s` dépend d'une instruction non traduite/);
  });

  it("plafond d'un Hook : les points d'entrée les plus légers sont gardés, les autres bloqués plutôt que de produire un Hook refusé en entier", () => {
    // 40 points d'entrée lourds (une boucle de 64 tours sur un état struct) : ensemble, bien au-delà de 65 535 instructions
    const heavy = (i: number): PivotModule["entrypoints"][number] => {
      const loop: Stmt = { k: "while", cond: { k: "bin", op: "<", l: { k: "var", name: "i" }, r: { k: "lit", type: { k: "uint", bits: 64 }, value: "64" } }, body: [{ k: "assign", target: { k: "field", of: { k: "mapGet", state: "comptes", key: { k: "caller" } }, name: "solde" }, op: "+", value: { k: "var", name: "i" } }, { k: "assign", target: { k: "var", name: "i" }, op: "+", value: { k: "lit", type: { k: "uint", bits: 64 }, value: "1" } }] };
      return { name: `heavy_${i}`, params: [], body: [{ k: "let", name: "i", type: { k: "uint", bits: 64 }, init: { k: "lit", type: { k: "uint", bits: 64 }, value: "0" } }, loop] };
    };
    const x: PivotModule = { ...carnet(), pivot: PIVOT_VERSION, entrypoints: [...carnet().entrypoints, ...Array.from({ length: 40 }, (_, i) => heavy(i))] };
    const q = generateXrpl(x);
    const over = q.entrypoints.filter((e) => e.todos.some((t) => /plafond d'un Hook dépassé/.test(t)));
    const kept = q.entrypoints.filter((e) => e.ported);
    assert.ok(over.length > 30 && kept.length > 10, JSON.stringify(q.stats));
    // gardés : les plus légers (aucun point d'entrée gardé ne coûte plus qu'un point d'entrée écarté) ; leur somme reste sous le plafond
    assert.ok(Math.max(...kept.map((e) => e.estimate.instructions)) <= Math.min(...over.map((e) => e.estimate.instructions)));
    assert.ok(kept.reduce((a, e) => a + e.estimate.instructions, 0) <= 60_000 && kept.reduce((a, e) => a + e.estimate.bytes, 0) <= 60_000);
    // un point d'entrée bloqué ne compile pas son corps
    assert.match(body(q.files["carnet.hook.c"], over[0].name), /ROLLBACK\(E_NotPorted\);[^]*#if 0/);
  });
});

describe("génération XRPL : structs, le binaire", { skip: ZIG ? false : "PIVOT_ZIG pour compiler" }, () => {
  it("compile ; n'importe que l'API des Hooks ; gardes en tête de boucle, moins de 16 niveaux", () => {
    const c = generateXrpl(carnet()).files["carnet.hook.c"];
    const wasm = buildHook(c, ZIG);
    const mod = new WebAssembly.Module(wasm as BufferSource);
    assert.deepEqual(WebAssembly.Module.exports(mod), [{ name: "hook", kind: "function" }]);
    // toute fonction importée est déclarée par le prélude (une fonction d'exécution comme `memcpy` ou `__multi3` ferait refuser le Hook)
    for (const i of WebAssembly.Module.imports(mod)) assert.ok(i.module === "env" && new RegExp(`extern int(32|64)_t ${i.name}\\(`).test(c), `import étranger : ${i.name}`);
    const i = inspectHook(wasm);
    assert.equal(i.unguarded, 0);
    assert.ok(i.depth < 16, JSON.stringify(i));
    assert.ok(wasm.length < 65_535);
  });

  it("un produit vérifié n'appelle pas `__multi3` (le nœud refuserait le Hook)", () => {
    const m: PivotModule = { ...carnet(), entrypoints: [{ name: "mul", params: [{ name: "a", type: { k: "uint", bits: 64 } }, { name: "b", type: { k: "uint", bits: 64 } }], returns: { k: "uint", bits: 64 }, body: [{ k: "return", value: { k: "bin", op: "*", l: { k: "var", name: "a" }, r: { k: "var", name: "b" } } }] }] };
    const wasm = buildHook(generateXrpl(m).files["carnet.hook.c"], ZIG);
    assert.ok(!WebAssembly.Module.imports(new WebAssembly.Module(wasm as BufferSource)).some((i) => i.name.startsWith("__")));
  });
});

/** Joue le scénario sur la référence et sur le nœud ; rend les écarts sur ce qu'un Hook laisse observer. */
async function differences(m: PivotModule, sc: Scenario) {
  const ref = await runOnVm(m, sc);
  const run = await runOnXahau(m, sc, { rpc: RPC!, zig: ZIG });
  const a = observable(m, sc, ref, run.blocked);
  const b = observable(m, sc, run.trace, run.blocked);
  return { diffs: compare(a.trace, b.trace), compared: a.compared, skipped: a.skipped, cutAt: a.cutAt, run, ref };
}

describe("structs : le Hook sur un nœud Xahau, comparé à la machine de référence", { skip: RPC && ZIG ? false : "PIVOT_XAHAU_RPC et PIVOT_ZIG pour l'essayer sur un nœud", timeout: 900_000 }, () => {
  it("carnet : 57 étapes identiques (réussites, refus, valeurs renvoyées, état relu), pièges de relecture compris", async () => {
    const r = await differences(carnet(), carnetScenario);
    assert.deepEqual(r.diffs, []);
    assert.deepEqual([r.compared, r.skipped, r.cutAt], [57, 1, undefined]);
    // les pièges ont bien été joués : mêmes valeurs que la référence, lues sur le nœud
    const got = (step: string) => r.run.trace.filter((t) => t.step.includes(step)).map((t) => t.error ?? t.returned);
    // (essayé à la main : sans chacune des quatre règles de péremption — écriture par une autre clé, variable de
    // clé modifiée, écriture dans une branche, tour de boucle — l'un de ces appels rend une autre valeur sur le nœud)
    assert.deepEqual(got("→ alias("), ["8008", "8009"]);
    assert.deepEqual(got("→ walk("), ["9007", "35035"]);
    assert.deepEqual(got("→ branch("), ["9009", "9003", "7007"]);
    assert.deepEqual(got("→ spin("), ["4015007", "7014007", "7000007"]);
    assert.deepEqual(got("→ bump_all("), ["238", "0", "RecordMissing"]);
    assert.deepEqual(got("→ get_config("), ["NotPorted"]);
  });

  // Scénario écrit ici pour `tally` (09-solana-native-reader, une table de structs par adresse) : son dépôt
  // n'en a pas en fichier. Dépôt de loyer joint, cosignature du propriétaire, plafond, remise à zéro.
  const TALLY: Scenario = {
    name: "tally : compte ouvert, additions signées ou cosignées, plafond, remise à zéro",
    accounts: { t1: 5000000, alice: 0, bob: 0 },
    steps: [
      { call: "open", from: "alice", args: { tally: "@t1", owner: "@alice" } },
      { call: "create_account", from: "t1", args: { space: 53 }, value: 1000 },
      { call: "create_account", from: "t1", args: { space: 53 }, value: 1259760 },
      { call: "create_account", from: "t1", args: { space: 53 }, value: 1259760 },
      { call: "open", from: "alice", args: { tally: "@t1", owner: "@alice" } },
      { call: "open", from: "alice", args: { tally: "@t1", owner: "@alice" } },
      { read: "tallys", key: "@t1" },
      { call: "add", from: "alice", args: { tally: "@t1", owner: "@alice", amount: 5 } },
      { call: "add", from: "bob", args: { tally: "@t1", owner: "@alice", amount: 7 } },
      { call: "add", from: "bob", args: { tally: "@t1", owner: "@alice", amount: 7 }, signers: ["alice"] },
      { call: "add", from: "bob", args: { tally: "@t1", owner: "@bob", amount: 7 } },
      { call: "add", from: "alice", args: { tally: "@t1", owner: "@alice", amount: 2000 } },
      { call: "add", from: "alice", args: { tally: "@bob", owner: "@alice", amount: 1 } },
      { read: "tallys", key: "@t1" },
      { call: "reset", from: "alice", args: { tally: "@t1", owner: "@alice", confirm: false } },
      { read: "tallys", key: "@t1" },
      { call: "reset", from: "alice", args: { tally: "@t1", owner: "@alice", confirm: true } },
      { read: "tallys", key: "@t1" },
      { read: "tallys", key: "@bob" },
      { read: "account_lamports", key: "@t1" },
    ],
  };

  // Contrats des lecteurs voisins, avec le scénario que le dépôt du lecteur compare déjà à son propre juge
  // (scénarios sans date ni jeton : l'heure d'un nœud ne se règle pas, et un jeton demande des trustlines).
  // Les trois premiers avaient des points d'entrée bloqués par les seuls structs ; les deux derniers
  // passaient déjà et gardent ici la relecture d'état (mémoire des entrées lues) sous contrôle.
  const CORPUS: [language: string, example: string, scenario: string | Scenario][] = [
    ["cosmwasm", "counter", "11-cosmwasm-reader/test/scenarios/counter.json"],
    ["solana-native", "tally", TALLY],
    // SPL Token : 13 points d'entrée sur 28 tiennent dans le plafond d'un Hook ; la comparaison s'arrête au premier appel bloqué
    ["solana-native", "spl-token", "09-solana-native-reader/test/scenarios/spl_token.json"],
    ["solana-native", "spl-token", "09-solana-native-reader/test/scenarios/spl_multisig.json"],
    ["solidity", "GridDuel", "08-evm-reader/test/scenarios/grid_duel.json"],
    ["near", "counter", "12-near-reader/test/scenarios/counter.json"],
    ["near", "donation-jar", "12-near-reader/test/scenarios/donation-jar.json"],
    ["soroban", "counter", "13-soroban-reader/test/scenarios/counter.json"],
  ];
  for (const [language, example, file] of CORPUS)
    it(`${language}/${example}${typeof file === "string" ? ` (${path.basename(file, ".json")})` : ""} : le scénario du lecteur, sur le nœud comme sur la référence`, async (t) => {
      const ex = discoverExamples().find((e) => e.language === language && e.name === example);
      if (!ex || (typeof file === "string" && !fs.existsSync(path.join(ROOT, file)))) return t.skip("lecteur ou scénario absent de cette machine");
      const read = readExample(ex, fs.mkdtempSync(path.join(os.tmpdir(), "pivot-xrpl-struct-")));
      assert.equal(read.failure, undefined);
      const sc = typeof file === "string" ? (JSON.parse(fs.readFileSync(path.join(ROOT, file), "utf8")) as Scenario) : file;
      const r = await differences(read.modules[0], sc);
      if (r.diffs.length) t.diagnostic(JSON.stringify({ diffs: r.diffs, ref: r.ref.map((x) => `${x.step} => ${x.error ?? JSON.stringify(x.read ?? x.returned ?? "ok")}`) }, null, 1));
      t.diagnostic(`${r.compared} étape(s) comparée(s) sur ${sc.steps.length}, ${r.skipped} lecture(s) bloquée(s) retirée(s)${r.cutAt ? `, arrêt à ${r.cutAt} (bloqué)` : ""} ; Hook de ${r.run.wasmBytes} octets, bloqués : ${r.run.blocked.join(", ") || "aucun"}`);
      assert.deepEqual(r.diffs, []);
      assert.ok(r.compared > 0);
    });
});
