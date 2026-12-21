// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur pivot → XRPL (Hook C pour Xahau).
//
// Trois niveaux de vérification du C généré :
// 1. toujours : assertions sur le texte et sur le rapport ;
// 2. si `clang` connaît la cible wasm32 : analyse syntaxique et de types (-fsyntax-only) ;
// 3. si `@yowasp/clang` est installé (ou PIVOT_YOWASP_CLANG=chemin du paquet) : compilation
//    réelle en WASM, puis contrôle des imports (API des Hooks seulement) et de l'export `hook`.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";
import { generateXrpl } from "../src/gen-xrpl.ts";
import { escrow } from "./fixture-escrow.ts";
import { PIVOT_VERSION, type PivotModule } from "../src/ir.ts";
import { validate } from "../src/validate.ts";

const here = import.meta.dirname;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "gen-xrpl-"));

/** Pivot d'un exemple Solana, produit par le lecteur de 05-solana-to-evm-porter. */
function solanaPivot(name: string): PivotModule {
  const root = path.join(here, "../../05-solana-to-evm-porter");
  const out = path.join(tmp, `${name}.pivot.json`);
  execFileSync(process.execPath, [path.join(root, "src/cli.ts"), "pivot", path.join(root, `examples/${name}/programs/${name}`), "-o", out], { stdio: "pipe" });
  return JSON.parse(fs.readFileSync(out, "utf8")) as PivotModule;
}

function cFile(files: Record<string, string>): string {
  const k = Object.keys(files).find((f) => f.endsWith(".hook.c"));
  assert.ok(k, "fichier .hook.c attendu");
  return files[k];
}

/** Corps C d'un point d'entrée. */
function epBody(c: string, name: string): string {
  const m = c.match(new RegExp(`EP_FN int64_t ep_${name}\\(uint32_t reserved\\) \\{\\n([\\s\\S]*?)\\n\\}\\n`));
  assert.ok(m, `point d'entrée ${name} introuvable`);
  return m[1];
}

// ───────────────────────────── chaînes d'outils (facultatives)

const clangOk = (() => {
  const f = path.join(tmp, "probe.c");
  fs.writeFileSync(f, "#include <stdint.h>\nint64_t hook(uint32_t r) { return r; }\n");
  return spawnSync("clang", ["--target=wasm32-unknown-unknown", "-fsyntax-only", f], { stdio: "pipe" }).status === 0;
})();

function syntaxCheck(name: string, c: string): void {
  const f = path.join(tmp, `${name}.hook.c`);
  fs.writeFileSync(f, c);
  const r = spawnSync("clang", ["--target=wasm32-unknown-unknown", "-fsyntax-only", "-Wall", "-Wextra", "-Werror", "-Wno-unused", f], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
}

type Clang = (args: string[], files: Record<string, string>, opts: object) => Promise<Record<string, Uint8Array>>;
async function loadYowasp(): Promise<Clang | undefined> {
  const tries = ["@yowasp/clang", ...(process.env.PIVOT_YOWASP_CLANG ? [pathToFileURL(path.join(process.env.PIVOT_YOWASP_CLANG, "gen/bundle.js")).href] : [])];
  for (const t of tries) {
    try {
      const mod = (await import(t)) as { commands: { clang: Clang } };
      return mod.commands.clang;
    } catch {
      /* non installé */
    }
  }
  return undefined;
}

/** Fonctions de l'API des Hooks que le code généré a le droit d'importer. */
const HOOK_API = new Set(["_g", "accept", "rollback", "hook_account", "hook_param", "otxn_type", "otxn_field", "otxn_param", "state", "state_set", "util_sha512h", "util_keylet", "slot_set", "ledger_last_time", "ledger_seq", "etxn_reserve", "etxn_details", "etxn_fee_base", "emit", "float_set", "float_int", "float_compare", "float_sto", "float_sto_set", "trace", "trace_num"]);

async function wasmCheck(clang: Clang, c: string): Promise<void> {
  const out = await clang(["--target=wasm32-unknown-unknown", "-O2", "-nostdlib", "-fno-builtin", "-Wl,--no-entry", "-Wl,--export=hook", "-Wl,--allow-undefined", "-o", "h.wasm", "h.c"], { "h.c": c }, { stdout: null, stderr: null });
  const mod = new WebAssembly.Module(out["h.wasm"] as BufferSource);
  for (const i of WebAssembly.Module.imports(mod)) {
    assert.equal(i.module, "env");
    assert.ok(i.kind === "function" && HOOK_API.has(i.name), `import interdit : ${i.name} (memcpy/memset = code non accepté par SetHook)`);
  }
  assert.ok(WebAssembly.Module.exports(mod).some((e) => e.name === "hook" && e.kind === "function"));
}

// ───────────────────────────── tests

describe("génération XRPL : séquestre natif", () => {
  const m = escrow();
  const r = generateXrpl(m);
  const c = cFile(r.files);

  it("renvoie le Hook C, son manifeste et le rapport de portage", () => {
    assert.deepEqual(validate(m), []);
    assert.deepEqual(Object.keys(r.files).sort(), ["native_escrow.PORTAGE.md", "native_escrow.hook.c", "native_escrow.hook.json"]);
    const manifest = JSON.parse(r.files["native_escrow.hook.json"]);
    assert.equal(manifest.network, "xahau");
    assert.deepEqual(manifest.entrypoints.map((e: { name: string; ep: number; transaction: string }) => [e.name, e.ep, e.transaction]), [["escrow_create", 0, "Payment"], ["escrow_finish", 1, "Invoke"], ["escrow_cancel", 2, "Invoke"]]);
    // marqueur(1) + payer(20) + payee(20) + amount(32) + finish_after(8)
    assert.equal(manifest.state[0].bytes, 81);
  });

  it("caller = signataire de la transaction, now = temps du ledger (époque Ripple → Unix)", () => {
    assert.match(c, /otxn_field\(\(uint32_t\)g_caller, 20, sfAccount\)/);
    assert.match(epBody(c, "escrow_create"), /key_escrow\(_k\d+, g_caller, v_seq\)/);
    assert.match(epBody(c, "escrow_finish"), /ledger_last_time\(\) \+ 946684800LL/);
  });

  it("monnaie native : montant du Payment à l'entrée, paiement émis à la sortie", () => {
    const create = epBody(c, "escrow_create");
    assert.doesNotMatch(create, /if \(g_pay == 1\) ROLLBACK\(E_NotPayable\)/); // payable
    assert.match(create, /WR64\(\(_r\d+ \+ 41\) \+ 24, g_value\)/); // amount = value, sur 64 bits
    const finish = epBody(c, "escrow_finish");
    assert.match(finish, /if \(g_pay == 1\) ROLLBACK\(E_NotPayable\)/);
    assert.match(finish, /etxn_reserve\(1\)/);
    assert.match(finish, /_pay_native\(v_payee, _amt\d+\)/);
    // paiement partiel refusé avant tout point d'entrée
    assert.match(c, /tfPartialPayment\)\) \{ rollback\(E_PartialPayment\)/);
  });

  it("records → état du Hook : clé SHA-512Half, existence, suppression", () => {
    assert.match(c, /static const uint8_t KL_escrow_0\[32\] = "escrow";/);
    assert.match(c, /INLINE void key_escrow\(uint8_t\* out, const uint8_t\* v_payer, uint64_t v_seq\)/);
    assert.match(c, /util_sha512h\(\(uint32_t\)out, 32/);
    const create = epBody(c, "escrow_create");
    assert.match(create, /if \(state\(\(uint32_t\)_r\d+, 81, \(uint32_t\)_k\d+, 32\) >= 0\) ROLLBACK\(E_AlreadyExists\)/);
    assert.match(create, /state_set\(\(uint32_t\)_r\d+, 81, \(uint32_t\)_k\d+, 32\) != 81\) ROLLBACK\(E_StateWriteFailed\)/);
    const finish = epBody(c, "escrow_finish");
    assert.match(finish, /== 81\)\) ROLLBACK\(E_NotFound\)/);
    assert.match(finish, /state_set\(0, 0, \(uint32_t\)_k\d+, 32\)/);
    // la suppression précède le paiement, comme dans le pivot
    assert.ok(finish.indexOf("state_set(0, 0") < finish.indexOf("_pay_native"));
  });

  it("erreurs → rollback avec le code d'origine", () => {
    assert.match(c, /#define E_TooEarly \(uint32_t\)"TooEarly", 8, 1LL/);
    assert.match(epBody(c, "escrow_finish"), /ROLLBACK\(E_TooEarly\)/);
  });

  it("un élément opaque bloque le point d'entrée (rollback NotPorted en première instruction)", () => {
    assert.match(epBody(c, "escrow_cancel"), /^\s*ROLLBACK\(E_NotPorted\);/);
    assert.match(epBody(c, "escrow_cancel"), /TODO\(port\) \[xrpl\]/);
    assert.deepEqual(r.entrypoints.map((e) => [e.name, e.ported]), [["escrow_create", true], ["escrow_finish", true], ["escrow_cancel", false]]);
    assert.match(r.files["native_escrow.PORTAGE.md"], /\*\*2\/3 point\(s\) d'entrée traduits sans TODO\.\*\*/);
  });

  it("signale les écarts de modèle (Xahau ≠ XRPL, sorties non atomiques)", () => {
    const w = r.warnings.join("\n");
    assert.match(w, /XAH/);
    assert.match(w, /NON atomiques/);
  });

  it("le C est valide pour wasm32", { skip: clangOk ? false : "clang sans cible wasm32" }, () => syntaxCheck("native_escrow", c));
});

describe("génération XRPL : programmes Solana (counter, vault)", { skip: !fs.existsSync(path.join(here, "../../05-solana-to-evm-porter/src/cli.ts")) && "dépôt lecteur 05-solana-to-evm-porter absent à côté de ce dossier" }, () => {
  const counter = solanaPivot("counter");
  const vault = solanaPivot("vault");

  it("counter : 5/5 points d'entrée, arithmétique vérifiée, events en trace", () => {
    const r = generateXrpl(counter);
    const c = cFile(r.files);
    assert.equal(r.entrypoints.filter((e) => e.ported).length, 5);
    assert.match(c, /#define C_MAX_STEP \(\(uint64_t\)\(1000ULL\)\)/);
    assert.match(c, /#define E_Overflow \(uint32_t\)"Overflow", 8, 6000LL/);
    assert.match(epBody(c, "increment"), /_uadd\(RD64\(_r\d+ \+ 21\), _n\d+, E_Overflow\)/);
    assert.match(epBody(c, "increment"), /if \(!EQ20\(\(_r\d+ \+ 1\), v_authority\)\) ROLLBACK\(E_Unauthorized\)/);
    assert.match(epBody(c, "add"), /if \(!\(v_amount <= C_MAX_STEP\)\) ROLLBACK\(E_StepTooLarge\)/);
    assert.match(epBody(c, "initialize"), /trace\(SBUF\("event CounterInitialized"\), 0, 0, 0\)/);
    assert.doesNotMatch(c, /_emit_payment/); // aucun transfert : pas de code d'émission
  });

  it("vault : jetons fongibles → IOU (émetteur = adresse du jeton, CUR/DEC à l'installation)", () => {
    const r = generateXrpl(vault);
    const c = cFile(r.files);
    assert.equal(r.entrypoints.filter((e) => e.ported).length, 4);
    const dep = epBody(c, "deposit");
    assert.match(dep, /if \(!EQ20\(v_owner, g_caller\)\) ROLLBACK\(E_TransferFromThirdParty\)/);
    assert.match(dep, /_iou_in\(\(_r\d+ \+ 1\), _amt\d+\)/);
    assert.doesNotMatch(dep, /if \(g_pay == 2\) ROLLBACK\(E_NotPayable\)/);
    assert.match(epBody(c, "withdraw"), /_pay_iou\(v_owner, \(_r\d+ \+ 1\), _amt\d+\)/);
    assert.match(epBody(c, "close_vault"), /if \(g_pay == 2\) ROLLBACK\(E_NotPayable\)/);
    const manifest = JSON.parse(r.files["vault.hook.json"]);
    assert.deepEqual(manifest.installParameters.map((p: { key: string }) => p.key), ["CUR", "DEC"]);
    assert.equal(manifest.entrypoints[1].attach, "iou");
    assert.match(r.warnings.join("\n"), /ÉMETTEUR/);
  });

  it("vault avec fungible: \"todo\" : les transferts de jetons deviennent des TODO bloquants", () => {
    const r = generateXrpl(vault, { fungible: "todo" });
    assert.deepEqual(r.entrypoints.map((e) => [e.name, e.ported]), [["initialize_vault", true], ["deposit", false], ["withdraw", false], ["close_vault", true]]);
    assert.match(epBody(cFile(r.files), "deposit"), /^\s*ROLLBACK\(E_NotPorted\);/);
  });

  it("le C est valide pour wasm32", { skip: clangOk ? false : "clang sans cible wasm32" }, () => {
    syntaxCheck("counter", cFile(generateXrpl(counter).files));
    syntaxCheck("vault", cFile(generateXrpl(vault).files));
    syntaxCheck("vault_todo", cFile(generateXrpl(vault, { fungible: "todo" }).files));
  });

  it("compile en WASM sans import étranger à l'API des Hooks", async (t) => {
    const clang = await loadYowasp();
    if (!clang) return t.skip("@yowasp/clang non installé (npm i @yowasp/clang, ou PIVOT_YOWASP_CLANG=…)");
    for (const m of [escrow(), counter, vault]) await wasmCheck(clang, cFile(generateXrpl(m).files));
  });
});

describe("génération XRPL : ne jamais deviner", () => {
  const base = (): PivotModule => ({ pivot: PIVOT_VERSION, name: "edge", source: { chain: "evm" }, types: [], state: [], keyFns: [], events: [], errors: [{ name: "Nope" }], consts: [], notes: [], warnings: [], entrypoints: [] });
  const todos = (m: PivotModule): string => generateXrpl(m).entrypoints[0].todos.join(" | ");

  it("entier qui dépasse 64 bits, chaîne, retour d'adresse → TODO bloquant", () => {
    const m = base();
    m.entrypoints = [
      { name: "big", params: [{ name: "x", type: { k: "uint", bits: 256 } }], body: [{ k: "require", cond: { k: "bin", op: "<", l: { k: "var", name: "x" }, r: { k: "lit", type: { k: "uint", bits: 256 }, value: "340282366920938463463374607431768211456" } }, error: "Nope" }] },
      { name: "text", params: [{ name: "label", type: { k: "string" } }], body: [] },
      { name: "who", params: [], view: true, returns: { k: "address" }, body: [{ k: "return", value: { k: "caller" } }] },
    ];
    const r = generateXrpl(m);
    assert.deepEqual(r.entrypoints.map((e) => e.ported), [false, false, false]);
    assert.match(r.entrypoints[0].todos.join(), /dépasse 64 bits/);
    assert.match(r.entrypoints[1].todos.join(), /type string/);
    assert.match(r.entrypoints[2].todos.join(), /valeur de retour address/);
    if (clangOk) syntaxCheck("edge", cFile(r.files));
  });

  it("un paramètre uint256 est accepté tant qu'il tient sur 64 bits (sinon rollback)", () => {
    const m = base();
    m.entrypoints = [{ name: "big", params: [{ name: "x", type: { k: "uint", bits: 256 } }], returns: { k: "uint", bits: 256 }, body: [{ k: "return", value: { k: "bin", op: "+", l: { k: "var", name: "x" }, r: { k: "lit", type: { k: "uint", bits: 256 }, value: "1" } } }] }];
    const r = generateXrpl(m);
    const b = epBody(cFile(r.files), "big");
    assert.equal(r.entrypoints[0].ported, true);
    assert.match(b, /if \(RD64\(_p0 \+ 0\) != 0\) ROLLBACK\(E_BadParameter\)/);
    assert.match(b, /_finish_code\("big", \(int64_t\)\(_uadd\(v_x, 1ULL, E_ArithmeticOverflow\)\)\)/);
    if (clangOk) syntaxCheck("edge2", cFile(r.files));
  });

  it("enregistrement de plus de 256 octets, prélèvement d'un tiers, balance → refusés ou gardés", () => {
    const m = base();
    m.types = [{ kind: "struct", name: "Big", fields: Array.from({ length: 9 }, (_, i) => ({ name: `f${i}`, type: { k: "bytes32" } as const })) }];
    m.state = [{ name: "big", layout: "records", value: { k: "named", name: "Big" } }];
    const k = { k: "var", name: "k" } as const;
    m.entrypoints = [{ name: "touch", params: [{ name: "k", type: { k: "bytes32" } }], body: [{ k: "create", state: "big", key: k }] }];
    assert.match(todos(m), /dépasse la valeur d'état maximale d'un Hook \(256 octets\)/);

    const m2 = base();
    m2.entrypoints = [{ name: "bal", params: [], body: [{ k: "require", cond: { k: "bin", op: ">", l: { k: "call", fn: "balance", args: [], asset: { kind: "native" } }, r: { k: "lit", type: { k: "uint", bits: 256 }, value: "0" } }, error: "Nope" }] }];
    assert.match(todos(m2), /lecture d'un solde/);

    // prélever un tiers : impossible sans sa signature → garde à l'exécution, pas de devinette
    const m3 = base();
    m3.entrypoints = [{ name: "pull", params: [{ name: "from", type: { k: "address" } }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "address", expr: { k: "var", name: "from" } }, to: { k: "contract" }, amount: { k: "value" } }] }];
    const r3 = generateXrpl(m3);
    assert.equal(r3.entrypoints[0].ported, true);
    assert.match(epBody(cFile(r3.files), "pull"), /if \(!EQ20\(v_from, g_caller\)\) ROLLBACK\(E_TransferFromThirdParty\)/);
  });
});
