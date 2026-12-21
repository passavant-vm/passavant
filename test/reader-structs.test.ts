// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Les contrats des lecteurs voisins (11-cosmwasm-reader, 12-near-reader, 13-soroban-reader, 14-ton-reader,
// 07-xrpl-to-evm-porter) que le compilateur de programmes bloquait pour une struct locale ou des octets de
// longueur variable : lus par leur lecteur, compilés, joués avec le scénario de ce lecteur sur la machine de
// référence et sur l'interpréteur EVM en mémoire — même trace.
// Un lecteur absent de cette machine : le cas est sauté.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { compileProgram } from "../src/bytecode.ts";
import type { PivotModule } from "../src/ir.ts";
import { runOnHost } from "../src/run-evm.ts";
import { compare, runOnVm, type Scenario, type Step } from "../src/scenario.ts";
import { discoverExamples, readExample } from "../src/translation-matrix.ts";
import { LONG_BYTES } from "./fixture-structs.ts";

const ROOT = new URL("../../", import.meta.url).pathname;
const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-reader-structs-"));
after(() => fs.rmSync(work, { recursive: true, force: true }));

const examples = discoverExamples();
/** Module pivot d'un exemple de lecteur, ou undefined si le lecteur n'est pas là. */
function read(language: string, name: string, module?: string): PivotModule | undefined {
  const ex = examples.find((e) => e.language === language && e.name === name);
  if (!ex) return undefined;
  const r = readExample(ex, work);
  return module ? r.modules.find((m) => m.name === module) : r.modules[0];
}

/** Scénario d'un lecteur. Une lecture écrite `"key": ["fn", …]` y est remise sous la forme `{ "key": ["fn", …] }` que les pilotes attendent. */
function scenarioOf(file: string, m: PivotModule): Scenario {
  const sc = JSON.parse(fs.readFileSync(path.join(ROOT, file), "utf8")) as Scenario;
  for (const s of sc.steps) if ("read" in s && Array.isArray(s.key) && m.keyFns.some((k) => k.name === (s.key as unknown[])[0])) s.key = { key: s.key as [string, ...number[]] };
  return sc;
}

/** Joue le scénario sans les appels aux points d'entrée encore bloqués (la référence les exécuterait, l'interpréteur répond NotPorted). */
async function sameTrace(m: PivotModule, sc: Scenario, blocked: string[]): Promise<number> {
  const steps = sc.steps.filter((s) => !("call" in s) || !blocked.includes(s.call));
  const kept = { ...sc, steps };
  const ref = await runOnVm(m, kept);
  assert.deepEqual(compare(ref, (await runOnHost(m, structuredClone(kept))).trace), []);
  return ref.filter((t) => t.ok === true).length;
}

/** [langue, exemple, scénario, points d'entrée désormais compilés, points d'entrée encore bloqués à l'écriture de cet essai] */
const CASES: [string, string, string, string[], string[]][] = [
  ["cosmwasm", "counter", "11-cosmwasm-reader/test/scenarios/counter.json", ["instantiate", "increment", "decrement", "add", "reset", "set_step", "transfer_ownership", "get_count", "is_owner"], ["get_config"]],
  ["cosmwasm", "escrow", "11-cosmwasm-reader/test/scenarios/escrow.json", ["create", "release", "refund"], ["get_escrow"]],
  ["cosmwasm", "vault", "11-cosmwasm-reader/test/scenarios/vault.json", ["instantiate", "deposit", "withdraw", "move", "set_paused", "balance"], []],
  ["near", "escrow", "12-near-reader/test/scenarios/escrow.json", ["release", "refund"], ["get_deal"]],
  ["soroban", "escrow", "13-soroban-reader/test/scenarios/escrow.json", ["release", "refund"], []],
  ["func", "counter", "14-ton-reader/test/scenarios/counter.json", [], ["get_status"]],
  ["func", "escrow", "14-ton-reader/test/scenarios/escrow.json", [], ["get_escrow"]],
];

describe("contrats des lecteurs : structs locales et octets, sur l'interpréteur EVM", () => {
  for (const [language, name, file, compiled, blocked] of CASES) {
    const present = examples.some((e) => e.language === language && e.name === name) && fs.existsSync(path.join(ROOT, file));
    it(`${language}/${name} : compilé, même trace que la machine de référence`, { timeout: 600_000, skip: !present && "lecteur ou scénario absent de cette machine" }, async () => {
      const m = read(language, name)!;
      assert.ok(m, "le lecteur n'a rien rendu");
      const p = compileProgram(m);
      for (const e of compiled) assert.equal(p.entries.find((x) => x.name === e)?.blocked, false, `${e} : ${p.entries.find((x) => x.name === e)?.reason}`);
      // ce qui reste bloqué : une struct de plusieurs mots renvoyée par un point d'entrée, ou ce que le lecteur n'a pas lu
      for (const e of blocked) {
        const x = p.entries.find((y) => y.name === e);
        if (x?.blocked) assert.match(x.reason ?? "", /en valeur renvoyée d'un point d'entrée : \d+ mots|non traduit par le lecteur/);
      }
      const sc = scenarioOf(file, m);
      for (const e of compiled) assert.ok(sc.steps.some((s) => "call" in s && s.call === e), `${e} n'est pas appelé par le scénario du lecteur`);
      assert.ok((await sameTrace(m, sc, p.stats.blockedNames)) > 0);
    });
  }

  // XRPL : pas de scénario en fichier pour ces modules. Le lecteur évolue : quand `escrow_create` ne fait que ranger
  // la condition (des octets) et en lire la longueur, il se compile et tout le scénario est joué ; quand il en lit
  // les octets un à un (contrôle du format DER), il reste bloqué — la machine n'a pas d'instruction pour cela —
  // et seul `escrow_cancel`, qui supprime un enregistrement dont un champ est `bytes`, est joué.
  const escrowSteps = (create: boolean): Step[] => [
    ...(create
      ? ([
          { call: "escrow_create", from: "alice", value: 1000, at: 10, args: { destination: "@bob", token: "@0", amount: 1000, condition: LONG_BYTES.toUpperCase().replace("0X", "0x"), finish_after: 0, cancel_after: 1000 } },
          { call: "escrow_create", from: "alice", value: 1000, at: 10, args: { destination: "@bob", token: "@0", amount: 1000, condition: "0x", finish_after: 0, cancel_after: 1000 } },
          { call: "escrow_create", from: "alice", value: 200, at: 10, args: { destination: "@bob", token: "@0", amount: 200, condition: "0x", finish_after: 100, cancel_after: 1000 } },
        ] as Step[])
      : []),
    { read: "escrow", key: { key: ["escrow", "@alice", 1] } },
    { read: "escrow", key: { key: ["escrow", "@alice", 2] } },
    { call: "escrow_cancel", from: "bob", at: 500, args: { owner: "@alice", offer_sequence: 1 } },
    { call: "escrow_cancel", from: "bob", at: 2000, args: { owner: "@alice", offer_sequence: 1 } },
    { call: "escrow_cancel", from: "bob", at: 2000, args: { owner: "@alice", offer_sequence: 1 } },
    { read: "escrow", key: { key: ["escrow", "@alice", 1] } },
    { call: "escrow_cancel", from: "bob", at: 2000, args: { owner: "@alice", offer_sequence: 2 } },
  ];
  for (const [name, module] of [["dareskro-xrpl", "dareskro"], ["xrpl-dev-portal", "xrpl_dev_portal"]]) {
    it(`xrpl/${name} : escrow dont la condition est une suite d'octets, même trace que la machine de référence`, { timeout: 600_000, skip: !examples.some((e) => e.language === "xrpl" && e.name === name) && "lecteur absent de cette machine" }, async () => {
      const m = read("xrpl", name, module)!;
      assert.ok(m, "le lecteur n'a rien rendu");
      const p = compileProgram(m);
      const entry = (e: string) => p.entries.find((x) => x.name === e)!;
      assert.equal(entry("escrow_cancel").blocked, false, entry("escrow_cancel").reason);
      if (entry("escrow_create").blocked) assert.match(entry("escrow_create").reason ?? "", /indexation d'octets/);
      const steps = () => escrowSteps(!entry("escrow_create").blocked);
      const sc: Scenario = { name: "escrow à condition", accounts: { alice: 5000, bob: 0 }, steps: steps() };
      const ref = await runOnVm(m, sc);
      assert.deepEqual(compare(ref, (await runOnHost(m, { ...sc, steps: steps() })).trace), []);
    });
  }
});
