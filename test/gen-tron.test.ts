// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tests du générateur Tron (Solidity pour la TVM). La chaîne d'outils est optionnelle :
//   PIVOT_TRON=1 [PIVOT_TRON_HOME=/tmp/pivot-tron-app] node --test test/gen-tron.test.ts
// Avec le drapeau : les contrats générés sont compilés par tron-solc (tronbox embarqué, hors
// ligne, jamais de réseau). Sans drapeau, cet essai est sauté.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import { generateTron } from "../src/gen-tron.ts";
import { validate } from "../src/validate.ts";
import { compteur, soldes } from "./fixture-petit.ts";
import { calc } from "./corpus.ts";

const tools = process.env.PIVOT_TRON === "1";
const T = { timeout: 3_600_000, skip: tools ? false : "PIVOT_TRON=1 pour compiler avec tron-solc" };
const home = process.env.PIVOT_TRON_HOME ?? "/tmp/pivot-tron-app";

/** Compile un projet généré avec tron-solc via tronbox (hors ligne). */
function tronCompile(files: Record<string, string>, dir: string): string | undefined {
  const tronbox = path.join(home, "node_modules/.bin/tronbox");
  if (!fs.existsSync(tronbox)) return `tronbox introuvable : ${tronbox}`;
  fs.rmSync(dir, { recursive: true, force: true });
  for (const [f, c] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), c);
  }
  fs.writeFileSync(path.join(dir, "tronbox-config.js"), files["tronbox-config.js"]!);
  const r = spawnSync(tronbox, ["compile", "--config", "tronbox-config.js", "--network", "local"], {
    cwd: dir, encoding: "utf8", maxBuffer: 32 << 20, timeout: 600_000,
    env: { ...process.env, TRONBOX_NO_ANALYTICS: "1" },
  });
  if (r.error) return `tronbox n'a pas pu être lancé : ${r.error.message}`;
  const out = `${r.stdout ?? ""}\n${r.stderr ?? ""}`;
  return r.status === 0 && /Compiled successfully/.test(out) ? undefined : out.slice(-4000);
}

describe("génération Tron (Solidity/TVM)", () => {
  it("compteur : pragma 0.8, contrat nommé, en-tête de provenance", () => {
    const m = compteur();
    assert.deepEqual(validate(m), []);
    const p = generateTron(m);
    const sol = p.files[`contracts/${p.contractName}.sol`]!;
    assert.match(sol, /pragma solidity \^0\.8\.0;/);
    assert.match(sol, /contract compteur/);
    assert.match(sol, /TVM \(Tron\)/);
    assert.ok(p.files["PORTING_NOTES.md"]);
  });

  it("compilé pour de vrai par tron-solc (hors ligne) sur les fixtures autonomes", T, () => {
    const cases: [string, () => Parameters<typeof generateTron>[0]][] = [
      ["compteur", compteur],
      ["soldes", soldes],
      ["calculs", calc],
    ];
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-tron-gen-"));
    try {
      for (const [name, build] of cases) {
        const err = tronCompile(generateTron(build()).files, path.join(work, name));
        assert.equal(err, undefined, `${name} refusé par tron-solc :\n${err}`);
      }
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  });
});
