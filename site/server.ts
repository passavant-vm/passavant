#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Site local pour développeurs :  node site/server.ts  puis http://127.0.0.1:8790
//
// On y colle le code d'un contrat (Solidity, Anchor, Rust natif Solana, Odra/Casper, Aiken) ;
// le serveur le fait lire par le lecteur de sa chaîne (dépôts voisins, 05 à 10), puis produit
// avec les générateurs d'ici : le format pivot, le programme pour les interpréteurs en chaîne,
// et la traduction vers chaque chaîne cible. Tout se passe sur cette machine (écoute sur
// 127.0.0.1 seulement) ; rien n'est envoyé ailleurs, rien n'est déployé.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { compileProgram } from "../src/bytecode.ts";
import { generateAiken } from "../src/gen-aiken.ts";
import { generateAnchor } from "../src/gen-anchor.ts";
import { generateCosmwasm } from "../src/gen-cosmwasm.ts";
import { generateNear } from "../src/gen-near.ts";
import { generateOdra } from "../src/gen-odra.ts";
import { generateSolidity } from "../src/gen-solidity.ts";
import { generateSoroban } from "../src/gen-soroban.ts";
import { generateTon } from "../src/gen-ton.ts";
import { generateXrpl } from "../src/gen-xrpl.ts";
import { countOpaque, type PivotModule } from "../src/ir.ts";
import { validate } from "../src/validate.ts";

const ROOT = new URL("../../", import.meta.url).pathname;
const MAX_SOURCE = 300_000;

interface Language {
  label: string;
  /** dépôt du lecteur, nom du fichier à écrire, exemple proposé */
  reader: string;
  file: string;
  example: string;
  /** fichiers à écrire à côté (le lecteur Casper veut un projet Rust : Cargo.toml + src/) */
  extra?: Record<string, string>;
}
export const LANGUAGES: Record<string, Language> = {
  solidity: { label: "Solidity (EVM)", reader: "08-evm-reader", file: "Contract.sol", example: "08-evm-reader/examples/Counter.sol" },
  anchor: { label: "Rust Anchor (Solana)", reader: "05-solana-to-evm-porter", file: "lib.rs", example: "05-solana-to-evm-porter/examples/counter/programs/counter/src/lib.rs" },
  "solana-native": { label: "Rust natif (Solana)", reader: "09-solana-native-reader", file: "processor.rs", example: "09-solana-native-reader/examples/tally/processor.rs" },
  casper: { label: "Rust Odra (Casper)", reader: "06-casper-to-evm-porter", file: "src/lib.rs", example: "06-casper-to-evm-porter/examples/odra-owned-token/contract/src/owned_token.rs", extra: { "Cargo.toml": '[package]\nname = "contract"\nversion = "0.1.0"\nedition = "2021"\n' } },
  aiken: { label: "Aiken (Cardano)", reader: "10-cardano-aiken-reader", file: "validator.ak", example: "10-cardano-aiken-reader/examples/tirelire/validators/tirelire.ak" },
};

interface Target {
  key: string;
  label: string;
  files?: Record<string, string>;
  translated?: number;
  total?: number;
  error?: string;
}
export interface Translation {
  ok: boolean;
  error?: string;
  log?: string;
  name?: string;
  entrypoints?: { name: string; params: string[]; payable: boolean; opaque: number }[];
  states?: number;
  warnings?: string[];
  program?: { bytes: number; blocked: string[] } | { error: string };
  targets?: Target[];
  pivot?: string;
}

const message = (e: unknown): string => (e instanceof Error ? e.message : String(e)).slice(0, 600);

/** Lit le code source dans sa langue, puis le traduit vers toutes les cibles. */
export function translate(language: string, source: string): Translation {
  const lang = LANGUAGES[language];
  if (!lang) return { ok: false, error: `langue inconnue : ${language}` };
  if (!source.trim()) return { ok: false, error: "aucun code à lire" };
  if (source.length > MAX_SOURCE) return { ok: false, error: `code trop long (${source.length} caractères, limite ${MAX_SOURCE})` };
  const cli = path.join(ROOT, lang.reader, "src", "cli.ts");
  if (!fs.existsSync(cli)) return { ok: false, error: `lecteur absent de cette machine : ${lang.reader}` };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-site-"));
  try {
    const file = path.join(dir, lang.file);
    const out = path.join(dir, "out.pivot.json");
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, source);
    for (const [name, content] of Object.entries(lang.extra ?? {})) fs.writeFileSync(path.join(dir, name), content);
    const r = spawnSync(process.execPath, [cli, "pivot", file, "-o", out], { encoding: "utf8", timeout: 90_000, cwd: dir });
    const log = `${r.stdout ?? ""}${r.stderr ?? ""}`.split(dir).join("").trim().slice(-2000);
    if (!fs.existsSync(out)) return { ok: false, error: "le lecteur n'a pas pu lire ce code", log };
    const m = JSON.parse(fs.readFileSync(out, "utf8")) as PivotModule;
    const issues = validate(m);
    if (issues.length) return { ok: false, error: `pivot invalide : ${issues.slice(0, 5).map((i) => `${i.where} : ${i.message}`).join(" ; ")}`, log };
    let program: Translation["program"];
    try {
      const p = compileProgram(m);
      program = { bytes: p.code.length / 2 - 1, blocked: p.entries.filter((e) => e.blocked).map((e) => e.name) };
    } catch (e) {
      program = { error: message(e) };
    }
    const project = (key: string, label: string, make: () => { files: Record<string, string>; stats: { entrypoints: number; blocked: number; offchain?: string[] } }): Target => {
      try {
        const p = make();
        return { key, label, files: p.files, total: p.stats.entrypoints, translated: p.stats.entrypoints - p.stats.blocked - (p.stats.offchain?.length ?? 0) };
      } catch (e) {
        return { key, label, error: message(e) };
      }
    };
    const targets: Target[] = [
      (() => {
        try {
          return { key: "evm", label: "EVM (Solidity)", files: { [`${m.name}.sol`]: generateSolidity(m) } };
        } catch (e) {
          return { key: "evm", label: "EVM (Solidity)", error: message(e) };
        }
      })(),
      project("solana", "Solana (Anchor)", () => generateAnchor(m)),
      project("casper", "Casper (Odra)", () => generateOdra(m)),
      project("cardano", "Cardano (Aiken)", () => generateAiken(m)),
      project("xrpl", "XRPL (Hook Xahau)", () => generateXrpl(m)),
      project("cosmos", "Cosmos (CosmWasm)", () => generateCosmwasm(m)),
      project("near", "NEAR (near-sdk)", () => generateNear(m)),
      project("stellar", "Stellar (Soroban)", () => generateSoroban(m)),
      project("ton", "TON (FunC)", () => generateTon(m)),
    ];
    return {
      ok: true,
      log,
      name: m.name,
      entrypoints: m.entrypoints.map((e) => ({ name: e.name, params: e.params.map((p) => p.name), payable: Boolean(e.payable), opaque: countOpaque(e) })),
      states: m.state.length,
      warnings: m.warnings ?? [],
      program,
      targets,
      pivot: JSON.stringify(m, null, 2),
    };
  } catch (e) {
    return { ok: false, error: message(e) };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

export function createSite(): http.Server {
  const page = fs.readFileSync(new URL("./index.html", import.meta.url), "utf8");
  return http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://local");
    const json = (code: number, body: unknown): void => {
      res.writeHead(code, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
      res.end(JSON.stringify(body));
    };
    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(page);
    } else if (req.method === "GET" && url.pathname === "/languages") {
      json(200, Object.entries(LANGUAGES).map(([key, l]) => ({ key, label: l.label, available: fs.existsSync(path.join(ROOT, l.reader, "src", "cli.ts")) })));
    } else if (req.method === "GET" && url.pathname === "/example") {
      const l = LANGUAGES[url.searchParams.get("language") ?? ""];
      const file = l && path.join(ROOT, l.example);
      if (file && fs.existsSync(file)) json(200, { source: fs.readFileSync(file, "utf8") });
      else json(404, { error: "pas d'exemple" });
    } else if (req.method === "POST" && url.pathname === "/translate") {
      let body = "";
      req.on("data", (c: Buffer) => {
        body += c.toString();
        if (body.length > MAX_SOURCE + 10_000) req.destroy();
      });
      req.on("end", () => {
        try {
          const { language, source } = JSON.parse(body) as { language: string; source: string };
          json(200, translate(String(language), String(source ?? "")));
        } catch (e) {
          json(400, { ok: false, error: message(e) });
        }
      });
    } else json(404, { error: "inconnu" });
  });
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/^.*\//, ""))) {
  const port = Number(process.env.PORT ?? 8790);
  createSite().listen(port, "127.0.0.1", () => console.log(`site : http://127.0.0.1:${port}`));
}
