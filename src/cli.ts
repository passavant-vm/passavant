#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// pivot : outils autour du format pivot (validation, génération vers une chaîne cible).
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { countOpaque, type PivotModule } from "./ir.ts";
import { generateAiken } from "./gen-aiken.ts";
import { generateAnchor } from "./gen-anchor.ts";
import { generateOdra } from "./gen-odra.ts";
import { generateSolidity } from "./gen-solidity.ts";
import { generateXrpl } from "./gen-xrpl.ts";
import { generateCompact } from "./gen-compact.ts";
import { validate } from "./validate.ts";

const HELP = `pivot — format pivot commun des outils de portage (Solana, Casper, XRPL, EVM)

Usage :
  pivot validate <fichier.pivot.json>
  pivot gen <cible> <fichier.pivot.json> [-o sortie] [--contract-name N]

Cibles : evm (Solidity 0.8, un fichier)
         casper (projet Odra/Rust, -o = dossier)
         solana (projet Anchor/Rust, -o = dossier)
         xrpl   (Hook Xahau en C, -o = dossier)
         cardano (projet Aiken, -o = dossier)
         midnight (contrat Compact, -o = dossier)
  pivot run <fichier.pivot.json> <scénario.json> [--evm] [--host [--chain avalanche|polygon|xrplevm|rootstock|bnb|hedera|telcoin]] [--casper-host] [--solana-host] [--polkadot-rpc <url>] [--cardano-host]
  pivot compile <fichier.pivot.json> [-o programme.json]

run : joue un scénario sur la machine de référence et affiche la trace ; avec --evm,
      le joue aussi sur une EVM locale (Solidity généré, compilé, déployé) et compare ;
      avec --host, le joue sur l'interpréteur en chaîne (contracts/PivotHost.sol) et compare ;
      avec --casper-host, le joue sur l'interpréteur Casper (casper-host/, demande Rust) et compare ;
      avec --solana-host, le joue sur l'interpréteur Solana (solana-host/, demande cargo-build-sbf) et compare ;
      avec --polkadot-rpc, le joue sur un nœud Polkadot local (PIVOT_RESOLC et PIVOT_SOLC requis ; scénario sans date imposée) ;
      avec --cardano-host, le joue sur l'interpréteur Cardano écrit en Aiken (PIVOT_AIKEN_BIN ou aiken dans le PATH).
compile : compile le pivot en programme pour l'interpréteur en chaîne.
Les lecteurs produisent le pivot : sol2evm pivot <programme> -o x.pivot.json
`;

async function run(pivotFile: string, scenarioFile: string, evm: boolean, host: boolean, casperHost: boolean, solanaHost: boolean, chain = "ethereum", polkadotRpc?: string, cardanoHost = false): Promise<number> {
  const m = JSON.parse(fs.readFileSync(pivotFile, "utf8")) as PivotModule;
  const { compare, runOnVm } = await import("./scenario.ts");
  const sc = JSON.parse(fs.readFileSync(scenarioFile, "utf8"));
  const ref = await runOnVm(m, sc);
  for (const t of ref) process.stdout.write(`${t.ok === false ? "✗" : "✓"} ${t.step}${t.error ? ` → ${t.error}` : ""}${t.read !== undefined ? ` = ${JSON.stringify(t.read)}` : ""}${t.returned !== undefined ? ` ⇒ ${JSON.stringify(t.returned)}` : ""}\n`);
  let early = 0;
  if (polkadotRpc) {
    const { compileForPolkaVM, runOnRpc } = await import("./run-rpc.ts");
    const h = await runOnRpc(m, sc, { url: polkadotRpc, ...compileForPolkaVM(), hostContract: "PivotHostStorage", gasMoney: 10n ** 21n });
    // un vrai nœud impose son heure : la machine de référence est rejouée à l'heure de chaque appel
    const timed = { ...sc, steps: sc.steps.map((st, i) => ("call" in st ? { ...st, at: h.times[i] } : st)) };
    const d = compare(await runOnVm(m, timed), h.trace, { skipAccountNative: true });
    for (const x of d) process.stdout.write(`≠ étape ${x.index + 1} (${x.step}) — ${x.what} : référence ${JSON.stringify(x.reference)}, Polkadot ${JSON.stringify(x.chain)}\n`);
    process.stdout.write(`▶ Interpréteur Polkadot (PolkaVM, nœud ${polkadotRpc}) : ${d.length ? `${d.length} différence(s)` : "identique à la machine de référence"} sur ${ref.length} étapes (soldes natifs des comptes non comparés : gaz)\n`);
    early = d.length;
  }
  if (cardanoHost) {
    const { runOnCardanoHost, CARDANO_TX_LIMITS } = await import("./run-cardano.ts");
    const h = await runOnCardanoHost(m, sc);
    const d = compare(ref, h.trace);
    for (const x of d) process.stdout.write(`≠ étape ${x.index + 1} (${x.step}) — ${x.what} : référence ${JSON.stringify(x.reference)}, interpréteur Cardano ${JSON.stringify(x.chain)}\n`);
    const worst = Math.max(0, ...h.cost.map((c) => Math.max(c.mem / CARDANO_TX_LIMITS.mem, c.cpu / CARDANO_TX_LIMITS.cpu)));
    process.stdout.write(`▶ Interpréteur Cardano (Aiken ; appel le plus cher : ${Math.round(worst * 100)} % de la limite d'une transaction) : ${d.length ? `${d.length} différence(s)` : "identique à la machine de référence"} sur ${ref.length} étapes\n`);
    early += d.length;
  }
  if (!evm && !host && !casperHost && !solanaHost) return early ? 1 : 0;
  const { runOnEvm, runOnHost, EVM_CHAINS } = await import("./run-evm.ts");
  if (!(chain in EVM_CHAINS)) throw new Error(`chaîne EVM ${chain} inconnue (${Object.keys(EVM_CHAINS).join(", ")})`);
  const evmChain = chain as keyof typeof EVM_CHAINS;
  let bad = early;
  if (host) {
    const h = await runOnHost(m, sc, { chain: evmChain });
    const d = compare(ref, h.trace);
    for (const x of d) process.stdout.write(`≠ étape ${x.index + 1} (${x.step}) — ${x.what} : référence ${JSON.stringify(x.reference)}, interpréteur ${JSON.stringify(x.chain)}\n`);
    const gas = h.gas.length ? h.gas.reduce((a, b) => a + b, 0n) / BigInt(h.gas.length) : 0n;
    process.stdout.write(`▶ Interpréteur EVM — ${EVM_CHAINS[evmChain].label} (programme de ${(h.program.code.length - 2) / 2} octets, ${gas} gaz par appel en moyenne) : ${d.length ? `${d.length} différence(s)` : "identique à la machine de référence"} sur ${ref.length} étapes\n`);
    bad += d.length;
  }
  if (casperHost) {
    const { runOnCasperHost } = await import("./run-casper.ts");
    const d = compare(ref, (await runOnCasperHost(m, sc)).trace);
    for (const x of d) process.stdout.write(`≠ étape ${x.index + 1} (${x.step}) — ${x.what} : référence ${JSON.stringify(x.reference)}, interpréteur Casper ${JSON.stringify(x.chain)}\n`);
    process.stdout.write(`▶ Interpréteur Casper (VM de test Odra) : ${d.length ? `${d.length} différence(s)` : "identique à la machine de référence"} sur ${ref.length} étapes\n`);
    bad += d.length;
  }
  if (solanaHost) {
    const { runOnSolanaHost } = await import("./run-solana.ts");
    const h = await runOnSolanaHost(m, sc);
    const d = compare(ref, h.trace);
    for (const x of d) process.stdout.write(`≠ étape ${x.index + 1} (${x.step}) — ${x.what} : référence ${JSON.stringify(x.reference)}, interpréteur Solana ${JSON.stringify(x.chain)}\n`);
    const cu = h.cost.length ? Math.round(h.cost.reduce((a, b) => a + b, 0) / h.cost.length) : 0;
    process.stdout.write(`▶ Interpréteur Solana (LiteSVM, ${cu} unités de calcul par appel en moyenne) : ${d.length ? `${d.length} différence(s)` : "identique à la machine de référence"} sur ${ref.length} étapes\n`);
    bad += d.length;
  }
  if (!evm) return bad ? 1 : 0;
  const diffs = compare(ref, await runOnEvm(m, sc));
  for (const d of diffs) process.stdout.write(`≠ étape ${d.index + 1} (${d.step}) — ${d.what} : référence ${JSON.stringify(d.reference)}, EVM ${JSON.stringify(d.chain)}\n`);
  process.stdout.write(diffs.length ? `▶ EVM : ${diffs.length} différence(s) sur ${ref.length} étapes\n` : `▶ EVM : identique à la machine de référence sur les ${ref.length} étapes\n`);
  return diffs.length + bad ? 1 : 0;
}

function main(): number | Promise<number> {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { evm: { type: "boolean" }, host: { type: "boolean" }, "casper-host": { type: "boolean" }, "solana-host": { type: "boolean" }, chain: { type: "string" }, "polkadot-rpc": { type: "string" }, "cardano-host": { type: "boolean" }, out: { type: "string", short: "o" }, "contract-name": { type: "string" }, help: { type: "boolean", short: "h" } } });
  const [cmd, a, b] = positionals;
  const load = (f: string) => JSON.parse(fs.readFileSync(f, "utf8")) as PivotModule;
  if (values.help || !cmd) {
    process.stdout.write(HELP);
    return values.help ? 0 : 1;
  }
  if (cmd === "compile" && a) {
    return import("./bytecode.ts").then(({ compileProgram }) => {
      const p = compileProgram(load(a));
      if (values.out) fs.writeFileSync(values.out, JSON.stringify(p, null, 2));
      process.stdout.write(`▶ Programme de ${(p.code.length - 2) / 2} octets : ${p.stats.entrypoints - p.stats.blocked}/${p.stats.entrypoints} point(s) d'entrée${p.stats.blocked ? ` ; bloqués (NotPorted) : ${p.stats.blockedNames.join(", ")}` : ""}\n${values.out ? "" : `${p.code}\n`}`);
      return 0;
    });
  }
  if (cmd === "run" && a && b) return run(a, b, !!values.evm, !!values.host, !!values["casper-host"], !!values["solana-host"], values.chain, values["polkadot-rpc"], !!values["cardano-host"]);
  if (cmd === "validate" && a) {
    const m = load(a);
    const issues = validate(m);
    for (const i of issues) process.stderr.write(`✗ ${i.where} : ${i.message}\n`);
    const todo = m.entrypoints.filter((e) => countOpaque(e) > 0).map((e) => e.name);
    process.stdout.write(`${m.name} (${m.source.chain}) : ${issues.length ? `${issues.length} problème(s)` : "valide"} ; ${m.entrypoints.length} point(s) d'entrée, ${todo.length} avec éléments non traduits${todo.length ? ` (${todo.join(", ")})` : ""}\n`);
    return issues.length ? 1 : 0;
  }
  if (cmd === "gen" && a && b) {
    const m = load(b);
    const issues = validate(m);
    if (issues.length) {
      for (const i of issues) process.stderr.write(`✗ ${i.where} : ${i.message}\n`);
      return 1;
    }
    let out: string;
    if (a === "evm" || a === "solidity") out = generateSolidity(m, { contractName: values["contract-name"] });
    else if (["casper", "odra", "solana", "anchor", "xrpl", "hook", "cardano", "aiken", "midnight", "compact"].includes(a)) {
      const kind = a === "casper" || a === "odra" ? "casper" : a === "solana" || a === "anchor" ? "solana" : a === "cardano" || a === "aiken" ? "cardano" : a === "midnight" || a === "compact" ? "midnight" : "xrpl";
      const p = kind === "casper" ? generateOdra(m, { moduleName: values["contract-name"] }) : kind === "solana" ? generateAnchor(m) : kind === "cardano" ? generateAiken(m) : kind === "midnight" ? generateCompact(m) : generateXrpl(m);
      const dir = values.out ?? `${m.name}-${kind}`;
      for (const [rel, content] of Object.entries(p.files)) {
        const f = path.join(dir, rel);
        fs.mkdirSync(path.dirname(f), { recursive: true });
        fs.writeFileSync(f, content);
      }
      
      const label = { casper: "Projet Odra (Casper)", solana: "Projet Anchor (Solana)", xrpl: "Hook Xahau (famille XRPL)", cardano: "Projet Aiken (Cardano)", midnight: "Contrat Compact (Midnight)" }[kind];
      const off = "offchain" in p.stats ? (p.stats.offchain as string[]) : [];
      const ok = p.stats.entrypoints - p.stats.blocked - off.length;
      process.stdout.write(`▶ ${label} écrit dans ${dir} : ${ok}/${p.stats.entrypoints} point(s) d'entrée traduits${off.length ? ` ; lectures hors chaîne : ${off.join(", ")}` : ""}${p.stats.blocked ? ` ; bloqués (NotPorted) : ${p.stats.blockedNames.join(", ")}` : ""}\n  Fichiers : ${Object.keys(p.files).join(", ")}\n`);
      return 0;
    } else {
      process.stderr.write(`Cible « ${a} » pas encore disponible (disponibles : evm, casper, solana, xrpl, cardano, midnight).\n`);
      return 2;
    }
    if (values.out) fs.writeFileSync(values.out, out);
    else process.stdout.write(out);
    return 0;
  }
  process.stdout.write(HELP);
  return 1;
}

process.exitCode = await main();
