// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Solidity pour la TVM (Tron). Réutilise gen-solidity (la TVM exécute du
// Solidity 0.8) avec un en-tête et des notes propres à Tron. PETIT générateur : mêmes limites que
// la cible EVM pour la valeur jointe, les transferts et les événements (voir gen-solidity).
//
// Vérifié hors ligne par tron-solc (via tronbox, embarqué) : voir test/gen-tron.test.ts
// (PIVOT_TRON=1). Le rejeu sur nœud privé Tron n'est pas encore en place (le témoin local ne
// produit pas encore de blocs : voir REPRISE-MISTRAL.md §6).
import { generateSolidity, type SolidityOptions } from "./gen-solidity.ts";
import type { PivotModule } from "./ir.ts";

export interface TronProject {
  files: Record<string, string>;
  contractName: string;
  stats: { entrypoints: number };
}

export function generateTron(m: PivotModule, opts: SolidityOptions = {}): TronProject {
  const contractName = opts.contractName ?? m.name;
  const src = generateSolidity(m, { ...opts, contractName, generator: "gen-tron (pivot → TVM/Tron)" });
  // En-tête TVM : pragma 0.8 accepté par tron-solc 0.8.31 ; commentaire de provenance Tron.
  const header = "// SPDX-License-Identifier: MIT\n// Contrat généré depuis le format pivot pour la TVM (Tron). NON AUDITÉ.\n// Les points d'entrée bloqués sont remplacés par `revert NotPorted(...)` : voir PORTING_NOTES.\n";
  const body = src.replace(/^\/\/ SPDX[^\n]*\n/, "").replace(/^\/\/ [^\n]*généré[^\n]*\n/i, "");
  const pragma = "pragma solidity ^0.8.0;\n";
  const solidity = header + pragma + body.replace(/^pragma solidity[^\n]*\n/, "");
  const toml = `[package]\nname = "${contractName}"\nversion = "0.1.0"\n\n[dependencies]\n# aucune : contrat autonome compilé par tron-solc (tronbox)\n`;
  const porting = [
    `# ${contractName} — notes de portage vers Tron (TVM)`,
    "",
    "Généré par `src/gen-tron.ts` (sur `gen-solidity`) depuis le format pivot. NON AUDITÉ.",
    "",
    `- Points d'entrée : ${m.entrypoints.length}.`,
    "- Compilé hors ligne par tron-solc 0.8.31 (tronbox embarqué) : `PIVOT_TRON=1 node --test test/gen-tron.test.ts`.",
    "- Différences EVM/TVM connues : l exécution coûte de l'energy (pas de gas), `selfdestruct` est restreint,",
    "  et il n'y a pas de `blockhash` au-delà des 256 derniers blocs — le générateur ne produit de toute façon",
    "  ni transfert natif, ni événement, ni appel externe (bloqués `NotPorted`, comme les autres petits générateurs).",
    "- Rejeu sur nœud privé Tron : pas encore en place (témoin local ne produit pas de blocs, voir REPRISE-MISTRAL.md §6).",
    "",
  ].join("\n");
  return {
    contractName,
    files: { [`contracts/${contractName}.sol`]: solidity, "PORTING_NOTES.md": porting, "tronbox-config.js": `module.exports = { contracts_directory: "./contracts", contracts_build_directory: "./build", networks: { local: { fullHost: process.env.PIVOT_TRON_RPC ?? "http://127.0.0.1:8090", privateKey: process.env.PIVOT_TRON_KEY ?? "" } } };\n` },
    stats: { entrypoints: m.entrypoints.length },
  };
}
