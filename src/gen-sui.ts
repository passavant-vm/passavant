// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Sui (Move, édition 2024).
//
// Petit générateur : il écrit peu de choses, mais ce qu'il écrit suit la machine de référence
// (src/vm.ts), et tout le reste bloque le point d'entrée avec sa raison (`stats.reasons`).
//
// Modèle écrit (le détail est dans src/aptos-sui-common.ts, partagé avec Aptos) :
//   - tout l'état vit dans UN objet partagé `Registry`, créé par `init` à la publication et passé
//     en premier paramètre (`&Registry` pour lire, `&mut Registry` pour écrire) ;
//   - variable d'état → champ ; table → `sui::table::Table` (clé absente = valeur nulle) ;
//   - `records` dont la struct n'a que des champs simples → `Table<clé, Struct>`. L'existence est
//     celle de l'entrée : créé deux fois → l'erreur du `create`, lu absent → RecordMissing,
//     supprimé absent → rien. Le type de la clé (address, uint, bool) est celui du premier usage ;
//   - l'appelant → `tx_context::sender(ctx)`, `ctx: &TxContext` en dernier paramètre ;
//   - types, calculs, erreurs : comme Aptos (uint 8..256, bool, address ; fonctions `pv_add_u8`… ;
//     un code d'abandon par nom d'erreur, rendu dans `errorCodes`).
//
// Pourquoi pas « un objet par enregistrement, possédé par l'appelant » (la première écriture de ce
// fichier) : un compte pouvait alors créer deux fois le même enregistrement, le céder à un autre
// (`has store` + `public_transfer`), et personne ne pouvait tester son existence ni lire celui d'un
// tiers. Ce n'était pas le comportement du pivot.
//
// Bloqué, toujours avec la raison : montant joint et transferts (pas de `Coin` écrit), heure,
// événements, appels externes, cosignataires, sous-programmes, clés dérivées, textes, octets,
// structs en valeur, opérateurs de bits, puissance, min/max, entiers signés, adresse du contrat.
//
// Sui n'a pas de montant joint à un appel : « non payable » est tenu par construction.
//
// Preuves : `sui move build` sur tout ce qui est produit (PIVOT_SUI=1, test/gen-sui.test.ts) et
// rejeu de scénarios contre la machine de référence par `sui move test` (src/aptos-sui-replay.ts).
import type { PivotModule } from "./ir.ts";
import { generateMove, type MoveFn, type MoveModule, type MoveOptions, type MoveStats } from "./aptos-sui-common.ts";

/** Révision du cadre Sui, celle du binaire installé (sui 1.85.2) et du cache de l'interpréteur. */
const REV = "e36218779b8cae73cd5cd3bb07d7eef899385fa1";

export interface SuiProject {
  files: Record<string, string>;
  moduleName: string;
  stats: MoveStats;
  /** nom d'erreur pivot → code d'abandon */
  errorCodes: Record<string, number>;
  abi: Record<string, MoveFn>;
  hasState: boolean;
  peeks: MoveModule["peeks"];
}

export function generateSui(m: PivotModule, opts: MoveOptions = {}): SuiProject {
  const g = generateMove(m, "sui", opts);
  const toml = `[package]
name = "${g.moduleName}"
edition = "2024"
implicit-dependencies = false

[dependencies]
std = { git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/move-stdlib", rev = "${REV}" }
sui = { git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "${REV}" }

[addresses]
${g.moduleName} = "0x0"
`;
  return {
    moduleName: g.moduleName,
    files: { "Move.toml": toml, [`sources/${g.moduleName}.move`]: g.source },
    stats: g.stats,
    errorCodes: g.errorCodes,
    abi: g.abi,
    hasState: g.hasState,
    peeks: g.peeks,
  };
}
