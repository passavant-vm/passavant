// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Générateur pivot → Aptos (Move).
//
// Petit générateur : il écrit peu de choses, mais ce qu'il écrit suit la machine de référence
// (src/vm.ts), et tout le reste bloque le point d'entrée avec sa raison (`stats.reasons`).
//
// Modèle écrit (le détail est dans src/aptos-sui-common.ts, partagé avec Sui) :
//   - variable d'état, table à clé simple → champs de la ressource `State`, publiée sous l'adresse
//     du module par `init_module` (table : `aptos_std::table::Table`, clé absente = valeur nulle) ;
//   - `records` dont la struct n'a que des champs simples → une ressource `struct … has key` sous
//     l'ADRESSE qui sert de clé. `move_to` ne publie que sous le signataire : créer sous une autre
//     adresse que l'appelant bloque le point d'entrée ; une clé qui n'est pas une adresse aussi ;
//   - l'appelant → `account: &signer`, ajouté seulement aux fonctions qui s'en servent ;
//   - types : uint de 8 à 256 bits (largeurs de Move), bool, address. Pas d'entier signé ;
//   - calculs : `+ - * / %` par des fonctions qui vérifient à la largeur du type pivot ;
//   - erreurs : un code d'abandon par nom (`errorCodes`), y compris ArithmeticOverflow (901),
//     DivisionByZero (902), RecordMissing (903), AlreadyExists (904), NotPorted (999) ;
//   - une fonction sans valeur de retour est `public entry` ; avec valeur, `public fun`
//     (`#[view]` si c'est une lecture sans signataire) : une `entry` Aptos ne renvoie rien.
//
// Bloqué, toujours avec la raison : montant joint et transferts (pas de `coin` écrit), heure,
// événements, appels externes, cosignataires, sous-programmes, clés dérivées, textes, octets,
// structs en valeur, opérateurs de bits, puissance, min/max, entiers signés.
//
// Aptos n'a pas de montant joint à un appel : « non payable » est tenu par construction.
// Si `State` est ajouté par une mise à jour d'un module déjà publié, `init_module` n'est pas
// rejoué : à publier d'un seul coup.
//
// Preuves : `aptos move compile` sur tout ce qui est produit (PIVOT_APTOS=1, test/gen-aptos.externe-test.ts)
// et rejeu de scénarios contre la machine de référence par `aptos move test` (src/aptos-sui-replay.ts).
import type { PivotModule } from "./ir.ts";
import { generateMove, type MoveFn, type MoveModule, type MoveOptions, type MoveStats } from "./aptos-sui-common.ts";

/** Révision du cadre Aptos, celle que l'interpréteur (aptos-host) utilise déjà : pas d'autre téléchargement. */
const FRAMEWORK_REV = "4f0d278f806da6d7006f98f43a66f774f07e4d37";

export interface AptosProject {
  files: Record<string, string>;
  moduleName: string;
  stats: MoveStats;
  /** nom d'erreur pivot → code d'abandon */
  errorCodes: Record<string, number>;
  abi: Record<string, MoveFn>;
  hasState: boolean;
  peeks: MoveModule["peeks"];
}

export function generateAptos(m: PivotModule, opts: MoveOptions = {}): AptosProject {
  const g = generateMove(m, "aptos", opts);
  const toml = `[package]
name = "${g.moduleName}"
version = "0.0.0"

[addresses]
${g.moduleName} = "0x42"

[dependencies.AptosFramework]
git = "https://github.com/aptos-labs/aptos-framework.git"
rev = "${FRAMEWORK_REV}"
subdir = "aptos-framework"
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
