// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// node vitrine/construire.mjs → vitrine/moteur.js (la machine pivot pour le navigateur)
import { build } from "esbuild";
import { fileURLToPath } from "node:url";
const ici = (f) => fileURLToPath(new URL(f, import.meta.url));
await build({
  entryPoints: [ici("./moteur/entree.ts")], outfile: ici("./moteur.js"),
  bundle: true, format: "iife", globalName: "Passavant", platform: "browser", target: "es2022", minify: true, legalComments: "eof",
  alias: { "node:crypto": ici("./moteur/crypto-navigateur.mjs") },
  inject: [ici("./moteur/buffer-global.mjs")],
  banner: { js: "// Passavant : machine de référence + compilateur, assemblés pour la vitrine (node vitrine/construire.mjs). Expérimental, non audité." },
});
console.log("vitrine/moteur.js écrit");
