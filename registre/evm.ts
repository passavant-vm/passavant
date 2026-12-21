// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Famille EVM, réseaux réels (testnet d'abord) : ce que le NAVIGATEUR doit savoir pour déposer et appeler le registre
// avec le portefeuille du joueur (MetaMask…). Rien n'est envoyé d'ici : ce module prépare des octets (« artefacts ») et
// tient le fichier de configuration des dépôts (registre/reseaux.json). Aucune requête vers l'extérieur.
//
//   artefactsEvm()          → l'interpréteur PivotHost compilé (« paris », comme le profil Avalanche/Polygon/BNB de
//                              src/run-evm.ts), le programme du registre (registre/registre.ts), les sélecteurs,
//                              les numéros des points d'entrée, les erreurs et événements — de quoi encoder et décoder
//                              sans compilateur ni bibliothèque dans la page (registre/evm-navigateur.mjs).
//   lireReseaux / noterDeploiement → le fichier reseaux.json (catalogue : registre/reseaux-catalogue.mjs).
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AbiCoder, Interface } from "ethers";
import { compileProgram } from "../src/bytecode.ts";
import type { Type } from "../src/ir.ts";
import { compileSolidity, hostSources } from "../src/run-evm.ts";
import { CATALOGUE } from "./reseaux-catalogue.mjs";
import { NUMERO_JEU, registre } from "./registre.ts";

export const FICHIER_RESEAUX = path.join(path.dirname(fileURLToPath(import.meta.url)), "reseaux.json");
/** plafond d'EIP-170 : un contrat déployé plus gros est refusé par les chaînes EVM */
export const TAILLE_MAX = 24_576;

type Sorte = "address" | "uint" | "bytes32" | "bool";
const sorte = (t: Type): Sorte => {
  if (t.k === "address" || t.k === "bytes32" || t.k === "bool") return t.k;
  if (t.k === "uint") return "uint";
  throw new Error(`type ${t.k} : non prévu dans la page`);
};

export interface ArtefactsEvm {
  format: 1;
  famille: "evm";
  evmVersion: string;
  interpreteur: { creation: string; taille: number; empreinte: string };
  programme: {
    code: string;
    /** SHA-256 du code du programme : un dépôt noté dans reseaux.json n'est utilisé que si elle est la même */
    empreinte: string;
    entrees: Record<string, { index: number; params: { nom: string; sorte: Sorte }[]; retour: Sorte | null }>;
    evenements: Record<string, string>; // nom → topic 0
  };
  selecteurs: Record<"deploy" | "call" | "peek" | "programCount", string>;
  /** sélecteur (8 chiffres hexadécimaux, sans 0x) → nom : erreurs de l'interpréteur et du registre */
  erreurs: Record<string, string>;
  evenementsHote: Record<"ProgramDeployed", string>;
  /** numéro de chaque jeu dans le registre (seed 1, hunger 2, prism 3) */
  jeux: Record<string, number>;
}

let cache: ArtefactsEvm | undefined;
const sha = (hex: string) => `0x${createHash("sha256").update(Buffer.from(hex.replace(/^0x/, ""), "hex")).digest("hex")}`;

/** Compile une fois (solc, quelques secondes), puis garde le résultat. */
export function artefactsEvm(): ArtefactsEvm {
  if (cache) return cache;
  const evmVersion = "paris";
  const c = compileSolidity(hostSources(), evmVersion).PivotHost;
  if (c.deployedSize > TAILLE_MAX) throw new Error(`interpréteur trop gros pour une chaîne EVM : ${c.deployedSize} octets`);
  const abi = new Interface(c.abi);
  const creation = `0x${c.bytecode}${AbiCoder.defaultAbiCoder().encode(["uint256"], [0n]).slice(2)}`; // commission 0
  const m = registre();
  const p = compileProgram(m);
  const erreurs: Record<string, string> = {};
  abi.forEachError((e) => {
    erreurs[e.selector.slice(2)] = e.name;
  });
  Object.assign(erreurs, p.errors);
  const entrees: ArtefactsEvm["programme"]["entrees"] = {};
  for (const e of p.entries) {
    const ep = m.entrypoints.find((x) => x.name === e.name)!;
    if (e.blocked) continue;
    entrees[e.name] = { index: e.index, params: ep.params.map((x) => ({ nom: x.name, sorte: sorte(x.type) })), retour: ep.returns ? sorte(ep.returns) : null };
  }
  const evenements = Object.fromEntries(Object.entries(p.events).map(([topic, ev]) => [ev.name, topic]));
  const sel = (f: string) => abi.getFunction(f)!.selector;
  cache = {
    format: 1,
    famille: "evm",
    evmVersion,
    interpreteur: { creation, taille: c.deployedSize, empreinte: sha(creation) },
    programme: { code: p.code, empreinte: sha(p.code), entrees, evenements },
    selecteurs: { deploy: sel("deploy"), call: sel("call"), peek: sel("peek"), programCount: sel("programCount") },
    erreurs,
    evenementsHote: { ProgramDeployed: abi.getEvent("ProgramDeployed")!.topicHash },
    jeux: { ...NUMERO_JEU },
  };
  return cache;
}

// ───────────────────────────── reseaux.json : les dépôts faits par l'opérateur avec son portefeuille

export interface Deploiement {
  famille: string;
  chainId?: number;
  /** adresse de l'interpréteur (le registre y est le programme n° `programme`) */
  registre: string;
  programme: string;
  bloc: number;
  date: string;
  deposant: string;
  txInterpreteur: string;
  txProgramme: string;
  empreinteProgramme: string;
}

export function lireReseaux(fichier = FICHIER_RESEAUX): Record<string, Deploiement> {
  try {
    const j = JSON.parse(fs.readFileSync(fichier, "utf8")) as Record<string, unknown>;
    return Object.fromEntries(Object.entries(j).filter(([k, v]) => !k.startsWith("_") && v && typeof v === "object")) as Record<string, Deploiement>;
  } catch {
    return {};
  }
}

const ADRESSE = /^0x[0-9a-fA-F]{40}$/;
const HASH = /^0x[0-9a-fA-F]{64}$/;

/**
 * Note un dépôt (reçu de la page de dépôt, après confirmation par le réseau). Seulement pour un réseau ACTIF du
 * catalogue (aujourd'hui : Avalanche Fuji). Le service ne peut pas le vérifier sur la chaîne (il ne contacte aucun
 * réseau) : il vérifie la forme, le numéro de chaîne et que le programme déposé est bien celui de ce dépôt-ci.
 */
export function noterDeploiement(o: Record<string, unknown>, fichier = FICHIER_RESEAUX): Deploiement {
  const id = String(o.reseau ?? "");
  const cat = (CATALOGUE as { id: string; famille: string; actif: boolean; chainId?: number }[]).find((r) => r.id === id);
  if (!cat) throw new Error(`réseau inconnu : ${id}`);
  if (!cat.actif) throw new Error(`réseau ${id} pas encore ouvert`);
  if (cat.famille !== "evm") throw new Error("seule la famille EVM est branchée");
  const chainId = Number(o.chainId);
  if (chainId !== cat.chainId) throw new Error(`numéro de chaîne ${chainId} : ${cat.chainId} attendu pour ${id}`);
  const s = (k: string, re: RegExp) => {
    const v = String(o[k] ?? "");
    if (!re.test(v)) throw new Error(`${k} mal formé`);
    return v;
  };
  const d: Deploiement = {
    famille: "evm",
    chainId,
    registre: s("registre", ADRESSE),
    programme: s("programme", /^[1-9][0-9]{0,15}$/),
    bloc: Number(s("bloc", /^[0-9]{1,15}$/)),
    date: new Date().toISOString(),
    deposant: s("deposant", ADRESSE),
    txInterpreteur: s("txInterpreteur", HASH),
    txProgramme: s("txProgramme", HASH),
    empreinteProgramme: s("empreinteProgramme", HASH).toLowerCase(),
  };
  if (d.empreinteProgramme !== artefactsEvm().programme.empreinte) throw new Error("ce n'est pas le programme actuel du registre");
  let brut: Record<string, unknown> = {};
  try {
    brut = JSON.parse(fs.readFileSync(fichier, "utf8")) as Record<string, unknown>;
  } catch {
    /* premier dépôt */
  }
  // un dépôt précédent sur ce réseau reste noté (les fiches qui y sont inscrites y restent lisibles)
  const avant = brut[id] as Deploiement | undefined;
  const anciens = (brut._anciens ?? []) as unknown[];
  const out = { _lisezmoi: "Dépôts du registre de sauvegardes faits depuis la page /deployer du service. Réseaux de TEST seulement.", ...brut, [id]: d, ...(avant ? { _anciens: [...anciens, { reseau: id, ...avant }] } : {}) };
  const tmp = `${fichier}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(out, null, 2)}\n`);
  fs.renameSync(tmp, fichier);
  return d;
}

/** Le catalogue tel que la page le reçoit : chaque réseau, avec son dépôt s'il y en a un (et s'il est à jour). */
export function reseauxPourPage(fichier = FICHIER_RESEAUX) {
  const deps = lireReseaux(fichier);
  let empreinte = "";
  try {
    empreinte = artefactsEvm().programme.empreinte;
  } catch {
    /* compilateur absent : aucun réseau EVM utilisable */
  }
  return (CATALOGUE as { id: string; famille: string }[]).map((r) => {
    const d = deps[r.id];
    const aJour = !!d && (r.famille !== "evm" || d.empreinteProgramme === empreinte);
    return { ...r, deploiement: aJour ? d : null, ...(d && !aJour ? { perime: "le registre a changé depuis ce dépôt : le redéposer" } : {}) };
  });
}
