// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// « Registre de sauvegardes » : un petit contrat pivot où chaque joueur inscrit, pour un jeu et un
// emplacement de sauvegarde, l'EMPREINTE (hash canonique) de sa sauvegarde et une méta courte
// (chapitre, version, date) et, s'il le veut, une courte signature (32 octets UTF-8, publique et définitive).
// La sauvegarde elle-même reste chez le joueur (navigateur ou fichier) :
// sur la chaîne, seulement 32 octets d'empreinte et trois petits nombres, rattachés à l'adresse
// de l'appelant. Personne ne peut écrire dans la fiche d'un autre (la clé contient l'appelant).
//
// Historique borné : les HISTORIQUE dernières empreintes de chaque emplacement restent lisibles
// (`ancienne`), dans un anneau de HISTORIQUE cases ; au-delà, la plus vieille est remplacée.
//
// Pourquoi pas l'Ancre (examples/ancre) : l'Ancre n'accepte un point de contrôle que cosigné par un
// comité, et ne garde qu'une empreinte pour tout le monde. Ici chaque joueur signe seul et a ses
// propres fiches : c'est un registre, pas un point de contrôle d'un état commun.
//
// Écrit au format pivot : il s'exécute tel quel sur tous les interpréteurs (test/registre-sauvegardes.test.ts).
import { E, PIVOT_VERSION, T, type Expr, type PivotModule, type Stmt } from "../src/ir.ts";

/** nombre d'anciennes empreintes gardées par emplacement */
export const HISTORIQUE = 8;
/** emplacements acceptés : 1..EMPLACEMENTS */
export const EMPLACEMENTS = 16;
/** jeux acceptés : 1..JEUX (1 = Seed, 2 = Hunger, 3 = Prism ; les autres numéros restent libres) */
export const JEUX = 255;
/** numéro de chaque jeu de la trilogie dans le registre */
export const NUMERO_JEU: Record<string, number> = { seed: 1, hunger: 2, prism: 3 };

const u64 = T.u(64);
const b32 = T.bytes32;
const addr = T.address;
const n = (x: number): Expr => E.lit(x, u64);
const v = E.v;
const b = E.bin;
const caller: Expr = { k: "caller" };
const now: Expr = { k: "now" };
const req = (cond: Expr, error: string): Stmt => ({ k: "require", cond, error });
const set = (target: Expr, value: Expr): Stmt => ({ k: "assign", target, value });
const ret = (value: Expr): Stmt => ({ k: "return", value });
const fiche = (qui: Expr): Expr => ({ k: "key", fn: "fiche", args: [qui, v("jeu"), v("emplacement")] });
const rec = (state: string, key: Expr): Expr => ({ k: "record", state, key });
const champ = (state: string, key: Expr, name: string): Expr => E.field(rec(state, key), name);
const ZERO: Expr = { k: "lit", type: b32, value: `0x${"0".repeat(64)}` };
const bornes: Stmt[] = [
  req(b("&&", b(">=", v("jeu"), n(1)), b("<=", v("jeu"), n(JEUX))), "BadGame"),
  req(b("&&", b(">=", v("emplacement"), n(1)), b("<=", v("emplacement"), n(EMPLACEMENTS))), "BadSlot"),
];
const lieu = [{ name: "jeu", type: u64 }, { name: "emplacement", type: u64 }];
const lieuDe = [{ name: "qui", type: addr }, ...lieu];

export function registre(): PivotModule {
  const k = v("k");
  const h = v("h");
  return {
    pivot: PIVOT_VERSION,
    name: "registre_sauvegardes",
    source: { chain: "pivot", framework: "pivot", license: "MIT" },
    types: [
      {
        kind: "struct",
        name: "Fiche",
        doc: "Le dernier point de contrôle d'un emplacement.",
        fields: [
          { name: "empreinte", type: b32 },
          { name: "chapitre", type: u64 },
          { name: "version", type: u64 },
          { name: "date", type: u64 },
          { name: "nombre", type: u64, doc: "nombre d'inscriptions de cet emplacement (la dernière a ce numéro)" },
          { name: "signature", type: b32, doc: "la signature du joueur à la dernière inscription : 32 octets UTF-8 complétés de zéros (zéros : aucune)" },
        ],
      },
      {
        kind: "struct",
        name: "Ancienne",
        doc: "Une case de l'anneau d'historique.",
        fields: [
          { name: "empreinte", type: b32 },
          { name: "chapitre", type: u64 },
          { name: "date", type: u64 },
          { name: "numero", type: u64 },
        ],
      },
    ],
    state: [
      { name: "fiche", layout: "records", value: T.named("Fiche"), doc: "clé : fiche(joueur, jeu, emplacement)" },
      { name: "ancienne", layout: "records", value: T.named("Ancienne"), doc: "clé : ancienne(joueur, jeu, emplacement, numéro modulo HISTORIQUE)" },
      { name: "total", layout: "value", value: u64, doc: "inscriptions reçues, tous joueurs confondus" },
    ],
    keyFns: [
      { name: "fiche", params: lieuDe, parts: [{ k: "lit", value: "fiche" }, { k: "param", name: "qui" }, { k: "param", name: "jeu" }, { k: "param", name: "emplacement" }] },
      {
        name: "ancienne",
        params: [...lieuDe, { name: "case_", type: u64 }],
        parts: [{ k: "lit", value: "ancienne" }, { k: "param", name: "qui" }, { k: "param", name: "jeu" }, { k: "param", name: "emplacement" }, { k: "param", name: "case_" }],
      },
    ],
    events: [
      {
        name: "Inscrite",
        fields: [
          { name: "qui", type: addr },
          { name: "jeu", type: u64 },
          { name: "emplacement", type: u64 },
          { name: "empreinte", type: b32 },
          { name: "numero", type: u64 },
        ],
      },
    ],
    errors: ["BadGame", "BadSlot", "EmptyHash", "NotFound"].map((name) => ({ name })),
    consts: [],
    notes: [`Historique : ${HISTORIQUE} empreintes par emplacement ; emplacements 1..${EMPLACEMENTS} ; jeux 1..${JEUX}.`],
    warnings: [],
    entrypoints: [
      {
        name: "enregistrer",
        doc: "Inscrit l'empreinte d'une sauvegarde de l'appelant (jeu, emplacement) avec sa méta ; renvoie le numéro de cette inscription.",
        params: [...lieu, { name: "empreinte", type: b32 }, { name: "chapitre", type: u64 }, { name: "version", type: u64 }, { name: "signature", type: b32 }],
        returns: u64,
        body: [
          ...bornes,
          req(b("!=", v("empreinte"), ZERO), "EmptyHash"),
          { k: "let", name: "k", type: b32, init: fiche(caller) },
          {
            k: "if",
            cond: { k: "exists", state: "fiche", key: k },
            then: [
              set(champ("fiche", k, "empreinte"), v("empreinte")),
              set(champ("fiche", k, "chapitre"), v("chapitre")),
              set(champ("fiche", k, "version"), v("version")),
              set(champ("fiche", k, "date"), now),
              set(champ("fiche", k, "nombre"), b("+", champ("fiche", k, "nombre"), n(1))),
              set(champ("fiche", k, "signature"), v("signature")),
            ],
            else: [
              {
                k: "create",
                state: "fiche",
                key: k,
                init: [
                  { name: "empreinte", value: v("empreinte") },
                  { name: "chapitre", value: v("chapitre") },
                  { name: "version", value: v("version") },
                  { name: "date", value: now },
                  { name: "nombre", value: n(1) },
                  { name: "signature", value: v("signature") },
                ],
              },
            ],
          },
          { k: "let", name: "numero", type: u64, init: champ("fiche", k, "nombre") },
          { k: "let", name: "h", type: b32, init: { k: "key", fn: "ancienne", args: [caller, v("jeu"), v("emplacement"), b("%", v("numero"), n(HISTORIQUE))] } },
          {
            k: "if",
            cond: { k: "exists", state: "ancienne", key: h },
            then: [
              set(champ("ancienne", h, "empreinte"), v("empreinte")),
              set(champ("ancienne", h, "chapitre"), v("chapitre")),
              set(champ("ancienne", h, "date"), now),
              set(champ("ancienne", h, "numero"), v("numero")),
            ],
            else: [
              {
                k: "create",
                state: "ancienne",
                key: h,
                init: [
                  { name: "empreinte", value: v("empreinte") },
                  { name: "chapitre", value: v("chapitre") },
                  { name: "date", value: now },
                  { name: "numero", value: v("numero") },
                ],
              },
            ],
          },
          set({ k: "stateVal", state: "total" }, b("+", { k: "stateVal", state: "total" }, n(1))),
          { k: "emit", event: "Inscrite", args: [caller, v("jeu"), v("emplacement"), v("empreinte"), v("numero")] },
          ret(v("numero")),
        ],
      },
      {
        name: "lire",
        doc: "La dernière empreinte inscrite par `qui` pour cet emplacement (NotFound s'il n'y en a pas).",
        params: lieuDe,
        returns: b32,
        view: true,
        body: [{ k: "let", name: "k", type: b32, init: fiche(v("qui")) }, req({ k: "exists", state: "fiche", key: k }, "NotFound"), ret(champ("fiche", k, "empreinte"))],
      },
      {
        name: "signature",
        doc: "La signature laissée par `qui` à sa dernière inscription pour cet emplacement (zéros : aucune ; NotFound s'il n'y a pas d'inscription).",
        params: lieuDe,
        returns: b32,
        view: true,
        body: [{ k: "let", name: "k", type: b32, init: fiche(v("qui")) }, req({ k: "exists", state: "fiche", key: k }, "NotFound"), ret(champ("fiche", k, "signature"))],
      },
      {
        name: "nombre",
        doc: "Nombre d'inscriptions de `qui` pour cet emplacement (0 s'il n'y en a pas).",
        params: lieuDe,
        returns: u64,
        view: true,
        body: [{ k: "let", name: "k", type: b32, init: fiche(v("qui")) }, { k: "if", cond: { k: "exists", state: "fiche", key: k }, then: [ret(champ("fiche", k, "nombre"))] }, ret(n(0))],
      },
      {
        name: "verifier",
        doc: "L'empreinte donnée est-elle la dernière inscrite par `qui` pour cet emplacement ?",
        params: [...lieuDe, { name: "empreinte", type: b32 }],
        returns: T.bool,
        view: true,
        body: [
          { k: "let", name: "k", type: b32, init: fiche(v("qui")) },
          { k: "if", cond: { k: "exists", state: "fiche", key: k }, then: [ret(b("==", champ("fiche", k, "empreinte"), v("empreinte")))] },
          ret(E.bool(false)),
        ],
      },
      {
        name: "ancienne",
        doc: `L'empreinte de l'inscription numéro \`numero\` (1 = la première) ; seules les ${HISTORIQUE} dernières sont gardées (NotFound sinon).`,
        params: [...lieuDe, { name: "numero", type: u64 }],
        returns: b32,
        view: true,
        body: [
          { k: "let", name: "k", type: b32, init: fiche(v("qui")) },
          req({ k: "exists", state: "fiche", key: k }, "NotFound"),
          { k: "let", name: "dernier", type: u64, init: champ("fiche", k, "nombre") },
          req(b("&&", b("&&", b(">=", v("numero"), n(1)), b("<=", v("numero"), v("dernier"))), b(">", b("+", v("numero"), n(HISTORIQUE)), v("dernier"))), "NotFound"),
          { k: "let", name: "h", type: b32, init: { k: "key", fn: "ancienne", args: [v("qui"), v("jeu"), v("emplacement"), b("%", v("numero"), n(HISTORIQUE))] } },
          ret(champ("ancienne", h, "empreinte")),
        ],
      },
    ],
  };
}
