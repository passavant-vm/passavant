// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// « Rempart » : jeu de tir en cloche contre une forteresse qui apprend (jeu original).
//
// Le joueur choisit un angle (0..6 : de 15° à 75°), une puissance (1..10) et un projectile :
//   0 boulet  : 3 dégâts, amortis par les renforts de la colonne ;
//   1 perçant : 2 dégâts, ignore les renforts ;
//   2 éclat   : 1 dégât sur la colonne touchée et ses deux voisines.
// La forteresse a cinq colonnes, dont le donjon. Un tir tendu s'écrase sur le premier mur ; un tir
// en cloche passe par-dessus. Le donjon à zéro : gagné. Quinze tirs au plus.
//
// L'adversaire est dans le contrat : la forteresse retient la manière de jouer de CHAQUE joueur.
//   - elle renforce toute colonne touchée (les boulets y perdent de leur force) ;
//   - tous les trois tirs, elle évolue selon le style des trois derniers :
//       surtout en cloche (angle ≥ 4)  → 1 « voûte »    : donjon renforcé, chaque tir plongeant perd 1 dégât ;
//       surtout tendus    (angle ≤ 2)  → 2 « muraille » : premier mur relevé et rebâti ;
//       ni l'un ni l'autre             → 3 « garnison » : les colonnes debout (hors donjon) sont réparées.
// Dix niveaux : la forteresse grandit, le donjon s'épaissit et change de place d'un niveau à
// l'autre (derrière le premier mur, au centre, tout au fond…), les munitions diminuent. Chaque
// place demande une autre façon de tirer. Abattre le donjon d'un niveau ouvre le suivant (`start_level`) ; `start` relance le premier.
// Deux joueurs qui jouent différemment n'affrontent donc pas la même forteresse.
// Tout est en entiers : la trajectoire est la même sur toutes les chaînes.
import { E, PIVOT_VERSION, T, type Expr, type PivotModule, type Stmt } from "../../src/ir.ts";

const u64 = T.u(64);
const n = (x: number): Expr => E.lit(x, u64);
const v = E.v;
const me: Expr = { k: "caller" };
const g = (state: string): Expr => ({ k: "mapGet", state, key: me });
const set = (state: string, value: Expr): Stmt => ({ k: "assign", target: g(state), value });
const let_ = (name: string, init: Expr): Stmt => ({ k: "let", name, type: u64, init });
const put = (name: string, value: Expr): Stmt => ({ k: "assign", target: v(name), value });
const b = E.bin;
const eq = (l: Expr, r: Expr) => b("==", l, r);
const iff = (cond: Expr, then: Stmt[], els?: Stmt[]): Stmt => ({ k: "if", cond, then, ...(els ? { else: els } : {}) });
const cond = (c: Expr, t: Expr, f: Expr): Expr => ({ k: "cond", c, t, f });
/** table[i] par une chaîne de conditions */
const pick = (i: Expr, table: number[]): Expr => table.slice(0, -1).reduceRight<Expr>((rest, x, k) => cond(eq(i, n(k)), n(x), rest), n(table[table.length - 1]));

export const COLS = 5;
export const KEEP = 3; // le donjon au premier niveau (sa place à chaque niveau : LEVELS[i].keep)
export const AMMO = 15;
const COS = [97, 91, 82, 71, 57, 42, 26];
const SIN = [26, 42, 57, 71, 82, 91, 97];
const GRAVITY = 60;
const NEAR = 6000; // début de la forteresse
const WIDTH = 1500; // largeur d'une colonne
const FLOOR = 400; // hauteur d'un étage
/** Solidité et hauteur de base de chaque niveau, donjon en quatrième place ; `place` l'échange avec la colonne voulue. */
const BASE: { heights: number[]; hp: number[]; ammo: number; keep: number }[] = [
  { heights: [3, 1, 2, 4, 1], hp: [4, 3, 3, 8, 3], ammo: 15, keep: 3 },
  { heights: [3, 2, 2, 4, 1], hp: [4, 3, 3, 9, 3], ammo: 15, keep: 2 },
  { heights: [4, 1, 2, 4, 2], hp: [5, 3, 3, 10, 3], ammo: 15, keep: 4 },
  { heights: [4, 2, 3, 4, 1], hp: [5, 4, 3, 10, 3], ammo: 14, keep: 1 },
  { heights: [4, 2, 3, 5, 2], hp: [5, 4, 4, 11, 3], ammo: 14, keep: 3 },
  { heights: [5, 1, 3, 5, 2], hp: [6, 4, 4, 12, 4], ammo: 14, keep: 4 },
  { heights: [5, 2, 3, 5, 3], hp: [6, 4, 4, 12, 4], ammo: 13, keep: 1 },
  { heights: [5, 3, 3, 6, 2], hp: [6, 5, 4, 13, 4], ammo: 13, keep: 2 },
  { heights: [6, 2, 4, 6, 3], hp: [7, 5, 5, 14, 4], ammo: 13, keep: 4 },
  { heights: [6, 3, 4, 6, 3], hp: [7, 5, 5, 15, 5], ammo: 12, keep: 1 },
];
const place = (a: number[], keep: number): number[] => a.map((x, i) => (i === keep ? a[3] : i === 3 ? a[keep] : x));
/**
 * Les dix niveaux : hauteur et solidité de chaque colonne, munitions, place du donjon (jamais la
 * première colonne : c'est le mur d'enceinte). Le premier est la forteresse d'origine.
 */
export const LEVELS: { heights: number[]; hp: number[]; ammo: number; keep: number }[] = BASE.map((l) => ({ ...l, heights: place(l.heights, l.keep), hp: place(l.hp, l.keep) }));
const HEIGHTS = LEVELS[0].heights;
const HP = LEVELS[0].hp;
const cols = [...Array(COLS).keys()];
/** Les constantes de la trajectoire, pour qui veut la dessiner. */
export const PHYSICS = { COS, SIN, GRAVITY, NEAR, WIDTH, FLOOR, COLS, KEEP, AMMO, LEVELS: LEVELS.length } as const;

export function rempart(): PivotModule {
  const map = (name: string, doc?: string) => ({ name, layout: "map" as const, key: T.address, value: u64, ...(doc ? { doc } : {}) });
  /** points de vie du donjon de l'appelant, où qu'il soit */
  const keepHp: Expr = cols.slice(1, -1).reduceRight<Expr>((rest, i) => cond(eq(g("keep"), n(i)), g(`hp_${i}`), rest), g(`hp_${COLS - 1}`));
  const hurt = (i: number, d: Expr): Stmt => set(`hp_${i}`, cond(b(">", g(`hp_${i}`), d), b("-", g(`hp_${i}`), d), n(0)));
  return {
    pivot: PIVOT_VERSION,
    name: "rempart",
    source: { chain: "pivot", framework: "pivot", license: "MIT" },
    types: [],
    state: [
      ...cols.flatMap((i) => [map(`hp_${i}`, `points de vie de la colonne ${i}`), map(`height_${i}`), map(`guard_${i}`, "renforts : la forteresse en ajoute là où le joueur frappe"), map(`seen_${i}`, "nombre de tirs reçus")]),
      map("ammo"),
      map("shots"),
      map("high", "tirs en cloche parmi les trois derniers"),
      map("flat", "tirs tendus parmi les trois derniers"),
      map("mode", "dernière évolution : 1 voûte, 2 muraille, 3 garnison"),
      map("won"),
      map("score"),
      map("level", "niveau en cours (1 à 10)"),
      map("keep", "colonne du donjon à ce niveau (1 à 4)"),
      map("unlocked", "nombre de niveaux gagnés : le suivant est ouvert"),
    ],
    keyFns: [],
    events: [],
    errors: ["NotPlaying", "BadShot", "BadLevel", "LevelLocked"].map((name) => ({ name })),
    consts: [],
    functions: [
      {
        name: "adapt",
        doc: "L'adversaire : tous les trois tirs, la forteresse évolue selon le style du joueur.",
        params: [],
        body: [
          iff(
            b(">", g("high"), g("flat")),
            [set("mode", n(1)), ...cols.slice(1).map((i) => iff(eq(g("keep"), n(i)), [set(`guard_${i}`, n(2))]))],
            [
              iff(
                b(">", g("flat"), g("high")),
                [set("mode", n(2)), iff(b("<", g("height_0"), n(6)), [set("height_0", b("+", g("height_0"), n(1)))]), set("hp_0", b("+", g("hp_0"), n(2)))],
                [set("mode", n(3)), ...cols.map((i) => iff(b("&&", b(">", g(`hp_${i}`), n(0)), b("!=", g("keep"), n(i))), [set(`hp_${i}`, b("+", g(`hp_${i}`), n(1)))]))],
              ),
            ],
          ),
          set("high", n(0)),
          set("flat", n(0)),
        ],
      },
      {
        name: "build",
        doc: "Dresse la forteresse d'un niveau pour l'appelant.",
        params: [{ name: "lv", type: u64 }],
        body: [
          let_("ix", b("-", v("lv"), n(1))),
          ...cols.flatMap((i) => [set(`hp_${i}`, pick(v("ix"), LEVELS.map((l) => l.hp[i]))), set(`height_${i}`, pick(v("ix"), LEVELS.map((l) => l.heights[i]))), set(`guard_${i}`, n(0)), set(`seen_${i}`, n(0))]),
          set("ammo", pick(v("ix"), LEVELS.map((l) => l.ammo))),
          set("shots", n(0)),
          set("high", n(0)),
          set("flat", n(0)),
          set("mode", n(0)),
          set("won", n(0)),
          set("score", n(0)),
          set("level", v("lv")),
          set("keep", pick(v("ix"), LEVELS.map((l) => l.keep))),
        ],
      },
    ],
    entrypoints: [
      {
        name: "start",
        doc: "Nouvelle partie pour l'appelant, au premier niveau : forteresse neuve, quinze tirs.",
        params: [],
        body: [{ k: "icall", fn: "build", args: [n(1)] }],
      },
      {
        name: "start_level",
        doc: "Nouvelle partie à un niveau déjà ouvert : les niveaux gagnés, et le suivant.",
        params: [{ name: "level", type: u64 }],
        body: [
          { k: "require", cond: b("&&", b(">=", v("level"), n(1)), b("<=", v("level"), n(LEVELS.length))), error: "BadLevel" },
          { k: "require", cond: b("<=", v("level"), b("+", g("unlocked"), n(1))), error: "LevelLocked" },
          { k: "icall", fn: "build", args: [v("level")] },
        ],
      },
      {
        name: "shoot",
        doc: "Tire. Renvoie 0 (manqué), 1 à 5 (colonne touchée) ou 9 (donjon détruit : gagné).",
        params: [{ name: "angle", type: u64 }, { name: "power", type: u64 }, { name: "kind", type: u64 }],
        returns: u64,
        body: [
          { k: "require", cond: b("&&", b(">", g("ammo"), n(0)), eq(g("won"), n(0))), error: "NotPlaying" },
          { k: "require", cond: b("&&", b("&&", b("<", v("angle"), n(7)), b("<", v("kind"), n(3))), b("&&", b(">=", v("power"), n(1)), b("<=", v("power"), n(10)))), error: "BadShot" },
          // trajectoire : un pas à la fois, la gravité freine la montée puis accélère la chute
          let_("vx", b("*", v("power"), pick(v("angle"), COS))),
          let_("up", b("*", v("power"), pick(v("angle"), SIN))),
          let_("down", n(0)),
          let_("x", n(0)),
          let_("y", n(0)),
          let_("flying", n(1)),
          let_("hit", n(COLS)),
          let_("col", n(0)),
          let_("wall", n(0)),
          // sommet de chaque mur encore debout (0 : colonne détruite, on passe au travers)
          ...cols.map((i) => let_(`wall_${i}`, cond(b(">", g(`hp_${i}`), n(0)), b("*", g(`height_${i}`), n(FLOOR)), n(0)))),
          {
            k: "while",
            cond: eq(v("flying"), n(1)),
            body: [
              put("x", b("+", v("x"), v("vx"))),
              iff(
                b(">=", v("up"), n(GRAVITY)),
                [put("up", b("-", v("up"), n(GRAVITY))), put("y", b("+", v("y"), v("up")))],
                [put("down", b("+", v("down"), b("-", n(GRAVITY), v("up")))), put("up", n(0)), iff(b(">", v("down"), v("y")), [put("y", n(0)), put("flying", n(0))], [put("y", b("-", v("y"), v("down")))])],
              ),
              // au-dessus de la forteresse : contre un mur debout, ou retombé sur une colonne debout → touché
              iff(b("&&", b(">=", v("x"), n(NEAR)), b("<", v("x"), n(NEAR + COLS * WIDTH))), [
                put("col", b("/", b("-", v("x"), n(NEAR)), n(WIDTH))),
                put("wall", cols.slice(0, -1).reduceRight<Expr>((rest, i) => cond(eq(v("col"), n(i)), v(`wall_${i}`), rest), v(`wall_${COLS - 1}`))),
                iff(b("&&", b(">", v("wall"), n(0)), b("||", eq(v("flying"), n(0)), b("<", v("y"), v("wall")))), [put("hit", v("col")), put("flying", n(0))]),
              ]),
              iff(b(">=", v("x"), n(NEAR + COLS * WIDTH)), [put("flying", n(0))]),
            ],
          },
          // dégâts, puis la forteresse renforce la colonne touchée
          ...cols.map((i) =>
            iff(eq(v("hit"), n(i)), [
              let_(`d${i}`, cond(eq(v("kind"), n(0)), cond(b(">=", g(`guard_${i}`), n(2)), n(1), b("-", n(3), g(`guard_${i}`))), cond(eq(v("kind"), n(1)), n(2), n(1)))),
              iff(b("&&", eq(g("mode"), n(1)), b(">=", v("angle"), n(4))), [put(`d${i}`, b("-", v(`d${i}`), n(1)))]),
              hurt(i, v(`d${i}`)),
              iff(eq(v("kind"), n(2)), [...(i > 0 ? [hurt(i - 1, n(1))] : []), ...(i < COLS - 1 ? [hurt(i + 1, n(1))] : [])]),
              iff(b("<", g(`guard_${i}`), n(2)), [set(`guard_${i}`, b("+", g(`guard_${i}`), n(1)))]),
              set(`seen_${i}`, b("+", g(`seen_${i}`), n(1))),
            ]),
          ),
          iff(b(">=", v("angle"), n(4)), [set("high", b("+", g("high"), n(1)))], [iff(b("<=", v("angle"), n(2)), [set("flat", b("+", g("flat"), n(1)))])]),
          set("shots", b("+", g("shots"), n(1))),
          set("ammo", b("-", g("ammo"), n(1))),
          iff(eq(keepHp, n(0)), [set("won", n(1)), set("score", b("+", b("*", g("ammo"), n(10)), b("*", g("level"), n(50)))), iff(b(">", g("level"), g("unlocked")), [set("unlocked", g("level"))]), { k: "return", value: n(9) }]),
          iff(eq(b("%", g("shots"), n(3)), n(0)), [{ k: "icall", fn: "adapt", args: [] }]),
          iff(eq(v("hit"), n(COLS)), [{ k: "return", value: n(0) }]),
          { k: "return", value: b("+", v("hit"), n(1)) },
        ],
      },
    ],
    notes: ["Jeu original écrit pour ce dépôt. L'adversaire est un algorithme d'adaptation dans le contrat (compteurs par joueur), pas un modèle d'IA générative."],
    warnings: [],
  };
}

/** Trois joueurs, trois styles : la forteresse de chacun évolue différemment. */
export function troisStyles(): import("../../src/scenario.ts").Scenario {
  const steps: import("../../src/scenario.ts").Scenario["steps"] = [];
  const shoot = (from: string, angle: number, power: number, kind: number) => steps.push({ call: "shoot", from, args: { angle, power, kind } });
  const look = (who: string) => ["mode", "hp_0", "height_0", `hp_${KEEP}`, `guard_${KEEP}`, "ammo", "won", "score"].forEach((read) => steps.push({ read, key: `@${who}` }));
  steps.push({ call: "shoot", from: "alice", args: { angle: 0, power: 9, kind: 0 } }); // pas de partie en cours
  for (const who of ["alice", "bob", "carol"]) steps.push({ call: "start", from: who });
  steps.push({ call: "shoot", from: "alice", args: { angle: 7, power: 9, kind: 0 } }, { call: "shoot", from: "alice", args: { angle: 1, power: 11, kind: 0 } }, { call: "shoot", from: "alice", args: { angle: 1, power: 9, kind: 3 } });
  // alice : tirs tendus au boulet, toujours sur le premier mur
  for (let i = 0; i < 6; i++) shoot("alice", i % 2, 9 + (i % 2), 0);
  look("alice");
  // bob : tirs en cloche au boulet sur le donjon
  for (let i = 0; i < 6; i++) shoot("bob", 4, 9, 0);
  look("bob");
  // carol : varie les angles et les projectiles
  for (const [a, p, k] of [[3, 9, 1], [2, 9, 1], [4, 9, 2], [3, 9, 1], [5, 10, 1], [2, 9, 0]]) shoot("carol", a, p, k);
  look("carol");
  steps.push({ call: "shoot", from: "carol", args: { angle: 3, power: 9, kind: 1 } }, { call: "start", from: "carol" }, { read: "ammo", key: "@carol" });
  // les munitions s'épuisent
  for (let i = 0; i < 10; i++) shoot("alice", 0, 1, 0);
  return { name: "rempart", accounts: { alice: 100, bob: 100, carol: 100 }, steps };
}

/** Une suite de tirs gagnante par niveau (trouvée par scripts/rempart-search.ts sur la machine de référence). */
export const WINNING: [number, number, number][][] = [
  [[2, 9, 1], [4, 9, 0], [3, 9, 1], [2, 9, 1]], // donjon en quatrième colonne
  [[1, 10, 0], [3, 8, 0], [4, 8, 1], [1, 10, 1]], // troisième
  [[2, 10, 0], [2, 10, 0], [2, 10, 1], [3, 9, 0], [2, 10, 1]], // cinquième
  [[2, 9, 0], [3, 8, 0], [4, 8, 1], [2, 9, 2], [2, 9, 1]], // deuxième
  [[2, 10, 0], [3, 9, 0], [4, 9, 1], [4, 9, 1], [2, 10, 1]], // quatrième
  [[2, 10, 0], [5, 10, 0], [5, 10, 1], [2, 10, 1], [2, 10, 0], [2, 10, 1]], // cinquième
  [[4, 8, 0], [4, 8, 0], [4, 8, 1], [0, 9, 2], [3, 7, 2], [4, 7, 2], [4, 8, 1]], // deuxième
  [[2, 10, 0], [3, 9, 0], [4, 9, 1], [4, 9, 1], [4, 9, 1], [2, 10, 1]], // troisième
  [[2, 10, 0], [3, 9, 0], [4, 10, 1], [2, 10, 1], [4, 10, 1], [4, 10, 2], [2, 10, 1]], // cinquième
  [[5, 9, 0], [5, 9, 0], [5, 9, 1], [0, 9, 2], [3, 7, 2], [4, 7, 2], [5, 9, 1], [5, 9, 0], [5, 9, 1]], // deuxième
];

/** Les dix niveaux, l'un après l'autre : chacun n'ouvre que le suivant. */
export function dixNiveaux(): import("../../src/scenario.ts").Scenario {
  const steps: import("../../src/scenario.ts").Scenario["steps"] = [
    { call: "start_level", from: "alice", args: { level: 2 } }, // rien de gagné : fermé
    { call: "start_level", from: "alice", args: { level: 0 } },
    { call: "start_level", from: "alice", args: { level: 11 } },
  ];
  WINNING.forEach((shots, i) => {
    steps.push({ call: "start_level", from: "alice", args: { level: i + 1 } });
    for (const [angle, power, kind] of shots) steps.push({ call: "shoot", from: "alice", args: { angle, power, kind } });
    steps.push({ read: "score", key: "@alice" }, { read: "unlocked", key: "@alice" });
    if (i + 3 <= LEVELS.length) steps.push({ call: "start_level", from: "alice", args: { level: i + 3 } }); // deux niveaux plus loin : fermé
  });
  // un niveau gagné se rejoue ; bob, lui, n'a rien ouvert
  steps.push({ call: "start_level", from: "alice", args: { level: 4 } }, { read: "ammo", key: "@alice" }, { read: `hp_${LEVELS[3].keep}`, key: "@alice" }, { read: "unlocked", key: "@alice" }, { call: "start_level", from: "bob", args: { level: 2 } }, { call: "start", from: "bob" }, { read: "level", key: "@bob" });
  return { name: "rempart_niveaux", accounts: { alice: 100, bob: 100 }, steps };
}
