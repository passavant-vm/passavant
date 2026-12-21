// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// « Brèche » : petit duel à mise, écrit directement au format pivot (jeu original).
//
// Deux joueurs misent la même somme et choisissent en secret une force de 1 à 5.
//   - la force la plus haute gagne… sauf si elle dépasse l'autre de 3 ou plus : elle s'est
//     découverte, et c'est la plus basse qui gagne (5 perd contre 1 et 2, 4 perd contre 1) ;
//   - forces égales : chacun reprend sa mise.
// Coups cachés : chaque joueur publie d'abord hash(force, sel) — SHA-256, qui résiste à un
// ordinateur quantique — puis révèle. Personne ne peut changer son coup après avoir vu l'autre.
// Délai : une heure après l'entrée du second joueur, celui qui a révélé seul prend le pot ;
// si personne n'a révélé, chacun reprend sa mise.
import { E, PIVOT_VERSION, T, type Expr, type PivotModule, type Stmt } from "../../src/ir.ts";
import type { Scenario } from "../../src/scenario.ts";
import { hashWords } from "../../src/wots.ts";

const u64 = T.u(64);
const u256 = T.u(256);
const n = (x: number, t = u64): Expr => E.lit(x, t);
const v = E.v;
const at = (state: string): Expr => ({ k: "mapGet", state, key: v("id") });
const set = (state: string, value: Expr): Stmt => ({ k: "assign", target: at(state), value });
const eq = (l: Expr, r: Expr) => E.bin("==", l, r);
const caller: Expr = { k: "caller" };
const pay = (to: Expr, amount: Expr): Stmt => ({ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: to }, amount });
const pot: Expr = E.bin("*", at("stake"), n(2, u256));
const hash = (...args: Expr[]): Expr => ({ k: "call", fn: "hash", args });

export const DELAY = 3600;
/** résultat d'une révélation : 0 en attente, 1 le premier joueur gagne, 2 le second, 3 égalité */
export function breche(): PivotModule {
  const map = (name: string, value = u64, doc?: string) => ({ name, layout: "map" as const, key: u64, value, ...(doc ? { doc } : {}) });
  const revealFor = (who: string, commit: string, move: string): Stmt[] => [
    { k: "require", cond: eq(at(move), n(0)), error: "AlreadyRevealed" },
    { k: "require", cond: eq(hash(v("force"), v("salt")), at(commit)), error: "BadReveal" },
    set(move, v("force")),
  ];
  return {
    pivot: PIVOT_VERSION,
    name: "breche",
    source: { chain: "pivot", framework: "pivot", license: "MIT" },
    types: [],
    state: [
      map("phase", u64, "0 : libre, 1 : ouverte, 2 : en cours, 3 : terminée"),
      map("stake", u256),
      map("p1", T.address),
      map("p2", T.address),
      map("c1", T.bytes32),
      map("c2", T.bytes32),
      map("m1"),
      map("m2"),
      map("deadline"),
    ],
    keyFns: [],
    events: [],
    errors: ["GameExists", "NoStake", "NotOpen", "SamePlayer", "WrongStake", "NotPlaying", "BadForce", "NotPlayer", "AlreadyRevealed", "BadReveal", "TooEarly"].map((name) => ({ name })),
    consts: [],
    functions: [
      {
        name: "settle",
        doc: "Les deux forces sont connues : paie le gagnant (ou rembourse) et ferme la partie.",
        params: [{ name: "id", type: u64 }],
        returns: u64,
        body: [
          set("phase", n(3)),
          { k: "if", cond: eq(at("m1"), at("m2")), then: [pay(at("p1"), at("stake")), pay(at("p2"), at("stake")), { k: "return", value: n(3) }] },
          { k: "let", name: "first_higher", type: T.bool, init: E.bin(">", at("m1"), at("m2")) },
          { k: "let", name: "gap", type: u64, init: { k: "cond", c: v("first_higher"), t: E.bin("-", at("m1"), at("m2")), f: E.bin("-", at("m2"), at("m1")) } },
          // la plus haute gagne, sauf brèche (écart de 3 ou plus)
          { k: "if", cond: eq(v("first_higher"), E.bin("<", v("gap"), n(3))), then: [pay(at("p1"), pot), { k: "return", value: n(1) }] },
          pay(at("p2"), pot),
          { k: "return", value: n(2) },
        ],
      },
    ],
    entrypoints: [
      {
        name: "open",
        doc: "Ouvre la partie `id` : la mise est le montant joint, `commit` = hash(force, sel).",
        params: [{ name: "id", type: u64 }, { name: "commit", type: T.bytes32 }],
        payable: true,
        body: [
          { k: "require", cond: eq(at("phase"), n(0)), error: "GameExists" },
          { k: "require", cond: E.bin(">", { k: "value" }, n(0, u256)), error: "NoStake" },
          set("phase", n(1)),
          set("stake", { k: "value" }),
          set("p1", caller),
          set("c1", v("commit")),
        ],
      },
      {
        name: "join",
        doc: "Entre dans la partie avec la même mise ; le délai de révélation commence.",
        params: [{ name: "id", type: u64 }, { name: "commit", type: T.bytes32 }],
        payable: true,
        body: [
          { k: "require", cond: eq(at("phase"), n(1)), error: "NotOpen" },
          { k: "require", cond: E.bin("!=", caller, at("p1")), error: "SamePlayer" },
          { k: "require", cond: eq({ k: "value" }, at("stake")), error: "WrongStake" },
          set("phase", n(2)),
          set("p2", caller),
          set("c2", v("commit")),
          set("deadline", E.bin("+", { k: "now" }, n(DELAY))),
        ],
      },
      {
        name: "reveal",
        doc: "Révèle sa force. Quand les deux sont connues, la partie est réglée.",
        params: [{ name: "id", type: u64 }, { name: "force", type: u64 }, { name: "salt", type: T.bytes32 }],
        returns: u64,
        body: [
          { k: "require", cond: eq(at("phase"), n(2)), error: "NotPlaying" },
          { k: "require", cond: E.bin("&&", E.bin(">=", v("force"), n(1)), E.bin("<=", v("force"), n(5))), error: "BadForce" },
          {
            k: "if",
            cond: eq(caller, at("p1")),
            then: revealFor("p1", "c1", "m1"),
            else: [{ k: "require", cond: eq(caller, at("p2")), error: "NotPlayer" }, ...revealFor("p2", "c2", "m2")],
          },
          { k: "if", cond: E.bin("||", eq(at("m1"), n(0)), eq(at("m2"), n(0))), then: [{ k: "return", value: n(0) }] },
          { k: "return", value: { k: "icall", fn: "settle", args: [v("id")] } },
        ],
      },
      {
        name: "claim",
        doc: "Après le délai : celui qui a révélé seul prend le pot ; si personne n'a révélé, chacun reprend sa mise.",
        params: [{ name: "id", type: u64 }],
        body: [
          { k: "require", cond: eq(at("phase"), n(2)), error: "NotPlaying" },
          { k: "require", cond: E.bin(">", { k: "now" }, at("deadline")), error: "TooEarly" },
          set("phase", n(3)),
          {
            k: "if",
            cond: E.bin("!=", at("m1"), n(0)),
            then: [pay(at("p1"), pot)],
            else: [{ k: "if", cond: E.bin("!=", at("m2"), n(0)), then: [pay(at("p2"), pot)], else: [pay(at("p1"), at("stake")), pay(at("p2"), at("stake"))] }],
          },
        ],
      },
      {
        name: "cancel",
        doc: "Tant que personne n'est entré, l'ouvreur reprend sa mise.",
        params: [{ name: "id", type: u64 }],
        body: [
          { k: "require", cond: eq(at("phase"), n(1)), error: "NotOpen" },
          { k: "require", cond: eq(caller, at("p1")), error: "NotPlayer" },
          set("phase", n(3)),
          pay(at("p1"), at("stake")),
        ],
      },
    ],
    notes: ["Jeu original écrit pour ce dépôt. Un sel aléatoire de 32 octets par coup : sans lui, cinq essais suffisent à deviner une force."],
    warnings: [],
  };
}

/** hash(force, sel) : ce que le joueur publie avant de révéler. */
export const commitOf = (force: number, salt: string): string => hashWords([`0x${force.toString(16)}`, salt]);
const salt = (k: number): string => hashWords([`0x${(1000 + k).toString(16)}`]);

/** Une soirée de parties : toutes les issues, les tricheries refusées, les délais. */
export function soiree(): Scenario {
  const steps: Scenario["steps"] = [];
  let k = 0;
  const play = (id: number, f1: number, f2: number, stake: number): void => {
    const [s1, s2] = [salt(k++), salt(k++)];
    steps.push({ call: "open", from: "alice", value: stake, args: { id, commit: commitOf(f1, s1) }, at: 1000 * id });
    steps.push({ call: "join", from: "bob", value: stake, args: { id, commit: commitOf(f2, s2) }, at: 1000 * id + 10 });
    steps.push({ call: "reveal", from: "bob", args: { id, force: f2, salt: s2 }, at: 1000 * id + 20 });
    steps.push({ call: "reveal", from: "alice", args: { id, force: f1, salt: s1 }, at: 1000 * id + 30 });
  };
  // toutes les rencontres 1..5 × 1..5
  let id = 1;
  for (let a = 1; a <= 5; a++) for (let b = 1; b <= 5; b++) play(id++, a, b, 10);
  // tricheries et erreurs
  const [sa, sb] = [salt(900), salt(901)];
  const t = 1000 * id;
  steps.push(
    { call: "open", from: "alice", value: 0, args: { id, commit: commitOf(3, sa) }, at: t },
    { call: "open", from: "alice", value: 50, args: { id, commit: commitOf(3, sa) }, at: t },
    { call: "open", from: "bob", value: 50, args: { id, commit: commitOf(3, sa) }, at: t },
    { call: "reveal", from: "alice", args: { id, force: 3, salt: sa }, at: t },
    { call: "join", from: "alice", value: 50, args: { id, commit: commitOf(3, sa) }, at: t },
    { call: "join", from: "bob", value: 49, args: { id, commit: commitOf(5, sb) }, at: t },
    { call: "join", from: "bob", value: 50, args: { id, commit: commitOf(5, sb) }, at: t + 5 },
    { call: "join", from: "carol", value: 50, args: { id, commit: commitOf(5, sb) }, at: t + 6 },
    { call: "cancel", from: "alice", args: { id }, at: t + 6 },
    { call: "reveal", from: "carol", args: { id, force: 5, salt: sb }, at: t + 7 },
    { call: "reveal", from: "bob", args: { id, force: 6, salt: sb }, at: t + 7 },
    // bob voudrait changer de force après coup : refusé
    { call: "reveal", from: "bob", args: { id, force: 4, salt: sb }, at: t + 8 },
    { call: "reveal", from: "bob", args: { id, force: 5, salt: sb }, at: t + 9 },
    { call: "reveal", from: "bob", args: { id, force: 5, salt: sb }, at: t + 10 },
    // alice voit qu'elle perd et ne révèle pas : bob prend le pot après le délai
    { call: "claim", from: "bob", args: { id }, at: t + 5 + DELAY },
    { call: "claim", from: "bob", args: { id }, at: t + 6 + DELAY },
    { call: "claim", from: "bob", args: { id }, at: t + 7 + DELAY },
    { read: "phase", key: id },
  );
  // personne ne révèle : chacun reprend sa mise ; puis une partie annulée
  const t2 = t + 10000;
  steps.push(
    { call: "open", from: "carol", value: 70, args: { id: id + 1, commit: commitOf(1, sa) }, at: t2 },
    { call: "join", from: "alice", value: 70, args: { id: id + 1, commit: commitOf(2, sb) }, at: t2 + 1 },
    { call: "claim", from: "dave", args: { id: id + 1 }, at: t2 + 2 + DELAY },
    { call: "open", from: "carol", value: 30, args: { id: id + 2, commit: commitOf(1, sa) }, at: t2 + 3 + DELAY },
    { call: "cancel", from: "bob", args: { id: id + 2 }, at: t2 + 4 + DELAY },
    { call: "cancel", from: "carol", args: { id: id + 2 }, at: t2 + 5 + DELAY },
    { call: "join", from: "bob", value: 30, args: { id: id + 2, commit: commitOf(1, sa) }, at: t2 + 6 + DELAY },
  );
  return { name: "breche", accounts: { alice: 1000, bob: 1000, carol: 1000, dave: 1000 }, steps };
}
