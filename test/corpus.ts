// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Corpus de conformité : la liste unique de ce que tout interpréteur doit rejouer comme la machine
// de référence. Chaque cas donne un programme pivot et un scénario (plus, au besoin, un programme
// voisin et des options). `src/conformance.ts` les joue sur chaque interpréteur et mesure quelles
// constructions du format (src/ir.ts) ils exercent ; `test/host.test.ts` y prend ses programmes.
import { breche, soiree } from "../examples/breche/breche.ts";
import { dixNiveaux, rempart, troisStyles } from "../examples/rempart/rempart.ts";
import { compileProgram } from "../src/bytecode.ts";
import type { Expr, PivotModule, Type } from "../src/ir.ts";
import { loadScenario } from "../src/run-evm.ts";
import type { Neighbour, Scenario, Step, StepTrace } from "../src/scenario.ts";
import { hashWords, otsPublicKey, otsSign } from "../src/wots.ts";
import { escrow } from "./fixture-escrow.ts";
import { archives, archivesScenario, caserne, caserneScenario } from "./fixture-structs.ts";

export interface CorpusBuild {
  m: PivotModule;
  sc: Scenario;
  /** un autre programme du même hôte, joué d'abord */
  neighbour?: Neighbour;
  /** options passées à l'interpréteur (commission par appel) */
  opts?: { fee?: bigint };
}

export interface CorpusCase {
  /** identifiant court, stable (sert aux filtres et au rapport) */
  name: string;
  title: string;
  build(): CorpusBuild;
  /** points d'entrée que le compilateur DOIT bloquer : le scénario vérifie que leur appel est refusé partout de la même façon */
  blocked?: string[];
  /** trace attendue d'un interpréteur à partir de celle de la référence, quand une option la change (commission) */
  expected?(reference: StepTrace[], built: CorpusBuild): StepTrace[];
  /** écart connu entre la référence et les interpréteurs (cas de KNOWN_GAPS, hors corpus exigé) */
  gap?: string;
  /** limite déclarée d'un interpréteur (par identifiant) : sur lui ce cas diffère ou est refusé, pour une raison propre à sa chaîne ou à cet interpréteur (le texte dit laquelle) */
  hostLimits?: Record<string, string>;
}

const v = (name: string) => ({ k: "var", name }) as const;

// ───────────────────────────── séquestre natif (test/fixture-escrow.ts)

export const escrowScenario = (): Scenario => loadScenario(new URL("./scenarios/native_escrow.json", import.meta.url).pathname);

/** Commission par appel du cas « commission », et le séquestre avec des comptes assez riches pour la payer. */
export const FEE = 3n;
export const richScenario = (): Scenario => ({ ...escrowScenario(), accounts: { alice: 100, bob: 10, carol: 20, dave: 0 } });

/** Avec une commission : mêmes réussites, erreurs, événements et lectures ; le solde natif de qui a réussi un appel baisse de la commission. */
export function withFee(reference: StepTrace[], sc: Scenario, fee: bigint): StepTrace[] {
  const paid: Record<string, bigint> = {};
  return reference.map((t, i) => {
    const st = sc.steps[i];
    if ("call" in st && t.ok === true) paid[`@${st.from}`] = (paid[`@${st.from}`] ?? 0n) + fee;
    return { ...t, balances: { ...t.balances, native: Object.fromEntries(Object.entries(t.balances.native).map(([k, x]) => [k, String(BigInt(x) - (paid[k] ?? 0n))])) } };
  });
}

// ───────────────────────────── appels entre programmes

// Appels entre programmes : « oracle » tient un prix et note qui l'a lu ; « client » l'appelle.
const u256 = { k: "uint", bits: 256 } as const;
const addrT = { k: "address" } as const;
export const base = (): PivotModule => ({ ...escrow(), types: [], keyFns: [], events: [], errors: [{ name: "TooHigh" }] });
export const oracle = (): PivotModule => ({
  ...base(),
  name: "oracle",
  state: [{ name: "price", layout: "value", value: u256 }, { name: "last_reader", layout: "value", value: addrT }],
  events: [{ name: "Read", fields: [{ name: "by", type: addrT }] }],
  entrypoints: [
    { name: "set_price", params: [{ name: "p", type: u256 }], body: [{ k: "assign", target: { k: "stateVal", state: "price" }, value: v("p") }] },
    {
      name: "read_price",
      params: [{ name: "limit", type: u256 }],
      returns: u256,
      body: [
        { k: "require", cond: { k: "bin", op: "<=", l: { k: "stateVal", state: "price" }, r: v("limit") }, error: "TooHigh" },
        { k: "assign", target: { k: "stateVal", state: "last_reader" }, value: { k: "caller" } },
        { k: "emit", event: "Read", args: [{ k: "caller" }] },
        { k: "return", value: { k: "stateVal", state: "price" } },
      ],
    },
    { name: "reader", params: [], returns: addrT, body: [{ k: "return", value: { k: "stateVal", state: "last_reader" } }] },
    // rend à l'appelant (un programme) la monnaie native que ce programme détient
    { name: "refund", params: [{ name: "amount", type: u256 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }] },
    { name: "fund", params: [], payable: true, body: [] },
  ],
});
const xc = (fn: string, args: Expr[], returns?: Type): Expr => ({ k: "xcall", target: v("where"), iface: "IOracle", fn, args, ...(returns ? { returns } : {}) });
export const client = (): PivotModule => ({
  ...base(),
  name: "client",
  state: [{ name: "seen", layout: "value", value: u256 }],
  events: [{ name: "Doubled", fields: [{ name: "value", type: u256 }] }],
  entrypoints: [
    {
      name: "pull",
      params: [{ name: "where", type: addrT }, { name: "limit", type: u256 }],
      returns: u256,
      body: [
        { k: "assign", target: { k: "stateVal", state: "seen" }, value: { k: "bin", op: "*", l: xc("read_price", [v("limit")], u256), r: { k: "lit", type: u256, value: "2" } } },
        { k: "emit", event: "Doubled", args: [{ k: "stateVal", state: "seen" }] },
        { k: "return", value: { k: "stateVal", state: "seen" } },
      ],
    },
    { name: "who_read", params: [{ name: "where", type: addrT }], returns: addrT, body: [{ k: "return", value: xc("reader", [], addrT) }] },
    { name: "me", params: [], returns: addrT, body: [{ k: "return", value: { k: "self" } }] },
    { name: "take", params: [{ name: "where", type: addrT }, { name: "amount", type: u256 }], body: [{ k: "let", name: "r", init: xc("refund", [v("amount")]) }] },
    { name: "pay_out", params: [{ name: "amount", type: u256 }], body: [{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }] },
  ],
});
export const duo: Scenario = {
  name: "un programme en appelle un autre",
  accounts: { alice: 1000, bob: 0 },
  steps: [
    { call: "pull", from: "bob", args: { where: "@oracle", limit: 100 } },
    { call: "pull", from: "bob", args: { where: "@oracle", limit: 10 } },
    { read: "seen" },
    { call: "who_read", from: "bob", args: { where: "@oracle" } },
    { call: "me", from: "bob" },
    { call: "pull", from: "bob", args: { where: "@alice", limit: 100 } },
    { call: "take", from: "bob", args: { where: "@oracle", amount: 500 } },
    { call: "take", from: "bob", args: { where: "@oracle", amount: 300 } },
    { call: "pay_out", from: "bob", args: { amount: 301 } },
    { call: "pay_out", from: "bob", args: { amount: 300 } },
  ],
};
export const neighbour = (): Neighbour => ({ m: oracle(), name: "oracle", ifaces: ["IOracle"], steps: [{ call: "set_price", from: "alice", args: { p: 21 } }, { call: "fund", from: "alice", value: 400 }] as Step[] });

/** Un programme qui se rappelle lui-même sans fin : la profondeur d'appel est bornée. */
export const loop = (): PivotModule => ({ ...base(), name: "loop", state: [], entrypoints: [{ name: "again", params: [{ name: "where", type: addrT }], body: [{ k: "let", name: "r", init: { k: "xcall", target: v("where"), iface: "ISelf", fn: "again", args: [v("where")] } }] }] });
export const recursion: Scenario = { name: "récursion", accounts: { alice: 0 }, steps: [{ call: "again", from: "alice", args: { where: "@contract" } }] };

// ───────────────────────────── textes

// Textes longs : un carnet garde un préfixe, y accole un numéro et un suffixe.
const str = { k: "string" } as const;
const sv = (state: string): Expr => ({ k: "stateVal", state });
const call = (fn: "concat" | "text" | "len", ...args: Expr[]): Expr => ({ k: "call", fn, args });
export const notebook = (): PivotModule => ({
  ...base(),
  name: "notebook",
  state: [{ name: "prefix", layout: "value", value: str }, { name: "labels", layout: "map", key: u256, value: str }],
  events: [{ name: "Labelled", fields: [{ name: "id", type: u256 }, { name: "label", type: str }] }],
  entrypoints: [
    { name: "set_prefix", params: [{ name: "p", type: str }], body: [{ k: "assign", target: sv("prefix"), value: v("p") }] },
    {
      name: "label",
      params: [{ name: "id", type: u256 }, { name: "suffix", type: str }],
      returns: str,
      body: [
        { k: "let", name: "s", type: str, init: call("concat", sv("prefix"), call("text", v("id")), v("suffix")) },
        { k: "assign", target: { k: "mapGet", state: "labels", key: v("id") }, value: v("s") },
        { k: "emit", event: "Labelled", args: [v("id"), v("s")] },
        { k: "return", value: v("s") },
      ],
    },
    { name: "length_of", params: [{ name: "id", type: u256 }], returns: { k: "uint", bits: 64 }, body: [{ k: "return", value: call("len", { k: "mapGet", state: "labels", key: v("id") }) }] },
    { name: "same", params: [{ name: "id", type: u256 }, { name: "t", type: str }], returns: { k: "bool" }, body: [{ k: "return", value: { k: "bin", op: "==", l: { k: "mapGet", state: "labels", key: v("id") }, r: v("t") } }] },
    { name: "motto", params: [], returns: str, body: [{ k: "return", value: { k: "lit", type: str, value: "Un texte littéral de plus de trente et un octets, avec des accents : é à ü." } }] },
    { name: "grow", params: [{ name: "id", type: u256 }], returns: { k: "uint", bits: 64 }, body: [
      { k: "assign", target: { k: "mapGet", state: "labels", key: v("id") }, value: call("concat", { k: "mapGet", state: "labels", key: v("id") }, { k: "mapGet", state: "labels", key: v("id") }) },
      { k: "return", value: call("len", { k: "mapGet", state: "labels", key: v("id") }) },
    ] },
  ],
});
export const base40 = "https://exemple.invalid/objets/serie-a/"; // 39 octets
export const texts: Scenario = {
  name: "textes courts et longs",
  accounts: { alice: 0 },
  steps: [
    { call: "label", from: "alice", args: { id: 7, suffix: "" } },
    { call: "set_prefix", from: "alice", args: { p: "n°" } },
    { call: "label", from: "alice", args: { id: 7, suffix: ".json" } },
    { read: "labels", key: 7 },
    { call: "length_of", from: "alice", args: { id: 7 } },
    { call: "set_prefix", from: "alice", args: { p: base40 } },
    { read: "prefix" },
    { call: "label", from: "alice", args: { id: 123456789, suffix: ".json" } },
    { read: "labels", key: 123456789 },
    { call: "length_of", from: "alice", args: { id: 123456789 } },
    { call: "same", from: "alice", args: { id: 123456789, t: `${base40}123456789.json` } },
    { call: "same", from: "alice", args: { id: 123456789, t: `${base40}123456789.jso` } },
    { call: "label", from: "alice", args: { id: 1, suffix: "/un-suffixe-lui-aussi-plus-long-que-trente-et-un-octets" } },
    { call: "motto", from: "alice" },
    { call: "length_of", from: "alice", args: { id: 99 } },
    ...[1, 2, 3, 4, 5].map((): Step => ({ call: "grow", from: "alice", args: { id: 1 } })),
  ],
};

// ───────────────────────────── signataires et listes

// Plusieurs signataires par appel et listes en paramètre : un conseil compte ceux de ses membres qui ont signé.
const u64 = { k: "uint", bits: 64 } as const;
const n64 = (x: number): Expr => ({ k: "lit", type: u64, value: String(x) });
const addrs = { k: "array", of: { k: "address" } } as const;
export const council = (): PivotModule => ({
  ...base(),
  name: "council",
  state: [{ name: "approved", layout: "map", key: u256, value: u64 }],
  errors: [{ name: "NotEnoughSignatures" }],
  entrypoints: [
    {
      name: "decide",
      params: [{ name: "id", type: u256 }, { name: "members", type: addrs }, { name: "threshold", type: u64 }],
      returns: u64,
      body: [
        { k: "let", name: "n", type: u64, init: n64(0) },
        { k: "let", name: "i", type: u64, init: n64(0) },
        { k: "while", cond: { k: "bin", op: "<", l: v("i"), r: call("len", v("members")) }, body: [
          { k: "if", cond: { k: "signed", who: { k: "index", of: v("members"), index: v("i") } }, then: [{ k: "assign", target: v("n"), value: { k: "bin", op: "+", l: v("n"), r: n64(1) } }] },
          { k: "assign", target: v("i"), value: { k: "bin", op: "+", l: v("i"), r: n64(1) } },
        ] },
        { k: "require", cond: { k: "bin", op: ">=", l: v("n"), r: v("threshold") }, error: "NotEnoughSignatures" },
        { k: "assign", target: { k: "mapGet", state: "approved", key: v("id") }, value: v("n") },
        { k: "return", value: v("n") },
      ],
    },
    { name: "pick", params: [{ name: "members", type: addrs }, { name: "i", type: u64 }, { name: "amounts", type: { k: "array", of: u64 } }], returns: { k: "address" }, body: [
      { k: "require", cond: { k: "bin", op: "==", l: call("len", v("members")), r: call("len", v("amounts")) }, error: "NotEnoughSignatures" },
      { k: "assign", target: { k: "mapGet", state: "approved", key: { k: "lit", type: u256, value: "0" } }, value: { k: "index", of: v("amounts"), index: v("i") } },
      { k: "return", value: { k: "index", of: v("members"), index: v("i") } },
    ] },
    { name: "did_sign", params: [{ name: "who", type: { k: "address" } }], returns: { k: "bool" }, body: [{ k: "return", value: { k: "signed", who: v("who") } }] },
  ],
});
const all = ["@alice", "@bob", "@carol", "@dave"];
export const cosigned: Scenario = {
  name: "plusieurs signataires",
  accounts: { alice: 1000, bob: 1000, carol: 1000, dave: 1000 },
  steps: [
    { call: "decide", from: "alice", args: { id: 1, members: all, threshold: 2 } },
    { call: "decide", from: "alice", signers: ["bob"], args: { id: 1, members: all, threshold: 2 } },
    { read: "approved", key: 1 },
    { call: "decide", from: "dave", signers: ["bob", "carol", "alice"], args: { id: 2, members: all, threshold: 4 } },
    { call: "decide", from: "dave", signers: ["bob", "carol"], args: { id: 3, members: ["@alice", "@bob", "@carol"], threshold: 3 } },
    { call: "decide", from: "dave", signers: ["bob", "carol"], args: { id: 3, members: ["@alice", "@bob", "@carol"], threshold: 2 } },
    { call: "decide", from: "dave", args: { id: 4, members: [], threshold: 0 } },
    { call: "decide", from: "bob", signers: ["carol"], args: { id: 5, members: ["@carol", "@carol", "@bob"], threshold: 3 } },
    { call: "did_sign", from: "alice", args: { who: "@alice" } },
    { call: "did_sign", from: "alice", args: { who: "@bob" } },
    { call: "did_sign", from: "alice", signers: ["bob"], args: { who: "@bob" } },
    { call: "did_sign", from: "alice", signers: ["bob"], args: { who: "@0" } },
    { call: "pick", from: "alice", args: { members: all, i: 2, amounts: [5, 6, 7, 8] } },
    { call: "pick", from: "alice", args: { members: all, i: 4, amounts: [5, 6, 7, 8] } },
    { call: "pick", from: "alice", args: { members: all, i: 0, amounts: [5] } },
    { read: "approved", key: 0 },
  ],
};

// ───────────────────────────── sous-programmes

// Sous-programmes : du code partagé par plusieurs points d'entrée, avec ses propres variables.
const ic = (fn: string, ...args: Expr[]): Expr => ({ k: "icall", fn, args });
const add = (l: Expr, r: Expr): Expr => ({ k: "bin", op: "+", l, r });
export const shared = (): PivotModule => ({
  ...council(),
  name: "shared",
  functions: [
    { name: "count_signed", params: [{ name: "members", type: addrs }], returns: u64, body: [
      { k: "let", name: "n", type: u64, init: n64(0) },
      { k: "let", name: "i", type: u64, init: n64(0) },
      { k: "while", cond: { k: "bin", op: "<", l: v("i"), r: call("len", v("members")) }, body: [
        { k: "if", cond: { k: "signed", who: { k: "index", of: v("members"), index: v("i") } }, then: [{ k: "assign", target: v("n"), value: add(v("n"), n64(1)) }] },
        { k: "assign", target: v("i"), value: add(v("i"), n64(1)) },
      ] },
      { k: "return", value: v("n") },
    ] },
    { name: "need", params: [{ name: "n", type: u64 }, { name: "threshold", type: u64 }], body: [{ k: "require", cond: { k: "bin", op: ">=", l: v("n"), r: v("threshold") }, error: "NotEnoughSignatures" }] },
    { name: "twice", params: [{ name: "n", type: u64 }], returns: u64, body: [{ k: "if", cond: { k: "bin", op: ">", l: v("n"), r: n64(100) }, then: [{ k: "return", value: v("n") }] }, { k: "return", value: add(v("n"), v("n")) }] },
    { name: "quad", params: [{ name: "x", type: u64 }], returns: u64, body: [{ k: "let", name: "n", type: u64, init: ic("twice", v("x")) }, { k: "return", value: ic("twice", v("n")) }] },
    { name: "note", params: [{ name: "id", type: u256 }, { name: "n", type: u64 }], body: [{ k: "assign", target: { k: "mapGet", state: "approved", key: v("id") }, value: v("n") }] },
  ],
  entrypoints: [
    { name: "decide", params: [{ name: "id", type: u256 }, { name: "members", type: addrs }, { name: "threshold", type: u64 }], returns: u64, body: [
      { k: "let", name: "n", type: u64, init: ic("count_signed", v("members")) },
      { k: "icall", fn: "need", args: [v("n"), v("threshold")] },
      { k: "icall", fn: "note", args: [v("id"), ic("quad", v("n"))] },
      // les variables de l'appelant sont intactes après les appels
      { k: "return", value: add(v("n"), v("threshold")) },
    ] },
    { name: "quadruple", params: [{ name: "x", type: u64 }], returns: u64, body: [{ k: "icall", fn: "twice", args: [v("x")] }, { k: "return", value: add(ic("quad", v("x")), ic("twice", n64(1))) }] },
  ],
});
export const sharing: Scenario = {
  name: "sous-programmes",
  accounts: { alice: 1000, bob: 1000, carol: 1000 },
  steps: [
    { call: "decide", from: "alice", args: { id: 1, members: ["@alice", "@bob", "@carol"], threshold: 2 } },
    { call: "decide", from: "alice", signers: ["carol"], args: { id: 1, members: ["@alice", "@bob", "@carol"], threshold: 2 } },
    { read: "approved", key: 1 },
    { call: "quadruple", from: "bob", args: { x: 5 } },
    { call: "quadruple", from: "bob", args: { x: 60 } },
    { call: "quadruple", from: "bob", args: { x: 500 } },
  ],
};

// ───────────────────────────── signature à usage unique

// Signature à usage unique à base de hachage (résistante au quantique) : un coffre dont le
// retrait exige, en plus de l'appelant, une signature WOTS ; la clé est remplacée à chaque usage.
const b32: Type = { k: "bytes32" };
const sigT: Type = { k: "array", of: b32 };
const hsh = (...args: Expr[]): Expr => ({ k: "call", fn: "hash", args });
export const safe = (): PivotModule => ({
  ...council(),
  name: "safe",
  state: [
    { name: "keys", layout: "map", key: { k: "address" }, value: b32 },
    { name: "paid", layout: "map", key: { k: "address" }, value: u64 },
    { name: "commits", layout: "map", key: { k: "address" }, value: b32 },
  ],
  errors: [{ name: "BadOneTimeSignature" }, { name: "AlreadySet" }, { name: "BadReveal" }],
  entrypoints: [
    { name: "enroll", params: [{ name: "key", type: b32 }], body: [
      { k: "require", cond: { k: "bin", op: "==", l: { k: "mapGet", state: "keys", key: { k: "caller" } }, r: { k: "lit", type: b32, value: `0x${"00".repeat(32)}` } }, error: "AlreadySet" },
      { k: "assign", target: { k: "mapGet", state: "keys", key: { k: "caller" } }, value: v("key") },
    ] },
    // le message signé lie le montant et la clé suivante : ni l'un ni l'autre ne peut être changé en route
    { name: "pay", params: [{ name: "amount", type: u64 }, { name: "next", type: b32 }, { name: "sig", type: sigT }], returns: u64, body: [
      { k: "require", cond: { k: "call", fn: "ots_verify", args: [{ k: "mapGet", state: "keys", key: { k: "caller" } }, hsh(v("amount"), v("next")), v("sig")] }, error: "BadOneTimeSignature" },
      { k: "assign", target: { k: "mapGet", state: "keys", key: { k: "caller" } }, value: v("next") },
      { k: "assign", target: { k: "mapGet", state: "paid", key: { k: "caller" } }, value: add({ k: "mapGet", state: "paid", key: { k: "caller" } }, v("amount")) },
      { k: "return", value: { k: "mapGet", state: "paid", key: { k: "caller" } } },
    ] },
    // coup caché puis révélé (jeu) : seul le hachage est publié d'abord
    { name: "commit", params: [{ name: "h", type: b32 }], body: [{ k: "assign", target: { k: "mapGet", state: "commits", key: { k: "caller" } }, value: v("h") }] },
    { name: "reveal", params: [{ name: "move", type: u64 }, { name: "salt", type: b32 }], returns: u64, body: [
      { k: "require", cond: { k: "bin", op: "==", l: hsh(v("move"), v("salt")), r: { k: "mapGet", state: "commits", key: { k: "caller" } } }, error: "BadReveal" },
      { k: "return", value: v("move") },
    ] },
    { name: "digest", params: [{ name: "amount", type: u64 }, { name: "next", type: b32 }], returns: b32, body: [{ k: "return", value: hsh(v("amount"), v("next")) }] },
  ],
});
const seed = (n: number) => hashWords([`0x${n.toString(16)}`]);
export const [k1, k2, k3] = [1, 2, 3].map((n) => otsPublicKey(seed(n)));
export const w = (n: number) => `0x${n.toString(16).padStart(64, "0")}`;
export const s1 = otsSign(seed(1), hashWords([w(40), k2]));
const s2 = otsSign(seed(2), hashWords([w(7), k3]));
const salt = seed(99);
export const safety: Scenario = {
  name: "signature à usage unique",
  accounts: { alice: 1000, bob: 1000 },
  steps: [
    { call: "enroll", from: "alice", args: { key: k1 } },
    { call: "enroll", from: "alice", args: { key: k2 } },
    { call: "digest", from: "bob", args: { amount: 40, next: k2 } },
    // montant changé, clé suivante changée, signature tronquée ou altérée, autre compte : refusés
    { call: "pay", from: "alice", args: { amount: 41, next: k2, sig: s1 } },
    { call: "pay", from: "alice", args: { amount: 40, next: k3, sig: s1 } },
    { call: "pay", from: "alice", args: { amount: 40, next: k2, sig: s1.slice(0, 66) } },
    { call: "pay", from: "alice", args: { amount: 40, next: k2, sig: [...s1.slice(0, 66), s1[0]] } },
    { call: "pay", from: "alice", args: { amount: 40, next: k2 } },
    { call: "pay", from: "bob", args: { amount: 40, next: k2, sig: s1 } },
    { call: "pay", from: "alice", args: { amount: 40, next: k2, sig: s1 } },
    // la clé a changé : la même signature ne sert plus
    { call: "pay", from: "alice", args: { amount: 40, next: k2, sig: s1 } },
    { call: "pay", from: "alice", args: { amount: 7, next: k3, sig: s2 } },
    { read: "keys", key: "@alice" },
    { call: "commit", from: "bob", args: { h: hashWords([w(2), salt]) } },
    { call: "reveal", from: "bob", args: { move: 1, salt } },
    { call: "reveal", from: "bob", args: { move: 2, salt } },
  ],
};
export const safetyTrace = ["ok", "AlreadySet", hashWords([w(40), k2]), "BadOneTimeSignature", "BadOneTimeSignature", "BadOneTimeSignature", "BadOneTimeSignature", "BadOneTimeSignature", "BadOneTimeSignature", "40", "BadOneTimeSignature", "47", k3, "ok", "BadReveal", "2"];

// ───────────────────────────── calcul : opérateurs, entiers signés, constantes

const u8: Type = { k: "uint", bits: 8 };
const i64: Type = { k: "int", bits: 64 };
const i8: Type = { k: "int", bits: 8 };
const bin = (op: Extract<Expr, { k: "bin" }>["op"], l: Expr, r: Expr): Expr => ({ k: "bin", op, l, r });
const cst = (name: string): Expr => ({ k: "const", name });
const mm = (fn: "min" | "max", l: Expr, r: Expr): Expr => ({ k: "call", fn, args: [l, r] });
const p = (name: string, type: Type) => ({ name, type });

/** Une calculette : chaque point d'entrée exerce une famille d'opérateurs, bornes comprises. */
export const calc = (): PivotModule => ({
  ...base(),
  name: "calc",
  state: [{ name: "acc", layout: "value", value: u64 }],
  consts: [
    { name: "LIMIT", type: u64, value: n64(1000) },
    { name: "DOUBLE_LIMIT", type: u64, value: bin("*", cst("LIMIT"), n64(2)) },
  ],
  events: [
    { name: "Bits", fields: [p("and", u64), p("or", u64), p("xor", u64), p("shl", u64), p("shr", u64), p("not", u64)] },
    { name: "Signed", fields: [p("neg", i64), p("lo", i64), p("hi", i64), p("quo", i64), p("rem", i64), p("narrow", i8), p("unsigned", u64)] },
  ],
  errors: [{ name: "TooBig" }, { name: "Underflow" }],
  entrypoints: [
    { name: "pow", params: [p("a", u64), p("b", u64)], returns: u64, body: [{ k: "return", value: bin("**", v("a"), v("b")) }] },
    { name: "bits", params: [p("a", u64), p("b", u64)], body: [{ k: "emit", event: "Bits", args: [bin("&", v("a"), v("b")), bin("|", v("a"), v("b")), bin("^", v("a"), v("b")), bin("<<", v("a"), v("b")), bin(">>", v("a"), v("b")), { k: "un", op: "~", e: v("a") }] }] },
    {
      name: "signed",
      params: [p("x", i64), p("y", i64)],
      returns: i64,
      body: [
        { k: "emit", event: "Signed", args: [{ k: "un", op: "-", e: v("x") }, mm("min", v("x"), v("y")), mm("max", v("x"), v("y")), bin("/", v("x"), v("y")), bin("%", v("x"), v("y")), { k: "cast", to: i8, e: v("x") }, { k: "cast", to: u64, e: v("x") }] },
        // écart absolu
        { k: "return", value: { k: "cond", c: bin("<", v("x"), v("y")), t: bin("-", v("y"), v("x")), f: bin("-", v("x"), v("y")) } },
      ],
    },
    { name: "logic", params: [p("a", { k: "bool" }), p("b", { k: "bool" })], returns: { k: "bool" }, body: [{ k: "return", value: bin("||", { k: "un", op: "!", e: v("a") }, bin("&&", v("a"), v("b"))) }] },
    {
      name: "limits",
      params: [p("a", u64), p("b", u64)],
      returns: u64,
      body: [
        { k: "note", text: "le plus petit des deux, plafonné à LIMIT ; refusé si le plus grand dépasse le double" },
        { k: "let", name: "lo", type: u64, init: mm("min", v("a"), v("b")) },
        { k: "let", name: "hi", type: u64, init: mm("max", v("a"), v("b")) },
        { k: "if", cond: bin(">", v("hi"), cst("DOUBLE_LIMIT")), then: [{ k: "revert", error: "TooBig" }] },
        { k: "return", value: { k: "cond", c: bin(">", v("lo"), cst("LIMIT")), t: cst("LIMIT"), f: v("lo") } },
      ],
    },
    {
      name: "accumulate",
      params: [p("x", u64)],
      returns: u64,
      body: [
        { k: "assign", target: sv("acc"), op: "+", value: v("x") },
        { k: "assign", target: sv("acc"), op: "*", value: n64(3) },
        { k: "assign", target: sv("acc"), op: "-", value: n64(5), checked: { error: "Underflow" } },
        { k: "assign", target: sv("acc"), op: "/", value: v("x") },
        { k: "return", value: sv("acc") },
      ],
    },
    { name: "narrow", params: [p("a", u64)], returns: u8, body: [{ k: "return", value: { k: "cast", to: u8, e: v("a") } }] },
  ],
});
const U64_MAX = "18446744073709551615";
const I64_MIN = "-9223372036854775808";
const two = (call: string, pairs: [number | string, number | string][], names: [string, string] = ["a", "b"]): Step[] => pairs.map(([a, b]) => ({ call, from: "alice", args: { [names[0]]: a, [names[1]]: b } }));
export const calculs: Scenario = {
  name: "opérateurs et bornes",
  accounts: { alice: 0 },
  steps: [
    // puissance : résultats exacts, puis dépassement de 64 bits
    ...two("pow", [[2, 10], [2, 63], [2, 64], [0, 0], [0, 5], [10, 19], [10, 20], [3, 40], [3, 41], [1, U64_MAX]]),
    // bits : décalages jusqu'à la largeur du type et au-delà
    ...two("bits", [[12, 10], [255, 4], [1, 63], [1, 64], [U64_MAX, 1], [5, 300], [0, 0]]),
    // entiers signés : la division tronque vers zéro, le reste a le signe du dividende
    ...two("signed", [[7, 2], [-7, 2], [7, -2], [-7, -2], [5, 0], [200, 1], [-129, 1], [-1, -1], [I64_MIN, 1], ["9223372036854775807", -1]], ["x", "y"]),
    ...([[true, true], [true, false], [false, true], [false, false]] as const).map(([a, b]): Step => ({ call: "logic", from: "alice", args: { a, b } })),
    ...two("limits", [[3, 9], [1500, 2000], [1500, 2001], [1000, 1001], [0, 0]]),
    // += 1, ×3, −5 : la soustraction déborde sous zéro avec l'erreur déclarée ; puis division par zéro
    ...[0, 1, 2, 10, 0, U64_MAX].map((x): Step => ({ call: "accumulate", from: "alice", args: { x } })),
    { read: "acc" },
    ...[255, 256, 65535, U64_MAX].map((a): Step => ({ call: "narrow", from: "alice", args: { a } })),
  ],
};

// ───────────────────────────── jetons : transferts, soldes, autorisation

const tok = { kind: "fungible", token: v("token") } as const;
const me: Expr = { k: "caller" };
const deposits: Expr = { k: "mapGet", state: "deposits", key: me };

/** Un coffre à jetons : dépôt, retrait, prélèvement chez un tiers qui a signé, pourboire en monnaie native. */
export const vault = (): PivotModule => ({
  ...base(),
  name: "token_vault",
  state: [{ name: "deposits", layout: "map", key: addrT, value: u256 }, { name: "tips", layout: "value", value: u256 }],
  events: [{ name: "Deposited", fields: [p("who", addrT), p("amount", u256), p("held", u256)] }],
  errors: [{ name: "NotEnough" }],
  entrypoints: [
    {
      name: "deposit",
      params: [p("token", addrT), p("amount", u256)],
      body: [
        { k: "transfer", asset: tok, from: { k: "address", expr: me }, to: { k: "contract" }, amount: v("amount") },
        { k: "assign", target: deposits, op: "+", value: v("amount") },
        { k: "emit", event: "Deposited", args: [me, v("amount"), { k: "call", fn: "balance", args: [], asset: tok }] },
      ],
    },
    {
      name: "withdraw",
      params: [p("token", addrT), p("amount", u256)],
      body: [
        { k: "require", cond: bin(">=", deposits, v("amount")), error: "NotEnough" },
        { k: "assign", target: deposits, op: "-", value: v("amount") },
        { k: "transfer", asset: tok, from: { k: "contract" }, to: { k: "address", expr: me }, amount: v("amount") },
      ],
    },
    // prélève chez un tiers : il doit avoir signé l'appel
    { name: "pull", params: [p("token", addrT), p("who", addrT), p("amount", u256)], body: [{ k: "transfer", asset: tok, from: { k: "address", expr: v("who") }, to: { k: "address", expr: me }, amount: v("amount") }] },
    { name: "give", params: [p("token", addrT), p("to", addrT), p("amount", u256)], body: [{ k: "transfer", asset: tok, from: { k: "address", expr: me }, to: { k: "address", expr: v("to") }, amount: v("amount") }] },
    { name: "held", params: [p("token", addrT)], returns: u256, body: [{ k: "return", value: { k: "call", fn: "balance", args: [], asset: tok } }] },
    { name: "of", params: [p("token", addrT), p("who", addrT)], returns: u256, body: [{ k: "return", value: { k: "call", fn: "balance", args: [v("who")], asset: tok } }] },
    {
      name: "tip",
      params: [p("amount", u256)],
      payable: true,
      body: [
        { k: "transfer", asset: { kind: "native" }, from: { k: "address", expr: me }, to: { k: "contract" }, amount: v("amount") },
        { k: "assign", target: sv("tips"), op: "+", value: { k: "value" } },
      ],
    },
    { name: "native_held", params: [], returns: u256, body: [{ k: "return", value: { k: "call", fn: "balance", args: [], asset: { kind: "native" } } }] },
    { name: "native_decimals", params: [], returns: u8, body: [{ k: "return", value: { k: "call", fn: "decimals", args: [], asset: { kind: "native" } } }] },
  ],
});
export const jetons: Scenario = {
  name: "coffre à jetons",
  accounts: { alice: 100, bob: 50, carol: 0 },
  tokens: { TOK: { alice: 500, bob: 20 }, ALT: { bob: 30 } },
  steps: [
    { call: "deposit", from: "alice", args: { token: "$TOK", amount: 200 } },
    { call: "held", from: "carol", args: { token: "$TOK" } },
    // solde de l'appelant et du programme (celui d'un tiers : cas « solde-jeton-tiers »)
    { call: "of", from: "alice", args: { token: "$TOK", who: "@alice" } },
    { call: "of", from: "alice", args: { token: "$TOK", who: "@contract" } },
    { call: "deposit", from: "bob", args: { token: "$TOK", amount: 21 } },
    { call: "deposit", from: "bob", args: { token: "$TOK", amount: 20 } },
    { call: "withdraw", from: "bob", args: { token: "$TOK", amount: 21 } },
    // le coffre ne détient pas cet autre jeton
    { call: "withdraw", from: "bob", args: { token: "$ALT", amount: 5 } },
    { call: "withdraw", from: "alice", args: { token: "$TOK", amount: 150 } },
    { read: "deposits", key: "@alice" },
    // prélèvement chez alice, qui n'a pas signé : refusé (avec sa signature : voir KNOWN_GAPS)
    { call: "pull", from: "carol", args: { token: "$TOK", who: "@alice", amount: 10 } },
    { call: "of", from: "carol", args: { token: "$TOK", who: "@carol" } },
    { call: "give", from: "alice", args: { token: "$TOK", to: "@bob", amount: 40 } },
    { call: "give", from: "carol", args: { token: "$ALT", to: "@bob", amount: 1 } },
    { call: "held", from: "carol", args: { token: "$ALT" } },
    // monnaie native : le montant annoncé doit être le montant joint
    { call: "tip", from: "alice", value: 5, args: { amount: 5 } },
    { call: "tip", from: "alice", value: 5, args: { amount: 6 } },
    { call: "tip", from: "bob", value: 0, args: { amount: 0 } },
    { call: "native_held", from: "carol" },
    { read: "tips" },
    { call: "native_decimals", from: "carol" },
  ],
};

/** Le solde en jetons d'un compte qui n'est ni l'appelant ni le programme. */
export const soldeTiers: Scenario = {
  name: "solde en jetons d'un tiers",
  accounts: { alice: 0, bob: 0, carol: 0 },
  tokens: { TOK: { alice: 500, bob: 20 } },
  steps: [
    { call: "deposit", from: "alice", args: { token: "$TOK", amount: 200 } },
    { call: "of", from: "carol", args: { token: "$TOK", who: "@alice" } },
    { call: "of", from: "carol", args: { token: "$TOK", who: "@bob" } },
  ],
};

/** Le solde en jetons de l'adresse nulle : zéro pour la machine de référence. */
export const soldeNul: Scenario = {
  name: "solde en jetons de l'adresse nulle",
  accounts: { alice: 0, carol: 0 },
  tokens: { TOK: { alice: 500 } },
  steps: [{ call: "of", from: "carol", args: { token: "$TOK", who: "@0" } }],
};

// ───────────────────────────── formes : enum, octets fixes, struct écrite d'un coup, adresse d'une clé

const phaseT: Type = { k: "named", name: "Phase" };
const profileT: Type = { k: "named", name: "Profile" };
const tagT: Type = { k: "fbytes", len: 4 };
const i32: Type = { k: "int", bits: 32 };
const u32: Type = { k: "uint", bits: 32 };
const profile = (who: Expr): Expr => ({ k: "mapGet", state: "profiles", key: who });
const fld = (of: Expr, name: string): Expr => ({ k: "field", of, name });
const vaultAddr = (owner: Expr, seq: Expr): Expr => ({ k: "keyAddr", key: { k: "key", fn: "vault", args: [owner, seq] } });

/** Un registre de profils : une phase (enum), une étiquette de 4 octets, un score signé, des structs dans une table et dans une variable. */
export const registry = (): PivotModule => ({
  ...base(),
  name: "registry",
  types: [
    { kind: "enum", name: "Phase", variants: ["Idle", "Open", "Closed"] },
    { kind: "struct", name: "Profile", fields: [p("owner", addrT), p("phase", phaseT), p("tag", tagT), p("score", i32)] },
  ],
  state: [
    { name: "phase", layout: "value", value: phaseT },
    { name: "profiles", layout: "map", key: addrT, value: profileT },
    { name: "best", layout: "value", value: profileT },
    { name: "vaults", layout: "map", key: u32, value: addrT },
  ],
  keyFns: [{ name: "vault", params: [p("owner", addrT), p("seq", u32)], parts: [{ k: "lit", value: "vault" }, { k: "param", name: "owner" }, { k: "param", name: "seq" }] }],
  events: [{ name: "Enrolled", fields: [p("who", addrT), p("phase", phaseT), p("tag", tagT), p("score", i32)] }],
  errors: [{ name: "NotOpen" }],
  entrypoints: [
    { name: "set_phase", params: [p("to", phaseT)], body: [{ k: "assign", target: sv("phase"), value: v("to") }] },
    {
      name: "enroll",
      params: [p("tag", tagT), p("score", i32)],
      body: [
        { k: "require", cond: bin("==", sv("phase"), { k: "lit", type: phaseT, value: "Open" }), error: "NotOpen" },
        { k: "assign", target: profile(me), value: { k: "struct", name: "Profile", fields: [{ name: "owner", value: me }, { name: "phase", value: sv("phase") }, { name: "tag", value: v("tag") }, { name: "score", value: v("score") }] } },
        { k: "emit", event: "Enrolled", args: [me, sv("phase"), v("tag"), v("score")] },
      ],
    },
    { name: "adjust", params: [p("delta", i32)], returns: i32, body: [{ k: "assign", target: fld(profile(me), "score"), op: "+", value: v("delta") }, { k: "return", value: fld(profile(me), "score") }] },
    // la struct est écrite d'un coup : un champ omis (la phase) est remis à zéro
    { name: "promote", params: [], body: [{ k: "assign", target: sv("best"), value: { k: "struct", name: "Profile", fields: [{ name: "owner", value: me }, { name: "tag", value: { k: "lit", type: tagT, value: "0xc0ffee00" } }, { name: "score", value: { k: "un", op: "-", e: fld(profile(me), "score") } }] } }] },
    { name: "tag_is", params: [p("who", addrT), p("tag", tagT)], returns: { k: "bool" }, body: [{ k: "return", value: bin("==", fld(profile(v("who")), "tag"), v("tag")) }] },
    { name: "phase_of", params: [p("who", addrT)], returns: phaseT, body: [{ k: "return", value: fld(profile(v("who")), "phase") }] },
    // adresse d'un enregistrement dérivé (celle d'un PDA sur Solana) : elle dépend de la chaîne, on n'en compare que l'égalité
    { name: "bind", params: [p("seq", u32)], body: [{ k: "assign", target: { k: "mapGet", state: "vaults", key: v("seq") }, value: vaultAddr(me, v("seq")) }] },
    { name: "bound", params: [p("who", addrT), p("seq", u32), p("slot", u32)], returns: { k: "bool" }, body: [{ k: "return", value: bin("==", { k: "mapGet", state: "vaults", key: v("slot") }, vaultAddr(v("who"), v("seq"))) }] },
    // une expression que le lecteur n'a pas traduite : le point d'entrée est refusé partout
    { name: "legacy", params: [p("x", u64)], returns: u64, body: [{ k: "return", value: bin("+", v("x"), { k: "opaque", lang: "rust", text: "ctx.remaining_accounts.len() as u64", reason: "exemple d'expression non traduite" }) }] },
  ],
});
export const formes: Scenario = {
  name: "enum, octets fixes, struct, adresse de clé",
  accounts: { alice: 0, bob: 0 },
  steps: [
    { read: "phase" },
    { call: "enroll", from: "alice", args: { tag: "0xdeadbeef", score: -3 } },
    { call: "set_phase", from: "alice", args: { to: "Open" } },
    { read: "phase" },
    { call: "enroll", from: "alice", args: { tag: "0xdeadbeef", score: -3 } },
    { read: "profiles", key: "@alice" },
    { read: "profiles", key: "@bob" },
    { call: "adjust", from: "alice", args: { delta: -4 } },
    { call: "adjust", from: "alice", args: { delta: 10 } },
    { call: "adjust", from: "alice", args: { delta: 2147483647 } },
    { call: "tag_is", from: "bob", args: { who: "@alice", tag: "0xdeadbeef" } },
    { call: "tag_is", from: "bob", args: { who: "@alice", tag: "0xdeadbe00" } },
    { call: "phase_of", from: "bob", args: { who: "@alice" } },
    { call: "phase_of", from: "bob", args: { who: "@bob" } },
    { call: "promote", from: "alice" },
    { read: "best" },
    { call: "set_phase", from: "bob", args: { to: "Closed" } },
    { call: "enroll", from: "bob", args: { tag: "0x00000001", score: 5 } },
    { call: "bind", from: "alice", args: { seq: 7 } },
    { call: "bound", from: "bob", args: { who: "@alice", seq: 7, slot: 7 } },
    { call: "bound", from: "bob", args: { who: "@alice", seq: 8, slot: 7 } },
    { call: "bound", from: "bob", args: { who: "@bob", seq: 7, slot: 7 } },
    { call: "bound", from: "bob", args: { who: "@alice", seq: 7, slot: 8 } },
    { call: "legacy", from: "alice", args: { x: 1 } },
  ],
};

// ───────────────────────────── ce qu'aucun cas n'exerce, et pourquoi

/** Module d'un seul point d'entrée `f`, pour montrer ce que le compilateur répond à une construction. */
const probe = (ep: Partial<PivotModule["entrypoints"][number]>, extra: Partial<PivotModule> = {}): PivotModule => ({ ...base(), name: "probe", state: [], ...extra, entrypoints: [{ name: "f", params: [], body: [], ...ep }] });

/**
 * Les constructions du format qu'aucun cas du corpus n'exerce, avec la raison. C'est une liste
 * fermée : test/conformance.test.ts échoue si une construction non couverte n'y figure pas (ou si
 * une construction listée ici devient couverte). `probe` : un programme minimal qui l'emploie, pour
 * citer dans le rapport le message exact du compilateur.
 */
export const UNCOVERED: Record<string, { why: string; probe?: () => PivotModule }> = {
  "stmt:opaque": {
    why: "Un élément `opaque` est ce que le lecteur n'a pas su traduire : il n'a pas de comportement à comparer. Le compilateur bloque le point d'entrée et tous les interpréteurs le refusent avec `NotPorted`.",
    probe: () => probe({ body: [{ k: "opaque", lang: "xrpl", text: "EscrowCancel" }] }),
  },
  "expr:opaque": {
    why: "Même raison que l'instruction `opaque` : rien à exécuter, seul le refus (`NotPorted`) est comparé.",
    probe: () => probe({ returns: u64, body: [{ k: "return", value: { k: "opaque", lang: "rust", text: "x" } }] }),
  },
  "type:opaque": {
    why: "Type source non traduit : le compilateur bloque tout point d'entrée qui l'emploie. La machine de référence, elle, exécuterait le corps : les traces ne seraient pas comparables.",
    probe: () => probe({ params: [p("x", { k: "opaque", text: "Box<dyn Any>" })] }),
  },
  "decimals:fungible": {
    why: "Les décimales d'un jeton sont une information de la chaîne, que le format de scénario ne fixe pas : la machine de référence répond 0, le jeton d'essai EVM 18, celui de Casper 9, et l'interpréteur Cardano n'a pas l'information (`UnknownAddress`). Il n'y a pas de trace commune à comparer. Les décimales de la monnaie native (18 partout) sont exercées.",
  },
};

/** Les notes du rapport : la raison de chaque construction non couverte et, s'il y a un programme témoin, le message du compilateur. */
export function uncoveredNotes(): Record<string, { why: string; compiler?: string }> {
  return Object.fromEntries(
    Object.entries(UNCOVERED).map(([feature, u]) => {
      const reason = u.probe ? compileProgram(u.probe()).entries[0].reason : undefined;
      return [feature, { why: u.why, ...(reason ? { compiler: reason } : {}) }];
    }),
  );
}

// ───────────────────────────── le corpus

const copy = <X>(x: X): X => structuredClone(x);

export const CORPUS: CorpusCase[] = [
  { name: "sequestre", title: "Séquestre natif : création, refus, libération ; un point d'entrée non traduit est refusé", blocked: ["escrow_cancel"], build: () => ({ m: escrow(), sc: escrowScenario() }) },
  { name: "commission", title: "Commission par appel : perçue sur les appels réussis seulement", blocked: ["escrow_cancel"], hostLimits: { cardano: "l'interpréteur Cardano (cardano-host) n'a pas de commission par appel : le cas demande l'option `fee`, et il est refusé avant d'être joué. C'est un manque de cet interpréteur ; rien ici ne montre que la chaîne l'empêche." }, build: () => ({ m: escrow(), sc: richScenario(), opts: { fee: FEE } }), expected: (ref, b) => withFee(ref, b.sc, b.opts?.fee ?? 0n) },
  { name: "appel-entre-programmes", title: "Appel entre programmes : valeur renvoyée, appelant vu par l'appelé, échec propagé, paiement d'un programme à l'autre", hostLimits: { cardano: "l'interpréteur Cardano (cardano-host) ne lie pas les programmes entre eux : `pull`, `who_read` et `take` appellent l'interface IOracle, qui n'est pas liée, et le compilateur les refuse. C'est un manque de cet interpréteur ; rien ici ne montre que la chaîne l'empêche." }, build: () => ({ m: client(), sc: copy(duo), neighbour: neighbour() }) },
  { name: "recursion", title: "Un programme qui se rappelle sans fin : profondeur d'appel bornée", hostLimits: { cardano: "l'interpréteur Cardano (cardano-host) ne lie pas les programmes entre eux : `again` appelle l'interface ISelf, qui n'est pas liée, et le compilateur le refuse. C'est un manque de cet interpréteur ; rien ici ne montre que la chaîne l'empêche." }, build: () => ({ m: loop(), sc: copy(recursion), neighbour: { m: loop(), steps: [], ifaces: ["ISelf"] } }) },
  { name: "textes", title: "Textes longs : littéral, argument, concaténation, nombre en texte, longueur, égalité, plafond de 1 024 octets", build: () => ({ m: notebook(), sc: copy(texts) }) },
  { name: "signataires", title: "Plusieurs signataires par appel, listes en paramètre", build: () => ({ m: council(), sc: copy(cosigned) }) },
  { name: "sous-programmes", title: "Sous-programmes : appels imbriqués, retour anticipé, variables propres, listes transmises", build: () => ({ m: shared(), sc: copy(sharing) }) },
  { name: "signature-usage-unique", title: "Signature à usage unique à base de hachage et coup caché puis révélé", build: () => ({ m: safe(), sc: copy(safety) }) },
  { name: "calculs", title: "Opérateurs : puissance, bits, entiers signés, conversions, min/max, constantes, affectations composées, bornes et division par zéro", build: () => ({ m: calc(), sc: copy(calculs) }) },
  { name: "jetons", title: "Jetons : dépôt, retrait, don, prélèvement chez un tiers refusé sans sa signature, soldes ; monnaie native versée au programme", hostLimits: { sui: "sur Sui les jetons d'un compte sont des objets `Coin<T>` qu'il possède, illisibles depuis un contrat : l'interpréteur répond `NotPorted` à la lecture du solde en jetons d'un compte", icp: "sur Internet Computer le solde en jetons d'un compte se lit par un appel asynchrone au grand livre ICRC, et ce qui précède un appel asynchrone est validé pour de bon : l'interpréteur répond `NotPorted` (icp-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.", near: "sur NEAR le solde en jetons d'un compte tiers se lit par un appel asynchrone : l'interpréteur répond `NotPorted` (near-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.", ton: "les jetons de TON sont un contrat par détenteur, à transferts et soldes asynchrones : l'interpréteur TON ne les porte pas et refuse le scénario." }, build: () => ({ m: vault(), sc: copy(jetons) }) },
  {
    name: "solde-jeton-tiers",
    title: "Solde en jetons d'un compte tiers (ni l'appelant ni le programme)",
    hostLimits: { sui: "sur Sui les jetons d'un compte sont des objets `Coin<T>` qu'il possède, illisibles depuis un contrat : l'interpréteur répond `NotPorted` à la lecture du solde en jetons d'un compte", icp: "sur Internet Computer le solde en jetons d'un compte se lit par un appel asynchrone au grand livre ICRC, et ce qui précède un appel asynchrone est validé pour de bon : l'interpréteur répond `NotPorted` (icp-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.", cardano: "un validateur Cardano ne voit pas le solde d'un tiers : la machine répond `UnknownAddress` (cardano-host/lib/pivot_host/vm.ak, instruction 0x67). Le solde de l'appelant et celui du programme sont exercés par `jetons`.", near: "sur NEAR le solde en jetons d'un compte tiers se lit par un appel asynchrone : l'interpréteur répond `NotPorted` (near-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.", ton: "les jetons de TON sont un contrat par détenteur, à transferts et soldes asynchrones : l'interpréteur TON ne les porte pas et refuse le scénario." },
    build: () => ({ m: vault(), sc: copy(soldeTiers) }),
  },
  {
    name: "solde-jeton-adresse-nulle",
    title: "Solde en jetons de l'adresse nulle : zéro",
    hostLimits: { sui: "sur Sui les jetons d'un compte sont des objets `Coin<T>` qu'il possède, illisibles depuis un contrat : l'interpréteur répond `NotPorted` à la lecture du solde en jetons d'un compte", icp: "sur Internet Computer le solde en jetons d'un compte se lit par un appel asynchrone au grand livre ICRC, et ce qui précède un appel asynchrone est validé pour de bon : l'interpréteur répond `NotPorted` (icp-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.",
      casper: "l'interpréteur Casper ne connaît que les adresses qu'il a déjà vues (table mot → adresse) ; l'adresse nulle n'en fait pas partie et la machine répond `UnknownAddress` (casper-host/src/pivot_host.rs, `address`).",
      cardano: "un validateur Cardano ne voit pas le solde d'un tiers : `UnknownAddress` (cardano-host/lib/pivot_host/vm.ak, instruction 0x67).",
      cosmwasm: "l'interpréteur CosmWasm ne connaît que les adresses déjà vues (table empreinte → adresse) ; l'adresse nulle n'en fait pas partie : `UnknownAddress`.",
      soroban: "l'interpréteur Soroban ne connaît que les adresses déjà vues (table empreinte → adresse) ; l'adresse nulle n'en fait pas partie : `UnknownAddress`.",
      near: "sur NEAR le solde en jetons d'un compte tiers se lit par un appel asynchrone : l'interpréteur répond `NotPorted` (near-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.",
      ton: "les jetons de TON sont un contrat par détenteur, à transferts et soldes asynchrones : l'interpréteur TON ne les porte pas et refuse le scénario.",
    },
    build: () => ({ m: vault(), sc: copy(soldeNul) }),
  },
  { name: "formes", title: "Enum, octets de taille fixe, struct écrite d'un coup dans une table et dans une variable, adresse d'une clé dérivée ; expression non traduite refusée", blocked: ["legacy"], build: () => ({ m: registry(), sc: copy(formes) }) },
  { name: "breche", title: "Brèche (examples/breche) : une soirée de parties, tricheries refusées, délais", build: () => ({ m: breche(), sc: soiree() }) },
  { name: "rempart-trois-styles", title: "Rempart (examples/rempart) : trois joueurs, trois styles", hostLimits: { ton: "une transaction TON a 1 000 000 de gaz, soit une centaine de tours de petite boucle : `shoot` s'arrête sur `OutOfGas`. Plafond levé (impossible sur un réseau), la trace est identique." }, build: () => ({ m: rempart(), sc: troisStyles() }) },
  { name: "rempart-dix-niveaux", title: "Rempart (examples/rempart) : les dix niveaux l'un après l'autre", hostLimits: { ton: "une transaction TON a 1 000 000 de gaz, soit une centaine de tours de petite boucle : `shoot` s'arrête sur `OutOfGas`. Plafond levé (impossible sur un réseau), la trace est identique." }, build: () => ({ m: rempart(), sc: dixNiveaux() }) },
  {
    name: "prelevement-tiers-signataire",
    title: "Jetons prélevés chez un tiers qui a cosigné l'appel : refusé — un cosignataire approuve, il ne paie pas",
    hostLimits: { sui: "sur Sui les jetons d'un compte sont des objets `Coin<T>` qu'il possède, illisibles depuis un contrat : l'interpréteur répond `NotPorted` à la lecture du solde en jetons d'un compte", icp: "sur Internet Computer le solde en jetons d'un compte se lit par un appel asynchrone au grand livre ICRC, et ce qui précède un appel asynchrone est validé pour de bon : l'interpréteur répond `NotPorted` (icp-host/src/pivot_host.rs, instruction 0x67). Le solde du programme, lui, est servi.", near: "sur NEAR le solde en jetons d'un compte se lit par un appel asynchrone : `of` répond `NotPorted` (near-host, instruction 0x67). Les refus de prélèvement, eux, sont identiques.", ton: "les jetons de TON sont un contrat par détenteur, à transferts et soldes asynchrones : l'interpréteur TON ne les porte pas et refuse le scénario." },
    build: () => ({
      m: vault(),
      sc: {
        name: "prélèvement chez un tiers signataire",
        accounts: { alice: 0, carol: 0 },
        tokens: { TOK: { alice: 500 } },
        steps: [
          { call: "pull", from: "carol", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 10 } },
          { call: "of", from: "carol", args: { token: "$TOK", who: "@carol" } },
          { call: "pull", from: "carol", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 1000 } },
        ] as Step[],
      },
    }),
  },
  { name: "structs-locales", title: "Structs dans des variables locales, en paramètre et renvoyées par un sous-programme, copies état ↔ variables, égalité de structs, struct d'un mot à l'entrée et à la sortie", build: () => ({ m: caserne(), sc: caserneScenario() }) },
  { name: "octets", title: "Octets de longueur variable : en paramètre, dans l'état, dans une struct et un événement, longueur, égalité", build: () => ({ m: archives(), sc: archivesScenario() }) },
];

/**
 * Écarts connus : des cas où la machine de référence et les interpréteurs ne répondent pas pareil.
 * Ils ne font pas partie du corpus exigé ; le rapport les joue à part et test/conformance.test.ts
 * vérifie que l'écart est toujours là (s'il disparaît, le cas doit rejoindre CORPUS).
 */
export const KNOWN_GAPS: CorpusCase[] = [];

/** Un cas du corpus, par son nom. */
export function corpusCase(name: string): CorpusCase {
  const c = CORPUS.find((x) => x.name === name);
  if (!c) throw new Error(`cas ${name} absent du corpus`);
  return c;
}
