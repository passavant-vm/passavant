// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Interpréteur CosmWasm (cosmwasm-host/) : les mêmes programmes et les mêmes scénarios que
// ceux joués sur l'interpréteur Casper dans test/host.test.ts, comparés à la machine de
// référence. Compile du Rust (cw-multi-test, aucun nœud) : PIVOT_COSMWASM=1 pour l'activer.
//   PIVOT_COSMWASM=1 node --test test/cosmwasm-host.test.ts
// Les programmes et scénarios ci-dessous sont repris tels quels de test/host.test.ts (qui ne
// les exporte pas).
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { hashWords, otsPublicKey, otsSign } from "../src/wots.ts";
import type { Expr, PivotModule, Stmt, Type } from "../src/ir.ts";
import { loadScenario } from "../src/run-evm.ts";
import { runOnCosmwasmHost } from "../src/run-cosmwasm.ts";
import { compare, runOnVm, type Scenario, type Step } from "../src/scenario.ts";
import { escrow } from "./fixture-escrow.ts";

const sc = loadScenario(new URL("./scenarios/native_escrow.json", import.meta.url).pathname);

/** Module minimal avec un seul point d'entrée `f(token, who, amount)`. */
function one(body: Stmt[]): PivotModule {
  const addr = { k: "address" } as const;
  return { ...escrow(), name: "probe", types: [], state: [], keyFns: [], events: [], errors: [], entrypoints: [{ name: "f", params: [{ name: "token", type: addr }, { name: "who", type: addr }, { name: "amount", type: { k: "uint", bits: 256 } }], body }] };
}
const v = (name: string) => ({ k: "var", name }) as const;

// Appels entre programmes : « oracle » tient un prix et note qui l'a lu ; « client » l'appelle.
const u256 = { k: "uint", bits: 256 } as const;
const addrT = { k: "address" } as const;
const base = (): PivotModule => ({ ...escrow(), types: [], keyFns: [], events: [], errors: [{ name: "TooHigh" }] });
const oracle = (): PivotModule => ({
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
const client = (): PivotModule => ({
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
const duo: Scenario = {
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
const neighbour = () => ({ m: oracle(), name: "oracle", ifaces: ["IOracle"], steps: [{ call: "set_price", from: "alice", args: { p: 21 } }, { call: "fund", from: "alice", value: 400 }] as Step[] });

// Textes longs : un carnet garde un préfixe, y accole un numéro et un suffixe.
const str = { k: "string" } as const;
const sv = (state: string): Expr => ({ k: "stateVal", state });
const call = (fn: "concat" | "text" | "len", ...args: Expr[]): Expr => ({ k: "call", fn, args });
const notebook = (): PivotModule => ({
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
const base40 = "https://exemple.invalid/objets/serie-a/"; // 39 octets
const texts: Scenario = {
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

// Plusieurs signataires par appel et listes en paramètre : un conseil compte ceux de ses membres qui ont signé.
const u64 = { k: "uint", bits: 64 } as const;
const n64 = (x: number): Expr => ({ k: "lit", type: u64, value: String(x) });
const addrs = { k: "array", of: { k: "address" } } as const;
const council = (): PivotModule => ({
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
const cosigned: Scenario = {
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

// Sous-programmes : du code partagé par plusieurs points d'entrée, avec ses propres variables.
const ic = (fn: string, ...args: Expr[]): Expr => ({ k: "icall", fn, args });
const add = (l: Expr, r: Expr): Expr => ({ k: "bin", op: "+", l, r });
const shared = (): PivotModule => ({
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
const sharing: Scenario = {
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

// Signature à usage unique à base de hachage (résistante au quantique) : un coffre dont le
// retrait exige, en plus de l'appelant, une signature WOTS ; la clé est remplacée à chaque usage.
const b32: Type = { k: "bytes32" };
const sigT: Type = { k: "array", of: b32 };
const hsh = (...args: Expr[]): Expr => ({ k: "call", fn: "hash", args });
const safe = (): PivotModule => ({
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
const [k1, k2, k3] = [1, 2, 3].map((n) => otsPublicKey(seed(n)));
const w = (n: number) => `0x${n.toString(16).padStart(64, "0")}`;
const s1 = otsSign(seed(1), hashWords([w(40), k2]));
const s2 = otsSign(seed(2), hashWords([w(7), k3]));
const salt = seed(99);
const safety: Scenario = {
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
const safetyTrace = ["ok", "AlreadySet", hashWords([w(40), k2]), "BadOneTimeSignature", "BadOneTimeSignature", "BadOneTimeSignature", "BadOneTimeSignature", "BadOneTimeSignature", "BadOneTimeSignature", "40", "BadOneTimeSignature", "47", k3, "ok", "BadReveal", "2"];

// Jetons : dépôt chez le programme, retrait, paiement direct ; deux prélèvements dans le même
// appel (les paiements CosmWasm partent à la fin de l'appel : l'hôte doit compter ceux en attente).
const tok = (from: "caller" | "contract", to: "caller" | "contract" | "who"): Stmt => {
  const end = (x: string) => (x === "contract" ? ({ k: "contract" } as const) : ({ k: "address", expr: x === "who" ? v("who") : { k: "caller" } } as const));
  return { k: "transfer", asset: { kind: "fungible", token: v("token") }, from: end(from), to: end(to), amount: v("amount") } as Stmt;
};
const vault = (): PivotModule => {
  const f = one([]);
  const params = f.entrypoints[0].params;
  return { ...f, name: "vault", entrypoints: [
    { name: "deposit", params, body: [tok("caller", "contract")] },
    { name: "deposit_twice", params, body: [tok("caller", "contract"), tok("caller", "contract")] },
    { name: "withdraw", params, body: [tok("contract", "caller")] },
    { name: "withdraw_twice", params, body: [tok("contract", "caller"), tok("contract", "caller")] },
    { name: "pay", params, body: [tok("caller", "who")] },
    { name: "relay", params, body: [tok("caller", "contract"), tok("contract", "who")] },
  ] };
};
const a = (amount: number, who = "@0") => ({ token: "$TOK", who, amount });
const vaulting: Scenario = {
  name: "jetons : dépôt, retrait, paiement",
  accounts: { alice: 0, bob: 0, carol: 0 },
  tokens: { TOK: { alice: 50 } },
  steps: [
    { call: "deposit", from: "alice", args: a(30) },
    { call: "deposit", from: "alice", args: a(30) },
    { call: "deposit_twice", from: "alice", args: a(15) },
    { call: "deposit_twice", from: "alice", args: a(10) },
    { call: "withdraw", from: "bob", args: a(10) },
    { call: "withdraw_twice", from: "bob", args: a(25) },
    { call: "withdraw_twice", from: "bob", args: a(5) },
    { call: "pay", from: "bob", args: a(21, "@carol") },
    { call: "pay", from: "bob", args: a(20, "@carol") },
    { call: "relay", from: "carol", args: a(7, "@alice") },
    { call: "deposit", from: "carol", args: a(0) },
    { call: "withdraw", from: "carol", args: a(31) },
    { call: "withdraw", from: "carol", args: a(30) },
  ],
};

describe("interpréteur en chaîne CosmWasm (cosmwasm-host, cw-multi-test)", { skip: process.env.PIVOT_COSMWASM !== "1" && "PIVOT_COSMWASM=1 pour l'activer" }, () => {
  const C = { timeout: 1_800_000 };
  /** Joue le scénario sur l'hôte et sur la machine de référence ; les deux traces doivent être identiques. */
  const same = async (m: () => PivotModule, s: Scenario, opts: () => Parameters<typeof runOnCosmwasmHost>[2] = () => ({}), blocked = 0) => {
    const h = await runOnCosmwasmHost(m(), s, opts());
    assert.equal(h.program.stats.blocked, blocked);
    const ref = await runOnVm(m(), s, opts());
    assert.deepEqual(compare(ref, h.trace), []);
    return { h, ref };
  };

  it("séquestre : même trace que la machine de référence, sans commission", C, async () => {
    // escrow_cancel n'est pas porté (bloqué par le compilateur) : refusé de la même façon partout
    const { h, ref } = await same(escrow, sc, undefined, 1);
    assert.equal(ref[ref.length - 1].error, "NotPorted");
    assert.equal(h.feesAccrued, 0n);
  });

  it("commission par appel : perçue sur les appels réussis seulement", C, async () => {
    const fee = 3n;
    const rich: Scenario = { ...sc, accounts: { alice: 100, bob: 10, carol: 20, dave: 0 } };
    const ref = await runOnVm(escrow(), rich);
    const h = await runOnCosmwasmHost(escrow(), rich, { fee });
    const paidBy: Record<string, bigint> = {};
    rich.steps.forEach((st, i) => {
      if ("call" in st && ref[i].ok === true) paidBy[`@${st.from}`] = (paidBy[`@${st.from}`] ?? 0n) + fee;
    });
    assert.equal(h.feesAccrued, 9n);
    for (const [i, t] of h.trace.entries()) assert.deepEqual([t.ok, t.error, t.events, t.read], [ref[i].ok, ref[i].error, ref[i].events, ref[i].read], t.step);
    const want = Object.fromEntries(Object.entries(ref[ref.length - 1].balances.native).map(([k, x]) => [k, String(BigInt(x) - (paidBy[k] ?? 0n))]));
    assert.deepEqual(h.trace[h.trace.length - 1].balances.native, want);
  });

  it("cloisonnement : ni l'argent d'un autre programme, ni les jetons d'un tiers", C, async () => {
    const native = one([{ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const x = await runOnCosmwasmHost(native, { name: "vol", accounts: { alice: 100, bob: 0 }, steps: [{ call: "f", from: "bob", args: { token: "@0", who: "@0", amount: 30 } }] }, { neighbour: { m: escrow(), steps: [{ call: "escrow_create", from: "alice", args: { payee: "@bob", seq: 1, finish_after: 0 }, value: 30 }] } });
    assert.deepEqual([x.trace[0].ok, x.trace[0].error, x.trace[0].balances.native["@bob"], x.trace[0].balances.native["@alice"]], [false, "InsufficientBalance", "0", "70"]);
    const token = one([{ k: "transfer", asset: { kind: "fungible", token: v("token") }, from: { k: "address", expr: v("who") }, to: { k: "address", expr: { k: "caller" } }, amount: v("amount") }]);
    const y = await runOnCosmwasmHost(token, { name: "vol", accounts: { alice: 0, bob: 0 }, tokens: { TOK: { alice: 50 } }, steps: [{ call: "f", from: "bob", signers: ["alice"], args: { token: "$TOK", who: "@alice", amount: 50 } }] });
    assert.deepEqual([y.trace[0].ok, y.trace[0].error, y.trace[0].balances.$TOK["@alice"]], [false, "MissingAuthorization", "50"]);
  });

  it("appel entre programmes : même trace que la machine de référence", C, async () => {
    const { ref } = await same(client, duo, () => ({ neighbour: neighbour() }));
    assert.deepEqual(ref.map((t) => ("ok" in t ? (t.ok ? (t.returned ?? "ok") : t.error) : t.read)), ["42", "TooHigh", "42", "@contract", "@contract", "UnknownProgram", "InsufficientBalance", "ok", "InsufficientBalance", "ok"]);
  });

  it("appel entre programmes : la profondeur est bornée", C, async () => {
    const loop: PivotModule = { ...base(), name: "loop", state: [], entrypoints: [{ name: "again", params: [{ name: "where", type: addrT }], body: [{ k: "let", name: "r", init: { k: "xcall", target: v("where"), iface: "ISelf", fn: "again", args: [v("where")] } }] }] };
    const deep: Scenario = { name: "récursion", accounts: { alice: 0 }, steps: [{ call: "again", from: "alice", args: { where: "@contract" } }] };
    const ref = await runOnVm(loop, deep);
    assert.equal(ref[0].error, "CallTooDeep");
    assert.deepEqual(compare(ref, (await runOnCosmwasmHost(loop, deep, { neighbour: { m: loop, steps: [], ifaces: ["ISelf"] } })).trace), []);
  });

  it("textes longs : même trace que la machine de référence", C, async () => {
    const { ref } = await same(notebook, texts);
    assert.deepEqual(ref.slice(15).map((t) => t.returned ?? t.error), ["190", "380", "760", "TextTooLong", "TextTooLong"]);
  });

  it("plusieurs signataires, listes en paramètre : même trace que la machine de référence", C, async () => {
    await same(council, cosigned);
  });

  it("sous-programmes : même trace que la machine de référence", C, async () => {
    await same(shared, sharing);
  });

  it("signature à usage unique à base de hachage : même trace que la machine de référence", C, async () => {
    const { ref } = await same(safe, safety);
    assert.deepEqual(ref.map((t) => t.error ?? t.returned ?? t.read ?? "ok"), safetyTrace);
  });

  it("jetons CW20 : dépôt, retrait, paiement, deux mouvements dans le même appel", C, async () => {
    const { ref } = await same(vault, vaulting);
    assert.deepEqual(ref.map((t) => t.error ?? "ok"), ["ok", "InsufficientBalance", "InsufficientBalance", "ok", "ok", "InsufficientBalance", "ok", "InsufficientBalance", "ok", "ok", "ok", "InsufficientBalance", "ok"]);
  });
});
