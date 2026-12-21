// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// « Ancre » : le seul contrat qu'une chaîne exécute quand les programmes tournent hors chaîne
// (voir src/offchain.ts). Il garde les dépôts et n'accepte un point de contrôle — époque,
// empreinte de l'état hors chaîne, retraits à payer — que cosigné par assez de membres du comité.
// Écrit au format pivot : il s'exécute tel quel sur tous les interpréteurs.
import { E, PIVOT_VERSION, T, type Expr, type FunctionDef, type PivotModule, type Stmt } from "../../src/ir.ts";
import { bindSlots, chainWord, KEY_HEIGHT, TAG } from "../../src/offchain.ts";
import { OTS_CHAINS } from "../../src/wots.ts";

const u64 = T.u(64);
const u256 = T.u(256);
const n = (x: number, t = u64): Expr => E.lit(x, t);
const v = E.v;
const b = E.bin;
const val = (state: string): Expr => ({ k: "stateVal", state });
const at = (state: string, key: Expr): Expr => ({ k: "mapGet", state, key });
const set = (target: Expr, value: Expr): Stmt => ({ k: "assign", target, value });
const len = (name: string): Expr => ({ k: "call", fn: "len", args: [v(name)] });
const idx = (name: string, i: Expr): Expr => ({ k: "index", of: v(name), index: i });
const req = (cond: Expr, error: string): Stmt => ({ k: "require", cond, error });
const hash = (...args: Expr[]): Expr => ({ k: "call", fn: "hash", args });
const loop = (i: string, count: Expr, body: Stmt[]): Stmt[] => [{ k: "let", name: i, type: u64, init: n(0) }, { k: "while", cond: b("<", v(i), count), body: [...body, set(v(i), b("+", v(i), n(1)))] }];

/** silence du comité après lequel la sortie de secours s'ouvre, en secondes (7 jours) */
export const EXIT_DELAY = 7 * 86_400;
const now: Expr = { k: "now" };
const caller: Expr = { k: "caller" };
const pay = (to: Expr, amount: Expr): Stmt => ({ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: to }, amount });
const silent: Stmt = req(b(">", now, b("+", val("last"), n(EXIT_DELAY))), "TooEarly");
const storeCommittee: Stmt[] = [
  req(b("&&", b(">", v("needed"), n(0)), b("<=", v("needed"), len("committee"))), "BadThreshold"),
  ...loop("i", len("committee"), [set(at("member", v("i")), idx("committee", v("i")))]),
  set(val("members"), len("committee")),
  set(val("threshold"), v("needed")),
];

const b32 = T.bytes32;
const list32 = { k: "array" as const, of: b32 };
const call = (fn: string, ...args: Expr[]): Expr => ({ k: "icall", fn, args });
const ret = (value: Expr): Stmt => ({ k: "return", value });
const iff = (cond: Expr, then: Stmt[], otherwise?: Stmt[]): Stmt => ({ k: "if", cond, then, ...(otherwise ? { else: otherwise } : {}) });
/** Vérification d'une signature à usage unique d'un compte hors chaîne (mêmes fonctions que le tribunal, src/court.ts). */
const signatureFns = (height: number): FunctionDef[] => [
  {
    name: "merkle",
    doc: "Racine obtenue en remontant d'une feuille par son chemin.",
    params: [{ name: "leaf", type: b32 }, { name: "index", type: u64 }, { name: "proof", type: list32 }],
    returns: b32,
    body: [
      { k: "let", name: "h", type: b32, init: v("leaf") },
      { k: "let", name: "side", type: u64, init: v("index") },
      ...loop("j", len("proof"), [iff(b("==", b("%", v("side"), n(2)), n(0)), [set(v("h"), hash(v("h"), idx("proof", v("j"))))], [set(v("h"), hash(idx("proof", v("j")), v("h")))]), set(v("side"), b("/", v("side"), n(2)))]),
      ret(v("h")),
    ],
  },
  {
    name: "sig_ok",
    doc: "Le message `msg` est-il signé par la clé de rang `nonce` du compte `from` ?",
    params: [{ name: "from", type: b32 }, { name: "nonce", type: u64 }, { name: "msg", type: b32 }, { name: "key", type: b32 }, { name: "sig", type: list32 }, { name: "path", type: list32 }],
    returns: T.bool,
    body: [
      iff(b("||", b("||", b("!=", len("sig"), n(OTS_CHAINS)), b("!=", len("path"), n(height))), b(">=", v("nonce"), n(2 ** height))), [ret(E.bool(false))]),
      iff(b("!=", call("merkle", v("key"), v("nonce"), v("path")), v("from")), [ret(E.bool(false))]),
      ret({ k: "call", fn: "ots_verify", args: [v("key"), v("msg"), v("sig")] }),
    ],
  },
];

/**
 * `chain` : le nom de la chaîne où cette ancre est déposée. Il entre dans ce qu'un compte signe pour
 * désigner son adresse (`bind`) : deux ancres du même registre sur deux chaînes DOIVENT porter deux
 * noms différents, sinon une désignation faite sur l'une se rejouerait sur l'autre.
 * `keyHeight` : hauteur de l'arbre de clés des comptes hors chaîne.
 */
export function ancre(opts: { chain?: string; keyHeight?: number } = {}): PivotModule {
  const height = opts.keyHeight ?? KEY_HEIGHT;
  const CHAIN: Expr = { k: "lit", type: b32, value: chainWord(opts.chain ?? "pivot") };
  return {
    pivot: PIVOT_VERSION,
    name: "ancre",
    source: { chain: "pivot", framework: "pivot", license: "MIT" },
    types: [],
    state: [
      { name: "ready", layout: "value", value: T.bool },
      { name: "halted", layout: "value", value: T.bool, doc: "Une sortie de secours a eu lieu : plus de dépôt ni de point de contrôle." },
      { name: "member", layout: "map", key: u64, value: T.address, doc: "Membres du comité, par rang." },
      { name: "members", layout: "value", value: u64 },
      { name: "threshold", layout: "value", value: u64, doc: "Nombre de cosignatures exigé." },
      { name: "rotations", layout: "value", value: u64, doc: "Nombre de changements de comité." },
      { name: "epoch", layout: "value", value: u64 },
      { name: "root", layout: "value", value: T.bytes32, doc: "Empreinte de l'état hors chaîne au dernier point de contrôle." },
      { name: "exit_root", layout: "value", value: T.bytes32, doc: "Racine de l'arbre des soldes au dernier point de contrôle." },
      { name: "last", layout: "value", value: u64, doc: "Heure du dernier point de contrôle." },
      { name: "deposits", layout: "value", value: u64, doc: "Nombre de dépôts reçus." },
      { name: "dep_account", layout: "map", key: u64, value: T.bytes32 },
      { name: "dep_amount", layout: "map", key: u64, value: u256 },
      { name: "dep_from", layout: "map", key: u64, value: T.address },
      { name: "refunded", layout: "map", key: u64, value: T.bool },
      { name: "seen", layout: "value", value: u64, doc: "Dépôts déjà pris en compte hors chaîne." },
      { name: "claimed", layout: "map", key: T.bytes32, value: T.bool },
      { name: "exit_of", layout: "map", key: T.bytes32, value: T.address, doc: "Adresse de cette chaîne qui peut sortir le solde d'un compte hors chaîne : celle que le compte a désignée par sa signature (bind)." },
      { name: "marks", layout: "value", value: u64, doc: "Nombre d'annonces (announce)." },
      { name: "mark_account", layout: "map", key: u64, value: T.bytes32 },
      { name: "mark_from", layout: "map", key: u64, value: T.address },
      { name: "exited", layout: "map", key: T.bytes32, value: T.bool },
    ],
    keyFns: [],
    events: [],
    errors: ["AlreadyReady", "NotReady", "Halted", "BadThreshold", "NoAmount", "BadBinding", "BadEpoch", "BadRotation", "BadDeposits", "BadOutputs", "SignersNotSorted", "NotAMember", "MissingSignature", "NotEnoughSignatures", "TooEarly", "NotRefundable", "NotYours", "AlreadyDone", "BadProof"].map((name) => ({ name })),
    consts: [],
    functions: [
      ...signatureFns(height),
      {
        name: "quorum",
        doc: "Chaque rang cité est un membre, cité une fois (rangs croissants), il a signé cet appel, et ils sont assez nombreux.",
        params: [{ name: "signer_ix", type: { k: "array", of: u64 } }],
        body: [
          req(val("ready"), "NotReady"),
          req(E.not(val("halted")), "Halted"),
          { k: "let", name: "above", type: u64, init: n(0) },
          ...loop("s", len("signer_ix"), [
            { k: "let", name: "ix", type: u64, init: idx("signer_ix", v("s")) },
            req(b("<", v("ix"), val("members")), "NotAMember"),
            req(b(">=", v("ix"), v("above")), "SignersNotSorted"),
            req({ k: "signed", who: at("member", v("ix")) }, "MissingSignature"),
            set(v("above"), b("+", v("ix"), n(1))),
          ]),
          req(b(">=", len("signer_ix"), val("threshold")), "NotEnoughSignatures"),
        ],
      },
    ],
    entrypoints: [
      {
        name: "init",
        doc: "Fixe le comité et le seuil, une fois pour toutes.",
        params: [{ name: "committee", type: { k: "array", of: T.address } }, { name: "needed", type: u64 }],
        body: [req(E.not(val("ready")), "AlreadyReady"), ...storeCommittee, set(val("last"), now), set(val("ready"), E.bool(true))],
      },
      {
        name: "deposit",
        doc: "Dépose le montant joint au nom d'un compte hors chaîne (son identifiant sur 32 octets). Déposer ne donne aucun droit sur ce compte : son adresse de sortie se désigne par `bind`.",
        params: [{ name: "account", type: T.bytes32 }],
        payable: true,
        returns: u64,
        body: [
          req(val("ready"), "NotReady"),
          req(E.not(val("halted")), "Halted"),
          req(b(">", { k: "value" }, n(0, u256)), "NoAmount"),
          set(val("deposits"), b("+", val("deposits"), n(1))),
          set(at("dep_account", val("deposits")), v("account")),
          set(at("dep_amount", val("deposits")), { k: "value" }),
          set(at("dep_from", val("deposits")), caller),
          { k: "return", value: val("deposits") },
        ],
      },
      {
        name: "checkpoint",
        doc: "Inscrit un point de contrôle et paie ses retraits. `signer_ix` : rangs croissants des membres qui cosignent cet appel.",
        params: [
          { name: "next_epoch", type: u64 },
          { name: "new_root", type: T.bytes32 },
          { name: "new_exit_root", type: T.bytes32 },
          { name: "deposits_seen", type: u64 },
          { name: "signer_ix", type: { k: "array", of: u64 } },
          { name: "pay_to", type: { k: "array", of: T.address } },
          { name: "pay_amount", type: { k: "array", of: u256 } },
        ],
        body: [
          { k: "icall", fn: "quorum", args: [v("signer_ix")] },
          req(b("==", v("next_epoch"), b("+", val("epoch"), n(1))), "BadEpoch"),
          req(b("&&", b(">=", v("deposits_seen"), val("seen")), b("<=", v("deposits_seen"), val("deposits"))), "BadDeposits"),
          req(b("==", len("pay_to"), len("pay_amount")), "BadOutputs"),
          set(val("epoch"), v("next_epoch")),
          set(val("root"), v("new_root")),
          set(val("exit_root"), v("new_exit_root")),
          set(val("seen"), v("deposits_seen")),
          set(val("last"), now),
          ...loop("p", len("pay_to"), [pay(idx("pay_to", v("p")), idx("pay_amount", v("p")))]),
        ],
      },
      {
        name: "rotate",
        doc: "Change le comité et le seuil, avec l'accord du comité en place. `rotation` : numéro du changement (le précédent + 1).",
        params: [{ name: "rotation", type: u64 }, { name: "committee", type: { k: "array", of: T.address } }, { name: "needed", type: u64 }, { name: "signer_ix", type: { k: "array", of: u64 } }],
        body: [{ k: "icall", fn: "quorum", args: [v("signer_ix")] }, req(b("==", v("rotation"), b("+", val("rotations"), n(1))), "BadRotation"), ...storeCommittee, set(val("rotations"), v("rotation"))],
      },
      {
        name: "refund",
        doc: "Sortie de secours, après sept jours sans point de contrôle : reprendre un dépôt qui n'a pas encore été pris en compte hors chaîne.",
        params: [{ name: "seq", type: u64 }],
        body: [
          silent,
          req(b("&&", b(">", v("seq"), val("seen")), b("<=", v("seq"), val("deposits"))), "NotRefundable"),
          req(b("==", at("dep_from", v("seq")), caller), "NotYours"),
          req(E.not(at("refunded", v("seq"))), "AlreadyDone"),
          set(at("refunded", v("seq")), E.bool(true)),
          set(val("halted"), E.bool(true)),
          pay(caller, at("dep_amount", v("seq"))),
        ],
      },
      {
        name: "announce",
        doc: "L'appelant se présente pour un compte, sans rien déposer : cela ne lui donne aucun droit, mais le compte pourra le désigner (bind) par le numéro rendu. Possible même à l'arrêt.",
        params: [{ name: "account", type: T.bytes32 }],
        returns: u64,
        body: [set(val("marks"), b("+", val("marks"), n(1))), set(at("mark_account", val("marks")), v("account")), set(at("mark_from", val("marks")), caller), ret(val("marks"))],
      },
      {
        name: "bind",
        doc: "Désigne l'adresse de sortie du compte sur cette chaîne : celle qui a fait le dépôt `seq` à son nom, ou (mark) l'annonce `seq`. Le compte l'a signé d'une de ses clés réservées ; n'importe qui peut porter cette signature ici.",
        params: [{ name: "account", type: b32 }, { name: "seq", type: u64 }, { name: "mark", type: T.bool }, { name: "slot", type: u64 }, { name: "key", type: b32 }, { name: "sig", type: list32 }, { name: "path", type: list32 }],
        body: [
          req(b("<", v("slot"), n(bindSlots(height))), "BadBinding"),
          req(b(">=", v("seq"), n(1)), "BadBinding"),
          iff(v("mark"), [req(b("&&", b("<=", v("seq"), val("marks")), b("==", at("mark_account", v("seq")), v("account"))), "BadBinding")], [req(b("&&", b("<=", v("seq"), val("deposits")), b("==", at("dep_account", v("seq")), v("account"))), "BadBinding")]),
          { k: "let", name: "msg", type: b32, init: { k: "cond", c: v("mark"), t: hash(n(Number(TAG.mark), u256), CHAIN, v("seq")), f: hash(n(Number(TAG.bind), u256), CHAIN, v("seq")) } },
          req(call("sig_ok", v("account"), b("-", n(2 ** height - 1), v("slot")), v("msg"), v("key"), v("sig"), v("path")), "BadBinding"),
          set(at("claimed", v("account")), E.bool(true)),
          iff(v("mark"), [set(at("exit_of", v("account")), at("mark_from", v("seq")))], [set(at("exit_of", v("account")), at("dep_from", v("seq")))]),
        ],
      },
      {
        name: "exit",
        doc: "Sortie de secours, après sept jours sans point de contrôle : retirer son solde du dernier point de contrôle, preuve à l'appui (chemin dans l'arbre des soldes).",
        params: [{ name: "account", type: T.bytes32 }, { name: "amount", type: u256 }, { name: "index", type: u64 }, { name: "proof", type: { k: "array", of: T.bytes32 } }],
        body: [
          silent,
          req(b("&&", at("claimed", v("account")), b("==", at("exit_of", v("account")), caller)), "NotYours"),
          req(E.not(at("exited", v("account"))), "AlreadyDone"),
          { k: "let", name: "h", type: T.bytes32, init: hash(n(0, u256), v("account"), v("amount")) },
          { k: "let", name: "side", type: u64, init: v("index") },
          ...loop("k", len("proof"), [
            { k: "if", cond: b("==", b("%", v("side"), n(2)), n(0)), then: [set(v("h"), hash(v("h"), idx("proof", v("k"))))], else: [set(v("h"), hash(idx("proof", v("k")), v("h")))] },
            set(v("side"), b("/", v("side"), n(2))),
          ]),
          req(b("==", v("h"), val("exit_root")), "BadProof"),
          set(at("exited", v("account")), E.bool(true)),
          set(val("halted"), E.bool(true)),
          pay(caller, v("amount")),
        ],
      },
    ],
    notes: [
      "Contrat d'ancrage du pivot hors chaîne. Les membres du comité cosignent les appels `checkpoint` et `rotate` : la cosignature couvre tous leurs arguments.",
      "Sortie de secours : si le comité se tait sept jours, chacun reprend ses dépôts non pris en compte (`refund`) ou son solde du dernier point de contrôle (`exit`). La première sortie arrête l'ancre pour de bon.",
    ],
    warnings: [],
  };
}
