// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Contestation sur la chaîne : l'ancre devient aussi un tribunal.
//
// Avec l'ancre simple (examples/ancre), un comité malhonnête au seuil peut inscrire un faux point
// de contrôle. Ici un point de contrôle n'est définitif qu'après une fenêtre pendant laquelle
// n'importe qui peut le contester, et c'est la chaîne qui tranche en REJOUANT elle-même l'étape
// contestée. Le comité s'engage sur chaque étape du lot (arbre des feuilles : rang, empreinte de
// la transaction, réussite, empreinte de l'état après) et dépose une caution.
//
//   publication     : `demand` (caution) oblige à publier une étape — sa feuille et le contenu de
//                     sa transaction — avant l'échéance. Sans réponse : fraude.
//   preuve directe  : le contestataire apporte les seuls CASIERS de l'état que l'étape touche
//                     (chacun prouvé par son chemin dans l'arbre de l'état), fait exécuter la
//                     transaction par la chaîne, puis solde les casiers : la chaîne recalcule la
//                     racine. Racine différente de l'annonce → fraude.
//   accusation      : « cette transaction échoue », « ce compte ne l'a jamais signée » : caution,
//                     et quelqu'un doit rejouer l'étape AVEC la signature du compte. Sinon fraude.
//   fraude          : les points de contrôle en attente sont annulés, la moitié de la caution du
//                     comité va à celui qui l'a établie, et l'ancre passe en mode secours.
//   mode secours    : (fraude, silence prolongé du comité, ou retrait du comité) la chaîne prend le
//                     relais sur le dernier état définitif : chacun y apporte ses casiers, appelle
//                     les programmes lui-même (reprendre une mise, par exemple) et sort son solde.
//
// Pour que la chaîne rejoue un programme sur un état qu'on lui apporte, `courtAnchor` réécrit
// chaque programme : son état est rangé par dossier ; l'appelant, l'heure, le montant joint et les
// soldes deviennent des données du dossier ; lire ou écrire une cellule exige que son casier ait
// été apporté. Le tout est UN programme pivot, exécuté tel quel par tous les interpréteurs.
//
// Limites : voir README (« Contestation sur la chaîne »).
import { E, PIVOT_VERSION, T, type Entrypoint, type Expr, type FunctionDef, type PivotModule, type StateVar, type Stmt, type Type } from "./ir.ts";
import { bindSlots, cellsRoot, chainWord, coinOf, GROUP_LEDGER, KEY_HEIGHT, programAddress, replayable, SPACE, TAG, TREE_DEPTH, ZERO32, type Genesis } from "./offchain.ts";
import { OTS_CHAINS } from "./wots.ts";

export interface CourtOptions {
  programs: Genesis["programs"];
  /** nom de la chaîne où vit cette ancre (celui des dépôts et des retraits hors chaîne) */
  chain: string;
  /** hauteur de l'arbre de clés des comptes */
  keyHeight?: number;
  /** fenêtre de contestation d'un point de contrôle, en secondes */
  window?: number;
  /** délai pour répondre à une accusation ou à une demande de publication, en secondes */
  answer?: number;
  /** caution d'une accusation ou d'une demande de publication */
  bond?: number;
  /** silence du comité après lequel le mode secours s'ouvre, en secondes */
  exitDelay?: number;
  /** nombre maximal de points de contrôle en attente */
  maxPending?: number;
  /**
   * Séquestre par chaîne (`Genesis.coins`) : chaque chaîne a sa monnaie hors chaîne. Ce tribunal
   * vérifie les dépôts de SA chaîne et ne paie que SA monnaie ; les dépôts des autres chaînes sont
   * des crédits d'une monnaie qu'il ne paiera jamais, qu'il rejoue sans pouvoir les vérifier.
   */
  coins?: boolean;
  /**
   * Lecture entre chaînes (avec `coins`) : les autres chaînes dont cette ancre attend des nouvelles.
   * Une époque se scelle d'abord ici (fenêtre passée : plus de contestation possible), puis ne
   * devient définitive que lorsque des lecteurs attestent qu'elle est scellée, avec la même racine,
   * sur chacune de ces chaînes. Si une autre chaîne s'arrête, les lecteurs le rapportent et cette
   * ancre s'arrête au même point : une partie entre deux chaînes se règle sur les deux, ou sur aucune.
   */
  reads?: string[];
}
export const COURT_DEFAULTS = { window: 86_400, answer: 86_400, bond: 10, exitDelay: 7 * 86_400, maxPending: 8 } as const;

/** Programme qu'une chaîne ne saurait pas rejouer. */
export class NotContestable extends Error {}

const u64 = T.u(64);
const u256 = T.u(256);
const b32 = T.bytes32;
const n = (x: number | bigint | string, t: Type = u256): Expr => ({ k: "lit", type: t, value: BigInt(x).toString() });
const n64 = (x: number): Expr => n(x, u64);
const v = E.v;
const b = E.bin;
const not = E.not;
const and = (...xs: Expr[]): Expr => xs.reduce((l, r) => b("&&", l, r));
const val = (state: string): Expr => ({ k: "stateVal", state });
const at = (state: string, key: Expr): Expr => ({ k: "mapGet", state, key });
const set = (target: Expr, value: Expr): Stmt => ({ k: "assign", target, value });
const req = (cond: Expr, error: string): Stmt => ({ k: "require", cond, error });
const iff = (cond: Expr, then: Stmt[], otherwise?: Stmt[]): Stmt => ({ k: "if", cond, then, ...(otherwise ? { else: otherwise } : {}) });
const letv = (name: string, type: Type, init: Expr): Stmt => ({ k: "let", name, type, init });
const ret = (value?: Expr): Stmt => ({ k: "return", ...(value ? { value } : {}) });
const hash = (...args: Expr[]): Expr => ({ k: "call", fn: "hash", args });
const len = (name: string): Expr => ({ k: "call", fn: "len", args: [v(name)] });
const idx = (name: string, i: Expr): Expr => ({ k: "index", of: v(name), index: i });
const cast = (to: Type, e: Expr): Expr => ({ k: "cast", to, e });
const call = (fn: string, ...args: Expr[]): Expr => ({ k: "icall", fn, args });
const run = (fn: string, ...args: Expr[]): Stmt => ({ k: "icall", fn, args });
const loop = (i: string, count: Expr, body: Stmt[]): Stmt[] => [letv(i, u64, n64(0)), { k: "while", cond: b("<", v(i), count), body: [...body, set(v(i), b("+", v(i), n64(1)))] }];
const payOut = (to: Expr, amount: Expr): Stmt => ({ k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: to }, amount });
const inc = (target: Expr): Stmt => set(target, b("+", target, n64(1)));
const dec = (target: Expr): Stmt => set(target, b("-", target, n64(1)));
const now: Expr = { k: "now" };
const caller: Expr = { k: "caller" };
const yes = E.bool(true);
const no = E.bool(false);
const b32lit = (hex: string): Expr => ({ k: "lit", type: b32, value: hex });
const list = (of: Type): Type => ({ k: "array", of });

const MASK = n((1n << 160n) - 1n);
const BMASK = n((1 << TREE_DEPTH) - 1);
const LEDGER = n(GROUP_LEDGER);
const BAL = n(SPACE.balance);
const NONCE = n(SPACE.nonce);
const READING = n(SPACE.reading);
/** clé du solde de `who` dans la monnaie `coin` (deux adresses, en nombres) : même calcul que `balanceKey` hors chaîne */
const coinKey = (coin: Expr, who: Expr): Expr => cast(u256, hash(coin, who));
/** monnaie hors chaîne d'une chaîne, à partir du mot qui la désigne : même calcul que `coinOf` */
const coinOfWord = (chain: Expr): Expr => b("&", cast(u256, chain), MASK);
/** adresse hors chaîne d'un compte : les 160 bits bas de son identifiant */
const addrOf = (account: Expr): Expr => b("&", cast(u256, account), MASK);
/** case de rangement d'une cellule : propre au dossier en cours */
const slot = (key: Expr): Expr => hash(val("t_case"), key);
/** casier d'une cellule : groupe (programme ou registre) et clé */
const bucketOf = (group: Expr, key: Expr): Expr => b("&", cast(u256, hash(group, key)), BMASK);
const groupOf = (space: Expr): Expr => ({ k: "cond", c: b(">=", space, n(1_000_000)), t: LEDGER, f: b("/", b("-", space, n(1)), n(1000)) });
const bucketId = (bucket: Expr): Expr => hash(val("t_case"), bucket);
const cellId = (space: Expr, key: Expr): Expr => hash(val("t_case"), space, key);
const leafOf = (k: Expr, tx: Expr, ok: Expr, root: Expr): Expr => hash(k, tx, ok, root);
const after = (l: [Expr, Expr], r: [Expr, Expr]): Expr => b("||", b(">", l[0], r[0]), b("&&", b("==", l[0], r[0]), b(">", l[1], r[1])));

// ── types et conversions : dans un dossier, une adresse est un simple nombre (160 bits)

function ty(t: Type): Type {
  if (t.k === "address") return u256;
  if (t.k === "array") return { ...t, of: ty(t.of) };
  if (t.k === "uint" || t.k === "bool" || t.k === "bytes32") return t;
  throw new NotContestable(`type ${t.k} : seuls les entiers non signés, booléens, bytes32 et adresses sont rejouables`);
}
/** valeur (déjà réécrite) du type d'origine `t` → mot */
function toWord(e: Expr, t: Type): Expr {
  if (t.k === "address" || (t.k === "uint" && t.bits === 256)) return e;
  if (t.k === "bool") return { k: "cond", c: e, t: n(1), f: n(0) };
  if (t.k === "uint" || t.k === "bytes32") return cast(u256, e);
  throw new NotContestable(`type ${t.k} non rejouable`);
}
/** mot → valeur du type d'origine `t` (réécrit) */
function fromWord(e: Expr, t: Type): Expr {
  if (t.k === "address" || (t.k === "uint" && t.bits === 256)) return e;
  if (t.k === "bool") return b("!=", e, n(0));
  if (t.k === "uint" || t.k === "bytes32") return cast(t, e);
  throw new NotContestable(`type ${t.k} non rejouable`);
}

// ── réécriture d'un programme

interface Prog {
  p: number;
  name: string;
  m: PivotModule;
}
const cellName = (g: Prog, s: StateVar): string => `c${g.p}_${s.name}`;
const reader = (g: Prog, s: StateVar): string => `r${g.p}_${s.name}`;
const writer = (g: Prog, s: StateVar): string => `w${g.p}_${s.name}`;
const fnName = (g: Prog, name: string): string => `p${g.p}f_${name}`;
const entryFn = (g: Prog, name: string): string => `p${g.p}e_${name}`;
const constName = (g: Prog, name: string): string => `P${g.p}_${name}`;

function stateOf(g: Prog, name: string): StateVar {
  const s = g.m.state.find((x) => x.name === name);
  if (!s) throw new NotContestable(`${g.name} : état ${name} inconnu`);
  if (s.layout === "records") throw new NotContestable(`${g.name}.${name} : les enregistrements ne sont pas rejouables`);
  return s;
}
/** état et clé (mot) de la cellule désignée par une expression d'état */
function cellOf(g: Prog, e: Expr): { s: StateVar; key: Expr } | undefined {
  if (e.k !== "mapGet" && e.k !== "stateVal") return undefined;
  const s = stateOf(g, e.state);
  return { s, key: e.k === "mapGet" ? toWord(expr(g, e.key), s.key!) : n(0) };
}

function expr(g: Prog, e: Expr): Expr {
  const x = (y: Expr): Expr => expr(g, y);
  switch (e.k) {
    case "lit":
      return e.type.k === "address" ? n(BigInt(/^0x/.test(e.value) ? e.value : `0x${e.value || "0"}`)) : e;
    case "var":
      return e;
    case "const":
      return { k: "const", name: constName(g, e.name) };
    case "caller":
      return val("t_caller");
    case "signed":
      return b("==", x(e.who), val("t_caller"));
    case "self":
      return val("t_self");
    case "now":
      return val("t_now");
    case "value":
      return val("t_value");
    case "mapGet":
    case "stateVal": {
      const c = cellOf(g, e)!;
      return call(reader(g, c.s), c.key);
    }
    case "index":
      return { k: "index", of: x(e.of), index: x(e.index) };
    case "bin":
      return b(e.op, x(e.l), x(e.r));
    case "un":
      return { k: "un", op: e.op, e: x(e.e) };
    case "cast":
      return e.to.k === "address" ? b("&", cast(u256, x(e.e)), MASK) : cast(ty(e.to), x(e.e));
    case "cond":
      return { k: "cond", c: x(e.c), t: x(e.t), f: x(e.f) };
    case "call":
      if (e.fn === "min" || e.fn === "max" || e.fn === "len" || e.fn === "hash" || e.fn === "ots_verify") return { k: "call", fn: e.fn, args: e.args.map(x) };
      throw new NotContestable(`${g.name} : ${e.fn}() n'est pas rejouable`);
    case "icall":
      return call(fnName(g, e.fn), ...e.args.map(x));
    default:
      throw new NotContestable(`${g.name} : expression « ${e.k} » non rejouable`);
  }
}

function stmts(g: Prog, body: Stmt[]): Stmt[] {
  return body.flatMap((s): Stmt[] => {
    const x = (y: Expr): Expr => expr(g, y);
    switch (s.k) {
      case "let":
        return [{ k: "let", name: s.name, ...(s.type ? { type: ty(s.type) } : {}), init: x(s.init) }];
      case "assign": {
        const cell = cellOf(g, s.target);
        if (!cell) {
          if (s.target.k !== "var") throw new NotContestable(`${g.name} : affectation à « ${s.target.k} » non rejouable`);
          return [{ ...s, target: s.target, value: x(s.value) }];
        }
        return [run(writer(g, cell.s), cell.key, s.op ? b(s.op, call(reader(g, cell.s), cell.key), x(s.value)) : x(s.value))];
      }
      case "require":
        return [req(x(s.cond), s.error)];
      case "revert":
      case "note":
        return [s];
      case "emit":
        return [];
      case "transfer": {
        const to = s.to.k === "contract" ? val("t_self") : x(s.to.expr);
        if (s.asset.kind !== "native") {
          // un jeton (la monnaie d'une chaîne) : un solde par (jeton, compte) ; seuls le programme et l'appelant paient
          if (s.from.k !== "contract" && s.from.expr.k !== "caller") throw new NotContestable(`${g.name} : prélèvement chez un tiers non rejouable`);
          return [run("pay_coin", x(s.asset.token), s.from.k === "contract" ? val("t_self") : val("t_caller"), to, x(s.amount))];
        }
        if (s.from.k === "contract") return [run("pay", val("t_self"), to, x(s.amount))];
        if (s.from.expr.k !== "caller") throw new NotContestable(`${g.name} : prélèvement chez un tiers non rejouable`);
        // l'appelant ne paie que par le montant joint, déjà versé au programme
        return [req(b("==", val("t_value"), x(s.amount)), "IncorrectNativeAmount"), ...(s.to.k === "contract" ? [] : [run("pay", val("t_self"), to, x(s.amount))])];
      }
      case "if":
        return [iff(x(s.cond), stmts(g, s.then), s.else ? stmts(g, s.else) : undefined)];
      case "while":
        return [{ k: "while", cond: x(s.cond), body: stmts(g, s.body) }];
      case "return":
        return [ret(s.value ? x(s.value) : undefined)];
      case "icall":
        return [run(fnName(g, s.fn), ...s.args.map(x))];
      default:
        throw new NotContestable(`${g.name} : instruction « ${s.k} » non rejouable`);
    }
  });
}

/** même règle que la machine de référence : un point d'entrée accepte-t-il un montant joint ? */
function payable(ep: Entrypoint): boolean {
  if (ep.payable) return true;
  let p = false;
  const visit = (body: Stmt[]): void => {
    for (const s of body) {
      if (s.k === "transfer" && s.asset.kind === "native" && s.from.k === "address" && s.from.expr.k === "caller") p = true;
      if (s.k === "if") {
        visit(s.then);
        visit(s.else ?? []);
      }
    }
  };
  visit(ep.body);
  return p || JSON.stringify(ep.body).includes('{"k":"value"}');
}

/** Nom du point d'entrée qui rejoue `entry` du programme `program`. */
export const replayEntry = (program: string, entry: string): string => `run_${program}_${entry}`;

/** L'ancre-tribunal des programmes donnés, pour une chaîne. */
export function courtAnchor(o: CourtOptions): PivotModule {
  const height = o.keyHeight ?? KEY_HEIGHT;
  const WINDOW = n64(o.window ?? COURT_DEFAULTS.window);
  const ANSWER = n64(o.answer ?? COURT_DEFAULTS.answer);
  const BOND = n(o.bond ?? COURT_DEFAULTS.bond);
  const EXIT_DELAY = n64(o.exitDelay ?? COURT_DEFAULTS.exitDelay);
  const MAX_PENDING = n64(o.maxPending ?? COURT_DEFAULTS.maxPending);
  const DEPTH = n64(TREE_DEPTH);
  const CHAIN = b32lit(chainWord(o.chain));
  const coins = o.coins === true;
  const reads = coins ? (o.reads ?? []).filter((c) => c !== o.chain) : [];
  const linked = reads.length > 0;
  const otherOk = (chain: Expr): Expr => reads.map((c): Expr => b("==", chain, b32lit(chainWord(c)))).reduce((x, y) => b("||", x, y), no);
  /** clé du solde d'un compte dans la monnaie que cette ancre paie */
  const ownKey = (who: Expr): Expr => (coins ? coinKey(n(BigInt(coinOf(o.chain))), who) : who);
  const progs: Prog[] = o.programs.map((x, p) => ({ p, name: x.name, m: x.module }));
  for (const g of progs) for (const ep of g.m.entrypoints) if (!replayable(ep)) throw new NotContestable(`${g.name}.${ep.name} : arguments non rejouables (mots seulement, douze au plus)`);

  // ── accès aux cellules d'un dossier : lire ou écrire exige que le casier ait été apporté
  const access: FunctionDef[] = [
    { name: "need", doc: "Le casier de cette cellule a-t-il été apporté ?", params: [{ name: "group", type: u256 }, { name: "key", type: u256 }], body: [req(at("bk_sealed", bucketId(bucketOf(v("group"), v("key")))), "BucketNotLoaded")] },
    {
      name: "mark",
      doc: "Avant une écriture : casier apporté, et la cellule rejoint la liste de son casier.",
      params: [{ name: "space", type: u256 }, { name: "group", type: u256 }, { name: "key", type: u256 }],
      body: [
        letv("bid", b32, bucketId(bucketOf(v("group"), v("key")))),
        req(at("bk_sealed", v("bid")), "BucketNotLoaded"),
        letv("cid", b32, cellId(v("space"), v("key"))),
        iff(not(at("listed", v("cid"))), [set(at("listed", v("cid")), yes), inc(at("bk_count", v("bid")))]),
      ],
    },
    { name: "bal", params: [{ name: "who", type: u256 }], returns: u256, body: [run("need", LEDGER, v("who")), ret(at("c_bal", slot(v("who"))))] },
    { name: "bal_set", params: [{ name: "who", type: u256 }, { name: "x", type: u256 }], body: [run("mark", BAL, LEDGER, v("who")), set(at("c_bal", slot(v("who"))), v("x"))] },
    { name: "rank", params: [{ name: "who", type: u256 }], returns: u256, body: [run("need", LEDGER, v("who")), ret(at("c_nonce", slot(v("who"))))] },
    { name: "rank_set", params: [{ name: "who", type: u256 }, { name: "x", type: u256 }], body: [run("mark", NONCE, LEDGER, v("who")), set(at("c_nonce", slot(v("who"))), v("x"))] },
    {
      name: "pay",
      doc: "Paiement entre deux soldes du dossier.",
      params: [{ name: "from", type: u256 }, { name: "to", type: u256 }, { name: "amount", type: u256 }],
      body: [letv("a", u256, call("bal", v("from"))), req(b(">=", v("a"), v("amount")), "InsufficientBalance"), run("bal_set", v("from"), b("-", v("a"), v("amount"))), letv("c", u256, call("bal", v("to"))), run("bal_set", v("to"), b("+", v("c"), v("amount")))],
    },
    { name: "seen", doc: "Empreinte cumulée des dépôts d'une chaîne pris en compte par le registre.", params: [{ name: "coin", type: u256 }], returns: u256, body: [run("need", LEDGER, v("coin")), ret(at("c_seen", slot(v("coin"))))] },
    {
      name: "seen_add",
      doc: "Un dépôt de plus sur cette chaîne : son empreinte entre dans l'empreinte cumulée.",
      params: [{ name: "coin", type: u256 }, { name: "tx", type: b32 }],
      body: [run("mark", READING, LEDGER, v("coin")), set(at("c_seen", slot(v("coin"))), cast(u256, hash(at("c_seen", slot(v("coin"))), v("tx"))))],
    },
    {
      name: "pay_coin",
      doc: "Paiement entre deux soldes du dossier, dans un jeton (la monnaie d'une chaîne).",
      params: [{ name: "coin", type: u256 }, { name: "from", type: u256 }, { name: "to", type: u256 }, { name: "amount", type: u256 }],
      body: [run("pay", coinKey(v("coin"), v("from")), coinKey(v("coin"), v("to")), v("amount"))],
    },
    ...progs.flatMap((g) =>
      g.m.state.flatMap((s, i): FunctionDef[] => {
        stateOf(g, s.name);
        if (s.key) ty(s.key);
        return [
          { name: reader(g, s), params: [{ name: "key", type: u256 }], returns: ty(s.value), body: [run("need", n(g.p), v("key")), ret(at(cellName(g, s), slot(v("key"))))] },
          { name: writer(g, s), params: [{ name: "key", type: u256 }, { name: "x", type: ty(s.value) }], body: [run("mark", n(SPACE.program(g.p, i)), n(g.p), v("key")), set(at(cellName(g, s), slot(v("key"))), v("x"))] },
        ];
      }),
    ),
  ];
  const programFns: FunctionDef[] = progs.flatMap((g) => [
    ...(g.m.functions ?? []).map((f): FunctionDef => ({ name: fnName(g, f.name), params: f.params.map((q) => ({ name: q.name, type: ty(q.type) })), ...(f.returns ? { returns: ty(f.returns) } : {}), body: stmts(g, f.body) })),
    ...g.m.entrypoints.map((ep): FunctionDef => ({ name: entryFn(g, ep.name), params: ep.params.map((q) => ({ name: q.name, type: ty(q.type) })), ...(ep.returns ? { returns: ty(ep.returns) } : {}), body: stmts(g, ep.body) })),
  ]);

  // toutes les sortes de cellules : (espace, lecture de la case, type)
  const kinds: { space: bigint; cell: (key: Expr) => Expr; type: Type }[] = [
    ...progs.flatMap((g) => g.m.state.map((s, i) => ({ space: SPACE.program(g.p, i), cell: (key: Expr) => at(cellName(g, s), slot(key)), type: s.value }))),
    { space: SPACE.balance, cell: (key: Expr) => at("c_bal", slot(key)), type: u256 },
    { space: SPACE.nonce, cell: (key: Expr) => at("c_nonce", slot(key)), type: u256 },
    ...(coins ? [{ space: SPACE.reading, cell: (key: Expr) => at("c_seen", slot(key)), type: u256 }] : []),
  ];

  // ── fonctions du tribunal
  // contestable : inscrite, pas encore scellée (sans lecture entre chaînes, sceller et rendre définitif ne font qu'un)
  const pendingOk = (e: Expr): Expr => and(b(">", e, val("sealed")), b("<=", e, val("head")));
  const caseOk = (c: Expr): Expr => and(at("case_open", c), pendingOk(at("case_epoch", c)));
  const mineOk = (c: Expr): Expr => and(b("!=", c, n64(0)), caseOk(c), b("==", at("case_by", c), caller));
  const depositsOf = (e: Expr): Expr => b("-", at("cp_seen", e), at("cp_seen", b("-", e, n64(1))));
  /** rang de la première étape de dépôt de cette chaîne, et rang de la première transaction du lot */
  const depositsFrom = (e: Expr): Expr => (coins ? at("cp_off", e) : n64(0));
  const txsFrom = (e: Expr): Expr => (coins ? at("cp_dsteps", e) : depositsOf(e));
  const fns: FunctionDef[] = [
    {
      name: "merkle",
      doc: "Racine obtenue en remontant d'une feuille par son chemin.",
      params: [{ name: "leaf", type: b32 }, { name: "index", type: u64 }, { name: "proof", type: list(b32) }],
      returns: b32,
      body: [
        letv("h", b32, v("leaf")),
        letv("side", u64, v("index")),
        ...loop("j", len("proof"), [iff(b("==", b("%", v("side"), n64(2)), n64(0)), [set(v("h"), hash(v("h"), idx("proof", v("j"))))], [set(v("h"), hash(idx("proof", v("j")), v("h")))]), set(v("side"), b("/", v("side"), n64(2)))]),
        ret(v("h")),
      ],
    },
    {
      name: "sig_ok",
      doc: "La transaction d'empreinte `msg` est-elle signée par la clé de rang `nonce` du compte `from` ?",
      params: [{ name: "from", type: b32 }, { name: "nonce", type: u64 }, { name: "msg", type: b32 }, { name: "key", type: b32 }, { name: "sig", type: list(b32) }, { name: "path", type: list(b32) }],
      returns: T.bool,
      body: [
        iff(b("||", b("||", b("!=", len("sig"), n64(OTS_CHAINS)), b("!=", len("path"), n64(height))), b(">=", v("nonce"), n64(2 ** height))), [ret(no)]),
        iff(b("!=", call("merkle", v("key"), v("nonce"), v("path")), v("from")), [ret(no)]),
        ret({ k: "call", fn: "ots_verify", args: [v("key"), v("msg"), v("sig")] }),
      ],
    },
    {
      name: "guilty",
      doc: "Fraude établie sur l'époque `e` : elle et les suivantes sont annulées (sans lecture entre chaînes : toutes celles en attente), l'ancre passe en mode secours, la moitié de la caution du comité va à qui a établi la fraude (l'autre moitié reste bloquée).",
      params: [{ name: "to", type: T.address }, { name: "e", type: u64 }],
      body: [
        set(val("fraud"), yes),
        set(val("halted"), yes),
        // avec lecture entre chaînes, les époques d'avant restent : une autre chaîne a pu les sceller, il faut pouvoir les clore ici aussi
        set(val("head"), linked ? b("-", v("e"), n64(1)) : val("finalized")),
        iff(b(">", val("sealed"), val("head")), [set(val("sealed"), val("head"))]),
        iff(b(">", val("stake"), n(0)), [letv("half", u256, b("/", val("stake"), n(2))), set(val("stake"), n(0)), payOut(v("to"), v("half"))]),
      ],
    },
    {
      name: "rescue",
      doc: "Le mode secours est-il ouvert ? Fraude établie, comité retiré, arrêt d'une autre chaîne rapporté, ou comité silencieux trop longtemps. Y entrer arrête l'ancre. Avec lecture entre chaînes : seulement quand plus rien n'est en attente (ou, sans nouvelles des lecteurs, après le double du délai).",
      params: [],
      body: [
        req(val("ready"), "NotReady"),
        req(b("||", b("||", b("||", val("fraud"), val("retired")), val("cut")), b(">", now, b("+", val("last"), EXIT_DELAY))), "TooEarly"),
        set(val("halted"), yes),
        ...(linked ? [iff(b("!=", val("head"), val("finalized")), [req(b(">", now, b("+", val("last"), b("*", EXIT_DELAY, n64(2)))), "Pending")])] : []),
        set(val("head"), val("finalized")),
        set(val("sealed"), val("finalized")),
      ],
    },
    { name: "mine", doc: "Dossier ouvert par l'appelant ; le dossier 0 est l'état de secours, ouvert à tous.", params: [{ name: "id", type: u64 }], body: [iff(b("==", v("id"), n64(0)), [run("rescue")], [req(mineOk(v("id")), "NoCase")])] },
    {
      name: "undemand",
      doc: "Une demande de publication sur l'étape du dossier est satisfaite : la caution va à qui a publié.",
      params: [{ name: "id", type: u64 }],
      body: [letv("d", b32, hash(at("case_epoch", v("id")), at("case_k", v("id")))), iff(at("dem_open", v("d")), [set(at("dem_open", v("d")), no), dec(at("blocks", at("case_epoch", v("id")))), payOut(caller, BOND)])],
    },
    { name: "dismiss", doc: "Accusation réfutée : la caution va à celui qui a répondu.", params: [{ name: "a", type: b32 }, { name: "e", type: u64 }], body: [set(at("acc_open", v("a")), no), dec(at("blocks", v("e"))), payOut(caller, BOND)] },
    {
      name: "begin",
      doc: "Ouvre le rejeu d'une transaction. Dossier 0 (secours) : l'appelant agit pour son propre compte. Sinon : bon dossier, bonne transaction, rang du compte.",
      params: [{ name: "id", type: u64 }, { name: "from", type: b32 }, { name: "nonce", type: u64 }, { name: "txh", type: b32 }],
      returns: T.bool,
      body: [
        run("mine", v("id")),
        set(val("t_case"), v("id")),
        set(val("t_caller"), addrOf(v("from"))),
        iff(b("==", v("id"), n64(0)), [req(and(at("claimed", v("from")), b("==", at("exit_of", v("from")), caller)), "NotYours"), set(val("t_now"), now), ret(yes)]),
        req(b("==", at("case_ran", v("id")), n64(0)), "AlreadyDone"),
        // une transaction ne se rejoue (ni ne se publie) qu'à un rang de transaction : jamais à la place d'un dépôt
        req(b(">=", at("case_k", v("id")), txsFrom(at("case_epoch", v("id")))), "BadStep"),
        req(b("==", at("case_tx", v("id")), v("txh")), "WrongTransaction"),
        // dossier de simple publication : le contenu vient d'être rendu public, rien n'est exécuté
        iff(at("case_tell", v("id")), [run("undemand", v("id")), set(at("case_open", v("id")), no), ret(no)]),
        set(val("t_now"), at("cp_time", at("case_epoch", v("id")))),
        letv("r", u256, call("rank", val("t_caller"))),
        // une transaction hors de son rang n'a rien à faire dans un lot
        iff(b("!=", v("r"), cast(u256, v("nonce"))), [set(at("case_open", v("id")), no), run("guilty", caller, at("case_epoch", v("id"))), ret(no)]),
        run("rank_set", val("t_caller"), b("+", v("r"), n(1))),
        ret(yes),
      ],
    },
    { name: "finish", doc: "Le rejeu a réussi.", params: [{ name: "id", type: u64 }, { name: "signed_ok", type: T.bool }], body: [iff(b("!=", v("id"), n64(0)), [set(at("case_ran", v("id")), n64(1)), set(at("case_signed", v("id")), v("signed_ok"))])] },
    {
      name: "peek",
      doc: "Valeur (mot) d'une cellule du dossier en cours.",
      params: [{ name: "sp", type: u256 }, { name: "ky", type: u256 }],
      returns: u256,
      body: [...kinds.map((kd) => iff(b("==", v("sp"), n(kd.space)), [ret(toWord(kd.cell(v("ky")), kd.type))])), { k: "revert", error: "BadSpace" }],
    },
    {
      name: "seal_do",
      doc: "Le casier chargé est bien celui de l'état de départ : son empreinte, par son chemin, donne la racine.",
      params: [{ name: "id", type: u64 }, { name: "bucket", type: u64 }, { name: "path", type: list(b32) }],
      body: [
        letv("bid", b32, bucketId(cast(u256, v("bucket")))),
        req(not(at("bk_sealed", v("bid"))), "AlreadyDone"),
        req(b("==", len("path"), DEPTH), "BadProof"),
        letv("want", b32, at("case_pre", v("id"))),
        iff(b("==", v("id"), n64(0)), [set(v("want"), at("cp_final", val("finalized")))]),
        req(b("==", call("merkle", at("bk_chain", v("bid")), v("bucket"), v("path")), v("want")), "BadProof"),
        set(at("bk_sealed", v("bid")), yes),
        inc(at("case_sealed", v("id"))),
      ],
    },
    ...(linked
      ? [
          {
            name: "rquorum",
            doc: "Assez de lecteurs, chacun cité une fois (rangs croissants), ont signé cet appel. Vaut aussi quand l'ancre est arrêtée.",
            params: [{ name: "signer_ix", type: list(u64) }],
            body: [
              req(val("ready"), "NotReady"),
              letv("above", u64, n64(0)),
              ...loop("s", len("signer_ix"), [
                letv("ix", u64, idx("signer_ix", v("s"))),
                req(b("<", v("ix"), val("readers")), "NotAMember"),
                req(b(">=", v("ix"), v("above")), "SignersNotSorted"),
                req({ k: "signed", who: at("reader", v("ix")) }, "MissingSignature"),
                set(v("above"), b("+", v("ix"), n64(1))),
              ]),
              req(b(">=", len("signer_ix"), val("rthreshold")), "NotEnoughSignatures"),
            ],
          } satisfies FunctionDef,
        ]
      : []),
    {
      name: "quorum",
      doc: "Chaque rang cité est un membre, cité une fois (rangs croissants), il a signé cet appel, et ils sont assez nombreux.",
      params: [{ name: "signer_ix", type: list(u64) }],
      body: [
        req(val("ready"), "NotReady"),
        req(not(val("halted")), "Halted"),
        letv("above", u64, n64(0)),
        ...loop("s", len("signer_ix"), [
          letv("ix", u64, idx("signer_ix", v("s"))),
          req(b("<", v("ix"), val("members")), "NotAMember"),
          req(b(">=", v("ix"), v("above")), "SignersNotSorted"),
          req({ k: "signed", who: at("member", v("ix")) }, "MissingSignature"),
          set(v("above"), b("+", v("ix"), n64(1))),
        ]),
        req(b(">=", len("signer_ix"), val("threshold")), "NotEnoughSignatures"),
      ],
    },
  ];

  const sigParams = [{ name: "x_key", type: b32 }, { name: "x_sig", type: list(b32) }, { name: "x_path", type: list(b32) }];
  const signedOk = call("sig_ok", v("x_from"), v("x_nonce"), v("x_tx"), v("x_key"), v("x_sig"), v("x_path"));
  const head = [{ name: "x_case", type: u64 }, { name: "x_from", type: b32 }, { name: "x_nonce", type: u64 }];
  const txOf = (body: Expr): Stmt => letv("x_tx", b32, hash(v("x_from"), v("x_nonce"), body));

  const seenParams = coins ? [{ name: "x_seen_chain", type: b32 }, { name: "x_seen_acc", type: b32 }] : [];
  const replays: Entrypoint[] = progs.flatMap((g) =>
    g.m.entrypoints.map((ep, e): Entrypoint => ({
      name: replayEntry(g.name, ep.name),
      doc: `Rejoue ${g.name}.${ep.name} dans un dossier (dossier 0 : l'appelle pour de bon, en mode secours).`,
      params: [...head, { name: "x_value", type: u256 }, ...ep.params.map((q) => ({ name: q.name, type: ty(q.type) })), ...seenParams, ...sigParams],
      body: [
        letv("x_body", b32, hash(n(TAG.call), n(g.p), n(e), v("x_value"), ...ep.params.map((q) => v(q.name)))),
        // la transaction porte une lecture de chaîne : elle fait partie de ce que le compte a signé
        ...(coins ? [iff(b("!=", v("x_seen_chain"), b32lit(ZERO32)), [set(v("x_body"), hash(n(TAG.seen), v("x_body"), v("x_seen_chain"), v("x_seen_acc")))])] : []),
        txOf(v("x_body")),
        iff(call("begin", v("x_case"), v("x_from"), v("x_nonce"), v("x_tx")), [
          // … et elle ne s'exécute que si le registre a pris en compte exactement les dépôts que le signataire a lus
          ...(coins ? [iff(b("!=", v("x_seen_chain"), b32lit(ZERO32)), [req(b("==", call("seen", coinOfWord(v("x_seen_chain"))), cast(u256, v("x_seen_acc"))), "StaleReading")])] : []),
          set(val("t_value"), v("x_value")),
          set(val("t_self"), n(BigInt(programAddress(g.name)))),
          payable(ep) ? iff(b(">", v("x_value"), n(0)), [run("pay", val("t_caller"), val("t_self"), v("x_value"))]) : req(b("==", v("x_value"), n(0)), "NotPayable"),
          run(entryFn(g, ep.name), ...ep.params.map((q) => v(q.name))),
          run("finish", v("x_case"), signedOk),
        ]),
      ],
    })),
  );

  const stepParams = [{ name: "e", type: u64 }, { name: "k", type: u64 }, { name: "tx", type: b32 }, { name: "ok", type: T.bool }, { name: "post", type: b32 }, { name: "proof", type: list(b32) }];
  const stepProven: Stmt = req(b("==", call("merkle", leafOf(v("k"), v("tx"), v("ok"), v("post")), v("k"), v("proof")), at("cp_trace", v("e"))), "BadProof");
  const cellLists = [{ name: "spaces", type: list(u256) }, { name: "keys", type: list(u256) }];

  const value = (name: string, type: Type, doc?: string): StateVar => ({ name, layout: "value", value: type, ...(doc ? { doc } : {}) });
  const map = (name: string, key: Type, type: Type, doc?: string): StateVar => ({ name, layout: "map", key, value: type, ...(doc ? { doc } : {}) });

  return {
    pivot: PIVOT_VERSION,
    name: "tribunal",
    source: { chain: "pivot", framework: "pivot", license: "MIT" },
    types: [],
    state: [
      value("ready", T.bool),
      value("halted", T.bool, "Mode secours : plus de dépôt ni de point de contrôle."),
      value("fraud", T.bool, "Une fraude du comité a été établie."),
      value("retired", T.bool, "Le comité s'est retiré."),
      map("member", u64, T.address),
      value("members", u64),
      value("threshold", u64),
      value("stake", u256, "Caution du comité."),
      value("finalized", u64, "Dernière époque définitive."),
      value("sealed", u64, "Dernière époque scellée : sa fenêtre est passée, elle n'est plus contestable."),
      value("cut", T.bool, "Une autre chaîne s'est arrêtée : les lecteurs l'ont rapporté, cette ancre s'arrête aussi."),
      map("reader", u64, T.address, "Lecteurs : ils attestent ici ce qui est inscrit sur les autres chaînes."),
      value("readers", u64),
      value("rthreshold", u64),
      map("rd_has", b32, T.bool, "Lecture reçue : (chaîne, époque) scellée là-bas."),
      map("rd_root", b32, b32, "… avec cette racine d'état."),
      value("head", u64, "Dernière époque inscrite (définitive ou en attente)."),
      value("last", u64, "Heure de la dernière activité du comité."),
      map("cp_trace", u64, b32, "Arbre des étapes de chaque époque."),
      map("cp_steps", u64, u64),
      map("cp_final", u64, b32, "Racine de l'état après chaque époque."),
      map("cp_time", u64, u64, "Heure hors chaîne de chaque époque."),
      map("cp_seen", u64, u64, "Dépôts pris en compte jusqu'à chaque époque."),
      ...(coins ? [map("cp_off", u64, u64, "Rang de la première étape de dépôt de cette chaîne dans le lot."), map("cp_dsteps", u64, u64, "Nombre d'étapes de dépôt du lot, toutes chaînes confondues.")] : []),
      map("cp_at", u64, u64, "Heure d'inscription de chaque époque."),
      map("blocks", u64, u64, "Accusations et demandes sans réponse : elles bloquent l'époque."),
      value("deposits", u64),
      map("dep_account", u64, b32),
      map("dep_amount", u64, u256),
      map("dep_from", u64, T.address),
      value("marks", u64),
      map("mark_account", u64, b32),
      map("mark_from", u64, T.address),
      map("refunded", u64, T.bool),
      map("claimed", b32, T.bool),
      map("exit_of", b32, T.address, "Adresse de cette chaîne qui agit pour un compte hors chaîne : celle que le compte a désignée par sa signature (bind)."),
      map("paid", b32, T.bool),
      value("cases", u64),
      map("case_epoch", u64, u64),
      map("case_k", u64, u64),
      map("case_tx", u64, b32),
      map("case_ok", u64, T.bool),
      map("case_post", u64, b32),
      map("case_pre", u64, b32),
      map("case_cur", u64, b32, "Racine en cours de recalcul."),
      map("case_by", u64, T.address),
      map("case_open", u64, T.bool),
      map("case_tell", u64, T.bool, "Dossier de simple publication."),
      map("case_ran", u64, u64, "0 : pas rejoué ; 1 : rejoué avec succès ; 2 : vérifié comme échec."),
      map("case_signed", u64, T.bool),
      map("case_sealed", u64, u64),
      map("case_settled", u64, u64),
      map("acc_open", b32, T.bool),
      map("acc_tx", b32, b32),
      map("acc_ok", b32, T.bool),
      map("acc_by", b32, T.address),
      map("acc_until", b32, u64),
      map("dem_open", b32, T.bool),
      map("dem_by", b32, T.address),
      map("dem_until", b32, u64),
      value("t_case", u64, "Dossier en cours."),
      value("t_caller", u256),
      value("t_now", u64),
      value("t_value", u256),
      value("t_self", u256),
      map("bk_sealed", b32, T.bool, "Casier apporté et prouvé."),
      map("bk_chain", b32, b32, "Empreinte du casier tel que chargé."),
      map("bk_count", b32, u64, "Cellules connues du casier."),
      map("bk_ls", b32, u256),
      map("bk_lk", b32, u256),
      map("bk_settled", b32, T.bool),
      map("st_chain", b32, b32),
      map("st_ls", b32, u256),
      map("st_lk", b32, u256),
      map("st_n", b32, u64),
      map("st_m", b32, u64),
      map("listed", b32, T.bool),
      map("c_bal", b32, u256),
      map("c_seen", b32, u256),
      map("c_nonce", b32, u256),
      ...progs.flatMap((g) => g.m.state.map((s) => map(cellName(g, s), b32, ty(s.value)))),
    ],
    keyFns: [],
    events: [],
    errors: [
      ...new Set([
        ...["AlreadyReady", "NotReady", "Halted", "BadThreshold", "NoAmount", "BadBinding", "BadEpoch", "BadDeposits", "BadTime", "BadRoot", "Pending", "TooManyPending", "NothingPending", "SignersNotSorted", "NotAMember", "MissingSignature", "NotEnoughSignatures", "TooEarly", "TooLate", "Accused", "NotFinal", "NotRefundable", "NotYours", "AlreadyDone", "BadProof", "BadStep", "NoExitAddress"],
        ...["NoCase", "WrongTransaction", "BucketNotLoaded", "BadCell", "BadBucket", "NotSorted", "NotListed", "Incomplete", "NotSettled", "BadSpace", "BadSignature", "NotFailed", "NotADeposit", "BadBond", "NoAccusation", "InsufficientBalance", "IncorrectNativeAmount", "NotPayable", "BadAmount", "StaleReading", "NotSealed", "Unread", "BadChain"],
        ...progs.flatMap((g) => g.m.errors.map((e) => e.name)),
      ]),
    ].map((name) => ({ name })),
    consts: progs.flatMap((g) => g.m.consts.map((c) => ({ name: constName(g, c.name), type: ty(c.type), value: expr(g, c.value) }))),
    functions: [...access, ...programFns, ...fns],
    entrypoints: [
      {
        name: "init",
        doc: "Fixe le comité et le seuil, une fois pour toutes. Le montant joint est la caution du comité.",
        params: [{ name: "committee", type: list(T.address) }, { name: "needed", type: u64 }, ...(linked ? [{ name: "readers", type: list(T.address) }, { name: "readers_needed", type: u64 }] : [])],
        payable: true,
        body: [
          req(not(val("ready")), "AlreadyReady"),
          req(and(b(">", v("needed"), n64(0)), b("<=", v("needed"), len("committee"))), "BadThreshold"),
          ...(linked ? [req(and(b(">", v("readers_needed"), n64(0)), b("<=", v("readers_needed"), len("readers"))), "BadThreshold"), ...loop("j", len("readers"), [set(at("reader", v("j")), idx("readers", v("j")))]), set(val("readers"), len("readers")), set(val("rthreshold"), v("readers_needed"))] : []),
          ...loop("i", len("committee"), [set(at("member", v("i")), idx("committee", v("i")))]),
          set(val("members"), len("committee")),
          set(val("threshold"), v("needed")),
          set(val("stake"), { k: "value" }),
          set(at("cp_final", n64(0)), b32lit(cellsRoot([]))),
          set(val("last"), now),
          set(val("ready"), yes),
        ],
      },
      {
        name: "deposit",
        doc: "Dépose le montant joint au nom d'un compte hors chaîne. Déposer ne donne aucun droit sur ce compte : son adresse sur cette chaîne se désigne par `bind`.",
        params: [{ name: "account", type: b32 }],
        payable: true,
        returns: u64,
        body: [
          req(val("ready"), "NotReady"),
          req(not(val("halted")), "Halted"),
          req(b(">", { k: "value" }, n(0)), "NoAmount"),
          inc(val("deposits")),
          set(at("dep_account", val("deposits")), v("account")),
          set(at("dep_amount", val("deposits")), { k: "value" }),
          set(at("dep_from", val("deposits")), caller),
          ret(val("deposits")),
        ],
      },
      {
        name: "checkpoint",
        doc: "Inscrit un point de contrôle, cosigné par le comité. Il ne devient définitif qu'après la fenêtre de contestation.",
        params: [{ name: "next_epoch", type: u64 }, { name: "trace", type: b32 }, { name: "steps", type: u64 }, { name: "final_root", type: b32 }, { name: "batch_time", type: u64 }, { name: "deposits_seen", type: u64 }, ...(coins ? [{ name: "deposit_offset", type: u64 }, { name: "deposit_steps", type: u64 }] : []), { name: "signer_ix", type: list(u64) }],
        body: [
          run("quorum", v("signer_ix")),
          req(b("==", v("next_epoch"), b("+", val("head"), n64(1))), "BadEpoch"),
          req(b("<", b("-", val("head"), val("finalized")), MAX_PENDING), "TooManyPending"),
          req(and(b(">=", v("deposits_seen"), at("cp_seen", val("head"))), b("<=", v("deposits_seen"), val("deposits"))), "BadDeposits"),
          req(b(">=", v("steps"), b("-", v("deposits_seen"), at("cp_seen", val("head")))), "BadDeposits"),
          // séquestre par chaîne : les dépôts de cette chaîne occupent des rangs connus parmi les étapes de dépôt du lot
          ...(coins ? [req(and(b("<=", b("+", v("deposit_offset"), b("-", v("deposits_seen"), at("cp_seen", val("head")))), v("deposit_steps")), b("<=", v("deposit_steps"), v("steps"))), "BadDeposits"), set(at("cp_off", v("next_epoch")), v("deposit_offset")), set(at("cp_dsteps", v("next_epoch")), v("deposit_steps"))] : []),
          // l'heure du lot ne recule pas et ne devance pas l'horloge de la chaîne
          req(and(b(">=", v("batch_time"), at("cp_time", val("head"))), b("<=", v("batch_time"), now)), "BadTime"),
          iff(b("==", v("steps"), n64(0)), [req(b("==", v("final_root"), at("cp_final", val("head"))), "BadRoot")]),
          set(at("cp_trace", v("next_epoch")), v("trace")),
          set(at("cp_steps", v("next_epoch")), v("steps")),
          set(at("cp_final", v("next_epoch")), v("final_root")),
          set(at("cp_time", v("next_epoch")), v("batch_time")),
          set(at("cp_seen", v("next_epoch")), v("deposits_seen")),
          set(at("cp_at", v("next_epoch")), now),
          set(val("head"), v("next_epoch")),
          set(val("last"), now),
        ],
      },
      {
        name: "finalize",
        doc: linked
          ? "Rend définitive la plus ancienne époque scellée, quand les lecteurs ont attesté qu'elle est scellée avec la même racine sur chaque autre chaîne."
          : "Rend définitive la plus ancienne époque en attente, une fois sa fenêtre passée et tout ce qui la bloque réglé.",
        params: [],
        body: [
          letv("e", u64, b("+", val("finalized"), n64(1))),
          req(b("<=", v("e"), val("head")), "NothingPending"),
          ...(linked
            ? [req(b("<=", v("e"), val("sealed")), "NotSealed"), ...reads.flatMap((c, i): Stmt[] => [letv(`r${i}`, b32, hash(b32lit(chainWord(c)), v("e"))), req(and(at("rd_has", v(`r${i}`)), b("==", at("rd_root", v(`r${i}`)), at("cp_final", v("e")))), "Unread")])]
            : [req(b(">", now, b("+", at("cp_at", v("e")), WINDOW)), "TooEarly"), req(b("==", at("blocks", v("e")), n64(0)), "Accused"), set(val("sealed"), v("e"))]),
          set(val("finalized"), v("e")),
          set(val("last"), now),
        ],
      },
      ...(linked
        ? ([
            {
              name: "seal",
              doc: "Scelle la plus ancienne époque en attente, une fois sa fenêtre passée et tout ce qui la bloque réglé : elle n'est plus contestable ici. Elle deviendra définitive quand les autres chaînes l'auront scellée aussi.",
              params: [],
              body: [
                letv("e", u64, b("+", val("sealed"), n64(1))),
                req(b("<=", v("e"), val("head")), "NothingPending"),
                req(b(">", now, b("+", at("cp_at", v("e")), WINDOW)), "TooEarly"),
                req(b("==", at("blocks", v("e")), n64(0)), "Accused"),
                set(val("sealed"), v("e")),
                set(val("last"), now),
              ],
            },
            {
              name: "read_sealed",
              doc: "Lecture d'une autre chaîne, cosignée par les lecteurs : là-bas, l'époque `e` est scellée avec cette racine d'état.",
              params: [{ name: "chain", type: b32 }, { name: "e", type: u64 }, { name: "root", type: b32 }, { name: "signer_ix", type: list(u64) }],
              body: [run("rquorum", v("signer_ix")), req(otherOk(v("chain")), "BadChain"), letv("r", b32, hash(v("chain"), v("e"))), req(not(at("rd_has", v("r"))), "AlreadyDone"), set(at("rd_has", v("r")), yes), set(at("rd_root", v("r")), v("root"))],
            },
            {
              name: "read_halted",
              doc: "Lecture d'une autre chaîne, cosignée par les lecteurs : là-bas, l'ancre s'est arrêtée et rien n'y sera inscrit après l'époque `upto`. Cette ancre s'arrête au même point.",
              params: [{ name: "chain", type: b32 }, { name: "upto", type: u64 }, { name: "signer_ix", type: list(u64) }],
              body: [
                run("rquorum", v("signer_ix")),
                req(otherOk(v("chain")), "BadChain"),
                // ce qui est définitif ici a été scellé là-bas : l'autre chaîne ne peut pas s'être arrêtée plus tôt
                req(b(">=", v("upto"), val("finalized")), "BadEpoch"),
                iff(b(">", val("head"), v("upto")), [set(val("head"), v("upto"))]),
                iff(b(">", val("sealed"), val("head")), [set(val("sealed"), val("head"))]),
                set(val("cut"), yes),
                set(val("halted"), yes),
              ],
            },
            {
              name: "mismatch",
              doc: "Le comité a inscrit ici, pour une époque, un autre état que celui scellé sur une autre chaîne : fraude.",
              params: [{ name: "chain", type: b32 }, { name: "e", type: u64 }],
              body: [letv("r", b32, hash(v("chain"), v("e"))), req(and(at("rd_has", v("r")), b(">", v("e"), val("finalized")), b("<=", v("e"), val("head")), b("!=", at("rd_root", v("r")), at("cp_final", v("e")))), "NoAccusation"), run("guilty", caller, v("e"))],
            },
          ] satisfies Entrypoint[])
        : []),
      {
        name: "announce",
        doc: "L'appelant se présente pour un compte, sans rien déposer : cela ne lui donne aucun droit, mais le compte pourra le désigner (bind) par le numéro rendu. Possible même à l'arrêt, pour qu'un compte qui n'a jamais déposé ici puisse encore sortir ce qu'il y possède.",
        params: [{ name: "account", type: b32 }],
        returns: u64,
        body: [inc(val("marks")), set(at("mark_account", val("marks")), v("account")), set(at("mark_from", val("marks")), caller), ret(val("marks"))],
      },
      {
        name: "bind",
        doc: "Désigne l'adresse du compte sur cette chaîne (elle reçoit ses retraits, elle agit pour lui en mode secours) : celle qui a fait le dépôt `seq` à son nom, ou (mark) l'annonce `seq`. Le compte l'a signé d'une de ses clés réservées ; n'importe qui peut porter cette signature ici.",
        params: [{ name: "account", type: b32 }, { name: "seq", type: u64 }, { name: "mark", type: T.bool }, { name: "slot", type: u64 }, { name: "key", type: b32 }, { name: "sig", type: list(b32) }, { name: "path", type: list(b32) }],
        body: [
          req(b("<", v("slot"), n64(bindSlots(height))), "BadBinding"),
          req(b(">=", v("seq"), n64(1)), "BadBinding"),
          iff(v("mark"), [req(and(b("<=", v("seq"), val("marks")), b("==", at("mark_account", v("seq")), v("account"))), "BadBinding")], [req(and(b("<=", v("seq"), val("deposits")), b("==", at("dep_account", v("seq")), v("account"))), "BadBinding")]),
          letv("msg", b32, { k: "cond", c: v("mark"), t: hash(n(TAG.mark), CHAIN, v("seq")), f: hash(n(TAG.bind), CHAIN, v("seq")) }),
          req(call("sig_ok", v("account"), b("-", n64(2 ** height - 1), v("slot")), v("msg"), v("key"), v("sig"), v("path")), "BadBinding"),
          set(at("claimed", v("account")), yes),
          iff(v("mark"), [set(at("exit_of", v("account")), at("mark_from", v("seq")))], [set(at("exit_of", v("account")), at("dep_from", v("seq")))]),
        ],
      },
      {
        name: "claim",
        doc: "Paie un retrait d'une époque définitive : l'étape `k` de son lot, preuve à l'appui. Le paiement va à l'adresse du compte sur cette chaîne.",
        params: [{ name: "e", type: u64 }, { name: "k", type: u64 }, { name: "from", type: b32 }, { name: "nonce", type: u64 }, { name: "amount", type: u256 }, { name: "to_word", type: b32 }, { name: "post", type: b32 }, { name: "proof", type: list(b32) }],
        body: [
          req(and(b(">=", v("e"), n64(1)), b("<=", v("e"), val("finalized"))), "NotFinal"),
          letv("tx", b32, hash(v("from"), v("nonce"), hash(n(TAG.withdraw), CHAIN, v("amount"), v("to_word")))),
          req(b("==", call("merkle", leafOf(v("k"), v("tx"), n(1), v("post")), v("k"), v("proof")), at("cp_trace", v("e"))), "BadProof"),
          letv("id", b32, hash(v("e"), v("k"))),
          req(not(at("paid", v("id"))), "AlreadyDone"),
          req(at("claimed", v("from")), "NoExitAddress"),
          set(at("paid", v("id")), yes),
          payOut(at("exit_of", v("from")), v("amount")),
        ],
      },
      {
        name: "refund",
        doc: "Mode secours : reprendre un dépôt qui n'a pas été pris en compte par un point de contrôle définitif.",
        params: [{ name: "seq", type: u64 }],
        body: [
          run("rescue"),
          req(and(b(">", v("seq"), at("cp_seen", val("finalized"))), b("<=", v("seq"), val("deposits"))), "NotRefundable"),
          req(b("==", at("dep_from", v("seq")), caller), "NotYours"),
          req(not(at("refunded", v("seq"))), "AlreadyDone"),
          set(at("refunded", v("seq")), yes),
          payOut(caller, at("dep_amount", v("seq"))),
        ],
      },
      {
        name: "leave",
        doc: "Mode secours : sortir tout ou partie de son solde. Le casier du solde doit avoir été apporté (load, dossier 0).",
        params: [{ name: "account", type: b32 }, { name: "amount", type: u256 }],
        body: [
          run("rescue"),
          req(and(at("claimed", v("account")), b("==", at("exit_of", v("account")), caller)), "NotYours"),
          set(val("t_case"), n64(0)),
          letv("who", u256, ownKey(addrOf(v("account")))),
          letv("have", u256, call("bal", v("who"))),
          req(and(b(">", v("amount"), n(0)), b(">=", v("have"), v("amount"))), "InsufficientBalance"),
          run("bal_set", v("who"), b("-", v("have"), v("amount"))),
          payOut(caller, v("amount")),
        ],
      },
      {
        name: "retire",
        doc: "Le comité se retire, d'un commun accord et sans point de contrôle en attente : il reprend sa caution, et l'ancre passe en mode secours.",
        params: [{ name: "signer_ix", type: list(u64) }],
        body: [run("quorum", v("signer_ix")), req(b("==", val("head"), val("finalized")), "Pending"), set(val("retired"), yes), set(val("halted"), yes), letv("back", u256, val("stake")), set(val("stake"), n(0)), payOut(caller, v("back"))],
      },
      {
        name: "case_new",
        doc: "Ouvre un dossier sur l'étape `k` de l'époque en attente `e` : sa feuille, et celle d'avant (l'état de départ). `tell` : dossier de simple publication.",
        params: [...stepParams, { name: "pre_tx", type: b32 }, { name: "pre_ok", type: T.bool }, { name: "pre", type: b32 }, { name: "pre_proof", type: list(b32) }, { name: "tell", type: T.bool }],
        returns: u64,
        body: [
          req(pendingOk(v("e")), "NothingPending"),
          req(b("<", v("k"), at("cp_steps", v("e"))), "BadStep"),
          stepProven,
          iff(b("==", v("k"), n64(0)), [req(b("==", v("pre"), at("cp_final", b("-", v("e"), n64(1)))), "BadProof")], [req(b("==", call("merkle", leafOf(b("-", v("k"), n64(1)), v("pre_tx"), v("pre_ok"), v("pre")), b("-", v("k"), n64(1)), v("pre_proof")), at("cp_trace", v("e"))), "BadProof")]),
          inc(val("cases")),
          set(at("case_epoch", val("cases")), v("e")),
          set(at("case_k", val("cases")), v("k")),
          set(at("case_tx", val("cases")), v("tx")),
          set(at("case_ok", val("cases")), v("ok")),
          set(at("case_post", val("cases")), v("post")),
          set(at("case_pre", val("cases")), v("pre")),
          set(at("case_cur", val("cases")), v("pre")),
          set(at("case_by", val("cases")), caller),
          set(at("case_tell", val("cases")), v("tell")),
          set(at("case_open", val("cases")), yes),
          ret(val("cases")),
        ],
      },
      {
        name: "load",
        doc: "Apporte des cellules d'un casier de l'état de départ, triées. Avec `path` : le casier est complet, son empreinte est vérifiée. Dossier 0 (secours) : tout le casier d'un coup.",
        params: [{ name: "id", type: u64 }, { name: "bucket", type: u64 }, ...cellLists, { name: "values", type: list(u256) }, { name: "path", type: list(b32) }],
        body: [
          run("mine", v("id")),
          iff(b("==", v("id"), n64(0)), [req(b("==", len("path"), DEPTH), "BadProof")], [req(b("==", at("case_ran", v("id")), n64(0)), "AlreadyDone")]),
          set(val("t_case"), v("id")),
          letv("bid", b32, bucketId(cast(u256, v("bucket")))),
          req(not(at("bk_sealed", v("bid"))), "AlreadyDone"),
          letv("h", b32, at("bk_chain", v("bid"))),
          letv("ls", u256, at("bk_ls", v("bid"))),
          letv("lk", u256, at("bk_lk", v("bid"))),
          letv("cnt", u64, at("bk_count", v("bid"))),
          ...loop("c", len("spaces"), [
            letv("sp", u256, idx("spaces", v("c"))),
            letv("ky", u256, idx("keys", v("c"))),
            letv("vl", u256, idx("values", v("c"))),
            req(b("!=", v("vl"), n(0)), "BadCell"),
            req(b("||", b("==", v("cnt"), n64(0)), after([v("sp"), v("ky")], [v("ls"), v("lk")])), "NotSorted"),
            req(b("==", bucketOf(groupOf(v("sp")), v("ky")), cast(u256, v("bucket"))), "BadBucket"),
            letv("known", T.bool, no),
            ...kinds.map((kd) => iff(b("==", v("sp"), n(kd.space)), [set(kd.cell(v("ky")), fromWord(v("vl"), kd.type)), set(v("known"), yes)])),
            req(v("known"), "BadSpace"),
            set(at("listed", cellId(v("sp"), v("ky"))), yes),
            set(v("h"), hash(v("h"), v("sp"), v("ky"), v("vl"))),
            set(v("ls"), v("sp")),
            set(v("lk"), v("ky")),
            set(v("cnt"), b("+", v("cnt"), n64(1))),
          ]),
          set(at("bk_chain", v("bid")), v("h")),
          set(at("bk_ls", v("bid")), v("ls")),
          set(at("bk_lk", v("bid")), v("lk")),
          set(at("bk_count", v("bid")), v("cnt")),
          iff(b(">", len("path"), n64(0)), [run("seal_do", v("id"), v("bucket"), v("path"))]),
        ],
      },
      ...replays,
      {
        name: "run_withdraw",
        doc: "Rejoue un retrait dans un dossier.",
        params: [...head, ...(coins ? [{ name: "x_chain", type: b32 }] : []), { name: "x_amount", type: u256 }, { name: "x_to", type: b32 }, ...sigParams],
        body: [
          req(b("!=", v("x_case"), n64(0)), "NoCase"),
          txOf(hash(n(TAG.withdraw), coins ? v("x_chain") : CHAIN, v("x_amount"), v("x_to"))),
          iff(call("begin", v("x_case"), v("x_from"), v("x_nonce"), v("x_tx")), [
            req(b(">", v("x_amount"), n(0)), "BadAmount"),
            // le retrait débite la monnaie de la chaîne visée (celle de cette ancre, ou une autre : alors c'est l'autre ancre qui paiera)
            letv("purse", u256, coins ? coinKey(coinOfWord(v("x_chain")), val("t_caller")) : val("t_caller")),
            letv("have", u256, call("bal", v("purse"))),
            req(b(">=", v("have"), v("x_amount")), "InsufficientBalance"),
            run("bal_set", v("purse"), b("-", v("have"), v("x_amount"))),
            run("finish", v("x_case"), signedOk),
          ]),
        ],
      },
      {
        name: "run_deposit",
        doc: "Vérifie une étape de dépôt : elle doit créditer exactement le dépôt reçu par cette ancre, à son rang.",
        params: [{ name: "x_case", type: u64 }],
        body: [
          req(and(mineOk(v("x_case")), b("==", at("case_ran", v("x_case")), n64(0))), "NoCase"),
          letv("e", u64, at("case_epoch", v("x_case"))),
          letv("k", u64, at("case_k", v("x_case"))),
          req(and(b(">=", v("k"), depositsFrom(v("e"))), b("<", v("k"), b("+", depositsFrom(v("e")), depositsOf(v("e"))))), "NotADeposit"),
          letv("seq", u64, b("+", b("+", at("cp_seen", b("-", v("e"), n64(1))), b("-", v("k"), depositsFrom(v("e")))), n64(1))),
          iff(
            b("||", not(at("case_ok", v("x_case"))), b("!=", at("case_tx", v("x_case")), hash(at("dep_account", v("seq")), v("seq"), hash(n(TAG.deposit), CHAIN, at("dep_amount", v("seq")))))),
            [set(at("case_open", v("x_case")), no), run("guilty", caller, v("e"))],
            [set(val("t_case"), v("x_case")), letv("who", u256, ownKey(addrOf(at("dep_account", v("seq"))))), run("bal_set", v("who"), b("+", call("bal", v("who")), at("dep_amount", v("seq")))), ...(coins ? [run("seen_add", n(BigInt(coinOf(o.chain))), at("case_tx", v("x_case")))] : []), set(at("case_ran", v("x_case")), n64(1))],
          ),
        ],
      },
      ...(coins
        ? [
            {
              name: "run_foreign",
              doc: "Rejoue une étape de dépôt fait sur une AUTRE chaîne : elle crédite la monnaie de cette autre chaîne, que cette ancre ne paie jamais. Cette ancre ne peut pas vérifier que le dépôt existe : c'est le tribunal de l'autre chaîne qui le fait.",
              params: [{ name: "x_case", type: u64 }, { name: "x_account", type: b32 }, { name: "x_seq", type: u64 }, { name: "x_chain", type: b32 }, { name: "x_amount", type: u256 }],
              body: [
                req(and(mineOk(v("x_case")), b("==", at("case_ran", v("x_case")), n64(0))), "NoCase"),
                letv("e", u64, at("case_epoch", v("x_case"))),
                letv("k", u64, at("case_k", v("x_case"))),
                // une étape de dépôt du lot, hors des rangs de cette chaîne, et d'une autre chaîne que celle-ci
                req(and(b("<", v("k"), txsFrom(v("e"))), b("||", b("<", v("k"), depositsFrom(v("e"))), b(">=", v("k"), b("+", depositsFrom(v("e")), depositsOf(v("e"))))), b("!=", v("x_chain"), CHAIN)), "NotADeposit"),
                // un dépôt n'échoue jamais
                iff(not(at("case_ok", v("x_case"))), [set(at("case_open", v("x_case")), no), run("guilty", caller, v("e")), ret()]),
                req(b("==", at("case_tx", v("x_case")), hash(v("x_account"), v("x_seq"), hash(n(TAG.deposit), v("x_chain"), v("x_amount")))), "WrongTransaction"),
                // dossier de simple publication : le contenu du dépôt vient d'être rendu public
                iff(at("case_tell", v("x_case")), [run("undemand", v("x_case")), set(at("case_open", v("x_case")), no), ret()]),
                set(val("t_case"), v("x_case")),
                letv("who", u256, coinKey(coinOfWord(v("x_chain")), addrOf(v("x_account")))),
                run("bal_set", v("who"), b("+", call("bal", v("who")), v("x_amount"))),
                run("seen_add", coinOfWord(v("x_chain")), at("case_tx", v("x_case"))),
                set(at("case_ran", v("x_case")), n64(1)),
              ],
            } satisfies Entrypoint,
          ]
        : []),
      {
        name: "failed",
        doc: "Vérifie une étape annoncée en échec : seul le rang du compte doit avoir avancé.",
        params: [...head, { name: "x_body", type: b32 }],
        body: [req(b("!=", v("x_case"), n64(0)), "NoCase"), req(not(at("case_ok", v("x_case"))), "NotFailed"), txOf(v("x_body")), iff(call("begin", v("x_case"), v("x_from"), v("x_nonce"), v("x_tx")), [set(at("case_ran", v("x_case")), n64(2))])],
      },
      {
        name: "settle",
        doc: "Après le rejeu : solde un casier (ses cellules, triées ; avec `path`, la liste est complète) et met la racine à jour.",
        params: [{ name: "id", type: u64 }, { name: "bucket", type: u64 }, ...cellLists, { name: "path", type: list(b32) }],
        body: [
          req(and(mineOk(v("id")), b("!=", at("case_ran", v("id")), n64(0))), "NoCase"),
          set(val("t_case"), v("id")),
          letv("bid", b32, bucketId(cast(u256, v("bucket")))),
          req(and(at("bk_sealed", v("bid")), not(at("bk_settled", v("bid")))), "AlreadyDone"),
          letv("h", b32, at("st_chain", v("bid"))),
          letv("ls", u256, at("st_ls", v("bid"))),
          letv("lk", u256, at("st_lk", v("bid"))),
          letv("cnt", u64, at("st_n", v("bid"))),
          letv("m", u64, at("st_m", v("bid"))),
          ...loop("c", len("spaces"), [
            letv("sp", u256, idx("spaces", v("c"))),
            letv("ky", u256, idx("keys", v("c"))),
            req(b("||", b("==", v("m"), n64(0)), after([v("sp"), v("ky")], [v("ls"), v("lk")])), "NotSorted"),
            req(b("==", bucketOf(groupOf(v("sp")), v("ky")), cast(u256, v("bucket"))), "BadBucket"),
            letv("vl", u256, call("peek", v("sp"), v("ky"))),
            // une cellule connue compte ; une cellule inconnue d'un casier apporté ne peut être que nulle
            iff(at("listed", cellId(v("sp"), v("ky"))), [set(v("cnt"), b("+", v("cnt"), n64(1)))], [req(b("==", v("vl"), n(0)), "NotListed")]),
            iff(b("!=", v("vl"), n(0)), [set(v("h"), hash(v("h"), v("sp"), v("ky"), v("vl")))]),
            set(v("ls"), v("sp")),
            set(v("lk"), v("ky")),
            set(v("m"), b("+", v("m"), n64(1))),
          ]),
          set(at("st_chain", v("bid")), v("h")),
          set(at("st_ls", v("bid")), v("ls")),
          set(at("st_lk", v("bid")), v("lk")),
          set(at("st_n", v("bid")), v("cnt")),
          set(at("st_m", v("bid")), v("m")),
          iff(b(">", len("path"), n64(0)), [
            req(b("==", v("cnt"), at("bk_count", v("bid"))), "Incomplete"),
            req(b("==", len("path"), DEPTH), "BadProof"),
            req(b("==", call("merkle", at("bk_chain", v("bid")), v("bucket"), v("path")), at("case_cur", v("id"))), "BadProof"),
            set(at("case_cur", v("id")), call("merkle", v("h"), v("bucket"), v("path"))),
            set(at("bk_settled", v("bid")), yes),
            inc(at("case_settled", v("id"))),
          ]),
        ],
      },
      {
        name: "verdict",
        doc: "Tous les casiers soldés : compare la racine recalculée à celle que le comité a annoncée.",
        params: [{ name: "id", type: u64 }],
        body: [
          req(and(mineOk(v("id")), b("!=", at("case_ran", v("id")), n64(0))), "NoCase"),
          req(b("==", at("case_settled", v("id")), at("case_sealed", v("id"))), "NotSettled"),
          set(at("case_open", v("id")), no),
          letv("ran", u64, at("case_ran", v("id"))),
          letv("good", T.bool, and(b("==", b("==", v("ran"), n64(1)), at("case_ok", v("id"))), b("==", at("case_cur", v("id")), at("case_post", v("id"))))),
          iff(
            not(v("good")),
            [run("guilty", caller, at("case_epoch", v("id")))],
            [letv("a", b32, hash(at("case_epoch", v("id")), at("case_k", v("id")))), iff(and(at("acc_open", v("a")), b("==", v("ran"), n64(1))), [req(at("case_signed", v("id")), "BadSignature"), run("dismiss", v("a"), at("case_epoch", v("id")))])],
          ),
        ],
      },
      {
        name: "sweep",
        doc: "Ménage : efface d'un dossier clos les cellules d'un casier et sa tenue de compte. Ouvert à tous ; sans effet sur le jugement, déjà rendu.",
        params: [{ name: "id", type: u64 }, { name: "bucket", type: u64 }, ...cellLists],
        body: [
          req(and(b("!=", v("id"), n64(0)), b("<=", v("id"), val("cases"))), "NoCase"),
          req(not(at("case_open", v("id"))), "Pending"),
          set(val("t_case"), v("id")),
          ...loop("c", len("spaces"), [
            letv("sp", u256, idx("spaces", v("c"))),
            letv("ky", u256, idx("keys", v("c"))),
            req(b("==", bucketOf(groupOf(v("sp")), v("ky")), cast(u256, v("bucket"))), "BadBucket"),
            ...kinds.map((kd) => iff(b("==", v("sp"), n(kd.space)), [set(kd.cell(v("ky")), fromWord(n(0), kd.type))])),
            set(at("listed", cellId(v("sp"), v("ky"))), no),
          ]),
          letv("bid", b32, bucketId(cast(u256, v("bucket")))),
          set(at("bk_sealed", v("bid")), no),
          set(at("bk_settled", v("bid")), no),
          ...["bk_chain", "st_chain"].map((x) => set(at(x, v("bid")), b32lit(`0x${"00".repeat(32)}`))),
          ...["bk_ls", "bk_lk", "st_ls", "st_lk"].map((x) => set(at(x, v("bid")), n(0))),
          ...["bk_count", "st_n", "st_m"].map((x) => set(at(x, v("bid")), n64(0))),
        ],
      },
      {
        name: "prove_final",
        doc: "La racine finale annoncée n'est pas celle de la dernière étape.",
        params: [{ name: "e", type: u64 }, { name: "tx", type: b32 }, { name: "ok", type: T.bool }, { name: "post", type: b32 }, { name: "proof", type: list(b32) }],
        body: [req(and(pendingOk(v("e")), b(">", at("cp_steps", v("e")), n64(0))), "NothingPending"), letv("k", u64, b("-", at("cp_steps", v("e")), n64(1))), stepProven, iff(b("!=", v("post"), at("cp_final", v("e"))), [run("guilty", caller, v("e"))])],
      },
      {
        name: "accuse",
        doc: "Accuse une étape (transaction qui échoue, ou jamais signée par son compte), caution jointe. Quelqu'un doit la rejouer avec sa signature avant l'échéance.",
        params: stepParams,
        payable: true,
        body: [
          req(pendingOk(v("e")), "NothingPending"),
          req(b("<=", now, b("+", at("cp_at", v("e")), WINDOW)), "TooLate"),
          req(b("==", { k: "value" }, BOND), "BadBond"),
          req(and(b(">=", v("k"), txsFrom(v("e"))), b("<", v("k"), at("cp_steps", v("e")))), "BadStep"),
          stepProven,
          letv("a", b32, hash(v("e"), v("k"))),
          req(not(at("acc_open", v("a"))), "AlreadyDone"),
          set(at("acc_open", v("a")), yes),
          set(at("acc_tx", v("a")), v("tx")),
          set(at("acc_ok", v("a")), v("ok")),
          set(at("acc_by", v("a")), caller),
          set(at("acc_until", v("a")), b("+", now, ANSWER)),
          inc(at("blocks", v("e"))),
        ],
      },
      {
        name: "answer_failed",
        doc: "Répond à l'accusation d'une étape annoncée en échec : la transaction est bien signée par son compte.",
        params: [{ name: "e", type: u64 }, { name: "k", type: u64 }, { name: "x_from", type: b32 }, { name: "x_nonce", type: u64 }, { name: "x_body", type: b32 }, ...sigParams],
        body: [letv("a", b32, hash(v("e"), v("k"))), req(and(pendingOk(v("e")), at("acc_open", v("a")), not(at("acc_ok", v("a")))), "NoAccusation"), txOf(v("x_body")), req(b("==", v("x_tx"), at("acc_tx", v("a"))), "WrongTransaction"), req(signedOk, "BadSignature"), run("dismiss", v("a"), v("e"))],
      },
      {
        name: "convict",
        doc: "Accusation restée sans réponse après l'échéance : fraude. La caution revient à l'accusateur.",
        params: [{ name: "e", type: u64 }, { name: "k", type: u64 }],
        body: [letv("a", b32, hash(v("e"), v("k"))), req(and(pendingOk(v("e")), at("acc_open", v("a"))), "NoAccusation"), req(b(">", now, at("acc_until", v("a"))), "TooEarly"), set(at("acc_open", v("a")), no), run("guilty", at("acc_by", v("a")), v("e")), payOut(at("acc_by", v("a")), BOND)],
      },
      {
        name: "demand",
        doc: "Exige la publication d'une étape (sa feuille et le contenu de sa transaction), caution jointe. Sans publication avant l'échéance : fraude.",
        params: [{ name: "e", type: u64 }, { name: "k", type: u64 }],
        payable: true,
        body: [
          req(pendingOk(v("e")), "NothingPending"),
          req(b("<=", now, b("+", at("cp_at", v("e")), WINDOW)), "TooLate"),
          req(b("==", { k: "value" }, BOND), "BadBond"),
          req(and(b("<", v("k"), at("cp_steps", v("e"))), b("||", b("<", v("k"), depositsFrom(v("e"))), b(">=", v("k"), b("+", depositsFrom(v("e")), depositsOf(v("e")))))), "BadStep"),
          letv("d", b32, hash(v("e"), v("k"))),
          req(not(at("dem_open", v("d"))), "AlreadyDone"),
          set(at("dem_open", v("d")), yes),
          set(at("dem_by", v("d")), caller),
          set(at("dem_until", v("d")), b("+", now, ANSWER)),
          inc(at("blocks", v("e"))),
        ],
      },
      {
        name: "tell_opaque",
        doc: "Publie une étape dont la transaction est sans effet possible (programme ou arguments inconnus) : seul son condensé existe.",
        params: [...head, { name: "x_digest", type: b32 }],
        body: [req(and(mineOk(v("x_case")), at("case_tell", v("x_case"))), "NoCase"), req(b("==", at("case_tx", v("x_case")), hash(v("x_from"), v("x_nonce"), hash(n(TAG.opaque), v("x_digest")))), "WrongTransaction"), run("undemand", v("x_case")), set(at("case_open", v("x_case")), no)],
      },
      {
        name: "convict_silent",
        doc: "Demande de publication restée sans réponse après l'échéance : fraude. La caution revient au demandeur.",
        params: [{ name: "e", type: u64 }, { name: "k", type: u64 }],
        body: [letv("d", b32, hash(v("e"), v("k"))), req(and(pendingOk(v("e")), at("dem_open", v("d"))), "NoAccusation"), req(b(">", now, at("dem_until", v("d"))), "TooEarly"), set(at("dem_open", v("d")), no), run("guilty", at("dem_by", v("d")), v("e")), payOut(at("dem_by", v("d")), BOND)],
      },
      {
        name: "reclaim",
        doc: "Après une fraude établie par ailleurs : l'auteur d'une accusation ou d'une demande encore ouverte reprend sa caution.",
        params: [{ name: "e", type: u64 }, { name: "k", type: u64 }],
        body: [
          letv("a", b32, hash(v("e"), v("k"))),
          req(val("fraud"), "NoAccusation"),
          letv("due", u256, n(0)),
          iff(and(at("acc_open", v("a")), b("==", at("acc_by", v("a")), caller)), [set(at("acc_open", v("a")), no), set(v("due"), b("+", v("due"), BOND))]),
          iff(and(at("dem_open", v("a")), b("==", at("dem_by", v("a")), caller)), [set(at("dem_open", v("a")), no), set(v("due"), b("+", v("due"), BOND))]),
          req(b(">", v("due"), n(0)), "NoAccusation"),
          payOut(caller, v("due")),
        ],
      },
    ],
    notes: [
      "Ancre du pivot hors chaîne avec contestation : un point de contrôle n'est définitif qu'après une fenêtre pendant laquelle la chaîne peut rejouer n'importe laquelle de ses étapes.",
      "Engendré par courtAnchor (src/court.ts) à partir des programmes exécutés hors chaîne.",
    ],
    warnings: [],
  };
}
