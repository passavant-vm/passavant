// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Conversion « AST Rust → pivot », commune aux lecteurs Solana (Anchor) et Casper (Odra).
// Les notions propres à une chaîne (ctx.accounts, self.env(), Clock…) passent par des
// crochets (`Hooks`) fournis par le lecteur. Tout ce qui n'est pas reconnu devient
// `opaque` : jamais de traduction devinée.
import type { BinOp, ErrorDef, EventDef, Expr, Stmt, Type, TypeDef } from "./ir.ts";
import { show, type RExpr, type RStmt } from "./rust-ast.ts";

export interface Hooks {
  /** Expression propre à la chaîne (ctx.accounts.x, self.env().caller()…). `undefined` = cas commun. */
  expr?(e: RExpr, L: Lowerer): Expr | undefined;
  /** Instruction propre à la chaîne. `null` = instruction ignorée (sans équivalent), `undefined` = cas commun. */
  stmt?(s: RStmt, L: Lowerer): Stmt[] | null | undefined;
  /** Chemin d'erreur Rust (`VaultError::ZeroAmount`, `Error::X`) → nom d'erreur pivot. */
  error(segs: string[]): string | undefined;
  /** Type Rust → type pivot. */
  type(rust: string): Type;
}

export interface LowerEnv {
  events: EventDef[];
  types: TypeDef[];
  errors: ErrorDef[];
  consts: Set<string>;
  params: Map<string, Type>;
}

export class Unsupported extends Error {}

const BIN: Record<string, BinOp> = { "+": "+", "-": "-", "*": "*", "/": "/", "%": "%", "==": "==", "!=": "!=", "<": "<", "<=": "<=", ">": ">", ">=": ">=", "&&": "&&", "||": "||", "&": "&", "|": "|", "^": "^", "<<": "<<", ">>": ">>" };

const TRANSPARENT = new Set(["clone", "to_owned", "into", "as_ref", "borrow", "borrow_mut", "deref", "deref_mut", "as_mut", "to_account_info", "to_vec", "copied", "cloned"]);

export class Lowerer {
  readonly env: LowerEnv;
  readonly hooks: Hooks;
  /** variables locales (nom → type si connu) */
  locals = new Map<string, Type | undefined>();
  /** alias : `let vault = &mut ctx.accounts.vault;` → l'expression désignée */
  aliases = new Map<string, Expr>();
  /** variables à ignorer (seeds de signature, bumps…) : toute utilisation rend l'instruction opaque */
  dropped = new Set<string>();
  /** vérifications à insérer avant l'instruction en cours */
  pre: Stmt[] = [];
  /** compteurs pour le rapport */
  translated = 0;
  opaque = 0;
  constructor(env: LowerEnv, hooks: Hooks) {
    this.env = env;
    this.hooks = hooks;
  }

  // ───────────────────────────── instructions

  stmts(body: RStmt[]): Stmt[] {
    const out: Stmt[] = [];
    for (let i = 0; i < body.length; i++) {
      const s = body[i];
      const last = i === body.length - 1;
      this.pre = [];
      try {
        const r = this.stmt(s, last);
        if (r === null) continue;
        out.push(...this.pre, ...r);
        if (r.length || this.pre.length) this.translated++;
      } catch (e) {
        if (!(e instanceof Unsupported)) throw e;
        if (s.k === "let") for (const n of s.names) this.dropped.add(n);
        this.opaque++;
        out.push({ k: "opaque", lang: "rust", text: s.text, reason: e.message || undefined });
      }
    }
    return out;
  }

  private stmt(s: RStmt, last: boolean): Stmt[] | null {
    const hooked = this.hooks.stmt?.(s, this);
    if (hooked !== undefined) return hooked;
    switch (s.k) {
      case "raw":
        throw new Unsupported(s.reason);
      case "let":
        return this.let(s);
      case "assign":
        return this.assign(s.target, s.op, s.value);
      case "return":
        if (!s.e || isOkUnit(s.e)) return [{ k: "return" }];
        if (isErr(s.e)) return [{ k: "revert", error: this.errorOf(s.e) }];
        if (s.e.k === "call" && pathIs(s.e.fn, "Ok") && s.e.args.length === 1) return [{ k: "return", value: this.expr(s.e.args[0]) }];
        return [{ k: "return", value: this.expr(s.e) }];
      case "expr":
        return this.exprStmt(s.e, last && !s.semi);
    }
  }

  private let(s: Extract<RStmt, { k: "let" }>): Stmt[] | null {
    if (!s.init) throw new Unsupported("`let` sans valeur initiale");
    if (s.names.length !== 1) throw new Unsupported("déstructuration de tuple");
    const name = s.names[0];
    if (this.locals.has(name) || this.aliases.has(name) || this.env.params.has(name)) throw new Unsupported(`redéclaration (shadowing) de \`${name}\``);
    let init = s.init;
    const isRef = init.k === "un" && (init.op === "&" || init.op === "&mut");
    while (init.k === "un" && (init.op === "&" || init.op === "&mut")) init = init.e;
    const e = this.expr(init);
    // une référence vers un emplacement de stockage devient un alias (pas de copie)
    if (isPlace(e) && (isRef || e.k === "record")) {
      this.aliases.set(name, e);
      return null;
    }
    const type = s.ty ? this.hooks.type(s.ty) : undefined;
    this.locals.set(name, type);
    return [{ k: "let", name, type, init: e }];
  }

  private assign(target: RExpr, op: string | undefined, value: RExpr): Stmt[] {
    while (target.k === "un" && target.op === "*") target = target.e;
    const t = this.expr(target);
    if (!isPlace(t) && t.k !== "var") throw new Unsupported("cible d'affectation non reconnue");
    // x = x.checked_add(y).ok_or(E)?  →  x += y (avec erreur)
    const chk = this.checked(value);
    if (!op && chk && sameRust(chk.lhs, target) && (chk.op === "+" || chk.op === "-" || chk.op === "*" || chk.op === "/")) {
      const rhs = this.expr(chk.rhs);
      if (chk.op === "-" && chk.error) this.pre.push({ k: "require", cond: { k: "bin", op: "<=", l: rhs, r: t }, error: chk.error });
      if (chk.op === "/" && chk.error) this.pre.push({ k: "require", cond: { k: "bin", op: "!=", l: rhs, r: { k: "lit", type: { k: "uint", bits: 256 }, value: "0" } }, error: chk.error });
      return [{ k: "assign", target: t, op: chk.op, value: rhs, checked: chk.error ? { error: chk.error } : undefined }];
    }
    const v = this.expr(value);
    return [{ k: "assign", target: t, op: op as "+" | "-" | "*" | "/" | undefined, value: v }];
  }

  private exprStmt(e: RExpr, tail: boolean): Stmt[] | null {
    if (isOkUnit(e)) return tail ? null : [{ k: "return" }];
    if (e.k === "try") e = e.e;
    if (e.k === "macro") {
      const m = e.name.split("::").pop()!;
      if (m === "msg" || m === "println" || m === "debug" || m === "trace" || m === "info") return null; // logs
      if (m === "require" || m === "require_eq" || m === "require_neq" || m === "require_gt" || m === "require_gte" || m === "require_keys_eq" || m === "require_keys_neq" || m === "assert" || m === "assert_eq" || m === "assert_ne") return [this.requireMacro(m, e)];
      if (m === "emit" || m === "emit_cpi") return [this.emit(e.args[0])];
      if (m === "err" || m === "error") return [{ k: "revert", error: this.errorOfPath(e.args[0]) }];
      throw new Unsupported(`macro \`${e.name}!\``);
    }
    if (isErr(e)) return [{ k: "revert", error: this.errorOf(e) }];
    if (e.k === "if") return [this.ifStmt(e)];
    if (e.k === "block") return this.stmts(e.body);
    if (tail && !isUnit(e)) return [{ k: "return", value: this.expr(e) }];
    throw new Unsupported(`appel \`${show(e).slice(0, 80)}\``);
  }

  ifStmt(e: Extract<RExpr, { k: "if" }>): Stmt {
    const cond = this.expr(e.cond);
    const saveL = new Map(this.locals);
    const then = this.stmts(e.then);
    this.locals = new Map(saveL);
    const els = e.else ? this.stmts(e.else) : undefined;
    this.locals = saveL;
    return { k: "if", cond, then, else: els };
  }

  requireMacro(m: string, e: Extract<RExpr, { k: "macro" }>): Stmt {
    const a = e.args;
    const two = (op: BinOp): Stmt => {
      if (a.length < 2) throw new Unsupported(`${m}! incomplet`);
      return { k: "require", cond: { k: "bin", op, l: this.expr(a[0]), r: this.expr(a[1]) }, error: a[2] ? this.errorOfPath(a[2]) : this.builtin("RequireViolated") };
    };
    switch (m) {
      case "require":
      case "assert":
        if (!a.length) throw new Unsupported("require! vide");
        return { k: "require", cond: this.expr(a[0]), error: a[1] ? this.errorOfPath(a[1]) : this.builtin("RequireViolated") };
      case "require_eq":
      case "require_keys_eq":
      case "assert_eq":
        return two("==");
      case "require_neq":
      case "require_keys_neq":
      case "assert_ne":
        return two("!=");
      case "require_gt":
        return two(">");
      default:
        return two(">=");
    }
  }

  emit(arg: RExpr | undefined): Stmt {
    if (!arg || arg.k !== "struct") throw new Unsupported("emit! sans littéral d'event");
    const name = arg.path[arg.path.length - 1];
    const ev = this.env.events.find((x) => x.name === name);
    if (!ev) throw new Unsupported(`event inconnu \`${name}\``);
    const by = new Map(arg.fields.map((f) => [f.name, f.value]));
    const args = ev.fields.map((f) => {
      const v = by.get(f.name);
      if (!v) throw new Unsupported(`champ \`${f.name}\` absent de l'event ${name}`);
      return this.expr(v);
    });
    return { k: "emit", event: name, args };
  }

  /** Nom d'erreur « intégré » (créé à la demande dans le module par le lecteur). */
  builtin(name: string): string {
    if (!this.env.errors.some((e) => e.name === name)) this.env.errors.push({ name, message: `erreur ajoutée par le portage (${name})` });
    return name;
  }

  errorOfPath(e: RExpr): string {
    let x = e;
    while (x.k === "method" && (x.name === "into" || x.name === "clone")) x = x.recv;
    if (x.k === "call" && x.args.length === 0) x = x.fn;
    if (x.k === "path") {
      const n = this.hooks.error(x.segs);
      if (n) return n;
    }
    throw new Unsupported(`erreur non reconnue \`${show(e)}\``);
  }

  errorOf(e: RExpr): string {
    // Err(E.into()), err!(E), Err(error!(E))
    if (e.k === "macro") return this.errorOfPath(e.args[0]);
    if (e.k === "call" && e.args[0]) {
      const a = e.args[0];
      if (a.k === "macro") return this.errorOfPath(a.args[0]);
      return this.errorOfPath(a);
    }
    throw new Unsupported(`erreur non reconnue \`${show(e)}\``);
  }

  // ───────────────────────────── expressions

  expr(e: RExpr): Expr {
    const hooked = this.hooks.expr?.(e, this);
    if (hooked) return hooked;
    switch (e.k) {
      case "num": {
        if (/[.e]/.test(e.text) && !e.text.startsWith("0x")) throw new Unsupported("nombre à virgule flottante");
        const v = e.text.startsWith("0x") || e.text.startsWith("0b") ? BigInt(e.text).toString() : e.text;
        return { k: "lit", type: e.suffix ? this.hooks.type(e.suffix) : { k: "uint", bits: 256 }, value: v };
      }
      case "str":
        if (e.bytes) throw new Unsupported("chaîne d'octets");
        return { k: "lit", type: { k: "string" }, value: e.text };
      case "bool":
        return { k: "lit", type: { k: "bool" }, value: String(e.value) };
      case "path": {
        if (e.segs.length === 1) {
          const n = e.segs[0];
          if (this.dropped.has(n)) throw new Unsupported(`\`${n}\` dépend d'une instruction non traduite`);
          const al = this.aliases.get(n);
          if (al) return al;
          if (this.locals.has(n) || this.env.params.has(n)) return { k: "var", name: n };
          if (this.env.consts.has(n)) return { k: "const", name: n };
        }
        const last = e.segs[e.segs.length - 1];
        if (e.segs.length >= 2 && this.env.consts.has(last)) return { k: "const", name: last };
        if (e.segs.length === 2 && /^[iu](8|16|32|64|128)$/.test(e.segs[0]) && (last === "MAX" || last === "MIN")) {
          const t = this.hooks.type(e.segs[0]);
          if (t.k === "uint") return last === "MAX" ? { k: "lit", type: t, value: (2n ** BigInt(t.bits) - 1n).toString() } : { k: "lit", type: t, value: "0" };
          if (t.k === "int") return { k: "lit", type: t, value: last === "MAX" ? (2n ** BigInt(t.bits - 1) - 1n).toString() : (-(2n ** BigInt(t.bits - 1))).toString() };
        }
        if (e.segs.length === 2) {
          const en = this.env.types.find((t) => t.kind === "enum" && t.name === e.segs[0]);
          if (en && en.variants?.includes(last)) return { k: "lit", type: { k: "named", name: en.name }, value: last };
        }
        throw new Unsupported(`\`${e.segs.join("::")}\` inconnu`);
      }
      case "bin": {
        const op = BIN[e.op];
        if (!op) throw new Unsupported(`opérateur ${e.op}`);
        return { k: "bin", op, l: this.expr(e.l), r: this.expr(e.r) };
      }
      case "un":
        if (e.op === "&" || e.op === "&mut" || e.op === "*") return this.expr(e.e);
        return { k: "un", op: e.op, e: this.expr(e.e) };
      case "cast":
        return { k: "cast", to: this.hooks.type(e.ty), e: this.expr(e.e) };
      case "try":
        return this.expr(e.e);
      case "field":
        return { k: "field", of: this.expr(e.base), name: e.name };
      case "index":
        return { k: "index", of: this.expr(e.base), index: this.expr(e.index) };
      case "struct": {
        const name = e.path[e.path.length - 1];
        if (!this.env.types.some((t) => t.name === name)) throw new Unsupported(`struct inconnu \`${name}\``);
        if (e.rest) throw new Unsupported("`..rest` dans un littéral de struct");
        return { k: "struct", name, fields: e.fields.map((f) => ({ name: f.name, value: this.expr(f.value) })) };
      }
      case "if": {
        const one = (b?: RStmt[]) => (b && b.length === 1 && b[0].k === "expr" && !b[0].semi ? b[0].e : undefined);
        const t = one(e.then);
        const f = one(e.else);
        if (!t || !f) throw new Unsupported("`if` utilisé comme expression avec plusieurs instructions");
        return { k: "cond", c: this.expr(e.cond), t: this.expr(t), f: this.expr(f) };
      }
      case "block": {
        if (e.body.length === 1 && e.body[0].k === "expr" && !e.body[0].semi) return this.expr(e.body[0].e);
        throw new Unsupported("bloc utilisé comme expression");
      }
      case "method":
        return this.method(e);
      case "call":
        if (pathIs(e.fn, "Ok") && e.args.length === 1) return this.expr(e.args[0]);
        if (pathIs(e.fn, "Some") && e.args.length === 1) return this.expr(e.args[0]);
        throw new Unsupported(`appel \`${show(e.fn)}\``);
      default:
        throw new Unsupported(`expression \`${show(e).slice(0, 60)}\``);
    }
  }

  private method(e: Extract<RExpr, { k: "method" }>): Expr {
    const chk = this.checked(e);
    if (chk) {
      const l = this.expr(chk.lhs);
      const r = this.expr(chk.rhs);
      if (chk.error && chk.op === "-") this.pre.push({ k: "require", cond: { k: "bin", op: "<=", l: r, r: l }, error: chk.error });
      if (chk.error && chk.op === "/") this.pre.push({ k: "require", cond: { k: "bin", op: "!=", l: r, r: { k: "lit", type: { k: "uint", bits: 256 }, value: "0" } }, error: chk.error });
      return { k: "bin", op: chk.op, l, r };
    }
    const n = e.name;
    if (TRANSPARENT.has(n) && e.args.length === 0) return this.expr(e.recv);
    if ((n === "unwrap" || n === "expect") && e.recv.k === "method") return this.expr(e.recv);
    if ((n === "min" || n === "max") && e.args.length === 1) return { k: "call", fn: n, args: [this.expr(e.recv), this.expr(e.args[0])] };
    if (n === "pow" && e.args.length === 1) return { k: "bin", op: "**", l: this.expr(e.recv), r: this.expr(e.args[0]) };
    if (n === "len" && e.args.length === 0) return { k: "call", fn: "len", args: [this.expr(e.recv)] };
    if (n === "saturating_sub" && e.args.length === 1) {
      const a = this.expr(e.recv);
      const b = this.expr(e.args[0]);
      return { k: "cond", c: { k: "bin", op: ">", l: a, r: b }, t: { k: "bin", op: "-", l: a, r: b }, f: { k: "lit", type: { k: "uint", bits: 256 }, value: "0" } };
    }
    if (n === "saturating_add" && e.args.length === 1) throw new Unsupported("saturating_add (plafonnement au max du type)");
    if (n === "abs" && e.args.length === 0) {
      const a = this.expr(e.recv);
      return { k: "cond", c: { k: "bin", op: "<", l: a, r: { k: "lit", type: { k: "int", bits: 256 }, value: "0" } }, t: { k: "un", op: "-", e: a }, f: a };
    }
    throw new Unsupported(`méthode \`.${n}()\``);
  }

  /** Reconnaît `a.checked_op(b)` suivi de `.ok_or(E)?`, `.unwrap()`, `?`, `.ok_or_else(|| E)?`. */
  checked(e: RExpr): { lhs: RExpr; rhs: RExpr; op: "+" | "-" | "*" | "/"; error?: string } | undefined {
    let x = e;
    let error: string | undefined;
    if (x.k === "try") x = x.e;
    if (x.k === "method" && (x.name === "ok_or" || x.name === "ok_or_else") && x.args.length === 1) {
      let a = x.args[0];
      if (a.k === "raw") a = { k: "raw", text: a.text.replace(/^\|\|\s*/, "") };
      try {
        error = this.errorOfPath(a);
      } catch {
        error = undefined;
      }
      x = x.recv;
    } else if (x.k === "method" && (x.name === "unwrap" || x.name === "expect")) x = x.recv;
    if (x.k !== "method" || x.args.length !== 1) return undefined;
    const ops: Record<string, "+" | "-" | "*" | "/"> = { checked_add: "+", checked_sub: "-", checked_mul: "*", checked_div: "/" };
    const op = ops[x.name];
    if (!op) return undefined;
    return { lhs: x.recv, rhs: x.args[0], op, error };
  }
}

// ───────────────────────────── utilitaires

export function pathIs(e: RExpr, ...names: string[]): boolean {
  return e.k === "path" && names.includes(e.segs.join("::"));
}

function isUnit(e: RExpr): boolean {
  return e.k === "tuple" && e.items.length === 0;
}

export function isOkUnit(e: RExpr): boolean {
  return e.k === "call" && pathIs(e.fn, "Ok") && e.args.length === 1 && isUnit(e.args[0]);
}

function isErr(e: RExpr): boolean {
  return (e.k === "call" && pathIs(e.fn, "Err")) || (e.k === "macro" && /(^|::)err$/.test(e.name));
}

export function isPlace(e: Expr): boolean {
  return e.k === "record" || e.k === "mapGet" || e.k === "stateVal" || (e.k === "field" && isPlace(e.of)) || (e.k === "index" && isPlace(e.of));
}

function sameRust(a: RExpr, b: RExpr): boolean {
  const strip = (x: RExpr): RExpr => (x.k === "un" && (x.op === "*" || x.op === "&" || x.op === "&mut") ? strip(x.e) : x);
  return show(strip(a)) === show(strip(b));
}
