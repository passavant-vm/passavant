// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Analyseur d'un sous-ensemble de Rust (corps de fonctions de smart contracts) vers un
// petit AST. Commun aux lecteurs Solana (Anchor) et Casper (Odra / casper-contract).
// Ce qui ne se parse pas devient `raw` : le lecteur en fait un élément `opaque`.

export type RExpr =
  | { k: "num"; text: string; suffix?: string } // 10u64 → text "10", suffix "u64"
  | { k: "str"; text: string; bytes?: boolean }
  | { k: "bool"; value: boolean }
  | { k: "path"; segs: string[] } // a, a::b::C
  | { k: "field"; base: RExpr; name: string }
  | { k: "method"; recv: RExpr; name: string; args: RExpr[] }
  | { k: "call"; fn: RExpr; args: RExpr[] }
  | { k: "macro"; name: string; args: RExpr[]; raw: string }
  | { k: "bin"; op: string; l: RExpr; r: RExpr }
  | { k: "un"; op: "!" | "-" | "&" | "&mut" | "*"; e: RExpr }
  | { k: "cast"; e: RExpr; ty: string }
  | { k: "try"; e: RExpr } // e?
  | { k: "index"; base: RExpr; index: RExpr }
  | { k: "struct"; path: string[]; fields: { name: string; value: RExpr }[]; rest?: RExpr }
  | { k: "tuple"; items: RExpr[] }
  | { k: "array"; items: RExpr[]; repeat?: RExpr }
  | { k: "if"; cond: RExpr; then: RStmt[]; else?: RStmt[] }
  | { k: "block"; body: RStmt[] }
  | { k: "raw"; text: string };

export type RStmt =
  | { k: "let"; names: string[]; mut: boolean; ty?: string; init?: RExpr; text: string }
  | { k: "assign"; target: RExpr; op?: string; value: RExpr; text: string }
  | { k: "expr"; e: RExpr; semi: boolean; text: string }
  | { k: "return"; e?: RExpr; text: string }
  | { k: "raw"; text: string; reason: string };

// ───────────────────────────── lexer

type Tok = { t: "id" | "num" | "str" | "bstr" | "p" | "life"; v: string; pos: number };

const PUNCT = ["..=", "<<=", ">>=", "::", "->", "=>", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "<<", ">>", ".."];

export function lex(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (c === "/" && src[i + 1] === "/") {
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      const e = src.indexOf("*/", i + 2);
      i = e < 0 ? src.length : e + 2;
      continue;
    }
    const start = i;
    if ((c === "b" && src[i + 1] === '"') || c === '"') {
      const bytes = c === "b";
      i += bytes ? 2 : 1;
      let s = "";
      while (i < src.length && src[i] !== '"') {
        if (src[i] === "\\") {
          s += src[i] + src[i + 1];
          i += 2;
        } else s += src[i++];
      }
      i++;
      out.push({ t: bytes ? "bstr" : "str", v: s, pos: start });
      continue;
    }
    if (c === "'") {
      // lifetime 'a ou caractère 'x'
      const m = src.slice(i).match(/^'(\\.|[^'\\])'/);
      if (m) {
        out.push({ t: "str", v: m[1], pos: start });
        i += m[0].length;
        continue;
      }
      const l = src.slice(i).match(/^'[A-Za-z_][A-Za-z0-9_]*/);
      if (l) {
        out.push({ t: "life", v: l[0], pos: start });
        i += l[0].length;
        continue;
      }
    }
    if (/[0-9]/.test(c)) {
      const m = src.slice(i).match(/^(0x[0-9a-fA-F_]+|0b[01_]+|[0-9][0-9_]*(?:\.[0-9][0-9_]*)?(?:e[0-9]+)?)([iu](?:8|16|32|64|128|256|size)|f32|f64)?/)!;
      out.push({ t: "num", v: m[0], pos: start });
      i += m[0].length;
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      const m = src.slice(i).match(/^[A-Za-z_][A-Za-z0-9_]*/)!;
      out.push({ t: "id", v: m[0], pos: start });
      i += m[0].length;
      continue;
    }
    const p = PUNCT.find((x) => src.startsWith(x, i));
    if (p) {
      out.push({ t: "p", v: p, pos: start });
      i += p.length;
      continue;
    }
    out.push({ t: "p", v: c, pos: start });
    i++;
  }
  return out;
}

class ParseError extends Error {}

// ───────────────────────────── parser

const PREC: Record<string, number> = {
  "||": 1,
  "&&": 2,
  "==": 3,
  "!=": 3,
  "<": 3,
  ">": 3,
  "<=": 3,
  ">=": 3,
  "|": 4,
  "^": 5,
  "&": 6,
  "<<": 7,
  ">>": 7,
  "+": 8,
  "-": 8,
  "*": 9,
  "/": 9,
  "%": 9,
};

class P {
  i = 0;
  readonly toks: Tok[];
  readonly src: string;
  constructor(toks: Tok[], src: string) {
    this.toks = toks;
    this.src = src;
  }
  peek(o = 0): Tok | undefined {
    return this.toks[this.i + o];
  }
  is(v: string, o = 0): boolean {
    const t = this.peek(o);
    return !!t && (t.t === "p" || t.t === "id") && t.v === v;
  }
  eat(v: string): boolean {
    if (this.is(v)) {
      this.i++;
      return true;
    }
    return false;
  }
  expect(v: string): void {
    if (!this.eat(v)) throw new ParseError(`attendu « ${v} »${this.peek() ? ` avant « ${this.peek()!.v} »` : ""}`);
  }
  ident(): string {
    const t = this.peek();
    if (t?.t !== "id") throw new ParseError(`identifiant attendu${t ? ` au lieu de « ${t.v} »` : ""}`);
    this.i++;
    return t.v;
  }
  done(): boolean {
    return this.i >= this.toks.length;
  }

  /** Texte source d'un intervalle de jetons. */
  text(from: number, to: number): string {
    if (from >= to) return "";
    const a = this.toks[from].pos;
    const last = this.toks[to - 1];
    const end = to < this.toks.length ? this.toks[to].pos : this.src.length;
    return this.src.slice(a, Math.max(end, last.pos + last.v.length)).trim();
  }

  /** Saute jusqu'au délimiteur fermant correspondant (jeton ouvrant déjà consommé). */
  skipBalanced(open: string, close: string): void {
    let d = 1;
    while (!this.done() && d > 0) {
      const t = this.peek()!;
      if (t.t === "p" && t.v === open) d++;
      else if (t.t === "p" && t.v === close) d--;
      this.i++;
    }
  }

  // ── types (consommés comme texte)
  typeText(): string {
    const from = this.i;
    let depth = 0;
    while (!this.done()) {
      const t = this.peek()!;
      if (t.t === "p" && (t.v === "<" || t.v === "(" || t.v === "[")) depth++;
      else if (t.t === "p" && (t.v === ">" || t.v === ")" || t.v === "]")) {
        if (depth === 0) break;
        depth--;
      } else if (t.t === "p" && t.v === ">>") {
        if (depth < 2) break;
        depth -= 2;
      } else if (depth === 0 && t.t === "p" && (t.v === "=" || t.v === ";" || t.v === "," || t.v === "{" || t.v === "==" || t.v === "<" || t.v === "+" || t.v === "-" || t.v === "*" || t.v === "/" || t.v === "&&" || t.v === "||" || t.v === "." || t.v === "?")) break;
      this.i++;
    }
    return this.text(from, this.i);
  }

  // ── blocs et instructions
  block(): RStmt[] {
    this.expect("{");
    const out: RStmt[] = [];
    while (!this.is("}")) {
      if (this.done()) throw new ParseError("bloc non fermé");
      out.push(this.stmt());
    }
    this.expect("}");
    return out;
  }

  stmt(): RStmt {
    const from = this.i;
    try {
      if (this.eat(";")) return { k: "raw", text: "", reason: "vide" };
      if (this.eat("let")) {
        const mut = this.eat("mut");
        const names: string[] = [];
        if (this.eat("(")) {
          while (!this.eat(")")) {
            this.eat("mut");
            names.push(this.ident());
            this.eat(",");
          }
        } else names.push(this.ident());
        let ty: string | undefined;
        if (this.eat(":")) ty = this.typeText();
        let init: RExpr | undefined;
        if (this.eat("=")) init = this.expr();
        this.expect(";");
        return { k: "let", names, mut, ty, init, text: this.text(from, this.i) };
      }
      if (this.eat("return")) {
        const e = this.is(";") ? undefined : this.expr();
        this.eat(";");
        return { k: "return", e, text: this.text(from, this.i) };
      }
      if (this.is("for") || this.is("while") || this.is("loop") || this.is("match") || this.is("unsafe")) {
        const kw = this.peek()!.v;
        // non pris en charge : on saute jusqu'à la fin du bloc
        while (!this.done() && !this.is("{")) this.i++;
        this.expect("{");
        this.skipBalanced("{", "}");
        this.eat(";");
        return { k: "raw", text: this.text(from, this.i), reason: `\`${kw}\` non pris en charge` };
      }
      const e = this.expr();
      const op = ["=", "+=", "-=", "*=", "/=", "%="].find((o) => this.is(o));
      if (op) {
        this.i++;
        const value = this.expr();
        this.expect(";");
        return { k: "assign", target: e, op: op === "=" ? undefined : op[0], value, text: this.text(from, this.i) };
      }
      const semi = this.eat(";");
      if (!semi && !this.is("}") && !this.done() && e.k !== "if" && e.k !== "block") throw new ParseError(`« ; » attendu avant « ${this.peek()?.v} »`);
      return { k: "expr", e, semi, text: this.text(from, this.i) };
    } catch (err) {
      if (!(err instanceof ParseError)) throw err;
      // resynchronisation : jusqu'au prochain `;` de niveau 0 (ou fin de bloc)
      this.i = from;
      let depth = 0;
      while (!this.done()) {
        const t = this.peek()!;
        if (t.t === "p" && (t.v === "(" || t.v === "[" || t.v === "{")) depth++;
        if (t.t === "p" && (t.v === ")" || t.v === "]" || t.v === "}")) {
          if (depth === 0) break;
          depth--;
          if (depth === 0 && t.v === "}" && !this.is("else", 1) && !this.is(".", 1) && !this.is("?", 1) && !this.is(")", 1)) {
            // fin d'un bloc d'instruction (if/match…) suivi d'une autre instruction
            const save = this.i;
            this.i++;
            if (this.is(";")) this.i++;
            if (this.text(from, this.i).match(/^(if|match|for|while|loop)\b/)) return { k: "raw", text: this.text(from, this.i), reason: err.message };
            this.i = save;
          }
        }
        this.i++;
        if (depth === 0 && t.t === "p" && t.v === ";") break;
      }
      return { k: "raw", text: this.text(from, this.i), reason: err.message };
    }
  }

  // ── expressions
  expr(minPrec = 0): RExpr {
    let l = this.unary();
    for (;;) {
      const t = this.peek();
      if (!t || t.t !== "p") break;
      if (t.v === "as" as string) break;
      const prec = PREC[t.v];
      if (prec === undefined || prec <= minPrec - 1 || prec < minPrec) break;
      this.i++;
      const r = this.expr(prec + 1);
      l = { k: "bin", op: t.v, l, r };
    }
    return l;
  }

  unary(): RExpr {
    if (this.eat("!")) return { k: "un", op: "!", e: this.unary() };
    if (this.eat("-")) return { k: "un", op: "-", e: this.unary() };
    if (this.eat("*")) return { k: "un", op: "*", e: this.unary() };
    if (this.eat("&")) {
      const mut = this.eat("mut");
      return { k: "un", op: mut ? "&mut" : "&", e: this.unary() };
    }
    if (this.is("&&")) {
      this.i++;
      return { k: "un", op: "&", e: { k: "un", op: "&", e: this.unary() } };
    }
    let e = this.postfix(this.primary());
    while (this.eat("as")) e = { k: "cast", e, ty: this.typeText() };
    return e;
  }

  postfix(e: RExpr): RExpr {
    for (;;) {
      if (this.eat("?")) e = { k: "try", e };
      else if (this.is(".") && !this.is("..")) {
        this.i++;
        const t = this.peek();
        if (t?.t === "num") {
          this.i++;
          e = { k: "field", base: e, name: t.v };
          continue;
        }
        const name = this.ident();
        if (this.eat("::")) {
          // turbofish x.parse::<T>()
          this.expect("<");
          this.skipBalanced("<", ">");
        }
        if (this.eat("(")) e = { k: "method", recv: e, name, args: this.args(")") };
        else e = { k: "field", base: e, name };
      } else if (this.eat("[")) {
        if (this.is("..") || this.is("..=")) {
          // tranche complète / partielle : x[..], x[..n]
          const from = this.i;
          this.skipBalanced("[", "]");
          e = { k: "index", base: e, index: { k: "raw", text: this.text(from, this.i - 1) || ".." } };
          continue;
        }
        const index = this.expr();
        if (this.is("..") || this.is("..=")) {
          const from = this.i;
          this.skipBalanced("[", "]");
          e = { k: "index", base: e, index: { k: "raw", text: this.text(from, this.i - 1) } };
          continue;
        }
        this.expect("]");
        e = { k: "index", base: e, index };
      } else if (this.is("(") && (e.k === "path" || e.k === "field")) {
        this.i++;
        e = { k: "call", fn: e, args: this.args(")") };
      } else break;
    }
    return e;
  }

  args(close: string): RExpr[] {
    const out: RExpr[] = [];
    while (!this.eat(close)) {
      out.push(this.expr());
      if (!this.eat(",") && !this.is(close)) throw new ParseError(`« , » ou « ${close} » attendu`);
    }
    return out;
  }

  primary(): RExpr {
    const t = this.peek();
    if (!t) throw new ParseError("expression attendue");
    if (t.t === "num") {
      this.i++;
      const m = t.v.match(/^(.*?)([iu](?:8|16|32|64|128|256|size)|f32|f64)?$/)!;
      return { k: "num", text: m[1].replace(/_/g, ""), suffix: m[2] };
    }
    if (t.t === "str" || t.t === "bstr") {
      this.i++;
      return { k: "str", text: t.v, bytes: t.t === "bstr" };
    }
    if (this.eat("(")) {
      if (this.eat(")")) return { k: "tuple", items: [] };
      const first = this.expr();
      if (this.eat(")")) return first;
      const items = [first];
      while (this.eat(",")) if (!this.is(")")) items.push(this.expr());
      this.expect(")");
      return { k: "tuple", items };
    }
    if (this.eat("[")) {
      if (this.eat("]")) return { k: "array", items: [] };
      const first = this.expr();
      if (this.eat(";")) {
        const n = this.expr();
        this.expect("]");
        return { k: "array", items: [first], repeat: n };
      }
      const items = [first];
      while (this.eat(",")) if (!this.is("]")) items.push(this.expr());
      this.expect("]");
      return { k: "array", items };
    }
    if (this.is("{")) return { k: "block", body: this.block() };
    if (this.eat("if")) {
      if (this.is("let")) throw new ParseError("`if let` non pris en charge");
      const cond = this.exprNoStruct();
      const then = this.block();
      let els: RStmt[] | undefined;
      if (this.eat("else")) {
        if (this.is("if")) {
          const from = this.i;
          const e = this.primary();
          els = [{ k: "expr", e, semi: false, text: this.text(from, this.i) }];
        } else els = this.block();
      }
      return { k: "if", cond, then, else: els };
    }
    if (t.t === "id") {
      if (t.v === "true" || t.v === "false") {
        this.i++;
        return { k: "bool", value: t.v === "true" };
      }
      if (["match", "loop", "while", "for", "move", "async", "unsafe"].includes(t.v)) throw new ParseError(`\`${t.v}\` non pris en charge`);
      const segs = [this.ident()];
      while (this.is("::")) {
        this.i++;
        if (this.eat("<")) {
          this.skipBalanced("<", ">");
          continue;
        }
        segs.push(this.ident());
      }
      if (this.is("<") && /^[A-Z]/.test(segs[segs.length - 1]) && this.looksGeneric()) {
        // Type<T>::method
        this.i++;
        this.skipBalanced("<", ">");
        while (this.eat("::")) segs.push(this.ident());
      }
      if (this.is("!")) {
        // macro!
        this.i++;
        const open = this.peek()?.v;
        const close = open === "(" ? ")" : open === "[" ? "]" : open === "{" ? "}" : undefined;
        if (!close) throw new ParseError("macro mal formée");
        const from = this.i;
        this.i++;
        let args: RExpr[] = [];
        const save = this.i;
        try {
          args = this.macroArgs(close);
        } catch {
          this.i = save;
          this.skipBalanced(open!, close);
          args = [];
        }
        return { k: "macro", name: segs.join("::"), args, raw: this.text(from, this.i) };
      }
      if (this.is("{") && /^[A-Z]/.test(segs[segs.length - 1]) && !this.noStruct) return this.structLit(segs);
      return { k: "path", segs };
    }
    throw new ParseError(`« ${t.v} » inattendu`);
  }

  looksGeneric(): boolean {
    // `Foo<...>::` (et non une comparaison)
    let d = 0;
    for (let j = this.i; j < this.toks.length; j++) {
      const v = this.toks[j].v;
      if (v === "<") d++;
      else if (v === ">") {
        d--;
        if (d === 0) return this.toks[j + 1]?.v === "::";
      } else if (v === ";" || v === "{" || v === ")") return false;
    }
    return false;
  }

  macroArgs(close: string): RExpr[] {
    const out: RExpr[] = [];
    while (!this.eat(close)) {
      out.push(this.expr());
      if (!this.eat(",") && !this.is(close)) throw new ParseError("argument de macro");
    }
    return out;
  }

  noStruct = false;
  exprNoStruct(): RExpr {
    const save = this.noStruct;
    this.noStruct = true;
    try {
      return this.expr();
    } finally {
      this.noStruct = save;
    }
  }

  structLit(path: string[]): RExpr {
    this.expect("{");
    const fields: { name: string; value: RExpr }[] = [];
    let rest: RExpr | undefined;
    while (!this.eat("}")) {
      if (this.eat("..")) {
        rest = this.expr();
        this.eat(",");
        continue;
      }
      const name = this.ident();
      const value: RExpr = this.eat(":") ? this.expr() : { k: "path", segs: [name] };
      fields.push({ name, value });
      if (!this.eat(",") && !this.is("}")) throw new ParseError("champ de struct");
    }
    return { k: "struct", path, fields, rest };
  }
}

/** Parse le corps d'une fonction (contenu entre les accolades externes). */
export function parseBody(src: string): RStmt[] {
  const p = new P(lex(src), src);
  const out: RStmt[] = [];
  while (!p.done()) out.push(p.stmt());
  return out.filter((s) => !(s.k === "raw" && s.reason === "vide"));
}

/** Parse une expression isolée (contrainte, valeur de constante…). */
export function parseExpr(src: string): RExpr {
  const p = new P(lex(src), src);
  try {
    const e = p.expr();
    if (!p.done()) return { k: "raw", text: src.trim() };
    return e;
  } catch (e) {
    if (e instanceof ParseError) return { k: "raw", text: src.trim() };
    throw e;
  }
}

/** Réécrit une expression en texte Rust (pour les messages et les éléments opaques). */
export function show(e: RExpr): string {
  switch (e.k) {
    case "num":
      return e.text + (e.suffix ?? "");
    case "str":
      return `${e.bytes ? "b" : ""}"${e.text}"`;
    case "bool":
      return String(e.value);
    case "path":
      return e.segs.join("::");
    case "field":
      return `${show(e.base)}.${e.name}`;
    case "method":
      return `${show(e.recv)}.${e.name}(${e.args.map(show).join(", ")})`;
    case "call":
      return `${show(e.fn)}(${e.args.map(show).join(", ")})`;
    case "macro":
      return `${e.name}!${e.raw}`;
    case "bin":
      return `${show(e.l)} ${e.op} ${show(e.r)}`;
    case "un":
      return `${e.op === "&mut" ? "&mut " : e.op}${show(e.e)}`;
    case "cast":
      return `${show(e.e)} as ${e.ty}`;
    case "try":
      return `${show(e.e)}?`;
    case "index":
      return `${show(e.base)}[${show(e.index)}]`;
    case "struct":
      return `${e.path.join("::")} { ${e.fields.map((f) => `${f.name}: ${show(f.value)}`).join(", ")} }`;
    case "tuple":
      return `(${e.items.map(show).join(", ")})`;
    case "array":
      return e.repeat ? `[${show(e.items[0])}; ${show(e.repeat)}]` : `[${e.items.map(show).join(", ")}]`;
    case "if":
      return `if ${show(e.cond)} { … }`;
    case "block":
      return "{ … }";
    case "raw":
      return e.text;
  }
}
