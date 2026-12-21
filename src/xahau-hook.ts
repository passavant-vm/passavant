// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Du Hook généré (C, src/gen-xrpl.ts) au binaire qu'un nœud Xahau accepte.
//
// Le générateur écrit le C ; ici on le compile en WebAssembly avec un compilateur C présent sur la
// machine (PIVOT_ZIG = chemin du binaire zig, dont `zig cc` est un clang), puis on nettoie le
// binaire comme le nœud l'exige : aucune section annexe, seuls `hook` et `cbak` exportés.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** Lit un entier LEB128 non signé ; rend la valeur et la position suivante. */
function leb(b: Uint8Array, at: number): [number, number] {
  let v = 0;
  for (let shift = 0; ; shift += 7) {
    const x = b[at++];
    v |= (x & 0x7f) << shift;
    if (!(x & 0x80)) return [v >>> 0, at];
  }
}
function unleb(v: number): number[] {
  const out: number[] = [];
  do {
    const x = v & 0x7f;
    v >>>= 7;
    out.push(v ? x | 0x80 : x);
  } while (v);
  return out;
}

/**
 * Nettoie un module WebAssembly pour Xahau : retire les sections annexes (noms, producteurs…)
 * et les exportations autres que les fonctions `hook` et `cbak` (dont la mémoire).
 */
export function cleanHook(wasm: Uint8Array): Uint8Array {
  if (Buffer.from(wasm.subarray(0, 8)).toString("hex") !== "0061736d01000000") throw new Error("pas un module WebAssembly");
  const out: number[] = [...wasm.subarray(0, 8)];
  for (let at = 8; at < wasm.length; ) {
    const id = wasm[at];
    const [size, start] = leb(wasm, at + 1);
    const body = wasm.subarray(start, start + size);
    at = start + size;
    if (id === 0) continue;
    if (id !== 7) {
      out.push(id, ...unleb(size), ...body);
      continue;
    }
    const kept: number[][] = [];
    let [n, p] = leb(body, 0);
    for (; n > 0; n--) {
      const from = p;
      const [len, s] = leb(body, p);
      const name = Buffer.from(body.subarray(s, s + len)).toString();
      const kind = body[s + len];
      [, p] = leb(body, s + len + 1);
      if (kind === 0 && (name === "hook" || name === "cbak")) kept.push([...body.subarray(from, p)]);
    }
    const section = [...unleb(kept.length), ...kept.flat()];
    out.push(7, ...unleb(section.length), ...section);
  }
  return Uint8Array.from(out);
}

/** Compile le C d'un Hook et rend le binaire nettoyé. `zig` : chemin du compilateur (défaut PIVOT_ZIG). */
export function buildHook(source: string, zig = process.env.PIVOT_ZIG): Uint8Array {
  if (!zig) throw new Error("PIVOT_ZIG : chemin du binaire zig (compilateur C vers WebAssembly)");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-hook-"));
  try {
    fs.writeFileSync(path.join(dir, "hook.c"), source);
    // jeu d'instructions de base (mvp) : le nœud refuse sans message les copies de mémoire en bloc ;
    // l'en-tête d'une boucle n'est pas dupliqué (rotation) : le nœud exige la garde en première instruction de chaque boucle
    execFileSync(zig, ["cc", "-target", "wasm32-freestanding", "-mcpu=mvp", "-O2", "-mllvm", "-rotation-max-header-size=0", "-nostdlib", "-fno-builtin", "-s", "-Wl,--no-entry", "-Wl,--export=hook", "-Wl,--import-symbols", "-o", "hook.wasm", "hook.c"], { cwd: dir, stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, ZIG_LOCAL_CACHE_DIR: path.join(dir, "cache") } });
    return cleanHook(fs.readFileSync(path.join(dir, "hook.wasm")));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

type Json = Record<string, any>;
export interface HookOutcome {
  /** verdict du nœud (tesSUCCESS, tecHOOK_REJECTED…) */
  result: string;
  /** code rendu par le Hook (0 = accepté, sinon le code d'erreur du programme) */
  code?: number;
  /** texte rendu par le Hook (nom du point d'entrée ou de l'erreur) */
  text?: string;
  /** transactions émises par le Hook */
  emitted?: number;
}

/**
 * Client minimal d'un nœud Xahau autonome. Les champs propres à Xahau (Hooks, HookParameters)
 * sont encodés avec les définitions que le nœud publie ; la signature se fait ici.
 */
export async function xahauClient(url: string) {
  const { encode, encodeForSigning, XrplDefinitions } = await import("ripple-binary-codec");
  const { sign } = await import("ripple-keypairs");
  const rpc = async (method: string, params: Json = {}): Promise<Json> => ((await (await fetch(url, { method: "POST", body: JSON.stringify({ method, params: [params] }) })).json()) as Json).result;
  const defs = new XrplDefinitions((await rpc("server_definitions")) as never);
  const account = async (a: string): Promise<{ sequence: number; balance: bigint }> => {
    const d = (await rpc("account_info", { account: a })).account_data;
    return { sequence: d.Sequence, balance: BigInt(d.Balance) };
  };
  /** Signe, envoie, clôt le registre et rend ce que le nœud et le Hook ont répondu. */
  const send = async (w: { classicAddress: string; publicKey: string; privateKey: string }, tx: Json): Promise<HookOutcome> => {
    const full: Json = { ...tx, Account: w.classicAddress, Sequence: (await account(w.classicAddress)).sequence, SigningPubKey: w.publicKey };
    full.Fee = (await rpc("fee", { tx_blob: encode({ ...full, Fee: "0" }, defs) })).drops.base_fee;
    full.TxnSignature = sign(encodeForSigning(full, defs), w.privateKey);
    const r = await rpc("submit", { tx_blob: encode(full, defs) });
    await rpc("ledger_accept");
    const ex = r.tx_json?.hash ? (await rpc("tx", { transaction: r.tx_json.hash })).meta?.HookExecutions?.[0]?.HookExecution : undefined;
    // le code est publié en signe et valeur absolue (bit de poids fort = négatif)
    const code = (h: string): number => {
      const v = BigInt(`0x${h}`);
      return v >> 63n ? -Number(v & ((1n << 63n) - 1n)) : Number(v);
    };
    return { result: String(r.engine_result), ...(ex ? { code: code(ex.HookReturnCode), text: Buffer.from(ex.HookReturnString, "hex").toString().replace(/\0+$/, ""), emitted: ex.HookEmitCount } : {}) };
  };
  return { rpc, account, send, accept: () => rpc("ledger_accept") };
}

/** Un paramètre d'appel d'un Hook : nom en clair, valeur en hexadécimal. */
export const hookParam = (name: string, hex: string): Json => ({ HookParameter: { HookParameterName: Buffer.from(name).toString("hex").toUpperCase(), HookParameterValue: hex.toUpperCase() } });

/** La transaction qui installe un Hook sur un compte (déclenché par toute transaction reçue). */
export const setHookTx = (wasm: Uint8Array, namespace: string): Json => ({
  TransactionType: "SetHook",
  Hooks: [{ Hook: { CreateCode: Buffer.from(wasm).toString("hex").toUpperCase(), HookOn: "0".repeat(64), HookNamespace: namespace.toUpperCase(), HookApiVersion: 0, Flags: 1 } }],
});

const half = (b: Uint8Array): Buffer => createHash("sha512").update(b).digest().subarray(0, 32);

/**
 * Ce que signe un cosignataire d'un appel à un Hook généré (même calcul que le C de gen-xrpl) :
 * le compte du Hook et l'appelant (20 octets chacun, en hexadécimal), le numéro de la transaction
 * de l'appelant, le point d'entrée, le montant natif joint, puis la valeur brute de chaque
 * paramètre dans l'ordre de leur déclaration ("" pour une liste vide).
 */
export function cosignDigest(o: { hook: string; caller: string; sequence: number; ep: number; value?: bigint; params: string[] }): string {
  const head = Buffer.alloc(69);
  head.write("pivot-cosign-v1", 0);
  Buffer.from(o.hook, "hex").copy(head, 16);
  Buffer.from(o.caller, "hex").copy(head, 36);
  head.writeUInt32BE(o.sequence, 56);
  head[60] = o.ep;
  head.writeBigUInt64BE(o.value ?? 0n, 61);
  let d = half(head);
  for (const p of o.params) d = half(Buffer.concat([d, p.length ? half(Buffer.from(p, "hex")) : Buffer.alloc(32)]));
  return d.toString("hex").toUpperCase();
}

/** La cosignature à joindre (paramètres S0, S1…) : compte du cosignataire, puis signature de l'empreinte. */
export async function cosignature(digest: string, w: { classicAddress: string; privateKey: string }): Promise<string> {
  const { sign } = await import("ripple-keypairs");
  return (await accountHex(w.classicAddress)) + sign(digest, w.privateKey);
}

/** La transaction par laquelle un cosignataire enregistre sa clé (celle qui signe ce paiement), une fois. */
export const registerCosignKeyTx = (hook: string, o: { ep?: number; deposit?: number } = {}): Json => ({
  TransactionType: "Payment",
  Destination: hook,
  Amount: String(o.deposit ?? 1_000_000),
  HookParameters: [hookParam("EP", (o.ep ?? 255).toString(16).padStart(2, "0"))],
});

/** Le manifeste écrit par gen-xrpl (`<nom>.hook.json`), pour ce qu'on en lit ici. */
export interface HookManifest {
  entrypoints: { name: string; ep: number; transaction: string; params: { name: string; type: string; bytes: number | null; max?: number }[] }[];
  errors: { name: string; code: number }[];
}

const accountHex = async (a: string): Promise<string> => (/^[0-9a-fA-F]{40}$/.test(a) ? a : Buffer.from((await import("xrpl")).decodeAccountID(a)).toString("hex"));

/** Encode les arguments d'un appel comme le Hook les attend ; `raw` sert à `cosignDigest`. */
export async function encodeHookCall(manifest: HookManifest, call: string, args: Record<string, unknown>): Promise<{ ep: number; transaction: string; raw: string[]; parameters: Json[] }> {
  const e = manifest.entrypoints.find((x) => x.name === call);
  if (!e) throw new Error(`point d'entrée ${call} inconnu`);
  const one = async (type: string, bytes: number, v: unknown): Promise<string> => {
    if (type === "address") return accountHex(String(v));
    if (type === "bool") return v ? "01" : "00";
    if (typeof v === "string" && /^(0x)?[0-9a-fA-F]+$/.test(v) && v.replace(/^0x/, "").length === bytes * 2) return v.replace(/^0x/, "");
    return BigInt(v as never).toString(16).padStart(bytes * 2, "0");
  };
  const raw: string[] = [];
  for (const p of e.params) {
    const v = args[p.name];
    if (v === undefined || p.bytes === null) throw new Error(`${call} : argument ${p.name} manquant ou non représentable`);
    if (p.max !== undefined) {
      const items = v as unknown[];
      if (items.length > p.max) throw new Error(`${call} : ${p.name} dépasse ${p.max} éléments`);
      raw.push((await Promise.all(items.map((x) => one(p.type.replace(/\[\]$/, ""), p.bytes!, x)))).join(""));
    } else raw.push(await one(p.type, p.bytes, v));
  }
  const parameters = [hookParam("EP", e.ep.toString(16).padStart(2, "0")), ...e.params.flatMap((p, i) => (raw[i] ? [hookParam(p.name, raw[i])] : []))];
  return { ep: e.ep, transaction: e.transaction, raw, parameters };
}

/**
 * Contrôle hors nœud de deux règles que Xahau impose au code d'un Hook : pas plus de 16 blocs
 * imbriqués, et chaque boucle commence par sa garde (deux constantes puis l'appel à `_g`).
 * Rend la profondeur maximale et le nombre de boucles sans garde en tête.
 */
export function inspectHook(wasm: Uint8Array): { depth: number; loops: number; unguarded: number } {
  const u = (at: number): [number, number] => leb(wasm, at);
  const skipLeb = (at: number): number => {
    while (wasm[at++] & 0x80);
    return at;
  };
  let depth = 0;
  let loops = 0;
  let unguarded = 0;
  for (let at = 8; at < wasm.length; ) {
    const id = wasm[at];
    const [size, start] = u(at + 1);
    at = start + size;
    if (id !== 10) continue;
    let [n, p] = u(start);
    for (; n > 0; n--) {
      const [bodySize, b0] = u(p);
      const end = b0 + bodySize;
      let [groups, q] = u(b0);
      for (; groups > 0; groups--) q = skipLeb(q) + 1;
      let d = 0;
      while (q < end) {
        const op = wasm[q++];
        if (op === 0x02 || op === 0x03 || op === 0x04) {
          q = skipLeb(q);
          depth = Math.max(depth, ++d);
          if (op === 0x03) {
            loops++;
            // garde attendue : i32.const, i32.const, call
            let g = q;
            let ok = wasm[g] === 0x41;
            if (ok) ok = wasm[(g = skipLeb(g + 1))] === 0x41;
            if (ok) ok = wasm[(g = skipLeb(g + 1))] === 0x10;
            if (!ok) unguarded++;
          }
        } else if (op === 0x0b) d--;
        else if (op === 0x0c || op === 0x0d || op === 0x10 || (op >= 0x20 && op <= 0x24) || op === 0x41 || op === 0x42) q = skipLeb(q);
        else if (op === 0x0e) {
          let [count, r] = u(q);
          for (; count >= 0; count--) r = skipLeb(r);
          q = r;
        } else if (op === 0x11 || (op >= 0x28 && op <= 0x3e)) q = skipLeb(skipLeb(q));
        else if (op === 0x3f || op === 0x40) q++;
        else if (op === 0x43) q += 4;
        else if (op === 0x44) q += 8;
        else if (op === 0x1c) {
          const [count, r] = u(q);
          q = r + count;
        } else if (op === 0xfc) {
          const [sub, r] = u(q);
          q = sub === 8 ? skipLeb(r) + 1 : sub === 9 ? skipLeb(r) : sub === 10 ? r + 2 : sub === 11 ? r + 1 : r;
        }
      }
      p = end;
    }
  }
  return { depth, loops, unguarded };
}
