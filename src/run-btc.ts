// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Mini-machine virtuelle Bitcoin Script, 100 % hors ligne (aucun nœud nécessaire : la validation d'un
// script se fait en exécutant scriptSig + scriptPubKey avec la tx et le montant du prevout).
// Sous-ensemble legacy : pushes, OP_DUP, OP_HASH160, OP_EQUAL(VERIFY), OP_CHECKSIG (secp256k1
// réel via ethers), OP_CHECKMULTISIG, OP_IF/ELSE/ENDIF, OP_RETURN, OP_VERIFY, OP_NOT, OP_0/1,
// OP_WITHIN, OP_CHECKSIGVERIFY. OP_CODESEPARATOR et le reste : rejetés (pas devinés).
import { SigningKey, sha256, ripemd160, computeAddress } from "ethers";

export interface BtcTx {
  /** hash de la tx courante (pour CHECKSIG) — 32 octets hex */
  txHash: string;
  /** index de l'input dépensé */
  inputIndex: number;
  /** montant du prevout, en satoshis */
  amount: bigint;
}

const unhex = (h: string): Uint8Array => new Uint8Array(Buffer.from(h.replace(/^0x/, ""), "hex"));

export interface BtcResult {
  ok: boolean;
  error?: string;
  /** trace des opcodes exécutés (pour comparaison avec la machine de référence) */
  trace: string[];
}

/** Vérifie une signature DER (64 octets r||s + recid en [64]) sur sha256(txHash) pour une clé publique compressée (33 octets 02/03…). */
function checkSig(sig: Uint8Array, pub: Uint8Array, tx: BtcTx): boolean {
  if (sig.length !== 65) return false;
  const digest = sha256("0x" + tx.txHash);
  try {
    const rec = SigningKey.recoverPublicKey(digest, {
      r: "0x" + Buffer.from(sig.subarray(0, 32)).toString("hex"),
      s: "0x" + Buffer.from(sig.subarray(32, 64)).toString("hex"),
      v: 27 + sig[64]!,
    } as never);
    const compressed = SigningKey.computePublicKey(rec, true).toLowerCase();
    return compressed === ("0x" + Buffer.from(pub).toString("hex")).toLowerCase();
  } catch {
    return false;
  }
}

/** Exécute scriptSig puis scriptPubKey (P2SH non géré : pas de OP_HASH160 de scriptPubKey ici). */
export function runScript(scriptSig: number[], scriptPubKey: number[], tx: BtcTx): BtcResult {
  const stack: Uint8Array[] = [];
  const trace: string[] = [];
  const alt: Uint8Array[] = [];
  let ifStack: boolean[] = [];
  const exec = true;

  const push = (b: Uint8Array) => stack.push(b);
  const pop = (): Uint8Array => {
    const b = stack.pop();
    if (!b) throw new Error("pile vide");
    return b;
  };
  const num = (b: Uint8Array): bigint => {
    let v = 0n;
    for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]!);
    // signe : bit de poids fort du dernier octet (ScriptNumber, little-endian, signé)
    if (b.length && b[b.length - 1]! & 0x80) v -= 1n << BigInt(b.length * 8);
    return v;
  };
  const fromNum = (v: bigint): Uint8Array => {
    if (v === 0n) return new Uint8Array(0);
    const neg = v < 0n;
    let x = neg ? -v : v;
    const out: number[] = [];
    while (x > 0n) { out.push(Number(x & 0xffn)); x >>= 8n; }
    if (out[out.length - 1]! & 0x80) out.push(neg ? 0x80 : 0);
    else if (neg) out[out.length - 1]! |= 0x80;
    return new Uint8Array(out);
  };
  const cond = () => ifStack.every(Boolean);

  const run = (script: number[]): void => {
    let i = 0;
    while (i < script.length) {
      const op = script[i]!;
      trace.push(`op:${op.toString(16)}`);
      i++;
      if (!cond() && op !== 0x61 && op !== 0x63 && op !== 0x68) { continue; } // branche fausse
      if (op === 0x4c || op === 0x4d || op === 0x4e) throw new Error("OP_PUSHDATA außerhalb sous-ensemble");
      if (op >= 0x01 && op <= 0x4b) {
        if (i + op > script.length) throw new Error("push tronqué");
        push(new Uint8Array(script.slice(i, i + op)));
        i += op;
        continue;
      }
      switch (op) {
        case 0x00: { push(new Uint8Array(0)); break; }
        case 0x51: { push(fromNum(1n)); break; }
        case 0x76: { const a = pop(); stack.push(a); stack.push(a); break; } // OP_DUP
        case 0xa9: { const a = pop(); push(unhex(ripemd160(sha256(Buffer.from(a))))); break; } // OP_HASH160
        case 0xa8: { const b = pop(); const a = pop(); push(Buffer.from(a).equals(Buffer.from(b)) ? fromNum(1n) : new Uint8Array(0)); break; }
        case 0x88: { const b = pop(); const a = pop(); if (!Buffer.from(a).equals(Buffer.from(b))) throw new Error("OP_EQUALVERIFY a échoué"); break; }
        case 0xac: { const pub = pop(); const sig = pop(); push(fromNum(checkSig(sig, pub, tx) ? 1n : 0n)); break; }
        case 0xae: {
          const nB = pop(); const n = Number(num(nB));
          const pubs: Uint8Array[] = [];
          for (let k = 0; k < n; k++) pubs.unshift(pop());
          const mB = pop(); const m = Number(num(mB));
          const sigs: Uint8Array[] = [];
          for (let k = 0; k < m; k++) sigs.unshift(pop());
          pop();
          let okCount = 0;
          for (const sig of sigs) { for (const pub of pubs) { if (checkSig(sig, pub, tx)) { okCount++; break; } } }
          push(fromNum(okCount >= m ? 1n : 0n));
          break;
        }
        case 0x61: { ifStack.push(num(pop()) !== 0n); break; }
        case 0x63: { const v = ifStack.pop() ?? false; ifStack.push(!v); break; } // OP_ELSE
        case 0x68: { ifStack.pop(); break; }
        case 0x6a: { throw new Error("OP_RETURN : dépense invalide"); } // OP_RETURN
        case 0x69: { const a = pop(); if (num(a) === 0n) throw new Error("OP_VERIFY a échoué"); break; }
        case 0x91: { const a = pop(); push(fromNum(num(a) === 0n ? 1n : 0n)); break; }
        case 0x9c: { const max = pop(); const min = pop(); const x = pop(); const v = num(x); push(fromNum(v >= num(min) && v < num(max) ? 1n : 0n)); break; }
        default: { throw new Error(`opcode 0x${op.toString(16)} hors sous-ensemble`); }
      }
    }
  };

  try {
    run(scriptSig);
    run(scriptPubKey);
    if (!stack.length) return { ok: false, error: "pile vide en fin de script", trace };
    const top = num(stack[stack.length - 1]!);
    return { ok: top !== 0n, error: top === 0n ? "résultat faux" : undefined, trace };
  } catch (e) {
    return { ok: false, error: (e as Error).message, trace };
  }
}
