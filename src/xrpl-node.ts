// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'ancre XRPL (src/xrpl-anchor.ts) face à un vrai nœud, par son interface JSON-RPC.
//
// Le XRP Ledger n'exécute pas de programme : l'ancre y est un compte à signataires multiples.
// Ce client soumet les transactions, relit les dépôts (paiements vers l'ancre avec leur mémo)
// et les points de contrôle inscrits. Essayé contre un nœud local autonome (rippled -a) ;
// rien n'a été envoyé à un réseau.
import { decode, encode } from "xrpl";
import type { Deposit } from "./offchain.ts";
import { readCheckpointMemo } from "./xrpl-anchor.ts";

type Json = Record<string, unknown>;
const MEMO_DEPOSIT = Buffer.from("pivot/deposit", "utf8").toString("hex").toUpperCase();

export class XrplNode {
  readonly url: string;
  constructor(url: string) {
    this.url = url;
  }
  async rpc(method: string, params: Json = {}): Promise<Json> {
    const r = await fetch(this.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ method, params: [params] }) });
    return ((await r.json()) as { result: Json }).result;
  }
  /** Soumet une transaction signée ; rend le verdict du nœud (tesSUCCESS, tefBAD_QUORUM…). */
  async submit(blob: string): Promise<string> {
    const r = await this.rpc("submit", { tx_blob: blob });
    return String(r.engine_result ?? r.error ?? "?");
  }
  /**
   * Frais qu'une transaction doit offrir, en gouttes. Sur le XRP Ledger c'est le tarif de base ;
   * sur Xahau il dépend de la transaction (sa taille, ses mémos) et le nœud le calcule.
   * `signers` : nombre de signataires d'une transaction signée à plusieurs (tarif × (n + 1)).
   */
  async fee(tx: Json, signers = 0): Promise<string> {
    const r = await this.rpc("fee", { tx_blob: encode({ ...tx, Fee: "0", SigningPubKey: "" } as never) });
    const base = BigInt((r.drops as { base_fee?: string } | undefined)?.base_fee ?? "10");
    return String(base * BigInt(signers + 1));
  }
  /** Nœud autonome seulement : clôt le registre courant (sur un réseau, il se clôt tout seul). */
  async accept(): Promise<void> {
    await this.rpc("ledger_accept");
  }
  async account(address: string): Promise<{ sequence: number; balance: bigint; flags: number } | undefined> {
    const r = await this.rpc("account_info", { account: address, ledger_index: "current" });
    const d = r.account_data as { Sequence: number; Balance: string; Flags: number } | undefined;
    return d && { sequence: d.Sequence, balance: BigInt(d.Balance), flags: d.Flags };
  }
  /** La liste de signataires du compte, telle que le registre la porte. */
  async signerList(address: string): Promise<{ quorum: number; signers: { account: string; weight: number }[] } | undefined> {
    const r = await this.rpc("account_objects", { account: address, type: "signer_list", ledger_index: "current" });
    const o = (r.account_objects as { SignerQuorum: number; SignerEntries: { SignerEntry: { Account: string; SignerWeight: number } }[] }[] | undefined)?.[0];
    return o && { quorum: o.SignerQuorum, signers: o.SignerEntries.map((e) => ({ account: e.SignerEntry.Account, weight: e.SignerEntry.SignerWeight })) };
  }
  /** Les transactions validées du compte, des plus anciennes aux plus récentes. */
  private async history(address: string): Promise<{ tx: Json; ok: boolean }[]> {
    const r = await this.rpc("account_tx", { account: address, ledger_index_min: -1, ledger_index_max: -1, forward: true, binary: true });
    return ((r.transactions as { tx_blob: string; meta: string | { TransactionResult: string }; validated: boolean }[] | undefined) ?? [])
      .filter((t) => t.validated)
      .map((t) => ({ tx: { ...(decode(t.tx_blob) as Json), blob: t.tx_blob }, ok: (typeof t.meta === "string" ? (decode(t.meta) as { TransactionResult: string }) : t.meta).TransactionResult === "tesSUCCESS" }));
  }
  /** Les dépôts reçus par l'ancre : paiements réussis portant le mémo de dépôt, numérotés dans l'ordre du registre. */
  async deposits(anchor: string, chain = "xrpl"): Promise<Deposit[]> {
    const out: Deposit[] = [];
    for (const { tx, ok } of await this.history(anchor)) {
      if (!ok || tx.TransactionType !== "Payment" || tx.Destination !== anchor || typeof tx.Amount !== "string") continue;
      const memo = (tx.Memos as { Memo: { MemoType?: string; MemoData?: string } }[] | undefined)?.find((m) => m.Memo.MemoType === MEMO_DEPOSIT)?.Memo.MemoData;
      if (memo?.length === 64) out.push({ chain, seq: out.length + 1, account: `0x${memo.toLowerCase()}`, amount: tx.Amount });
    }
    return out;
  }
  /** Les points de contrôle inscrits : le mémo de chaque transaction réussie émise par l'ancre. */
  async checkpoints(anchor: string): Promise<Json[]> {
    const out: Json[] = [];
    for (const { tx, ok } of await this.history(anchor)) {
      if (!ok || tx.Account !== anchor) continue;
      const memo = readCheckpointMemo(String(tx.blob));
      if (memo) out.push(memo);
    }
    return out;
  }
}
