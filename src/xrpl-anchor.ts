// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Ancre sur le XRP Ledger principal, qui n'a pas de contrats : un compte ordinaire dont la clé
// maîtresse est désactivée et qui porte une liste de signataires (SignerList) = le comité, avec
// un quorum = le seuil. Un point de contrôle est une suite de transactions de ce compte, signées
// à plusieurs : un paiement par retrait, chacune avec un mémo (époque, empreintes, dépôts vus).
// Un dépôt est un paiement vers ce compte avec, en mémo, l'identifiant du compte hors chaîne.
//
// Ce fichier construit et signe ces transactions, et contient un contrôle LOCAL de la règle de
// signature multiple (`checkMultisig`). Rien ici ne parle à un réseau : c'est src/xrpl-node.ts qui
// soumet à un nœud, et test/xrpl-node.test.ts y confirme la règle sur un nœud local autonome.
//
// Limite propre au XRPL principal : pas de sortie de secours. Sans contrat, rien ne peut payer
// un utilisateur sans le quorum ; si le comité s'arrête, les fonds du compte restent bloqués.
import { createHash } from "node:crypto";
import { decode, decodeAccountID, deriveAddress, type ECDSA, encodeForMultiSigning, multisign, verifyKeypairSignature, Wallet } from "xrpl";
import { canon, type Checkpoint } from "./offchain.ts";

const hex = (text: string): string => Buffer.from(text, "utf8").toString("hex").toUpperCase();
const MEMO_CHECKPOINT = hex("pivot/checkpoint");
const MEMO_DEPOSIT = hex("pivot/deposit");
/** Frais d'une transaction signée par n signataires : (n + 1) fois le tarif de base (10 gouttes). */
export const multisigFee = (signers: number): string => String(10 * (signers + 1));

/** Clé XRPL d'un membre, tirée d'une graine (16 octets suffisent ; ici le SHA-256 d'un secret). */
export const memberWallet = (secret: string): Wallet => Wallet.fromEntropy(createHash("sha256").update(`pivot-xrpl:${secret}`).digest().subarray(0, 16), { algorithm: "ed25519" as ECDSA });

type Json = Record<string, unknown>;
export interface SignerList {
  quorum: number;
  signers: { account: string; weight: number }[];
}

/** Mise en place du compte d'ancrage : la liste de signataires, puis la clé maîtresse désactivée. */
export function setupTxs(anchor: string, list: SignerList, sequence: number): Json[] {
  return [
    { TransactionType: "SignerListSet", Account: anchor, SignerQuorum: list.quorum, SignerEntries: list.signers.map((s) => ({ SignerEntry: { Account: s.account, SignerWeight: s.weight } })), Sequence: sequence, Fee: "10" },
    { TransactionType: "AccountSet", Account: anchor, SetFlag: 4 /* asfDisableMaster */, Sequence: sequence + 1, Fee: "10" },
  ];
}

/** Dépôt d'un utilisateur : un paiement vers l'ancre, l'identifiant du compte hors chaîne en mémo. */
export function depositTx(from: string, anchor: string, account: string, drops: string, sequence: number): Json {
  return { TransactionType: "Payment", Account: from, Destination: anchor, Amount: drops, Sequence: sequence, Fee: "10", Memos: [{ Memo: { MemoType: MEMO_DEPOSIT, MemoData: account.replace(/^0x/, "").toUpperCase() } }] };
}

/** Les transactions d'un point de contrôle, non signées : un paiement par retrait (ou une transaction sans effet s'il n'y en a pas). */
export function checkpointTxs(cp: Checkpoint, anchor: string, sequence: number, signers: number): Json[] {
  const count = Math.max(1, cp.payTo.length);
  return Array.from({ length: count }, (_, i) => {
    const memo = { Memo: { MemoType: MEMO_CHECKPOINT, MemoData: hex(canon({ epoch: cp.epoch, root: cp.root, exitRoot: cp.exitRoot, depositsSeen: cp.depositsSeen, part: i + 1, parts: count })) } };
    const common = { Account: anchor, Sequence: sequence + i, Fee: multisigFee(signers), SigningPubKey: "", Memos: [memo] };
    return cp.payTo.length ? { TransactionType: "Payment", Destination: cp.payTo[i], Amount: cp.payAmount[i], ...common } : { TransactionType: "AccountSet", ...common };
  });
}

/** Un membre signe (signature multiple) : renvoie la transaction signée par lui seul, en hexadécimal. */
export const memberSign = (wallet: Wallet, tx: Json): string => wallet.sign(tx as never, true).tx_blob;
/** Réunit les signatures des membres en une transaction prête à soumettre. */
export const combine = (blobs: string[]): string => multisign(blobs);

/** Ce qu'un point de contrôle lu sur le registre annonce (le mémo d'une de ses transactions). */
export function readCheckpointMemo(blob: string): Json | undefined {
  const tx = decode(blob) as { Memos?: { Memo: { MemoType?: string; MemoData?: string } }[] };
  const memo = tx.Memos?.find((m) => m.Memo.MemoType === MEMO_CHECKPOINT)?.Memo.MemoData;
  return memo ? (JSON.parse(Buffer.from(memo, "hex").toString("utf8")) as Json) : undefined;
}

/**
 * Contrôle local de la règle de signature multiple, telle que je la comprends :
 * pas de clé de signature unique ; signataires triés par identifiant de compte, sans doublon ;
 * chacun figure dans la liste ; chaque signature couvre la transaction ET le compte du signataire ;
 * la somme des poids atteint le quorum. (Clés maîtresses seulement : pas de clé régulière.)
 */
export function checkMultisig(blob: string, list: SignerList): { ok: true; weight: number } | { ok: false; reason: string } {
  const tx = decode(blob) as Json & { Signers?: { Signer: { Account: string; SigningPubKey: string; TxnSignature: string } }[] };
  if (tx.SigningPubKey !== "") return { ok: false, reason: "SigningPubKey doit être vide" };
  const signers = (tx.Signers ?? []).map((s) => s.Signer);
  if (!signers.length) return { ok: false, reason: "aucune signature" };
  const { Signers: _drop, ...unsigned } = tx;
  let weight = 0;
  let previous: Buffer | undefined;
  for (const s of signers) {
    const id = Buffer.from(decodeAccountID(s.Account));
    if (previous && Buffer.compare(previous, id) >= 0) return { ok: false, reason: "signataires non triés ou en double" };
    previous = id;
    const entry = list.signers.find((x) => x.account === s.Account);
    if (!entry) return { ok: false, reason: `${s.Account} n'est pas dans la liste` };
    if (deriveAddress(s.SigningPubKey) !== s.Account) return { ok: false, reason: `clé étrangère au compte ${s.Account}` };
    if (!verifyKeypairSignature(encodeForMultiSigning(unsigned as never, s.Account), s.TxnSignature, s.SigningPubKey)) return { ok: false, reason: `signature invalide de ${s.Account}` };
    weight += entry.weight;
  }
  return weight >= list.quorum ? { ok: true, weight } : { ok: false, reason: `poids ${weight} sous le quorum ${list.quorum}` };
}
