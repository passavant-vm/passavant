// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Cosmos (TEST, Osmosis testnet osmo-test-5) : la note de sauvegarde dans le mémo d'une transaction du joueur, sans dépendance.
// La transaction s'envoie 1 uosmo à elle-même (un envoi de 0 est refusé par le module bank) : le solde ne bouge que des frais.
// Encodage protobuf écrit à la main (TxBody, AuthInfo, TxRaw), signé par Keplr en mode DIRECT (keplr.signDirect),
// diffusé et relu par l'API REST publique (LCD) : /cosmos/tx/v1beta1/txs.

export const ID_CHAINE_TEST = "osmo-test-5";
export const TYPE_ENVOI = "/cosmos.bank.v1beta1.MsgSend";
export const TYPE_CLE = "/cosmos.crypto.secp256k1.PubKey";
export const MODE_DIRECT = 1;

const enc = new TextEncoder();
const concat = (...l) => { const o = new Uint8Array(l.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of l) { o.set(x, i); i += x.length; } return o; };
export function varint(v) {
  let n = BigInt(v); const o = [];
  do { let b = Number(n & 0x7fn); n >>= 7n; if (n) b |= 0x80; o.push(b); } while (n);
  return Uint8Array.from(o);
}
/** champ protobuf : octets (type 2) ; les chaînes, les messages imbriqués et les octets s'écrivent pareil */
const champ = (num, val) => { const b = typeof val === "string" ? enc.encode(val) : val; return concat(varint((num << 3) | 2), varint(b.length), b); };
/** champ protobuf entier (type 0) ; proto3 n'écrit pas la valeur 0 */
const entier = (num, v) => (BigInt(v) === 0n ? new Uint8Array(0) : concat(varint(num << 3), varint(v)));

export const piece = (denom, montant) => concat(champ(1, denom), champ(2, String(montant)));
export const tout = (type, valeur) => concat(champ(1, type), champ(2, valeur));
export function corps({ de, vers, denom, montant, memo }) {
  const envoi = concat(champ(1, de), champ(2, vers), champ(3, piece(denom, montant)));
  return concat(champ(1, tout(TYPE_ENVOI, envoi)), champ(2, memo));
}
export function infosAuth({ cle, sequence, denom, frais, gaz }) {
  const signataire = concat(champ(1, tout(TYPE_CLE, champ(1, cle))), champ(2, champ(1, entier(1, MODE_DIRECT))), entier(3, sequence));
  return concat(champ(1, signataire), champ(2, concat(champ(1, piece(denom, frais)), entier(2, gaz))));
}
export const txBrute = (corpsOctets, authOctets, signature) => concat(champ(1, corpsOctets), champ(2, authOctets), champ(3, signature));

export const base64 = (o) => btoa(String.fromCharCode(...o));
export const deBase64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** description du réseau pour keplr.experimentalSuggestChain, si Keplr ne le connaît pas */
export function infosChaine(r) {
  const m = { coinDenom: r.monnaie.symbol, coinMinimalDenom: r.denom, coinDecimals: r.monnaie.decimals };
  const p = r.prefixe;
  return {
    chainId: r.idChaineCosmos, chainName: r.nom, rpc: r.rpc, rest: r.api,
    bip44: { coinType: 118 },
    bech32Config: { bech32PrefixAccAddr: p, bech32PrefixAccPub: p + "pub", bech32PrefixValAddr: p + "valoper", bech32PrefixValPub: p + "valoperpub", bech32PrefixConsAddr: p + "valcons", bech32PrefixConsPub: p + "valconspub" },
    currencies: [m], stakeCurrency: m,
    feeCurrencies: [{ ...m, gasPriceStep: { low: 0.0025, average: 0.025, high: 0.05 } }],
    features: [],
  };
}
