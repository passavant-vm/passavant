// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// XRPL (TEST, testnet) : la note de sauvegarde en mémo d'un paiement de 1 drop, sans dépendance.
// Un compte XRPL ne peut pas se payer lui-même : le drop part vers l'adresse « trou noir » bien connue
// rrrrrrrrrrrrrrrrrrrrBZbvji (ACCOUNT_ONE, dont personne n'a la clé) ; le mémo porte la note. Rien à déployer.
// Relu sans clé par un nœud public (account_tx) : par WebSocket sur un nœud qui garde tout l'historique, sinon par le
// JSON-RPC. Signé par GemWallet, par son protocole de page
// (window.postMessage GEM_WALLET_MSG_REQUEST / GEM_WALLET_MSG_RESPONSE, comme @gemwallet/api 3.x).

export const PUITS = "rrrrrrrrrrrrrrrrrrrrBZbvji";
export const TYPE_MEMO = "aelora/sauve";
export const FORMAT_MEMO = "text/plain";
const ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

export const versHex = (texte) => [...new TextEncoder().encode(texte)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
export function deHex(h) {
  const t = String(h ?? "");
  if (t.length % 2 || /[^0-9a-f]/i.test(t)) return null;
  try { return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(t.match(/../g) ?? [], (x) => parseInt(x, 16))); } catch { return null; }
}
export const adresseXrpl = (a) => typeof a === "string" && a[0] === "r" && a.length >= 25 && a.length <= 35 && [...a].every((c) => ALPHABET.includes(c));

/** la demande de paiement GemWallet (sendPayment) : 1 drop vers le trou noir, la note en mémo (hex) */
export const paiementNote = (texte) => ({
  amount: "1", destination: PUITS,
  memos: [{ memo: { memoType: versHex(TYPE_MEMO), memoData: versHex(texte), memoFormat: versHex(FORMAT_MEMO) } }],
});

/** une entrée d'account_tx (API 1 : { tx, meta, validated } ; API 2 : { tx_json, meta, hash, validated }) → texte de la note, ou null */
export function lireNoteXrpl(e, compte) {
  const t = e?.tx_json ?? e?.tx;
  if (!t || e.validated === false || t.TransactionType !== "Payment" || t.Account !== compte || t.Destination !== PUITS) return null;
  if (e.meta?.TransactionResult !== "tesSUCCESS") return null;
  for (const m of t.Memos ?? []) if (deHex(m?.Memo?.MemoType) === TYPE_MEMO) return deHex(m.Memo.MemoData);
  return null;
}
export const hashEntree = (e) => String(e?.hash ?? e?.tx?.hash ?? e?.tx_json?.hash ?? "").toUpperCase();

/** une commande par WebSocket : rend le « result » du nœud, ou { error } comme le fait le JSON-RPC ; rejette si le nœud ne répond pas.
 *  Sert à relire l'historique : les nœuds publics qui le gardent en entier n'ouvrent pas leur JSON-RPC aux pages web (pas de CORS). */
export function commandeWs(url, command, params = {}, { WS = globalThis.WebSocket, delai = 10_000 } = {}) {
  return new Promise((ok, ko) => {
    let s, fini = false;
    const fin = (f, v) => { if (fini) return; fini = true; clearTimeout(m); try { s?.close(); } catch { /* déjà fermé */ } f(v); };
    const m = setTimeout(() => fin(ko, new Error("délai dépassé")), delai);
    try { s = new WS(url); } catch (e) { return fin(ko, e instanceof Error ? e : new Error(String(e))); }
    s.onopen = () => { try { s.send(JSON.stringify({ ...params, id: 1, command })); } catch (e) { fin(ko, e instanceof Error ? e : new Error(String(e))); } };
    s.onmessage = (e) => {
      let j;
      try { j = JSON.parse(typeof e.data === "string" ? e.data : ""); } catch { return; }
      if (j?.id !== 1) return;
      fin(ok, j.status === "success" ? (j.result ?? {}) : { error: String(j.error ?? "erreur") });
    };
    s.onerror = () => fin(ko, new Error("connexion impossible"));
    s.onclose = () => fin(ko, new Error("connexion fermée"));
  });
}

/** échange avec GemWallet : rend { result, error } ; null si l'extension ne répond pas dans le délai */
export function demandeGem(type, payload, { w = globalThis, delai = 300_000 } = {}) {
  return new Promise((ok) => {
    const messageId = Date.now() + Math.random();
    let fini = false;
    const fin = (v) => { if (fini) return; fini = true; w.removeEventListener("message", ecoute); clearTimeout(m); ok(v); };
    // GemWallet répond avec « messagedId » (sic)
    const ecoute = (e) => { if (e.source === w && e.data?.source === "GEM_WALLET_MSG_RESPONSE" && (e.data.messagedId ?? e.data.messageId) === messageId) fin(e.data); };
    const m = setTimeout(() => fin(null), delai);
    w.addEventListener("message", ecoute);
    w.postMessage({ source: "GEM_WALLET_MSG_REQUEST", messageId, app: "gem-wallet", type, ...(payload === undefined ? {} : { payload }) }, w.location?.origin ?? "*");
  });
}
export async function gemPresent({ w = globalThis, delai = 1000 } = {}) {
  if (w.gemWallet === true) return true;
  const r = await demandeGem("REQUEST_IS_INSTALLED/V3", undefined, { w, delai });
  return r?.isInstalled === true;
}
