// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Tezos (TEST, Shadownet) : la note de sauvegarde passée en paramètre à un mini-contrat à nous, sans dépendance.
// Tezos n'a pas de mémo, et un compte ordinaire n'accepte que Unit : le contrat NoteAelora, une ligne de Michelson écrite
// à la main, reçoit des octets et ne fait rien (ni stockage qui grossit, ni opération émise) :
//   parameter bytes ; storage unit ; code { CDR ; NIL operation ; PAIR }
// Relu sans clé par l'API publique TzKT (paramètre des transactions vers le contrat). Signé par Temple, par son
// protocole de page (window.postMessage TEMPLE_PAGE_REQUEST / TEMPLE_PAGE_RESPONSE, comme @temple-wallet/dapp).

export const ID_CHAINE_SHADOWNET = "NetXsqzbfFenSTS";
export const SCRIPT_NOTE = [
  { prim: "parameter", args: [{ prim: "bytes" }] },
  { prim: "storage", args: [{ prim: "unit" }] },
  { prim: "code", args: [[{ prim: "CDR" }, { prim: "NIL", args: [{ prim: "operation" }] }, { prim: "PAIR" }]] },
];
export const STOCKAGE_NOTE = { prim: "Unit" };

export const hexDe = (o) => [...o].map((b) => b.toString(16).padStart(2, "0")).join("");
export const versHex = (texte) => hexDe(new TextEncoder().encode(texte));
export function deHex(h) {
  const t = String(h ?? "");
  if (t.length % 2 || /[^0-9a-f]/i.test(t)) return null;
  try { return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(t.match(/../g) ?? [], (x) => parseInt(x, 16))); } catch { return null; }
}
export const adresseTezos = (a) => /^tz[1-4][1-9A-HJ-NP-Za-km-z]{33}$/.test(String(a ?? ""));
export const contratTezos = (a) => /^KT1[1-9A-HJ-NP-Za-km-z]{33}$/.test(String(a ?? ""));

/** l'opération Temple (format des paramètres de Taquito) : appel du contrat avec les octets de la note, 0 tez */
export const operationNote = (contrat, texte) => [{ kind: "transaction", to: contrat, amount: 0, mutez: true, parameter: { entrypoint: "default", value: { bytes: versHex(texte) } } }];

/** une transaction rendue par TzKT → texte de la note, ou null */
export function lireNoteTezos(t, contrat, compte) {
  if (t?.type !== "transaction" || t.status !== "applied" || t.target?.address !== contrat || t.sender?.address !== compte) return null;
  if (t.parameter?.entrypoint !== "default" || typeof t.parameter.value !== "string") return null;
  return deHex(t.parameter.value);
}

/** échange avec Temple : renvoie le payload de la réponse, ou rejette avec le payload d'erreur (ex. "NOT_GRANTED") */
export function demandeTemple(payload, { w = globalThis, delai = 300_000 } = {}) {
  return new Promise((ok, ko) => {
    const reqId = "aelora-" + Math.random().toString(36).slice(2) + Date.now().toString(36);
    let fini = false;
    const fin = (f, v) => { if (fini) return; fini = true; w.removeEventListener("message", ecoute); clearTimeout(minuteur); f(v); };
    const ecoute = (e) => {
      if (e.source !== w || e.data?.reqId !== reqId) return;
      if (e.data.type === "TEMPLE_PAGE_RESPONSE") fin(ok, e.data.payload);
      else if (e.data.type === "TEMPLE_PAGE_ERROR_RESPONSE") fin(ko, Object.assign(new Error("Temple : " + JSON.stringify(e.data.payload).slice(0, 200)), { temple: e.data.payload }));
    };
    const minuteur = setTimeout(() => fin(ko, Object.assign(new Error("Temple n'a pas répondu"), { delai: true })), delai);
    w.addEventListener("message", ecoute);
    w.postMessage({ type: "TEMPLE_PAGE_REQUEST", payload, reqId }, "*");
  });
}
/** Temple est-il installé ? (PING → PONG en moins d'une demi-seconde) */
export function templePresent({ w = globalThis, delai = 500 } = {}) {
  return new Promise((ok) => {
    const ecoute = (e) => { if (e.source === w && e.data?.type === "TEMPLE_PAGE_RESPONSE" && e.data.payload === "PONG") { w.removeEventListener("message", ecoute); clearTimeout(m); ok(true); } };
    const m = setTimeout(() => { w.removeEventListener("message", ecoute); ok(false); }, delai);
    w.addEventListener("message", ecoute);
    w.postMessage({ type: "TEMPLE_PAGE_REQUEST", payload: "PING" }, "*");
  });
}
