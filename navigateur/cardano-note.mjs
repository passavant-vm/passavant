// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Cardano : portefeuille CIP-30, lectures Koios (directes ou par relais), pour les notes de sauvegarde (CIP-20).
// Aucun secret : le portefeuille signe chez l'utilisateur.

/** portefeuilles CIP-30 essayés, dans cet ordre (le premier présent sert) */
export const PORTEFEUILLES = ["lace", "eternl", "yoroi", "nami", "typhoncip30", "vespr", "nufi", "gerowallet", "begin"];
export const HASH = /^[0-9a-f]{64}$/;
export const adresseValide = (a) => typeof a === "string" && /^addr_test1[02-9ac-hj-np-z]{50,110}$/.test(a);

export class ErreurCardano extends Error {
  constructor(code, message, infos = {}) { super(message || code); this.code = code; Object.assign(this, infos); }
}
// Koios ne renvoie pas d'en-tête CORS : depuis un navigateur, on passe par le relais du service (« relais »/cardano/…)
export async function koios(c, chemin, corps, relais) {
  const r = await fetch((relais ? relais.replace(/\/+$/, "") + "/cardano" : c.koios) + chemin, corps ? { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(corps) } : { headers: { accept: "application/json" } });
  if (!r.ok) throw new ErreurCardano("reseau", "Koios : HTTP " + r.status);
  return r.json();
}
/**
 * Relais Koios côté serveur (service de chaîne) : Koios ne renvoie pas l'en-tête CORS qui laisserait
 * un navigateur lire ses réponses. Seulement des lectures publiques, arguments vérifiés : le dernier bloc, les paramètres
 * du protocole, l'état et le détail (entrées, métadonnées) de 5 transactions au plus, les transactions d'une adresse de test.
 * → { statut, donnees } ; base : l'API Koios (https://preprod.koios.rest/api/v1).
 */
export async function relaisKoios(base, methode, chemin, recherche, corps, f = fetch) {
  const hashes = (l) => (Array.isArray(l) ? l.map((x) => String(x).toLowerCase()).filter((x) => HASH.test(x)).slice(0, 5) : []);
  const refus = { statut: 400, donnees: { erreur: "commande" } };
  let cible, envoi = null;
  if (methode === "GET" && chemin === "/tip") cible = "/tip";
  else if (methode === "GET" && chemin === "/epoch_params") { const n = recherche?.get?.("_epoch_no") ?? ""; if (!/^\d{1,6}$/.test(n)) return { statut: 404, donnees: { erreur: "route" } }; cible = "/epoch_params?_epoch_no=" + n; }
  else if (methode === "POST" && chemin === "/tx_status") { const h = hashes(corps?._tx_hashes); if (!h.length) return refus; cible = chemin; envoi = { _tx_hashes: h }; }
  else if (methode === "POST" && chemin === "/tx_info") { const h = hashes(corps?._tx_hashes); if (!h.length) return refus; cible = chemin; envoi = { _tx_hashes: h, _inputs: true, _metadata: true }; }
  else if (methode === "POST" && chemin === "/address_txs") {
    const a = Array.isArray(corps?._addresses) ? corps._addresses.map(String).filter((x) => /^addr_test1[02-9ac-hj-np-z]{50,110}$/.test(x)).slice(0, 1) : [];
    if (!a.length) return refus; cible = chemin; envoi = { _addresses: a };
  } else return { statut: 404, donnees: { erreur: "route" } };
  const r = await f(base.replace(/\/+$/, "") + cible, envoi ? { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(envoi) } : { headers: { accept: "application/json" } });
  if (!r.ok) return { statut: 502, donnees: { erreur: "reseau" } };
  return { statut: 200, donnees: await r.json() };
}
/** le portefeuille CIP-30 présent dans ce navigateur : { id, nom, w } ou null */
export function portefeuille() {
  const ca = globalThis.cardano;
  if (!ca || typeof ca !== "object") return null;
  for (const id of PORTEFEUILLES) if (typeof ca[id]?.enable === "function") return { id, nom: ca[id].name || id, w: ca[id] };
  return null;
}
