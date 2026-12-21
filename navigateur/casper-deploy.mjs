// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Casper (réseau de TEST) sans bibliothèque : un « deploy » qui porte la note de sauvegarde en argument.
// Le programme exécuté (session) est un module wasm de 42 octets : une fonction « call » qui empile 1 puis le jette, et
// une page de mémoire (le moteur exige la section mémoire ; le réseau refuse un programme qui ne consomme aucun gaz :
// « Wasm consumed 0 gas »). Il ne lit rien, n'écrit rien : la note reste dans le deploy, signé par le compte du joueur,
// et le nœud la rend telle quelle (info_get_deploy). Gaz consommé : 630 motes ; payé : 2.5 CSPR, dont 75 % du
// non-consommé est rendu (≈ 0.63 CSPR de test par sauvegarde).
// Hachage BLAKE2b-256 (RFC 7693) et sérialisation « bytesrepr » de Casper écrits ici ; vérifiés contre casper-types
// (Deploy::is_valid) et le moteur d'exécution (essai hors du projet, ~/essai-casper-note).
// Le nœud n'envoie pas d'en-tête CORS : relaisCasper() sert au service de chaîne (registre/service.ts).

export const SESSION_NOTE = Uint8Array.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 5, 3, 1, 0, 1,
  7, 8, 1, 4, 0x63, 0x61, 0x6c, 0x6c, 0, 0, 0x0a, 7, 1, 5, 0, 0x41, 1, 0x1a, 0x0b]);
export const CLE_CASPER = /^(01[0-9a-f]{64}|02[0-9a-f]{66})$/;
export const HASH_CASPER = /^[0-9a-f]{64}$/;

// ── BLAKE2b, sortie de 32 octets, sans clé
const M64 = (1n << 64n) - 1n;
const IV = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4], [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5], [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]];
const rotr = (x, n) => ((x >> n) | (x << (64n - n))) & M64;
function compresser(h, bloc, t, dernier) {
  const m = [];
  for (let i = 0; i < 16; i++) { let w = 0n; for (let k = 7; k >= 0; k--) w = (w << 8n) | BigInt(bloc[i * 8 + k]); m.push(w); }
  const v = [...h, ...IV];
  v[12] ^= BigInt(t) & M64;
  if (dernier) v[14] ^= M64;
  const G = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & M64; v[d] = rotr(v[d] ^ v[a], 32n);
    v[c] = (v[c] + v[d]) & M64; v[b] = rotr(v[b] ^ v[c], 24n);
    v[a] = (v[a] + v[b] + y) & M64; v[d] = rotr(v[d] ^ v[a], 16n);
    v[c] = (v[c] + v[d]) & M64; v[b] = rotr(v[b] ^ v[c], 63n);
  };
  for (let r = 0; r < 12; r++) {
    const s = SIGMA[r % 10];
    G(0, 4, 8, 12, m[s[0]], m[s[1]]); G(1, 5, 9, 13, m[s[2]], m[s[3]]); G(2, 6, 10, 14, m[s[4]], m[s[5]]); G(3, 7, 11, 15, m[s[6]], m[s[7]]);
    G(0, 5, 10, 15, m[s[8]], m[s[9]]); G(1, 6, 11, 12, m[s[10]], m[s[11]]); G(2, 7, 8, 13, m[s[12]], m[s[13]]); G(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}
export function blake2b256(donnees) {
  const d = donnees instanceof Uint8Array ? donnees : Uint8Array.from(donnees);
  const h = [...IV];
  h[0] ^= 0x01010000n ^ 32n;
  const n = Math.max(1, Math.ceil(d.length / 128));
  for (let b = 0; b < n; b++) {
    const bloc = new Uint8Array(128);
    bloc.set(d.subarray(b * 128, b * 128 + 128));
    compresser(h, bloc, b === n - 1 ? d.length : (b + 1) * 128, b === n - 1);
  }
  const o = new Uint8Array(32);
  for (let i = 0; i < 4; i++) for (let k = 0; k < 8; k++) o[i * 8 + k] = Number((h[i] >> BigInt(8 * k)) & 0xffn);
  return o;
}

// ── bytesrepr
export const hex = (o) => [...o].map((x) => x.toString(16).padStart(2, "0")).join("");
export const deHex = (h) => Uint8Array.from(String(h).match(/../g) ?? [], (x) => parseInt(x, 16));
const u32 = (n) => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
const u64 = (n) => { let x = BigInt(n); const o = []; for (let i = 0; i < 8; i++) { o.push(Number(x & 0xffn)); x >>= 8n; } return o; };
const octets = (o) => [...u32(o.length), ...o];
const texte = (s) => octets([...new TextEncoder().encode(s)]);
/** U512 : longueur puis petit-boutien, sans zéros de tête */
export function u512(n) { let x = BigInt(n); const o = []; while (x > 0n) { o.push(Number(x & 0xffn)); x >>= 8n; } return [o.length, ...o]; }
const TYPES = { U512: 8, String: 10 };
const arg = (nom, type, valeur) => {
  const b = type === "U512" ? u512(valeur) : texte(valeur);
  return { nom, type, b, json: [nom, { cl_type: type, bytes: hex(b), parsed: type === "U512" ? String(valeur) : valeur }] };
};
const moduleBytes = (wasm, args) => [0, ...octets([...wasm]), ...u32(args.length), ...args.flatMap((a) => [...texte(a.nom), ...octets(a.b), TYPES[a.type]])];
const dureeJson = (ms) => (ms % 3600000 === 0 ? ms / 3600000 + "h" : ms % 60000 === 0 ? ms / 60000 + "m" : ms / 1000 + "s");

/**
 * Le deploy (format JSON du nœud et de Casper Wallet), sans signature.
 * { compte (clé publique hex), note, chaine ("casper-test"), paiement (motes), horodatage (ms), ttl (ms) } → { hash, deploy }
 */
export function construireDeploy({ compte, note, chaine, paiement = 2_500_000_000n, horodatage = Date.now(), ttl = 1_800_000, prixGaz = 1 }) {
  if (!CLE_CASPER.test(String(compte))) throw new Error("clé publique Casper invalide");
  if (!chaine) throw new Error("nom de chaîne manquant");
  const pay = [arg("amount", "U512", BigInt(paiement))], ses = [arg("note", "String", String(note))];
  const corps = blake2b256(Uint8Array.from([...moduleBytes(new Uint8Array(0), pay), ...moduleBytes(SESSION_NOTE, ses)]));
  const entete = [...deHex(compte), ...u64(horodatage), ...u64(ttl), ...u64(prixGaz), ...corps, ...u32(0), ...texte(chaine)];
  const hash = hex(blake2b256(Uint8Array.from(entete)));
  return {
    hash,
    deploy: {
      hash,
      header: { account: compte, timestamp: new Date(horodatage).toISOString(), ttl: dureeJson(ttl), gas_price: prixGaz, body_hash: hex(corps), dependencies: [], chain_name: chaine },
      payment: { ModuleBytes: { module_bytes: "", args: pay.map((a) => a.json) } },
      session: { ModuleBytes: { module_bytes: hex(SESSION_NOTE), args: ses.map((a) => a.json) } },
      approvals: [],
    },
  };
}
/** ajoute la signature (64 octets bruts, ou hex) : le préfixe d'algorithme est celui de la clé (01 ed25519, 02 secp256k1) */
export function signerDeploy(deploy, signature) {
  const signer = deploy.header.account;
  let s = typeof signature === "string" ? signature.toLowerCase().replace(/^0x/, "") : hex(signature);
  if (s.length === 130 && s.startsWith(signer.slice(0, 2))) s = s.slice(2); // déjà préfixée par l'algorithme
  if (!/^[0-9a-f]{128}$/.test(s)) throw new Error("signature Casper invalide");
  return { ...deploy, approvals: [{ signer, signature: signer.slice(0, 2) + s }] };
}
/** le message d'échec d'un deploy exécuté (info_get_deploy), ou "" */
export function erreurDuDeploy(r) {
  const res = r?.execution_info?.execution_result, v = res?.Version2 ?? res?.Version1 ?? res;
  return String(v?.error_message ?? v?.Failure?.error_message ?? "");
}
/** la note d'un deploy rendu par info_get_deploy, s'il vient de `compte`, est signé par lui et a réussi ; sinon null */
export function noteDuDeploy(r, compte) {
  const d = r?.deploy;
  if (!d || d.header?.account !== compte || !(d.approvals ?? []).some((a) => a.signer === compte)) return null;
  const res = r.execution_info?.execution_result;
  if (!res) return undefined; // pas encore exécuté
  const v = res.Version2 ?? res.Version1 ?? res;
  if (v.error_message || v.Failure) return null;
  const a = (d.session?.ModuleBytes?.args ?? []).find((x) => x?.[0] === "note");
  return typeof a?.[1]?.parsed === "string" ? a[1].parsed : null;
}

/**
 * Relais du service de chaîne : seulement quelques méthodes RPC, arguments vérifiés.
 * corps : { method, params } → { statut, donnees }
 */
export async function relaisCasper(base, corps, f = fetch) {
  const m = corps?.method, p = corps?.params;
  let params;
  if (m === "info_get_deploy" && HASH_CASPER.test(String(p?.deploy_hash))) params = { deploy_hash: String(p.deploy_hash), finalized_approvals: false };
  else if (m === "query_balance" && CLE_CASPER.test(String(p?.purse_identifier?.main_purse_under_public_key))) params = { purse_identifier: { main_purse_under_public_key: p.purse_identifier.main_purse_under_public_key } };
  else if (m === "account_put_deploy" && p?.deploy && typeof p.deploy === "object") {
    const d = p.deploy;
    if (!HASH_CASPER.test(String(d.hash)) || !CLE_CASPER.test(String(d.header?.account)) || d.header?.chain_name !== "casper-test") return { statut: 400, donnees: { erreur: "deploy" } };
    if (hex(SESSION_NOTE) !== d.session?.ModuleBytes?.module_bytes) return { statut: 400, donnees: { erreur: "session" } }; // seulement les notes
    params = { deploy: d };
  } else if (m === "info_get_status") params = [];
  else return { statut: 404, donnees: { erreur: "methode" } };
  const r = await f(base, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: m, params }) });
  if (!r.ok) return { statut: 502, donnees: { erreur: "reseau" } };
  return { statut: 200, donnees: await r.json() };
}
