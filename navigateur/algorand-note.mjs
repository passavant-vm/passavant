// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Algorand (TEST) : la note de sauvegarde dans le champ « note » d'un paiement de 0 ALGO du joueur à lui-même, sans dépendance.
// La transaction est encodée ici en msgpack canonique (clés triées, champs vides omis, entiers au plus court), comme
// l'attend Algorand ; rien ne bouge sur le compte, seuls les frais partent (0.001 ALGO). La note reste lisible sans clé
// par l'indexeur (/v2/accounts/<compte>/transactions?note-prefix=…).
// Signée par Lute (lute.app) : sa fenêtre web (window.open + postMessage, origine vérifiée) ou son extension
// (CustomEvent « lute-connect »), protocole réécrit ici d'après le paquet lute-connect.

export const GENESE_TEST = { id: "testnet-v1.0", hash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=" };
export const BASE_LUTE = "https://lute.app";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** adresse Algorand (58 caractères base32 : clé de 32 octets + 4 octets de contrôle) → clé publique, ou null.
 *  La somme de contrôle (SHA-512/256) n'est pas recalculée : l'adresse vient du portefeuille. */
export function cleDAdresse(a) {
  const t = String(a ?? "");
  if (!/^[A-Z2-7]{58}$/.test(t)) return null;
  const o = [];
  let acc = 0, n = 0;
  for (const c of t) { acc = ((acc << 5) | B32.indexOf(c)) & 0xffff; n += 5; if (n >= 8) { n -= 8; o.push((acc >> n) & 0xff); } }
  return o.length === 36 ? Uint8Array.from(o.slice(0, 32)) : null;
}
/** octets → base32 sans bourrage (pour les essais : adresse d'une clé suivie de 4 octets de contrôle) */
export function base32(octets) {
  let s = "", acc = 0, n = 0;
  for (const b of octets) { acc = ((acc << 8) | b) & 0xffff; n += 8; while (n >= 5) { n -= 5; s += B32[(acc >> n) & 31]; } }
  if (n > 0) s += B32[(acc << (5 - n)) & 31];
  return s;
}
export const base64 = (o) => { let s = ""; for (const b of o) s += String.fromCharCode(b); return btoa(s); };
export const deBase64 = (s) => Uint8Array.from(atob(String(s ?? "")), (c) => c.charCodeAt(0));

// ── msgpack canonique (le sous-ensemble utile) ──
function entier(v) {
  const n = BigInt(v);
  if (n < 0n) throw new Error("entier négatif");
  if (n < 128n) return [Number(n)];
  if (n < 256n) return [0xcc, Number(n)];
  if (n < 65536n) return [0xcd, Number(n >> 8n), Number(n & 255n)];
  const taille = n < 1n << 32n ? 4 : 8;
  return [taille === 4 ? 0xce : 0xcf, ...Array.from({ length: taille }, (_, i) => Number((n >> BigInt(8 * (taille - 1 - i))) & 255n))];
}
function texte(s) {
  const o = new TextEncoder().encode(s);
  if (o.length < 32) return [0xa0 | o.length, ...o];
  if (o.length < 256) return [0xd9, o.length, ...o];
  throw new Error("texte trop long");
}
function binaire(o) {
  if (o.length < 256) return [0xc4, o.length, ...o];
  if (o.length < 65536) return [0xc5, o.length >> 8, o.length & 255, ...o];
  throw new Error("binaire trop long");
}

/** paiement de 0 ALGO de cle à cle, avec la note ; rend les octets msgpack de la transaction (non signée) */
export function transactionNote({ cle, frais, premier, dernier, geneseId = GENESE_TEST.id, geneseHash = GENESE_TEST.hash, note }) {
  const gh = typeof geneseHash === "string" ? deBase64(geneseHash) : geneseHash;
  const n = typeof note === "string" ? new TextEncoder().encode(note) : note;
  if (cle?.length !== 32 || gh.length !== 32) throw new Error("clé ou genèse invalide");
  if (n.length < 1 || n.length > 1024) throw new Error("note de 1 à 1024 octets");
  // ordre alphabétique des clés ; « amt » (0) est omis
  const champs = [["fee", entier(frais)], ["fv", entier(premier)], ["gen", texte(geneseId)], ["gh", binaire(gh)], ["lv", entier(dernier)],
    ["note", binaire(n)], ["rcv", binaire(cle)], ["snd", binaire(cle)], ["type", texte("pay")]];
  return Uint8Array.from([0x80 | champs.length, ...champs.flatMap(([k, v]) => [...texte(k), ...v])]);
}

/** Ouvre Lute tout de suite (à faire pendant le clic du joueur, sinon le navigateur bloque la fenêtre).
 *  chemin : "/connect" ou "/sign". Rend { envoyer(message) → Promise, fermer() }.
 *  envoyer : message posté quand Lute dit « ready » ; résout addrs (connect) ou txns (signed).
 *  Erreurs : Error avec code (4100 fenêtre fermée / annulé, 4300 erreur Lute, "bloquee", "delai"). */
export function sessionLute(chemin, { base = BASE_LUTE, w = globalThis, delai = 300_000, nom } = {}) {
  const ext = !!w.lute;
  const erreur = (code, message) => Object.assign(new Error(message), { code });
  let fen = null;
  if (!ext) {
    const largeur = 500, hauteur = 750;
    const left = Math.round((w.screenX ?? 0) + ((w.outerWidth ?? largeur) - largeur) / 2), top = Math.round((w.screenY ?? 0) + ((w.outerHeight ?? hauteur) - hauteur) / 2);
    fen = w.open(base + chemin, nom ?? (w.document?.title || "Aelora"), `width=${largeur},height=${hauteur},left=${left},top=${top}`);
    if (!fen) throw erreur("bloquee", "fenêtre Lute bloquée par le navigateur");
  }
  let message = null, pret = ext, finir = null, attente = null;
  const nettoyer = [];
  const resultat = new Promise((ok, ko) => { finir = { ok, ko }; });
  resultat.catch(() => {}); // une fermeture avant envoyer() ne doit pas faire de rejet non traité
  const terminer = (f, v) => { for (const n of nettoyer.splice(0)) n(); f(v); };
  const poster = () => { if (pret && message && fen) fen.postMessage(message, base); };
  const traiter = (d) => {
    switch (d?.action) {
      case "ready": pret = true; poster(); break;
      case "connect": terminer(finir.ok, d.addrs ?? []); break;
      case "signed": terminer(finir.ok, d.txns ?? []); break;
      case "error": terminer(finir.ko, erreur(d.code || 4300, String(d.message ?? "erreur Lute"))); break;
      case "close": terminer(finir.ko, erreur(4100, "Opération annulée")); break;
    }
  };
  if (ext) {
    const f = (e) => traiter(e.detail);
    const types = chemin === "/connect" ? ["connect-response"] : ["sign-txns-response"];
    for (const t of types) { w.addEventListener(t, f); nettoyer.push(() => w.removeEventListener(t, f)); }
  } else {
    const f = (e) => { if (e.origin !== base || e.source !== fen) return; traiter(e.data); };
    w.addEventListener("message", f); nettoyer.push(() => w.removeEventListener("message", f));
    // fenêtre fermée sans message : on ne reste pas suspendu
    const t = setInterval(() => { if (fen.closed) terminer(finir.ko, erreur(4100, "fenêtre Lute fermée")); }, 700);
    nettoyer.push(() => clearInterval(t));
  }
  return {
    envoyer(m) {
      message = m;
      if (ext) w.dispatchEvent(new w.CustomEvent("lute-connect", { detail: m.action === "network" ? { action: "connect", genesisID: m.genesisID } : m }));
      else poster();
      attente = setTimeout(() => terminer(finir.ko, erreur("delai", "Lute n'a pas répondu")), delai);
      nettoyer.push(() => clearTimeout(attente));
      return resultat;
    },
    fermer() { for (const n of nettoyer.splice(0)) n(); try { fen?.close(); } catch {} },
  };
}
