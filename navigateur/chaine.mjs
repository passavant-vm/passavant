// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Sauvegarde sur une chaîne — module navigateur commun aux pages qui l'utilisent (sans dépendance).
// (Les clés localStorage « trilogie:* » et le préfixe « aelora » des notes sont le format v1 historique : les changer = nouvelle version.)
// Deux modes : « local » (par défaut : chaînes locales du service, comptes de test) et « réseau de test » (le registre
// déposé sur un vrai réseau de test — aujourd'hui Avalanche Fuji — appelé par le PORTEFEUILLE du joueur, MetaMask :
// le portefeuille signe et envoie, la fiche est rangée sous l'adresse réelle du joueur ; ni ce module ni le service ne
// voient de clé ni ne contactent le réseau eux-mêmes). « Principal » : prévu, désactivé.
//
// La sauvegarde complète reste dans le navigateur (ou dans un fichier). Sur la chaîne, seulement un « point de contrôle » :
// l'EMPREINTE (SHA-256 du contenu de l'emplacement, écrit en JSON canonique : clés triées) et une méta courte (jeu,
// emplacement, chapitre, version ; la date est celle de la chaîne), rattachées à l'adresse du joueur. Le contrat est le
// registre pivot registre/registre.ts ; il est tenu par le service local registre/service.ts
// (127.0.0.1:8094), qui sert aussi ce fichier : les jeux l'importent depuis le service, donc si le service n'est pas
// lancé, l'import échoue et le jeu le dit, sans rien bloquer.
//
// Ce module donne : l'empreinte canonique, l'identifiant local du joueur (un nom de compte de test, pas une clé), la
// chaîne choisie (commune aux trois jeux), les appels au service, et un panneau (DOM, au-dessus du jeu) :
// choisir la chaîne, « Enregistrer sur la chaîne », « Vérifier » (✓ identique / ✗ modifiée).
// Textes : tous dans TEXTES ci-dessous ; un jeu qui a une fonction t() la passe à regler({ t }) (clés « chaine.* »).
// Récit (facultatif, texte seulement) : un jeu peut raconter le geste dans son monde (o.recit : titre, intro, enregistrer,
// reussite, echec ; textes déjà traduits par le jeu). surFermeture reçoit { grave } (vrai si une inscription a réussi).

export const TEXTES = {
  titre: "⛓ Sauvegarde sur une chaîne",
  sousTitre: "Seule l'empreinte de la sauvegarde va sur la chaîne. La sauvegarde reste ici.",
  local: "Tout se passe sur cette machine : chaînes locales, comptes de test, aucun vrai jeton.",
  chaine: "Chaîne",
  emplacement: "Emplacement",
  vide: "vide",
  enregistrer: "Enregistrer sur la chaîne",
  verifier: "Vérifier",
  fermer: "Fermer",
  attente: "Un instant…",
  enCours: "Enregistrement en cours sur {chaine}… (cela peut prendre un moment)",
  enregistre: "✓ Enregistré sur {chaine} (inscription n°{numero}).",
  identique: "✓ Identique : la sauvegarde n'a pas changé depuis l'inscription sur {chaine}.",
  modifiee: "✗ Modifiée : la sauvegarde ne correspond plus à l'empreinte inscrite sur {chaine}.",
  ancienne: "✗ Modifiée : elle correspond à une inscription plus ancienne (n°{numero}) sur {chaine}.",
  absente: "Aucun point de contrôle sur {chaine} pour cet emplacement.",
  emplacementVide: "Cet emplacement est vide : rien à enregistrer.",
  horsLigne: "Le service de chaîne n'est pas lancé. Le jeu continue normalement. Pour l'activer : node registre/service.ts",
  indisponible: "Cette chaîne n'est pas disponible ici : {raison}",
  erreur: "Erreur : {message}",
  payant: "🔒 La sauvegarde sur une chaîne fait partie de la version complète.",
  compte: "Compte de test : {compte}",
  lente: "lente",
  chargement: "⛓ {chaine} : {etat}",
  etatIdentique: "✓ identique",
  etatModifiee: "✗ modifiée",
  etatAbsente: "pas de point de contrôle",
  etatNonVerifie: "non vérifié (service non lancé)",
  // ── réseaux réels (portefeuille du joueur)
  reseau: "Réseau",
  reseauLocal: "Local (cette machine)",
  reseauTest: "Test",
  reseauTestAucun: "Test (aucun registre déposé pour l'instant)",
  reseauPrincipal: "Principal (bientôt)",
  testAvert: "⚠ Réseau de TEST : jetons de test sans valeur. Ne donnez jamais votre phrase secrète (12 ou 24 mots) : le portefeuille ne la demande jamais pour signer.",
  connecter: "Connecter {portefeuille}",
  changerReseau: "Passer sur {chaine}",
  compteReseau: "Compte : {compte}",
  compteNonConnecte: "Portefeuille non connecté.",
  sansPortefeuille: "Aucun portefeuille {portefeuille} dans ce navigateur. Installez son extension, puis rechargez la page. Le jeu continue normalement.",
  refuse: "Refusé dans le portefeuille : rien n'a été envoyé.",
  mauvaisReseau: "Le portefeuille est sur un autre réseau. Cliquez « Passer sur {chaine} ».",
  mauvaisReseauManuel: "{portefeuille} est sur un autre réseau : choisissez le réseau de test ({chaine}) dans ses réglages, puis réessayez.",
  pasAssez: "Pas assez de {monnaie} de test pour les frais (environ {cout} {monnaie}). Des {monnaie} de test gratuits s'obtiennent sur un robinet (faucet) : {robinet}",
  preparation: "Préparation de l'inscription sur {chaine}…",
  signature: "Le portefeuille s'ouvre : vérifiez le réseau ({chaine}) et les frais (environ {cout} {monnaie}), puis confirmez.",
  moinsDe: "moins de",
  attenteTx: "Envoyée. En attente de confirmation sur {chaine}…\nTransaction : {hash}",
  confirme: "✓ Inscrit sur {chaine} (inscription n°{numero}).\nTransaction : {hash}",
  voirExplorateur: "voir dans l'explorateur ↗",
  refusChaine: "✗ Refusé par la chaîne : {message}",
  absentReseau: "Le registre n'est pas encore déposé sur {chaine}.",
  perime: "Le registre a changé depuis son dépôt sur {chaine} : il faut le redéposer (page /deployer du service).",
  delai: "Toujours en attente de confirmation. Regardez la transaction dans l'explorateur.",
  famillePasBranchee: "{chaine} : bientôt (portefeuille {portefeuille}).",
  etatNonConnecte: "non vérifié (portefeuille non connecté ou sur un autre réseau)",
  // ── signature personnelle gravée avec la sauvegarde
  maSignature: "Signature",
  signatureIndice: "facultative, {max} octets au plus",
  signatureAvert: "La signature est gravée telle quelle : publique et définitive. N'y mettez ni nom complet, ni e-mail, ni rien de personnel.",
  signatureLongue: "Signature trop longue : {octets} octets sur {max} (les accents et symboles comptent pour 2 à 4).",
  signatureGravee: "Signature gravée : « {signature} »",
};

let tExterne = null;
/** Un jeu qui a sa propre fonction de traduction la passe ici : t("chaine.enregistre", { chaine, numero }). */
export function regler({ t } = {}) { tExterne = typeof t === "function" ? t : null; }
export function texte(cle, p = {}) {
  let s = null;
  if (tExterne) { try { const r = tExterne("chaine." + cle, p); if (typeof r === "string" && r !== "chaine." + cle) s = r; } catch { /* texte français */ } }
  if (s == null) s = (TEXTES[cle] ?? cle).replace(/\{(\w+)\}/g, (m, k) => (k in p ? String(p[k]) : m));
  return s;
}

// ───────────────────────────── signature personnelle

/** octets UTF-8 au plus dans une signature (un mot de 32 octets sur la chaîne) */
export const SIGNATURE_MAX = 32;
const CLE_SIGNATURE = "aelora:signature";
const nettoyerSignature = (t) => String(t ?? "").normalize("NFC").replace(/\p{Cc}/gu, "").trim();
/** texte → « 0x » + 64 hexadécimaux (UTF-8 complété de zéros) ; vide → null ; trop long → erreur code signatureLongue */
export function encoderSignature(txt) {
  const t = nettoyerSignature(txt);
  if (!t) return null;
  const o = new TextEncoder().encode(t);
  if (o.length > SIGNATURE_MAX) throw Object.assign(new Error(texte("signatureLongue", { octets: o.length, max: SIGNATURE_MAX })), { code: "signatureLongue" });
  return "0x" + [...o].map((b) => b.toString(16).padStart(2, "0")).join("").padEnd(64, "0");
}
/** « 0x » + 64 hexadécimaux → texte (zéros de fin retirés) ; aucune signature → "" */
export function decoderSignature(hex) {
  const h = String(hex ?? "").replace(/^0x/i, "");
  if (!/^[0-9a-f]*$/i.test(h)) return "";
  const o = (h.match(/../g) ?? []).map((x) => parseInt(x, 16));
  while (o.length && o[o.length - 1] === 0) o.pop();
  return nettoyerSignature(new TextDecoder().decode(new Uint8Array(o)));
}
const signatureRetenue = () => { try { return stock()?.getItem(CLE_SIGNATURE) ?? ""; } catch { return ""; } };
const retenirSignature = (t) => { try { stock()?.setItem(CLE_SIGNATURE, t); } catch { /* rien */ } };

// ───────────────────────────── empreinte canonique

/** JSON canonique : clés d'objet triées, sans espaces ; undefined et fonctions omis (comme JSON.stringify). */
export function canonique(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map((x) => (x === undefined || typeof x === "function" ? "null" : canonique(x))).join(",") + "]";
  if (typeof v.toJSON === "function") return canonique(v.toJSON());
  return "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined && typeof v[k] !== "function").map((k) => JSON.stringify(k) + ":" + canonique(v[k])).join(",") + "}";
}

/**
 * Empreinte d'un emplacement : SHA-256 du JSON canonique, en « 0x » + 64 chiffres hexadécimaux.
 * Une chaîne de caractères est d'abord lue comme du JSON (c'est ainsi que les jeux rangent leurs emplacements) ;
 * si ce n'est pas du JSON, elle est hachée telle quelle.
 */
export async function empreinte(contenu) {
  let v = contenu;
  if (typeof contenu === "string") { try { v = JSON.parse(contenu); } catch { v = { texte: contenu }; } }
  const octets = new TextEncoder().encode(canonique(v));
  const h = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", octets));
  return "0x" + [...h].map((x) => x.toString(16).padStart(2, "0")).join("");
}

// ───────────────────────────── joueur et chaîne choisie (communs aux trois jeux : même origine)

const CLE_JOUEUR = "trilogie:chaine:joueur";
const CLE_CHOIX = "trilogie:chaine:choix";
const CLE_RESEAU = "trilogie:chaine:reseau"; // « local » (défaut) ou « testnet »
const CLE_CHOIX_RESEAU = "trilogie:chaine:choix-reseau"; // id du réseau réel choisi (« avalanche-fuji »)
const cleEtat = (jeu, n) => `trilogie:chaine:etat:${jeu}:${n}`;
const stock = () => { try { return globalThis.localStorage ?? null; } catch { return null; } };

/** Identifiant local du joueur : 12 caractères tirés au hasard, gardés dans le navigateur. Ce n'est PAS une clé : le service
 *  local en fait un compte de test. Avec un vrai réseau, c'est le portefeuille du joueur qui signera (voir SAUVEGARDE-CHAINE.md). */
export function idJoueur() {
  const s = stock();
  let id = s?.getItem(CLE_JOUEUR);
  if (!id || !/^[a-z0-9]{6,32}$/.test(id)) {
    const o = new Uint8Array(6); globalThis.crypto.getRandomValues(o);
    id = [...o].map((x) => x.toString(16).padStart(2, "0")).join("");
    try { s?.setItem(CLE_JOUEUR, id); } catch { /* stockage plein : identifiant de session */ }
  }
  return id;
}
export const chaineChoisie = () => stock()?.getItem(CLE_CHOIX) || "evm";
export const choisirChaine = (id) => { try { stock()?.setItem(CLE_CHOIX, id); } catch { /* rien */ } };
export const modeChoisi = () => (stock()?.getItem(CLE_RESEAU) === "testnet" ? "testnet" : "local");
export const choisirMode = (m) => { try { stock()?.setItem(CLE_RESEAU, m === "testnet" ? "testnet" : "local"); } catch { /* rien */ } };
const reseauChoisi = () => stock()?.getItem(CLE_CHOIX_RESEAU) || "";
const choisirReseau = (id) => { try { stock()?.setItem(CLE_CHOIX_RESEAU, id); } catch { /* rien */ } };
/** Dernier point de contrôle connu ici pour un emplacement : { chaine, empreinte, numero } (rappel local, la chaîne fait foi). */
export function dernierPoint(jeu, n) { try { return JSON.parse(stock()?.getItem(cleEtat(jeu, n)) ?? "null"); } catch { return null; } }
const noterPoint = (jeu, n, p) => { try { stock()?.setItem(cleEtat(jeu, n), JSON.stringify(p)); } catch { /* rien */ } };

// ───────────────────────────── appels au service local

/** Adresse du service : celle d'où ce module a été chargé ; à défaut, 127.0.0.1:8094. */
export let SERVICE = (() => { try { const u = new URL(import.meta.url); if (u.protocol.startsWith("http")) return u.origin; } catch { /* rien */ } return "http://127.0.0.1:8094"; })();
let modulesFamilles = {}, ethereumImpose;
/** Essais (et applications) : autre adresse de service ; modules de famille déjà chargés ({ evm: module }) ; fournisseur EIP-1193. */
export function reglerService(url, { modules, ethereum } = {}) { if (url) SERVICE = url; if (modules) modulesFamilles = modules; ethereumImpose = ethereum; artefactsCache = null; }

async function appel(chemin, corps, delai = 8000) {
  const c = new AbortController(), minuteur = setTimeout(() => c.abort(), delai);
  try {
    const r = await fetch(SERVICE + chemin, corps === undefined ? { signal: c.signal } : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(corps), signal: c.signal });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) return { erreur: j.erreur ?? `HTTP ${r.status}` };
    return j;
  } catch (e) {
    return { horsLigne: true, erreur: String(e?.message ?? e) };
  } finally { clearTimeout(minuteur); }
}

export const listeChaines = () => appel("/chaines");
/** p : { chaine, jeu ("seed" | "hunger" | "prism"), emplacement, contenu, chapitre, version } */
export async function enregistrer(p) {
  const e = await empreinte(p.contenu);
  const r = await appel("/enregistrer", { chaine: p.chaine, joueur: idJoueur(), jeu: p.jeu, emplacement: p.emplacement, empreinte: e, chapitre: p.chapitre | 0, version: p.version | 0, ...(p.signature ? { signature: p.signature } : {}) }, 30 * 60_000);
  if (r.ok) noterPoint(p.jeu, p.emplacement, { chaine: p.chaine, empreinte: e, numero: r.numero });
  return r;
}
export const lire = (p) => appel(`/lire?chaine=${encodeURIComponent(p.chaine)}&joueur=${idJoueur()}&jeu=${encodeURIComponent(p.jeu)}&emplacement=${p.emplacement | 0}`);
/** compare l'empreinte du contenu local à celle de la chaîne : { etat: "identique" | "modifiee" | "absente", ancienne?, fiche? } */
export async function verifier(p) {
  const e = await empreinte(p.contenu);
  return appel("/verifier", { chaine: p.chaine, joueur: idJoueur(), jeu: p.jeu, emplacement: p.emplacement, empreinte: e });
}

/** Au chargement d'un emplacement : une ligne d'état, ou "" si aucun point de contrôle n'est connu pour lui. */
export async function etatAuChargement({ jeu, emplacement, contenu }) {
  const d = dernierPoint(jeu, emplacement);
  if (!d?.chaine) return "";
  const nom = d.nomChaine ?? d.chaine;
  if (d.reseau && d.reseau !== "local") {
    const l = await listeReseaux();
    const reseau = l.reseaux.find((x) => x.id === d.chaine && x.deploiement);
    if (!reseau) return texte("chargement", { chaine: nom, etat: texte(l.horsLigne ? "etatNonVerifie" : "absentReseau", { chaine: nom }) });
    const r = await verifierReseau({ reseau, jeu, emplacement, contenu }, { demander: false });
    if (r.code === "refuse" || r.code === "mauvaisReseau" || r.code === "sansPortefeuille") return texte("chargement", { chaine: nom, etat: texte("etatNonConnecte") });
    if (r.erreur) return texte("chargement", { chaine: nom, etat: texte("erreur", { message: r.erreur }) });
    return texte("chargement", { chaine: nom, etat: texte(r.etat === "identique" ? "etatIdentique" : r.etat === "absente" ? "etatAbsente" : "etatModifiee") });
  }
  const r = await verifier({ chaine: d.chaine, jeu, emplacement, contenu });
  if (r.horsLigne) return texte("chargement", { chaine: nom, etat: texte("etatNonVerifie") });
  if (r.erreur) return texte("chargement", { chaine: nom, etat: texte("erreur", { message: r.erreur }) });
  return texte("chargement", { chaine: nom, etat: texte(r.etat === "identique" ? "etatIdentique" : r.etat === "absente" ? "etatAbsente" : "etatModifiee") });
}

// ───────────────────────────── réseaux réels : le portefeuille du joueur signe (famille EVM branchée)

/**
 * Un module navigateur par famille, servi par le service ; chacun exporte creerPortefeuille({ reseau, artefacts,
 * ethereum… }) avec la même interface (voir registre/evm-navigateur.mjs). Pour brancher une autre famille
 * (Solana/Phantom, Sui, Aptos…) : écrire son module, l'ajouter ici, ouvrir son réseau dans reseaux-catalogue.mjs.
 */
// Solana, NEAR, Cardano, Casper, TRON : pas de registre à lire (pas d'artefacts), une note signée par le joueur (memo-navigateur.mjs)
export const PORTEFEUILLES = { evm: { module: "/evm-navigateur.mjs", artefacts: "/registre-evm.json" },
  solana: { module: "/memo-navigateur.mjs" }, near: { module: "/memo-navigateur.mjs" }, cardano: { module: "/memo-navigateur.mjs" },
  casper: { module: "/memo-navigateur.mjs" }, tron: { module: "/memo-navigateur.mjs" }, ton: { module: "/memo-navigateur.mjs" },
  evmjournal: { module: "/memo-navigateur.mjs" }, bitcoin: { module: "/memo-navigateur.mjs" }, stellar: { module: "/memo-navigateur.mjs" }, algorand: { module: "/memo-navigateur.mjs" }, sui: { module: "/memo-navigateur.mjs" }, aptos: { module: "/memo-navigateur.mjs" }, cosmos: { module: "/memo-navigateur.mjs" }, starknet: { module: "/memo-navigateur.mjs" }, tezos: { module: "/memo-navigateur.mjs" }, xrpl: { module: "/memo-navigateur.mjs" } };
/** le nom court du portefeuille d'un réseau, pour les boutons et les messages */
export const nomPortefeuille = (reseau) => reseau?.portefeuilleCourt ?? (reseau?.famille === "evm" ? "MetaMask" : String(reseau?.portefeuille ?? "").split(" ")[0]);

let artefactsCache = null;
/** { reseaux: [...] } : catalogue des réseaux réels et dépôts notés (un service ancien sans cette route : liste vide). */
export async function listeReseaux() {
  const r = await appel("/reseaux");
  return Array.isArray(r.reseaux) ? r : { reseaux: [], ...r };
}
/** réseaux réels utilisables d'un mode : actifs, famille branchée, registre déposé */
export const reseauxUtilisables = (liste, mode = "testnet") => (liste ?? []).filter((r) => r.reseau === mode && r.actif && PORTEFEUILLES[r.famille] && r.deploiement);

async function moduleFamille(famille) {
  if (modulesFamilles[famille]) return modulesFamilles[famille];
  const f = PORTEFEUILLES[famille];
  if (!f) return null;
  return (modulesFamilles[famille] = await import(SERVICE + f.module));
}
export async function portefeuillePour(reseau) {
  const mod = await moduleFamille(reseau.famille);
  if (!mod) throw Object.assign(new Error("famille non branchée"), { code: "erreur" });
  if (PORTEFEUILLES[reseau.famille].artefacts && !artefactsCache?.[reseau.famille]) {
    const a = await appel(PORTEFEUILLES[reseau.famille].artefacts, undefined, 60_000);
    if (a.erreur) throw Object.assign(new Error(a.erreur), { code: a.horsLigne ? "horsLigne" : "erreur" });
    artefactsCache = { ...(artefactsCache ?? {}), [reseau.famille]: a };
  }
  return mod.creerPortefeuille({ reseau, artefacts: artefactsCache?.[reseau.famille] ?? null, ...(ethereumImpose ? { ethereum: ethereumImpose } : {}) });
}
const pointPour = (w, p, e) => ({ jeu: w.art.jeux[p.jeu], emplacement: p.emplacement | 0, empreinte: e, chapitre: p.chapitre | 0, version: p.version | 0, ...(p.signature ? { signature: p.signature } : {}) });
const echec = (e) => ({ erreur: String(e?.message ?? e).slice(0, 300), code: e?.code ?? "erreur", ...(e?.hash ? { hash: e.hash } : {}), ...(e?.cout != null ? { cout: e.cout } : {}), ...(e?.erreurChaine ? { erreurChaine: e.erreurChaine } : {}) });

/** p : { reseau (entrée de listeReseaux), jeu, emplacement, contenu, chapitre, version } ; surEtat(etat, infos) pendant l'envoi. */
export async function enregistrerReseau(p, surEtat = () => {}) {
  try {
    const w = await portefeuillePour(p.reseau);
    const e = await empreinte(p.contenu);
    // precedent : la dernière inscription notée ici (les familles sans historique lisible s'en servent ; EVM l'ignore)
    const r = await w.enregistrer(pointPour(w, p, e), surEtat, { precedent: dernierPoint(p.jeu, p.emplacement) });
    noterPoint(p.jeu, p.emplacement, { chaine: p.reseau.id, reseau: p.reseau.reseau, famille: p.reseau.famille, nomChaine: p.reseau.nom, adresse: r.compte, empreinte: e, numero: r.numero, tx: r.hash });
    return { ok: true, ...r, lien: r.lien, ...(p.signature ? { signature: p.signature } : {}) };
  } catch (e) { return echec(e); }
}
/** demander : ouvrir le portefeuille si besoin (faux au chargement d'une partie : rien ne s'ouvre tout seul). */
export async function verifierReseau(p, { demander = true } = {}) {
  try {
    const w = await portefeuillePour(p.reseau);
    const compte = await w.pret({ demander });
    const point = pointPour(w, p, await empreinte(p.contenu));
    const d = dernierPoint(p.jeu, p.emplacement);
    let r = await w.verifier(compte, point, { precedent: d });
    // juste après une gravure, le noeud du portefeuille peut avoir un bloc de retard : on relit quelques fois
    for (let essai = 0; r.etat === "absente" && d?.chaine === p.reseau.id && d?.adresse?.toLowerCase() === String(compte).toLowerCase() && essai < 8; essai++) {
      await new Promise((ok) => setTimeout(ok, 2000));
      r = await w.verifier(compte, point, { precedent: d });
    }
    return { ...r, compte };
  } catch (e) { return echec(e); }
}

// ───────────────────────────── le panneau

let panneauOuvert = null;
export const panneauVisible = () => !!panneauOuvert;
export function fermerPanneau() { panneauOuvert?.fermer(); }

/**
 * Ouvre le panneau au-dessus du jeu.
 * o : { jeu, nombre (emplacements, 5), emplacement (choisi au départ), contenu(n) → texte ou objet ou null,
 *       meta(n) → { chapitre, version }, resume(n) → texte court, debloque (accès complet ?), surFermeture() }
 */
export function ouvrirPanneau(o) {
  if (panneauOuvert) panneauOuvert.fermer();
  const doc = globalThis.document;
  const fond = doc.createElement("div");
  fond.setAttribute("data-chaine", "panneau");
  fond.style.cssText = "position:fixed;inset:0;z-index:9999;background:rgba(8,10,16,.72);display:flex;align-items:center;justify-content:center;font:14px system-ui,sans-serif;color:#eee";
  const boite = doc.createElement("div");
  boite.style.cssText = "background:#1b1f2a;border:2px solid #e2b24a;border-radius:10px;padding:16px 18px;width:min(560px,92vw);max-height:90vh;overflow:auto;box-shadow:0 8px 30px #000a";
  const el = (tag, css, txt) => { const x = doc.createElement(tag); if (css) x.style.cssText = css; if (txt != null) x.textContent = txt; return x; };
  const bouton = (txt) => { const b = el("button", "font:inherit;padding:6px 12px;margin:4px 6px 0 0;border-radius:6px;border:1px solid #e2b24a;background:#2b3142;color:#ffe9a8;cursor:pointer", txt); return b; };
  const recit = o.recit && typeof o.recit === "object" ? o.recit : null;
  if (recit?.titre) boite.append(el("div", "font-size:19px;font-weight:bold;color:#ffe9a8;font-style:italic;margin-bottom:6px", recit.titre));
  if (recit?.intro) boite.append(el("div", "white-space:pre-wrap;line-height:1.45;margin-bottom:10px;padding:8px 10px;border-left:3px solid #e2b24a;background:#232838;color:#f4ecd8", recit.intro));
  const note = el("div", "opacity:.6;font-size:12px;margin-bottom:10px", texte("local"));
  boite.append(el("div", "font-size:" + (recit ? "15px" : "18px") + ";font-weight:bold;color:#ffd879;margin-bottom:4px", texte("titre")), el("div", "opacity:.85;margin-bottom:2px", texte("sousTitre")), note);
  const ligne = (lab, champ) => { const l = el("label", "display:flex;align-items:center;gap:8px;margin:6px 0"); l.append(el("span", "min-width:110px;color:#c9c3a8", lab), champ); return l; };
  const selection = () => el("select", "font:inherit;flex:1;padding:4px;background:#0f121a;color:#eee;border:1px solid #556");
  const choixMode = selection(), choixChaine = selection(), choixEmp = selection();
  const option = (sel, valeur, txt, desactive = false) => { const op = el("option", null, txt); op.value = valeur; op.disabled = desactive; sel.append(op); return op; };
  option(choixMode, "local", texte("reseauLocal"));
  const opTest = option(choixMode, "testnet", texte("reseauTestAucun"), true);
  option(choixMode, "principal", texte("reseauPrincipal"), true);
  const nombre = o.nombre ?? 5;
  for (let n = 1; n <= nombre; n++) option(choixEmp, String(n), `${n} · ${o.contenu(n) == null ? texte("vide") : (o.resume?.(n) ?? "")}`);
  choixEmp.value = String(Math.min(nombre, Math.max(1, o.emplacement | 0 || 1)));
  const champSig = el("input", "font:inherit;flex:1;padding:4px;background:#0f121a;color:#eee;border:1px solid #556;min-width:0");
  champSig.type = "text"; champSig.maxLength = SIGNATURE_MAX; champSig.placeholder = texte("signatureIndice", { max: SIGNATURE_MAX }); champSig.value = signatureRetenue(); champSig.setAttribute("data-chaine", "signature");
  const compteur = el("span", "font-size:11px;opacity:.6;min-width:42px;text-align:right");
  const majCompteur = () => { const n = new TextEncoder().encode(nettoyerSignature(champSig.value)).length; compteur.textContent = `${n}/${SIGNATURE_MAX}`; compteur.style.color = n > SIGNATURE_MAX ? "#ff8a8a" : ""; };
  champSig.addEventListener("input", majCompteur); majCompteur();
  const ligneSig = ligne(texte("maSignature"), champSig); ligneSig.append(compteur);
  const avertSig = el("div", "font-size:11px;opacity:.7;margin:-2px 0 4px 118px;color:#ffd2b0", texte("signatureAvert"));
  boite.append(ligne(texte("reseau"), choixMode), ligne(texte("chaine"), choixChaine), ligne(texte("emplacement"), choixEmp), ligneSig, avertSig);
  const avert = el("div", "display:none;margin:6px 0;padding:6px 8px;border:2px solid #ff8a3a;border-radius:6px;background:#3a2412;color:#ffd2b0;font-size:12px", texte("testAvert"));
  const statut = el("div", "min-height:42px;margin:10px 0 4px;padding:8px;border-radius:6px;background:#0f121a;white-space:pre-wrap;word-break:break-word", texte("attente"));
  const compte = el("div", "font-size:11px;opacity:.55;margin-top:6px;word-break:break-all", texte("compte", { compte: "j" + idJoueur() }));
  const bEnr = bouton(recit?.enregistrer || texte("enregistrer")), bVer = bouton(texte("verifier")), bFer = bouton(texte("fermer"));
  const bCon = bouton(texte("connecter")), bRes = bouton("");
  bCon.style.display = bRes.style.display = "none";
  const actions = el("div", "margin-top:6px"); actions.append(bCon, bRes, bEnr, bVer, bFer);
  boite.append(avert, statut, actions, compte); fond.append(boite); doc.body.append(fond);
  let chaines = [], reseaux = [], occupe = false, grave = false;
  const mode = () => (choixMode.value === "testnet" ? "testnet" : "local");
  const reseauActuel = () => reseaux.find((r) => r.id === choixChaine.value) ?? null;
  const dire = (txt, coul = "#eee", lien) => {
    statut.textContent = txt; statut.style.color = coul;
    if (lien) { statut.append("\n"); const a = el("a", "color:#8cc8ff", texte("voirExplorateur")); a.href = lien; a.target = "_blank"; a.rel = "noopener noreferrer"; statut.append(a); }
  };
  const avecRecit = (txt, cle) => (recit?.[cle] ? txt + "\n\n" + recit[cle] : txt); // la phrase du monde sous le message technique
  const avecSig = (txt, r) => { const s = decoderSignature(r?.signature ?? r?.fiche?.signature); return s ? txt + "\n" + texte("signatureGravee", { signature: s }) : txt; };
  const nomDe = (id) => (mode() === "testnet" ? reseaux : chaines).find((c) => c.id === id)?.nom ?? id;
  const actif = () => {
    const liste = mode() === "testnet" ? reseaux : chaines;
    const ok = !occupe && liste.length > 0 && o.debloque !== false;
    bEnr.disabled = bVer.disabled = !ok; bEnr.style.opacity = bVer.style.opacity = ok ? "1" : ".45";
    bCon.disabled = bRes.disabled = occupe;
  };
  const fermer = () => { if (!fond.isConnected) return; fond.remove(); panneauOuvert = null; o.surFermeture?.({ grave }); };
  // le jeu n'entend pas les touches tant que le panneau a le focus (elles s'arrêtent au panneau) ; Échap le ferme
  fond.tabIndex = -1;
  fond.addEventListener("keydown", (e) => { e.stopPropagation(); if (e.key === "Escape") { e.preventDefault(); fermer(); } });
  for (const t of ["keyup", "keypress"]) fond.addEventListener(t, (e) => e.stopPropagation());
  bFer.onclick = fermer;
  fond.addEventListener("click", (e) => { if (e.target === fond) fermer(); });
  const p = () => ({ chaine: choixChaine.value, jeu: o.jeu, emplacement: Number(choixEmp.value) });
  const surReponse = (r, quoi) => {
    const chaine = nomDe(p().chaine);
    if (r.horsLigne) return dire(avecRecit(texte("horsLigne"), "echec"), "#ffb27a");
    if (r.erreur) return dire(avecRecit(texte("erreur", { message: r.erreur }), "echec"), "#ff8a8a");
    if (quoi === "enr") return dire(avecRecit(avecSig(texte("enregistre", { chaine, numero: r.numero }), r), "reussite"), "#9be89b");
    if (r.etat === "identique") return dire(avecSig(texte("identique", { chaine }), r), "#9be89b");
    if (r.etat === "absente") return dire(texte("absente", { chaine }), "#c9c3a8");
    if (r.ancienne) return dire(avecSig(texte("ancienne", { chaine, numero: r.ancienne }), r), "#ff8a8a");
    return dire(avecSig(texte("modifiee", { chaine }), r), "#ff8a8a");
  };
  // ── réseau réel : phrases selon l'état du portefeuille
  const infosReseau = (reseau, extra = {}) => ({ chaine: reseau.nom, monnaie: reseau.monnaie?.symbol ?? "", robinet: reseau.robinet || "—", portefeuille: nomPortefeuille(reseau), ...extra });
  // 5 décimales ; en dessous de 0.00001 (Fuji : ~0.0000000001 AVAX), « moins de 0.00001 » plutôt qu'un « 0.00000 » qui fait croire à des frais nuls
  const cout = (wei, reseau) => { if (wei == null) return "?"; const k = Number(reseau.monnaie?.decimals ?? 18), d = 10n ** BigInt(k), n = BigInt(wei); if (n > 0n && n * 100000n < d) return texte("moinsDe") + " 0.00001"; return `${n / d}.${(n % d).toString().padStart(k, "0").slice(0, 5)}`; };
  const lienDe = (reseau, quoi, v) => (!v ? undefined : reseau.lienTx && quoi === "tx" ? reseau.lienTx.replace("{tx}", v) : reseau.explorateur ? `${reseau.explorateur.replace(/\/$/, "")}/${quoi}/${v}` : undefined);
  const surReponseReseau = (r, quoi, reseau) => {
    const i = infosReseau(reseau);
    bRes.style.display = r.code === "mauvaisReseau" && !reseau.changementManuel ? "" : "none";
    if (r.code === "sansPortefeuille") return dire(texte("sansPortefeuille", i), "#ffb27a");
    if (r.code === "refuse") return dire(texte("refuse"), "#c9c3a8");
    if (r.code === "mauvaisReseau") return dire(texte(reseau.changementManuel ? "mauvaisReseauManuel" : "mauvaisReseau", i), "#ffb27a");
    if (r.code === "pasAssez") return dire(texte("pasAssez", { ...i, cout: cout(r.cout, reseau) }), "#ffb27a");
    if (r.code === "absent") return dire(texte("absentReseau", i), "#ffb27a");
    if (r.code === "perime") return dire(texte("perime", i), "#ffb27a");
    if (r.code === "delai") return dire(texte("delai"), "#ffe9a8", lienDe(reseau, "tx", r.hash));
    if (r.code === "chaine") return dire(avecRecit(texte("refusChaine", { message: r.erreurChaine ?? r.erreur }), "echec"), "#ff8a8a", lienDe(reseau, "tx", r.hash));
    if (r.code === "horsLigne") return dire(avecRecit(texte("horsLigne"), "echec"), "#ffb27a");
    if (r.erreur) return dire(avecRecit(texte("erreur", { message: r.erreur }), "echec"), "#ff8a8a", lienDe(reseau, "tx", r.hash));
    if (r.compte) compte.textContent = texte("compteReseau", { compte: r.compte });
    if (quoi === "enr") return dire(avecRecit(avecSig(texte("confirme", { ...i, numero: r.numero, hash: r.hash }), r), "reussite"), "#9be89b", r.lien);
    return surReponse(r, quoi);
  };
  const agir = async (quoi) => {
    if (o.debloque === false) return dire(texte("payant"), "#C9A0FF");
    const q = p(), contenu = o.contenu(q.emplacement);
    if (contenu == null) return dire(texte("emplacementVide"), "#c9c3a8");
    let signature = null;
    if (quoi === "enr") {
      try { signature = encoderSignature(champSig.value); } catch (e) { return dire(String(e?.message ?? e), "#ff8a8a"); }
      retenirSignature(nettoyerSignature(champSig.value));
    }
    const sig = signature ? { signature } : {};
    occupe = true; actif();
    try {
      if (mode() === "testnet") {
        const reseau = reseauActuel(); if (!reseau) return;
        choisirReseau(reseau.id);
        const i = infosReseau(reseau);
        dire(quoi === "enr" ? texte("preparation", i) : texte("attente"), "#ffe9a8");
        const surEtat = (etat, x = {}) => {
          if (!fond.isConnected) return;
          if (etat === "signature") dire(texte("signature", { ...i, cout: cout(x.cout, reseau) }), "#ffe9a8");
          if (etat === "attente") dire(texte("attenteTx", { ...i, hash: x.hash }), "#ffe9a8", x.lien);
        };
        const r = quoi === "enr" ? await enregistrerReseau({ reseau, jeu: q.jeu, emplacement: q.emplacement, contenu, ...(o.meta?.(q.emplacement) ?? {}), ...sig }, surEtat) : await verifierReseau({ reseau, jeu: q.jeu, emplacement: q.emplacement, contenu });
        if (quoi === "enr" && r.ok) grave = true;
        if (fond.isConnected) surReponseReseau(r, quoi, reseau);
        return;
      }
      choisirChaine(q.chaine);
      dire(quoi === "enr" ? texte("enCours", { chaine: nomDe(q.chaine) }) : texte("attente"), "#ffe9a8");
      const r = quoi === "enr" ? await enregistrer({ ...q, contenu, ...(o.meta?.(q.emplacement) ?? {}), ...sig }) : await verifier({ ...q, contenu });
      if (quoi === "enr" && r.ok) { grave = true; const d = dernierPoint(q.jeu, q.emplacement); if (d) noterPoint(q.jeu, q.emplacement, { ...d, nomChaine: nomDe(q.chaine) }); }
      if (fond.isConnected) surReponse(r, quoi);
    } finally { occupe = false; actif(); }
  };
  bEnr.onclick = () => agir("enr");
  bVer.onclick = () => agir("ver");
  // connecter le portefeuille / changer de réseau (seulement en mode réseau)
  const avecPortefeuille = async (f) => {
    const reseau = reseauActuel(); if (!reseau) return;
    occupe = true; actif();
    try {
      const w = await portefeuillePour(reseau);
      await f(w, reseau);
      const adr = await w.adresseSiConnecte();
      compte.textContent = adr ? texte("compteReseau", { compte: adr }) : texte("compteNonConnecte");
      const bon = adr ? await w.surLeBonReseau() : true;
      bRes.style.display = bon || reseau.changementManuel ? "none" : "";
      dire(bon ? "" : texte(reseau.changementManuel ? "mauvaisReseauManuel" : "mauvaisReseau", infosReseau(reseau)), bon ? "#eee" : "#ffb27a");
    } catch (e) { if (fond.isConnected) surReponseReseau({ erreur: String(e?.message ?? e), code: e?.code ?? "erreur" }, "ver", reseau); }
    finally { occupe = false; actif(); }
  };
  bCon.onclick = () => avecPortefeuille((w) => w.connecter());
  bRes.onclick = () => avecPortefeuille((w) => w.changerReseau());
  const remplirChaines = () => {
    choixChaine.textContent = "";
    const test = mode() === "testnet";
    for (const c of test ? reseaux : chaines) option(choixChaine, c.id, c.nom + (!test && c.lente ? ` (${texte("lente")})` : ""));
    const liste = test ? reseaux : chaines, voulu = test ? reseauChoisi() : chaineChoisie();
    choixChaine.value = liste.some((c) => c.id === voulu) ? voulu : (liste[0]?.id ?? "");
    note.textContent = test ? "" : texte("local");
    avert.style.display = test ? "" : "none";
    bCon.style.display = test ? "" : "none";
    bRes.style.display = "none";
    dire("", "#eee");
    majPortefeuille();
    actif();
  };
  // en mode réseau : le bouton, le compte et la présence du portefeuille du réseau choisi (MetaMask, Phantom, Meteor, Lace…)
  const majPortefeuille = () => {
    const r = mode() === "testnet" ? reseauActuel() : null;
    compte.textContent = r ? texte("compteNonConnecte") : texte("compte", { compte: "j" + idJoueur() });
    if (!r) return;
    bRes.textContent = texte("changerReseau", { chaine: r.nom });
    bCon.textContent = texte("connecter", infosReseau(r));
    portefeuillePour(r).then(async (w) => {
      if (!fond.isConnected || reseauActuel() !== r || mode() !== "testnet") return;
      if (!(r.famille === "evm" ? globalThis.ethereum || ethereumImpose : w.present())) return dire(texte("sansPortefeuille", infosReseau(r)), "#ffb27a");
      const adr = await w.adresseSiConnecte();
      if (adr && fond.isConnected && reseauActuel() === r) compte.textContent = texte("compteReseau", { compte: adr });
    }).catch(() => {});
  };
  choixMode.onchange = () => { choisirMode(choixMode.value); remplirChaines(); };
  choixChaine.onchange = () => {
    if (mode() === "testnet") { choisirReseau(choixChaine.value); bRes.style.display = "none"; dire("", "#eee"); majPortefeuille(); return; }
    choisirChaine(choixChaine.value); const c = chaines.find((x) => x.id === choixChaine.value); dire(c && !c.disponible ? texte("indisponible", { raison: c.raison ?? "" }) : "");
  };
  actif(); fond.focus();
  Promise.all([listeChaines(), listeReseaux()]).then(([r, rr]) => {
    if (!fond.isConnected) return;
    if (r.horsLigne || !Array.isArray(r.chaines)) { dire(avecRecit(r.horsLigne ? texte("horsLigne") : texte("erreur", { message: r.erreur ?? "?" }), "echec"), "#ffb27a"); return; }
    chaines = r.chaines.filter((c) => c.disponible);
    reseaux = reseauxUtilisables(rr.reseaux, "testnet");
    if (reseaux.length) { opTest.disabled = false; opTest.textContent = texte("reseauTest") + " : " + reseaux.map((x) => x.nom).join(", "); }
    choixMode.value = modeChoisi() === "testnet" && reseaux.length ? "testnet" : "local";
    remplirChaines();
    if (o.debloque === false) dire(texte("payant"), "#C9A0FF");
    actif(); choixChaine.focus();
  });
  panneauOuvert = { fermer };
  return panneauOuvert;
}
