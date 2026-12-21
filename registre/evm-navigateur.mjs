// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Famille EVM dans le NAVIGATEUR : le registre de sauvegardes appelé par le portefeuille du joueur (EIP-1193 :
// window.ethereum — MetaMask, Rabby, Core…). Sans dépendance.
//
// Règles : ce module ne fait AUCUNE requête réseau lui-même (pas de fetch) ; tout passe par `ethereum.request`, donc par
// le portefeuille, qui montre chaque transaction au joueur, la signe et l'envoie. Aucune clé n'est vue ici ni par le
// service. La fiche est rangée sous l'adresse réelle du joueur (msg.sender).
//
// Les octets à envoyer (interpréteur, programme, sélecteurs, numéros des points d'entrée, erreurs) viennent des
// « artefacts » préparés par le service (registre/evm.ts, GET /registre-evm.json).
//
// Même interface pour toutes les familles (voir PORTEFEUILLES dans navigateur/chaine.mjs) :
//   present() · connecter() · adresseSiConnecte() · surLeBonReseau() · changerReseau() · preparer(point)
//   · enregistrer(point, surEtat) · verifier(qui, point) · lien(quoi, valeur)

/** Codes rendus dans ErreurPortefeuille.code (le panneau les traduit en phrases). */
export const CODES = ["sansPortefeuille", "refuse", "mauvaisReseau", "pasAssez", "chaine", "absent", "delai", "perime", "erreur"];

export class ErreurPortefeuille extends Error {
  constructor(code, message, details = {}) {
    super(message || code);
    this.code = code;
    Object.assign(this, details);
  }
}

// ───────────────────────────── encodage (ABI à la main, sans bibliothèque)

const MASQUE = (1n << 256n) - 1n;
export const mot = (n) => (BigInt(n) & MASQUE).toString(16).padStart(64, "0");
const verif = (re, v, quoi) => { if (typeof v !== "string" || !re.test(v)) throw new ErreurPortefeuille("erreur", `${quoi} mal formé : ${String(v).slice(0, 80)}`); return v; };
const ADRESSE = /^0x[0-9a-fA-F]{40}$/;
const OCTETS32 = /^0x[0-9a-fA-F]{64}$/;
const HEXA = /^0x([0-9a-fA-F]{2})*$/;
const dynamique = (h) => { const d = verif(HEXA, h, "octets").slice(2); return mot(d.length / 2) + d.padEnd(Math.ceil(d.length / 64) * 64, "0"); };

/** Une valeur → mot de 32 octets selon sa sorte (adresse, entier, bytes32, booléen). */
export function motDe(sorte, v) {
  if (sorte === "address") return verif(ADRESSE, v, "adresse").slice(2).toLowerCase().padStart(64, "0");
  if (sorte === "bytes32") return verif(OCTETS32, v, "empreinte").slice(2).toLowerCase();
  if (sorte === "bool") return mot(v ? 1 : 0);
  if (sorte === "uint") { const n = BigInt(v); if (n < 0n) throw new ErreurPortefeuille("erreur", "entier négatif"); return mot(n); }
  throw new ErreurPortefeuille("erreur", `sorte inconnue : ${sorte}`);
}
export function valeurDe(sorte, hex) {
  const w = String(hex ?? "0x").replace(/^0x/, "").padStart(64, "0").slice(-64);
  if (sorte === "bytes32") return "0x" + w.toLowerCase();
  if (sorte === "address") return "0x" + w.slice(24).toLowerCase();
  if (sorte === "bool") return BigInt("0x" + w) !== 0n;
  return BigInt("0x" + w);
}

/** Arguments d'un point d'entrée du registre (un mot par paramètre, dans l'ordre du contrat). */
export function argumentsDe(art, entree, valeurs) {
  const e = art.programme.entrees[entree];
  if (!e) throw new ErreurPortefeuille("erreur", `point d'entrée inconnu : ${entree}`);
  return "0x" + e.params.map((p) => { if (valeurs[p.nom] === undefined) throw new ErreurPortefeuille("erreur", `${entree} : ${p.nom} manquant`); return motDe(p.sorte, valeurs[p.nom]); }).join("");
}
/** Données de `PivotHost.call(id, entree, args)`. */
export function donneesAppel(art, id, entree, valeurs) {
  const e = art.programme.entrees[entree];
  return art.selecteurs.call + mot(id) + mot(e.index) + mot(0x60) + dynamique(argumentsDe(art, entree, valeurs));
}
/** Données de `PivotHost.deploy(programme)`. */
export const donneesDepotProgramme = (art) => art.selecteurs.deploy + mot(0x20) + dynamique(art.programme.code);

/** Données de retour d'un refus → nom de l'erreur (BadSlot, NotFound…), ou null. */
export function nomErreur(art, donnees) {
  const d = typeof donnees === "string" && /^0x[0-9a-fA-F]{8}/.test(donnees) ? donnees.slice(2, 10).toLowerCase() : null;
  return d ? (art.erreurs[d] ?? `Revert(0x${d})`) : null;
}
/** Cherche des données de refus dans une erreur de portefeuille (les formes varient selon le portefeuille). */
export function donneesRefus(e) {
  const vus = new Set();
  const fouille = (x, prof) => {
    if (x == null || prof > 5) return null;
    if (typeof x === "string") return /^0x[0-9a-fA-F]{8,}$/.test(x) ? x : null;
    if (typeof x !== "object" || vus.has(x)) return null;
    vus.add(x);
    for (const k of ["data", "error", "originalError", "cause", "info"]) { const r = fouille(x[k], prof + 1); if (r) return r; }
    return null;
  };
  return fouille(e, 0) ?? (String(e?.message ?? "").match(/0x[0-9a-fA-F]{8,}/)?.[0] ?? null);
}

/** Montant en plus petite unité → texte décimal court (« 0.0123 »). */
export function montant(wei, decimales = 18, chiffres = 5) {
  const n = BigInt(wei), base = 10n ** BigInt(decimales);
  const ent = n / base, frac = (n % base).toString().padStart(decimales, "0").slice(0, chiffres).replace(/0+$/, "");
  return frac ? `${ent}.${frac}` : String(ent);
}
const hexa = (n) => "0x" + BigInt(n).toString(16);
const attendre = (ms) => new Promise((ok) => setTimeout(ok, ms));

// Plusieurs portefeuilles peuvent se disputer window.ethereum (Phantom se presente comme MetaMask, sans Fuji).
// EIP-6963 : chaque portefeuille s'annonce ; on prefere le vrai MetaMask, sinon window.ethereum.
const annonces = new Map();
if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("eip6963:announceProvider", (e) => { const d = e?.detail; if (d?.info?.rdns && d.provider) annonces.set(d.info.rdns, d.provider); });
  window.dispatchEvent(new Event("eip6963:requestProvider"));
}
export function fournisseurPrefere() { return annonces.get("io.metamask") ?? globalThis.ethereum ?? null; }

// ───────────────────────────── le portefeuille

/**
 * reseau : une entrée du catalogue (registre/reseaux-catalogue.mjs), avec `deploiement` (reseaux.json) pour
 * appeler le registre. art : les artefacts EVM. ethereum : le fournisseur EIP-1193 (par défaut window.ethereum).
 */
export class PortefeuilleEvm {
  constructor({ reseau, artefacts, ethereum, pas = 2000, delai = 15 * 60_000 }) {
    this.reseau = reseau;
    this.art = artefacts;
    this._eth = ethereum ?? null; // impose par l'appelant ; sinon fournisseurPrefere() a chaque appel
    this.pas = pas;
    this.delai = delai;
    this.compte = null;
  }
  get eth() { return this._eth ?? fournisseurPrefere(); }
  static present(ethereum = fournisseurPrefere()) { return !!ethereum && typeof ethereum.request === "function"; }
  present() { return PortefeuilleEvm.present(this.eth); }

  async demander(method, params) {
    if (!this.present()) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille dans ce navigateur");
    try {
      return await this.eth.request(params === undefined ? { method } : { method, params });
    } catch (e) {
      if (e?.code === 4001 || e?.code === "ACTION_REJECTED") throw new ErreurPortefeuille("refuse", "refusé dans le portefeuille");
      throw e;
    }
  }

  /** Demande l'accès au compte (fenêtre du portefeuille). */
  async connecter() {
    const l = await this.demander("eth_requestAccounts");
    if (!Array.isArray(l) || !l[0]) throw new ErreurPortefeuille("refuse", "aucun compte autorisé");
    return (this.compte = String(l[0]).toLowerCase());
  }
  /** Le compte déjà autorisé, sans rien demander (null sinon). */
  async adresseSiConnecte() {
    if (!this.present()) return null;
    const l = await this.demander("eth_accounts").catch(() => []);
    return (this.compte = Array.isArray(l) && l[0] ? String(l[0]).toLowerCase() : null);
  }
  async numeroChaine() { return Number(BigInt(await this.demander("eth_chainId"))); }
  async surLeBonReseau() { return (await this.numeroChaine()) === this.reseau.chainId; }

  /** Demande au portefeuille de passer sur ce réseau ; s'il ne le connaît pas, le lui propose (nom, monnaie, RPC, explorateur). */
  async changerReseau() {
    const chainId = hexa(this.reseau.chainId);
    try {
      await this.demander("wallet_switchEthereumChain", [{ chainId }]);
    } catch (e) {
      const code = e?.code ?? e?.data?.originalError?.code;
      if (code !== 4902 && !/Unrecognized chain|not been added/i.test(String(e?.message))) throw e;
      await this.demander("wallet_addEthereumChain", [{ chainId, chainName: this.reseau.nomChaine ?? this.reseau.nom, nativeCurrency: this.reseau.monnaie, rpcUrls: this.reseau.rpc, blockExplorerUrls: [this.reseau.explorateur] }]);
    }
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", "le portefeuille est resté sur un autre réseau");
  }

  lien(quoi, valeur) { return this.reseau.explorateur ? `${this.reseau.explorateur.replace(/\/$/, "")}/${quoi}/${valeur}` : ""; }

  async pret({ demander = true } = {}) {
    if (!this.present()) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille dans ce navigateur");
    const compte = demander ? await this.connecter() : await this.adresseSiConnecte();
    if (!compte) throw new ErreurPortefeuille("refuse", "portefeuille non connecté");
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", `le portefeuille n'est pas sur ${this.reseau.nom}`);
    return compte;
  }

  dep() {
    const d = this.reseau.deploiement;
    if (!d?.registre) throw new ErreurPortefeuille("absent", `registre pas encore déposé sur ${this.reseau.nom}`);
    if (d.empreinteProgramme && d.empreinteProgramme !== this.art.programme.empreinte) throw new ErreurPortefeuille("perime", "le registre a changé depuis son dépôt");
    return d;
  }

  /** Simule un appel (eth_call) ; un refus du registre devient ErreurPortefeuille("chaine", nom). */
  async simuler(tx) {
    try {
      return await this.demander("eth_call", [tx, "latest"]);
    } catch (e) {
      if (e instanceof ErreurPortefeuille) throw e;
      const nom = nomErreur(this.art, donneesRefus(e));
      throw new ErreurPortefeuille("chaine", nom ?? String(e?.message ?? e).slice(0, 160), { erreurChaine: nom });
    }
  }

  /** Lecture d'un point d'entrée en lecture seule (lire, nombre, verifier, ancienne). */
  async lecture(entree, valeurs) {
    const d = this.dep();
    const r = await this.simuler({ to: d.registre, data: donneesAppel(this.art, d.programme, entree, valeurs) });
    return valeurDe(this.art.programme.entrees[entree].retour, r);
  }

  async coutEtSolde(tx, compte) {
    let gaz;
    try {
      gaz = BigInt(await this.demander("eth_estimateGas", [tx]));
    } catch (e) {
      if (e instanceof ErreurPortefeuille) throw e;
      const nom = nomErreur(this.art, donneesRefus(e));
      if (nom) throw new ErreurPortefeuille("chaine", nom, { erreurChaine: nom });
      if (/insufficient funds|exceeds balance/i.test(String(e?.message))) throw new ErreurPortefeuille("pasAssez", "pas assez de monnaie pour les frais", { cout: null, solde: null });
      throw e;
    }
    gaz = (gaz * 13n) / 10n; // marge, comme src/evm-anchor.ts
    const prix = BigInt(await this.demander("eth_gasPrice"));
    const solde = BigInt(await this.demander("eth_getBalance", [compte, "latest"]));
    const cout = gaz * prix;
    return { gaz, prix, cout, solde, assez: solde >= cout };
  }

  /** Avant d'enregistrer : simulation, coût estimé, solde. point : { jeu (numéro), emplacement, empreinte, chapitre, version } */
  async preparer(point, compte) {
    const d = this.dep();
    const avecSig = this.art.programme.entrees.enregistrer?.params.some((x) => x.nom === "signature") ? { signature: "0x" + "0".repeat(64), ...point } : point; // sans signature : vide
    const tx = { from: compte, to: d.registre, data: donneesAppel(this.art, d.programme, "enregistrer", avecSig) };
    await this.simuler(tx);
    return { tx, ...(await this.coutEtSolde(tx, compte)) };
  }

  async envoyer(tx, gaz) {
    const hash = await this.demander("eth_sendTransaction", [{ ...tx, gas: hexa(gaz) }]);
    if (!/^0x[0-9a-fA-F]{64}$/.test(String(hash))) throw new ErreurPortefeuille("erreur", "réponse du portefeuille illisible");
    return String(hash);
  }
  async recu(hash) {
    const fin = Date.now() + this.delai;
    for (;;) {
      const r = await this.demander("eth_getTransactionReceipt", [hash]).catch((e) => { if (e instanceof ErreurPortefeuille) throw e; return null; });
      if (r && r.blockNumber) {
        if (BigInt(r.status ?? "0x1") !== 1n) throw new ErreurPortefeuille("chaine", "transaction refusée par la chaîne", { hash });
        return r;
      }
      if (Date.now() > fin) throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
      await attendre(this.pas);
    }
  }

  /**
   * Inscrit un point de contrôle. surEtat(etat, infos) : « connexion », « reseau », « preparation », « signature »
   * (le portefeuille attend le joueur), « attente » ({ hash, lien }), puis la promesse rend { numero, hash, lien, compte, bloc }.
   */
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    surEtat("preparation");
    const p = await this.preparer(point, compte);
    if (!p.assez) throw new ErreurPortefeuille("pasAssez", "pas assez de monnaie pour les frais", { cout: p.cout, solde: p.solde });
    surEtat("signature", { cout: p.cout });
    const hash = await this.envoyer(p.tx, p.gaz);
    surEtat("attente", { hash, lien: this.lien("tx", hash) });
    const r = await this.recu(hash);
    const d = this.dep();
    let numero = null;
    for (const l of r.logs ?? []) {
      if (String(l.address).toLowerCase() !== d.registre.toLowerCase() || String(l.topics?.[0]).toLowerCase() !== this.art.programme.evenements.Inscrite) continue;
      if (BigInt(l.topics[1]) !== BigInt(d.programme)) continue;
      numero = Number(valeurDe("uint", "0x" + String(l.data).slice(2 + 64 * 4, 2 + 64 * 5)));
    }
    if (numero == null) numero = Number(await this.lecture("nombre", { qui: compte, jeu: point.jeu, emplacement: point.emplacement }));
    return { numero, hash, lien: this.lien("tx", hash), compte, bloc: Number(BigInt(r.blockNumber)) };
  }

  /** { etat: "identique" | "modifiee" | "absente", ancienne?, nombre } pour l'empreinte donnée, lue sur la chaîne. */
  async verifier(qui, point) {
    const lieu = { qui, jeu: point.jeu, emplacement: point.emplacement };
    const nombre = Number(await this.lecture("nombre", lieu));
    if (nombre === 0) return { etat: "absente", nombre };
    // la signature de la dernière inscription (registre sans signature : rien)
    const sig = this.art.programme.entrees.signature ? await this.lecture("signature", lieu).catch(() => null) : null;
    const s = sig && !/^0x0*$/i.test(sig) ? { signature: sig } : {};
    if (await this.lecture("verifier", { ...lieu, empreinte: point.empreinte })) return { etat: "identique", nombre, ...s };
    // une inscription plus ancienne ? (l'anneau en garde 8)
    for (let k = nombre - 1; k >= Math.max(1, nombre - 7); k--) {
      const e = await this.lecture("ancienne", { ...lieu, numero: k }).catch(() => null);
      if (e && e.toLowerCase() === point.empreinte.toLowerCase()) return { etat: "modifiee", ancienne: k, nombre, ...s };
    }
    return { etat: "modifiee", nombre, ...s };
  }

  // ───────────── dépôt (page /deployer) : l'interpréteur, puis le registre dedans

  async estimerInterpreteur(compte) { return this.coutEtSolde({ from: compte, data: this.art.interpreteur.creation }, compte); }

  /** Dépose l'interpréteur PivotHost : { hash, adresse, bloc } */
  async deposerInterpreteur(compte, surEtat = () => {}) {
    const e = await this.estimerInterpreteur(compte);
    if (!e.assez) throw new ErreurPortefeuille("pasAssez", "pas assez de monnaie pour le dépôt", e);
    surEtat("signature", e);
    const hash = await this.envoyer({ from: compte, data: this.art.interpreteur.creation }, e.gaz);
    surEtat("attente", { hash, lien: this.lien("tx", hash) });
    const r = await this.recu(hash);
    if (!r.contractAddress) throw new ErreurPortefeuille("chaine", "pas d'adresse de contrat dans le reçu", { hash });
    // Le noeud du portefeuille peut avoir un bloc de retard sur le recu : on relit le code quelques fois avant de conclure.
    let code = "0x";
    for (let essai = 0; essai < 15; essai++) {
      code = await this.demander("eth_getCode", [r.contractAddress, "latest"]).catch((e) => { if (e instanceof ErreurPortefeuille) throw e; return "0x"; });
      if (code && code !== "0x") break;
      await attendre(this.pas);
    }
    if (!code || code === "0x") throw new ErreurPortefeuille("chaine", "aucun code à l'adresse de l'interpréteur", { hash });
    return { hash, adresse: String(r.contractAddress).toLowerCase(), bloc: Number(BigInt(r.blockNumber)) };
  }

  /** Dépose le registre dans l'interpréteur `hote` : { hash, id, bloc } */
  async deposerProgramme(compte, hote, surEtat = () => {}) {
    const tx = { from: compte, to: hote, data: donneesDepotProgramme(this.art) };
    const prevu = valeurDe("uint", await this.simuler(tx));
    const e = await this.coutEtSolde(tx, compte);
    if (!e.assez) throw new ErreurPortefeuille("pasAssez", "pas assez de monnaie pour le dépôt", e);
    surEtat("signature", e);
    const hash = await this.envoyer(tx, e.gaz);
    surEtat("attente", { hash, lien: this.lien("tx", hash) });
    const r = await this.recu(hash);
    let id = null;
    for (const l of r.logs ?? []) if (String(l.address).toLowerCase() === hote.toLowerCase() && String(l.topics?.[0]).toLowerCase() === this.art.evenementsHote.ProgramDeployed) id = BigInt(l.topics[1]);
    return { hash, id: String(id ?? prevu), bloc: Number(BigInt(r.blockNumber)) };
  }
}

/** Fabrique commune à toutes les familles (même signature dans chaque module navigateur). */
export const creerPortefeuille = (o) => new PortefeuilleEvm(o);
