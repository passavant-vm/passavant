// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// La sauvegarde sur chaîne pour les réseaux sans registre EVM : Solana, NEAR, Cardano, Casper, TRON, TON, Sepolia, Bitcoin Signet et Stellar (TEST).
// Au lieu d'un contrat qui range les empreintes, une petite transaction du joueur porte une note :
//   aelora:sauve:1:<jeu>:<emplacement>:<chapitre>:<empreinte, 64 hex>[:<signature, 64 hex>]
//   · Solana : programme Memo (aucun virement ; seuls les frais, ~0.0001 SOL avec la priorité que Phantom ajoute) ;
//   · NEAR : appel « inscrire » du contrat du journal (registre/near-journal.mjs), qui recopie la note dans le
//     journal (logs) de la transaction, sans rien stocker ;
//   · Cardano : métadonnée CIP-20 (étiquette 674), sur un envoi de 1.5 ADA du joueur à lui-même (seuls les frais partent) ;
//   · Casper : argument « note » d'un deploy dont le programme ne fait rien (casper-deploy.mjs), signé dans Casper Wallet ;
//   · TRON : champ « data » (mémo) d'un virement de 1 sun vers l'adresse journal (TRON refuse un virement à soi-même) ;
//     le réseau prend 1 TRX de frais de mémo. Signé dans TronLink, avec le TronWeb qu'il injecte dans la page ;
//   · TON : commentaire d'un envoi de 0.01 TON du joueur à lui-même (ton-note.mjs), par la passerelle TON Connect du
//     portefeuille (Gram Wallet, Tonkeeper, MyTonWallet) ; seuls les frais partent.
//   · Ethereum Sepolia : données d'un appel au journal EVM de 51 octets (plus bas), qui les recopie dans un événement ;
//     signé dans MetaMask (le registre EVM ne passe pas sous le plafond de gaz d'Ethereum).
//   · Bitcoin Signet : OP_RETURN (note compacte, 44 ou 76 octets) d'un envoi de 546 sats du joueur à lui-même, signé dans
//     UniSat ; seuls les frais partent.
//   · Stellar testnet : entrée « manage_data » écrite puis effacée dans la même transaction (stellar-note.mjs), signée
//     dans Freighter ; rien ne reste dans le compte, seuls les frais partent.
// La preuve, c'est la transaction signée par le compte du joueur. Pour vérifier : Solana relit l'historique du compte
// (les mémos y sont rendus tels quels) ; Cardano relit les dernières transactions de l'adresse ; NEAR relit la transaction
// notée sur cette machine (le nœud ne sait pas lister l'historique d'un compte) ; Casper de même ; TRON relit l'historique
// du compte chez TronGrid (mémos en hex) ; TON chez toncenter (commentaires décodés) ; Sepolia par eth_getLogs ;
// Bitcoin chez mempool.space ; Stellar chez Horizon (opérations du compte).
// Même interface que registre/evm-navigateur.mjs : creerPortefeuille({ reseau }) → present, pret, connecter,
// adresseSiConnecte, surLeBonReseau, enregistrer(point, surEtat, { precedent }), verifier(compte, point, { precedent }).
// Servi par le service de chaîne (registre/service.ts), avec les modules de paiement dont il se sert.
import { b58enc, b58dec, MEMO, adresseValide as adresseSolanaValide, phantom } from "./solana-note.mjs";
import { portefeuille as portefeuilleCardano, koios, HASH as HASH_CARDANO } from "./cardano-note.mjs";
import { construireDeploy, signerDeploy, noteDuDeploy, erreurDuDeploy, CLE_CASPER, HASH_CASPER } from "./casper-deploy.mjs";
import { PUITS as PUITS_XRPL, adresseXrpl, paiementNote, lireNoteXrpl, hashEntree, demandeGem, gemPresent, commandeWs } from "./xrpl-note.mjs";
import { ID_CHAINE_SHADOWNET, adresseTezos, contratTezos, operationNote, lireNoteTezos, demandeTemple, templePresent } from "./tezos-note.mjs";
import { CHAINE_SEPOLIA, SELECTEUR_NOTE, SELECTEUR_SOLDE, JETON_STRK, felt, byteArray, lireByteArray, portefeuillesStarknet } from "./starknet-note.mjs";
import { ID_CHAINE_TEST as ID_CHAINE_COSMOS, TYPE_ENVOI as TYPE_ENVOI_COSMOS, corps as corpsCosmos, infosAuth as infosAuthCosmos, txBrute as txBruteCosmos, base64 as base64Cosmos, deBase64 as deBase64Cosmos, infosChaine as infosChaineCosmos } from "./cosmos-note.mjs";
import { SCRIPT_HEX, ID_CHAINE_TEST, adresseAptos, argumentNote, lireNoteAptos } from "./aptos-note.mjs";
import { pureNote, lirePureNote, transactionSui, portefeuillesStandard as portefeuillesSui, adresseSuiValide, CHAINE_TEST, FONCTION_NOTE } from "./sui-note.mjs";
import { cleDAdresse, transactionNote, sessionLute, base64, deBase64, GENESE_TEST } from "./algorand-note.mjs";
import { cleDeCompte, enveloppeNote, messagerieFreighter, deBase64Stellar, PASSE_TEST } from "./stellar-note.mjs";
import { passerelle as passerelleTon, adresseBrute as adresseTon, requeteEnvoi as envoiTon, hashHex as hashTon, RESEAU_TEST as TON_TEST } from "./ton-note.mjs";

export const VERSION_MEMO = 1;
const JEUX = { seed: "seed", hunger: "hunger", prism: "prism" };
const HEX64 = /^(0x)?[0-9a-f]{64}$/i;
const sans0x = (h) => String(h).replace(/^0x/i, "").toLowerCase();

/** le texte de la note pour un point de contrôle { jeu, emplacement, chapitre, empreinte, signature? } */
export function memoSauvegarde(p) {
  if (!JEUX[p.jeu]) throw new Error("jeu inconnu : " + p.jeu);
  if (!HEX64.test(p.empreinte)) throw new Error("empreinte invalide");
  const base = `aelora:sauve:${VERSION_MEMO}:${p.jeu}:${p.emplacement | 0}:${p.chapitre | 0}:${sans0x(p.empreinte)}`;
  return p.signature && HEX64.test(p.signature) && !/^(0x)?0+$/i.test(p.signature) ? base + ":" + sans0x(p.signature) : base;
}
const MEMO_LU = /aelora:sauve:1:(seed|hunger|prism):(\d{1,3}):(\d{1,4}):([0-9a-f]{64})(?::([0-9a-f]{64}))?/;
/** une note (éventuellement entourée d'autre texte, comme « [123] … » chez Solana) → point, ou null */
export function lireMemo(texte) {
  const m = MEMO_LU.exec(String(texte ?? ""));
  return m ? { jeu: m[1], emplacement: Number(m[2]), chapitre: Number(m[3]), empreinte: "0x" + m[4], ...(m[5] ? { signature: "0x" + m[5] } : {}) } : null;
}
/**
 * notes trouvées (du plus ancien au plus récent) → l'état pour le point voulu, comme le registre EVM :
 * { etat: "absente" | "identique" | "modifiee", nombre, ancienne?, signature? }
 */
export function etatDepuis(notes, point) {
  const miennes = notes.filter((n) => n.jeu === point.jeu && n.emplacement === (point.emplacement | 0));
  const nombre = miennes.length;
  if (!nombre) return { etat: "absente", nombre: 0 };
  const der = miennes[nombre - 1], s = der.signature ? { signature: der.signature } : {};
  const e = String(point.empreinte).toLowerCase();
  if (der.empreinte === e) return { etat: "identique", nombre, ...s };
  for (let k = nombre - 1; k >= 1; k--) if (miennes[k - 1].empreinte === e) return { etat: "modifiee", ancienne: k, nombre, ...s };
  return { etat: "modifiee", nombre, ...s };
}

export class ErreurPortefeuille extends Error {
  constructor(code, message, details = {}) { super(message || code); this.code = code; Object.assign(this, details); }
}
const attendre = (ms) => new Promise((ok) => setTimeout(ok, ms));
const estRefus = (e) => e?.code === 4001 || e?.code === -3 || e?.code === 2 || /declin|refus|reject|cancel|denied|closed/i.test(String(e?.info ?? e?.message ?? e ?? ""));
const lienTx = (reseau, tx) => (reseau.lienTx && tx ? reseau.lienTx.replace("{tx}", tx) : "");
/** le numéro de la nouvelle inscription quand l'historique n'est pas lisible : celui noté ici + 1, si même réseau et compte */
const suivant = (precedent, reseau, compte) => (precedent?.chaine === reseau.id && String(precedent?.adresse) === String(compte) ? (precedent.numero | 0) + 1 : 1);

// ───────────────────────────── Solana : Phantom, ou tout portefeuille « wallet-standard » (MetaMask, Solflare…)

/** les portefeuilles qui s'annoncent par le standard (événement wallet-standard:app-ready) et savent signer sur Solana */
function portefeuillesStandard() {
  const liste = [];
  try {
    const api = { register: (...w) => { liste.push(...w); return () => {}; } };
    globalThis.dispatchEvent?.(new CustomEvent("wallet-standard:app-ready", { detail: api }));
    for (const w of globalThis.navigator?.wallets?.get?.() ?? []) liste.push(w);
  } catch { /* pas de standard dans ce navigateur */ }
  return liste.filter((w, i) => liste.indexOf(w) === i && w.features?.["solana:signAndSendTransaction"] && w.features?.["standard:connect"]);
}
/** le message à signer : une seule instruction Memo, le payeur en signataire (le programme Memo vérifie sa signature) */
export function messageMemo({ payeur, memo, blockhash }) {
  if (!adresseSolanaValide(payeur)) throw new Error("adresse Solana invalide");
  if (b58dec(blockhash).length !== 32) throw new Error("blockhash invalide");
  const donnees = [...new TextEncoder().encode(memo)];
  const cu16 = (n) => { const o = []; for (;;) { let b = n & 0x7f; n >>= 7; if (n) b |= 0x80; o.push(b); if (!n) return o; } };
  return Uint8Array.from([1, 0, 1, ...cu16(2), ...b58dec(payeur), ...b58dec(MEMO), ...b58dec(blockhash),
    ...cu16(1), 1, ...cu16(1), 0, ...cu16(donnees.length), ...donnees]);
}

class PortefeuilleSolana {
  constructor({ reseau }) { this.reseau = reseau; this.art = { jeux: JEUX }; this.compte = null; }
  // d'abord Phantom par le standard (sa voie actuelle) ; puis son ancienne interface (window.phantom.solana), qui a
  // parfois laissé une demande de signature sans fenêtre ; puis tout autre portefeuille Solana du standard (MetaMask…)
  source() {
    const chaine = this.reseau.chaineStandard ?? "solana:devnet";
    const std = portefeuillesStandard().filter((w) => (w.chains ?? []).includes(chaine));
    const ph = std.find((w) => /phantom/i.test(w.name ?? ""));
    if (ph) return { nom: ph.name, s: ph };
    const p = phantom();
    if (p) return { nom: "Phantom", p };
    return std[0] ? { nom: std[0].name, s: std[0] } : null;
  }
  present() { return !!this.source(); }
  async rpc(methode, params) {
    const r = await fetch(this.reseau.rpc[0], { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: methode, params }) });
    const d = await r.json();
    if (d.error) throw new ErreurPortefeuille("erreur", "Solana : " + d.error.message);
    return d.result;
  }
  async connecter({ silencieux = false } = {}) {
    const src = this.source();
    if (!src) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille Solana");
    try {
      if (src.p) { const r = await src.p.connect(silencieux ? { onlyIfTrusted: true } : undefined); this.compte = String((r?.publicKey ?? src.p.publicKey)?.toString?.() ?? ""); }
      else { const r = await src.s.features["standard:connect"].connect(silencieux ? { silent: true } : undefined); this.compteStd = (r?.accounts ?? src.s.accounts)[0]; this.compte = this.compteStd?.address ?? ""; }
    } catch (e) { if (silencieux) return null; throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
    return adresseSolanaValide(this.compte) ? this.compte : null;
  }
  async adresseSiConnecte() { return this.connecter({ silencieux: true }).catch(() => null); }
  async surLeBonReseau() { return true; } // Phantom ne dit pas son réseau : une adresse vide sur devnet le trahit au moment des frais
  async pret({ demander = true } = {}) {
    if (!this.present()) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille Solana");
    const c = demander ? await this.connecter() : await this.adresseSiConnecte();
    if (!c) throw new ErreurPortefeuille("refuse", "portefeuille non connecté");
    return c;
  }
  /** les notes du compte, de la plus ancienne à la plus récente (les 200 dernières transactions) */
  async notes(compte) {
    const sigs = (await this.rpc("getSignaturesForAddress", [compte, { limit: 200, commitment: "confirmed" }])) ?? [];
    return sigs.filter((s) => !s.err && s.memo).map((s) => lireMemo(s.memo)).filter(Boolean).reverse();
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    surEtat("preparation");
    const memo = memoSauvegarde(point), frais = 100_000n; // ~0.0001 SOL : Phantom ajoute des frais de priorité (0.00008 SOL vus sur devnet)
    const solde = BigInt((await this.rpc("getBalance", [compte, { commitment: "confirmed" }])).value ?? 0);
    if (solde < frais * 2n) throw new ErreurPortefeuille("pasAssez", "pas assez de SOL pour les frais", { cout: frais, solde });
    const avant = (await this.notes(compte).catch(() => [])).filter((n) => n.jeu === point.jeu && n.emplacement === (point.emplacement | 0)).length;
    const { value } = await this.rpc("getLatestBlockhash", [{ commitment: "confirmed" }]);
    const message = messageMemo({ payeur: compte, memo, blockhash: value.blockhash });
    surEtat("signature", { cout: frais });
    const src = this.source();
    let hash;
    try {
      if (src.p) hash = (await src.p.request({ method: "signAndSendTransaction", params: { message: b58enc(Uint8Array.from([1, ...new Uint8Array(64), ...message])) } }))?.signature;
      else {
        const [r] = await src.s.features["solana:signAndSendTransaction"].signAndSendTransaction({ account: this.compteStd, chain: this.reseau.chaineStandard ?? "solana:devnet", transaction: Uint8Array.from([1, ...new Uint8Array(64), ...message]) });
        hash = r?.signature instanceof Uint8Array ? b58enc(r.signature) : String(r?.signature ?? "");
      }
    } catch (e) { throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
    if (!hash) throw new ErreurPortefeuille("erreur", "le portefeuille n'a pas rendu de numéro de transaction");
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < 45; i++) {
      const s = (await this.rpc("getSignatureStatuses", [[hash]]).catch(() => null))?.value?.[0];
      if (s?.err) throw new ErreurPortefeuille("chaine", "transaction refusée", { hash, erreurChaine: JSON.stringify(s.err) });
      if (s && (s.confirmationStatus === "confirmed" || s.confirmationStatus === "finalized")) return { numero: avant + 1, hash, lien: lienTx(this.reseau, hash), compte, bloc: s.slot };
      await attendre(2000);
    }
    throw new ErreurPortefeuille("delai", "", { hash });
  }
  async verifier(compte, point) { return etatDepuis(await this.notes(compte), point); }
}

// ───────────────────────────── NEAR : Meteor (module meteor-near.mjs), contrat du journal

class PortefeuilleNear {
  constructor({ reseau, module = null }) { this.reseau = reseau; this.art = { jeux: JEUX }; this.module = module; }
  async meteor() { return this.module ?? (this.module = await import(new URL("./meteor-near.mjs", import.meta.url).href)); }
  present() { return true; } // Meteor s'ouvre dans une fenêtre : rien à installer
  async rpc(methode, params) {
    const r = await fetch(this.reseau.rpc[0], { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: methode, params }) });
    const d = await r.json(); // le nœud rend ses erreurs en JSON, parfois avec un statut 400 : lire le corps d'abord
    if (d.error) throw new ErreurPortefeuille("erreur", "NEAR : " + (d.error.cause?.name ?? d.error.message), { introuvable: /UNKNOWN_TRANSACTION|UNKNOWN_ACCOUNT|TIMEOUT/.test(d.error.cause?.name ?? "") });
    return d.result;
  }
  async connecter() { try { return (await (await this.meteor()).connecter(this.reseau.reseauNear ?? "testnet")).accountId; } catch (e) { throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); } }
  async adresseSiConnecte() { try { return await (await this.meteor()).compteConnecte(this.reseau.reseauNear ?? "testnet"); } catch { return null; } }
  async surLeBonReseau() { return true; } // le réseau est choisi à la connexion (testnet)
  async pret({ demander = true } = {}) {
    const c = demander ? await this.connecter() : await this.adresseSiConnecte();
    if (!c) throw new ErreurPortefeuille("refuse", "portefeuille non connecté");
    return c;
  }
  contrat() {
    const c = this.reseau.deploiement?.contrat;
    if (!c) throw new ErreurPortefeuille("absent", "contrat du journal non déposé");
    return c;
  }
  /** la note d'une transaction d'inscription (signée par `compte`, vers le contrat), ou null */
  async noteDe(hash, compte) {
    const r = await this.rpc("tx", { tx_hash: hash, sender_account_id: compte, wait_until: "FINAL" });
    if (r?.transaction?.signer_id !== compte || r?.transaction?.receiver_id !== this.contrat() || !("SuccessValue" in (r?.status ?? {}))) return null;
    for (const o of r.receipts_outcome ?? []) for (const l of o.outcome?.logs ?? []) { const n = lireMemo(l); if (n) return n; }
    return null;
  }
  async enregistrer(point, surEtat = () => {}, { precedent } = {}) {
    surEtat("connexion");
    const compte = await this.pret();
    surEtat("preparation");
    const memo = memoSauvegarde(point), gaz = 10n ** 13n, frais = 10n ** 21n; // 10 Tgaz attachés ; frais réels ≈ 0.0003 NEAR
    // pas de lecture du solde avant d'ouvrir Meteor : sa fenêtre doit s'ouvrir vite après le clic du joueur, sinon le
    // navigateur la laisse vide (Meteor vérifie lui-même le solde)
    const contrat = this.contrat();
    surEtat("signature", { cout: frais });
    let r;
    try { r = await (await this.meteor()).appeler({ network: this.reseau.reseauNear ?? "testnet", receiverId: contrat, methodName: "inscrire", texte: memo, gas: gaz }); }
    catch (e) { throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
    const hash = r?.hash;
    if (!hash) throw new ErreurPortefeuille("erreur", "Meteor n'a pas rendu de numéro de transaction");
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < 30; i++) {
      const n = await this.noteDe(hash, compte).catch(() => undefined); // pas encore visible (ou nœud muet) : on réessaie
      if (n) return { numero: suivant(precedent, this.reseau, compte), hash, lien: lienTx(this.reseau, hash), compte };
      if (n === null) throw new ErreurPortefeuille("chaine", "inscription refusée", { hash, erreurChaine: "la transaction n'a pas écrit la note" });
      await attendre(2000);
    }
    throw new ErreurPortefeuille("delai", "", { hash });
  }
  /** seule la dernière inscription notée sur cette machine peut être relue (pas d'historique de compte côté nœud) */
  async verifier(compte, point, { precedent } = {}) {
    if (!(precedent?.chaine === this.reseau.id && precedent?.adresse === compte && precedent?.tx)) return { etat: "absente", nombre: 0 };
    const n = await this.noteDe(precedent.tx, compte).catch(() => null);
    if (!n) return { etat: "absente", nombre: 0 };
    return { ...etatDepuis([n], point), nombre: precedent.numero | 0 || 1 };
  }
}

// ───────────────────────────── Cardano : portefeuille CIP-30 (Lace, Eternl…), métadonnée 674

class PortefeuilleCardano {
  constructor({ reseau, module = null }) { this.reseau = reseau; this.art = { jeux: JEUX }; this.module = module; this.api = null; }
  relais() { return new URL(".", import.meta.url).href.replace(/\/+$/, ""); } // le service de chaîne relaie Koios (pas d'en-tête CORS chez Koios)
  k(chemin, corps) { return koios({ koios: this.reseau.koios }, chemin, corps, this.relais()); }
  async csl() {
    const K = this.module ?? (this.module = await import(new URL("./cardano-csl.mjs", import.meta.url).href));
    await K.charger(new URL("./cardano-csl.wasm", import.meta.url));
    return K;
  }
  present() { return !!portefeuilleCardano(); }
  async ouvrir(demander) {
    const p = portefeuilleCardano();
    if (!p) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille Cardano");
    if (!demander && !(await p.w.isEnabled?.().catch(() => false))) return null;
    try { this.api = await p.w.enable(); } catch (e) { throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.info ?? e?.message ?? e)); }
    return this.api;
  }
  async adresse(api) { return (await this.csl()).adresseBech32(await api.getChangeAddress()); }
  async connecter() { return this.adresse(await this.ouvrir(true)); }
  async adresseSiConnecte() { try { const api = await this.ouvrir(false); return api ? await this.adresse(api) : null; } catch { return null; } }
  async surLeBonReseau() { try { return (await (this.api ?? (await this.ouvrir(false)))?.getNetworkId()) === 0; } catch { return true; } }
  async pret({ demander = true } = {}) {
    const api = await this.ouvrir(demander);
    if (!api) throw new ErreurPortefeuille("refuse", "portefeuille non connecté");
    if ((await api.getNetworkId()) !== 0) throw new ErreurPortefeuille("mauvaisReseau", "le portefeuille n'est pas sur un réseau de test");
    return this.adresse(api);
  }
  /** les notes des dernières transactions de l'adresse (et de celle notée ici), de la plus ancienne à la plus récente */
  async notes(compte, precedent) {
    const liste = await this.k("/address_txs", { _addresses: [compte] }).catch(() => []);
    const hashes = [...new Set([...(precedent?.chaine === this.reseau.id && HASH_CARDANO.test(precedent?.tx ?? "") ? [precedent.tx] : []),
      ...[...liste].sort((a, b) => (b.block_height ?? 0) - (a.block_height ?? 0)).slice(0, 20).map((t) => t.tx_hash)])].filter((h) => HASH_CARDANO.test(h)).slice(0, 21);
    if (!hashes.length) return [];
    const infos = [];
    for (let i = 0; i < hashes.length; i += 5) infos.push(...(await this.k("/tx_info", { _tx_hashes: hashes.slice(i, i + 5) })));
    // seulement les transactions payées depuis cette adresse : la note est alors signée par le joueur
    return infos.filter((t) => (t.inputs ?? []).some((e) => e.payment_addr?.bech32 === compte))
      .sort((a, b) => (a.block_height ?? 0) - (b.block_height ?? 0))
      .map((t) => { const m = t.metadata?.["674"]?.msg; return lireMemo(Array.isArray(m) ? m.join("") : m); }).filter(Boolean);
  }
  async enregistrer(point, surEtat = () => {}, { precedent } = {}) {
    surEtat("connexion");
    const compte = await this.pret();
    const api = this.api;
    surEtat("preparation");
    const memo = memoSauvegarde(point);
    const utxos = await api.getUtxos();
    if (!utxos?.length) throw new ErreurPortefeuille("pasAssez", "aucun ADA de test", { cout: 200000n });
    const avant = (await this.notes(compte, precedent).catch(() => [])).filter((n) => n.jeu === point.jeu && n.emplacement === (point.emplacement | 0)).length;
    const [tip] = await this.k("/tip");
    const [params] = await this.k("/epoch_params?_epoch_no=" + Number(tip.epoch_no));
    const K = await this.csl();
    let tx;
    try { tx = K.construireAchat({ utxos, change: await api.getChangeAddress(), vendeur: compte, lovelace: "1500000", memo, params, ttl: Number(tip.abs_slot) + 3600 }); }
    catch (e) {
      if (/insufficient|not enough|UTxO Balance/i.test(String(e?.message ?? e))) throw new ErreurPortefeuille("pasAssez", "pas assez d'ADA de test", { cout: 200000n });
      throw new ErreurPortefeuille("erreur", String(e?.message ?? e));
    }
    surEtat("signature", { cout: BigInt(tx.frais ?? 0) });
    let temoins;
    try { temoins = await api.signTx(tx.hex, false); } catch (e) { throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.info ?? e?.message ?? e)); }
    const signee = K.signer(tx.hex, temoins);
    let hash;
    try { hash = String(await api.submitTx(signee.hex)).toLowerCase(); } catch (e) { throw new ErreurPortefeuille("chaine", "transaction refusée", { erreurChaine: String(e?.info ?? e?.message ?? e) }); }
    if (!HASH_CARDANO.test(hash)) hash = signee.hash;
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < 60; i++) {
      const s = await this.k("/tx_status", { _tx_hashes: [hash] }).catch(() => null);
      if (typeof s?.[0]?.num_confirmations === "number") return { numero: avant + 1, hash, lien: lienTx(this.reseau, hash), compte };
      await attendre(5000);
    }
    throw new ErreurPortefeuille("delai", "", { hash });
  }
  async verifier(compte, point, { precedent } = {}) { return etatDepuis(await this.notes(compte, precedent), point); }
}

// ───────────────────────────── Casper : Casper Wallet (window.CasperWalletProvider), deploy « note »

class PortefeuilleCasper {
  constructor({ reseau }) { this.reseau = reseau; this.art = { jeux: JEUX }; this.p = null; }
  fournisseur() {
    if (this.p) return this.p;
    const F = globalThis.CasperWalletProvider;
    return typeof F === "function" ? (this.p = F()) : null;
  }
  present() { return typeof globalThis.CasperWalletProvider === "function"; }
  relais() { return new URL(".", import.meta.url).href.replace(/\/+$/, "") + "/casper/rpc"; } // le nœud n'envoie pas d'en-tête CORS
  async rpc(method, params) {
    const r = await fetch(this.relais(), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ method, params }) });
    const d = await r.json().catch(() => ({}));
    if (d.error) throw new ErreurPortefeuille("erreur", "Casper : " + (d.error.data ?? d.error.message), { introuvable: /not found|no such|unknown/i.test(String(d.error.data ?? d.error.message)) });
    if (!r.ok || !("result" in d)) throw new ErreurPortefeuille("erreur", "Casper : relais " + r.status);
    return d.result;
  }
  async cle(p) {
    const k = String(await p.getActivePublicKey()).toLowerCase();
    if (!CLE_CASPER.test(k)) throw new ErreurPortefeuille("erreur", "clé Casper illisible");
    return k;
  }
  async connecter() {
    const p = this.fournisseur();
    if (!p) throw new ErreurPortefeuille("sansPortefeuille", "Casper Wallet absent");
    let ok;
    try { ok = await p.requestConnection(); } catch (e) { throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
    if (!ok) throw new ErreurPortefeuille("refuse", "connexion refusée");
    return this.cle(p);
  }
  async adresseSiConnecte() {
    const p = this.fournisseur();
    if (!p) return null;
    try { return (await p.isConnected()) ? await this.cle(p) : null; } catch { return null; }
  }
  async surLeBonReseau() { return true; } // le nom de la chaîne (casper-test) est écrit dans le deploy signé
  async pret({ demander = true } = {}) {
    const c = demander ? await this.connecter() : await this.adresseSiConnecte();
    if (!c) throw new ErreurPortefeuille("refuse", "portefeuille non connecté");
    return c;
  }
  /** la note d'un deploy de `compte` : point, null (pas une note, ou échec), undefined (pas encore exécuté) */
  async noteDe(hash, compte) {
    const r = await this.rpc("info_get_deploy", { deploy_hash: hash });
    const n = noteDuDeploy(r, compte);
    this.erreur = erreurDuDeploy(r);
    return n === undefined ? undefined : lireMemo(n);
  }
  async enregistrer(point, surEtat = () => {}, { precedent } = {}) {
    surEtat("connexion");
    const compte = await this.pret();
    const p = this.fournisseur();
    surEtat("preparation");
    const memo = memoSauvegarde(point), paiement = 2_500_000_000n; // plafond payé ; 75 % du non-consommé est rendu
    const solde = await this.rpc("query_balance", { purse_identifier: { main_purse_under_public_key: compte } }).then((r) => BigInt(r.balance)).catch(() => null);
    if (solde !== null && solde < paiement) throw new ErreurPortefeuille("pasAssez", "pas assez de CSPR de test", { cout: paiement, solde });
    const { hash, deploy } = construireDeploy({ compte, note: memo, chaine: this.reseau.chaineCasper ?? "casper-test", paiement });
    surEtat("signature", { cout: paiement });
    let s;
    // Casper Wallet peut ne jamais répondre (fenêtre fermée, extension relancée) : au bout de 3 minutes, on rend la main
    let minuteur;
    const delai = new Promise((_, non) => { minuteur = setTimeout(() => non(new ErreurPortefeuille("delai", "Casper Wallet n'a pas répondu", { hash })), 180_000); });
    try { s = await Promise.race([p.sign(JSON.stringify({ deploy }), compte), delai]); }
    catch (e) { if (e instanceof ErreurPortefeuille) throw e; throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
    finally { clearTimeout(minuteur); }
    if (!s || s.cancelled) throw new ErreurPortefeuille("refuse", "signature refusée");
    const signe = signerDeploy(deploy, s.signatureHex ?? s.signature);
    try { await this.rpc("account_put_deploy", { deploy: signe }); }
    catch (e) { throw new ErreurPortefeuille("chaine", "deploy refusé", { hash, erreurChaine: String(e?.message ?? e) }); }
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < 60; i++) {
      const n = await this.noteDe(hash, compte).catch(() => undefined);
      if (n) return { numero: suivant(precedent, this.reseau, compte), hash, lien: lienTx(this.reseau, hash), compte };
      if (n === null) throw new ErreurPortefeuille("chaine", "inscription refusée", { hash, erreurChaine: this.erreur || "le deploy n'a pas abouti" });
      await attendre(4000);
    }
    throw new ErreurPortefeuille("delai", "", { hash });
  }
  /** comme NEAR : seule la dernière inscription notée sur cette machine peut être relue */
  async verifier(compte, point, { precedent } = {}) {
    if (!(precedent?.chaine === this.reseau.id && precedent?.adresse === compte && HASH_CASPER.test(precedent?.tx ?? ""))) return { etat: "absente", nombre: 0 };
    const n = await this.noteDe(precedent.tx, compte).catch(() => null);
    if (!n) return { etat: "absente", nombre: 0 };
    return { ...etatDepuis([n], point), nombre: precedent.numero | 0 || 1 };
  }
}

// ───────────────────────────── TRON : TronLink (window.tronLink, son TronWeb), mémo d'un virement de 1 sun

const ADRESSE_TRON = /^T[1-9A-HJ-NP-Za-km-z]{33}$/;
/** adresse base58 (T…) → hex « 41… » (21 octets), ou null */
export function hexTron(adresse) {
  if (!ADRESSE_TRON.test(String(adresse))) return null;
  let o;
  try { o = b58dec(adresse); } catch { return null; }
  return o.length === 25 && o[0] === 0x41 ? [...o.subarray(0, 21)].map((x) => x.toString(16).padStart(2, "0")).join("") : null;
}
const texteDeHex = (h) => { try { return new TextDecoder().decode(Uint8Array.from(String(h).match(/../g) ?? [], (x) => parseInt(x, 16))); } catch { return ""; } };

class PortefeuilleTron {
  constructor({ reseau }) { this.reseau = reseau; this.art = { jeux: JEUX }; }
  lien() { return globalThis.tronLink ?? null; }
  tw() { return this.lien()?.tronWeb || globalThis.tronWeb || null; }
  present() { return !!(this.lien() || globalThis.tronWeb); }
  journal() {
    const j = this.reseau.deploiement?.journal;
    if (!hexTron(j)) throw new ErreurPortefeuille("absent", "adresse journal TRON non notée");
    return j;
  }
  grille(chemin) { return String(this.reseau.trongrid).replace(/\/+$/, "") + chemin; }
  compteActuel() { const a = this.tw()?.defaultAddress?.base58; return ADRESSE_TRON.test(String(a)) ? a : null; }
  async connecter() {
    const l = this.lien();
    if (!l && !globalThis.tronWeb) throw new ErreurPortefeuille("sansPortefeuille", "TronLink absent");
    if (l?.request) {
      let r;
      try { r = await l.request({ method: "tron_requestAccounts" }); } catch (e) { throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
      if (r?.code === 4001) throw new ErreurPortefeuille("refuse", "connexion refusée");
    }
    for (let i = 0; i < 10 && !this.compteActuel(); i++) await attendre(300); // TronWeb se remplit juste après l'accord
    const c = this.compteActuel();
    if (!c) throw new ErreurPortefeuille("refuse", "TronLink verrouillé ou non connecté");
    return c;
  }
  async adresseSiConnecte() { return this.compteActuel(); }
  async surLeBonReseau() { return /nile/i.test(String(this.tw()?.fullNode?.host ?? "")); }
  async pret({ demander = true } = {}) {
    const c = demander ? await this.connecter() : await this.adresseSiConnecte();
    if (!c) throw new ErreurPortefeuille("refuse", "portefeuille non connecté");
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", "TronLink n'est pas sur Nile");
    return c;
  }
  /** les notes du compte (virements vers l'adresse journal, réussis), de la plus ancienne à la plus récente */
  async notes(compte) {
    const moi = hexTron(compte), journal = hexTron(this.journal());
    const r = await fetch(this.grille(`/v1/accounts/${compte}/transactions?only_from=true&only_confirmed=true&limit=50`));
    if (!r.ok) throw new ErreurPortefeuille("erreur", "TronGrid " + r.status);
    const d = await r.json();
    return (d.data ?? []).filter((t) => {
      const c = t.raw_data?.contract?.[0], v = c?.parameter?.value;
      return c?.type === "TransferContract" && v?.owner_address === moi && v?.to_address === journal && t.ret?.[0]?.contractRet === "SUCCESS";
    }).sort((a, b) => (a.block_timestamp ?? 0) - (b.block_timestamp ?? 0)).map((t) => lireMemo(texteDeHex(t.raw_data?.data))).filter(Boolean);
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    const tw = this.tw(), journal = this.journal();
    surEtat("preparation");
    const memo = memoSauvegarde(point), frais = 1_000_001n; // 1 TRX de frais de mémo + 1 sun envoyé
    const solde = await tw.trx.getBalance(compte).then((x) => BigInt(x)).catch(() => null);
    if (solde !== null && solde < 2_200_000n) throw new ErreurPortefeuille("pasAssez", "pas assez de TRX de test", { cout: frais, solde }); // + 1.1 TRX la première fois (activation du journal)
    const avant = (await this.notes(compte).catch(() => [])).filter((n) => n.jeu === point.jeu && n.emplacement === (point.emplacement | 0)).length;
    let tx;
    try { tx = await tw.transactionBuilder.addUpdateData(await tw.transactionBuilder.sendTrx(journal, 1, compte), memo, "utf8"); }
    catch (e) { throw new ErreurPortefeuille("erreur", String(e?.message ?? e)); }
    if (texteDeHex(tx?.raw_data?.data) !== memo) throw new ErreurPortefeuille("erreur", "mémo absent de la transaction");
    surEtat("signature", { cout: frais });
    let signee;
    try { signee = await tw.trx.sign(tx); } catch (e) { throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
    const envoi = await tw.trx.sendRawTransaction(signee).catch((e) => ({ result: false, message: String(e?.message ?? e) }));
    const hash = envoi?.txid ?? envoi?.transaction?.txID ?? signee?.txID;
    if (!envoi?.result) throw new ErreurPortefeuille("chaine", "transaction refusée", { hash, erreurChaine: envoi?.code ? `${envoi.code} ${texteDeHex(envoi.message) || envoi.message}` : String(envoi?.message ?? "") });
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < 40; i++) {
      const r = await fetch(this.grille("/wallet/gettransactioninfobyid"), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ value: hash }) }).then((x) => x.json()).catch(() => null);
      if (r?.blockNumber) {
        if (r.result === "FAILED") throw new ErreurPortefeuille("chaine", "inscription refusée", { hash, erreurChaine: texteDeHex(r.resMessage) });
        return { numero: avant + 1, hash, lien: lienTx(this.reseau, hash), compte };
      }
      await attendre(3000);
    }
    throw new ErreurPortefeuille("delai", "", { hash });
  }
  async verifier(compte, point) { return etatDepuis(await this.notes(compte), point); }
}

// ───────────────────────────── TON : passerelle TON Connect injectée (Gram Wallet, Tonkeeper, MyTonWallet)

class PortefeuilleTon {
  constructor({ reseau }) { this.reseau = reseau; this.art = { jeux: JEUX }; this.reseauPortefeuille = null; this.dernierAppel = 0; this.rythme = { api: 1100, attente: 4000 }; }
  present() { return !!passerelleTon(); }
  /** fiche TON Connect : publique (le catalogue), car Gram Wallet et MyTonWallet la lisent par leur relais sur Internet ; sinon celle du service */
  manifeste() { return this.reseau.manifesteTon || new URL("./tonconnect-manifest.json", import.meta.url).href; }
  async connexion(demander) {
    const p = passerelleTon();
    if (!p) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille TON Connect");
    let ev = await Promise.resolve(p.tc.restoreConnection?.()).catch(() => null);
    if (ev?.event !== "connect" && demander) {
      try { ev = await p.tc.connect(2, { manifestUrl: this.manifeste(), items: [{ name: "ton_addr" }] }); }
      catch (e) { throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
    }
    if (!ev) return null;
    if (ev.event === "connect_error") throw new ErreurPortefeuille(ev.payload?.code === 300 ? "refuse" : "erreur", String(ev.payload?.message ?? "connexion refusée"));
    if (ev.event !== "connect") return null;
    const item = (ev.payload?.items ?? []).find((i) => i.name === "ton_addr");
    const compte = adresseTon(item?.address);
    if (!compte) throw new ErreurPortefeuille("erreur", "adresse TON illisible");
    this.reseauPortefeuille = String(item.network);
    return { compte, reseau: this.reseauPortefeuille, p };
  }
  async connecter() { return (await this.connexion(true)).compte; }
  async adresseSiConnecte() { try { return (await this.connexion(false))?.compte ?? null; } catch { return null; } }
  async surLeBonReseau() { return this.reseauPortefeuille === null || this.reseauPortefeuille === TON_TEST; }
  async pret({ demander = true } = {}) {
    const c = await this.connexion(demander);
    if (!c) throw new ErreurPortefeuille("refuse", "portefeuille non connecté");
    if (c.reseau !== TON_TEST) throw new ErreurPortefeuille("mauvaisReseau", "le portefeuille n'est pas sur le réseau de test TON");
    return c.compte;
  }
  /** toncenter sans clé : une requête par seconde */
  async api(chemin) {
    const pause = this.dernierAppel + this.rythme.api - Date.now();
    if (pause > 0) await attendre(pause);
    this.dernierAppel = Date.now();
    const r = await fetch(String(this.reseau.toncenter).replace(/\/+$/, "") + chemin);
    if (!r.ok) throw new ErreurPortefeuille("erreur", "toncenter " + r.status);
    return r.json();
  }
  /** les messages sortants du compte qui portent une note : [{ point, hash, lt }], du plus ancien au plus récent */
  async lire(compte) {
    const d = await this.api(`/api/v3/transactions?account=${encodeURIComponent(compte)}&limit=30&sort=desc`);
    const l = [];
    for (const t of d.transactions ?? []) {
      if (t.description?.aborted) continue;
      for (const m of t.out_msgs ?? []) {
        if (adresseTon(m.source) !== compte) continue;
        const c = m.message_content?.decoded;
        const point = c?.type === "text_comment" ? lireMemo(c.comment) : null;
        if (point) l.push({ point, hash: hashTon(t.hash), lt: BigInt(t.lt ?? 0) });
      }
    }
    return l.sort((a, b) => (a.lt < b.lt ? -1 : a.lt > b.lt ? 1 : 0));
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    const { p } = await this.connexion(false) ?? {};
    if (!p) throw new ErreurPortefeuille("refuse", "portefeuille non connecté");
    surEtat("preparation");
    const memo = memoSauvegarde(point), frais = 5_000_000n; // ~0.005 TON de frais ; les 0.01 TON envoyés reviennent au joueur
    const solde = await this.api(`/api/v3/account?address=${encodeURIComponent(compte)}`).then((a) => BigInt(a.balance ?? 0)).catch(() => null);
    if (solde !== null && solde < 50_000_000n) throw new ErreurPortefeuille("pasAssez", "pas assez de TON de test", { cout: frais, solde });
    const avant = await this.lire(compte).catch(() => []);
    const deja = new Set(avant.map((n) => n.hash));
    const nombre = avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    surEtat("signature", { cout: frais });
    let minuteur, r;
    const delai = new Promise((_, non) => { minuteur = setTimeout(() => non(new ErreurPortefeuille("delai", "le portefeuille n'a pas répondu")), 180_000); });
    try { r = await Promise.race([p.tc.send({ method: "sendTransaction", params: [JSON.stringify(envoiTon({ compte, memo }))], id: String(Date.now()) }), delai]); }
    catch (e) { if (e instanceof ErreurPortefeuille) throw e; throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
    finally { clearTimeout(minuteur); }
    if (r?.error) throw new ErreurPortefeuille(r.error.code === 300 ? "refuse" : "erreur", String(r.error.message ?? "envoi refusé"));
    surEtat("attente", { hash: "…", lien: "" }); // TON Connect rend le message signé, pas la transaction : elle se lit ensuite chez toncenter
    for (let i = 0; i < 30; i++) {
      await attendre(this.rythme.attente);
      const n = (await this.lire(compte).catch(() => [])).find((x) => !deja.has(x.hash) && memoSauvegarde(x.point) === memo);
      if (n) return { numero: nombre + 1, hash: n.hash, lien: lienTx(this.reseau, n.hash), compte };
    }
    throw new ErreurPortefeuille("delai", "");
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ───────────────────────────── EVM « journal » (Ethereum Sepolia) : MetaMask, un contrat de 51 octets qui recopie la note

// Ethereum refuse les transactions de plus de 16 777 216 gaz (EIP-7825) et fait payer cher le code déposé : l'interpréteur
// du registre n'y passe pas. Le journal, lui, ne stocke rien : il refuse tout envoi de monnaie, puis émet un événement
// LOG2(sujet = keccak256("aelora:journal:1"), appelant) dont les données sont les octets reçus (la note, en UTF-8).
// Relecture : eth_getLogs filtré sur le journal, le sujet et le compte du joueur, depuis le bloc du dépôt.
export const SUJET_JOURNAL_EVM = "0x594f949dafcc6d88e6f69e3a118bb9954782c647ce91eb7e94d42e3a91e771f8"; // keccak256("aelora:journal:1")
//   34 15 6008 57 5f5f fd 5b      si msg.value ≠ 0 : revert
//   36 5f5f 37                    calldata → mémoire[0..]
//   33 7f<sujet> 36 5f a2 00      LOG2(0, taille, sujet, appelant) ; stop
export const CODE_JOURNAL_EVM = "0x3415600857" + "5f5ffd5b" + "365f5f37" + "337f" + SUJET_JOURNAL_EVM.slice(2) + "365fa200";
/** le dépôt : 9 octets qui recopient le code ci-dessus et le rendent */
export const CREATION_JOURNAL_EVM = "0x6033806009" + "5f395ff3" + CODE_JOURNAL_EVM.slice(2);
const ADRESSE_EVM = /^0x[0-9a-fA-F]{40}$/;
const hexDeTexte = (t) => "0x" + [...new TextEncoder().encode(t)].map((b) => b.toString(16).padStart(2, "0")).join("");
const texteDeHexEvm = (h) => { try { return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(String(h).replace(/^0x/, "").match(/../g) ?? [], (x) => parseInt(x, 16))); } catch { return ""; } };
const motAdresse = (a) => "0x" + "0".repeat(24) + String(a).replace(/^0x/, "").toLowerCase();
const hexaEvm = (n) => "0x" + BigInt(n).toString(16);

// EIP-6963 : le vrai MetaMask s'il s'annonce, sinon window.ethereum
const annoncesEvm = new Map();
if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("eip6963:announceProvider", (e) => { const d = e?.detail; if (d?.info?.rdns && d.provider) annoncesEvm.set(d.info.rdns, d.provider); });
  window.dispatchEvent(new Event("eip6963:requestProvider"));
}

class PortefeuilleEvmJournal {
  constructor({ reseau, ethereum, pas = 3000, essais = 60, tranche = 50_000 }) {
    this.reseau = reseau; this.art = { jeux: JEUX }; this._eth = ethereum ?? null;
    this.pas = pas; this.essais = essais; this.tranche = tranche;
  }
  get eth() { return this._eth ?? annoncesEvm.get("io.metamask") ?? globalThis.ethereum ?? null; }
  present() { return typeof this.eth?.request === "function"; }
  async demander(method, params) {
    if (!this.present()) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille dans ce navigateur");
    try { return await this.eth.request(params === undefined ? { method } : { method, params }); }
    catch (e) { if (e?.code === 4001 || e?.code === "ACTION_REJECTED") throw new ErreurPortefeuille("refuse", "refusé dans le portefeuille"); throw e; }
  }
  journal() {
    const j = this.reseau.deploiement?.journal;
    if (!ADRESSE_EVM.test(String(j))) throw new ErreurPortefeuille("absent", `journal pas encore déposé sur ${this.reseau.nom}`);
    return String(j).toLowerCase();
  }
  /** lecture publique (eth_getLogs, eth_getCode) au nœud du catalogue, sans passer par le portefeuille */
  async rpc(method, params) {
    let derniere;
    for (const url of this.reseau.rpc ?? []) {
      try {
        const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
        const d = await r.json();
        if (d.error) { derniere = new ErreurPortefeuille("erreur", `${method} : ${d.error.message ?? d.error.code}`); continue; }
        return d.result;
      } catch (e) { derniere = e; }
    }
    throw derniere instanceof ErreurPortefeuille ? derniere : new ErreurPortefeuille("erreur", String(derniere?.message ?? derniere ?? "aucun nœud"));
  }
  async connecter() {
    const l = await this.demander("eth_requestAccounts");
    if (!Array.isArray(l) || !l[0]) throw new ErreurPortefeuille("refuse", "aucun compte autorisé");
    return String(l[0]).toLowerCase();
  }
  async adresseSiConnecte() {
    if (!this.present()) return null;
    const l = await this.demander("eth_accounts").catch(() => []);
    return Array.isArray(l) && l[0] ? String(l[0]).toLowerCase() : null;
  }
  async surLeBonReseau() { return Number(BigInt(await this.demander("eth_chainId"))) === this.reseau.chainId; }
  async changerReseau() {
    const chainId = hexaEvm(this.reseau.chainId);
    try { await this.demander("wallet_switchEthereumChain", [{ chainId }]); }
    catch (e) {
      const code = e?.code ?? e?.data?.originalError?.code;
      if (code !== 4902 && !/Unrecognized chain|not been added/i.test(String(e?.message))) throw e;
      await this.demander("wallet_addEthereumChain", [{ chainId, chainName: this.reseau.nomChaine ?? this.reseau.nom, nativeCurrency: this.reseau.monnaie, rpcUrls: this.reseau.rpc, blockExplorerUrls: [this.reseau.explorateur] }]);
    }
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", "le portefeuille est resté sur un autre réseau");
  }
  async pret({ demander = true } = {}) {
    if (!this.present()) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille dans ce navigateur");
    const c = demander ? await this.connecter() : await this.adresseSiConnecte();
    if (!c) throw new ErreurPortefeuille("refuse", "portefeuille non connecté");
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", `le portefeuille n'est pas sur ${this.reseau.nom}`);
    return c;
  }
  /** le code à l'adresse notée doit être exactement celui du journal (sinon : pas déposé, ou autre chose) */
  async controlerJournal() {
    const code = String(await this.rpc("eth_getCode", [this.journal(), "latest"])).toLowerCase();
    if (code !== CODE_JOURNAL_EVM) throw new ErreurPortefeuille("absent", "le journal noté n'a pas le code attendu");
  }
  /** les notes du compte : [{ point, hash, bloc, rang }], de la plus ancienne à la plus récente */
  async lire(compte) {
    const fin = Number(BigInt(await this.rpc("eth_blockNumber", [])));
    const l = [];
    for (let de = Number(this.reseau.deploiement?.bloc ?? 0); de <= fin; de += this.tranche) {
      const a = Math.min(fin, de + this.tranche - 1);
      const logs = await this.rpc("eth_getLogs", [{ address: this.journal(), topics: [SUJET_JOURNAL_EVM, motAdresse(compte)], fromBlock: hexaEvm(de), toBlock: hexaEvm(a) }]);
      for (const g of logs ?? []) {
        if (g.removed) continue;
        const point = lireMemo(texteDeHexEvm(g.data));
        if (point) l.push({ point, hash: String(g.transactionHash), bloc: Number(BigInt(g.blockNumber)), rang: Number(BigInt(g.logIndex)) });
      }
    }
    return l.sort((x, y) => x.bloc - y.bloc || x.rang - y.rang);
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    surEtat("preparation");
    await this.controlerJournal();
    const memo = memoSauvegarde(point);
    const tx = { from: compte, to: this.journal(), data: hexDeTexte(memo), value: "0x0" };
    let gaz;
    try { gaz = (BigInt(await this.demander("eth_estimateGas", [tx])) * 13n) / 10n; }
    catch (e) {
      if (e instanceof ErreurPortefeuille) throw e;
      if (/insufficient funds|exceeds balance/i.test(String(e?.message))) throw new ErreurPortefeuille("pasAssez", "pas assez d'ETH de test", { cout: null, solde: null });
      throw new ErreurPortefeuille("chaine", String(e?.message ?? e).slice(0, 160));
    }
    const prix = BigInt(await this.demander("eth_gasPrice")), solde = BigInt(await this.demander("eth_getBalance", [compte, "latest"]));
    const cout = gaz * prix;
    if (solde < cout) throw new ErreurPortefeuille("pasAssez", "pas assez d'ETH de test", { cout, solde });
    const nombre = (await this.lire(compte).catch(() => [])).filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    surEtat("signature", { cout });
    const hash = String(await this.demander("eth_sendTransaction", [{ ...tx, gas: hexaEvm(gaz) }]));
    if (!/^0x[0-9a-fA-F]{64}$/.test(hash)) throw new ErreurPortefeuille("erreur", "réponse du portefeuille illisible");
    const lien = lienTx(this.reseau, hash);
    surEtat("attente", { hash, lien });
    for (let i = 0; i < this.essais; i++) {
      const r = await this.demander("eth_getTransactionReceipt", [hash]).catch((e) => { if (e instanceof ErreurPortefeuille) throw e; return null; });
      if (r?.blockNumber) {
        if (BigInt(r.status ?? "0x1") !== 1n) throw new ErreurPortefeuille("chaine", "transaction refusée par la chaîne", { hash });
        const ok = (r.logs ?? []).some((g) => String(g.address).toLowerCase() === this.journal() && String(g.topics?.[0]).toLowerCase() === SUJET_JOURNAL_EVM && String(g.topics?.[1]).toLowerCase() === motAdresse(compte) && texteDeHexEvm(g.data) === memo);
        if (!ok) throw new ErreurPortefeuille("chaine", "la note n'apparaît pas dans le journal", { hash });
        return { numero: nombre + 1, hash, lien, compte };
      }
      await attendre(this.pas);
    }
    throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ───────────────────────────── Bitcoin (Signet) : UniSat, la note en OP_RETURN d'un envoi du joueur à lui-même

// Un OP_RETURN se relaie partout jusqu'à 80 octets ; la note texte en fait ~160. Sur Bitcoin elle part donc en binaire :
//   "aelora" · version (1) · jeu (1 octet : seed 1, hunger 2, prism 3) · emplacement (2) · chapitre (2) · empreinte (32)
//   [· signature (32)]  → 44 ou 76 octets. La relecture accepte aussi la note texte, si un portefeuille l'y met telle quelle.
// L'envoi : 546 sats du joueur à lui-même (au-dessus du seuil de poussière) ; seuls les frais partent (~200 vB).
// Relecture : l'historique de l'adresse chez mempool.space (sans clé), transactions signées par le joueur seulement.
const MAGIE_BTC = [0x61, 0x65, 0x6c, 0x6f, 0x72, 0x61]; // "aelora"
const CODES_JEU = { seed: 1, hunger: 2, prism: 3 };
const JEU_DE_CODE = Object.fromEntries(Object.entries(CODES_JEU).map(([j, c]) => [c, j]));
const octetsDeHex = (h) => Uint8Array.from((String(h).match(/../g) ?? []).map((x) => parseInt(x, 16)));
const hexDeOctets = (o) => [...o].map((x) => x.toString(16).padStart(2, "0")).join("");
/** la note compacte d'un point (en hex, comme UniSat l'attend pour un OP_RETURN binaire) */
export function noteBitcoin(p) {
  const texte = memoSauvegarde(p); // mêmes contrôles et même règle pour la signature que la note texte
  const q = lireMemo(texte), u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
  return hexDeOctets([...MAGIE_BTC, VERSION_MEMO, CODES_JEU[q.jeu], ...u16(q.emplacement), ...u16(q.chapitre),
    ...octetsDeHex(sans0x(q.empreinte)), ...(q.signature ? octetsDeHex(sans0x(q.signature)) : [])]);
}
/** les données d'un script OP_RETURN (hex « 6a… »), poussées bout à bout ; null si ce n'en est pas un */
export function donneesOpReturn(script) {
  const b = octetsDeHex(script);
  if (b[0] !== 0x6a) return null;
  const d = [];
  for (let i = 1; i < b.length;) {
    const op = b[i++];
    let n;
    if (op >= 1 && op <= 75) n = op;
    else if (op === 0x4c) n = b[i++];
    else if (op === 0x4d) { n = b[i] | (b[i + 1] << 8); i += 2; }
    else return null;
    if (n === undefined || i + n > b.length) return null;
    d.push(...b.subarray(i, i + n)); i += n;
  }
  return Uint8Array.from(d);
}
/** un script OP_RETURN → point (note compacte, ou note texte), ou null */
export function lireNoteBitcoin(script) {
  const d = donneesOpReturn(script);
  if (!d) return null;
  if ((d.length === 44 || d.length === 76) && MAGIE_BTC.every((x, i) => d[i] === x) && d[6] === VERSION_MEMO && JEU_DE_CODE[d[7]]) {
    const sig = d.length === 76 ? hexDeOctets(d.subarray(44)) : "";
    return { jeu: JEU_DE_CODE[d[7]], emplacement: (d[8] << 8) | d[9], chapitre: (d[10] << 8) | d[11], empreinte: "0x" + hexDeOctets(d.subarray(12, 44)),
      ...(sig && !/^0+$/.test(sig) ? { signature: "0x" + sig } : {}) };
  }
  try { return lireMemo(new TextDecoder("utf-8", { fatal: true }).decode(d)); } catch { return null; }
}

class PortefeuilleBitcoin {
  constructor({ reseau, unisat }) { this.reseau = reseau; this.art = { jeux: JEUX }; this.impose = unisat ?? null; this.pas = 4000; this.essais = 45; }
  u() { return this.impose ?? globalThis.unisat ?? null; }
  present() { return !!this.u(); }
  exiger() { const u = this.u(); if (!u) throw new ErreurPortefeuille("sansPortefeuille", "UniSat absent"); return u; }
  async demander(f) {
    try { return await f(this.exiger()); }
    catch (e) { if (e instanceof ErreurPortefeuille) throw e; throw new ErreurPortefeuille(estRefus(e) ? "refuse" : "erreur", String(e?.message ?? e)); }
  }
  async connecter() {
    const c = (await this.demander((u) => u.requestAccounts()))?.[0];
    if (!c) throw new ErreurPortefeuille("refuse", "aucun compte UniSat");
    return String(c);
  }
  async adresseSiConnecte() { try { return (await this.u()?.getAccounts())?.[0] ?? null; } catch { return null; } }
  async surLeBonReseau() {
    try { return (await this.u()?.getChain())?.enum === this.reseau.chaineUnisat; } catch { return false; }
  }
  async changerReseau() { await this.demander((u) => u.switchChain(this.reseau.chaineUnisat)); }
  async pret({ demander = true } = {}) {
    if (demander) await this.connecter(); else if (!(await this.adresseSiConnecte())) throw new ErreurPortefeuille("refuse", "UniSat non connecté");
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", "UniSat n'est pas sur " + this.reseau.nom);
    const c = await this.adresseSiConnecte(); // l'adresse dépend du réseau choisi dans UniSat : relue une fois le réseau vérifié
    if (!c) throw new ErreurPortefeuille("refuse", "UniSat non connecté");
    return String(c);
  }
  async api(chemin) {
    const r = await fetch(String(this.reseau.mempool).replace(/\/+$/, "") + "/api" + chemin);
    if (!r.ok) throw new ErreurPortefeuille("erreur", "mempool.space " + r.status);
    return r.json();
  }
  /** les notes des transactions signées par le compte : [{ point, hash }], de la plus ancienne à la plus récente */
  async lire(compte) {
    const l = [];
    let chemin = `/address/${encodeURIComponent(compte)}/txs`;
    for (let page = 0; page < 8; page++) { // la 1re page : tout le mempool + 25 confirmées ; ensuite 25 par page
      const txs = await this.api(chemin);
      for (const t of txs) {
        if (!(t.vin ?? []).some((v) => v.prevout?.scriptpubkey_address === compte)) continue;
        for (const o of t.vout ?? []) {
          const point = o.scriptpubkey_type === "op_return" ? lireNoteBitcoin(o.scriptpubkey) : null;
          if (point) l.push({ point, hash: t.txid, hauteur: t.status?.confirmed ? t.status.block_height : Infinity });
        }
      }
      const confirmees = txs.filter((t) => t.status?.confirmed);
      if (confirmees.length < 25) break;
      chemin = `/address/${encodeURIComponent(compte)}/txs/chain/${confirmees.at(-1).txid}`;
    }
    return l.reverse().sort((a, b) => a.hauteur - b.hauteur); // mempool.space liste du plus récent au plus ancien
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    surEtat("preparation");
    const note = noteBitcoin(point), envoi = 546;
    const taux = await this.api("/v1/fees/recommended").then((f) => Math.max(1, Math.ceil(Number(f.halfHourFee ?? f.fastestFee ?? 1)))).catch(() => 2);
    const frais = BigInt(taux * 250);
    const solde = await this.api(`/address/${encodeURIComponent(compte)}`).then((a) => {
      const s = (x) => BigInt(x?.funded_txo_sum ?? 0) - BigInt(x?.spent_txo_sum ?? 0);
      return s(a.chain_stats) + s(a.mempool_stats);
    }).catch(() => null);
    if (solde !== null && solde < BigInt(envoi) + frais) throw new ErreurPortefeuille("pasAssez", "pas assez de bitcoins de test", { cout: frais, solde });
    const avant = await this.lire(compte).catch(() => []);
    const nombre = avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    surEtat("signature", { cout: frais });
    // UniSat ne dépense que des fonds confirmés : juste après le robinet, il répond « Insufficient balance »
    const r = await this.demander((u) => u.sendBitcoin(compte, envoi, { feeRate: taux, memo: note })).catch((e) => {
      if (e.code === "erreur" && /insufficient/i.test(e.message)) throw new ErreurPortefeuille("pasAssez", "pas assez de bitcoins de test confirmés", { cout: frais, solde });
      throw e;
    });
    const hash = String(r?.txid ?? r ?? "");
    if (!/^[0-9a-f]{64}$/i.test(hash)) throw new ErreurPortefeuille("erreur", "UniSat n'a pas rendu de transaction");
    const lien = lienTx(this.reseau, hash);
    surEtat("attente", { hash, lien });
    for (let i = 0; i < this.essais; i++) {
      const t = await this.api(`/tx/${hash}`).catch(() => null);
      if (t?.txid) {
        const ok = (t.vout ?? []).some((o) => o.scriptpubkey_type === "op_return" && lireNoteBitcoin(o.scriptpubkey) && noteBitcoin(lireNoteBitcoin(o.scriptpubkey)) === note);
        if (!ok) throw new ErreurPortefeuille("chaine", "la note n'apparaît pas dans la transaction", { hash });
        return { numero: nombre + 1, hash, lien, compte };
      }
      await attendre(this.pas);
    }
    throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ───────────────────────────── Stellar (testnet) : Freighter, la note en « manage_data » écrite puis effacée (stellar-note.mjs)

const NOM_STELLAR = /^aelora:sauve:1:(seed|hunger|prism):(\d{1,3}):(\d{1,4})$/;
/** le nom et la valeur de l'entrée pour un point (mêmes contrôles et même règle de signature que la note texte) */
export function donneeStellar(p) {
  const q = lireMemo(memoSauvegarde(p));
  const hex = sans0x(q.empreinte) + (q.signature ? sans0x(q.signature) : "");
  return { nom: `aelora:sauve:${VERSION_MEMO}:${q.jeu}:${q.emplacement}:${q.chapitre}`, valeur: Uint8Array.from(hex.match(/../g).map((x) => parseInt(x, 16))) };
}
/** une opération manage_data de Horizon (nom, valeur en base64) → point, ou null */
export function lireDonneeStellar(nom, valeur64) {
  const m = NOM_STELLAR.exec(String(nom ?? ""));
  if (!m || !valeur64) return null;
  let v;
  try { v = deBase64Stellar(valeur64); } catch { return null; }
  if (v.length !== 32 && v.length !== 64) return null;
  const hex = [...v].map((x) => x.toString(16).padStart(2, "0")).join("");
  return lireMemo(`aelora:sauve:1:${m[1]}:${m[2]}:${m[3]}:${hex.slice(0, 64)}` + (v.length === 64 && !/^0+$/.test(hex.slice(64)) ? ":" + hex.slice(64) : ""));
}

class PortefeuilleStellar {
  constructor({ reseau, freighter }) {
    this.reseau = reseau; this.art = { jeux: JEUX }; this.f = freighter ?? messagerieFreighter; this.pas = 3000; this.essais = 20;
    this.passe = null;
  }
  /** Freighter ne s'annonce pas toujours : on le sonde à la connexion (sansPortefeuille s'il ne répond pas) */
  present() { return true; }
  async appel(type, extra = {}, delai = 0) {
    let r;
    try { r = await this.f(type, extra, delai); } catch (e) { throw new ErreurPortefeuille("erreur", String(e?.message ?? e)); }
    if (r === null) throw new ErreurPortefeuille("sansPortefeuille", "Freighter ne répond pas");
    const e = r?.apiError ?? r?.error;
    if (e) throw new ErreurPortefeuille(e.code === -4 || estRefus(e) ? "refuse" : "erreur", String(e.message ?? e));
    return r;
  }
  async connecter() {
    // la fenêtre d'autorisation peut être fermée sans réponse : on n'attend pas plus de 2 minutes
    const r = await this.appel("REQUEST_ACCESS", {}, 120_000).catch((e) => { throw e.code === "sansPortefeuille" ? new ErreurPortefeuille("delai", "Varial n'a pas répondu") : e; });
    if (!cleDeCompte(r.publicKey)) throw new ErreurPortefeuille("refuse", "aucun compte Freighter");
    return r.publicKey;
  }
  async adresseSiConnecte() {
    try {
      const a = await this.appel("REQUEST_ALLOWED_STATUS", {}, 2000);
      if (!a.isAllowed) return null;
      const r = await this.appel("REQUEST_PUBLIC_KEY", {}, 2000);
      return cleDeCompte(r.publicKey) ? r.publicKey : null;
    } catch { return null; }
  }
  async surLeBonReseau() {
    try { this.passe = (await this.appel("REQUEST_NETWORK_DETAILS", {}, 2000)).networkDetails?.networkPassphrase ?? null; } catch { return false; }
    return this.passe === PASSE_TEST;
  }
  async pret({ demander = true } = {}) {
    const sonde = await this.f("REQUEST_CONNECTION_STATUS", {}, 2000).catch(() => null);
    if (sonde === null && !globalThis.freighter) throw new ErreurPortefeuille("sansPortefeuille", "Freighter ne répond pas");
    const c = demander ? await this.connecter() : await this.adresseSiConnecte();
    if (!c) throw new ErreurPortefeuille("refuse", "Freighter non connecté");
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", "Freighter n'est pas sur le réseau de test Stellar");
    return c;
  }
  async api(chemin, init) {
    const r = await fetch(String(this.reseau.horizon).replace(/\/+$/, "") + chemin, init);
    if (r.status === 404) return null;
    const d = await r.json().catch(() => null);
    if (!r.ok) {
      const codes = d?.extras?.result_codes;
      throw new ErreurPortefeuille("chaine", "Horizon " + r.status + (codes ? " " + JSON.stringify(codes) : ""), { erreurChaine: codes?.transaction ?? null });
    }
    return d;
  }
  /** les notes écrites par le compte : [{ point, hash }], de la plus ancienne à la plus récente */
  async lire(compte) {
    const l = [];
    let chemin = `/accounts/${encodeURIComponent(compte)}/operations?order=desc&limit=200`;
    for (let page = 0; page < 5; page++) {
      const d = await this.api(chemin);
      const recs = d?._embedded?.records ?? [];
      for (const o of recs) {
        if (o.type !== "manage_data" || o.transaction_successful === false || o.source_account !== compte) continue;
        const point = lireDonneeStellar(o.name, o.value);
        if (point) l.push({ point, hash: o.transaction_hash });
      }
      if (recs.length < 200) break;
      chemin = `/accounts/${encodeURIComponent(compte)}/operations?order=desc&limit=200&cursor=${encodeURIComponent(recs.at(-1).paging_token)}`;
    }
    return l.reverse();
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    surEtat("preparation");
    const { nom, valeur } = donneeStellar(point);
    const compteH = await this.api(`/accounts/${encodeURIComponent(compte)}`);
    if (!compteH) throw new ErreurPortefeuille("pasAssez", "compte Stellar de test pas encore créé (Friendbot)", { cout: 200n, solde: 0n });
    const xlm = (compteH.balances ?? []).find((b) => b.asset_type === "native");
    const solde = BigInt(Math.round(Number(xlm?.balance ?? 0) * 1e7));
    const frais = 200n * 10n; // 2 opérations × 100 stroops, ×10 de marge si le réseau est chargé
    // la 1re opération crée une entrée le temps de la transaction : il faut la réserve de base + 0.5 XLM de plus
    const reserve = BigInt((2 + Number(compteH.subentry_count ?? 0) + 1) * 5_000_000);
    if (solde < reserve + frais) throw new ErreurPortefeuille("pasAssez", "pas assez de XLM de test", { cout: frais, solde });
    const avant = await this.lire(compte).catch(() => []);
    const nombre = avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    const xdr = enveloppeNote({ compte, sequence: BigInt(compteH.sequence) + 1n, frais: Number(frais), echeance: Math.floor(Date.now() / 1000) + 300, nom, valeur });
    surEtat("signature", { cout: frais });
    const s = await this.appel("SUBMIT_TRANSACTION", { transactionXdr: xdr, networkPassphrase: PASSE_TEST, accountToSign: compte });
    const signee = s.signedTransaction ?? s.signedTxXdr;
    if (!signee) throw new ErreurPortefeuille("erreur", "Freighter n'a pas rendu de transaction signée");
    surEtat("attente", { hash: "…", lien: "" });
    const r = await this.api("/transactions", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "tx=" + encodeURIComponent(signee) });
    const hash = String(r?.hash ?? "");
    if (!/^[0-9a-f]{64}$/.test(hash) || r?.successful === false) throw new ErreurPortefeuille("chaine", "transaction refusée par Stellar", { hash });
    for (let i = 0; i < this.essais; i++) {
      const n = (await this.lire(compte).catch(() => [])).find((x) => x.hash === hash);
      if (n) {
        if (memoSauvegarde(n.point) !== memoSauvegarde(point)) throw new ErreurPortefeuille("chaine", "la note relue ne correspond pas", { hash });
        return { numero: nombre + 1, hash, lien: lienTx(this.reseau, hash), compte };
      }
      await attendre(this.pas);
    }
    throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ── Algorand (TEST) : la note dans un paiement de 0 ALGO à soi-même, signé par Lute ──
// L'extension Lute n'ouvre son panneau que pendant le clic du joueur : la transaction doit être prête avant.
// On prépare donc (paramètres du réseau, solde, notes déjà écrites) dès que le compte est connu, pour 15 minutes.
const PREPA_ALGO = new Map();
const DUREE_PREPA = 15 * 60_000;
class PortefeuilleAlgorand {
  constructor({ reseau, lute, stockage }) {
    this.reseau = reseau; this.art = { jeux: JEUX }; this.pas = 2000; this.essais = 30;
    this.ouvrir = lute ?? ((chemin) => sessionLute(chemin));
    const memoire = new Map();
    this.stock = stockage ?? globalThis.localStorage ?? { getItem: (k) => memoire.get(k) ?? null, setItem: (k, v) => memoire.set(k, String(v)), removeItem: (k) => memoire.delete(k) };
    this.cleStock = "aelora:lute:" + (reseau.genesisId ?? GENESE_TEST.id);
    this.extension = lute ? false : !!globalThis.lute;
    this.horloge = () => Date.now();
  }
  clePrepa(compte) { return this.reseau.algod + " " + compte; }
  /** paramètres, solde et notes déjà écrites, gardés 15 minutes */
  async prechauffer(compte) {
    const [params, compteA, avant] = await Promise.all([this.api("algod", "/v2/transactions/params"), this.api("algod", `/v2/accounts/${encodeURIComponent(compte)}?exclude=all`), this.lire(compte).catch(() => [])]);
    const p = { params, compteA, avant, quand: this.horloge() };
    PREPA_ALGO.set(this.clePrepa(compte), p);
    return p;
  }
  prepaFraiche(compte) {
    const p = PREPA_ALGO.get(this.clePrepa(compte));
    return p && this.horloge() - p.quand < DUREE_PREPA ? p : null;
  }
  present() { return true; }
  erreurLute(e) {
    if (e instanceof ErreurPortefeuille) return e;
    const code = e?.code === 4100 || e?.code === 4001 || estRefus(e) ? "refuse" : e?.code === "delai" ? "delai" : "erreur";
    return new ErreurPortefeuille(code, String(e?.message ?? e));
  }
  async connecter() {
    let s;
    try { s = this.ouvrir("/connect"); } catch (e) { throw this.erreurLute(e); }
    const addrs = await s.envoyer({ action: "network", genesisID: this.reseau.genesisId ?? GENESE_TEST.id }).catch((e) => { throw this.erreurLute(e); });
    const a = (addrs ?? []).map((x) => (typeof x === "string" ? x : x?.address)).find((x) => cleDAdresse(x));
    if (!a) throw new ErreurPortefeuille("refuse", "aucun compte Lute");
    this.stock.setItem(this.cleStock, a);
    this.prechauffer(a).catch(() => {});
    return a;
  }
  async adresseSiConnecte() {
    const a = this.stock.getItem(this.cleStock);
    if (!cleDAdresse(a)) return null;
    if (!this.prepaFraiche(a)) this.prechauffer(a).catch(() => {});
    return a;
  }
  /** le réseau est imposé par la page (genesisID donné à Lute, hash de genèse dans la transaction) */
  async surLeBonReseau() { return true; }
  async pret({ demander = true } = {}) {
    const a = await this.adresseSiConnecte();
    if (a) return a;
    if (!demander) throw new ErreurPortefeuille("refuse", "Lute non connecté");
    return this.connecter();
  }
  async api(quoi, chemin, init) {
    const base = String(quoi === "indexeur" ? this.reseau.indexeur : this.reseau.algod).replace(/\/+$/, "");
    const r = await fetch(base + chemin, init);
    if (r.status === 404) return null;
    const d = await r.json().catch(() => null);
    if (!r.ok) throw new ErreurPortefeuille("chaine", `Algorand ${r.status} ${String(d?.message ?? "").slice(0, 200)}`);
    return d;
  }
  /** les notes envoyées par le compte : [{ point, hash }], de la plus ancienne à la plus récente */
  async lire(compte) {
    const l = [], prefixe = encodeURIComponent(base64(new TextEncoder().encode("aelora:sauve:")));
    let suite = "";
    for (let page = 0; page < 5; page++) {
      const d = await this.api("indexeur", `/v2/accounts/${encodeURIComponent(compte)}/transactions?note-prefix=${prefixe}&tx-type=pay&limit=1000${suite}`);
      const txs = d?.transactions ?? [];
      for (const t of txs) {
        if (t.sender !== compte || !t["confirmed-round"] || !t.note) continue;
        let texteNote = "";
        try { texteNote = new TextDecoder("utf-8", { fatal: true }).decode(deBase64(t.note)); } catch { continue; }
        const point = lireMemo(texteNote);
        if (point) l.push({ point, hash: t.id, ordre: [t["confirmed-round"], t["intra-round-offset"] ?? 0] });
      }
      if (!d?.["next-token"] || txs.length === 0) break;
      suite = "&next=" + encodeURIComponent(d["next-token"]);
    }
    return l.sort((a, b) => a.ordre[0] - b.ordre[0] || a.ordre[1] - b.ordre[1]).map(({ point, hash }) => ({ point, hash }));
  }
  /** construit la transaction depuis une préparation ; lève pasAssez / mauvaisReseau */
  construire(compte, prepa, point) {
    const { params, compteA } = prepa;
    if (params?.["genesis-hash"] !== (this.reseau.genesisHash ?? GENESE_TEST.hash)) throw new ErreurPortefeuille("mauvaisReseau", "le nœud n'est pas sur le réseau de test Algorand");
    const frais = BigInt(Math.max(Number(params["min-fee"] ?? 1000), 1000));
    const solde = BigInt(compteA?.amount ?? 0), minimum = BigInt(compteA?.["min-balance"] ?? 100_000);
    if (solde < minimum + frais) throw new ErreurPortefeuille("pasAssez", "pas assez d'ALGO de test", { cout: frais, solde });
    const memo = memoSauvegarde(point), tour = Number(params["last-round"]);
    const txn = transactionNote({ cle: cleDAdresse(compte), frais, premier: tour, dernier: tour + 1000, geneseId: params["genesis-id"], geneseHash: params["genesis-hash"], note: memo });
    const nombre = prepa.avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    return { frais, memo, nombre, message: { action: "sign", txns: [{ txn: base64(txn) }] } };
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    // Lute doit être appelé pendant le clic : sans await avant l'appel quand la préparation est fraîche
    const compte = this.stock.getItem(this.cleStock);
    let prepa = cleDAdresse(compte) ? this.prepaFraiche(compte) : null, session = null, signes = null, t = null;
    try {
      if (prepa) {
        t = this.construire(compte, prepa, point);
        try { session = this.ouvrir("/sign"); } catch (e) { throw this.erreurLute(e); }
        signes = session.envoyer(t.message);
        surEtat("preparation"); surEtat("signature", { cout: t.frais });
      } else {
        const c = cleDAdresse(compte) ? compte : await this.connecter();
        // fenêtre web : on l'ouvre pendant le clic, puis on prépare ; extension : on prépare, et il faut recliquer
        if (!this.extension && cleDAdresse(compte)) { try { session = this.ouvrir("/sign"); } catch (e) { throw this.erreurLute(e); } }
        surEtat("preparation");
        prepa = await this.prechauffer(c);
        t = this.construire(c, prepa, point);
        if (!session) throw new ErreurPortefeuille("erreur", "Lute est prêt : cliquez de nouveau sur « Planter ma saison »");
        signes = session.envoyer(t.message);
        surEtat("signature", { cout: t.frais });
      }
      const recus = await signes.catch((e) => { throw this.erreurLute(e); });
      session = null;
      const s = (recus ?? []).find(Boolean);
      if (!s) throw new ErreurPortefeuille("erreur", "Lute n'a pas rendu de transaction signée");
      const octets = typeof s === "string" ? deBase64(s) : Uint8Array.from(s);
      surEtat("attente", { hash: "…", lien: "" });
      const r = await this.api("algod", "/v2/transactions", { method: "POST", headers: { "content-type": "application/x-binary" }, body: octets });
      const hash = String(r?.txId ?? "");
      if (!/^[A-Z2-7]{52}$/.test(hash)) throw new ErreurPortefeuille("chaine", "transaction refusée par Algorand");
      PREPA_ALGO.delete(this.clePrepa(compte));
      surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
      for (let i = 0; i < this.essais; i++) {
        const p = await this.api("algod", `/v2/transactions/pending/${hash}`).catch(() => null);
        if (p?.["pool-error"]) throw new ErreurPortefeuille("chaine", "transaction rejetée : " + String(p["pool-error"]).slice(0, 200), { hash });
        if (p?.["confirmed-round"] > 0) {
          const x = p.txn?.txn ?? {};
          const relue = x.note ? new TextDecoder().decode(deBase64(x.note)) : "";
          if (relue !== t.memo || x.snd !== compte) throw new ErreurPortefeuille("chaine", "la note relue ne correspond pas", { hash });
          this.prechauffer(compte).catch(() => {});
          return { numero: t.nombre + 1, hash, lien: lienTx(this.reseau, hash), compte };
        }
        await attendre(this.pas);
      }
      throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
    } finally { session?.fermer(); }
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ── Sui (TEST) : la note dans 0x1::string::utf8(note), signée par Slush (Wallet Standard) ──
class PortefeuilleSui {
  constructor({ reseau, portefeuilles }) {
    this.reseau = reseau; this.art = { jeux: JEUX }; this.pas = 2000; this.essais = 30;
    this.liste = portefeuilles ?? (() => portefeuillesSui());
    this.chaine = reseau.chaineSui ?? CHAINE_TEST;
  }
  present() { return true; }
  /** le portefeuille Sui qui sait signer et exécuter (Slush de préférence) */
  wallet() {
    const ws = this.liste().filter((w) => w?.features?.["sui:signAndExecuteTransaction"] && w.features["standard:connect"] && (w.chains ?? []).some((c) => String(c).startsWith("sui:")));
    return ws.find((w) => /slush|sui wallet/i.test(w.name ?? "")) ?? ws[0] ?? null;
  }
  exiger() {
    const w = this.wallet();
    if (!w) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille Sui (Slush) dans ce navigateur");
    return w;
  }
  erreur(e) {
    if (e instanceof ErreurPortefeuille) return e;
    const m = String(e?.message ?? e);
    if (estRefus(e) || /user rejected|rejected by user|denied/i.test(m)) return new ErreurPortefeuille("refuse", m);
    if (/network|chain/i.test(m) && /mismatch|differ|switch|not match|wrong/i.test(m)) return new ErreurPortefeuille("mauvaisReseau", m);
    if (/insufficient|no valid gas coins|gas/i.test(m) && /balance|coin|enough/i.test(m)) return new ErreurPortefeuille("pasAssez", m);
    return new ErreurPortefeuille("erreur", m);
  }
  compteDe(w) {
    const comptes = (w.accounts ?? []).filter((a) => adresseSuiValide(a?.address));
    return comptes.find((a) => (a.chains ?? []).includes(this.chaine)) ?? comptes[0] ?? null;
  }
  async connecter() {
    const w = this.exiger();
    let r;
    try { r = await w.features["standard:connect"].connect(); } catch (e) { throw this.erreur(e); }
    const c = this.compteDe({ accounts: r?.accounts ?? w.accounts });
    if (!c) throw new ErreurPortefeuille("refuse", "aucun compte Sui");
    return c.address;
  }
  async adresseSiConnecte() {
    const w = this.wallet();
    if (!w) return null;
    let c = this.compteDe(w);
    if (!c) { try { const r = await w.features["standard:connect"].connect({ silent: true }); c = this.compteDe({ accounts: r?.accounts ?? [] }); } catch { /* pas d'autorisation silencieuse */ } }
    return c?.address ?? null;
  }
  /** le réseau est donné au portefeuille à chaque signature (chain: "sui:testnet") */
  async surLeBonReseau() { return true; }
  async pret({ demander = true } = {}) {
    const a = await this.adresseSiConnecte();
    if (a) return a;
    if (!demander) throw new ErreurPortefeuille("refuse", "portefeuille Sui non connecté");
    return this.connecter();
  }
  async gql(query, variables = {}) {
    let r;
    try { r = await fetch(this.reseau.graphql, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query, variables }) }); }
    catch (e) { throw new ErreurPortefeuille("chaine", "GraphQL Sui injoignable : " + String(e?.message ?? e)); }
    const d = await r.json().catch(() => null);
    if (!r.ok || d?.errors?.length) throw new ErreurPortefeuille("chaine", "GraphQL Sui " + r.status + " " + String(d?.errors?.[0]?.message ?? "").slice(0, 200));
    return d.data;
  }
  static noteDe(tj) {
    const pt = tj?.kind?.programmableTransaction;
    const cmds = pt?.commands ?? [];
    if (cmds.length !== 1) return null;
    const mc = cmds[0]?.moveCall;
    if (!mc || mc.module !== "string" || mc.function !== "utf8" || !/^0x0*1$/.test(mc.package ?? "")) return null;
    const arg = mc.arguments?.[0];
    const inp = pt.inputs?.[arg?.input];
    return inp?.kind === "PURE" ? lirePureNote(inp.pure) : null;
  }
  /** les notes envoyées par le compte : [{ point, hash }], de la plus ancienne à la plus récente */
  async lire(compte) {
    const l = [];
    let avant = null;
    for (let page = 0; page < 5; page++) {
      const d = await this.gql(`query($a: SuiAddress!, $f: String!, $avant: String) { transactions(last: 50, before: $avant, filter: { sentAddress: $a, function: $f }) { pageInfo { hasPreviousPage startCursor } nodes { digest effects { status } transactionJson } } }`, { a: compte, f: FONCTION_NOTE, avant });
      const t = d?.transactions;
      const lot = [];
      for (const n of t?.nodes ?? []) {
        if (n?.effects?.status !== "SUCCESS" || n.transactionJson?.sender !== compte) continue;
        const texteNote = PortefeuilleSui.noteDe(n.transactionJson);
        const point = texteNote ? lireMemo(texteNote) : null;
        if (point) lot.push({ point, hash: n.digest });
      }
      l.unshift(...lot);
      if (!t?.pageInfo?.hasPreviousPage) break;
      avant = t.pageInfo.startCursor;
    }
    return l;
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    const w = this.exiger(), compteW = (w.accounts ?? []).find((a) => a.address === compte);
    if (!compteW) throw new ErreurPortefeuille("refuse", "compte Sui introuvable dans le portefeuille");
    surEtat("preparation");
    const d = await this.gql(`query($a: SuiAddress!) { address(address: $a) { balance(coinType: "0x2::sui::SUI") { totalBalance } } }`, { a: compte });
    const solde = BigInt(d?.address?.balance?.totalBalance ?? 0), cout = 5_000_000n; // budget de gaz courant : < 0.005 SUI
    if (solde < cout) throw new ErreurPortefeuille("pasAssez", "pas assez de SUI de test", { cout, solde });
    const avant = await this.lire(compte).catch(() => []);
    const nombre = avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    const memo = memoSauvegarde(point), json = transactionSui({ expediteur: compte, note: memo });
    surEtat("signature", { cout });
    let r;
    try { r = await w.features["sui:signAndExecuteTransaction"].signAndExecuteTransaction({ transaction: { toJSON: async () => json }, account: compteW, chain: this.chaine }); }
    catch (e) { throw this.erreur(e); }
    const hash = String(r?.digest ?? "");
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(hash)) throw new ErreurPortefeuille("erreur", "le portefeuille n'a pas rendu d'empreinte de transaction");
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < this.essais; i++) {
      const t = (await this.gql(`query($h: String!) { transaction(digest: $h) { effects { status } transactionJson } }`, { h: hash }).catch(() => null))?.transaction;
      if (t?.effects?.status) {
        if (t.effects.status !== "SUCCESS") throw new ErreurPortefeuille("chaine", "transaction échouée sur Sui", { hash });
        if (PortefeuilleSui.noteDe(t.transactionJson) !== memo || t.transactionJson?.sender !== compte) throw new ErreurPortefeuille("chaine", "la note relue ne correspond pas", { hash });
        return { numero: nombre + 1, hash, lien: lienTx(this.reseau, hash), compte };
      }
      await attendre(this.pas);
    }
    throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ── Aptos (TEST) : la note dans un script Move qui ne fait rien, signé par Petra (Wallet Standard AIP-62) ──
class PortefeuilleAptos {
  constructor({ reseau, portefeuilles }) {
    this.reseau = reseau; this.art = { jeux: JEUX }; this.pas = 2000; this.essais = 30;
    this.liste = portefeuilles ?? (() => portefeuillesSui());
    this.idChaine = reseau.idChaineAptos ?? ID_CHAINE_TEST;
  }
  present() { return true; }
  wallet() {
    const ws = this.liste().filter((w) => w?.features?.["aptos:signAndSubmitTransaction"] && w.features["aptos:connect"] && (w.chains ?? []).some((c) => String(c).startsWith("aptos:")));
    return ws.find((w) => /petra/i.test(w.name ?? "")) ?? ws[0] ?? null;
  }
  exiger() {
    const w = this.wallet();
    if (!w) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille Aptos (Petra) dans ce navigateur");
    return w;
  }
  erreur(e) {
    if (e instanceof ErreurPortefeuille) return e;
    const m = String(e?.message ?? e);
    if (estRefus(e) || /rejected|denied|cancel/i.test(m)) return new ErreurPortefeuille("refuse", m);
    if (/INSUFFICIENT_BALANCE|insufficient/i.test(m)) return new ErreurPortefeuille("pasAssez", m);
    return new ErreurPortefeuille("erreur", m);
  }
  /** les réponses AIP-62 : { status: "Approved", args } ou { status: "Rejected" } */
  approuve(r, quoi) {
    if (r?.status === "Rejected") throw new ErreurPortefeuille("refuse", quoi + " refusé dans Petra");
    return r?.status === "Approved" ? r.args : r;
  }
  async connecter() {
    const w = this.exiger();
    let r;
    try { r = this.approuve(await w.features["aptos:connect"].connect(), "connexion"); } catch (e) { throw this.erreur(e); }
    const a = adresseAptos(r?.address ?? r?.account?.address);
    if (!a) throw new ErreurPortefeuille("refuse", "aucun compte Aptos");
    return a;
  }
  async adresseSiConnecte() {
    const w = this.wallet();
    if (!w?.features?.["aptos:account"]) return null;
    try { const r = await w.features["aptos:account"].account(); return adresseAptos(r?.address ?? r?.args?.address); } catch { return null; }
  }
  async surLeBonReseau() {
    const w = this.wallet();
    try { const n = await w?.features?.["aptos:network"]?.network(); return Number(n?.chainId) === this.idChaine || String(n?.name ?? "").toLowerCase() === "testnet"; } catch { return false; }
  }
  async changerReseau() {
    const w = this.exiger(), f = w.features["aptos:changeNetwork"];
    if (!f) throw new ErreurPortefeuille("mauvaisReseau", "passez Petra sur Testnet dans ses réglages");
    try { this.approuve(await f.changeNetwork({ name: "testnet", chainId: this.idChaine }), "changement de réseau"); } catch (e) { throw this.erreur(e); }
  }
  async pret({ demander = true } = {}) {
    this.exiger();
    let a = await this.adresseSiConnecte();
    if (!a) { if (!demander) throw new ErreurPortefeuille("refuse", "Petra non connecté"); a = await this.connecter(); }
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", "Petra n'est pas sur le réseau de test Aptos");
    return a;
  }
  async api(chemin) {
    const r = await fetch(String(this.reseau.api).replace(/\/+$/, "") + chemin);
    if (r.status === 404) return null;
    const d = await r.json().catch(() => null);
    if (!r.ok) throw new ErreurPortefeuille("chaine", "Aptos " + r.status + " " + String(d?.message ?? "").slice(0, 200));
    return d;
  }
  /** les notes envoyées par le compte : [{ point, hash }], de la plus ancienne à la plus récente (500 dernières transactions) */
  async lire(compte) {
    const info = await this.api(`/accounts/${compte}`);
    const seq = Number(info?.sequence_number ?? 0);
    const l = [];
    for (let debut = Math.max(0, seq - 500); debut < seq; debut += 100) {
      for (const t of (await this.api(`/accounts/${compte}/transactions?start=${debut}&limit=100`)) ?? []) {
        if (!t?.success || adresseAptos(t.sender) !== compte) continue;
        const texteNote = lireNoteAptos(t), point = texteNote ? lireMemo(texteNote) : null;
        if (point) l.push({ point, hash: t.hash });
      }
    }
    return l;
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    const w = this.exiger();
    surEtat("preparation");
    const r0 = await fetch(String(this.reseau.api).replace(/\/+$/, "") + `/accounts/${compte}/balance/0x1::aptos_coin::AptosCoin`).catch(() => null);
    const solde = BigInt(r0?.ok ? (await r0.text()).replace(/\D/g, "") || "0" : "0"), maxGaz = 10_000, cout = BigInt(maxGaz) * 100n; // 0.01 APT au plus
    if (solde < cout) throw new ErreurPortefeuille("pasAssez", "pas assez d'APT de test", { cout, solde });
    const avant = await this.lire(compte).catch(() => []);
    const nombre = avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    const memo = memoSauvegarde(point);
    surEtat("signature", { cout });
    let r;
    try { r = this.approuve(await w.features["aptos:signAndSubmitTransaction"].signAndSubmitTransaction({ payload: { bytecode: SCRIPT_HEX, typeArguments: [], functionArguments: [argumentNote(memo)] }, maxGasAmount: maxGaz }), "transaction"); }
    catch (e) { throw this.erreur(e); }
    const hash = String(r?.hash ?? "").toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(hash)) throw new ErreurPortefeuille("erreur", "Petra n'a pas rendu d'empreinte de transaction");
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < this.essais; i++) {
      const t = await this.api(`/transactions/by_hash/${hash}`).catch(() => null);
      if (t?.type === "user_transaction") {
        if (!t.success) throw new ErreurPortefeuille("chaine", "transaction échouée sur Aptos : " + String(t.vm_status ?? "").slice(0, 200), { hash });
        if (lireNoteAptos(t) !== memo || adresseAptos(t.sender) !== compte) throw new ErreurPortefeuille("chaine", "la note relue ne correspond pas", { hash });
        return { numero: nombre + 1, hash, lien: lienTx(this.reseau, hash), compte };
      }
      await attendre(this.pas);
    }
    throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ── Cosmos (TEST, Osmosis testnet) : la note dans le mémo d'un envoi de 1 uosmo à soi-même, signé par Keplr (signDirect) ──
class PortefeuilleCosmos {
  constructor({ reseau, keplr, stockage }) {
    this.reseau = reseau; this.art = { jeux: JEUX }; this.pas = 2000; this.essais = 30;
    this.k = keplr ?? null; this.stockage = stockage ?? globalThis.localStorage ?? null;
    this.id = reseau.idChaineCosmos ?? ID_CHAINE_COSMOS; this.denom = reseau.denom ?? "uosmo";
    this.cleStockage = "aelora:keplr:" + this.id;
  }
  keplr() { return this.k ?? globalThis.keplr ?? null; }
  present() { return true; }
  exiger() {
    const k = this.keplr();
    if (!k) throw new ErreurPortefeuille("sansPortefeuille", "Keplr n'est pas installé dans ce navigateur");
    return k;
  }
  erreur(e) {
    if (e instanceof ErreurPortefeuille) return e;
    const m = String(e?.message ?? e);
    if (estRefus(e) || /reject|denied|cancel/i.test(m)) return new ErreurPortefeuille("refuse", m);
    if (/insufficient funds|insufficient fee/i.test(m)) return new ErreurPortefeuille("pasAssez", m);
    return new ErreurPortefeuille("erreur", m);
  }
  adresseValide(a) { return new RegExp("^" + (this.reseau.prefixe ?? "osmo") + "1[02-9ac-hj-np-z]{38}$").test(String(a ?? "")); }
  async connecter() {
    const k = this.exiger();
    try {
      try { await k.enable(this.id); }
      catch (e) {
        if (!/chain info|not supported|unknown chain|no chain/i.test(String(e?.message ?? e))) throw e;
        await k.experimentalSuggestChain(infosChaineCosmos(this.reseau)); // Keplr demande l'accord du joueur
        await k.enable(this.id);
      }
      const cle = await k.getKey(this.id);
      if (!this.adresseValide(cle?.bech32Address)) throw new ErreurPortefeuille("refuse", "aucun compte Keplr pour " + this.id);
      try { this.stockage?.setItem(this.cleStockage, cle.bech32Address); } catch {}
      return cle.bech32Address;
    } catch (e) { throw this.erreur(e); }
  }
  /** sans fenêtre : seulement si ce navigateur a déjà connecté Keplr au jeu */
  async adresseSiConnecte() {
    const k = this.keplr();
    let memoire = null; try { memoire = this.stockage?.getItem(this.cleStockage); } catch {}
    if (!k || !memoire) return null;
    try { const cle = await k.getKey(this.id); return this.adresseValide(cle?.bech32Address) ? cle.bech32Address : null; } catch { return null; }
  }
  async surLeBonReseau() { return true; } // Keplr signe pour l'identifiant de chaîne qu'on lui donne
  async pret({ demander = true } = {}) {
    this.exiger();
    const a = await this.adresseSiConnecte();
    if (a) return a;
    if (!demander) throw new ErreurPortefeuille("refuse", "Keplr non connecté");
    return this.connecter();
  }
  async api(chemin, corpsJson) {
    const r = await fetch(String(this.reseau.api).replace(/\/+$/, "") + chemin, corpsJson ? { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(corpsJson) } : undefined);
    const d = await r.json().catch(() => null);
    if (r.status === 404 || (d?.code === 5 && /not found/i.test(d?.message ?? ""))) return null;
    if (!r.ok) throw new ErreurPortefeuille("chaine", "Cosmos " + r.status + " " + String(d?.message ?? "").slice(0, 200));
    return d;
  }
  static noteDe(t, compte) {
    const corps = t?.body, m = corps?.messages ?? [];
    if (m.length !== 1 || m[0]["@type"] !== TYPE_ENVOI_COSMOS || m[0].from_address !== compte) return null;
    return typeof corps.memo === "string" ? corps.memo : null;
  }
  /** les notes envoyées par le compte : [{ point, hash }], de la plus ancienne à la plus récente (500 premières transactions) */
  async lire(compte) {
    const l = [], q = encodeURIComponent(`message.sender='${compte}'`);
    for (let page = 1; page <= 5; page++) {
      const d = await this.api(`/cosmos/tx/v1beta1/txs?query=${q}&order_by=ORDER_BY_ASC&page=${page}&limit=100`);
      const rs = d?.tx_responses ?? [];
      for (const r of rs) {
        if (r.code !== 0) continue;
        const texteNote = PortefeuilleCosmos.noteDe(r.tx, compte), point = texteNote ? lireMemo(texteNote) : null;
        if (point) l.push({ point, hash: r.txhash });
      }
      if (rs.length < 100) break;
    }
    return l;
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    const k = this.exiger();
    surEtat("preparation");
    const gaz = 200_000, frais = BigInt(Math.ceil(gaz * (this.reseau.prixGaz ?? 0.05)));
    const compteChaine = (await this.api(`/cosmos/auth/v1beta1/accounts/${compte}`))?.account;
    const solde = BigInt((await this.api(`/cosmos/bank/v1beta1/balances/${compte}/by_denom?denom=${this.denom}`))?.balance?.amount ?? "0");
    if (!compteChaine || solde < frais + 1n) throw new ErreurPortefeuille("pasAssez", "pas assez de jetons de test", { cout: frais, solde });
    const avant = await this.lire(compte).catch(() => []);
    const nombre = avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    const memo = memoSauvegarde(point);
    const cle = await k.getKey(this.id);
    const bodyBytes = corpsCosmos({ de: compte, vers: compte, denom: this.denom, montant: 1, memo });
    const authInfoBytes = infosAuthCosmos({ cle: cle.pubKey, sequence: compteChaine.sequence ?? "0", denom: this.denom, frais, gaz });
    surEtat("signature", { cout: frais });
    let s;
    try { s = await k.signDirect(this.id, compte, { bodyBytes, authInfoBytes, chainId: this.id, accountNumber: BigInt(compteChaine.account_number ?? "0") }, { preferNoSetFee: true, preferNoSetMemo: true }); }
    catch (e) { throw this.erreur(e); }
    const sig = typeof s?.signature?.signature === "string" ? deBase64Cosmos(s.signature.signature) : null;
    if (!sig || sig.length !== 64) throw new ErreurPortefeuille("erreur", "Keplr n'a pas rendu de signature");
    const brute = txBruteCosmos(s.signed?.bodyBytes ?? bodyBytes, s.signed?.authInfoBytes ?? authInfoBytes, sig);
    const envoi = await this.api("/cosmos/tx/v1beta1/txs", { tx_bytes: base64Cosmos(brute), mode: "BROADCAST_MODE_SYNC" });
    const rep = envoi?.tx_response;
    if (!rep?.txhash) throw new ErreurPortefeuille("chaine", "diffusion refusée");
    if (rep.code !== 0) throw this.erreur(new Error(rep.raw_log || "code " + rep.code));
    const hash = rep.txhash;
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < this.essais; i++) {
      const d = await this.api(`/cosmos/tx/v1beta1/txs/${hash}`).catch(() => null);
      if (d?.tx_response) {
        if (d.tx_response.code !== 0) throw new ErreurPortefeuille("chaine", "transaction échouée : " + String(d.tx_response.raw_log ?? "").slice(0, 200), { hash });
        if (PortefeuilleCosmos.noteDe(d.tx, compte) !== memo) throw new ErreurPortefeuille("chaine", "la note relue ne correspond pas", { hash });
        return { numero: nombre + 1, hash, lien: lienTx(this.reseau, hash), compte };
      }
      await attendre(this.pas);
    }
    throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ── Starknet (TEST, Sepolia) : la note dans l'événement Note du mini-contrat NoteAelora, signé par Ready (ex-Argent X) ou Braavos ──
class PortefeuilleStarknet {
  constructor({ reseau, portefeuilles }) {
    this.reseau = reseau; this.art = { jeux: JEUX }; this.pas = 3000; this.essais = 60;
    this.liste = portefeuilles ?? (() => portefeuillesStarknet());
    this.contrat = felt(reseau.contratNote);
  }
  present() { return true; }
  wallet() {
    const l = this.liste();
    return (l.find((x) => /argent|ready/i.test(x.cle + " " + x.nom)) ?? l.find((x) => /braavos/i.test(x.cle + " " + x.nom)) ?? l[0])?.w ?? null;
  }
  exiger() {
    const w = this.wallet();
    if (!w) throw new ErreurPortefeuille("sansPortefeuille", "aucun portefeuille Starknet (Ready ou Braavos) dans ce navigateur");
    return w;
  }
  erreur(e) {
    if (e instanceof ErreurPortefeuille) return e;
    const m = String(e?.message ?? e);
    if (estRefus(e) || e?.code === 113 || /abort|reject|refus|denied|cancel/i.test(m)) return new ErreurPortefeuille("refuse", m);
    if (/insufficient|exceed balance|balance is smaller/i.test(m)) return new ErreurPortefeuille("pasAssez", m);
    return new ErreurPortefeuille("erreur", m);
  }
  async demande(type, params) { const w = this.exiger(); return params === undefined ? w.request({ type }) : w.request({ type, params }); }
  async connecter() {
    let l;
    try { l = await this.demande("wallet_requestAccounts", { silent_mode: false }); } catch (e) { throw this.erreur(e); }
    const a = felt(l?.[0]);
    if (!a) throw new ErreurPortefeuille("refuse", "aucun compte Starknet");
    return a;
  }
  async adresseSiConnecte() {
    if (!this.wallet()) return null;
    try { return felt((await this.demande("wallet_requestAccounts", { silent_mode: true }))?.[0]); } catch { return null; }
  }
  async surLeBonReseau() {
    try { return String(await this.demande("wallet_requestChainId")).toLowerCase() === (this.reseau.idChaineStarknet ?? CHAINE_SEPOLIA); } catch { return false; }
  }
  async changerReseau() {
    try { await this.demande("wallet_switchStarknetChain", { chainId: this.reseau.idChaineStarknet ?? CHAINE_SEPOLIA }); } catch (e) { throw this.erreur(e); }
  }
  async pret({ demander = true } = {}) {
    this.exiger();
    let a = await this.adresseSiConnecte();
    if (!a) { if (!demander) throw new ErreurPortefeuille("refuse", "portefeuille Starknet non connecté"); a = await this.connecter(); }
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", "le portefeuille n'est pas sur Starknet Sepolia");
    return a;
  }
  async rpc(method, params) {
    const r = await fetch(this.reseau.api, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const d = await r.json().catch(() => null);
    if (d?.error) { if (d.error.code === 29) return null; throw new ErreurPortefeuille("chaine", "Starknet " + d.error.code + " " + String(d.error.message ?? "").slice(0, 200)); }
    if (!r.ok || !d) throw new ErreurPortefeuille("chaine", "Starknet " + r.status);
    return d.result;
  }
  noteDe(ev, compte) {
    if (felt(ev?.from_address) !== this.contrat || felt(ev.keys?.[0]) !== felt(SELECTEUR_NOTE) || felt(ev.keys?.[1]) !== compte) return null;
    return lireByteArray(ev.data);
  }
  /** les notes envoyées par le compte : [{ point, hash }], de la plus ancienne à la plus récente */
  async lire(compte) {
    if (!this.contrat) throw new ErreurPortefeuille("chaine", "contrat de note Starknet non déployé");
    const l = []; let jeton;
    for (let page = 0; page < 20; page++) {
      const filtre = { from_block: { block_number: this.reseau.blocDepart ?? 0 }, to_block: "latest", address: this.contrat, keys: [[SELECTEUR_NOTE], [compte]], chunk_size: 1000 };
      if (jeton) filtre.continuation_token = jeton;
      const d = await this.rpc("starknet_getEvents", { filter: filtre });
      for (const ev of d?.events ?? []) { const t = this.noteDe(ev, compte), point = t ? lireMemo(t) : null; if (point) l.push({ point, hash: felt(ev.transaction_hash) }); }
      jeton = d?.continuation_token; if (!jeton) break;
    }
    return l;
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    if (!this.contrat) throw new ErreurPortefeuille("chaine", "contrat de note Starknet non déployé");
    surEtat("preparation");
    const s = await this.rpc("starknet_call", { request: { contract_address: JETON_STRK, entry_point_selector: SELECTEUR_SOLDE, calldata: [compte] }, block_id: "latest" });
    const solde = BigInt(s?.[0] ?? 0) + (BigInt(s?.[1] ?? 0) << 128n), cout = 10n ** 17n; // 0.1 STRK de marge
    if (solde < cout) throw new ErreurPortefeuille("pasAssez", "pas assez de STRK de test", { cout, solde });
    const avant = await this.lire(compte).catch(() => []);
    const nombre = avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    const memo = memoSauvegarde(point);
    surEtat("signature", { cout });
    let r;
    try { r = await this.demande("wallet_addInvokeTransaction", { calls: [{ contract_address: this.contrat, entry_point: "noter", calldata: byteArray(memo) }] }); }
    catch (e) { throw this.erreur(e); }
    const hash = felt(r?.transaction_hash);
    if (!hash) throw new ErreurPortefeuille("erreur", "le portefeuille n'a pas rendu d'empreinte de transaction");
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < this.essais; i++) {
      const rec = await this.rpc("starknet_getTransactionReceipt", [hash]).catch(() => null);
      if (rec?.execution_status) {
        if (rec.execution_status !== "SUCCEEDED") throw new ErreurPortefeuille("chaine", "transaction annulée : " + String(rec.revert_reason ?? "").slice(0, 200), { hash });
        if (!(rec.events ?? []).some((ev) => this.noteDe(ev, compte) === memo)) throw new ErreurPortefeuille("chaine", "la note relue ne correspond pas", { hash });
        return { numero: nombre + 1, hash, lien: lienTx(this.reseau, hash), compte };
      }
      await attendre(this.pas);
    }
    throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ── Tezos (TEST, Shadownet) : la note en paramètre (bytes) du mini-contrat NoteAelora, signée par Temple ──
class PortefeuilleTezos {
  constructor({ reseau, fenetre }) {
    this.reseau = reseau; this.art = { jeux: JEUX }; this.pas = 3000; this.essais = 40;
    this.w = fenetre ?? globalThis; this.contrat = reseau.contratNote ?? null;
    this.appMeta = { name: "Wind of Hunger — Aelora" };
  }
  present() { return true; }
  demande(payload, delai) { return demandeTemple(payload, { w: this.w, delai }); }
  async exiger() { if (!(await templePresent({ w: this.w }))) throw new ErreurPortefeuille("sansPortefeuille", "Temple n'est pas installé dans ce navigateur"); }
  erreur(e) {
    if (e instanceof ErreurPortefeuille) return e;
    const p = e?.temple, m = String(e?.message ?? e);
    if (p === "NOT_GRANTED" || estRefus(e) || /reject|declin|denied|cancel|NOT_GRANTED/i.test(m)) return new ErreurPortefeuille("refuse", m);
    if (e?.delai) return new ErreurPortefeuille("delai", m);
    if (/balance_too_low|insufficient|tez_balance/i.test(m)) return new ErreurPortefeuille("pasAssez", m);
    return new ErreurPortefeuille("erreur", m);
  }
  async permission() {
    try { return (await this.demande({ type: "GET_CURRENT_PERMISSION_REQUEST" }, 5000))?.permission ?? null; } catch { return null; }
  }
  async connecter() {
    await this.exiger();
    let r;
    try { r = await this.demande({ type: "PERMISSION_REQUEST", network: this.reseau.reseauTemple ?? "shadownet", appMeta: this.appMeta }, 300_000); } catch (e) { throw this.erreur(e); }
    if (!adresseTezos(r?.pkh)) throw new ErreurPortefeuille("refuse", "aucun compte Tezos");
    this.rpcTemple = r.rpc;
    return r.pkh;
  }
  async adresseSiConnecte() {
    if (!(await templePresent({ w: this.w }))) return null;
    const p = await this.permission();
    if (!adresseTezos(p?.pkh)) return null;
    this.rpcTemple = p.rpc;
    return p.pkh;
  }
  /** le réseau choisi par Temple : on demande l'identifiant de chaîne à son nœud */
  async surLeBonReseau() {
    const rpc = this.rpcTemple;
    if (!rpc) return false;
    try { return (await (await fetch(String(rpc).replace(/\/+$/, "") + "/chains/main/chain_id")).json()) === (this.reseau.idChaineTezos ?? ID_CHAINE_SHADOWNET); }
    catch { return /shadownet/i.test(String(rpc)); }
  }
  async pret({ demander = true } = {}) {
    await this.exiger();
    let a = await this.adresseSiConnecte();
    if (!a) { if (!demander) throw new ErreurPortefeuille("refuse", "Temple non connecté"); a = await this.connecter(); }
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", "Temple n'est pas sur Shadownet");
    return a;
  }
  async tzkt(chemin) {
    const r = await fetch(String(this.reseau.tzkt).replace(/\/+$/, "") + chemin);
    if (!r.ok) throw new ErreurPortefeuille("chaine", "TzKT " + r.status);
    return r.json();
  }
  /** les notes envoyées par le compte : [{ point, hash }], de la plus ancienne à la plus récente (1000 dernières) */
  async lire(compte) {
    if (!contratTezos(this.contrat)) throw new ErreurPortefeuille("chaine", "contrat de note Tezos non déployé");
    const l = await this.tzkt(`/v1/operations/transactions?sender=${compte}&target=${this.contrat}&status=applied&sort.asc=id&limit=1000`);
    return (l ?? []).flatMap((t) => { const texte = lireNoteTezos(t, this.contrat, compte), point = texte ? lireMemo(texte) : null; return point ? [{ point, hash: t.hash }] : []; });
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    if (!contratTezos(this.contrat)) throw new ErreurPortefeuille("chaine", "contrat de note Tezos non déployé");
    surEtat("preparation");
    const solde = BigInt(await this.tzkt(`/v1/accounts/${compte}/balance`).catch(() => 0)), cout = 50_000n; // 0.05 tez de marge
    if (solde < cout) throw new ErreurPortefeuille("pasAssez", "pas assez de tez de test", { cout, solde });
    const avant = await this.lire(compte).catch(() => []);
    const nombre = avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    const memo = memoSauvegarde(point);
    surEtat("signature", { cout });
    let r;
    try { r = await this.demande({ type: "OPERATION_REQUEST", sourcePkh: compte, opParams: operationNote(this.contrat, memo) }, 300_000); } catch (e) { throw this.erreur(e); }
    const hash = String(r?.opHash ?? "");
    if (!/^o[1-9A-HJ-NP-Za-km-z]{50}$/.test(hash)) throw new ErreurPortefeuille("erreur", "Temple n'a pas rendu d'empreinte d'opération");
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < this.essais; i++) {
      const ops = await this.tzkt(`/v1/operations/${hash}`).catch(() => []);
      const t = (ops ?? []).find((o) => o.type === "transaction" && o.target?.address === this.contrat);
      if (t) {
        if (t.status !== "applied") throw new ErreurPortefeuille("chaine", "opération refusée par Tezos : " + t.status, { hash });
        if (lireNoteTezos(t, this.contrat, compte) !== memo) throw new ErreurPortefeuille("chaine", "la note relue ne correspond pas", { hash });
        return { numero: nombre + 1, hash, lien: lienTx(this.reseau, hash), compte };
      }
      await attendre(this.pas);
    }
    throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

// ── XRPL (TEST, testnet) : la note en mémo d'un paiement de 1 drop vers le trou noir, signé par GemWallet ──
class PortefeuilleXrpl {
  constructor({ reseau, fenetre }) {
    this.reseau = reseau; this.art = { jeux: JEUX }; this.pas = 3000; this.essais = 30;
    this.w = fenetre ?? globalThis; this.adresse = null;
    this.WS = undefined; this.delaiWs = 10_000; // essais : faux WebSocket ; false = sans WebSocket
  }
  present() { return true; }
  async appel(type, payload, delai = 300_000) {
    const r = await demandeGem(type, payload, { w: this.w, delai });
    if (r === null) throw new ErreurPortefeuille("delai", "GemWallet n'a pas répondu");
    if (r.error) {
      const m = String(r.error?.message ?? r.error);
      throw new ErreurPortefeuille(estRefus(r.error) || /reject|refus|denied|cancel/i.test(m) ? "refuse" : /fund|insufficient|unfunded|reserve/i.test(m) ? "pasAssez" : "erreur", m);
    }
    if (r.result === undefined || r.result === null) throw new ErreurPortefeuille("refuse", "refusé dans GemWallet");
    return r.result;
  }
  async exiger() { if (!(await gemPresent({ w: this.w }))) throw new ErreurPortefeuille("sansPortefeuille", "GemWallet n'est pas installé dans ce navigateur"); }
  async connecter() {
    await this.exiger();
    const titre = this.w.document?.title ?? "Wind of Hunger — Aelora";
    const r = await this.appel("REQUEST_GET_ADDRESS/V3", { url: this.w.location?.origin ?? "", title: titre });
    if (!adresseXrpl(r?.address)) throw new ErreurPortefeuille("refuse", "aucun compte XRPL");
    return (this.adresse = r.address);
  }
  async adresseSiConnecte() { return this.adresse; }
  async surLeBonReseau() {
    let r;
    try { r = await this.appel("REQUEST_GET_NETWORK/V3", undefined, 5000); } catch { return false; }
    return r?.network === (this.reseau.reseauGem ?? "Testnet") && (r.chain === undefined || r.chain === "XRPL");
  }
  async pret({ demander = true } = {}) {
    await this.exiger();
    const a = this.adresse ?? (demander ? await this.connecter() : null);
    if (!a) throw new ErreurPortefeuille("refuse", "GemWallet non connecté");
    if (!(await this.surLeBonReseau())) throw new ErreurPortefeuille("mauvaisReseau", "GemWallet n'est pas sur le testnet XRPL");
    return a;
  }
  async rpc(method, params) {
    const r = await fetch(this.reseau.rpc, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ method, params: [params] }) });
    if (!r.ok) throw new ErreurPortefeuille("chaine", "XRPL " + r.status);
    return (await r.json())?.result ?? {};
  }
  /** une page de l'historique d'un compte. Par WebSocket sur un nœud qui garde tout (reseau.ws), l'un après l'autre : le nœud
   *  « rpc » ne garde qu'une heure de registres environ, et rendrait « aucune sauvegarde » pour une note plus ancienne.
   *  Si aucun ne répond : erreur, jamais une liste vide. Sans reseau.ws (ancien catalogue) : le JSON-RPC, comme avant. */
  async historique(params) {
    const noeuds = [].concat(this.reseau.ws ?? []), WS = this.WS ?? globalThis.WebSocket;
    if (!noeuds.length || typeof WS !== "function") return this.rpc("account_tx", params);
    let derniere;
    for (const url of noeuds) {
      try { return await commandeWs(url, "account_tx", params, { WS, delai: this.delaiWs }); } catch (e) { derniere = e; }
    }
    throw new ErreurPortefeuille("chaine", "XRPL : historique injoignable (" + (derniere?.message ?? derniere) + ")");
  }
  /** les notes envoyées par le compte : [{ point, hash }], de la plus ancienne à la plus récente */
  async lire(compte) {
    const l = [];
    let marker;
    for (let page = 0; page < 10; page++) {
      const r = await this.historique({ account: compte, ledger_index_min: -1, ledger_index_max: -1, forward: true, limit: 200, ...(marker ? { marker } : {}) });
      if (r.error === "actNotFound") return [];
      if (r.error) throw new ErreurPortefeuille("chaine", "XRPL " + r.error);
      for (const e of r.transactions ?? []) {
        const texte = lireNoteXrpl(e, compte), point = texte ? lireMemo(texte) : null;
        if (point) l.push({ point, hash: hashEntree(e) });
      }
      if (!r.marker) break;
      marker = r.marker;
    }
    return l;
  }
  async enregistrer(point, surEtat = () => {}) {
    surEtat("connexion");
    const compte = await this.pret();
    surEtat("preparation");
    const info = await this.rpc("account_info", { account: compte, ledger_index: "validated" });
    if (info.error === "actNotFound") throw new ErreurPortefeuille("pasAssez", "compte XRPL de test pas encore activé (robinet)", { cout: 1_000_000n, solde: 0n });
    const d = info.account_data ?? {};
    const solde = BigInt(d.Balance ?? 0), cout = 1n + 1000n; // 1 drop + frais (12 drops, ×80 de marge)
    const reserve = 1_000_000n + 200_000n * BigInt(d.OwnerCount ?? 0); // réserve du testnet : 1 XRP + 0,2 par objet
    if (solde < reserve + cout) throw new ErreurPortefeuille("pasAssez", "pas assez de XRP de test", { cout, solde });
    const avant = await this.lire(compte).catch(() => []);
    const nombre = avant.filter((n) => n.point.jeu === point.jeu && n.point.emplacement === (point.emplacement | 0)).length;
    const memo = memoSauvegarde(point);
    surEtat("signature", { cout });
    const r = await this.appel("REQUEST_SEND_PAYMENT/V3", paiementNote(memo));
    const hash = String(r?.hash ?? "").toUpperCase();
    if (!/^[0-9A-F]{64}$/.test(hash)) throw new ErreurPortefeuille("erreur", "GemWallet n'a pas rendu d'empreinte de transaction");
    surEtat("attente", { hash, lien: lienTx(this.reseau, hash) });
    for (let i = 0; i < this.essais; i++) {
      const t = await this.rpc("tx", { transaction: hash }).catch(() => ({}));
      if (t.validated) {
        const e = { tx: t, meta: t.meta, validated: true };
        if (t.meta?.TransactionResult !== "tesSUCCESS") throw new ErreurPortefeuille("chaine", "transaction refusée par XRPL : " + t.meta?.TransactionResult, { hash });
        if (lireNoteXrpl(e, compte) !== memo) throw new ErreurPortefeuille("chaine", "la note relue ne correspond pas", { hash });
        return { numero: nombre + 1, hash, lien: lienTx(this.reseau, hash), compte };
      }
      await attendre(this.pas);
    }
    throw new ErreurPortefeuille("delai", "toujours en attente", { hash });
  }
  async verifier(compte, point) { return etatDepuis((await this.lire(compte)).map((n) => n.point), point); }
}

const FAMILLES = { solana: PortefeuilleSolana, near: PortefeuilleNear, cardano: PortefeuilleCardano, casper: PortefeuilleCasper, tron: PortefeuilleTron, ton: PortefeuilleTon, evmjournal: PortefeuilleEvmJournal, bitcoin: PortefeuilleBitcoin, stellar: PortefeuilleStellar, algorand: PortefeuilleAlgorand, sui: PortefeuilleSui, aptos: PortefeuilleAptos, cosmos: PortefeuilleCosmos, starknet: PortefeuilleStarknet, tezos: PortefeuilleTezos, xrpl: PortefeuilleXrpl };
export function creerPortefeuille(o) {
  const F = FAMILLES[o?.reseau?.famille];
  if (!F) throw new ErreurPortefeuille("erreur", "famille non branchée : " + o?.reseau?.famille);
  return new F(o);
}
