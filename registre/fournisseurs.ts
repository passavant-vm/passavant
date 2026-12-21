// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Fournisseurs du registre de sauvegardes : UNE interface par chaîne et par réseau (local / testnet / principal).
// Seul « local » est écrit et activé : le registre (registre/registre.ts) est joué par l'interpréteur de la
// chaîne, en mémoire sur cette machine, avec des comptes de test (des noms ; leurs clés éventuelles sont dérivées du
// nom par le banc d'essai de chaque interpréteur, jamais de vraies clés).
// « testnet » / « principal » : c'est le NAVIGATEUR du joueur qui parle au réseau, par son portefeuille (il signe et
// envoie ; ce service ne voit aucune clé et ne contacte aucun réseau). Famille EVM branchée : evm-navigateur.mjs
// (EIP-1193, MetaMask), dépôts notés par evm.ts dans reseaux.json, réseaux décrits dans reseaux-catalogue.mjs.
// Côté service, un réseau réel reste donc un `FournisseurReseau` qui refuse les appels serveur.
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Wallet } from "ethers";
import { compileProgram } from "../src/bytecode.ts";
import type { HostDef } from "../src/conformance.ts";
import { runOnVm, type Scenario, type Step, type StepTrace } from "../src/scenario.ts";
import { HISTORIQUE, NUMERO_JEU, registre } from "./registre.ts";

export type Reseau = "local" | "testnet" | "principal";

/** Ce que le jeu inscrit : l'empreinte d'un emplacement et sa méta courte (la date est celle de la chaîne). */
export interface PointDeControle {
  jeu: string; // "seed" | "hunger" | "prism"
  emplacement: number;
  empreinte: string; // 0x + 64 hexadécimaux
  chapitre: number;
  version: number;
  signature?: string; // 0x + 64 hexadécimaux : 32 octets UTF-8 complétés de zéros (absente : aucune)
}

/** Fiche lue sur la chaîne pour (joueur, jeu, emplacement). */
export interface Fiche {
  empreinte: string;
  chapitre: number;
  version: number;
  date: number; // secondes, horloge de la chaîne
  nombre: number; // numéro de la dernière inscription
  signature?: string; // la signature de la dernière inscription (absente : aucune)
}

/** signature vide : 32 octets à zéro (les inscriptions faites avant la signature sont rejouées avec elle) */
const SIGNATURE_VIDE = `0x${"0".repeat(64)}`;

export interface Inscription {
  numero: number;
  empreinte: string;
  chapitre: number;
  date: number;
}

/**
 * Portefeuille du joueur (réseaux réels) : c'est lui qui signe, dans le navigateur du joueur. Le service ne voit jamais
 * de clé. Forme côté navigateur, la même pour chaque famille (EVM : `PortefeuilleEvm` de evm-navigateur.mjs) :
 *   present() · connecter() · adresseSiConnecte() · surLeBonReseau() · changerReseau() · enregistrer(point, surEtat)
 *   · verifier(qui, point) · lien(quoi, valeur) ; erreurs : ErreurPortefeuille.code (sansPortefeuille, refuse,
 *   mauvaisReseau, pasAssez, chaine, absent, delai, perime, erreur).
 * L'interface ci-dessous en est la vue minimale pour un client hors navigateur (application, essais).
 */
export interface Portefeuille {
  /** adresse du joueur sur cette chaîne */
  adresse(): Promise<string>;
  /** signe et envoie l'appel préparé ; rend l'identifiant de la transaction */
  signerEtEnvoyer(appel: { contrat: string; pointEntree: string; arguments: unknown[] }): Promise<string>;
}

export interface Fournisseur {
  chaine: string; // identifiant (« evm », « solana »…)
  nom: string; // nom lisible
  famille: string;
  reseau: Reseau;
  /** une inscription prend plus que quelques secondes (interpréteur compilé à chaque fois) */
  lente: boolean;
  /** `true`, ou la raison pour laquelle on ne peut pas l'utiliser ici */
  disponible(): true | string;
  /** nom du compte (local) ou adresse (réseau réel) du joueur sur cette chaîne */
  compte(joueur: string): string;
  enregistrer(joueur: string, p: PointDeControle): Promise<{ numero: number; fiche: Fiche }>;
  lire(joueur: string, jeu: string, emplacement: number): Promise<{ fiche: Fiche | null; historique: Inscription[] }>;
}

// ───────────────────────────── local : l'interpréteur de la chaîne, sur cette machine

interface Journal {
  /** empreinte du programme compilé : si le contrat change, l'histoire est rejouée sur le nouveau */
  programme: string;
  accounts: Record<string, number>;
  /** appels réussis, dans l'ordre (l'état de la chaîne locale = ces appels rejoués) */
  steps: Step[];
  dernier: number; // heure (s) de la dernière inscription
  /** ce que la chaîne a rendu à chaque inscription, par « joueur|jeu|emplacement » */
  index: Record<string, { fiche: Fiche; historique: Inscription[] }>;
}

const nomCompte = (joueur: string) => `j${joueur}`;
const cle = (joueur: string, jeu: string, emplacement: number) => `${joueur}|${jeu}|${emplacement}`;
const num = (x: unknown) => Number(x ?? 0);

/**
 * Pile locale d'une chaîne. L'interpréteur de chaque chaîne est une machine de test qui rejoue un scénario
 * (src/conformance.ts, `HOSTS`) : l'état de la chaîne locale est donc l'histoire des appels, gardée sur disque
 * (`<dossier>/<chaine>.json`) et rejouée en entier à chaque inscription, suivie de la lecture de la fiche. Ce que
 * la chaîne rend (numéro, fiche) est noté dans l'index, qui sert les lectures sans tout rejouer.
 */
export class FournisseurLocal implements Fournisseur {
  readonly reseau = "local" as const;
  readonly chaine: string;
  readonly nom: string;
  readonly famille: string;
  readonly lente: boolean;
  private host?: HostDef;
  private fichier: string;
  private journal: Journal;
  private file: Promise<unknown> = Promise.resolve();
  private refus?: string;

  /** `host` absent : la machine de référence pivot (src/vm.ts), sans chaîne. */
  constructor(dossier: string, host?: HostDef, refus?: string) {
    this.host = host;
    this.chaine = host?.id ?? "pivot";
    this.nom = host ? host.label.replace(/ \(.*\)$/, "").replace(/^EVM en mémoire$/, "Ethereum (EVM)") : "Machine de référence pivot (sans chaîne)";
    this.famille = host?.family ?? "pivot";
    this.lente = !!host && host.family !== "evm";
    this.refus = refus;
    this.fichier = path.join(dossier, `${this.chaine}.json`);
    const programme = createHash("sha256").update(compileProgram(registre()).code).digest("hex");
    let j: Journal | undefined;
    try {
      j = JSON.parse(fs.readFileSync(this.fichier, "utf8")) as Journal;
    } catch {
      /* chaîne neuve */
    }
    this.journal = j ?? { programme, accounts: {}, steps: [], dernier: 0, index: {} };
    this.journal.programme = programme;
    // inscriptions notées avant l'ajout de la signature : rejouées avec une signature vide
    for (const s of this.journal.steps as Array<{ call?: string; args?: Record<string, unknown> }>) if (s.call === "enregistrer" && s.args && s.args.signature === undefined) s.args.signature = SIGNATURE_VIDE;
  }

  disponible(): true | string {
    if (this.refus) return this.refus;
    return this.host ? this.host.enabled() : true;
  }

  compte(joueur: string): string {
    const n = nomCompte(joueur);
    // famille EVM : l'adresse que le banc d'essai dérive du nom (clé d'essai publique, jamais un vrai portefeuille)
    if (this.famille === "evm") return new Wallet(`0x${createHash("sha256").update(`pivot-scenario:${n}`).digest("hex")}`).address;
    return n;
  }

  private async jouer(sc: Scenario): Promise<StepTrace[]> {
    if (!this.host) return runOnVm(registre(), sc);
    return (await this.host.run(registre(), sc, {})).trace;
  }

  private sauver() {
    fs.mkdirSync(path.dirname(this.fichier), { recursive: true });
    const tmp = `${this.fichier}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.journal));
    fs.renameSync(tmp, this.fichier);
  }

  enregistrer(joueur: string, p: PointDeControle): Promise<{ numero: number; fiche: Fiche }> {
    // une inscription à la fois par chaîne : chacune rejoue l'histoire laissée par la précédente
    const r = this.file.then(() => this.inscrire(joueur, p));
    this.file = r.catch(() => undefined);
    return r;
  }

  private async inscrire(joueur: string, p: PointDeControle): Promise<{ numero: number; fiche: Fiche }> {
    const ok = this.disponible();
    if (ok !== true) throw new Error(ok);
    const n = nomCompte(joueur);
    const jeu = NUMERO_JEU[p.jeu];
    const at = Math.max(this.journal.dernier + 1, Math.floor(Date.now() / 1000));
    const appel: Step = { call: "enregistrer", from: n, args: { jeu, emplacement: p.emplacement, empreinte: p.empreinte, chapitre: p.chapitre, version: p.version, signature: p.signature ?? SIGNATURE_VIDE }, at };
    const lecture: Step = { read: "fiche", key: { key: ["fiche", `@${n}`, jeu, p.emplacement] } };
    const accounts = { ...this.journal.accounts, [n]: 0 };
    const trace = await this.jouer({ name: `registre ${this.chaine}`, accounts, steps: [...this.journal.steps, appel, lecture] });
    const t = trace[trace.length - 2];
    const lu = trace[trace.length - 1]?.read as Record<string, string> | null | undefined;
    if (!t || t.ok !== true) throw new Error(`refusé par la chaîne : ${t?.error ?? "pas de trace"}`);
    if (!lu || lu.empreinte?.toLowerCase() !== p.empreinte.toLowerCase()) throw new Error("la fiche relue sur la chaîne ne porte pas l'empreinte inscrite");
    const fiche: Fiche = { empreinte: lu.empreinte.toLowerCase(), chapitre: num(lu.chapitre), version: num(lu.version), date: num(lu.date), nombre: num(lu.nombre), ...(lu.signature && !/^0x0*$/i.test(lu.signature) ? { signature: lu.signature.toLowerCase() } : {}) };
    const numero = num(t.returned);
    const k = cle(joueur, p.jeu, p.emplacement);
    const avant = this.journal.index[k]?.historique ?? [];
    this.journal.accounts = accounts;
    this.journal.steps.push(appel);
    this.journal.dernier = at;
    this.journal.index[k] = { fiche, historique: [{ numero, empreinte: fiche.empreinte, chapitre: fiche.chapitre, date: fiche.date }, ...avant].slice(0, HISTORIQUE) };
    this.sauver();
    return { numero, fiche };
  }

  async lire(joueur: string, jeu: string, emplacement: number): Promise<{ fiche: Fiche | null; historique: Inscription[] }> {
    await this.file;
    const e = this.journal.index[cle(joueur, jeu, emplacement)];
    return { fiche: e?.fiche ?? null, historique: e?.historique ?? [] };
  }
}

// ───────────────────────────── réseaux réels : prévus, NON activés

/**
 * Fournisseur d'un réseau réel (testnet ou principal), vu du SERVICE : il refuse tout, exprès. Sur un réseau réel,
 * l'inscription part du navigateur, signée par le portefeuille du joueur (navigateur/chaine.mjs →
 * registre/evm-navigateur.mjs pour la famille EVM) ; le service ne fait que servir la configuration
 * (GET /reseaux) et noter les dépôts faits par l'opérateur (POST /reseaux). Voir SAUVEGARDE-CHAINE.md.
 */
export class FournisseurReseau implements Fournisseur {
  readonly lente = true;
  readonly chaine: string;
  readonly nom: string;
  readonly famille: string;
  readonly reseau: Exclude<Reseau, "local">;
  constructor(chaine: string, nom: string, famille: string, reseau: Exclude<Reseau, "local">) {
    this.chaine = chaine;
    this.nom = nom;
    this.famille = famille;
    this.reseau = reseau;
  }
  disponible(): string {
    return `réseau ${this.reseau} : l'inscription est signée par le portefeuille du joueur dans la page, pas par ce service`;
  }
  compte(): string {
    throw new Error(this.disponible());
  }
  async enregistrer(): Promise<never> {
    throw new Error(this.disponible());
  }
  async lire(): Promise<never> {
    throw new Error(this.disponible());
  }
}
