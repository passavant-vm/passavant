// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Service local du registre de sauvegardes — 127.0.0.1 SEULEMENT, aucune requête vers l'extérieur.
//
//   node registre/service.ts [port]          (8094 par défaut)
//   PIVOT_SOLANA=1 PIVOT_NEAR=1 … node registre/service.ts      (ajoute les chaînes lentes, voir plus bas)
//
// Une pile locale par chaîne (registre/fournisseurs.ts, `FournisseurLocal`) : le registre pivot
// (registre.ts) joué par l'interpréteur de la chaîne, l'histoire gardée dans REGISTRE_DONNEES
// (par défaut donnees/chaine/ à la racine, non versionné). Comptes de test : un nom par joueur (« j » +
// l'identifiant tiré au hasard par le navigateur) ; aucune vraie clé n'est lue ni écrite.
//
// Chaînes : la machine de référence pivot et la famille EVM en mémoire (Ethereum, Avalanche, Polygon, XRPL EVM,
// Rootstock, BNB, Hedera, Telcoin, Tron) sont toujours là ; les autres interpréteurs compilent du Rust, de l'Aiken,
// du Move, du Cairo… à chaque inscription (lent) et ne sont ouverts que sous leur variable, comme dans
// src/conformance.ts (PIVOT_SOLANA, PIVOT_CARGO pour Casper, PIVOT_AIKEN, PIVOT_NEAR, PIVOT_COSMWASM, PIVOT_SOROBAN,
// PIVOT_TON, PIVOT_ICP, PIVOT_APTOS, PIVOT_SUI, PIVOT_TEZOS, PIVOT_STARKNET). Algorand est fermé ici : son banc lance
// un nœud algod.
//
// API (JSON) :
//   GET  /chaines                                        → { chaines: [{ id, nom, famille, reseau, disponible, raison?, lente }] }
//   POST /enregistrer { chaine, joueur, jeu, emplacement, empreinte, chapitre, version, signature? } → { ok, numero, fiche, compte }
//                     (signature : 0x + 64 hexadécimaux, 32 octets UTF-8 complétés de zéros ; absente : aucune)
//   GET  /lire?chaine=&joueur=&jeu=&emplacement=         → { fiche | null, historique }
//   POST /verifier { chaine, joueur, jeu, emplacement, empreinte } → { etat: "identique" | "modifiee" | "absente", ancienne?, fiche }
//   GET  /chaine.mjs                                     → le module commun des pages (navigateur/chaine.mjs)
// Réseaux réels (le portefeuille du joueur signe dans la page ; ce service n'envoie RIEN sur un réseau, ne voit aucune clé) :
//   GET  /reseaux                                        → { reseaux: [catalogue + dépôt noté dans reseaux.json] }
//   POST /reseaux { reseau, chainId, registre, programme, bloc, deposant, txInterpreteur, txProgramme, empreinteProgramme }
//                                                        → note un dépôt fait depuis /deployer (réseaux actifs seulement)
//   GET  /registre-evm.json                              → octets de l'interpréteur et du registre, sélecteurs, erreurs
//   GET  /deployer                                       → la page de dépôt (MetaMask) ; /evm-navigateur.mjs, /reseaux-catalogue.mjs
// Les pages des jeux (autre port de 127.0.0.1 ou localhost) y ont accès (CORS limité à ces origines).
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HOSTS } from "../src/conformance.ts";
import { artefactsEvm, FICHIER_RESEAUX, noterDeploiement, reseauxPourPage } from "./evm.ts";
import { FournisseurLocal, type Fournisseur } from "./fournisseurs.ts";
import { EMPLACEMENTS, NUMERO_JEU } from "./registre.ts";
import { CATALOGUE } from "./reseaux-catalogue.mjs";
import { relaisKoios } from "../navigateur/cardano-note.mjs";
import { relaisCasper } from "../navigateur/casper-deploy.mjs";

const ICI = path.dirname(fileURLToPath(import.meta.url));
const MODULE_JEUX = path.join(ICI, "..", "navigateur", "chaine.mjs");
/** fichiers servis tels quels (pages et modules sans dépendance du navigateur) */
const FICHIERS: Record<string, [string, string]> = {
  "/deployer": [path.join(ICI, "deployer.html"), "text/html; charset=utf-8"],
  "/deployer.html": [path.join(ICI, "deployer.html"), "text/html; charset=utf-8"],
  "/evm-navigateur.mjs": [path.join(ICI, "evm-navigateur.mjs"), "text/javascript; charset=utf-8"],
  "/reseaux-catalogue.mjs": [path.join(ICI, "reseaux-catalogue.mjs"), "text/javascript; charset=utf-8"],
  // Solana, NEAR, Cardano… : le module des notes et les modules dont il se sert (navigateur/)
  ...Object.fromEntries(["memo-navigateur.mjs", "solana-note.mjs", "cardano-note.mjs", "meteor-near.mjs", "cardano-csl.mjs", "cardano-csl.wasm", "casper-deploy.mjs", "ton-note.mjs", "stellar-note.mjs", "algorand-note.mjs", "sui-note.mjs", "aptos-note.mjs", "cosmos-note.mjs", "starknet-note.mjs", "starknet-classe-note.mjs", "tezos-note.mjs", "xrpl-note.mjs"]
    .map((f) => ["/" + f, [path.join(ICI, "..", "navigateur", f), f.endsWith(".wasm") ? "application/wasm" : "text/javascript; charset=utf-8"] as [string, string]])),
};
/** Koios de Cardano preprod (le catalogue) : relayé sous /cardano/… pour les notes de sauvegarde (pas d'en-tête CORS chez Koios) */
const KOIOS = String((CATALOGUE as { id: string; koios?: string }[]).find((r) => r.id === "cardano-preprod")?.koios ?? "https://preprod.koios.rest/api/v1");
/** nœud RPC de Casper testnet (le catalogue) : relayé sous POST /casper/rpc, quelques méthodes seulement (pas d'en-tête CORS) */
const CASPER_RPC = String((CATALOGUE as { id: string; rpc?: string[] }[]).find((r) => r.id === "casper-testnet")?.rpc?.[0] ?? "https://node.testnet.casper.network/rpc");
/** fiche TON Connect du jeu (le portefeuille l'affiche quand il demande la connexion) */
const MANIFESTE_TON = { url: "http://127.0.0.1:8092", name: "Registre de sauvegardes pivot", iconUrl: "" };
export const DOSSIER_PAR_DEFAUT = path.join(ICI, "..", "donnees", "chaine");
const HOTE = "127.0.0.1"; // en dur : pas d'option pour écouter ailleurs

/** chaînes refusées par ce service, même avec leur variable */
const FERMEES: Record<string, string> = { algorand: "son banc d'essai lance un nœud algod : fermé dans ce service" };

export function fournisseurs(dossier: string, seulement?: string[]): Fournisseur[] {
  const tous: Fournisseur[] = [...HOSTS.map((h) => new FournisseurLocal(dossier, h, FERMEES[h.id])), new FournisseurLocal(dossier)];
  return seulement ? tous.filter((f) => seulement.includes(f.chaine)) : tous;
}

const origineLocale = (o: string | undefined) => !!o && /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(o);
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const JOUEUR = /^[a-z0-9]{6,32}$/;

class Refus extends Error {}

function lirePoint(o: Record<string, unknown>, avecMeta: boolean) {
  const joueur = String(o.joueur ?? "");
  const jeu = String(o.jeu ?? "");
  const emplacement = Number(o.emplacement);
  if (!JOUEUR.test(joueur)) throw new Refus("joueur : 6 à 32 lettres minuscules ou chiffres");
  if (!(jeu in NUMERO_JEU)) throw new Refus(`jeu inconnu (connus : ${Object.keys(NUMERO_JEU).join(", ")})`);
  if (!Number.isInteger(emplacement) || emplacement < 1 || emplacement > EMPLACEMENTS) throw new Refus(`emplacement : 1 à ${EMPLACEMENTS}`);
  const empreinte = String(o.empreinte ?? "");
  if ((avecMeta || o.empreinte !== undefined) && !HEX32.test(empreinte)) throw new Refus("empreinte : 0x suivi de 64 chiffres hexadécimaux");
  const entier = (x: unknown, nom: string) => {
    const n = Number(x ?? 0);
    if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Refus(`${nom} : entier de 0 à 4294967295`);
    return n;
  };
  const signature = o.signature == null || o.signature === "" ? undefined : String(o.signature);
  if (avecMeta && signature !== undefined && !HEX32.test(signature)) throw new Refus("signature : 0x suivi de 64 chiffres hexadécimaux (32 octets)");
  return { joueur, jeu, emplacement, empreinte: empreinte.toLowerCase(), chapitre: avecMeta ? entier(o.chapitre, "chapitre") : 0, version: avecMeta ? entier(o.version, "version") : 0, ...(avecMeta && signature ? { signature: signature.toLowerCase() } : {}) };
}

export interface Service {
  port: number;
  serveur: http.Server;
  arreter(): Promise<void>;
}

/** Démarre le service. `port` 0 : un port libre ; `chaines` : n'ouvrir que celles-là (essais). */
export async function demarrer(opts: { port?: number; dossier?: string; chaines?: string[]; reseaux?: string } = {}): Promise<Service> {
  const dossier = opts.dossier ?? process.env.REGISTRE_DONNEES ?? DOSSIER_PAR_DEFAUT;
  const fichierReseaux = opts.reseaux ?? process.env.REGISTRE_RESEAUX ?? FICHIER_RESEAUX;
  fs.mkdirSync(dossier, { recursive: true });
  const liste = fournisseurs(dossier, opts.chaines);
  const parId = new Map(liste.map((f) => [f.chaine, f]));
  const chaine = (id: unknown): Fournisseur => {
    const f = parId.get(String(id ?? ""));
    if (!f) throw new Refus(`chaîne inconnue : ${String(id)}`);
    const ok = f.disponible();
    if (ok !== true) throw new Refus(`${f.nom} indisponible : ${ok}`);
    return f;
  };

  const serveur = http.createServer(async (req, res) => {
    const origine = req.headers.origin;
    const entetes: Record<string, string> = { "cache-control": "no-store" };
    if (origineLocale(origine)) Object.assign(entetes, { "access-control-allow-origin": origine!, vary: "origin", "access-control-allow-methods": "GET, POST, OPTIONS", "access-control-allow-headers": "content-type" });
    const repondre = (statut: number, corps: unknown) => {
      res.writeHead(statut, { ...entetes, "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(corps));
    };
    try {
      // fiche TON Connect : lue par le portefeuille TON (son extension, d'une autre origine) ; publique et fixe
      if (req.method === "GET" && req.url === "/tonconnect-manifest.json") {
        res.writeHead(200, { "cache-control": "no-store", "access-control-allow-origin": "*", "content-type": "application/json; charset=utf-8" });
        return res.end(JSON.stringify(MANIFESTE_TON));
      }
      if (origine && !origineLocale(origine)) return repondre(403, { erreur: "origine refusée" });
      if (req.method === "OPTIONS") {
        res.writeHead(204, entetes);
        return res.end();
      }
      const url = new URL(req.url ?? "/", `http://${HOTE}`);
      let corps: Record<string, unknown> = {};
      if (req.method === "POST") {
        let brut = "";
        for await (const morceau of req) {
          brut += morceau;
          if (brut.length > 4096) throw new Refus("requête trop longue");
        }
        try {
          corps = JSON.parse(brut || "{}") as Record<string, unknown>;
        } catch {
          throw new Refus("JSON illisible");
        }
      }
      const q = Object.fromEntries(url.searchParams);
      const servi = req.method === "GET" ? FICHIERS[url.pathname] : undefined;
      if (servi) {
        // la page de dépôt n'est servie qu'à elle-même (pas dans un cadre d'une autre page)
        res.writeHead(200, { ...entetes, "content-type": servi[1], "x-frame-options": "DENY", "content-security-policy": "frame-ancestors 'none'" });
        return res.end(fs.readFileSync(servi[0]));
      }
      if (url.pathname.startsWith("/cardano/") && (req.method === "GET" || req.method === "POST")) {
        const r = await relaisKoios(KOIOS, req.method, url.pathname.slice("/cardano".length), url.searchParams, corps);
        return repondre(r.statut, r.donnees);
      }
      if (url.pathname === "/casper/rpc" && req.method === "POST") {
        const r = await relaisCasper(CASPER_RPC, corps);
        return repondre(r.statut, r.donnees);
      }
      switch (`${req.method} ${url.pathname}`) {
        case "GET /chaine.mjs":
          res.writeHead(200, { ...entetes, "content-type": "text/javascript; charset=utf-8" });
          return res.end(fs.readFileSync(MODULE_JEUX));
        case "GET /chaines":
          return repondre(200, {
            chaines: liste.map((f) => {
              const ok = f.disponible();
              return { id: f.chaine, nom: f.nom, famille: f.famille, reseau: f.reseau, disponible: ok === true, ...(ok === true ? {} : { raison: ok }), lente: f.lente };
            }),
          });
        case "GET /reseaux":
          return repondre(200, { reseaux: reseauxPourPage(fichierReseaux) });
        case "GET /registre-evm.json":
          return repondre(200, artefactsEvm());
        case "POST /reseaux": {
          try {
            return repondre(200, { ok: true, deploiement: noterDeploiement(corps, fichierReseaux) });
          } catch (e) {
            throw new Refus(String((e as Error).message));
          }
        }
        case "POST /enregistrer": {
          const p = lirePoint(corps, true);
          const f = chaine(corps.chaine);
          const debut = Date.now();
          const r = await f.enregistrer(p.joueur, p);
          return repondre(200, { ok: true, chaine: f.chaine, compte: f.compte(p.joueur), ...r, ms: Date.now() - debut });
        }
        case "GET /lire": {
          const p = lirePoint(q, false);
          const f = chaine(q.chaine);
          return repondre(200, { chaine: f.chaine, compte: f.compte(p.joueur), ...(await f.lire(p.joueur, p.jeu, p.emplacement)) });
        }
        case "POST /verifier": {
          const p = lirePoint(corps, false);
          if (!p.empreinte) throw new Refus("empreinte manquante");
          const f = chaine(corps.chaine);
          const { fiche, historique } = await f.lire(p.joueur, p.jeu, p.emplacement);
          if (!fiche) return repondre(200, { chaine: f.chaine, etat: "absente", fiche: null });
          if (fiche.empreinte === p.empreinte) return repondre(200, { chaine: f.chaine, etat: "identique", fiche });
          const vieille = historique.find((x) => x.empreinte === p.empreinte);
          return repondre(200, { chaine: f.chaine, etat: "modifiee", fiche, ...(vieille ? { ancienne: vieille.numero } : {}) });
        }
        default:
          return repondre(404, { erreur: "inconnu" });
      }
    } catch (e) {
      const refus = e instanceof Refus;
      // jamais de clé ni de secret dans un message : seulement la raison
      return repondre(refus ? 400 : 500, { erreur: String((e as Error)?.message ?? e).slice(0, 400) });
    }
  });
  await new Promise<void>((ok, ko) => {
    serveur.once("error", ko);
    serveur.listen(opts.port ?? 8094, HOTE, () => ok());
  });
  return {
    port: (serveur.address() as AddressInfo).port,
    serveur,
    arreter: () =>
      new Promise<void>((ok) => {
        serveur.closeAllConnections();
        serveur.close(() => ok());
      }),
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.argv[2]) || 8094;
  const s = await demarrer({ port });
  const dispo = fournisseurs(process.env.REGISTRE_DONNEES ?? DOSSIER_PAR_DEFAUT).filter((f) => f.disponible() === true).map((f) => f.chaine);
  console.log(`⛓ registre de sauvegardes http://${HOTE}:${s.port}/  (chaînes : ${dispo.join(", ")})`);
}
