// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Registre de sauvegardes sur un réseau EVM réel (Avalanche Fuji d'abord) — essayé SANS AUCUN RÉSEAU.
//
// Le portefeuille du joueur (EIP-1193, MetaMask) est remplacé par un faux portefeuille qui tient une EVM LOCALE
// (@ethereumjs/vm, numéro de chaîne 43113, règles « paris », plafond EIP-170) : on y fait exactement ce que l'opérateur fera
// avec MetaMask — déposer l'interpréteur, déposer le registre, noter l'adresse dans le service, puis inscrire et
// vérifier depuis le module des jeux (navigateur/chaine.mjs). Aucune adresse publique n'est contactée.
//
//   node --test --test-force-exit test/registre-reseau.test.ts
//   PIVOT_ANVIL=1 node --test --test-force-exit test/registre-reseau.test.ts   (rejoue aussi le tout sur un nœud anvil LOCAL)
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { Block } from "@ethereumjs/block";
import { Chain as EthChain, Common, Hardfork } from "@ethereumjs/common";
import { LegacyTransaction } from "@ethereumjs/tx";
import { Account, Address, bytesToHex, hexToBytes } from "@ethereumjs/util";
import { VM } from "@ethereumjs/vm";
import { AbiCoder, Interface, Wallet } from "ethers";
import { artefactsEvm, TAILLE_MAX } from "../registre/evm.ts";
import { compileSolidity, hostSources } from "../src/run-evm.ts";

const ICI = path.dirname(new URL(import.meta.url).pathname);
const H = (c: string) => `0x${c.repeat(64)}`;
type Req = { method: string; params?: unknown[] };
type Eip1193 = { request(r: Req): Promise<unknown>; on?: unknown };
const erreur = (code: number, message: string, data?: string) => Object.assign(new Error(message), { code, ...(data ? { data } : {}) });
const hx = (n: bigint | number) => `0x${BigInt(n).toString(16)}`;

/** Faux portefeuille EIP-1193 sur une EVM locale en mémoire. Comptes : clés d'essai dérivées d'un nom (jamais de vraies clés). */
async function fauxPortefeuille(o: { comptes: Record<string, bigint>; actif: string; chaineDepart?: number; refuser?: boolean }) {
  const common = Common.custom({ chainId: 43113, name: "fuji-locale" }, { baseChain: EthChain.Mainnet, hardfork: Hardfork.Paris });
  const vm = await VM.create({ common });
  const cles = new Map<string, Wallet>();
  const noms = new Map<string, string>();
  for (const [nom, solde] of Object.entries(o.comptes)) {
    const w = new Wallet(`0x${createHash("sha256").update(`pivot-essai-portefeuille:${nom}`).digest("hex")}`);
    cles.set(w.address.toLowerCase(), w);
    noms.set(nom, w.address.toLowerCase());
    await vm.stateManager.putAccount(Address.fromString(w.address), new Account(0n, solde));
  }
  const adresse = (nom: string) => noms.get(nom)!;
  let actif = adresse(o.actif);
  let chaine = o.chaineDepart ?? 43113;
  const connues = new Set([1, chaine]);
  const horloge = { hauteur: 1n, temps: 1_800_000_000n };
  const recus = new Map<string, unknown>();
  const PRIX = 25_000_000_000n; // 25 gwei
  const bloc = () => Block.fromBlockData({ header: { number: horloge.hauteur, timestamp: horloge.temps, gasLimit: 15_000_000n, baseFeePerGas: 0n } }, { common, skipConsensusFormatValidation: true });
  const signee = async (tx: Record<string, string>, gaz: bigint) => {
    const w = cles.get(String(tx.from ?? actif).toLowerCase());
    if (!w) throw erreur(4100, "compte inconnu");
    const nonce = (await vm.stateManager.getAccount(Address.fromString(w.address)))?.nonce ?? 0n;
    return LegacyTransaction.fromTxData({ nonce, gasPrice: PRIX, gasLimit: gaz, to: tx.to ? Address.fromString(tx.to) : undefined, value: BigInt(tx.value ?? 0), data: hexToBytes((tx.data ?? "0x") as `0x${string}`) }, { common }).sign(hexToBytes(w.privateKey as `0x${string}`));
  };
  /** joue la transaction sur une copie de l'état (eth_call, eth_estimateGas) */
  const essai = async (tx: Record<string, string>) => {
    await vm.stateManager.checkpoint();
    try {
      const r = await vm.runTx({ tx: await signee({ ...tx, from: tx.from ?? actif }, 15_000_000n), block: bloc(), skipBalance: true, skipBlockGasLimitValidation: true, skipHardForkValidation: true });
      if (r.execResult.exceptionError) throw erreur(3, "execution reverted", bytesToHex(r.execResult.returnValue));
      return r;
    } finally {
      await vm.stateManager.revert();
    }
  };
  const requetes: string[] = [];
  const p: Eip1193 & { adresse: typeof adresse; choisir(nom: string): void; requetes: string[] } = {
    adresse,
    requetes,
    choisir: (nom) => (actif = adresse(nom)),
    async request({ method, params = [] }: Req) {
      requetes.push(method);
      const a = params as Record<string, string>[];
      switch (method) {
        case "eth_requestAccounts":
          if (o.refuser) throw erreur(4001, "User rejected the request.");
          return [actif];
        case "eth_accounts":
          return o.refuser ? [] : [actif];
        case "eth_chainId":
          return hx(chaine);
        case "wallet_switchEthereumChain": {
          const n = Number(BigInt(a[0].chainId));
          if (!connues.has(n)) throw erreur(4902, "Unrecognized chain ID");
          chaine = n;
          return null;
        }
        case "wallet_addEthereumChain": {
          const x = a[0] as unknown as { chainId: string; chainName: string; nativeCurrency: { symbol: string; decimals: number }; rpcUrls: string[]; blockExplorerUrls: string[] };
          assert.equal(x.nativeCurrency.decimals, 18);
          assert.ok(x.rpcUrls.length && x.blockExplorerUrls.length && x.chainName);
          connues.add(Number(BigInt(x.chainId)));
          chaine = Number(BigInt(x.chainId));
          return null;
        }
        case "eth_gasPrice":
          return hx(PRIX);
        case "eth_getBalance":
          return hx((await vm.stateManager.getAccount(Address.fromString(String(params[0]))))?.balance ?? 0n);
        case "eth_getCode":
          return bytesToHex(await vm.stateManager.getContractCode(Address.fromString(String(params[0]))));
        case "eth_call":
          return bytesToHex((await essai(a[0])).execResult.returnValue);
        case "eth_estimateGas":
          return hx((await essai(a[0])).totalGasSpent);
        case "eth_sendTransaction": {
          const tx = await signee(a[0], BigInt(a[0].gas ?? 15_000_000));
          horloge.hauteur++;
          horloge.temps += 2n;
          let r;
          try {
            r = await vm.runTx({ tx, block: bloc(), skipBlockGasLimitValidation: false, skipHardForkValidation: true });
          } catch (e) {
            if (/enough funds|insufficient/i.test(String(e))) throw erreur(-32000, "insufficient funds for gas * price + value");
            throw e;
          }
          const hash = bytesToHex(tx.hash());
          recus.set(hash, {
            transactionHash: hash,
            blockNumber: hx(horloge.hauteur),
            status: r.execResult.exceptionError ? "0x0" : "0x1",
            gasUsed: hx(r.totalGasSpent),
            contractAddress: r.createdAddress?.toString() ?? null,
            logs: (r.execResult.logs ?? []).map((l) => ({ address: bytesToHex(l[0]), topics: l[1].map((t) => bytesToHex(t)), data: bytesToHex(l[2]) })),
          });
          return hash;
        }
        case "eth_getTransactionReceipt":
          return recus.get(String(params[0])) ?? null;
        default:
          throw erreur(4200, `méthode non prise en charge : ${method}`);
      }
    },
  };
  return p;
}

const art = artefactsEvm();

/** Un DOM minimal, juste assez pour faire tourner le panneau de chaine.mjs sous Node. */
class FauxElement {
  tag: string;
  enfants: (FauxElement | string)[] = [];
  parent: FauxElement | null = null;
  style: Record<string, string> = {};
  attributs: Record<string, string> = {};
  disabled = false;
  href = "";
  target = "";
  rel = "";
  tabIndex = 0;
  onclick: (() => unknown) | null = null;
  onchange: (() => unknown) | null = null;
  ecoutes: Record<string, ((e: unknown) => void)[]> = {};
  private _valeur: string | undefined;
  estCorps = false;
  constructor(tag: string) {
    this.tag = tag;
  }
  setAttribute(k: string, v: string) {
    this.attributs[k] = v;
  }
  append(...xs: (FauxElement | string)[]) {
    for (const x of xs) {
      if (x instanceof FauxElement) x.parent = this;
      this.enfants.push(x);
    }
  }
  remove() {
    if (this.parent) this.parent.enfants = this.parent.enfants.filter((x) => x !== this);
    this.parent = null;
  }
  get isConnected(): boolean {
    return this.estCorps || !!this.parent?.isConnected;
  }
  get textContent(): string {
    return this.enfants.map((x) => (typeof x === "string" ? x : x.textContent)).join("");
  }
  set textContent(t: string) {
    this.enfants = t ? [t] : [];
  }
  get options(): FauxElement[] {
    return this.enfants.filter((x): x is FauxElement => x instanceof FauxElement && x.tag === "option");
  }
  get value(): string {
    if (this.tag === "option") return this._valeur ?? this.textContent;
    if (this.tag === "select") return this._valeur ?? this.options.find((o) => !o.disabled)?.value ?? "";
    return this._valeur ?? "";
  }
  set value(v: string) {
    if (this.tag === "select" && !this.options.some((o) => o.value === v)) return;
    this._valeur = v;
  }
  addEventListener(t: string, f: (e: unknown) => void) {
    (this.ecoutes[t] ??= []).push(f);
  }
  focus() {}
  tous(tag: string): FauxElement[] {
    return this.enfants.flatMap((x) => (x instanceof FauxElement ? [...(x.tag === tag ? [x] : []), ...x.tous(tag)] : []));
  }
}
const fauxDocument = () => {
  const body = new FauxElement("body");
  body.estCorps = true;
  return { body, createElement: (t: string) => new FauxElement(t) };
};
const attendreQue = async (f: () => boolean, quoi: string) => {
  for (let i = 0; i < 400; i++) {
    if (f()) return;
    await new Promise((ok) => setTimeout(ok, 10));
  }
  throw new Error(`jamais arrivé : ${quoi}`);
};

describe("registre sur réseau EVM : octets et encodage (sans réseau)", () => {
  it("l'interpréteur tient sous le plafond EIP-170 ; sélecteurs et encodage identiques à ethers", async () => {
    const ev = await import("../registre/evm-navigateur.mjs");
    assert.ok(art.interpreteur.taille < TAILLE_MAX, `${art.interpreteur.taille}`);
    const c = compileSolidity(hostSources(), "paris").PivotHost;
    const abi = new Interface(c.abi);
    assert.equal(art.interpreteur.creation, `0x${c.bytecode}${AbiCoder.defaultAbiCoder().encode(["uint256"], [0n]).slice(2)}`);
    assert.equal(ev.donneesDepotProgramme(art), abi.encodeFunctionData("deploy", [art.programme.code]));
    const qui = "0x00000000000000000000000000000000000000aa";
    const args = ev.argumentsDe(art, "verifier", { qui, jeu: 2, emplacement: 5, empreinte: H("c") });
    assert.equal(args, AbiCoder.defaultAbiCoder().encode(["address", "uint64", "uint64", "bytes32"], [qui, 2, 5, H("c")]));
    assert.equal(ev.donneesAppel(art, 7, "verifier", { qui, jeu: 2, emplacement: 5, empreinte: H("c") }), abi.encodeFunctionData("call", [7, art.programme.entrees.verifier.index, args]));
    assert.equal(ev.nomErreur(art, `0x${Object.entries(art.erreurs).find(([, n]) => n === "BadSlot")![0]}`), "BadSlot");
    assert.equal(ev.valeurDe("bool", `0x${"0".repeat(63)}1`), true);
    assert.equal(ev.montant(12_345_000_000_000_000n), "0.01234");
    assert.deepEqual(art.jeux, { seed: 1, hunger: 2, prism: 3 });
    assert.throws(() => ev.argumentsDe(art, "enregistrer", { jeu: 1, emplacement: 1, empreinte: "0x12", chapitre: 0, version: 0 }), /empreinte mal formé/);
  });

  it("aucune requête réseau en dur dans le code du navigateur ; seuls des réseaux de TEST sont ouverts", async () => {
    for (const f of ["registre/evm-navigateur.mjs", "registre/reseaux-catalogue.mjs"]) assert.doesNotMatch(fs.readFileSync(path.join(ICI, "..", f), "utf8"), /\bfetch\s*\(|XMLHttpRequest|WebSocket/);
    // chaine.mjs n'appelle que le service local (SERVICE) ; deployer.html, que son propre service (chemins relatifs)
    assert.doesNotMatch(fs.readFileSync(path.join(ICI, "..", "navigateur/chaine.mjs"), "utf8"), /fetch\(\s*["'`]https?:/);
    assert.doesNotMatch(fs.readFileSync(path.join(ICI, "..", "registre/deployer.html"), "utf8"), /fetch\(\s*["'`]https?:/);
    // les notes (Solana, NEAR, Cardano) n'appellent que les adresses du catalogue (rpc) ou le relais Koios du service
    assert.doesNotMatch(fs.readFileSync(path.join(ICI, "..", "navigateur/memo-navigateur.mjs"), "utf8"), /fetch\(\s*["'`]https?:|https?:\/\//);
    const { CATALOGUE } = await import("../registre/reseaux-catalogue.mjs");
    const ouverts = CATALOGUE.filter((r: { actif: boolean }) => r.actif);
    assert.deepEqual(ouverts.map((r: { id: string }) => r.id), ["avalanche-fuji", "polygon-amoy", "bnb-testnet", "ethereum-sepolia", "solana-devnet", "near-testnet", "cardano-preprod", "casper-testnet", "tron-nile", "ton-testnet", "bitcoin-signet", "stellar-testnet", "algorand-testnet", "sui-testnet", "aptos-testnet", "cosmos-testnet", "starknet-sepolia", "tezos-shadownet", "xrpl-testnet"]);
    assert.ok(ouverts.every((r: { reseau: string }) => r.reseau === "testnet")); // aucun réseau principal
    const fuji = CATALOGUE.find((r: { id: string }) => r.id === "avalanche-fuji");
    assert.equal(fuji.chainId, 43113);
    assert.deepEqual(fuji.monnaie, { name: "Avalanche", symbol: "AVAX", decimals: 18 });
  });
});

/** Le parcours complet de l'opérateur puis d'un joueur, sur un portefeuille donné. */
async function parcours(base: string, fichier: string, portefeuille: Eip1193, comptes: { jul: string; joueur: string }, choisir: (q: "jul" | "joueur") => void) {
  const ev = await import("../registre/evm-navigateur.mjs");
  const fuji = ((await (await fetch(`${base}/reseaux`)).json()) as { reseaux: Record<string, unknown>[] }).reseaux.find((r) => r.id === "avalanche-fuji")!;
  assert.equal(fuji.deploiement, null);
  const artefacts = await (await fetch(`${base}/registre-evm.json`)).json();
  // ── l'opérateur dépose (page /deployer)
  choisir("jul");
  const w = new ev.PortefeuilleEvm({ reseau: fuji, artefacts, ethereum: portefeuille, pas: 5 });
  const jul = await w.connecter();
  assert.equal(jul, comptes.jul);
  if (!(await w.surLeBonReseau())) await w.changerReseau();
  assert.equal(await w.surLeBonReseau(), true);
  const est = await w.estimerInterpreteur(jul);
  assert.ok(est.gaz < 15_000_000n, `gaz du dépôt de l'interpréteur : ${est.gaz}`);
  const etats: string[] = [];
  const hote = await w.deposerInterpreteur(jul, (e: string) => etats.push(e));
  assert.match(hote.adresse, /^0x[0-9a-f]{40}$/);
  const prog = await w.deposerProgramme(jul, hote.adresse, (e: string) => etats.push(e));
  assert.deepEqual(etats, ["signature", "attente", "signature", "attente"]);
  assert.match(prog.id, /^[1-9]/);
  const note = await fetch(`${base}/reseaux`, { method: "POST", headers: { "content-type": "application/json", origin: "http://127.0.0.1:8094" }, body: JSON.stringify({ reseau: "avalanche-fuji", chainId: 43113, registre: hote.adresse, programme: prog.id, bloc: prog.bloc, deposant: jul, txInterpreteur: hote.hash, txProgramme: prog.hash, empreinteProgramme: artefacts.programme.empreinte }) });
  assert.equal(note.status, 200, await note.clone().text());
  const fichierNote = JSON.parse(fs.readFileSync(fichier, "utf8"));
  assert.equal(fichierNote["avalanche-fuji"].registre, hote.adresse);
  assert.equal(fichierNote["avalanche-fuji"].chainId, 43113);

  // ── un joueur inscrit et vérifie depuis le module des jeux
  choisir("joueur");
  const chaine = await import("../navigateur/chaine.mjs");
  chaine.reglerService(base, { modules: { evm: ev }, ethereum: portefeuille });
  const liste = await chaine.listeReseaux();
  const utilisables = chaine.reseauxUtilisables(liste.reseaux, "testnet");
  assert.deepEqual(utilisables.map((r: { id: string }) => r.id), ["avalanche-fuji"]);
  const reseau = utilisables[0];
  const contenu = { partie: "Aelora", chapitre: 3, inventaire: ["épée", "lanterne"] };
  const vu: string[] = [];
  const r1 = await chaine.enregistrerReseau({ reseau, jeu: "hunger", emplacement: 2, contenu, chapitre: 3, version: 1 }, (e: string) => vu.push(e));
  assert.equal(r1.ok, true, JSON.stringify(r1));
  assert.equal(r1.numero, 1);
  assert.equal(r1.compte, comptes.joueur);
  assert.match(r1.hash, /^0x[0-9a-f]{64}$/);
  assert.equal(r1.lien, `https://testnet.snowtrace.io/tx/${r1.hash}`);
  assert.deepEqual(vu, ["connexion", "preparation", "signature", "attente"]);
  assert.equal((await chaine.verifierReseau({ reseau, jeu: "hunger", emplacement: 2, contenu })).etat, "identique");
  assert.equal((await chaine.verifierReseau({ reseau, jeu: "hunger", emplacement: 3, contenu })).etat, "absente");
  const r2 = await chaine.enregistrerReseau({ reseau, jeu: "hunger", emplacement: 2, contenu: { ...contenu, chapitre: 4 }, chapitre: 4, version: 1 });
  assert.equal(r2.numero, 2);
  const v = await chaine.verifierReseau({ reseau, jeu: "hunger", emplacement: 2, contenu });
  assert.equal(v.etat, "modifiee");
  assert.equal(v.ancienne, 1);
  // la fiche est rangée sous l'adresse réelle du joueur : lue par n'importe qui avec cette adresse
  const lecteur = new ev.PortefeuilleEvm({ reseau: { ...reseau }, artefacts, ethereum: portefeuille });
  assert.equal(await lecteur.lecture("lire", { qui: comptes.joueur, jeu: 2, emplacement: 2 }), await chaine.empreinte({ ...contenu, chapitre: 4 }));
  assert.equal(await lecteur.lecture("nombre", { qui: comptes.jul, jeu: 2, emplacement: 2 }), 0n);
  // refus du registre, décodé par son nom ; rien n'est envoyé
  const r3 = await chaine.enregistrerReseau({ reseau, jeu: "seed", emplacement: 17, contenu });
  assert.equal(r3.code, "chaine");
  assert.equal(r3.erreurChaine, "BadSlot");
  const prixGaz = BigInt((await portefeuille.request({ method: "eth_gasPrice" })) as string);
  const recuProg = (await portefeuille.request({ method: "eth_getTransactionReceipt", params: [prog.hash] })) as { gasUsed: string };
  const recuHote = (await portefeuille.request({ method: "eth_getTransactionReceipt", params: [hote.hash] })) as { gasUsed: string };
  const recuInscr = (await portefeuille.request({ method: "eth_getTransactionReceipt", params: [r1.hash] })) as { gasUsed: string };
  const gaz = `gaz : interpréteur ${BigInt(recuHote.gasUsed)}, registre ${BigInt(recuProg.gasUsed)}, première inscription ${BigInt(recuInscr.gasUsed)} (prix ${prixGaz})`;
  return { reseau, artefacts, chaine, ev, gaz };
}

describe("registre sur réseau EVM : dépôt et inscriptions avec un faux MetaMask sur une EVM locale", () => {
  let dossier = "";
  let base = "";
  let arreter: (() => Promise<void>) | undefined;
  before(async () => {
    dossier = fs.mkdtempSync(path.join(os.tmpdir(), "registre-reseau-"));
    const { demarrer } = await import("../registre/service.ts");
    const s = await demarrer({ port: 0, dossier, chaines: ["pivot"], reseaux: path.join(dossier, "reseaux.json") });
    base = `http://127.0.0.1:${s.port}`;
    arreter = s.arreter;
  });
  after(async () => {
    await arreter?.();
    fs.rmSync(dossier, { recursive: true, force: true });
  });

  it("sert la page de dépôt et ses modules ; refuse un dépôt mal formé ou sur un réseau fermé", async () => {
    for (const [chemin, motif] of [["/deployer", /RÉSEAU DE TEST SEULEMENT/], ["/evm-navigateur.mjs", /class PortefeuilleEvm/], ["/reseaux-catalogue.mjs", /avalanche-fuji/]] as const) {
      const r = await fetch(base + chemin);
      assert.equal(r.status, 200, chemin);
      assert.match(await r.text(), motif);
    }
    const bon = { reseau: "avalanche-fuji", chainId: 43113, registre: `0x${"1".repeat(40)}`, programme: "1", bloc: 5, deposant: `0x${"2".repeat(40)}`, txInterpreteur: H("3"), txProgramme: H("4"), empreinteProgramme: art.programme.empreinte };
    const poster = (corps: unknown) => fetch(`${base}/reseaux`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(corps) });
    assert.equal((await poster({ ...bon, reseau: "avalanche", chainId: 43114 })).status, 400); // réseau principal : fermé
    assert.equal((await poster({ ...bon, reseau: "solana-devnet" })).status, 400);
    assert.equal((await poster({ ...bon, chainId: 43114 })).status, 400);
    assert.equal((await poster({ ...bon, registre: "0x12" })).status, 400);
    assert.equal((await poster({ ...bon, empreinteProgramme: H("5") })).status, 400);
    assert.equal(fs.existsSync(path.join(dossier, "reseaux.json")), false);
  });

  it("états du portefeuille : aucun, refusé, mauvais réseau (ajouté puis choisi), pas assez d'AVAX", async () => {
    const ev = await import("../registre/evm-navigateur.mjs");
    const fuji = { ...(await import("../registre/reseaux-catalogue.mjs")).reseauDe("avalanche-fuji"), deploiement: { registre: `0x${"1".repeat(40)}`, programme: "1", empreinteProgramme: art.programme.empreinte } };
    await assert.rejects(new ev.PortefeuilleEvm({ reseau: fuji, artefacts: art, ethereum: null }).pret(), { code: "sansPortefeuille" });
    const refus = await fauxPortefeuille({ comptes: { a: 0n }, actif: "a", refuser: true });
    await assert.rejects(new ev.PortefeuilleEvm({ reseau: fuji, artefacts: art, ethereum: refus }).connecter(), { code: "refuse" });
    const ailleurs = await fauxPortefeuille({ comptes: { a: 0n }, actif: "a", chaineDepart: 1 });
    const w = new ev.PortefeuilleEvm({ reseau: fuji, artefacts: art, ethereum: ailleurs });
    await assert.rejects(w.pret(), { code: "mauvaisReseau" });
    await w.changerReseau();
    assert.deepEqual(ailleurs.requetes.filter((m) => m.startsWith("wallet_")), ["wallet_switchEthereumChain", "wallet_addEthereumChain"]);
    assert.equal(await w.surLeBonReseau(), true);
    // sans AVAX : l'estimation du dépôt dit « pas assez », rien n'est envoyé
    const e = await w.estimerInterpreteur(ailleurs.adresse("a"));
    assert.equal(e.assez, false);
    assert.ok(e.cout > 0n);
    await assert.rejects(w.deposerInterpreteur(ailleurs.adresse("a")), { code: "pasAssez" });
    assert.equal(ailleurs.requetes.includes("eth_sendTransaction"), false);
  });

  it("l'opérateur dépose l'interpréteur et le registre, l'adresse est notée ; un joueur inscrit, vérifie, retrouve une ancienne inscription", { timeout: 300_000 }, async (t) => {
    const p = await fauxPortefeuille({ comptes: { jul: 10n ** 19n, joueur: 10n ** 18n }, actif: "jul" });
    const { reseau, artefacts, chaine, ev, gaz } = await parcours(base, path.join(dossier, "reseaux.json"), p, { jul: p.adresse("jul"), joueur: p.adresse("joueur") }, (q) => p.choisir(q));
    t.diagnostic(gaz);

    // le panneau des jeux (DOM minimal) : mode « Test » proposé puisque le registre est déposé, inscription en deux clics
    const doc = fauxDocument();
    (globalThis as { document?: unknown }).document = doc;
    try {
      const contenu = { partie: "Seed", chapitre: 2 };
      chaine.ouvrirPanneau({ jeu: "seed", nombre: 2, emplacement: 1, contenu: (n: number) => (n === 1 ? contenu : null), meta: () => ({ chapitre: 2, version: 1 }) });
      const [choixMode, choixChaine] = doc.body.tous("select");
      await attendreQue(() => choixChaine.options.length > 0, "liste des chaînes");
      // local par défaut, inchangé
      assert.equal(choixMode.value, "local");
      assert.deepEqual(choixMode.options.map((o) => [o.value, o.disabled]), [["local", false], ["testnet", false], ["principal", true]]);
      assert.match(choixMode.options[1].textContent, /Avalanche Fuji/);
      choixMode.value = "testnet";
      choixMode.onchange!();
      assert.deepEqual(choixChaine.options.map((o) => o.value), ["avalanche-fuji"]);
      const boutons = doc.body.tous("button");
      const bouton = (motif: RegExp) => boutons.find((b) => motif.test(b.textContent))!;
      assert.notEqual(bouton(/Connecter MetaMask/).style.display, "none");
      assert.match(doc.body.textContent, /Réseau de TEST/);
      bouton(/Enregistrer sur la chaîne/).onclick!();
      await attendreQue(() => /Inscrit sur Avalanche Fuji/.test(doc.body.textContent), "inscription confirmée dans le panneau");
      assert.match(doc.body.textContent, /inscription n°1\)/);
      assert.match(doc.body.tous("a")[0].href, /^https:\/\/testnet\.snowtrace\.io\/tx\/0x[0-9a-f]{64}$/);
      bouton(/Vérifier/).onclick!();
      await attendreQue(() => /Identique/.test(doc.body.textContent), "vérification dans le panneau");
      bouton(/Fermer/).onclick!();
      assert.equal(doc.body.enfants.length, 0);
    } finally {
      delete (globalThis as { document?: unknown }).document;
    }
    // un joueur sans AVAX : « pas assez », rien n'est envoyé
    const pauvre = await fauxPortefeuille({ comptes: { pauvre: 0n }, actif: "pauvre" });
    chaine.reglerService(base, { modules: { evm: ev }, ethereum: pauvre });
    // (EVM différente : le registre n'y existe pas, mais l'estimation du coût est faite avant l'envoi)
    const w = new ev.PortefeuilleEvm({ reseau, artefacts, ethereum: pauvre });
    const c = await w.coutEtSolde({ from: pauvre.adresse("pauvre"), to: pauvre.adresse("pauvre"), data: "0x" }, pauvre.adresse("pauvre"));
    assert.equal(c.assez, false);
    assert.equal(pauvre.requetes.includes("eth_sendTransaction"), false);
  });
});

describe("registre sur réseau EVM : le même parcours sur un nœud anvil LOCAL", { skip: process.env.PIVOT_ANVIL !== "1" && "PIVOT_ANVIL=1 pour le jouer" }, () => {
  let anvil: ReturnType<typeof spawn> | undefined;
  let dossier = "";
  let arreter: (() => Promise<void>) | undefined;
  after(async () => {
    anvil?.kill();
    await arreter?.();
    if (dossier) fs.rmSync(dossier, { recursive: true, force: true });
  });
  it("dépôt, inscriptions, vérifications (chainId 43113, plafond de bloc 15 M, règles « paris »)", { timeout: 300_000 }, async (t) => {
    const port = 18545 + Math.floor(Math.random() * 1000);
    const bin = path.join(os.homedir(), ".foundry/bin/anvil");
    anvil = spawn(bin, ["--host", "127.0.0.1", "--port", String(port), "--chain-id", "43113", "--gas-limit", "15000000", "--hardfork", "paris", "--accounts", "3", "--silent"], { stdio: "ignore" });
    const rpc = `http://127.0.0.1:${port}`;
    const brut = async (method: string, params: unknown[] = []) => {
      const r = (await (await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json()) as { result?: unknown; error?: { code: number; message: string; data?: string } };
      if (r.error) throw erreur(r.error.code, r.error.message, r.error.data);
      return r.result;
    };
    for (let i = 0; ; i++) {
      try {
        await brut("eth_chainId");
        break;
      } catch {
        if (i > 100) throw new Error("anvil ne répond pas");
        await new Promise((ok) => setTimeout(ok, 100));
      }
    }
    const [jul, joueur] = ((await brut("eth_accounts")) as string[]).map((x) => x.toLowerCase());
    let actif = jul;
    // comptes d'anvil déverrouillés : eth_sendTransaction est signé par le nœud local, comme MetaMask le ferait
    const p: Eip1193 = { request: async ({ method, params = [] }) => (method === "eth_requestAccounts" || method === "eth_accounts" ? [actif] : method === "eth_sendTransaction" ? brut(method, [{ ...(params[0] as object), from: actif }]) : brut(method, params)) };
    dossier = fs.mkdtempSync(path.join(os.tmpdir(), "registre-anvil-"));
    const { demarrer } = await import("../registre/service.ts");
    const s = await demarrer({ port: 0, dossier, chaines: ["pivot"], reseaux: path.join(dossier, "reseaux.json") });
    arreter = s.arreter;
    const { gaz } = await parcours(`http://127.0.0.1:${s.port}`, path.join(dossier, "reseaux.json"), p, { jul, joueur }, (q) => (actif = q === "jul" ? jul : joueur));
    t.diagnostic(gaz);
  });
});
