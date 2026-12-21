// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Réseau Algorand PRIVÉ et local pour les essais de l'interpréteur (algorand-host/pivot_host.teal).
//
// Un seul nœud `algod` en mode développeur (un bloc par transaction, pas de consensus), créé par
// `goal network create` sous ~/.cache/pivot-tools/algorand/nets/, lié à 127.0.0.1 sur un port que
// le système choisit (jamais le port par défaut), sans aucune connexion sortante
// (`DisableNetworking`). Rien ici ne parle à un réseau public.
//
// Clés : celles du réseau privé sont jetables. La clé du compte de genèse ne quitte jamais le
// portefeuille `kmd` du nœud (kmd signe UN virement vers un compte de travail créé en mémoire,
// puis il est arrêté) ; les comptes des scénarios sont créés en mémoire et ne sont écrits nulle part.
//
// Arrêt : `stop()` tue algod et kmd et efface le dossier du réseau ; il est aussi appelé à la
// sortie du processus. Au démarrage, les réseaux laissés par un processus mort sont nettoyés.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import algosdk from "algosdk";

/** Version de go-algorand essayée (archive officielle `node_stable_linux-amd64_<version>.tar.gz`). */
export const GO_ALGORAND = "5.1.1";
export const TOOLS = process.env.PIVOT_ALGORAND_TOOLS ?? path.join(os.homedir(), ".cache/pivot-tools/algorand");
const BIN = path.join(TOOLS, `node-${GO_ALGORAND}`, "bin");
const NETS = path.join(TOOLS, "nets");
/** `goal` et `kmd` écrivent dans $HOME : on leur en donne un à eux. */
const HOME = path.join(TOOLS, "home");
const ENV = { ...process.env, HOME, TMPDIR: process.env.TMPDIR ?? os.tmpdir() };

/** Avance prise sur l'horloge réelle : au-delà, l'heure des blocs ne bouge plus que si on la pousse (voir `advance`). */
const AHEAD_SECONDS = 20 * 365 * 86_400;

function tool(name: string): string {
  const p = path.join(BIN, name);
  if (!fs.existsSync(p)) throw new Error(`outil Algorand absent : ${p} (archive officielle go-algorand ${GO_ALGORAND} à extraire dans ${path.dirname(BIN)})`);
  return p;
}

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

const cmdline = (pid: number): string => {
  try {
    return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").replaceAll("\0", " ");
  } catch {
    return "";
  }
};

/** Tue les processus algod/kmd d'un dossier de réseau (seulement ceux lancés sur CE dossier), puis l'efface. */
function wipe(dir: string): void {
  for (const f of [path.join(dir, "Noeud/algod.pid"), path.join(dir, "Noeud/kmd-v0.5/kmd.pid")]) {
    let pid = 0;
    try {
      pid = Number(fs.readFileSync(f, "utf8").trim());
    } catch {
      continue;
    }
    if (pid > 1 && alive(pid) && cmdline(pid).includes(dir)) {
      try {
        process.kill(pid, "SIGTERM");
      } catch {
        /* déjà mort */
      }
      for (let i = 0; i < 100 && alive(pid); i++) spawnSync("sleep", ["0.05"]);
      if (alive(pid)) process.kill(pid, "SIGKILL");
    }
  }
  fs.rmSync(dir, { recursive: true, force: true });
}

/** Efface les réseaux dont le processus propriétaire n'existe plus. */
function sweep(): void {
  if (!fs.existsSync(NETS)) return;
  for (const name of fs.readdirSync(NETS)) {
    const m = /^essai-(\d+)-/.exec(name);
    if (m && !alive(Number(m[1]))) wipe(path.join(NETS, name));
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Un port libre sur 127.0.0.1, choisi par le système (algod donné « :0 » prend son port par défaut s'il est libre). */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });
}

async function waitFile(file: string, what: string, child: ChildProcess): Promise<string> {
  for (let i = 0; i < 600; i++) {
    if (fs.existsSync(file)) {
      const s = fs.readFileSync(file, "utf8").trim();
      if (s) return s;
    }
    if (child.exitCode !== null) throw new Error(`${what} s'est arrêté au démarrage (code ${child.exitCode})`);
    await sleep(100);
  }
  throw new Error(`${what} : pas de fichier ${path.basename(file)} après 60 s`);
}

let counter = 0;
const running = new Set<AlgoNode>();
let hooked = false;

export class AlgoNode {
  readonly dir: string;
  algod!: algosdk.Algodv2;
  /** compte de travail : paie les frais et alimente les comptes des scénarios (clé en mémoire seulement) */
  bank!: algosdk.Account;
  genesisID = "";
  genesisHash = new Uint8Array();
  /** port d'écoute d'algod (127.0.0.1) */
  port = 0;
  private procs: ChildProcess[] = [];
  private stopped = false;

  private constructor(dir: string) {
    this.dir = dir;
  }

  static async start(): Promise<AlgoNode> {
    sweep();
    fs.mkdirSync(NETS, { recursive: true });
    fs.mkdirSync(HOME, { recursive: true });
    const dir = path.join(NETS, `essai-${process.pid}-${counter++}`);
    const node = new AlgoNode(dir);
    running.add(node);
    if (!hooked) {
      hooked = true;
      process.on("exit", () => {
        for (const n of running) n.stopSync();
      });
      for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"] as const)
        process.on(sig, () => {
          for (const n of running) n.stopSync();
          process.exit(1);
        });
    }
    try {
      await node.boot();
    } catch (e) {
      node.stopSync();
      throw e;
    }
    return node;
  }

  private async boot(): Promise<void> {
    const template = `${this.dir}.json`;
    fs.writeFileSync(
      template,
      JSON.stringify({
        Genesis: { NetworkName: "pivotprive", LastPartKeyRound: 3000, Wallets: [{ Name: "Fonds", Stake: 100, Online: true }], DevMode: true },
        Nodes: [{ Name: "Noeud", IsRelay: false, Wallets: [{ Name: "Fonds", ParticipationOnly: false }] }],
      }),
    );
    const made = spawnSync(tool("goal"), ["network", "create", "-r", this.dir, "-n", "pivotprive", "-t", template, "--noimportkeys"], { env: ENV, encoding: "utf8" });
    fs.rmSync(template, { force: true });
    if (made.status !== 0) throw new Error(`goal network create : ${made.stdout}${made.stderr}`);
    const data = path.join(this.dir, "Noeud");
    // port choisi par le système, aucune connexion vers l'extérieur
    const cfg = JSON.parse(fs.readFileSync(path.join(data, "config.json"), "utf8"));
    Object.assign(cfg, { EndpointAddress: `127.0.0.1:${await freePort()}`, NetAddress: "", DNSBootstrapID: "", DisableNetworking: true, GossipFanout: 0, IncomingConnectionsLimit: 0, EnableDeveloperAPI: true, EnableMetricReporting: false, EnableRuntimeMetrics: false });
    fs.writeFileSync(path.join(data, "config.json"), JSON.stringify(cfg));
    const kmdDir = path.join(data, "kmd-v0.5");
    // `--noimportkeys` : sans cela goal lancerait lui-même un kmd sur son port par défaut ; celui-ci est le nôtre
    fs.mkdirSync(kmdDir, { mode: 0o700 });
    fs.writeFileSync(path.join(kmdDir, "kmd_config.json"), JSON.stringify({ address: `127.0.0.1:${await freePort()}`, session_lifetime_secs: 60 }), { mode: 0o600 });

    const algod = spawn(tool("algod"), ["-d", data], { env: ENV, stdio: "ignore" });
    this.procs.push(algod);
    const at = await waitFile(path.join(data, "algod.net"), "algod", algod);
    this.port = Number(at.split(":").pop());
    if (!at.startsWith("127.0.0.1:") || this.port === 8080) throw new Error(`algod écoute sur ${at} : attendu 127.0.0.1 et un port non standard`);
    const token = await waitFile(path.join(data, "algod.token"), "algod", algod);
    this.algod = new algosdk.Algodv2(token, "http://127.0.0.1", this.port);
    for (let i = 0; ; i++) {
      try {
        await this.algod.status().do();
        break;
      } catch (e) {
        if (i > 300) throw e;
        await sleep(100);
      }
    }
    const sp = await this.algod.getTransactionParams().do();
    this.genesisID = sp.genesisID ?? "";
    this.genesisHash = new Uint8Array(sp.genesisHash ?? []);

    // kmd : le temps de signer un virement du compte de genèse vers le compte de travail (arrêt de lui-même après 120 s au plus)
    this.bank = algosdk.generateAccount();
    const kmdProc = spawn(tool("kmd"), ["-d", kmdDir, "-t", "120"], { env: ENV, stdio: "ignore" });
    this.procs.push(kmdProc);
    try {
      const kmdNet = await waitFile(path.join(kmdDir, "kmd.net"), "kmd", kmdProc);
      if (!kmdNet.startsWith("127.0.0.1:") || kmdNet.endsWith(":7833")) throw new Error(`kmd écoute sur ${kmdNet}`);
      const kmd = new algosdk.Kmd(await waitFile(path.join(kmdDir, "kmd.token"), "kmd", kmdProc), "http://127.0.0.1", Number(kmdNet.split(":").pop()));
      // la clé de genèse passe du fichier du réseau au portefeuille de kmd, sans jamais être affichée
      const imported = spawnSync(tool("goal"), ["account", "importrootkey", "-u", "-d", data], { env: ENV, encoding: "utf8" });
      if (imported.status !== 0) throw new Error(`goal account importrootkey : code ${imported.status}`);
      let wallets: { id: string; name: string }[] = [];
      for (let i = 0; ; i++) {
        try {
          wallets = (await kmd.listWallets()).wallets;
          break;
        } catch (e) {
          if (i > 100) throw e;
          await sleep(100);
        }
      }
      const wallet = wallets.find((w) => w.name === "unencrypted-default-wallet");
      if (!wallet) throw new Error("kmd : portefeuille du réseau privé introuvable");
      const handle = (await kmd.initWalletHandle(wallet.id, "")).wallet_handle_token;
      const [genesis] = (await kmd.listKeys(handle)).addresses as string[];
      const info = await this.algod.accountInformation(genesis).do();
      const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: genesis, receiver: this.bank.addr, amount: info.amount / 2n, suggestedParams: await this.params() });
      const signed = await kmd.signTransaction(handle, "", txn);
      await kmd.releaseWalletHandle(handle);
      await this.submit([signed]);
    } finally {
      kmdProc.kill("SIGTERM");
    }

    // l'heure des blocs : un seul saut loin devant l'horloge réelle ; ensuite elle ne bouge que par `advance`
    await this.algod.setBlockOffsetTimestamp(AHEAD_SECONDS).do();
    await this.tick();
    await this.algod.setBlockOffsetTimestamp(0).do();
  }

  /** Paramètres d'une transaction : frais fixes nuls par défaut (chaque transaction fixe les siens). */
  async params(fee = 1000): Promise<algosdk.SuggestedParams> {
    const st = await this.algod.status().do();
    const last = Number(st.lastRound);
    return { flatFee: true, fee, minFee: 1000, firstValid: last, lastValid: last + 500, genesisID: this.genesisID, genesisHash: this.genesisHash };
  }

  /** Envoie un groupe signé ; en mode développeur le bloc est produit aussitôt. Lève l'erreur d'algod en cas de refus. */
  async submit(signed: Uint8Array[]): Promise<algosdk.modelsv2.PendingTransactionResponse[]> {
    const ids = signed.map((s) => algosdk.decodeSignedTransaction(s).txn.txID());
    await this.algod.sendRawTransaction(signed).do();
    const out: algosdk.modelsv2.PendingTransactionResponse[] = [];
    for (const id of ids) {
      for (let i = 0; ; i++) {
        const p = await this.algod.pendingTransactionInformation(id).do();
        if (p.confirmedRound) {
          out.push(p);
          break;
        }
        if (p.poolError) throw new Error(p.poolError);
        if (i > 200) throw new Error(`transaction ${id} non confirmée`);
        await sleep(20);
      }
    }
    return out;
  }

  private ticks = 0;
  /** Produit un bloc (virement nul du compte de travail à lui-même). */
  async tick(): Promise<void> {
    const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: this.bank.addr, receiver: this.bank.addr, amount: 0, note: new TextEncoder().encode(`t${this.ticks++}`), suggestedParams: await this.params() });
    await this.submit([txn.signTxn(this.bank.sk)]);
  }

  /** Heure du dernier bloc : c'est elle que lit `global LatestTimestamp` dans la transaction suivante. */
  async time(): Promise<number> {
    const st = await this.algod.status().do();
    const b = await this.algod.block(st.lastRound).headerOnly(true).do();
    return Number(b.block.header.timestamp);
  }

  /** Avance l'heure des blocs de `seconds` (un bloc). Elle ne recule jamais. */
  async advance(seconds: number): Promise<void> {
    if (seconds <= 0) return;
    await this.algod.setBlockOffsetTimestamp(seconds).do();
    await this.tick();
    await this.algod.setBlockOffsetTimestamp(0).do();
  }

  /** Assemble un TEAL avec l'assembleur du nœud (`goal clerk compile`, hors ligne). */
  static assemble(source: string): Uint8Array {
    const tmp = fs.mkdtempSync(path.join(ENV.TMPDIR, "pivot-teal-"));
    try {
      const out = path.join(tmp, "out.tok");
      const r = spawnSync(tool("goal"), ["clerk", "compile", source, "-o", out], { env: ENV, encoding: "utf8" });
      if (r.status !== 0 || !fs.existsSync(out)) throw new Error(`assemblage de ${path.basename(source)} en échec :\n${r.stdout}${r.stderr}`);
      return new Uint8Array(fs.readFileSync(out));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  /** Paramètres de consensus connus du logiciel (`goal protocols`) : version → paramètres. */
  static protocols(): Record<string, Record<string, unknown>> {
    const r = spawnSync(tool("goal"), ["protocols"], { env: ENV, encoding: "utf8", maxBuffer: 1 << 26 });
    if (r.status !== 0) throw new Error(`goal protocols : ${r.stderr}`);
    return JSON.parse(r.stdout);
  }

  /** Version du consensus que le nœud applique. */
  async consensus(): Promise<string> {
    return (await this.algod.status().do()).lastVersion;
  }

  /**
   * Simule la création d'une application dont le programme d'approbation est `teal` (rien n'est
   * déposé) : dit si l'AVM du nœud l'accepte. Sert à vérifier sur pièce les constantes de l'AVM.
   */
  async probe(teal: string): Promise<{ ok: boolean; message: string }> {
    const tmp = fs.mkdtempSync(path.join(ENV.TMPDIR, "pivot-sonde-"));
    try {
      const file = path.join(tmp, "sonde.teal");
      fs.writeFileSync(file, teal);
      const approval = AlgoNode.assemble(file);
      const txn = algosdk.makeApplicationCreateTxnFromObject({ sender: this.bank.addr, approvalProgram: approval, clearProgram: new Uint8Array([13, 129, 1]), numGlobalInts: 0, numGlobalByteSlices: 0, numLocalInts: 0, numLocalByteSlices: 0, extraPages: 3, onComplete: algosdk.OnApplicationComplete.NoOpOC, suggestedParams: await this.params() });
      const req = new algosdk.modelsv2.SimulateRequest({ txnGroups: [new algosdk.modelsv2.SimulateRequestTransactionGroup({ txns: [new algosdk.SignedTransaction({ txn })] })], allowEmptySignatures: true, extraOpcodeBudget: 20_000 });
      const g = (await this.algod.simulateTransactions(req).do()).txnGroups[0];
      return { ok: !g.failureMessage, message: g.failureMessage ?? "" };
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  private stopSync(): void {
    if (this.stopped) return;
    this.stopped = true;
    running.delete(this);
    for (const p of this.procs) if (p.exitCode === null) p.kill("SIGTERM");
    wipe(this.dir);
  }

  /** Arrête le nœud et efface son dossier (clés jetables comprises). */
  async stop(): Promise<void> {
    const procs = this.procs;
    this.stopSync();
    for (const p of procs) for (let i = 0; i < 100 && p.exitCode === null && p.pid && alive(p.pid); i++) await sleep(50);
    for (const p of procs) if (p.exitCode === null && p.pid && alive(p.pid)) p.kill("SIGKILL");
  }
}

// ───────────────────────────── partage du nœud entre les cas d'un même processus

let shared: Promise<AlgoNode> | undefined;
let users = 0;

/** Prend le nœud partagé (le démarre au besoin). Chaque `acquireNode` doit être suivi d'un `releaseNode`. */
export function acquireNode(): Promise<AlgoNode> {
  users++;
  return (shared ??= AlgoNode.start());
}

/** Rend le nœud ; le dernier à le rendre l'arrête. */
export async function releaseNode(): Promise<void> {
  if (--users > 0 || !shared) return;
  const node = shared;
  shared = undefined;
  await (await node.catch(() => undefined))?.stop();
}
