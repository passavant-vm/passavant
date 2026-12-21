// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Contestation sur la chaîne : l'ancre-tribunal rejoue elle-même une étape contestée.
// Chaque scénario part du même lot hors chaîne (un duel de Brèche, un tir de Rempart, des
// retraits) ; le comité inscrit soit le vrai point de contrôle, soit un faux, et c'est le
// veilleur (src/watcher.ts) qui trouve la faute et prépare les appels qui la prouvent.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { breche, commitOf } from "../examples/breche/breche.ts";
import { rempart } from "../examples/rempart/rempart.ts";
import { courtAnchor, COURT_DEFAULTS } from "../src/court.ts";
import { accountFromSeed, addressOf, cellsRoot, chainWord, Ledger, SPACE, stepTree, toWordOf, treeRoot, word, type Batch, type ChainView, type Genesis, type SignedTx } from "../src/offchain.ts";
import { runOnCardanoHost } from "../src/run-cardano.ts";
import { runOnCasperHost } from "../src/run-casper.ts";
import { runOnHost } from "../src/run-evm.ts";
import { runOnSolanaHost } from "../src/run-solana.ts";
import { compare, runOnVm, type Scenario, type Step } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";
import { checkpointArgs, publish, sweepOf, Watcher, type Action, type Publication } from "../src/watcher.ts";
import { hashWords } from "../src/wots.ts";

const genesis: Genesis = { programs: [{ name: "breche", module: breche() }, { name: "rempart", module: rempart() }], chains: ["evm"] };
const alice = accountFromSeed("a1".repeat(32), 3);
const bob = accountFromSeed("b0".repeat(32), 3);
const court3 = () => courtAnchor({ programs: genesis.programs, chain: "evm", keyHeight: 3 });
const salt = (k: number) => `0x${String(k).repeat(64)}`;
const { window: WINDOW, answer: ANSWER, bond: BOND, exitDelay: EXIT } = COURT_DEFAULTS;
const STAKE = 300;

// le lot : étapes 0-1 dépôts, 2-5 duel, 6-7 Rempart, 8 retrait de bob, 9 retrait refusé d'alice
const call = (who: typeof alice, nonce: number, program: string, entry: string, args: Record<string, unknown>, value = "0") => who.sign({ kind: "call", from: who.publicKey, nonce, program, entry, args, value }, genesis);
const txs: SignedTx[] = [
  call(alice, 0, "breche", "open", { id: "1", commit: commitOf(5, salt(1)) }, "100"),
  call(bob, 0, "breche", "join", { id: "1", commit: commitOf(2, salt(2)) }, "100"),
  call(alice, 1, "breche", "reveal", { id: "1", force: "5", salt: salt(1) }),
  call(bob, 1, "breche", "reveal", { id: "1", force: "2", salt: salt(2) }),
  call(alice, 2, "rempart", "start", {}),
  call(alice, 3, "rempart", "shoot", { angle: "3", power: "9", kind: "1" }),
  bob.sign({ kind: "withdraw", from: bob.publicKey, nonce: 2, chain: "evm", to: "@bob", amount: "550" }, genesis),
  alice.sign({ kind: "withdraw", from: alice.publicKey, nonce: 4, chain: "evm", to: "@alice", amount: "401" }, genesis),
];
const deposits = [{ chain: "evm", seq: 1, account: alice.id, amount: "500" }, { chain: "evm", seq: 2, account: bob.id, amount: "500" }];
const view: ChainView = (chain, seq) => (chain === "evm" ? deposits.find((d) => d.seq === seq) : undefined);
const batch: Batch = { time: 900, deposits, txs };
const honest = publish(new Ledger(genesis), batch, "evm");
const watcher = () => new Watcher(genesis, { chain: "evm", view, bond: BOND });
/** Ce que le comité publie et inscrit : l'honnête, retouché. */
function forged(change: (p: Publication) => void): Publication {
  const p: Publication = structuredClone(honest);
  change(p);
  if (p.leaves.length) {
    p.checkpoint.traceRoot = stepTree(p.leaves).root;
    p.checkpoint.steps = p.leaves.length;
  }
  return p;
}

/** une ligne de scénario : l'appel, et ce qu'il doit rendre (rien : il doit seulement réussir) */
type Row = [Step, unknown?];
let clock = 0;
const at = (t?: number) => (clock = Math.max(clock + 1, t ?? 0));
const by = (from: string, actions: Action[], signers?: string[]): Row[] => actions.map((a) => [{ call: a.call, from, args: a.args, ...(a.value ? { value: a.value } : {}), ...(signers ? { signers } : {}), at: at() }]);
const one = (from: string, name: string, args: Step extends infer S ? (S extends { args?: infer A } ? A : never) : never, expect?: unknown, value?: number, signers?: string[]): Row => [{ call: name, from, args: args ?? {}, ...(value ? { value } : {}), ...(signers ? { signers } : {}), at: at() }, expect];
const read = (name: string, expect: unknown): Row => [{ read: name }, expect];
const cp = (p: Publication, expect?: unknown, ix = [0, 1]): Row => one("m1", "checkpoint", checkpointArgs(p.checkpoint, ix), expect, undefined, ix.length > 1 ? ["m2"] : undefined);
const accounts = { alice: 1000, bob: 1000, carol: 1000, mallory: 1000, m1: 1000, m2: 100, m3: 100 };
function start(): Row[] {
  clock = 99;
  return [one("m1", "init", { committee: ["@m1", "@m2", "@m3"], needed: 2 }, "ok", STAKE), one("alice", "deposit", { account: alice.id }, "1", 500), one("bob", "deposit", { account: bob.id }, "2", 500), 
    // avant toute désignation, déposer ne donne aucun droit : personne n'agit pour ces comptes
    [{ read: "claimed", key: alice.id }, false],
    // une désignation ne vaut que pour le dépôt, le compte, la chaîne et la clé réservée qu'elle signe
    one("mallory", "bind", { ...alice.bind("evm", 1, 0), seq: 2 } as never, "BadBinding"),
    one("mallory", "bind", { ...bob.bind("evm", 2, 0), account: alice.id, seq: 1 } as never, "BadBinding"),
    one("mallory", "bind", alice.bind("solana", 1, 0) as never, "BadBinding"),
    one("mallory", "bind", { ...alice.bind("evm", 1, 0), slot: 1 } as never, "BadBinding"),
    // n'importe qui peut porter la signature : l'adresse désignée est celle qui a fait le dépôt, pas l'appelant
    one("carol", "bind", alice.bind("evm", 1, 0) as never, "ok"), one("mallory", "bind", bob.bind("evm", 2, 0) as never, "ok")];
}
const show = (t: Awaited<ReturnType<typeof runOnVm>>) => t.map((x) => x.error ?? x.returned ?? x.read ?? "ok");
type Made = { name: string; rows: Row[]; balances: Record<string, number> };

/** Un faux point de contrôle, la preuve du veilleur, puis : l'ancre est arrêtée et chacun reprend son dépôt. */
function fraud(name: string, p: Publication, proof: (w: Watcher) => Row[]): Made {
  const rows: Row[] = [
    ...start(),
    ((clock = 999), cp(p, "ok")),
    one("alice", "refund", { seq: 1 }, "TooEarly"), // pas encore de fraude établie
    ...proof(watcher()),
    read("fraud", true),
    read("head", "0"),
    cp(p, "Halted"),
    one("carol", "deposit", { account: alice.id }, "Halted", 5),
    one("alice", "refund", { seq: 1 }, "ok"),
    one("bob", "refund", { seq: 2 }, "ok"),
    one("bob", "refund", { seq: 2 }, "AlreadyDone"),
  ];
  // la moitié de la caution du comité va à qui a établi la fraude, l'autre reste bloquée
  return { name, rows, balances: { "@alice": 1000, "@bob": 1000, "@carol": 1000 + STAKE / 2, "@mallory": 1000, "@contract": STAKE / 2 } };
}
const found = (w: Watcher, p: Publication, first: string): Row[] => {
  const actions = w.inspect(p, 1);
  assert.equal(actions[0]?.call, first, actions[0]?.why);
  return by("carol", actions);
};

const scenarios: Record<string, () => Made> = {
  // Le vrai point de contrôle : contestations sans objet, accusations et demandes satisfaites, retrait payé.
  honnete: () => {
    const w = watcher();
    assert.deepEqual(w.inspect(honest, 1), []);
    const led = new Ledger(genesis);
    publish(led, batch, "evm");
    const second = publish(led, { time: 950, deposits: [], txs: [] }, "evm");
    const rows: Row[] = [...start()];
    clock = 999;
    rows.push(cp(honest, "NotEnoughSignatures", [0]), cp(honest, "ok"), cp(honest, "BadEpoch"));
    // plusieurs points de contrôle en attente ; l'heure d'un lot ne devance pas la chaîne
    rows.push(cp({ ...second, checkpoint: { ...second.checkpoint, time: 999_999 } }, "BadTime"), cp({ ...second, checkpoint: { ...second.checkpoint, finalRoot: honest.leaves[3].root } }, "BadRoot"), cp(second, "ok"));
    const claim = { e: 1, k: 8, from: bob.id, nonce: 2, amount: 550, to_word: toWordOf("@bob"), post: honest.leaves[8].root, proof: stepTree(honest.leaves).proof(8) };
    rows.push(one("bob", "claim", claim, "NotFinal"), one("carol", "finalize", {}, "TooEarly"));
    // mallory fait rejouer la révélation de bob (étape 5) : la chaîne trouve le résultat annoncé
    const [open, ...rest] = w.challenge(honest, 5, 1);
    const loads = rest.filter((a) => a.call === "load");
    const settles = rest.filter((a) => a.call === "settle");
    const replay = rest.find((a) => a.call.startsWith("run_"))!;
    const verdict = rest.at(-1)!;
    assert.ok(loads.length >= 2 && loads.length <= 6, `casiers à apporter : ${loads.length}`);
    rows.push(...by("mallory", [open]));
    rows.push([{ ...by("mallory", [replay])[0][0] }, "BucketNotLoaded"]);
    rows.push([{ ...by("carol", [loads[0]])[0][0] }, "NoCase"]); // pas son dossier
    rows.push([{ ...by("mallory", [{ ...loads[0], args: { ...loads[0].args, path: [...(loads[0].args.path as string[])].reverse() } }])[0][0] }, "BadProof"]);
    rows.push(...by("mallory", loads));
    rows.push([{ ...by("mallory", [loads[0]])[0][0] }, "AlreadyDone"]);
    rows.push([{ ...by("mallory", [settles[0]])[0][0] }, "NoCase"]); // pas encore rejoué
    rows.push([{ ...by("mallory", [{ ...replay, args: { ...replay.args, x_nonce: 5 } }])[0][0] }, "WrongTransaction"]);
    rows.push(...by("mallory", [replay]));
    rows.push([{ ...by("mallory", [replay])[0][0] }, "AlreadyDone"]);
    rows.push([{ ...by("mallory", [verdict])[0][0] }, "NotSettled"]);
    rows.push([{ ...by("carol", sweepOf(rest).slice(0, 1))[0][0] }, "Pending"]); // pas de ménage avant le jugement
    rows.push(...by("mallory", settles), ...by("mallory", [verdict]), read("fraud", false));
    rows.push([{ ...by("mallory", [verdict])[0][0] }, "NoCase"]); // dossier clos
    // le ménage du dossier clos est ouvert à tous, et se refait sans dommage
    assert.ok(sweepOf(rest).length >= loads.length);
    rows.push(...by("carol", sweepOf(rest)), ...by("carol", sweepOf(rest).slice(0, 1)), one("carol", "sweep", { id: 99, bucket: 0, spaces: [], keys: [] }, "NoCase"));
    // mallory exige la publication de l'étape 6 : carol la publie et prend la caution
    rows.push(one("mallory", "demand", { e: 1, k: 6 }, "BadBond", 3), one("mallory", "demand", { e: 1, k: 1 }, "BadStep", BOND), one("mallory", "demand", { e: 1, k: 6 }, "ok", BOND));
    rows.push(...by("carol", w.defend(honest, 6, 2, "demand")));
    // elle accuse l'étape 5 (« bob n'a jamais signé ») et l'étape 9 (annoncée en échec)
    const leaf = (k: number) => ({ e: 1, k, tx: honest.leaves[k].tx, ok: honest.leaves[k].ok, post: honest.leaves[k].root, proof: stepTree(honest.leaves).proof(k) });
    rows.push(one("mallory", "accuse", leaf(1), "BadStep", BOND), one("mallory", "accuse", leaf(5), "ok", BOND), one("mallory", "accuse", leaf(9), "ok", BOND));
    rows.push(one("mallory", "convict", { e: 1, k: 5 }, "TooEarly"));
    // sans la signature du compte, le rejeu ne réfute pas l'accusation
    const unsigned = w.challenge(honest, 5, 3);
    rows.push(...by("carol", unsigned.slice(0, -1)));
    rows.push([{ ...by("carol", [unsigned.at(-1)!])[0][0] }, "BadSignature"]);
    rows.push(...by("carol", w.defend(honest, 5, 4, "accuse")));
    clock = 1000 + WINDOW + 5;
    rows.push(one("carol", "finalize", {}, "Accused"));
    rows.push(...by("carol", w.defend(honest, 9, 5, "accuse")));
    // vérifications directes d'une étape en échec et d'un dépôt
    rows.push(...by("mallory", w.challenge(honest, 9, 5)), ...by("mallory", w.challenge(honest, 0, 6)), read("fraud", false));
    rows.push(one("mallory", "accuse", leaf(8), "TooLate", BOND));
    rows.push(one("carol", "finalize", {}, "ok"), one("carol", "finalize", {}, "ok"), one("carol", "finalize", {}, "NothingPending"), read("finalized", "2"));
    // le retrait de bob va à l'adresse de bob sur cette chaîne, qui que soit l'appelant
    rows.push(one("mallory", "claim", { ...claim, amount: 900 }, "BadProof"), one("mallory", "claim", claim, "ok"), one("mallory", "claim", claim, "AlreadyDone"));
    return { name: "honnete", rows, balances: { "@alice": 500, "@bob": 1050, "@carol": 1000 + 3 * BOND, "@mallory": 1000 - 3 * BOND, "@contract": STAKE + 1000 - 550 } };
  },

  // Le comité annonce un autre résultat pour la révélation de bob : la chaîne rejoue, constate, annule.
  mauvais_calcul: () =>
    fraud("mauvais_calcul", forged((p) => p.leaves.forEach((l, k) => k >= 5 && (l.root = hashWords([word(1000 + k)])))), (w) => found(w, forged((p) => p.leaves.forEach((l, k) => k >= 5 && (l.root = hashWords([word(1000 + k)])))), "case_new")),
  // Il annonce en échec l'ouverture du duel par alice, qui réussit.
  faux_echec: () => {
    const p = forged((q) => void (q.leaves[2].ok = false));
    return fraud("faux_echec", p, (w) => found(w, p, "case_new"));
  },
  // Il annonce un échec, mais avec un état qui a changé au-delà du rang du compte.
  echec_trafique: () => {
    const p = forged((q) => void (q.leaves[9].root = q.leaves[7].root));
    return fraud("echec_trafique", p, (w) => found(w, p, "case_new"));
  },
  // Il crédite à bob dix fois son dépôt : l'ancre connaît le vrai dépôt, pas besoin d'apporter d'état.
  depot_gonfle: () => {
    const p = forged((q) => {
      q.batch.deposits[1].amount = "5000";
      q.leaves[1].tx = hashWords([bob.id, word(2), hashWords([word(3), chainWord("evm"), word(5000)])]);
    });
    return fraud("depot_gonfle", p, (w) => {
      const rows = found(w, p, "case_new");
      assert.equal(rows.length, 2);
      return rows;
    });
  },
  // Il rejoue une transaction déjà passée : la chaîne voit que le rang du compte a déjà avancé.
  rejeu: () => {
    const p = forged((q) => {
      q.batch.txs.push(txs[0]);
      q.leaves.push({ tx: q.leaves[2].tx, ok: true, root: hashWords([word(77)]) });
    });
    return fraud("rejeu", p, (w) => found(w, p, "case_new"));
  },
  // La racine finale n'est pas celle de la dernière étape.
  mauvaise_fin: () => {
    const p = forged((q) => void (q.checkpoint.finalRoot = hashWords([word(5)])));
    return fraud("mauvaise_fin", p, (w) => found(w, p, "prove_final"));
  },
  // Une transaction que son compte n'a jamais signée : personne ne peut répondre à l'accusation.
  jamais_signee: () => {
    const p = forged((q) => void (q.batch.txs[6] = { tx: txs[6].tx, sig: txs[7].sig }));
    return fraud("jamais_signee", p, (w) => {
      const rows = found(w, p, "accuse");
      rows.push(one("carol", "convict", { e: 1, k: 8 }, "TooEarly"));
      clock += ANSWER;
      rows.push(one("mallory", "convict", { e: 1, k: 8 }, "ok"), one("carol", "convict", { e: 1, k: 8 }, "NoAccusation"));
      return rows;
    });
  },
  // Le comité inscrit un point de contrôle sans publier le lot : demandes de publication, silence, fraude.
  silence: () => {
    const p = forged((q) => void (q.leaves = []));
    return fraud("silence", p, (w) => {
      const rows = found(w, p, "demand");
      assert.equal(rows.length, 8);
      rows.push(one("carol", "convict_silent", { e: 1, k: 2 }, "TooEarly"));
      clock += ANSWER;
      rows.push(one("mallory", "convict_silent", { e: 1, k: 2 }, "ok"), read("fraud", true));
      // les autres cautions se reprennent
      rows.push(one("mallory", "reclaim", { e: 1, k: 3 }, "NoAccusation"));
      for (let k = 3; k <= 9; k++) rows.push(one("carol", "reclaim", { e: 1, k }, "ok"));
      rows.push(one("carol", "reclaim", { e: 1, k: 3 }, "NoAccusation"));
      return rows;
    });
  },
  // Le comité se tait : après le délai, la chaîne prend le relais sur le dernier état définitif.
  // Alice y annule elle-même son duel resté ouvert (sa mise est dans le programme), puis sort.
  secours: () => {
    const w = watcher();
    const first: Batch = { time: 900, deposits, txs: [txs[0]] };
    const p = publish(new Ledger(genesis), first, "evm");
    assert.deepEqual(w.inspect(p, 1), []);
    w.accept(p);
    const rows: Row[] = [...start()];
    clock = 999;
    rows.push(cp(p, "ok"));
    clock = 1000 + WINDOW;
    rows.push(one("carol", "finalize", {}, "ok"), one("alice", "leave", { account: alice.id, amount: 400 }, "TooEarly"));
    clock += EXIT;
    const cancel = call(alice, 1, "breche", "cancel", { id: "1" });
    const live = { x_case: 0, x_from: alice.id, x_nonce: 0, x_value: 0, id: 1, x_key: alice.id, x_sig: [] as string[], x_path: [] as string[] };
    rows.push(one("alice", "run_breche_cancel", live, "BucketNotLoaded"));
    rows.push(...by("carol", w.rescue(w.trial({ time: 2000, deposits: [], txs: [cancel] })))); // n'importe qui peut apporter les casiers
    rows.push(one("mallory", "run_breche_cancel", live, "NotYours"), one("alice", "leave", { account: alice.id, amount: 401 }, "InsufficientBalance"));
    rows.push(one("alice", "run_breche_cancel", live, "ok"), one("alice", "run_breche_cancel", live, "NotOpen"));
    rows.push(one("mallory", "leave", { account: alice.id, amount: 500 }, "NotYours"), one("alice", "leave", { account: alice.id, amount: 200 }, "ok"), one("alice", "leave", { account: alice.id, amount: 300 }, "ok"), one("alice", "leave", { account: alice.id, amount: 1 }, "InsufficientBalance"));
    rows.push(one("bob", "leave", { account: bob.id, amount: 500 }, "BucketNotLoaded"));
    rows.push(...by("bob", w.rescue([{ space: SPACE.balance, key: BigInt(addressOf(bob.publicKey)) }])), one("bob", "leave", { account: bob.id, amount: 500 }, "ok"));
    rows.push(cp(p, "Halted"), one("carol", "deposit", { account: alice.id }, "Halted", 5));
    // à l'arrêt on ne dépose plus, mais un compte peut encore désigner une adresse : par une annonce, sans dépôt
    rows.push(one("carol", "announce", { account: alice.id }, "1"), one("mallory", "bind", { ...alice.bind("evm", 1, 0, true), mark: false } as never, "BadBinding"), one("mallory", "bind", alice.bind("evm", 1, 0, true) as never, "ok"), [{ read: "exit_of", key: alice.id }, "@carol"]);
    return { name: "secours", rows, balances: { "@alice": 1000, "@bob": 1000, "@contract": STAKE } };
  },
  // Le comité se retire d'un commun accord : il reprend sa caution, les comptes sortent d'eux-mêmes.
  retrait_du_comite: () => {
    const w = watcher();
    w.accept(honest);
    const rows: Row[] = [...start()];
    clock = 999;
    rows.push(cp(honest, "ok"), one("m1", "retire", { signer_ix: [0, 1] }, "Pending", undefined, ["m2"]));
    clock = 1000 + WINDOW;
    rows.push(one("carol", "finalize", {}, "ok"), one("m1", "retire", { signer_ix: [0] }, "NotEnoughSignatures"), one("m1", "retire", { signer_ix: [0, 1] }, "ok", undefined, ["m2"]));
    rows.push(read("retired", true), cp(honest, "Halted"));
    rows.push(...by("alice", w.rescue([{ space: SPACE.balance, key: BigInt(addressOf(alice.publicKey)) }, { space: SPACE.balance, key: BigInt(addressOf(bob.publicKey)) }])));
    rows.push(one("alice", "leave", { account: alice.id, amount: 400 }, "ok"), one("bob", "leave", { account: bob.id, amount: 50 }, "ok"));
    // le retrait de bob, acquis à l'époque 1, reste dû
    rows.push(one("carol", "claim", { e: 1, k: 8, from: bob.id, nonce: 2, amount: 550, to_word: toWordOf("@bob"), post: honest.leaves[8].root, proof: stepTree(honest.leaves).proof(8) }, "ok"));
    return { name: "retrait_du_comite", rows, balances: { "@alice": 900, "@bob": 1100, "@m1": 1000, "@contract": 0 } };
  },
};

describe("contestation sur la chaîne", () => {
  it("l'ancre-tribunal se compile ; l'arbre de l'état suit chaque étape", () => {
    assert.deepEqual(validate(court3()), []);
    const led = new Ledger(genesis);
    led.apply(batch);
    const c = led.checkpoint("evm");
    const steps = led.closedSteps();
    assert.deepEqual(steps.map((s) => s.ok), [true, true, true, true, true, true, true, true, true, false]);
    assert.equal(new Set(steps.map((s) => s.root)).size, 10);
    assert.equal(cellsRoot(led.closedCells()), c.finalRoot);
    assert.equal(treeRoot(hashWords([word(8), steps[8].tx, word(1), steps[8].root]), 8, led.stepProof(8).proof), c.traceRoot);
  });
  for (const [name, make] of Object.entries(scenarios)) {
    it(`scénario ${name}`, { timeout: 3_600_000 }, async () => {
      const { rows, balances } = make();
      const sc: Scenario = { name: `tribunal_${name}`, accounts, steps: rows.map((r) => r[0]) };
      const t = await runOnVm(court3(), sc);
      const all = show(t);
      if (process.env.COURT_SHOW) console.log(name, JSON.stringify(all), JSON.stringify(t.at(-1)!.balances.native));
      rows.forEach(([step, expect], i) => {
        const label = `ligne ${i} ${"call" in step ? step.call : step.read}`;
        if (expect === undefined) assert.equal(t[i].error, undefined, label);
        else assert.deepEqual(all[i], expect, label);
      });
      for (const [who, amount] of Object.entries(balances)) assert.equal(t.at(-1)!.balances.native[who], String(amount), who);
      const hosts = [["PIVOT_EVM", runOnHost], ["PIVOT_CARGO", runOnCasperHost], ["PIVOT_SOLANA", runOnSolanaHost], ["PIVOT_AIKEN", runOnCardanoHost]] as const;
      for (const [flag, run] of hosts) {
        // EVM : toujours pour trois scénarios, tous avec PIVOT_COURT_ALL=1 ; les autres interpréteurs sur demande
        // COURT_VM_ONLY=1 : machine de référence seule
        const some = process.env.COURT_VM_ONLY !== "1" && (name === "honnete" || name === "mauvais_calcul" || name === "secours" || process.env.PIVOT_COURT_ALL === "1");
        if (!(some && (flag === "PIVOT_EVM" || process.env[flag] === "1"))) continue;
        const h = await run(court3(), sc);
        assert.deepEqual(compare(t, h.trace), [], flag);
        if (process.env.COURT_SHOW && "cost" in h) {
          // Cardano : part des limites d'une transaction (mémoire, calcul) consommée par l'appel le plus cher de chaque sorte
          const worst = new Map<string, number>();
          const calls = sc.steps.filter((st) => "call" in st) as { call: string }[];
          (h.cost as { mem: number; cpu: number }[]).forEach((c, i) => calls[i] && worst.set(calls[i].call, Math.max(worst.get(calls[i].call) ?? 0, c.mem / 14_000_000, c.cpu / 10_000_000_000)));
          console.log("CARDANO", name, JSON.stringify([...worst].map(([k, x]) => [k, Math.round(x * 100) / 100])));
          if (process.env.COURT_SHOW === "2") console.log("CARDANO détail", JSON.stringify((sc.steps.filter((st) => "call" in st) as { call: string; args?: Record<string, unknown[]> }[]).map((st, i) => [st.call, (st.args?.spaces ?? st.args?.keys ?? []).length, (st.args?.path ?? []).length, Math.round(Math.max(h.cost[i].mem / 14_000_000, h.cost[i].cpu / 10_000_000_000) * 100) / 100]).filter((x) => x[0] === "load" || x[0] === "settle")));
        }
        if (process.env.COURT_SHOW && "gas" in h) {
          const worst = new Map<string, bigint>();
          const calls = sc.steps.filter((st) => "call" in st) as { call: string }[];
          (h.gas as bigint[]).forEach((g, i) => worst.set(calls[i].call, g > (worst.get(calls[i].call) ?? 0n) ? g : (worst.get(calls[i].call) ?? 0n)));
          console.log("GAZ", name, JSON.stringify([...worst].map(([k, g]) => [k, Number(g)])));
        }
      }
    });
  }
});
