// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Registre de sauvegardes (registre/registre.ts) : le même contrat pivot, joué sur tous les
// interpréteurs du registre de src/conformance.ts, doit rendre la même trace que la machine de
// référence. La famille EVM (en mémoire) est toujours jouée ; les autres sous leur variable
// (PIVOT_SOLANA=1, PIVOT_CARGO=1, PIVOT_AIKEN=1, PIVOT_NEAR=1, PIVOT_COSMWASM=1, PIVOT_SOROBAN=1,
// PIVOT_TON=1, PIVOT_ICP=1, PIVOT_APTOS=1, PIVOT_SUI=1, PIVOT_TEZOS=1, PIVOT_STARKNET=1,
// PIVOT_ALGORAND=1 ; Cardano demande aussi PIVOT_AIKEN_BIN=~/.cache/pivot-tools/aiken-tool/node_modules/.bin/aiken),
// comme le corpus de conformité. Un interpréteur non activé est dit « non joué ».
//
//   node --test --test-force-exit test/registre-sauvegardes.test.ts
//   PIVOT_SOLANA=1 PIVOT_NEAR=1 node --test --test-force-exit test/registre-sauvegardes.test.ts
//
// Second bloc : le service local (registre/service.ts) sur un port libre, dossier de données
// temporaire, chaînes « pivot » et « evm » seulement : liste, enregistrer, lire, vérifier.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { registre, HISTORIQUE } from "../registre/registre.ts";
import { compileProgram } from "../src/bytecode.ts";
import { HOSTS, runConformance, type ConformanceCase } from "../src/conformance.ts";
import { runOnVm, type Scenario, type Step } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";

const H = (c: string) => `0x${c.repeat(64)}`;
/** signature vide (32 octets à zéro) et une signature « Aël ⚔ » (UTF-8 complété de zéros) */
const SV = H("0");
const SIG_ALICE = `0x${Buffer.from("Aël ⚔", "utf8").toString("hex").padEnd(64, "0")}`;
const lieu = (qui: string, jeu: number, emplacement: number) => ({ qui, jeu, emplacement });

/** deux joueurs, trois jeux, l'anneau d'historique dépassé, les refus */
export function scenarioRegistre(): Scenario {
  const steps: Step[] = [
    { call: "lire", from: "bob", args: lieu("@alice", 1, 1), at: 1000 },
    { call: "nombre", from: "bob", args: lieu("@alice", 1, 1) },
    { call: "verifier", from: "bob", args: { ...lieu("@alice", 1, 1), empreinte: H("a") } },
    { call: "enregistrer", from: "alice", args: { jeu: 1, emplacement: 1, empreinte: H("a"), chapitre: 3, version: 2, signature: SIG_ALICE }, at: 1100 },
    { read: "fiche", key: { key: ["fiche", "@alice", 1, 1] } },
    { call: "lire", from: "bob", args: lieu("@alice", 1, 1) },
    { call: "verifier", from: "bob", args: { ...lieu("@alice", 1, 1), empreinte: H("a") } },
    { call: "verifier", from: "bob", args: { ...lieu("@alice", 1, 1), empreinte: H("b") } },
    // bob ne voit pas sa fiche dans celle d'alice : la clé contient l'appelant
    { call: "lire", from: "alice", args: lieu("@bob", 1, 1) },
    { call: "enregistrer", from: "bob", args: { jeu: 2, emplacement: 5, empreinte: H("c"), chapitre: 7, version: 1, signature: SV }, at: 1200 },
    { call: "enregistrer", from: "bob", args: { jeu: 3, emplacement: 5, empreinte: H("d"), chapitre: 0, version: 1, signature: SV }, at: 1210 },
    { read: "fiche", key: { key: ["fiche", "@bob", 2, 5] } },
    // refus
    { call: "enregistrer", from: "bob", args: { jeu: 0, emplacement: 1, empreinte: H("e"), chapitre: 1, version: 1, signature: SV } },
    { call: "enregistrer", from: "bob", args: { jeu: 256, emplacement: 1, empreinte: H("e"), chapitre: 1, version: 1, signature: SV } },
    { call: "enregistrer", from: "bob", args: { jeu: 1, emplacement: 0, empreinte: H("e"), chapitre: 1, version: 1, signature: SV } },
    { call: "enregistrer", from: "bob", args: { jeu: 1, emplacement: 17, empreinte: H("e"), chapitre: 1, version: 1, signature: SV } },
    { call: "enregistrer", from: "bob", args: { jeu: 1, emplacement: 1, empreinte: H("0"), chapitre: 1, version: 1, signature: SV } },
  ];
  // alice réécrit son emplacement jusqu'à dépasser l'anneau d'historique
  const tours = HISTORIQUE + 2;
  for (let i = 2; i <= tours; i++) steps.push({ call: "enregistrer", from: "alice", args: { jeu: 1, emplacement: 1, empreinte: H((i % 16).toString(16)), chapitre: i, version: 2, signature: SV }, at: 1300 + i });
  steps.push(
    { read: "fiche", key: { key: ["fiche", "@alice", 1, 1] } },
    { call: "nombre", from: "bob", args: lieu("@alice", 1, 1) },
    { call: "ancienne", from: "bob", args: { ...lieu("@alice", 1, 1), numero: 1 } }, // sortie de l'anneau
    { call: "ancienne", from: "bob", args: { ...lieu("@alice", 1, 1), numero: tours - HISTORIQUE } }, // sortie aussi
    { call: "ancienne", from: "bob", args: { ...lieu("@alice", 1, 1), numero: tours - HISTORIQUE + 1 } }, // la plus vieille gardée
    { call: "ancienne", from: "bob", args: { ...lieu("@alice", 1, 1), numero: tours } },
    { call: "ancienne", from: "bob", args: { ...lieu("@alice", 1, 1), numero: tours + 1 } },
    { read: "ancienne", key: { key: ["ancienne", "@alice", 1, 1, tours % HISTORIQUE] } },
    { read: "total" },
    { call: "signature", from: "bob", args: lieu("@alice", 1, 1) }, // la dernière inscription d'alice n'est pas signée
    { call: "signature", from: "alice", args: lieu("@bob", 1, 1) }, // aucune inscription : NotFound
  );
  return { name: "registre de sauvegardes", accounts: { alice: 0, bob: 0 }, steps };
}

export const CAS_REGISTRE: ConformanceCase = { name: "registre-sauvegardes", title: "registre de sauvegardes : inscrire, lire, vérifier, historique borné", build: () => ({ m: registre(), sc: scenarioRegistre() }) };

describe("registre de sauvegardes : le contrat", () => {
  it("est un module pivot valide, entièrement compilé (aucun point d'entrée bloqué)", () => {
    assert.deepEqual(validate(registre()), []);
    assert.deepEqual(compileProgram(registre()).stats.blockedNames, []);
  });

  it("machine de référence : ce que le scénario attend", async () => {
    const t = await runOnVm(registre(), scenarioRegistre());
    const r = t.map((x) => ("read" in x && x.read !== undefined ? x.read : x.ok ? (x.returned ?? "ok") : x.error));
    assert.deepEqual(r.slice(0, 4), ["NotFound", "0", false, "1"]);
    assert.deepEqual(r[4], { empreinte: H("a"), chapitre: "3", version: "2", date: "1100", nombre: "1", signature: SIG_ALICE });
    assert.deepEqual(r.slice(5, 9), [H("a"), true, false, "NotFound"]);
    assert.deepEqual(r.slice(12, 17), ["BadGame", "BadGame", "BadSlot", "BadSlot", "EmptyHash"]);
    assert.deepEqual(r.slice(-2), [SV, "NotFound"]);
    const fin = r.slice(-11, -2);
    const tours = HISTORIQUE + 2;
    assert.deepEqual(fin[0], { empreinte: H((tours % 16).toString(16)), chapitre: String(tours), version: "2", date: String(1300 + tours), nombre: String(tours), signature: SV });
    assert.deepEqual(fin.slice(1, 7), [String(tours), "NotFound", "NotFound", H((tours - HISTORIQUE + 1).toString(16)), H((tours % 16).toString(16)), "NotFound"]);
    assert.equal(fin[8], String(tours + 2));
    assert.deepEqual(t[3].events, [{ name: "Inscrite", args: ["@alice", "1", "1", H("a"), "1"] }]);
  });
});

describe("registre de sauvegardes : même trace sur tous les interpréteurs", () => {
  for (const h of HOSTS) {
    const on = h.enabled();
    it(`${h.id} — ${h.label}`, { timeout: 3_600_000, skip: on !== true && `non joué : ${on}` }, async () => {
      const rep = await runConformance({ hosts: [h.id], corpus: [CAS_REGISTRE] });
      const r = rep.results[0];
      assert.equal(r.status, "identical", JSON.stringify(r.differences ?? r.reason ?? r).slice(0, 3000));
    });
  }
});

describe("registre de sauvegardes : le service local", () => {
  let dossier = "";
  let base = "";
  let arreter: (() => Promise<void>) | undefined;
  before(async () => {
    dossier = fs.mkdtempSync(path.join(os.tmpdir(), "registre-"));
    const { demarrer } = await import("../registre/service.ts");
    const s = await demarrer({ port: 0, dossier, chaines: ["pivot", "evm"] });
    base = `http://127.0.0.1:${s.port}`;
    arreter = s.arreter;
  });
  after(async () => {
    await arreter?.();
    fs.rmSync(dossier, { recursive: true, force: true });
  });
  const json = async (chemin: string, corps?: unknown) => {
    const r = await fetch(base + chemin, corps === undefined ? {} : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(corps) });
    return { statut: r.status, corps: (await r.json()) as Record<string, any> };
  };

  it("liste les chaînes, enregistre, lit, vérifie ; refuse ce qui est mal formé ; garde tout sur disque", { timeout: 600_000 }, async () => {
    const l = await json("/chaines");
    assert.equal(l.statut, 200);
    const ids = (l.corps.chaines as { id: string; disponible: boolean }[]).filter((c) => c.disponible).map((c) => c.id);
    assert.deepEqual(ids, ["evm", "pivot"]);
    const point = { joueur: "essai0001", jeu: "seed", emplacement: 2, empreinte: H("a"), chapitre: 4, version: 1 };
    for (const chaine of ids) {
      const vide = await json(`/lire?chaine=${chaine}&joueur=essai0001&jeu=seed&emplacement=2`);
      assert.equal(vide.corps.fiche, null);
      const e = await json("/enregistrer", { ...point, chaine });
      assert.equal(e.statut, 200, JSON.stringify(e.corps));
      assert.equal(e.corps.numero, 1);
      assert.equal(e.corps.fiche.empreinte, H("a"));
      const lu = await json(`/lire?chaine=${chaine}&joueur=essai0001&jeu=seed&emplacement=2`);
      assert.equal(lu.corps.fiche.empreinte, H("a"));
      assert.equal(lu.corps.fiche.chapitre, 4);
      assert.equal((await json("/verifier", { ...point, chaine })).corps.etat, "identique");
      assert.equal((await json("/verifier", { ...point, chaine, empreinte: H("b") })).corps.etat, "modifiee");
      assert.equal((await json("/verifier", { ...point, chaine, emplacement: 3 })).corps.etat, "absente");
    }
    // une seconde inscription : numéro 2, l'ancienne reste dans l'historique
    const e2 = await json("/enregistrer", { ...point, chaine: "evm", empreinte: H("b"), chapitre: 5 });
    assert.equal(e2.corps.numero, 2);
    const lu2 = await json("/lire?chaine=evm&joueur=essai0001&jeu=seed&emplacement=2");
    assert.deepEqual(lu2.corps.historique.map((x: { empreinte: string }) => x.empreinte), [H("b"), H("a")]);
    assert.equal(lu2.corps.fiche.signature, undefined); // pas de signature : rien
    // une inscription signée : la fiche relue porte la signature
    const e3 = await json("/enregistrer", { ...point, chaine: "evm", empreinte: H("c"), signature: SIG_ALICE });
    assert.equal(e3.statut, 200, JSON.stringify(e3.corps));
    assert.equal(e3.corps.fiche.signature, SIG_ALICE);
    assert.equal((await json("/lire?chaine=evm&joueur=essai0001&jeu=seed&emplacement=2")).corps.fiche.signature, SIG_ALICE);
    // refus
    assert.equal((await json("/enregistrer", { ...point, chaine: "evm", signature: "Aël" })).statut, 400);
    assert.equal((await json("/enregistrer", { ...point, chaine: "evm", empreinte: "0x12" })).statut, 400);
    assert.equal((await json("/enregistrer", { ...point, chaine: "nulle-part" })).statut, 400);
    assert.equal((await json("/enregistrer", { ...point, chaine: "evm", jeu: "autre" })).statut, 400);
    assert.equal((await json("/enregistrer", { ...point, chaine: "evm", joueur: "../x" })).statut, 400);
    // sur disque : l'histoire de la chaîne et l'index relu de la chaîne
    const f = JSON.parse(fs.readFileSync(path.join(dossier, "evm.json"), "utf8"));
    assert.equal(f.steps.filter((s: Step) => "call" in s).length, 3);
    // le module partagé des jeux est servi, avec l'en-tête qui permet de l'importer depuis une autre origine
    const m = await fetch(base + "/chaine.mjs", { headers: { origin: "http://127.0.0.1:8092" } });
    assert.equal(m.status, 200);
    assert.equal(m.headers.get("access-control-allow-origin"), "http://127.0.0.1:8092");
    assert.match(await m.text(), /export async function empreinte/);
    const autre = await fetch(base + "/chaines", { headers: { origin: "http://exemple.org" } });
    assert.equal(autre.headers.get("access-control-allow-origin"), null);
  });

  it("l'empreinte canonique ne dépend pas de l'ordre des clés", async () => {
    const { empreinte } = await import("../navigateur/chaine.mjs");
    const a = await empreinte({ b: 1, a: [1, { y: 2, x: "é" }] });
    const b = await empreinte(JSON.stringify({ a: [1, { x: "é", y: 2 }], b: 1 }));
    assert.match(a, /^0x[0-9a-f]{64}$/);
    assert.equal(a, b);
    assert.notEqual(a, await empreinte({ b: 2, a: [1, { y: 2, x: "é" }] }));
  });
});
