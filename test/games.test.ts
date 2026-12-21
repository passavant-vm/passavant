// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Deux petits jeux originaux écrits au format pivot, utilisés comme tests de bout en bout :
//  - « Brèche » : duel à mise, coups cachés par hachage (examples/breche) ;
//  - « Rempart » : tir en cloche contre une forteresse qui s'adapte au style du joueur (examples/rempart).
// Ils tournent sur la machine de référence, sur l'interpréteur EVM sous l'identité de la sidechain
// EVM de XRPL (et d'Ethereum), et — sur demande — sur les interpréteurs Casper, Solana et Cardano.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { breche, soiree } from "../examples/breche/breche.ts";
import { dixNiveaux, LEVELS, rempart, troisStyles, WINNING } from "../examples/rempart/rempart.ts";
import { generateXrpl } from "../src/gen-xrpl.ts";
import { runOnCardanoHost } from "../src/run-cardano.ts";
import { runOnCasperHost } from "../src/run-casper.ts";
import { EVM_CHAINS, runOnHost } from "../src/run-evm.ts";
import { runOnSolanaHost } from "../src/run-solana.ts";
import { compare, runOnVm, type StepTrace } from "../src/scenario.ts";
import { validate } from "../src/validate.ts";

const T = { timeout: 600_000 };
const short = (t: StepTrace[]) => t.map((x) => x.error ?? x.returned ?? x.read ?? "ok");
const GAMES = [
  { name: "Brèche", module: breche, scenario: soiree },
  { name: "Rempart", module: rempart, scenario: troisStyles },
] as const;

describe("jeux écrits au format pivot", () => {
  it("Brèche : la plus haute force gagne sauf brèche ; tricheries refusées ; le pot revient à qui de droit", async () => {
    assert.deepEqual(validate(breche()), []);
    const t = short(await runOnVm(breche(), soiree()));
    // 25 rencontres : résultat de la seconde révélation (1 : premier joueur, 2 : second, 3 : égalité)
    const results = Array.from({ length: 25 }, (_, i) => t[4 * i + 3]);
    const expected = [];
    for (let a = 1; a <= 5; a++) for (let b = 1; b <= 5; b++) expected.push(a === b ? "3" : (a > b) === Math.abs(a - b) < 3 ? "1" : "2");
    assert.deepEqual(results, expected);
    assert.deepEqual(t.slice(100), ["NoStake", "ok", "GameExists", "NotPlaying", "SamePlayer", "WrongStake", "ok", "NotOpen", "NotOpen", "NotPlayer", "BadForce", "BadReveal", "0", "AlreadyRevealed", "TooEarly", "ok", "NotPlaying", "3", "ok", "ok", "ok", "ok", "NotPlayer", "ok", "NotOpen"]);
    // alice n'a pas révélé une partie perdue : bob a pris le pot ; le contrat ne garde rien
    const last = (await runOnVm(breche(), soiree())).at(-1)!;
    assert.deepEqual(last.balances.native, { "@alice": "950", "@bob": "1050", "@carol": "1000", "@dave": "1000", "@contract": "0" });
  });

  it("Rempart : la forteresse évolue différemment selon la manière de jouer", async () => {
    assert.deepEqual(validate(rempart()), []);
    const t = await runOnVm(rempart(), troisStyles());
    const read = (state: string, who: string) => t.find((x) => x.step === `read ${state}["@${who}"]`)?.read;
    // alice tire tendu : « muraille », premier mur relevé ; bob tire en cloche : « voûte », ses boulets ne font plus rien
    assert.deepEqual([read("mode", "alice"), read("height_0", "alice"), read("won", "alice")], ["2", "5", "0"]);
    assert.deepEqual([read("mode", "bob"), read("guard_3", "bob"), read("hp_3", "bob"), read("won", "bob")], ["1", "2", "2", "0"]);
    // carol varie : « garnison », et elle gagne
    assert.deepEqual([read("mode", "carol"), read("won", "carol"), read("score", "carol")], ["3", "1", "150"]);
    assert.deepEqual(short(t).slice(0, 13), ["NotPlaying", "ok", "ok", "ok", "BadShot", "BadShot", "BadShot", "1", "3", "1", "1", "1", "4"]);
    assert.equal(short(t).at(-1), "NotPlaying");
  });

  for (const g of GAMES) {
    for (const chain of ["xrplevm", "ethereum"] as const) {
      it(`${g.name} sur ${EVM_CHAINS[chain].label} : même trace que la machine de référence`, T, async () => {
        const h = await runOnHost(g.module(), g.scenario(), { chain });
        assert.equal(h.program.stats.blocked, 0);
        assert.deepEqual(compare(await runOnVm(g.module(), g.scenario()), h.trace), []);
      });
    }
    for (const [label, flag, run] of [["Casper", "PIVOT_CARGO", runOnCasperHost], ["Solana", "PIVOT_SOLANA", runOnSolanaHost], ["Cardano", "PIVOT_AIKEN", runOnCardanoHost]] as const) {
      it(`${g.name} sur l'interpréteur ${label} : même trace que la machine de référence`, { timeout: 1_800_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
        const h = await run(g.module(), g.scenario());
        assert.equal(h.program.stats.blocked, 0);
        assert.deepEqual(compare(await runOnVm(g.module(), g.scenario()), h.trace), []);
      });
    }
  }

  it("Rempart, dix niveaux : chacun se gagne et n'ouvre que le suivant ; même trace sur EVM", { timeout: 1_800_000 }, async () => {
    const sc = dixNiveaux();
    const t = await runOnVm(rempart(), sc);
    const out = t.map((x) => x.error ?? x.returned ?? x.read ?? "ok");
    assert.deepEqual(out.slice(0, 3), ["LevelLocked", "BadLevel", "BadLevel"]);
    // chaque niveau finit par 9 (donjon détruit), avec un score qui croît et un niveau de plus d'ouvert
    const scores: number[] = [];
    let at = 3;
    WINNING.forEach((shots, i) => {
      assert.equal(out[at], "ok", `niveau ${i + 1}`);
      assert.equal(out[at + shots.length], "9", `niveau ${i + 1}`);
      assert.ok(out.slice(at + 1, at + shots.length).every((r) => r !== "9"));
      scores.push(Number(out[at + shots.length + 1]));
      assert.equal(out[at + shots.length + 2], String(i + 1));
      at += shots.length + 3;
      if (i + 3 <= LEVELS.length) assert.equal(out[at++], "LevelLocked");
    });
    assert.deepEqual(scores, [160, 210, 250, 290, 340, 380, 410, 470, 510, 530]);
    assert.deepEqual(out.slice(at), ["ok", String(LEVELS[3].ammo), String(LEVELS[3].hp[LEVELS[3].keep]), "10", "LevelLocked", "ok", "1"]);
    assert.deepEqual(compare(t, (await runOnHost(rempart(), sc)).trace), []);
  });

  for (const [label, flag, run] of [["Casper", "PIVOT_CARGO", runOnCasperHost], ["Solana", "PIVOT_SOLANA", runOnSolanaHost], ["Cardano", "PIVOT_AIKEN", runOnCardanoHost]] as const) {
    it(`Rempart, dix niveaux sur l'interpréteur ${label} : même trace que la machine de référence`, { timeout: 3_600_000, skip: process.env[flag] !== "1" && `${flag}=1 pour l'activer` }, async () => {
      assert.deepEqual(compare(await runOnVm(rempart(), dixNiveaux()), (await run(rempart(), dixNiveaux())).trace), []);
    });
  }

  it("Xahau (Hook) : Brèche se traduit, sauf la révélation (SHA-256 absent de l'API des Hooks)", () => {
    const r = generateXrpl(breche());
    assert.deepEqual(r.stats.blockedNames, ["reveal"]);
  });
});
