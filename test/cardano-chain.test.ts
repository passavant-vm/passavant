// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// L'interpréteur Cardano en vraies transactions, dans l'émulateur de lucid-evolution
// (le validateur compilé y est réellement évalué, avec les limites d'une transaction).
// PIVOT_AIKEN=1 [PIVOT_AIKEN_BIN=…/aiken] node --test test/cardano-chain.test.ts
import assert from "node:assert/strict";
import { test } from "node:test";
import { Emulator, generateEmulatorAccount, Lucid, paymentCredentialOf } from "@lucid-evolution/lucid";
import { compileProgram, deriveKey } from "../src/bytecode.ts";
import { callerOf, callProgram, depositProgram, stateOf } from "../src/cardano-chain.ts";
import { escrow } from "./fixture-escrow.ts";

const on = process.env.PIVOT_AIKEN === "1";
const w = (n: bigint): string => `0x${n.toString(16).padStart(64, "0")}`;

test("Cardano : dépôt et appels en vraies transactions (émulateur)", { skip: !on }, async () => {
  const alice = generateEmulatorAccount({ lovelace: 10_000_000_000n });
  const bob = generateEmulatorAccount({ lovelace: 5_000_000n });
  const emulator = new Emulator([alice, bob]);
  const lucid = await Lucid(emulator, "Custom");
  lucid.selectWallet.fromSeed(alice.seedPhrase);
  const m = escrow();
  const program = compileProgram(m);
  const p = await depositProgram(lucid, program.code);
  const empty = await stateOf(lucid, p);
  assert.deepEqual(empty.store, []);

  const me = BigInt(`0x${await callerOf(lucid)}`);
  const payee = BigInt(`0x${paymentCredentialOf(bob.address).hash}`);
  const now = () => emulator.now();
  const deadline = BigInt(Math.floor(now() / 1000) + 600);
  const create = program.entries.find((e) => e.name === "escrow_create")!.index;
  const finish = program.entries.find((e) => e.name === "escrow_finish")!.index;
  const key = BigInt(deriveKey(m, "escrow", [w(me), w(7n)]));

  // une transaction dont l'état écrit ne correspond pas au calcul est refusée par le validateur
  const forged = await callProgram(lucid, p, create, [payee, 7n, deadline], 5_000_000n, { now: now(), tamper: (s) => s.map(([k, v], i) => [k, i === 0 ? v + 1n : v]) });
  assert.equal(forged.ok, false);
  assert.doesNotMatch(forged.error ?? "", /^machine:/);

  const created = await callProgram(lucid, p, create, [payee, 7n, deadline], 5_000_000n, { now: now() });
  assert.equal(created.ok, true, created.error);
  assert.ok(created.size! < 4_000, `taille ${created.size}`);
  const held = await stateOf(lucid, p);
  assert.equal(held.utxo.assets.lovelace, held.reserve + 5_000_000n);
  assert.ok(held.store.length > 0);

  // trop tôt : la machine refuse, rien n'est envoyé
  const early = await callProgram(lucid, p, finish, [key], 0n, { now: now() });
  assert.equal(early.ok, false);
  assert.match(early.error ?? "", /^machine:/);

  emulator.awaitBlock(40);
  const before = (await lucid.utxosAt(paymentCredentialOf(bob.address))).reduce((a, u) => a + u.assets.lovelace, 0n);
  const done = await callProgram(lucid, p, finish, [key], 0n, { now: now() });
  assert.equal(done.ok, true, done.error);
  const after = (await lucid.utxosAt(paymentCredentialOf(bob.address))).reduce((a, u) => a + u.assets.lovelace, 0n);
  assert.equal(after - before, 5_000_000n);
  const end = await stateOf(lucid, p);
  assert.deepEqual(end.store, []);
  assert.equal(end.utxo.assets.lovelace, end.reserve);
  console.log(`# CARDANO transactions : création ${created.size} octets, libération ${done.size} octets, programme ${program.code.length / 2 - 1} octets hors transaction`);
});

test("Cardano : une partie de Rempart en vraies transactions (émulateur)", { skip: !on }, async () => {
  const { rempart } = await import("../examples/rempart/rempart.ts");
  const alice = generateEmulatorAccount({ lovelace: 10_000_000_000n });
  const emulator = new Emulator([alice]);
  const lucid = await Lucid(emulator, "Custom");
  lucid.selectWallet.fromSeed(alice.seedPhrase);
  const program = compileProgram(rempart());
  const p = await depositProgram(lucid, program.code);
  const entry = (name: string) => program.entries.find((e) => e.name === name)!.index;
  const start = await callProgram(lucid, p, entry("start"), [], 0n, { now: emulator.now() });
  assert.equal(start.ok, true, start.error);
  // un tir long (la machine simule toute la trajectoire) dépasse le budget d'une transaction : le nœud le refuse
  const long = await callProgram(lucid, p, entry("shoot"), [3n, 9n, 1n], 0n, { now: emulator.now() });
  assert.equal(long.ok, false);
  assert.match(long.error ?? "", /over budget/);
  const shot = await callProgram(lucid, p, entry("shoot"), [3n, 2n, 1n], 0n, { now: emulator.now() });
  if (process.env.COURT_SHOW) console.log("# tir court", shot, "tir long", long.units);
  assert.equal(shot.ok, true, shot.error);
  console.log(`# CARDANO Rempart : programme ${program.code.length / 2 - 1} octets, transactions ${start.size} et ${shot.size} octets, ${(await stateOf(lucid, p)).store.length} mots d'état`);
});
