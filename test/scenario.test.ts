// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Comparaison différentielle : le même scénario sur la machine de référence et sur une
// vraie EVM locale (Solidity généré → solc → @ethereumjs/vm). Les traces doivent être identiques.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadScenario, runOnEvm } from "../src/run-evm.ts";
import { compare, runOnVm } from "../src/scenario.ts";
import { escrow } from "./fixture-escrow.ts";

describe("scénario : machine de référence = EVM", () => {
  const sc = loadScenario(new URL("./scenarios/native_escrow.json", import.meta.url).pathname);

  it("la machine de référence déroule le scénario attendu", async () => {
    const t = await runOnVm(escrow(), sc);
    assert.deepEqual(
      t.map((x) => x.error ?? (x.read !== undefined ? "lecture" : "ok")),
      ["ok", "lecture", "AlreadyExists", "InsufficientBalance", "TooEarly", "NotPayable", "InsufficientBalance", "ok", "lecture", "NotFound", "NotPorted"],
    );
    assert.deepEqual(t[1].read, { payer: "@alice", payee: "@bob", amount: "30", finish_after: "1000" });
    assert.deepEqual(t[7].events, [{ name: "EscrowFinished", args: ["@bob", "30"] }]);
    assert.deepEqual(t[7].balances.native, { "@alice": "70", "@bob": "30", "@carol": "5", "@dave": "0", "@contract": "0" });
    assert.equal(t[8].read, null);
  });

  it("le Solidity généré, exécuté sur une EVM, donne exactement la même trace", { timeout: 300_000 }, async () => {
    assert.deepEqual(compare(await runOnVm(escrow(), sc), await runOnEvm(escrow(), sc)), []);
  });

  it("une différence de comportement est détectée (contrôle du comparateur)", async () => {
    const ref = await runOnVm(escrow(), sc);
    const m = escrow();
    // même contrat, mais qui libère une seconde trop tôt
    const finish = m.entrypoints.find((e) => e.name === "escrow_finish")!;
    const req = finish.body[1] as { cond: { op: string } };
    req.cond.op = ">";
    const d = compare(ref, await runOnVm(m, sc));
    assert.ok(d.some((x) => x.what === "réussite"), JSON.stringify(d));
  });
});
