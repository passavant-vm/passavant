// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Le site local pour développeurs (site/server.ts) : du code collé aux traductions.
import assert from "node:assert/strict";
import fs from "node:fs";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import { createSite, LANGUAGES, type Translation } from "../site/server.ts";

const root = new URL("../../", import.meta.url).pathname;
const have = (key: string) => fs.existsSync(`${root}${LANGUAGES[key].reader}/src/cli.ts`);

describe("site pour développeurs", { timeout: 300_000 }, () => {
  const server = createSite();
  let base = "";
  before(async () => {
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  after(() => server.close());
  const post = async (language: string, source: string): Promise<Translation> => (await fetch(`${base}/translate`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ language, source }) })).json() as Promise<Translation>;
  const example = async (language: string): Promise<string> => ((await (await fetch(`${base}/example?language=${language}`)).json()) as { source: string }).source;

  it("sert la page et la liste des langues", async () => {
    assert.match(await (await fetch(base)).text(), /<textarea/);
    const langs = (await (await fetch(`${base}/languages`)).json()) as { key: string }[];
    assert.deepEqual(langs.map((l) => l.key), Object.keys(LANGUAGES));
  });

  it("Solidity : lu, compilé pour les interpréteurs et traduit vers les neuf cibles", { skip: !have("solidity") }, async () => {
    const r = await post("solidity", await example("solidity"));
    assert.equal(r.ok, true, r.error);
    assert.equal(r.entrypoints!.length, 6);
    assert.ok("bytes" in r.program! && r.program.bytes > 100);
    assert.deepEqual(r.targets!.map((t) => [t.key, t.error, Object.keys(t.files ?? {}).length > 0]), [["evm", undefined, true], ["solana", undefined, true], ["casper", undefined, true], ["cardano", undefined, true], ["xrpl", undefined, true], ["cosmos", undefined, true], ["near", undefined, true], ["stellar", undefined, true], ["ton", undefined, true]]);
    assert.match(Object.values(r.targets![0].files!)[0], /pragma solidity/);
    assert.equal(JSON.parse(r.pivot!).name, r.name);
  });

  for (const key of ["anchor", "solana-native", "casper", "aiken"])
    it(`${key} : l'exemple est lu et traduit`, { skip: !have(key) }, async () => {
      const r = await post(key, await example(key));
      assert.equal(r.ok, true, `${r.error} ${r.log}`);
      assert.ok(r.entrypoints!.length > 0);
      assert.ok(r.targets!.some((t) => t.files && Object.keys(t.files).length > 0));
    });

  it("refus clairs : code illisible, langue inconnue, rien", async () => {
    assert.equal((await post("solidity", "contract {{{ ceci n'est pas du Solidity")).ok, false);
    assert.match((await post("cobol", "x")).error!, /langue inconnue/);
    assert.match((await post("solidity", "  ")).error!, /aucun code/);
  });
});
