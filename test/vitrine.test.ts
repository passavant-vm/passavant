// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// La vitrine (vitrine/index.html + vitrine/moteur.js) : son script s'exécute dans un faux navigateur minimal,
// sans réseau ; inscrire, modifier le texte, vérifier → « modifiée », remettre le texte → « identique ».
import assert from "node:assert/strict";
import fs from "node:fs";
import { describe, it } from "node:test";
import vm from "node:vm";

const lire = (f: string) => fs.readFileSync(new URL(`../vitrine/${f}`, import.meta.url), "utf8");

function page() {
  const html = lire("index.html");
  const script = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join("\n");
  const elements = new Map<string, any>();
  const element = (id: string) => {
    if (!elements.has(id)) {
      const e: any = { id, value: "", textContent: "", className: "", innerHTML: "", children: [] as any[], ecouteurs: {} as Record<string, () => unknown> };
      e.addEventListener = (type: string, f: () => unknown) => (e.ecouteurs[type] = f);
      e.append = (...x: any[]) => e.children.push(...x);
      e.setAttribute = () => {};
      elements.set(id, e);
    }
    return elements.get(id);
  };
  element("sauvegarde").value = '{ "chapitre": 3, "lieu": "la tour" }';
  const document = {
    documentElement: {},
    getElementById: element,
    querySelectorAll: () => [],
    createElement: () => ({ append() {}, set textContent(_v: string) {}, value: "", className: "" }),
  };
  const ctx: any = { document, navigator: { language: "fr-FR" }, localStorage: { getItem: () => null, setItem() {} }, TextEncoder, console };
  ctx.window = ctx; ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(lire("moteur.js"), ctx);
  vm.runInContext(script, ctx);
  return element;
}
const attendre = async (cond: () => boolean) => { for (let i = 0; i < 200 && !cond(); i++) await new Promise((r) => setTimeout(r, 5)); };

describe("vitrine", () => {
  it("la machine tourne dans la page : inscrire, vérifier, détecter une modification", async () => {
    const $ = page();
    assert.match($("empreinte").textContent, /^0x[0-9a-f]{64}$/);
    $("emplacement").value = "2";
    $("verifier").ecouteurs.click();
    await attendre(() => $("resultat").textContent !== "");
    assert.match($("resultat").textContent, /Rien d'inscrit/);
    $("resultat").textContent = "";
    $("inscrire").ecouteurs.click();
    await attendre(() => $("resultat").textContent !== "");
    assert.match($("resultat").textContent, /Inscrit dans l'emplacement 2 \(inscription n°1\)/);
    const origine = $("sauvegarde").value;
    $("sauvegarde").value = origine.replace("tour", "tout");
    $("resultat").textContent = "";
    $("verifier").ecouteurs.click();
    await attendre(() => $("resultat").textContent !== "");
    assert.match($("resultat").textContent, /Modifiée/);
    // même JSON, clés dans un autre ordre : même empreinte canonique
    $("sauvegarde").value = '{"lieu":"la tour","chapitre":3}';
    $("resultat").textContent = "";
    $("verifier").ecouteurs.click();
    await attendre(() => $("resultat").textContent !== "");
    assert.match($("resultat").textContent, /Identique/);
    assert.match($("trace").textContent, /"name":"Inscrite"/);
  });

  it("aucun appel réseau, aucun portefeuille dans la page", () => {
    const html = lire("index.html");
    assert.doesNotMatch(html, /fetch\(|XMLHttpRequest|WebSocket|ethereum\.request|<script[^>]+src="https?:/);
    assert.doesNotMatch(lire("moteur.js"), /\bfetch\(|XMLHttpRequest|WebSocket/);
  });
});
