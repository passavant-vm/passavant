// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Un faux navigateur pour les essais des pages locales : aucun navigateur n'est disponible là où
// ils tournent. On ne vérifie pas le rendu, seulement que le script d'une page s'exécute sans
// erreur contre son vrai serveur et qu'il affiche ce que le serveur lui donne.
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import type http from "node:http";
import type { AddressInfo } from "node:net";
import vm from "node:vm";

export type Any = any;

/** Un élément de page minimal : garde ce qu'on y met, accepte tout appel inconnu. */
function element(tag = "div"): Any {
  const self: Any = { tagName: tag.toUpperCase(), children: [] as Any[], style: {}, dataset: {}, attributes: {} as Record<string, string>, hidden: false, disabled: false, value: "", textContent: "", className: "", texts: [] as string[] };
  self.setAttribute = (k: string, v: string) => (self.attributes[k] = String(v));
  self.getAttribute = (k: string) => self.attributes[k];
  self.append = (...els: Any[]) => self.children.push(...els);
  self.prepend = (...els: Any[]) => self.children.unshift(...els);
  self.replaceChildren = (...els: Any[]) => (self.children = els);
  self.querySelectorAll = () => self.children;
  self.closest = () => self;
  self.click = () => self.onclick?.({ target: self, preventDefault() {} });
  // toile : on retient les textes dessinés, le reste est sans effet
  self.getContext = () => new Proxy({}, { get: (_t, p) => (p === "fillText" ? (text: string) => self.texts.push(String(text)) : p === "measureText" ? () => ({ width: 10 }) : () => undefined), set: () => true });
  return new Proxy(self, { get: (t, p) => (p in t ? t[p] : typeof p === "string" && /^(width|height|client|offset|scroll)/i.test(p) ? 800 : () => undefined), set: (t, p, v) => ((t[p] = v), true) });
}

/** Exécute le script d'une page contre `base` ; rend la page et les erreurs levées. */
export function open(html: string, base: string, search = "", scripts: string[] = [], globals: Record<string, unknown> = {}): { $: (id: string) => Any; errors: string[]; context: Any; store: Map<string, string> } {
  const byId = new Map<string, Any>();
  const $ = (id: string): Any => byId.get(id) ?? (byId.set(id, element()), byId.get(id));
  const errors: string[] = [];
  const store = new Map<string, string>();
  const guard = <T>(f: () => T): T | undefined => {
    try {
      return f();
    } catch (e) {
      errors.push(String(e));
      return undefined;
    }
  };
  const context: Any = vm.createContext({
    document: { getElementById: $, createElement: element, body: element("body") },
    location: { search },
    localStorage: { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, String(v)) },
    crypto: webcrypto,
    setInterval: () => 0,
    Uint8Array, Uint32Array, DataView, TextEncoder, BigInt, parseInt, RegExp, Error,
    navigator: { clipboard: { writeText: async () => undefined } },
    addEventListener: () => undefined,
    requestAnimationFrame: (f: (t: number) => void) => setTimeout(() => guard(() => f(performance.now())), 1),
    // une adresse complète (le nœud d'une chaîne) est jointe telle quelle
    fetch: (path: string, init?: RequestInit) => fetch(/^https?:/.test(path) ? path : base + path, init),
    ...globals,
    performance, setTimeout, clearTimeout, URLSearchParams, URL, Blob, console, encodeURIComponent, Math, JSON, Promise, String, Number, Boolean, Array, Object,
  });
  const script = html.slice(html.lastIndexOf("<script>") + 8, html.lastIndexOf("</script>"));
  const onReject = (e: unknown) => errors.push(String(e));
  process.on("unhandledRejection", onReject);
  setTimeout(() => process.off("unhandledRejection", onReject), 20_000).unref();
  for (const extra of scripts) guard(() => vm.runInContext(extra, context));
  guard(() => vm.runInContext(script, context));
  return { $, errors, context, store };
}

export const listen = async (server: http.Server): Promise<string> => {
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
};
export const until = async (cond: () => boolean, what: string): Promise<void> => {
  for (let i = 0; i < 400; i++) {
    if (cond()) return;
    await new Promise((ok) => setTimeout(ok, 25));
  }
  assert.fail(`attendu en vain : ${what}`);
};

