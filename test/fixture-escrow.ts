// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Module pivot écrit à la main, partagé par les tests des générateurs.
import { PIVOT_VERSION, type PivotModule } from "../src/ir.ts";

/** Séquestre natif écrit à la main dans le format pivot (comme le produirait un lecteur). */
export function escrow(): PivotModule {
  const key = { k: "var", name: "escrow_key" } as const;
  const rec = { k: "record", state: "escrow", key } as const;
  return {
    pivot: PIVOT_VERSION,
    name: "native_escrow",
    source: { chain: "xrpl", framework: "xrpl-native", license: "MIT" },
    types: [{ kind: "struct", name: "Escrow", fields: [{ name: "payer", type: { k: "address" } }, { name: "payee", type: { k: "address" } }, { name: "amount", type: { k: "uint", bits: 256 } }, { name: "finish_after", type: { k: "uint", bits: 64 } }] }],
    state: [{ name: "escrow", layout: "records", value: { k: "named", name: "Escrow" } }],
    keyFns: [{ name: "escrow", params: [{ name: "payer", type: { k: "address" } }, { name: "seq", type: { k: "uint", bits: 32 } }], parts: [{ k: "lit", value: "escrow" }, { k: "param", name: "payer" }, { k: "param", name: "seq" }] }],
    events: [{ name: "EscrowFinished", fields: [{ name: "payee", type: { k: "address" } }, { name: "amount", type: { k: "uint", bits: 256 } }] }],
    errors: [{ name: "TooEarly", code: 1 }, { name: "AlreadyExists" }, { name: "NotFound" }],
    consts: [],
    notes: [],
    warnings: [],
    entrypoints: [
      {
        name: "escrow_create",
        params: [{ name: "payee", type: { k: "address" } }, { name: "seq", type: { k: "uint", bits: 32 } }, { name: "finish_after", type: { k: "uint", bits: 64 } }],
        payable: true,
        body: [
          { k: "let", name: "escrow_key", init: { k: "key", fn: "escrow", args: [{ k: "caller" }, { k: "var", name: "seq" }] } },
          { k: "create", state: "escrow", key, error: "AlreadyExists", init: [{ name: "payer", value: { k: "caller" } }, { name: "payee", value: { k: "var", name: "payee" } }, { name: "amount", value: { k: "value" } }, { name: "finish_after", value: { k: "var", name: "finish_after" } }] },
        ],
      },
      {
        name: "escrow_finish",
        params: [{ name: "escrow_key", type: { k: "bytes32" } }],
        body: [
          { k: "require", cond: { k: "exists", state: "escrow", key }, error: "NotFound" },
          { k: "require", cond: { k: "bin", op: ">=", l: { k: "now" }, r: { k: "field", of: rec, name: "finish_after" } }, error: "TooEarly" },
          { k: "let", name: "amount", init: { k: "field", of: rec, name: "amount" } },
          { k: "let", name: "payee", init: { k: "field", of: rec, name: "payee" } },
          { k: "delete", state: "escrow", key },
          { k: "transfer", asset: { kind: "native" }, from: { k: "contract" }, to: { k: "address", expr: { k: "var", name: "payee" } }, amount: { k: "var", name: "amount" } },
          { k: "emit", event: "EscrowFinished", args: [{ k: "var", name: "payee" }, { k: "var", name: "amount" }] },
        ],
      },
      { name: "escrow_cancel", params: [], body: [{ k: "opaque", lang: "xrpl", text: "EscrowCancel (CancelAfter)", reason: "exemple d'élément non traduit" }] },
    ],
  };
}
