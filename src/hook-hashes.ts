// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// SHA-256 pour les Hooks générés (src/gen-xrpl.ts).
//
// Un Hook n'a qu'une empreinte fournie par le nœud (SHA-512Half), or le pivot calcule les siennes
// en SHA-256 (`hash`) : la fonction est donc écrite en C dans le Hook. Elle coûte cher au regard
// du plafond d'un Hook (65 535 instructions au pire, boucles comprises) : voir SHA_COST.
// `sha256` en est le portage en TypeScript, comparé à node:crypto dans les tests.

const PRIMES = (() => {
  const p: number[] = [];
  for (let n = 2; p.length < 64; n++) if (p.every((q) => n % q)) p.push(n);
  return p;
})();
const frac32 = (x: number): number => Math.floor((x - Math.floor(x)) * 2 ** 32) >>> 0;
/** Coût d'un bloc de 64 octets, en instructions comptées par le nœud (mesuré : ≈ 9 000). */
export const SHA_COST = 9_100;
export const SHA256_K = PRIMES.map((p) => frac32(Math.cbrt(p)));
export const SHA256_H = PRIMES.slice(0, 8).map((p) => frac32(Math.sqrt(p)));

const ror = (x: number, n: number): number => ((x >>> n) | (x << (32 - n))) >>> 0;

/** SHA-256, écrit comme le C du Hook (même découpage en blocs, mêmes tables). */
export function sha256(input: Uint8Array): Uint8Array {
  const len = input.length;
  const h = [...SHA256_H];
  const nb = Math.floor((len + 72) / 64);
  const at = (q: number): number => (q < len ? input[q] : q === len ? 0x80 : 0);
  for (let b = 0; b < nb; b++) {
    const w: number[] = [];
    for (let i = 0; i < 16; i++) {
      const p = b * 64 + i * 4;
      w[i] = ((at(p) << 24) | (at(p + 1) << 16) | (at(p + 2) << 8) | at(p + 3)) >>> 0;
    }
    if (b === nb - 1) {
      w[15] = (len << 3) >>> 0;
      w[14] = len >>> 29;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, bb, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + SHA256_K[i] + w[i]) >>> 0;
      const t2 = ((ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & bb) ^ (a & c) ^ (bb & c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = bb; bb = a; a = (t1 + t2) >>> 0;
    }
    [a, bb, c, d, e, f, g, hh].forEach((v, i) => (h[i] = (h[i] + v) >>> 0));
  }
  const out = Buffer.alloc(32);
  h.forEach((v, i) => out.writeUInt32BE(v, i * 4));
  return out;
}

const hex32 = (v: number): string => `0x${v.toString(16).padStart(8, "0")}U`;

/**
 * Le C de la fonction. Chaque boucle commence par sa garde ; `gid` est le premier des 4 numéros
 * de garde de l'endroit d'appel, `mul` le nombre de fois où cet endroit peut s'exécuter. Le
 * message arrive déjà rempli (0x80, zéros, longueur en bits) : le code généré connaît sa longueur.
 */
export function hashesC(): string[] {
  return [
    "/* ───── SHA-256 (absente de l'API des Hooks) */",
    `static const uint32_t SHA_K[64] = {${SHA256_K.map(hex32).join(", ")}};`,
    "#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))",
    "/* `in` : le message déjà rempli (0x80, zéros, longueur en bits), `nb` blocs de 64 octets */",
    "INLINE void _sha256(uint8_t* out, const uint8_t* in, uint32_t nb, uint32_t gid, uint32_t mul) {",
    `    uint32_t h0 = ${hex32(SHA256_H[0])}, h1 = ${hex32(SHA256_H[1])}, h2 = ${hex32(SHA256_H[2])}, h3 = ${hex32(SHA256_H[3])}, h4 = ${hex32(SHA256_H[4])}, h5 = ${hex32(SHA256_H[5])}, h6 = ${hex32(SHA256_H[6])}, h7 = ${hex32(SHA256_H[7])};`,
    "    /* boucles testées en fin de tour : testées en tête, le compilateur les imbrique l'une dans l'autre et le nœud refuse (16 niveaux) */",
    "    uint32_t b = 0;",
    "    do {",
    "        _g(gid, nb * mul);",
    "        uint32_t w[64];",
    "        uint32_t i = 0;",
    "        do {",
    "            _g(gid + 1, 16 * nb * mul);",
    "            w[i] = (uint32_t)RD32(in + b * 64 + i * 4);",
    "        } while (++i < 16);",
    "        do {",
    "            _g(gid + 2, 48 * nb * mul);",
    "            uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);",
    "            uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);",
    "            w[i] = w[i - 16] + s0 + w[i - 7] + s1;",
    "        } while (++i < 64);",
    "        uint32_t a = h0, bb = h1, c = h2, d = h3, e = h4, f = h5, g = h6, hh = h7;",
    "        i = 0;",
    "        do {",
    "            _g(gid + 3, 64 * nb * mul);",
    "            uint32_t t1 = hh + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i];",
    "            uint32_t t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & bb) ^ (a & c) ^ (bb & c));",
    "            hh = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;",
    "        } while (++i < 64);",
    "        h0 += a; h1 += bb; h2 += c; h3 += d; h4 += e; h5 += f; h6 += g; h7 += hh;",
    "    } while (++b < nb);",
    "    WR32(out, h0); WR32(out + 4, h1); WR32(out + 8, h2); WR32(out + 12, h3); WR32(out + 16, h4); WR32(out + 20, h5); WR32(out + 24, h6); WR32(out + 28, h7);",
    "}",
    "",
  ];
}
