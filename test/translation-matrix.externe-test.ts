// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Matrice de traduction (src/translation-matrix.ts) : chaque exemple de chaque lecteur est lu,
// validé, puis traduit par chaque générateur. Sans outil extérieur : seul solc (en mémoire) compile.
//
// Les comptes ci-dessous sont un instantané. Une régression OU un progrès fait échouer ce test :
// c'est voulu. Mettre alors l'instantané à jour ici, et relancer
//   node src/translation-matrix.ts --write
// pour que TRANSLATION.md dise la même chose.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { COLUMNS, SOURCE_LANGUAGES, TARGETS, blockedFunctions, discoverExamples, normalizeReason, rankReasons, renderMarkdown, runMatrix, summarize, type Matrix } from "../src/translation-matrix.ts";

// Par langue d'origine et par cible : « points d'entrée traduits/total ; modules entiers+partiels+nuls ».
// Repris de summarize() sur la matrice du 2026-12-08 (78 modules, colonnes tron/ink/midnight/btc ajoutées, solc seul).
const SNAPSHOT: ReturnType<typeof summarize> = {
  "solidity": {
    "lus": "10 exemple(s), 10 module(s), 0 échec(s) de lecture",
    "evm": "88/92 ; 8+2+0",
    "solana": "85/92 ; 7+3+0",
    "casper": "88/92 ; 8+2+0",
    "xrpl": "62/92 ; 2+8+0",
    "cardano": "52/92 ; 8+2+0 ; 37 hors chaîne",
    "cosmos": "85/92 ; 7+3+0",
    "near": "82/92 ; 6+4+0",
    "stellar": "84/92 ; 7+3+0",
    "ton": "82/92 ; 6+4+0",
    "stacks": "8/92 ; 0+5+5",
    "aptos": "22/92 ; 0+9+1",
    "sui": "22/92 ; 0+9+1",
    "starknet": "18/92 ; 0+8+2",
    "tezos": "22/92 ; 0+9+1",
    "algorand": "5/92 ; 0+4+6",
    "icp": "5/92 ; 0+4+6",
    "sbf": "5/92 ; 0+4+6",
    "tron": "88/92 ; 8+2+0",
    "ink": "5/92 ; 0+4+6",
    "midnight": "0/92 ; 0+0+10",
    "btc": "0/92 ; 0+0+10",
    "interp": "84/92 ; 7+3+0"
  },
  "anchor": {
    "lus": "2 exemple(s), 2 module(s), 0 échec(s) de lecture",
    "evm": "9/9 ; 2+0+0",
    "solana": "9/9 ; 2+0+0",
    "casper": "9/9 ; 2+0+0",
    "xrpl": "9/9 ; 2+0+0",
    "cardano": "9/9 ; 2+0+0",
    "cosmos": "9/9 ; 2+0+0",
    "near": "7/9 ; 1+1+0",
    "stellar": "9/9 ; 2+0+0",
    "ton": "7/9 ; 1+1+0",
    "stacks": "0/9 ; 0+0+2",
    "aptos": "0/9 ; 0+0+2",
    "sui": "0/9 ; 0+0+2",
    "starknet": "0/9 ; 0+0+2",
    "tezos": "0/9 ; 0+0+2",
    "algorand": "0/9 ; 0+0+2",
    "icp": "0/9 ; 0+0+2",
    "sbf": "0/9 ; 0+0+2",
    "tron": "9/9 ; 2+0+0",
    "ink": "0/9 ; 0+0+2",
    "midnight": "0/9 ; 0+0+2",
    "btc": "0/9 ; 0+0+2",
    "interp": "9/9 ; 2+0+0"
  },
  "solana-native": {
    "lus": "2 exemple(s), 2 module(s), 0 échec(s) de lecture",
    "evm": "32/34 ; 1+1+0",
    "solana": "26/34 ; 1+1+0",
    "casper": "32/34 ; 1+1+0",
    "xrpl": "19/34 ; 1+1+0",
    "cardano": "26/34 ; 1+1+0",
    "cosmos": "32/34 ; 1+1+0",
    "near": "26/34 ; 1+1+0",
    "stellar": "32/34 ; 1+1+0",
    "ton": "32/34 ; 1+1+0",
    "stacks": "2/34 ; 0+2+0",
    "aptos": "0/34 ; 0+0+2",
    "sui": "0/34 ; 0+0+2",
    "starknet": "0/34 ; 0+0+2",
    "tezos": "0/34 ; 0+0+2",
    "algorand": "0/34 ; 0+0+2",
    "icp": "0/34 ; 0+0+2",
    "sbf": "0/34 ; 0+0+2",
    "tron": "32/34 ; 1+1+0",
    "ink": "0/34 ; 0+0+2",
    "midnight": "0/34 ; 0+0+2",
    "btc": "0/34 ; 0+0+2",
    "interp": "32/34 ; 1+1+0"
  },
  "casper": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "19/24 ; 1+2+0",
    "solana": "19/24 ; 1+2+0",
    "casper": "19/24 ; 1+2+0",
    "xrpl": "15/24 ; 1+2+0",
    "cardano": "9/24 ; 1+2+0 ; 10 hors chaîne",
    "cosmos": "19/24 ; 1+2+0",
    "near": "19/24 ; 1+2+0",
    "stellar": "19/24 ; 1+2+0",
    "ton": "19/24 ; 1+2+0",
    "stacks": "5/24 ; 0+2+1",
    "aptos": "13/24 ; 0+3+0",
    "sui": "13/24 ; 0+3+0",
    "starknet": "13/24 ; 0+3+0",
    "tezos": "13/24 ; 0+3+0",
    "algorand": "5/24 ; 0+2+1",
    "icp": "5/24 ; 0+2+1",
    "sbf": "5/24 ; 0+2+1",
    "tron": "19/24 ; 1+2+0",
    "ink": "5/24 ; 0+2+1",
    "midnight": "0/24 ; 0+0+3",
    "btc": "0/24 ; 0+0+3",
    "interp": "19/24 ; 1+2+0"
  },
  "xrpl": {
    "lus": "5 exemple(s), 9 module(s), 0 échec(s) de lecture",
    "evm": "18/31 ; 4+2+3",
    "solana": "16/31 ; 4+2+3",
    "casper": "16/31 ; 4+2+3",
    "xrpl": "9/31 ; 4+2+3",
    "cardano": "18/31 ; 4+2+3",
    "cosmos": "16/31 ; 4+2+3",
    "near": "12/31 ; 4+2+3",
    "stellar": "16/31 ; 4+2+3",
    "ton": "12/31 ; 4+2+3",
    "stacks": "0/31 ; 0+0+9",
    "aptos": "0/31 ; 0+0+9",
    "sui": "0/31 ; 0+0+9",
    "starknet": "0/31 ; 0+0+9",
    "tezos": "0/31 ; 0+0+9",
    "algorand": "0/31 ; 0+0+9",
    "icp": "0/31 ; 0+0+9",
    "sbf": "0/31 ; 0+0+9",
    "tron": "18/31 ; 4+2+3",
    "ink": "0/31 ; 0+0+9",
    "midnight": "0/31 ; 0+0+9",
    "btc": "0/31 ; 0+0+9",
    "interp": "14/31 ; 4+2+3"
  },
  "aiken": {
    "lus": "4 exemple(s), 4 module(s), 0 échec(s) de lecture",
    "evm": "14/14 ; 4+0+0",
    "solana": "14/14 ; 4+0+0",
    "casper": "14/14 ; 4+0+0",
    "xrpl": "3/14 ; 0+3+1",
    "cardano": "14/14 ; 4+0+0",
    "cosmos": "14/14 ; 4+0+0",
    "near": "14/14 ; 4+0+0",
    "stellar": "14/14 ; 4+0+0",
    "ton": "14/14 ; 4+0+0",
    "stacks": "0/14 ; 0+0+4",
    "aptos": "0/14 ; 0+0+4",
    "sui": "0/14 ; 0+0+4",
    "starknet": "0/14 ; 0+0+4",
    "tezos": "0/14 ; 0+0+4",
    "algorand": "0/14 ; 0+0+4",
    "icp": "0/14 ; 0+0+4",
    "sbf": "0/14 ; 0+0+4",
    "tron": "14/14 ; 4+0+0",
    "ink": "0/14 ; 0+0+4",
    "midnight": "0/14 ; 0+0+4",
    "btc": "0/14 ; 0+0+4",
    "interp": "14/14 ; 4+0+0"
  },
  "cosmwasm": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "23/23 ; 3+0+0",
    "solana": "23/23 ; 3+0+0",
    "casper": "23/23 ; 3+0+0",
    "xrpl": "14/23 ; 0+3+0",
    "cardano": "16/23 ; 3+0+0 ; 7 hors chaîne",
    "cosmos": "23/23 ; 3+0+0",
    "near": "23/23 ; 3+0+0",
    "stellar": "23/23 ; 3+0+0",
    "ton": "23/23 ; 3+0+0",
    "stacks": "2/23 ; 0+2+1",
    "aptos": "2/23 ; 0+2+1",
    "sui": "2/23 ; 0+2+1",
    "starknet": "2/23 ; 0+2+1",
    "tezos": "2/23 ; 0+2+1",
    "algorand": "1/23 ; 0+1+2",
    "icp": "2/23 ; 0+2+1",
    "sbf": "1/23 ; 0+1+2",
    "tron": "23/23 ; 3+0+0",
    "ink": "2/23 ; 0+2+1",
    "midnight": "0/23 ; 0+0+3",
    "btc": "0/23 ; 0+0+3",
    "interp": "21/23 ; 1+2+0"
  },
  "near": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "21/22 ; 2+1+0",
    "solana": "21/22 ; 2+1+0",
    "casper": "21/22 ; 2+1+0",
    "xrpl": "20/22 ; 1+2+0",
    "cardano": "14/22 ; 3+0+0 ; 8 hors chaîne",
    "cosmos": "21/22 ; 2+1+0",
    "near": "21/22 ; 2+1+0",
    "stellar": "21/22 ; 2+1+0",
    "ton": "21/22 ; 2+1+0",
    "stacks": "6/22 ; 0+3+0",
    "aptos": "15/22 ; 1+2+0",
    "sui": "15/22 ; 1+2+0",
    "starknet": "15/22 ; 1+2+0",
    "tezos": "13/22 ; 0+3+0",
    "algorand": "4/22 ; 0+3+0",
    "icp": "7/22 ; 0+3+0",
    "sbf": "5/22 ; 0+3+0",
    "tron": "21/22 ; 2+1+0",
    "ink": "7/22 ; 0+3+0",
    "midnight": "0/22 ; 0+0+3",
    "btc": "0/22 ; 0+0+3",
    "interp": "21/22 ; 2+1+0"
  },
  "soroban": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "12/12 ; 3+0+0",
    "solana": "12/12 ; 3+0+0",
    "casper": "12/12 ; 3+0+0",
    "xrpl": "6/12 ; 1+1+1",
    "cardano": "12/12 ; 3+0+0",
    "cosmos": "12/12 ; 3+0+0",
    "near": "7/12 ; 1+1+1",
    "stellar": "12/12 ; 3+0+0",
    "ton": "7/12 ; 1+1+1",
    "stacks": "2/12 ; 0+2+1",
    "aptos": "3/12 ; 0+2+1",
    "sui": "3/12 ; 0+2+1",
    "starknet": "3/12 ; 0+2+1",
    "tezos": "2/12 ; 0+2+1",
    "algorand": "1/12 ; 0+1+2",
    "icp": "2/12 ; 0+2+1",
    "sbf": "1/12 ; 0+1+2",
    "tron": "12/12 ; 3+0+0",
    "ink": "2/12 ; 0+2+1",
    "midnight": "0/12 ; 0+0+3",
    "btc": "0/12 ; 0+0+3",
    "interp": "12/12 ; 3+0+0"
  },
  "func": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "18/18 ; 3+0+0",
    "solana": "15/18 ; 1+2+0",
    "casper": "18/18 ; 3+0+0",
    "xrpl": "1/18 ; 0+1+2",
    "cardano": "11/18 ; 2+1+0 ; 6 hors chaîne",
    "cosmos": "18/18 ; 3+0+0",
    "near": "18/18 ; 3+0+0",
    "stellar": "18/18 ; 3+0+0",
    "ton": "18/18 ; 3+0+0",
    "stacks": "0/18 ; 0+0+3",
    "aptos": "1/18 ; 0+1+2",
    "sui": "1/18 ; 0+1+2",
    "starknet": "1/18 ; 0+1+2",
    "tezos": "1/18 ; 0+1+2",
    "algorand": "0/18 ; 0+0+3",
    "icp": "0/18 ; 0+0+3",
    "sbf": "0/18 ; 0+0+3",
    "tron": "18/18 ; 3+0+0",
    "ink": "0/18 ; 0+0+3",
    "midnight": "0/18 ; 0+0+3",
    "btc": "0/18 ; 0+0+3",
    "interp": "15/18 ; 0+3+0"
  },
  "clarity": {
    "lus": "2 exemple(s), 2 module(s), 0 échec(s) de lecture",
    "evm": "6/6 ; 2+0+0",
    "solana": "6/6 ; 2+0+0",
    "casper": "6/6 ; 2+0+0",
    "xrpl": "6/6 ; 2+0+0",
    "cardano": "3/6 ; 2+0+0 ; 3 hors chaîne",
    "cosmos": "6/6 ; 2+0+0",
    "near": "6/6 ; 2+0+0",
    "stellar": "6/6 ; 2+0+0",
    "ton": "6/6 ; 2+0+0",
    "stacks": "6/6 ; 2+0+0",
    "aptos": "6/6 ; 2+0+0",
    "sui": "6/6 ; 2+0+0",
    "starknet": "6/6 ; 2+0+0",
    "tezos": "3/6 ; 0+2+0",
    "algorand": "0/6 ; 0+0+2",
    "icp": "6/6 ; 2+0+0",
    "sbf": "0/6 ; 0+0+2",
    "tron": "6/6 ; 2+0+0",
    "ink": "6/6 ; 2+0+0",
    "midnight": "0/6 ; 0+0+2",
    "btc": "0/6 ; 0+0+2",
    "interp": "6/6 ; 2+0+0"
  },
  "move": {
    "lus": "2 exemple(s), 2 module(s), 0 échec(s) de lecture",
    "evm": "4/4 ; 2+0+0",
    "solana": "2/4 ; 0+2+0",
    "casper": "4/4 ; 2+0+0",
    "xrpl": "4/4 ; 2+0+0",
    "cardano": "2/4 ; 2+0+0 ; 2 hors chaîne",
    "cosmos": "0/4 ; 0+0+2",
    "near": "4/4 ; 2+0+0",
    "stellar": "4/4 ; 2+0+0",
    "ton": "4/4 ; 2+0+0",
    "stacks": "0/4 ; 0+0+2",
    "aptos": "4/4 ; 2+0+0",
    "sui": "4/4 ; 2+0+0",
    "starknet": "0/4 ; 0+0+2",
    "tezos": "0/4 ; 0+0+2",
    "algorand": "0/4 ; 0+0+2",
    "icp": "0/4 ; 0+0+2",
    "sbf": "0/4 ; 0+0+2",
    "tron": "4/4 ; 2+0+0",
    "ink": "0/4 ; 0+0+2",
    "midnight": "0/4 ; 0+0+2",
    "btc": "0/4 ; 0+0+2",
    "interp": "4/4 ; 2+0+0"
  },
  "sui": {
    "lus": "2 exemple(s), 2 module(s), 0 échec(s) de lecture",
    "evm": "6/6 ; 2+0+0",
    "solana": "0/6 ; 0+0+2",
    "casper": "6/6 ; 2+0+0",
    "xrpl": "6/6 ; 2+0+0",
    "cardano": "4/6 ; 2+0+0 ; 2 hors chaîne",
    "cosmos": "0/6 ; 0+0+2",
    "near": "6/6 ; 2+0+0",
    "stellar": "6/6 ; 2+0+0",
    "ton": "6/6 ; 2+0+0",
    "stacks": "0/6 ; 0+0+2",
    "aptos": "6/6 ; 2+0+0",
    "sui": "6/6 ; 2+0+0",
    "starknet": "0/6 ; 0+0+2",
    "tezos": "0/6 ; 0+0+2",
    "algorand": "0/6 ; 0+0+2",
    "icp": "0/6 ; 0+0+2",
    "sbf": "0/6 ; 0+0+2",
    "tron": "6/6 ; 2+0+0",
    "ink": "0/6 ; 0+0+2",
    "midnight": "0/6 ; 0+0+2",
    "btc": "0/6 ; 0+0+2",
    "interp": "6/6 ; 2+0+0"
  },
  "cairo": {
    "lus": "4 exemple(s), 4 module(s), 0 échec(s) de lecture",
    "evm": "11/11 ; 4+0+0",
    "solana": "11/11 ; 4+0+0",
    "casper": "11/11 ; 4+0+0",
    "xrpl": "11/11 ; 4+0+0",
    "cardano": "7/11 ; 4+0+0 ; 4 hors chaîne",
    "cosmos": "11/11 ; 4+0+0",
    "near": "11/11 ; 4+0+0",
    "stellar": "11/11 ; 4+0+0",
    "ton": "11/11 ; 4+0+0",
    "stacks": "6/11 ; 2+1+1",
    "aptos": "8/11 ; 3+1+0",
    "sui": "8/11 ; 3+1+0",
    "starknet": "8/11 ; 3+1+0",
    "tezos": "8/11 ; 3+1+0",
    "algorand": "5/11 ; 2+0+2",
    "icp": "7/11 ; 3+0+1",
    "sbf": "5/11 ; 2+0+2",
    "tron": "11/11 ; 4+0+0",
    "ink": "7/11 ; 3+0+1",
    "midnight": "3/11 ; 1+1+2",
    "btc": "0/11 ; 0+0+4",
    "interp": "11/11 ; 4+0+0"
  },
  "michelson": {
    "lus": "2 exemple(s), 2 module(s), 0 échec(s) de lecture",
    "evm": "5/5 ; 2+0+0",
    "solana": "5/5 ; 2+0+0",
    "casper": "5/5 ; 2+0+0",
    "xrpl": "5/5 ; 2+0+0",
    "cardano": "3/5 ; 2+0+0 ; 2 hors chaîne",
    "cosmos": "5/5 ; 2+0+0",
    "near": "5/5 ; 2+0+0",
    "stellar": "5/5 ; 2+0+0",
    "ton": "5/5 ; 2+0+0",
    "stacks": "0/5 ; 0+0+2",
    "aptos": "2/5 ; 0+2+0",
    "sui": "2/5 ; 0+2+0",
    "starknet": "2/5 ; 0+2+0",
    "tezos": "2/5 ; 0+2+0",
    "algorand": "0/5 ; 0+0+2",
    "icp": "0/5 ; 0+0+2",
    "sbf": "0/5 ; 0+0+2",
    "tron": "5/5 ; 2+0+0",
    "ink": "0/5 ; 0+0+2",
    "midnight": "0/5 ; 0+0+2",
    "btc": "0/5 ; 0+0+2",
    "interp": "5/5 ; 2+0+0"
  },
  "vyper": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "18/19 ; 2+1+0",
    "solana": "18/19 ; 2+1+0",
    "casper": "18/19 ; 2+1+0",
    "xrpl": "17/19 ; 2+1+0",
    "cardano": "7/19 ; 2+1+0 ; 11 hors chaîne",
    "cosmos": "18/19 ; 2+1+0",
    "near": "18/19 ; 2+1+0",
    "stellar": "18/19 ; 2+1+0",
    "ton": "18/19 ; 2+1+0",
    "stacks": "3/19 ; 0+1+2",
    "aptos": "16/19 ; 2+1+0",
    "sui": "16/19 ; 2+1+0",
    "starknet": "16/19 ; 2+1+0",
    "tezos": "16/19 ; 2+1+0",
    "algorand": "3/19 ; 0+1+2",
    "icp": "3/19 ; 0+1+2",
    "sbf": "3/19 ; 0+1+2",
    "tron": "18/19 ; 2+1+0",
    "ink": "3/19 ; 0+1+2",
    "midnight": "0/19 ; 0+0+3",
    "btc": "0/19 ; 0+0+3",
    "interp": "18/19 ; 2+1+0"
  },
  "motoko": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "12/12 ; 3+0+0",
    "solana": "11/12 ; 2+1+0",
    "casper": "12/12 ; 3+0+0",
    "xrpl": "9/12 ; 2+1+0",
    "cardano": "6/12 ; 3+0+0 ; 6 hors chaîne",
    "cosmos": "12/12 ; 3+0+0",
    "near": "12/12 ; 3+0+0",
    "stellar": "12/12 ; 3+0+0",
    "ton": "12/12 ; 3+0+0",
    "stacks": "1/12 ; 0+1+2",
    "aptos": "9/12 ; 2+1+0",
    "sui": "9/12 ; 2+1+0",
    "starknet": "9/12 ; 2+1+0",
    "tezos": "10/12 ; 2+1+0",
    "algorand": "1/12 ; 0+1+2",
    "icp": "1/12 ; 0+1+2",
    "sbf": "1/12 ; 0+1+2",
    "tron": "12/12 ; 3+0+0",
    "ink": "1/12 ; 0+1+2",
    "midnight": "0/12 ; 0+0+3",
    "btc": "0/12 ; 0+0+3",
    "interp": "12/12 ; 3+0+0"
  },
  "tolk": {
    "lus": "2 exemple(s), 2 module(s), 0 échec(s) de lecture",
    "evm": "5/5 ; 2+0+0",
    "solana": "5/5 ; 2+0+0",
    "casper": "5/5 ; 2+0+0",
    "xrpl": "0/5 ; 0+0+2",
    "cardano": "3/5 ; 2+0+0 ; 2 hors chaîne",
    "cosmos": "5/5 ; 2+0+0",
    "near": "5/5 ; 2+0+0",
    "stellar": "5/5 ; 2+0+0",
    "ton": "5/5 ; 2+0+0",
    "stacks": "0/5 ; 0+0+2",
    "aptos": "0/5 ; 0+0+2",
    "sui": "0/5 ; 0+0+2",
    "starknet": "0/5 ; 0+0+2",
    "tezos": "0/5 ; 0+0+2",
    "algorand": "0/5 ; 0+0+2",
    "icp": "0/5 ; 0+0+2",
    "sbf": "0/5 ; 0+0+2",
    "tron": "5/5 ; 2+0+0",
    "ink": "0/5 ; 0+0+2",
    "midnight": "0/5 ; 0+0+2",
    "btc": "0/5 ; 0+0+2",
    "interp": "5/5 ; 2+0+0"
  },
  "tact": {
    "lus": "2 exemple(s), 2 module(s), 0 échec(s) de lecture",
    "evm": "5/5 ; 2+0+0",
    "solana": "5/5 ; 2+0+0",
    "casper": "5/5 ; 2+0+0",
    "xrpl": "0/5 ; 0+0+2",
    "cardano": "3/5 ; 2+0+0 ; 2 hors chaîne",
    "cosmos": "5/5 ; 2+0+0",
    "near": "5/5 ; 2+0+0",
    "stellar": "5/5 ; 2+0+0",
    "ton": "5/5 ; 2+0+0",
    "stacks": "0/5 ; 0+0+2",
    "aptos": "0/5 ; 0+0+2",
    "sui": "0/5 ; 0+0+2",
    "starknet": "0/5 ; 0+0+2",
    "tezos": "0/5 ; 0+0+2",
    "algorand": "0/5 ; 0+0+2",
    "icp": "0/5 ; 0+0+2",
    "sbf": "0/5 ; 0+0+2",
    "tron": "5/5 ; 2+0+0",
    "ink": "0/5 ; 0+0+2",
    "midnight": "0/5 ; 0+0+2",
    "btc": "0/5 ; 0+0+2",
    "interp": "5/5 ; 2+0+0"
  },
  "nearjs": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "10/10 ; 3+0+0",
    "solana": "10/10 ; 3+0+0",
    "casper": "10/10 ; 3+0+0",
    "xrpl": "2/10 ; 0+1+2",
    "cardano": "6/10 ; 3+0+0 ; 4 hors chaîne",
    "cosmos": "10/10 ; 3+0+0",
    "near": "10/10 ; 3+0+0",
    "stellar": "10/10 ; 3+0+0",
    "ton": "10/10 ; 3+0+0",
    "stacks": "2/10 ; 0+1+2",
    "aptos": "2/10 ; 0+1+2",
    "sui": "1/10 ; 0+1+2",
    "starknet": "2/10 ; 0+1+2",
    "tezos": "9/10 ; 2+1+0",
    "algorand": "1/10 ; 0+1+2",
    "icp": "2/10 ; 0+1+2",
    "sbf": "1/10 ; 0+1+2",
    "tron": "10/10 ; 3+0+0",
    "ink": "2/10 ; 0+1+2",
    "midnight": "0/10 ; 0+0+3",
    "btc": "0/10 ; 0+0+3",
    "interp": "10/10 ; 3+0+0"
  },
  "icp-rs": {
    "lus": "4 exemple(s), 4 module(s), 0 échec(s) de lecture",
    "evm": "15/17 ; 3+1+0",
    "solana": "15/17 ; 3+1+0",
    "casper": "15/17 ; 3+1+0",
    "xrpl": "13/17 ; 3+1+0",
    "cardano": "9/17 ; 3+1+0 ; 7 hors chaîne",
    "cosmos": "15/17 ; 3+1+0",
    "near": "15/17 ; 3+1+0",
    "stellar": "15/17 ; 3+1+0",
    "ton": "15/17 ; 3+1+0",
    "stacks": "10/17 ; 2+2+0",
    "aptos": "13/17 ; 3+1+0",
    "sui": "13/17 ; 3+1+0",
    "starknet": "11/17 ; 3+1+0",
    "tezos": "10/17 ; 3+1+0",
    "algorand": "8/17 ; 2+1+1",
    "icp": "11/17 ; 3+1+0",
    "sbf": "8/17 ; 2+1+1",
    "tron": "15/17 ; 3+1+0",
    "ink": "11/17 ; 3+1+0",
    "midnight": "3/17 ; 1+1+2",
    "btc": "0/17 ; 0+0+4",
    "interp": "15/17 ; 3+1+0"
  },
  "casper-rs": {
    "lus": "2 exemple(s), 2 module(s), 0 échec(s) de lecture",
    "evm": "5/5 ; 2+0+0",
    "solana": "5/5 ; 2+0+0",
    "casper": "5/5 ; 2+0+0",
    "xrpl": "5/5 ; 2+0+0",
    "cardano": "3/5 ; 2+0+0 ; 2 hors chaîne",
    "cosmos": "5/5 ; 2+0+0",
    "near": "5/5 ; 2+0+0",
    "stellar": "5/5 ; 2+0+0",
    "ton": "5/5 ; 2+0+0",
    "stacks": "4/5 ; 1+1+0",
    "aptos": "5/5 ; 2+0+0",
    "sui": "5/5 ; 2+0+0",
    "starknet": "5/5 ; 2+0+0",
    "tezos": "5/5 ; 2+0+0",
    "algorand": "5/5 ; 2+0+0",
    "icp": "5/5 ; 2+0+0",
    "sbf": "5/5 ; 2+0+0",
    "tron": "5/5 ; 2+0+0",
    "ink": "5/5 ; 2+0+0",
    "midnight": "3/5 ; 1+1+0",
    "btc": "0/5 ; 0+0+2",
    "interp": "5/5 ; 2+0+0"
  },
  "plutus": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "8/8 ; 3+0+0",
    "solana": "8/8 ; 3+0+0",
    "casper": "8/8 ; 3+0+0",
    "xrpl": "0/8 ; 0+0+3",
    "cardano": "8/8 ; 3+0+0",
    "cosmos": "8/8 ; 3+0+0",
    "near": "8/8 ; 3+0+0",
    "stellar": "8/8 ; 3+0+0",
    "ton": "8/8 ; 3+0+0",
    "stacks": "0/8 ; 0+0+3",
    "aptos": "0/8 ; 0+0+3",
    "sui": "0/8 ; 0+0+3",
    "starknet": "0/8 ; 0+0+3",
    "tezos": "8/8 ; 3+0+0",
    "algorand": "0/8 ; 0+0+3",
    "icp": "0/8 ; 0+0+3",
    "sbf": "0/8 ; 0+0+3",
    "tron": "8/8 ; 3+0+0",
    "ink": "0/8 ; 0+0+3",
    "midnight": "0/8 ; 0+0+3",
    "btc": "0/8 ; 0+0+3",
    "interp": "8/8 ; 3+0+0"
  },
  "ink": {
    "lus": "3 exemple(s), 3 module(s), 0 échec(s) de lecture",
    "evm": "12/12 ; 3+0+0",
    "solana": "12/12 ; 3+0+0",
    "casper": "12/12 ; 3+0+0",
    "xrpl": "11/12 ; 2+1+0",
    "cardano": "7/12 ; 3+0+0 ; 5 hors chaîne",
    "cosmos": "12/12 ; 3+0+0",
    "near": "12/12 ; 3+0+0",
    "stellar": "12/12 ; 3+0+0",
    "ton": "12/12 ; 3+0+0",
    "stacks": "6/12 ; 1+2+0",
    "aptos": "11/12 ; 2+1+0",
    "sui": "11/12 ; 2+1+0",
    "starknet": "11/12 ; 2+1+0",
    "tezos": "11/12 ; 2+1+0",
    "algorand": "6/12 ; 2+1+0",
    "icp": "7/12 ; 2+1+0",
    "sbf": "6/12 ; 2+1+0",
    "tron": "12/12 ; 3+0+0",
    "ink": "7/12 ; 2+1+0",
    "midnight": "3/12 ; 1+1+1",
    "btc": "0/12 ; 0+0+3",
    "interp": "12/12 ; 3+0+0"
  }
};
// Solidity produit que solc refuse (origine/module).
const SOLIDITY_BROKEN: string[] = [];
// Générateurs qui lèvent une exception au lieu de bloquer proprement (origine/module → cible).
const GENERATOR_CRASHES: string[] = [];
describe("matrice de traduction", { timeout: 900_000 }, () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "pivot-translation-test-"));
  let mx: Matrix;
  before(async () => {
    mx = await runMatrix({ work, targets: ["evm"] });
  });
  after(() => fs.rmSync(work, { recursive: true, force: true }));

  it("chaque lecteur a des exemples, tous lus et valides", () => {
    const found = discoverExamples();
    for (const l of SOURCE_LANGUAGES) assert.ok(found.some((e) => e.language === l.key), `aucun exemple pour ${l.label} (dépôt ${l.reader} absent ?)`);
    assert.deepEqual(mx.failures, []);
    // chaque exemple a donné au moins un module, et chaque module a toutes ses colonnes (les cibles et les interpréteurs)
    for (const e of found) assert.ok(mx.rows.some((r) => r.language === e.language && r.example === e.name), `${e.language}/${e.name} n'a donné aucun module`);
    for (const r of mx.rows) assert.deepEqual(Object.keys(r.columns).sort(), [...COLUMNS].sort());
  });

  it("les comptes sont ceux de l'instantané (régression ou progrès : à reconnaître ici)", () => {
    assert.deepEqual(summarize(mx), SNAPSHOT);
  });

  it("le Solidity produit compile avec solc, sauf les cas connus", () => {
    const broken = mx.rows.filter((r) => r.columns.evm.compile.status === "erreur").map((r) => `${r.language}/${r.module}`);
    assert.deepEqual(broken, SOLIDITY_BROKEN);
    assert.equal(mx.rows.filter((r) => r.columns.evm.compile.status === "ok").length, mx.rows.length - SOLIDITY_BROKEN.length);
  });

  it("aucun générateur ne lève d'exception, sauf les cas connus", () => {
    const crashes = mx.rows.flatMap((r) => COLUMNS.filter((c) => r.columns[c].error).map((c) => `${r.language}/${r.module} → ${c}`));
    assert.deepEqual(crashes, GENERATOR_CRASHES);
  });

  it("chaque point d'entrée bloqué a une raison, et un point d'entrée opaque est bloqué partout", () => {
    for (const r of mx.rows)
      for (const c of COLUMNS)
        for (const [ep, e] of Object.entries(r.columns[c].eps)) {
          if (e.verdict !== "traduit") assert.ok(e.reasons.length > 0 && e.reasons.every((x) => x.length > 0), `${r.module}.${ep} → ${c} : bloqué sans raison`);
          if (r.opaque[ep]) assert.notEqual(e.verdict, "traduit", `${r.module}.${ep} est opaque mais ${c} le dit traduit`);
        }
  });

  it("le classement des refus compte des points d'entrée, du plus bloquant au moins bloquant", () => {
    for (const side of ["lecteur", "generateur"] as const)
      for (const list of Object.values(rankReasons(mx, side))) {
        assert.deepEqual(list.map((x) => x.count), list.map((x) => x.count).sort((a, b) => b - a));
        for (const x of list) assert.ok(x.count > 0 && x.where.length > 0);
      }
    assert.equal(normalizeReason("champ `amount` lu sur « x » 123456"), "champ `…` lu sur « … » N");
  });

  it("ce qui n'a pas été compilé est dit « non compilé ici », jamais « compile »", () => {
    for (const r of mx.rows) for (const t of TARGETS) if (t.key !== "evm" && !r.columns[t.key].error) assert.equal(r.columns[t.key].compile.status, "non");
    const text = renderMarkdown(mx);
    assert.match(text, /non compilé ici/);
    // les comptes de lecteurs et de cibles viennent des registres, pas d'un chiffre recopié
    assert.equal(SOURCE_LANGUAGES.length, 24);
    assert.equal(TARGETS.length, 21);
    assert.match(text, /il y en a 24 .*Rust ink! \(Polkadot\)\)\. Le lecteur Compact \(Midnight\) vit dans le dossier voisin/);
    assert.match(text, /il y en a 21 .*dont ink! \(Polkadot\), Compact \(Midnight\) et l.enveloppe Bitcoin Script P2PKH/);
    assert.match(text, /24 origines × 21 cibles = 504 cases/);
    assert.match(text, /lecteurs \(dépôts 05 à 28\)/);
    const row = text.split("\n").find((l) => l.startsWith("| Casper (Odra) | cargo check"));
    assert.ok(row, "ligne Casper du tableau des compilations");
    // rien compilé, rien repris : toutes les cases de la ligne valent 0, sauf « non compilés ici »
    assert.match(row, /\| 0 \| 0 \| 0 \| 0 \| \d+ \|$/);
  });

  it("un outil de compilation absent donne « non compilé ici », pas « NE COMPILE PAS », et rien n'est gardé en cache", async () => {
    const one = discoverExamples().filter((e) => e.language === "solidity").slice(0, 1);
    const cache = path.join(work, "cache-absent.json");
    const saved = process.env.PIVOT_CLARINET_BIN;
    process.env.PIVOT_CLARINET_BIN = path.join(work, "pas-de-clarinet-ici");
    try {
      const small = await runMatrix({ work: path.join(work, "absent"), targets: ["stacks"], examples: one, cache });
      assert.ok(small.rows.length > 0);
      for (const r of small.rows) {
        if (r.columns.stacks.error) continue;
        assert.equal(r.columns.stacks.compile.status, "non");
        assert.match(r.columns.stacks.compile.detail ?? "", /clarinet introuvable/);
      }
      assert.doesNotMatch(renderMarkdown(small), /NE COMPILE PAS/);
      assert.ok(!fs.existsSync(cache) || Object.keys(JSON.parse(fs.readFileSync(cache, "utf8"))).length === 0);
    } finally {
      if (saved === undefined) delete process.env.PIVOT_CLARINET_BIN;
      else process.env.PIVOT_CLARINET_BIN = saved;
    }
  });

  it("un lecteur enregistré sans exemple est un échec de lecture, pas une ligne de zéros", () => {
    // (vérifié par « tous lus et valides » ci-dessus : `failures` porte alors « aucun exemple trouvé »)
    for (const l of SOURCE_LANGUAGES) assert.ok((mx.examples[l.key] ?? []).length > 0 || mx.failures.some((f) => f.language === l.key && /aucun exemple trouvé/.test(f.error)), `${l.label} : ni exemple ni échec`);
  });

  it("TRANSLATION.md dit la même chose que la mesure (sinon : node src/translation-matrix.ts --write)", (t) => {
    const file = new URL("../TRANSLATION.md", import.meta.url).pathname;
    if (!fs.existsSync(file)) return t.skip("TRANSLATION.md absent");
    const written = fs.readFileSync(file, "utf8");
    const fresh = renderMarkdown(mx).split("\n");
    // toute la section 1 : un tableau par groupe de cinq colonnes, puis celui des causes
    const section = fresh.slice(fresh.findIndex((l) => l.startsWith("## 1.")), fresh.findIndex((l) => l.startsWith("## 2."))).filter((l) => l.startsWith("| "));
    assert.equal(section.filter((l) => l.startsWith("| Origine |")).length, Math.ceil(COLUMNS.length / 5));
    for (const line of section) assert.ok(written.includes(line), `ligne absente de TRANSLATION.md : ${line}`);
  });

  it("lecture des TODO d'un source produit", () => {
    const sol = ["    function a() external {", "        x = 1;", "    }", "    function bCd(uint x) external {", '        revert NotPorted("b_cd"); // des éléments n\'ont pas été traduits (TODO ci-dessous)', "        // TODO(port): littéral trop grand", "        // TODO(port) [pivot] (boucle : pas encore traduite pour cette cible) :", "        //   while", "    }"].join("\n");
    assert.deepEqual(blockedFunctions(sol, /^\s*function (\w+)\(/, /revert NotPorted\("([^"]*)"\); \/\/ des éléments/), [{ fn: "bCd", label: "b_cd", reasons: ["littéral trop grand", "boucle : pas encore traduite pour cette cible"] }]);
  });
});
