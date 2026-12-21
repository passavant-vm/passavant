// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Le pont entre les jeux et la bibliothèque officielle d'Emurgo (transactions Cardano) : assemblé par esbuild en
// navigateur/cardano-csl.mjs (npm run assembler, dans ce dossier) ; le module WebAssembly est copié à côté
// (cardano-csl.wasm). Les jeux ne chargent ce module qu'au clic sur « Payer en ADA ».
// Le portefeuille (Lace, Eternl, Yoroi… : norme CIP-30) ne construit pas la transaction : on la construit ici avec ses pièces
// (getUtxos), il la signe (signTx), on ajoute la signature et il l'envoie (submitTx).
import * as C from "@emurgo/cardano-serialization-lib-browser/cardano_serialization_lib_bg.js";

let pret = null;
/** charge le module WebAssembly (une fois). source : URL du .wasm, ou ses octets (essais sous Node) */
export function charger(source = new URL("./cardano-csl.wasm", import.meta.url)) {
  if (!pret) pret = (async () => {
    const imports = { "./cardano_serialization_lib_bg.js": C };
    const octets = source instanceof Uint8Array ? source : await (await fetch(source)).arrayBuffer();
    const { instance } = await WebAssembly.instantiate(octets, imports);
    C.__wbg_set_wasm(instance.exports);
    instance.exports.__wbindgen_start?.();
  })();
  return pret;
}

const hexEnOctets = (h) => Uint8Array.from(String(h).match(/../g) ?? [], (x) => parseInt(x, 16));
const octetsEnHex = (o) => Array.from(o, (x) => x.toString(16).padStart(2, "0")).join("");
/** 0.0577 → UnitInterval 577/10000 (prix des scripts : inutiles ici, mais demandés par la configuration) */
function fraction(x) {
  let d = 1n, s = String(x);
  if (/e/i.test(s)) s = Number(x).toFixed(12).replace(/0+$/, "");
  const [e, f = ""] = s.split(".");
  d = 10n ** BigInt(f.length);
  return C.UnitInterval.new(C.BigNum.from_str(String(BigInt(e + f))), C.BigNum.from_str(String(d)));
}

/** une adresse (hexadécimal CBOR, comme les rend CIP-30) → bech32 (addr_test1…) */
export const adresseBech32 = (hex) => C.Address.from_bytes(hexEnOctets(hex)).to_bech32();
/** le réseau d'une adresse bech32 : 0 = test, 1 = principal */
export const reseauAdresse = (bech32) => C.Address.from_bech32(bech32).network_id();

/**
 * Construit la transaction d'achat, non signée :
 *   une sortie de `lovelace` vers `vendeur`, la note CIP-20 (étiquette 674 : { msg: [memo] }), la monnaie rendue à `change`,
 *   validité jusqu'à `ttl` (créneau). params : paramètres du protocole (Koios epoch_params).
 * utxos : les pièces du portefeuille (hexadécimal CBOR de TransactionUnspentOutput). → { hex, frais (lovelace, texte) }
 */
/** une note → lignes de 64 octets UTF-8 au plus (sans couper un caractère) ; un tableau est gardé tel quel */
export function decouperNote(memo) {
  if (Array.isArray(memo)) return memo.map(String);
  const lignes = []; let ligne = "";
  for (const car of String(memo)) { if (new TextEncoder().encode(ligne + car).length > 64) { lignes.push(ligne); ligne = ""; } ligne += car; }
  if (ligne || !lignes.length) lignes.push(ligne);
  return lignes;
}
export function construireAchat({ utxos, change, vendeur, lovelace, memo, params: p, ttl }) {
  const config = C.TransactionBuilderConfigBuilder.new()
    .fee_algo(C.LinearFee.new(C.BigNum.from_str(String(p.min_fee_a)), C.BigNum.from_str(String(p.min_fee_b))))
    .pool_deposit(C.BigNum.from_str(String(p.pool_deposit)))
    .key_deposit(C.BigNum.from_str(String(p.key_deposit)))
    .max_value_size(Number(p.max_val_size))
    .max_tx_size(Number(p.max_tx_size))
    .coins_per_utxo_byte(C.BigNum.from_str(String(p.coins_per_utxo_size)))
    .ex_unit_prices(C.ExUnitPrices.new(fraction(p.price_mem), fraction(p.price_step)))
    .ref_script_coins_per_byte(fraction(p.min_fee_ref_script_cost_per_byte ?? 0))
    .prefer_pure_change(true)
    .build();
  const tb = C.TransactionBuilder.new(config);
  tb.add_output(C.TransactionOutput.new(C.Address.from_bech32(vendeur), C.Value.new(C.BigNum.from_str(String(lovelace)))));
  const meta = C.GeneralTransactionMetadata.new();
  // CIP-20 : chaque ligne de « msg » tient en 64 octets au plus ; une note plus longue est coupée (relire : msg.join(""))
  meta.insert(C.BigNum.from_str("674"), C.encode_json_str_to_metadatum(JSON.stringify({ msg: decouperNote(memo) }), C.MetadataJsonSchema.NoConversions));
  const aux = C.AuxiliaryData.new();
  aux.set_metadata(meta);
  tb.set_auxiliary_data(aux);
  tb.set_ttl_bignum(C.BigNum.from_str(String(ttl)));
  const pieces = C.TransactionUnspentOutputs.new();
  for (const u of utxos) pieces.add(C.TransactionUnspentOutput.from_bytes(hexEnOctets(u)));
  tb.add_inputs_from(pieces, C.CoinSelectionStrategyCIP2.LargestFirstMultiAsset);
  tb.add_change_if_needed(C.Address.from_bytes(hexEnOctets(change)));
  const tx = tb.build_tx();
  return { hex: tx.to_hex(), frais: tx.body().fee().to_str() };
}

/**
 * Ajoute au transaction non signée les signatures rendues par le portefeuille (signTx : un TransactionWitnessSet en hexadécimal),
 * sans réencoder le corps (FixedTransaction : son empreinte, donc les signatures, restent valables). → { hex, hash }
 */
export function signer(txHex, temoinsHex) {
  const tx = C.FixedTransaction.from_hex(txHex);
  const recus = C.TransactionWitnessSet.from_hex(temoinsHex).vkeys();
  for (let i = 0; i < (recus?.len() ?? 0); i++) tx.add_vkey_witness(recus.get(i));
  return { hex: tx.to_hex(), hash: tx.transaction_hash().to_hex() };
}

/** pour les essais : lit une transaction (sorties, note, ttl, frais) */
export function lireTransaction(txHex) {
  const tx = C.FixedTransaction.from_hex(txHex), b = tx.body(), sorties = [];
  for (let i = 0; i < b.outputs().len(); i++) { const o = b.outputs().get(i); sorties.push({ adresse: o.address().to_bech32(), lovelace: o.amount().coin().to_str() }); }
  const m = tx.auxiliary_data()?.metadata()?.get(C.BigNum.from_str("674"));
  return { sorties, frais: b.fee().to_str(), ttl: b.ttl_bignum()?.to_str() ?? null, note: m ? JSON.parse(C.decode_metadatum_to_json_str(m, C.MetadataJsonSchema.NoConversions)) : null, hash: tx.transaction_hash().to_hex() };
}

/** pour les essais : une clé et son adresse (réseau de test), une pièce fictive, une signature */
export const essai = {
  cle: (octets = crypto.getRandomValues(new Uint8Array(32))) => C.PrivateKey.from_normal_bytes(octets),
  adresse: (cle) => C.EnterpriseAddress.new(0, C.Credential.from_keyhash(cle.to_public().hash())).to_address(),
  piece: (adresse, lovelace, txHash = "00".repeat(32), index = 0) => C.TransactionUnspentOutput.new(
    C.TransactionInput.new(C.TransactionHash.from_hex(txHash), index),
    C.TransactionOutput.new(adresse, C.Value.new(C.BigNum.from_str(String(lovelace))))).to_hex(),
  temoins: (txHex, cle) => {
    const w = C.TransactionWitnessSet.new(), v = C.Vkeywitnesses.new();
    v.add(C.make_vkey_witness(C.FixedTransaction.from_hex(txHex).transaction_hash(), cle));
    w.set_vkeys(v);
    return w.to_hex();
  },
  verifier: (txHex) => { const tx = C.FixedTransaction.from_hex(txHex), h = tx.transaction_hash(), v = tx.witness_set().vkeys(); const r = []; for (let i = 0; i < (v?.len() ?? 0); i++) r.push(v.get(i).vkey().public_key().verify(h.to_bytes(), v.get(i).signature())); return r; },
  octetsEnHex,
};
