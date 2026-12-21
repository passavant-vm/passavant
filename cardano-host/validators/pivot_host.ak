//// PivotHost pour Cardano : un validateur générique qui exécute un programme pivot.
////
//// Modèle : chaque programme pivot déposé a DEUX sorties (UTXO) à l'adresse de ce script.
//// - la sortie d'état, repérée par un jeton d'état unique : sa donnée (datum) contient
////   l'empreinte du programme et son état ; sa valeur contient ce que le programme détient ;
//// - la sortie de code, sans jeton : sa donnée est les octets du programme. Créée à part,
////   elle ne peut jamais être dépensée (le validateur exige le jeton) : un appel la cite en
////   référence, sans la recopier. Une transaction ne porte donc que l'état, pas le programme.
//// Les programmes sont cloisonnés par construction : chacun a sa propre sortie d'état.
////
//// Un appel dépense cette sortie et la recrée. Le validateur exécute le programme
//// (pivot_host/vm) et exige que la transaction corresponde exactement au résultat :
//// nouvel état, valeur conservée, paiements faits.
////
//// Propre à Cardano : une adresse est un hash de clé de paiement (28 octets) ; un jeton est
//// un identifiant de politique (nom d'actif vide) ; l'heure est la borne basse de
//// l'intervalle de validité ; les événements n'existent pas (ils ne sont pas vérifiés).
//// Commission par appel : le validateur est paramétré par l'exploitant et le montant ; chaque
//// appel accepté doit lui verser ce montant en plus des paiements du programme.
//// NON AUDITÉ. Ne pas y déposer de valeur réelle.

use aiken/builtin
use aiken/collection/list
use aiken/interval.{Finite}
use cardano/address.{Credential, Script, VerificationKey}
use aiken/interval
use cardano/address
use cardano/assets.{PolicyId, Value}
use cardano/transaction.{InlineDatum, Output, OutputReference, Transaction}
use pivot_host/vm.{Done, Env}

pub const state_token = "pivot"

/// Largeur maximale de l'intervalle de validité (ms) : borne l'erreur sur l'heure.
pub const max_validity_ms = 600000

pub type HostDatum {
  /// empreinte (blake2b-256) des octets du programme, rangés dans la sortie de code
  program_hash: ByteArray,
  /// lovelaces immobilisés par la sortie (dépôt minimal) : hors du solde du programme
  reserve: Int,
  store: Pairs<Int, Int>,
}

pub type Call {
  caller: ByteArray,
  attached: Int,
  entry: Int,
  args: List<Int>,
}

fn cred_hash(c: Credential) -> ByteArray {
  when c is {
    VerificationKey(h) -> h
    Script(h) -> h
  }
}

/// Actifs d'une valeur par unité (ADA : #"" ; jeton : politique, nom vide seulement).
fn units(v: Value, skip_policy: ByteArray, minus_lovelace: Int) -> Pairs<ByteArray, Int> {
  list.filter_map(
    assets.flatten(v),
    fn(a) {
      if a.1st == #"" {
        Some(Pair(#"", a.3rd - minus_lovelace))
      } else if a.1st == skip_policy || a.2nd != #"" {
        None
      } else {
        Some(Pair(a.1st, a.3rd))
      }
    },
  )
}

fn sent_to(outputs: List<Output>, to: ByteArray, unit: ByteArray) -> Int {
  list.foldl(
    outputs,
    0,
    fn(o, acc) {
      if cred_hash(o.address.payment_credential) == to {
        acc + assets.quantity_of(o.value, unit, #"")
      } else {
        acc
      }
    },
  )
}

fn owed_to(pays: List<(Int, ByteArray, Int)>, to: Int, unit: ByteArray) -> Int {
  list.foldl(
    pays,
    0,
    fn(p, acc) {
      if p.1st == to && p.2nd == unit {
        acc + p.3rd
      } else {
        acc
      }
    },
  )
}

/// Chaque destinataire reçoit au moins le total qui lui est dû, par actif.
fn pays_ok(outputs: List<Output>, pays: List<(Int, ByteArray, Int)>) -> Bool {
  list.all(
    pays,
    fn(p) {
      sent_to(outputs, builtin.integer_to_bytearray(True, 28, p.1st), p.2nd) >= owed_to(
        pays,
        p.1st,
        p.2nd,
      )
    },
  )
}

/// La nouvelle sortie contient exactement : l'ancienne valeur + la variation calculée.
fn value_ok(before: Value, after: Value, delta: Pairs<ByteArray, Int>) -> Bool {
  let moved =
    list.foldl(delta, before, fn(d, acc) { assets.add(acc, d.1st, #"", d.2nd) })
  assets.without_lovelace(moved) == assets.without_lovelace(after) && assets.lovelace_of(
    after,
  ) == assets.lovelace_of(moved)
}

/// `operator` (hash de clé de paiement) perçoit `fee` lovelaces à chaque appel accepté.
validator pivot_host(seed: OutputReference, operator: ByteArray, fee: Int) {
  /// Dépôt d'un programme : émet un jeton d'état (la sortie `seed` est consommée, donc une
  /// seule fois) et le place à l'adresse du script avec l'empreinte du programme et un état vide.
  mint(_redeemer: Data, policy_id: PolicyId, self: Transaction) {
    expect list.any(self.inputs, fn(i) { i.output_reference == seed })
    expect [(_, name, 1)] =
      list.filter(assets.flatten(self.mint), fn(a) { a.1st == policy_id })
    expect name == state_token
    // la sortie d'état. La sortie de code est créée à part (une transaction ne pourrait pas
    // porter à la fois ce validateur et un gros programme) : l'état n'en retient que l'empreinte,
    // et un appel n'accepte que des octets qui ont cette empreinte.
    expect [out] =
      list.filter(
        self.outputs,
        fn(o) { o.address.payment_credential == Script(policy_id) },
      )
    expect assets.quantity_of(out.value, policy_id, state_token) == 1
    expect InlineDatum(raw) = out.datum
    expect d: HostDatum = raw
    and {
      builtin.length_of_bytearray(d.program_hash) == 32,
      d.store == [],
      // tout l'ADA de départ est le dépôt : le programme commence avec un solde nul
      d.reserve == assets.lovelace_of(out.value),
    }
  }

  /// Un appel : dépense la sortie du programme et la recrée avec le nouvel état.
  spend(datum: Option<HostDatum>, call: Call, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Some(own_input) =
      list.find(self.inputs, fn(i) { i.output_reference == own_ref })
    let own_address = own_input.output.address
    expect Script(own_hash) = own_address.payment_credential
    expect assets.quantity_of(own_input.output.value, own_hash, state_token) == 1
    // une seule entrée de ce script par transaction, une seule sortie de continuation
    expect [_] =
      list.filter(
        self.inputs,
        fn(i) { i.output.address.payment_credential == Script(own_hash) },
      )
    expect [out] = list.filter(self.outputs, fn(o) { o.address == own_address })
    expect list.has(self.extra_signatories, call.caller)
    expect call.attached >= 0
    expect Finite(lo) = self.validity_range.lower_bound.bound_type
    expect Finite(hi) = self.validity_range.upper_bound.bound_type
    expect hi - lo <= max_validity_ms
    // ce que l'appelant apporte : la somme de ses propres entrées
    let wallet =
      list.flat_map(
        self.inputs,
        fn(i) {
          if i.output.address.payment_credential == VerificationKey(call.caller) {
            units(i.output.value, own_hash, 0)
          } else {
            []
          }
        },
      )
    let env =
      Env {
        caller: builtin.bytearray_to_integer(True, call.caller),
        this: builtin.bytearray_to_integer(True, own_hash),
        attached: call.attached,
        now: lo / 1000,
        held: units(own_input.output.value, own_hash, d.reserve),
        wallet,
        // plusieurs signataires par appel : tous ceux de la transaction
        signers: list.map(self.extra_signatories, fn(k) { builtin.bytearray_to_integer(True, k) }),
        lists: [],
      }
    // le programme : cité en référence, reconnu à son empreinte
    expect [code, ..] =
      list.filter_map(
        self.reference_inputs,
        fn(i) {
          when i.output.datum is {
            InlineDatum(raw_code) ->
              if raw_code is code: ByteArray {
                if builtin.blake2b_256(code) == d.program_hash {
                  Some(code)
                } else {
                  None
                }
              } else {
                None
              }
            _ -> None
          }
        },
      )
    expect Done { store, fx, .. } = vm.exec(code, d.store, env, call.entry, call.args, [], [])
    expect InlineDatum(raw) = out.datum
    expect new: HostDatum = raw
    and {
      new == HostDatum { program_hash: d.program_hash, reserve: d.reserve, store },
      value_ok(own_input.output.value, out.value, fx.delta),
      // la commission s'ajoute à ce que le programme doit éventuellement à l'exploitant
      pays_ok(
        self.outputs,
        if fee > 0 {
          [(builtin.bytearray_to_integer(True, operator), #"", fee), ..fx.pays]
        } else {
          fx.pays
        },
      ),
    }
  }

  else(_) {
    fail
  }
}

// ───────────────────────────── tests : le VRAI validateur, avec des transactions construites à la main
// Programme : le séquestre natif de test/fixture-escrow.ts, compilé par src/bytecode.ts
// (entrées : 0 escrow_create(payee, seq, finish_after), 1 escrow_finish(clé), 2 bloquée).

const t_program =
  #"5056310300160304010000700103000000de00000200015c24c10d65ac9aa9e0f7f63d96fe83c89107fae52b4ef778334c906c1ec5c1ed12100150031103100320002623369fa61210032000220124100010032000220122012415100320002201220224100210032000220122032445100020002342007d43c5723b51141000200025220122032331050042009343085de625100020002522012202231101100020002522012201231102100020002704131002100160100210014474d6076b8c59cd26802398c83dd9ebb738c5cbca1c49d7db99eea45bc2b2a46e0245"

const t_hash: ByteArray = builtin.blake2b_256(t_program)

/// La sortie de code : les octets du programme, à l'adresse du script, sans jeton.
fn t_code() -> Output {
  Output {
    address: address.from_script(t_script),
    value: assets.from_lovelace(3000000),
    datum: InlineDatum(t_program),
    reference_script: None,
  }
}

const t_script: ByteArray = #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const t_alice: ByteArray = #"a11ce000000000000000000000000000000000000000000000000000"

const t_bob: ByteArray = #"b0b00000000000000000000000000000000000000000000000000000"

const t_operator: ByteArray = #"0e0e0000000000000000000000000000000000000000000000000000"

/// clé du séquestre (alice, 7) : keccak("escrow", alice, 7), calculée par deriveKey
const t_key =
  20783481222297979773467557390746956164870919361202956734001328215389970099757

const t_seed: OutputReference = OutputReference { transaction_id: #"5eed", output_index: 0 }

const t_ref: OutputReference = OutputReference { transaction_id: #"0001", output_index: 0 }

const t_reserve = 2000000

fn t_value(lovelace: Int) -> Value {
  assets.from_lovelace(lovelace) |> assets.add(t_script, state_token, 1)
}

fn t_out(value: Value, store: Pairs<Int, Int>) -> Output {
  Output {
    address: address.from_script(t_script),
    value,
    datum: InlineDatum(HostDatum { program_hash: t_hash, reserve: t_reserve, store }),
    reference_script: None,
  }
}

fn t_pay(to: ByteArray, lovelace: Int) -> Output {
  Output {
    address: address.from_verification_key(to),
    value: assets.from_lovelace(lovelace),
    datum: transaction.NoDatum,
    reference_script: None,
  }
}

/// Transaction qui dépense la sortie du programme à l'heure `at` (secondes) ; `funds` : ce que `payer` apporte.
fn t_tx(
  before: Pairs<Int, Int>,
  held: Int,
  payer: ByteArray,
  funds: Int,
  outputs: List<Output>,
  signers: List<ByteArray>,
  at: Int,
) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [
      transaction.Input { output_reference: t_ref, output: t_out(t_value(held), before) },
      transaction.Input {
        output_reference: OutputReference { transaction_id: #"0002", output_index: 0 },
        output: t_pay(payer, funds),
      },
    ],
    reference_inputs: [
      transaction.Input {
        output_reference: OutputReference { transaction_id: #"c0de", output_index: 1 },
        output: t_code(),
      },
    ],
    outputs: outputs,
    extra_signatories: signers,
    validity_range: interval.between(at * 1000, at * 1000 + 60000),
  }
}

fn t_word(h: ByteArray) -> Int {
  builtin.bytearray_to_integer(True, h)
}

fn t_create() -> Call {
  Call { caller: t_alice, attached: 5000000, entry: 0, args: [t_word(t_bob), 7, 1000] }
}

/// État après la création du séquestre, calculé par la machine elle-même.
fn t_escrowed() -> Pairs<Int, Int> {
  let env =
    Env {
      caller: t_word(t_alice),
      this: t_word(t_script),
      attached: 5000000,
      now: 10,
      held: [],
      wallet: [Pair(#"", 9000000)],
      signers: [],
      lists: [],
    }
  expect Done { store, .. } = vm.exec(t_program, [], env, 0, [t_word(t_bob), 7, 1000], [], [])
  store
}

test depot_emet_le_jeton_d_etat() {
  let tx =
    Transaction {
      ..transaction.placeholder,
      inputs: [transaction.Input { output_reference: t_seed, output: t_pay(t_alice, 9000000) }],
      outputs: [t_out(t_value(t_reserve), [])],
      mint: assets.from_asset(t_script, state_token, 1),
    }
  pivot_host.mint(t_seed, t_operator, 0, Void, t_script, tx)
}

test depot_refuse_avec_un_etat_deja_rempli() {
  let tx =
    Transaction {
      ..transaction.placeholder,
      inputs: [transaction.Input { output_reference: t_seed, output: t_pay(t_alice, 9000000) }],
      outputs: [t_out(t_value(t_reserve), [Pair(1, 1)])],
      mint: assets.from_asset(t_script, state_token, 1),
    }
  !pivot_host.mint(t_seed, t_operator, 0, Void, t_script, tx)
}

test creation_acceptee() {
  let after = t_escrowed()
  let tx =
    t_tx([], t_reserve, t_alice, 9000000, [t_out(t_value(t_reserve + 5000000), after)], [t_alice], 10)
  // quatre mots : drapeau d'existence, payeur, bénéficiaire, montant… (la date vaut 1000)
  list.length(after) == 5 && pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: [] }), t_create(), t_ref, tx)
}

test creation_refusee_si_l_argent_n_arrive_pas() {
  let tx =
    t_tx([], t_reserve, t_alice, 9000000, [t_out(t_value(t_reserve + 4000000), t_escrowed())], [t_alice], 10)
  !pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: [] }), t_create(), t_ref, tx)
}

test creation_refusee_avec_un_autre_etat() {
  let tx =
    t_tx([], t_reserve, t_alice, 9000000, [t_out(t_value(t_reserve + 5000000), [Pair(1, 1)])], [t_alice], 10)
  !pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: [] }), t_create(), t_ref, tx)
}

test creation_refusee_sans_signature() fail {
  let tx =
    t_tx([], t_reserve, t_alice, 9000000, [t_out(t_value(t_reserve + 5000000), t_escrowed())], [t_bob], 10)
  pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: [] }), t_create(), t_ref, tx)
}

test creation_refusee_si_l_appelant_n_a_pas_les_fonds() fail {
  let tx =
    t_tx([], t_reserve, t_alice, 4000000, [t_out(t_value(t_reserve + 5000000), t_escrowed())], [t_alice], 10)
  pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: [] }), t_create(), t_ref, tx)
}

fn t_finish() -> Call {
  Call { caller: t_bob, attached: 0, entry: 1, args: [t_key] }
}

test liberation_acceptee_apres_la_date() {
  let before = t_escrowed()
  let tx =
    t_tx(before, t_reserve + 5000000, t_bob, 3000000, [t_out(t_value(t_reserve), []), t_pay(t_bob, 5000000)], [t_bob], 1001)
  pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: before }), t_finish(), t_ref, tx)
}

test liberation_refusee_si_le_beneficiaire_n_est_pas_paye() {
  let before = t_escrowed()
  let tx =
    t_tx(before, t_reserve + 5000000, t_bob, 3000000, [t_out(t_value(t_reserve), []), t_pay(t_alice, 5000000)], [t_bob], 1001)
  !pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: before }), t_finish(), t_ref, tx)
}

test liberation_refusee_si_le_depot_minimal_est_emporte() {
  let before = t_escrowed()
  let tx =
    t_tx(before, t_reserve + 5000000, t_bob, 3000000, [t_out(t_value(t_reserve - 1000000), []), t_pay(t_bob, 6000000)], [t_bob], 1001)
  !pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: before }), t_finish(), t_ref, tx)
}

test liberation_refusee_avant_la_date() fail {
  let before = t_escrowed()
  let tx =
    t_tx(before, t_reserve + 5000000, t_bob, 3000000, [t_out(t_value(t_reserve), []), t_pay(t_bob, 5000000)], [t_bob], 999)
  pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: before }), t_finish(), t_ref, tx)
}

test point_d_entree_bloque_refuse() fail {
  let tx = t_tx([], t_reserve, t_alice, 9000000, [t_out(t_value(t_reserve), [])], [t_alice], 10)
  pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: [] }), Call { caller: t_alice, attached: 0, entry: 2, args: [] }, t_ref, tx)
}

test commission_versee_a_l_exploitant() {
  let before = t_escrowed()
  let tx =
    t_tx(before, t_reserve + 5000000, t_bob, 3000000, [t_out(t_value(t_reserve), []), t_pay(t_bob, 5000000), t_pay(t_operator, 1000000)], [t_bob], 1001)
  pivot_host.spend(t_seed, t_operator, 1000000, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: before }), t_finish(), t_ref, tx)
}

test appel_refuse_sans_la_commission() {
  let before = t_escrowed()
  let tx =
    t_tx(before, t_reserve + 5000000, t_bob, 3000000, [t_out(t_value(t_reserve), []), t_pay(t_bob, 5000000), t_pay(t_operator, 999999)], [t_bob], 1001)
  !pivot_host.spend(t_seed, t_operator, 1000000, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: before }), t_finish(), t_ref, tx)
}

test depot_refuse_avec_une_empreinte_mal_formee() {
  let bad =
    Output {
      ..t_out(t_value(t_reserve), []),
      datum: InlineDatum(HostDatum { program_hash: #"5056", reserve: t_reserve, store: [] }),
    }
  let tx =
    Transaction {
      ..transaction.placeholder,
      inputs: [transaction.Input { output_reference: t_seed, output: t_pay(t_alice, 9000000) }],
      outputs: [bad],
      mint: assets.from_asset(t_script, state_token, 1),
    }
  !pivot_host.mint(t_seed, t_operator, 0, Void, t_script, tx)
}

test appel_refuse_sans_le_code_en_reference() fail {
  let after = t_escrowed()
  let tx =
    Transaction {
      ..t_tx([], t_reserve, t_alice, 9000000, [t_out(t_value(t_reserve + 5000000), after)], [t_alice], 10),
      reference_inputs: [],
    }
  pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: [] }), t_create(), t_ref, tx)
}

test appel_refuse_avec_un_autre_code_en_reference() fail {
  let after = t_escrowed()
  let tx =
    Transaction {
      ..t_tx([], t_reserve, t_alice, 9000000, [t_out(t_value(t_reserve + 5000000), after)], [t_alice], 10),
      reference_inputs: [
        transaction.Input {
          output_reference: OutputReference { transaction_id: #"c0de", output_index: 1 },
          output: Output { ..t_code(), datum: InlineDatum(#"505631ff") },
        },
      ],
    }
  pivot_host.spend(t_seed, t_operator, 0, Some(HostDatum { program_hash: t_hash, reserve: t_reserve, store: [] }), t_create(), t_ref, tx)
}
