
// ───────────────────────────── tests de comportement (ajoutés par test/gen-aiken.test.ts)
// Ils appellent le VRAI validateur avec des transactions construites à la main.

const t_script: ByteArray = #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const t_alice: ByteArray = #"a11ce000000000000000000000000000000000000000000000000000"

const t_bob: ByteArray = #"b0b00000000000000000000000000000000000000000000000000000"

const t_seed: OutputReference = OutputReference { transaction_id: #"5eed", output_index: 0 }

const t_ref: OutputReference = OutputReference { transaction_id: #"0001", output_index: 0 }

fn t_value(lovelace: Int) -> Value {
  assets.from_lovelace(lovelace) |> assets.add(t_script, state_token, 1)
}

fn t_state_out(value: Value, st: State) -> Output {
  Output {
    address: address.from_script(t_script),
    value,
    datum: InlineDatum(st),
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

/// Transaction qui dépense la sortie d'état (`before`, `held`) à l'heure `at` (secondes).
fn t_tx(before: State, held: Value, outputs: List<Output>, signers: List<ByteArray>, at: Int) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [transaction.Input { output_reference: t_ref, output: t_state_out(held, before) }],
    outputs: outputs,
    extra_signatories: signers,
    validity_range: interval.between(at * 1000, at * 1000 + 60000),
  }
}

fn t_escrowed() -> State {
  State {
    escrow: [
      Pair(
        key_escrow(t_alice, 7),
        Escrow { payer: t_alice, payee: t_bob, amount: 5000000, finish_after: 1000 },
      ),
    ],
  }
}

fn t_create() -> Call {
  Call {
    caller: t_alice,
    attached: 5000000,
    action: DoEscrowCreate { payee: t_bob, seq: 7, finish_after: 1000 },
  }
}

fn t_finish(caller: ByteArray) -> Call {
  Call { caller, attached: 0, action: DoEscrowFinish { escrow_key: key_escrow(t_alice, 7) } }
}

test creation_emet_le_jeton_d_etat() {
  let tx =
    Transaction {
      ..transaction.placeholder,
      inputs: [transaction.Input { output_reference: t_seed, output: t_pay(t_alice, 9000000) }],
      outputs: [t_state_out(t_value(2000000), initial_state())],
      mint: assets.from_asset(t_script, state_token, 1),
    }
  native_escrow.mint(t_seed, Void, t_script, tx)
}

test creation_refusee_sans_la_sortie_seed() fail {
  let tx =
    Transaction {
      ..transaction.placeholder,
      inputs: [transaction.Input { output_reference: t_ref, output: t_pay(t_alice, 9000000) }],
      outputs: [t_state_out(t_value(2000000), initial_state())],
      mint: assets.from_asset(t_script, state_token, 1),
    }
  native_escrow.mint(t_seed, Void, t_script, tx)
}

test creation_refusee_avec_un_etat_non_initial() {
  let tx =
    Transaction {
      ..transaction.placeholder,
      inputs: [transaction.Input { output_reference: t_seed, output: t_pay(t_alice, 9000000) }],
      outputs: [t_state_out(t_value(2000000), t_escrowed())],
      mint: assets.from_asset(t_script, state_token, 1),
    }
  !native_escrow.mint(t_seed, Void, t_script, tx)
}

test sequestre_cree() {
  let tx =
    t_tx(initial_state(), t_value(2000000), [t_state_out(t_value(7000000), t_escrowed())], [t_alice], 500)
  native_escrow.spend(t_seed, Some(initial_state()), t_create(), t_ref, tx)
}

test sequestre_refuse_si_l_ada_joint_n_est_pas_depose() {
  let tx =
    t_tx(initial_state(), t_value(2000000), [t_state_out(t_value(6999999), t_escrowed())], [t_alice], 500)
  !native_escrow.spend(t_seed, Some(initial_state()), t_create(), t_ref, tx)
}

test sequestre_refuse_si_le_nouvel_etat_est_faux() {
  let wrong =
    State {
      escrow: [
        Pair(
          key_escrow(t_alice, 7),
          Escrow { payer: t_alice, payee: t_alice, amount: 5000000, finish_after: 1000 },
        ),
      ],
    }
  let tx = t_tx(initial_state(), t_value(2000000), [t_state_out(t_value(7000000), wrong)], [t_alice], 500)
  !native_escrow.spend(t_seed, Some(initial_state()), t_create(), t_ref, tx)
}

test sequestre_refuse_en_double() fail {
  let tx =
    t_tx(t_escrowed(), t_value(7000000), [t_state_out(t_value(12000000), t_escrowed())], [t_alice], 500)
  native_escrow.spend(t_seed, Some(t_escrowed()), t_create(), t_ref, tx)
}

test appel_refuse_sans_signature_de_l_appelant() fail {
  let tx =
    t_tx(initial_state(), t_value(2000000), [t_state_out(t_value(7000000), t_escrowed())], [t_bob], 500)
  native_escrow.spend(t_seed, Some(initial_state()), t_create(), t_ref, tx)
}

test liberation_apres_l_echeance() {
  let tx =
    t_tx(
      t_escrowed(),
      t_value(7000000),
      [t_state_out(t_value(2000000), initial_state()), t_pay(t_bob, 5000000)],
      [t_bob],
      1000,
    )
  native_escrow.spend(t_seed, Some(t_escrowed()), t_finish(t_bob), t_ref, tx)
}

test liberation_refusee_avant_l_echeance() fail {
  let tx =
    t_tx(
      t_escrowed(),
      t_value(7000000),
      [t_state_out(t_value(2000000), initial_state()), t_pay(t_bob, 5000000)],
      [t_bob],
      999,
    )
  native_escrow.spend(t_seed, Some(t_escrowed()), t_finish(t_bob), t_ref, tx)
}

test liberation_refusee_si_le_beneficiaire_n_est_pas_paye() {
  let tx =
    t_tx(
      t_escrowed(),
      t_value(7000000),
      [t_state_out(t_value(2000000), initial_state()), t_pay(t_alice, 5000000)],
      [t_alice],
      1000,
    )
  !native_escrow.spend(t_seed, Some(t_escrowed()), t_finish(t_alice), t_ref, tx)
}

test liberation_refusee_si_le_contrat_est_vide_de_trop() {
  let tx =
    t_tx(
      t_escrowed(),
      t_value(7000000),
      [t_state_out(t_value(1000000), initial_state()), t_pay(t_bob, 6000000)],
      [t_bob],
      1000,
    )
  !native_escrow.spend(t_seed, Some(t_escrowed()), t_finish(t_bob), t_ref, tx)
}

test appel_refuse_si_le_jeton_d_etat_quitte_le_contrat() {
  let tx =
    t_tx(
      t_escrowed(),
      t_value(7000000),
      [t_state_out(assets.from_lovelace(2000000), initial_state()), t_pay(t_bob, 5000000)],
      [t_bob],
      1000,
    )
  !native_escrow.spend(t_seed, Some(t_escrowed()), t_finish(t_bob), t_ref, tx)
}

test appel_refuse_si_l_intervalle_de_validite_est_trop_large() fail {
  let tx =
    Transaction {
      ..t_tx(
        t_escrowed(),
        t_value(7000000),
        [t_state_out(t_value(2000000), initial_state()), t_pay(t_bob, 5000000)],
        [t_bob],
        1000,
      ),
      validity_range: interval.between(1000000, 99000000),
    }
  native_escrow.spend(t_seed, Some(t_escrowed()), t_finish(t_bob), t_ref, tx)
}

test action_non_portee_refusee() fail {
  let tx =
    t_tx(t_escrowed(), t_value(7000000), [t_state_out(t_value(7000000), t_escrowed())], [t_alice], 1000)
  native_escrow.spend(
    t_seed,
    Some(t_escrowed()),
    Call { caller: t_alice, attached: 0, action: DoEscrowCancel },
    t_ref,
    tx,
  )
}
