// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
#[test_only]
/// Tests Move de l'interpréteur par ses vraies entrées (`deploy`, `call`) : ce qu'un scénario rejoué
/// par src/run-aptos.ts ne montre pas, puisqu'il passe par `try_call` — en particulier qu'un appel
/// qui échoue INTERROMPT la transaction avec pour code le sélecteur de l'erreur.
///
/// Le programme est le séquestre natif de test/fixture-escrow.ts, compilé par src/bytecode.ts :
///   0 escrow_create(payee, seq, finish_after) payable ; 1 escrow_finish(escrow_key) ; 2 escrow_cancel (bloqué)
module pivot_host::pivot_host_tests {
    use aptos_framework::account;
    use aptos_framework::aptos_coin;
    use aptos_framework::event;
    use aptos_framework::fungible_asset::Metadata;
    use aptos_framework::object;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;
    use pivot_host::pivot_host as host;

    const ESCROW: vector<u8> = x"5056310300160304010000700103000000de00000200015c24c10d65ac9aa9e0f7f63d96fe83c89107fae52b4ef778334c906c1ec5c1ed12100150031103100320002623369fa61210032000220124100010032000220122012415100320002201220224100210032000220122032445100020002342007d43c5723b51141000200025220122032331050042009343085de625100020002522012202231101100020002522012201231102100020002704131002100160100210014474d6076b8c59cd26802398c83dd9ebb738c5cbca1c49d7db99eea45bc2b2a46e0245";
    /// escrow_create(payee = @0xb0b, seq = 7, finish_after = 1000)
    const CREATE: vector<u8> = x"0000000000000000000000000000000000000000000000000000000000000b0b000000000000000000000000000000000000000000000000000000000000000700000000000000000000000000000000000000000000000000000000000003e8";
    /// clé du séquestre (payer = @0xa11ce, seq = 7), calculée hors chaîne par `deriveKey`
    const KEY: vector<u8> = x"c5ff90294b5a43583f34f6020c01232c1c4829974dff56b9643120c2e1e33a51";
    const KEY_WORD: u256 = 0xc5ff90294b5a43583f34f6020c01232c1c4829974dff56b9643120c2e1e33a51;

    const ALICE: address = @0xa11ce;
    const BOB: address = @0xb0b;

    fun apt_of(who: address): u64 {
        primary_fungible_store::balance(who, object::address_to_object<Metadata>(@aptos_fungible_asset))
    }

    /// Monde de départ : horloge, APT, hôte publié, séquestre déposé (programme 1), alice a 100.
    fun world(): (signer, signer) {
        let framework = account::create_signer_for_test(@aptos_framework);
        timestamp::set_time_has_started_for_testing(&framework);
        timestamp::update_global_time_for_test_secs(500);
        aptos_coin::ensure_initialized_with_apt_fa_metadata_for_test();
        let owner = account::create_signer_for_test(@pivot_host);
        host::init_for_test(&owner);
        let alice = account::create_signer_for_test(ALICE);
        primary_fungible_store::deposit(ALICE, aptos_coin::mint_apt_fa_for_test(100));
        host::deploy(&alice, ESCROW);
        (owner, alice)
    }

    #[test]
    fun appel_reussi_puis_paiement() {
        let (owner, alice) = world();
        assert!(host::program_count() == 1, 0);
        host::set_fee(&owner, 3);
        host::call(&alice, 1, 0, 30, CREATE);
        // le montant joint et la commission ont quitté alice ; le coffre les détient
        assert!(apt_of(ALICE) == 67, 1);
        assert!(apt_of(host::vault_address()) == 33, 2);
        assert!(host::native_balance(1) == 30, 3);
        assert!(host::fees_accrued() == 3, 4);
        // l'état : enregistrement créé (décalage 0), payeur, bénéficiaire, montant, échéance
        assert!(host::peek(1, 0, true, KEY_WORD, 0) == 1, 5);
        assert!(host::peek(1, 0, true, KEY_WORD, 1) == 0xa11ce, 6);
        assert!(host::peek(1, 0, true, KEY_WORD, 2) == 0xb0b, 7);
        assert!(host::peek(1, 0, true, KEY_WORD, 3) == 30, 8);
        assert!(host::peek(1, 0, true, KEY_WORD, 4) == 1000, 9);
        // à l'échéance, n'importe qui libère : bob est payé réellement par le coffre
        timestamp::update_global_time_for_test_secs(1000);
        let bob = account::create_signer_for_test(BOB);
        primary_fungible_store::deposit(BOB, aptos_coin::mint_apt_fa_for_test(3));
        host::call(&bob, 1, 1, 0, KEY);
        assert!(apt_of(BOB) == 30, 10);
        assert!(host::native_balance(1) == 0, 11);
        assert!(host::peek(1, 0, true, KEY_WORD, 0) == 0, 12);
        assert!(host::peek(1, 0, true, KEY_WORD, 3) == 0, 13);
        assert!(event::emitted_events<host::PivotEvent>().length() == 1, 14);
        assert!(event::emitted_events<host::Returned>().length() == 2, 15);
        // l'exploitant retire les commissions
        host::withdraw_fees(&owner, @pivot_host);
        assert!(apt_of(@pivot_host) == 6, 16);
        assert!(apt_of(host::vault_address()) == 0, 17);
        assert!(host::fees_accrued() == 0, 18);
    }

    #[test]
    fun appel_depuis_un_autre_module_rend_le_mot() {
        let (_owner, alice) = world();
        assert!(host::invoke(&alice, 1, 0, 30, CREATE) == 0, 0);
        assert!(host::program_address(1) != @0x0, 1);
    }

    #[test]
    #[expected_failure(abort_code = 0x23369fa6, location = pivot_host::pivot_host)] // AlreadyExists (erreur du programme)
    fun echec_du_programme_interrompt_avec_son_selecteur() {
        let (_owner, alice) = world();
        host::call(&alice, 1, 0, 30, CREATE);
        host::call(&alice, 1, 0, 10, CREATE);
    }

    #[test]
    #[expected_failure(abort_code = 0x085de625, location = pivot_host::pivot_host)] // TooEarly
    fun trop_tot() {
        let (_owner, alice) = world();
        host::call(&alice, 1, 0, 30, CREATE);
        host::call(&alice, 1, 1, 0, KEY);
    }

    #[test]
    #[expected_failure(abort_code = 0x1574f9f3, location = pivot_host::pivot_host)] // NotPayable
    fun montant_joint_refuse() {
        let (_owner, alice) = world();
        host::call(&alice, 1, 1, 1, KEY);
    }

    #[test]
    #[expected_failure(abort_code = 0xf4d678b8, location = pivot_host::pivot_host)] // InsufficientBalance
    fun fonds_insuffisants() {
        let (_owner, alice) = world();
        host::call(&alice, 1, 0, 101, CREATE);
    }

    #[test]
    #[expected_failure(abort_code = 0x664c6fdd, location = pivot_host::pivot_host)] // NotPorted
    fun point_d_entree_bloque() {
        let (_owner, alice) = world();
        host::call(&alice, 1, 2, 0, x"");
    }

    #[test]
    #[expected_failure(abort_code = 0x821a62f5, location = pivot_host::pivot_host)] // UnknownProgram
    fun programme_inconnu() {
        let (_owner, alice) = world();
        host::call(&alice, 2, 0, 0, x"");
    }

    #[test]
    #[expected_failure(abort_code = 0x363e9abc, location = pivot_host::pivot_host)] // UnknownEntry
    fun point_d_entree_inconnu() {
        let (_owner, alice) = world();
        host::call(&alice, 1, 3, 0, x"");
    }

    #[test]
    #[expected_failure(abort_code = 0x1739bb9a, location = pivot_host::pivot_host)] // BadArguments
    fun arguments_trop_courts() {
        let (_owner, alice) = world();
        host::call(&alice, 1, 0, 0, x"00");
    }

    #[test]
    #[expected_failure(abort_code = 0x1739bb9a, location = pivot_host::pivot_host)] // BadArguments
    fun cosignature_jointe_refusee() {
        let (_owner, alice) = world();
        let args = CREATE;
        args.append(x"ff0061");
        host::call(&alice, 1, 0, 0, args);
    }

    #[test]
    #[expected_failure(abort_code = 0x763c9dd0, location = pivot_host::pivot_host)] // BadProgram
    fun programme_mal_forme() {
        let (_owner, alice) = world();
        host::deploy(&alice, x"50563202");
    }

    #[test]
    #[expected_failure(abort_code = 0x30cd7471, location = pivot_host::pivot_host)] // NotOwner
    fun commission_reservee_a_l_exploitant() {
        let (_owner, alice) = world();
        host::set_fee(&alice, 1);
    }

    #[test]
    #[expected_failure(abort_code = 0xcd4e6167, location = pivot_host::pivot_host)] // FeeTooHigh
    fun commission_plafonnee() {
        let (owner, _alice) = world();
        host::set_fee(&owner, 1000001);
    }

    #[test]
    #[expected_failure(abort_code = 0x30cd7471, location = pivot_host::pivot_host)] // NotOwner
    fun retrait_reserve_a_l_exploitant() {
        let (_owner, alice) = world();
        host::withdraw_fees(&alice, ALICE);
    }

    /// Conseil de test/corpus.ts (`council`) : 0 decide(id, members, threshold) compte les membres qui ont signé.
    const COUNCIL: vector<u8> = x"50563103001603050400006903030400008b010104000200110302001104100410017531020041004f10011004761741003f10030201300008e47ec074110310040201300008e47ec074110440001e1003100231050042005e43e246dc63100310002000241003464510007510027531000042007a43e246dc6310021001760200200024100010017646451000174645";
    /// decide(1, [@0xa11ce, @0xb0b, @0xca401], 2)
    const DECIDE: vector<u8> = x"000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002fe01000300000000000000000000000000000000000000000000000000000000000a11ce0000000000000000000000000000000000000000000000000000000000000b0b00000000000000000000000000000000000000000000000000000000000ca401";

    #[test]
    fun cosignataires_par_les_entrees_multi_agents() {
        let (_owner, alice) = world();
        host::deploy(&alice, COUNCIL);
        let bob = account::create_signer_for_test(BOB);
        let carol = account::create_signer_for_test(@0xca401);
        // approved[1] (état 0, clé 1) = nombre de membres qui ont signé
        host::call_2(&alice, &bob, 2, 0, 0, DECIDE);
        assert!(host::peek(2, 0, true, 1, 0) == 2, 0);
        host::call_3(&alice, &bob, &carol, 2, 0, 0, DECIDE);
        assert!(host::peek(2, 0, true, 1, 0) == 3, 1);
    }

    #[test]
    #[expected_failure(abort_code = 0xe246dc63, location = pivot_host::pivot_host)] // NotEnoughSignatures
    fun sans_cosignataire_pas_assez_de_signatures() {
        let (_owner, alice) = world();
        host::deploy(&alice, COUNCIL);
        host::call(&alice, 2, 0, 0, DECIDE);
    }
}
