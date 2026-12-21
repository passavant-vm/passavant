// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Autorisations : le banc des scénarios (tests/scenario.rs) simule toutes les autorisations ;
// ici on vérifie, avec des autorisations précises, que l'hôte exige bien celle de l'appelant,
// celle de chaque cosignataire, et que le prélèvement du montant joint doit être autorisé
// par l'appelant dans le même arbre d'appel.
use pivot_host_soroban::{PivotHost, PivotHostClient};
use soroban_sdk::testutils::{Address as _, EnvTestConfig, MockAuth, MockAuthInvoke};
use soroban_sdk::token::{StellarAssetClient, TokenClient};
use soroban_sdk::xdr::ScErrorType;
use soroban_sdk::{Address, Bytes, Env, IntoVal, Val, Vec};

/// Programme écrit à la main : entrée 0 `signed(who)` (non payable), entrée 1 `fund()` (payable).
const PROGRAM: [u8; 21] = [
    b'P', b'V', b'1', 2, // en-tête : deux points d'entrée
    0, 16, 1, 1, 0, 0, // entrée 0 : code à 16, 1 argument, 1 variable
    0, 20, 0, 0, 1, 0, // entrée 1 : code à 20, payable
    0x10, 0, 0x17, 0x46, // signed(argument 0), renvoyé
    0x45, // retour
];

/// Refus venu de la machine (autorisation manquante), et non d'une erreur du contrat. Exécuté en
/// natif, le contrat s'arrête sur l'échec de `require_auth` et la machine rapporte
/// `Error(Context, InvalidAction)` ; chaque refus est donc apparié ici au même appel, accepté
/// une fois l'autorisation fournie.
fn refused<T: core::fmt::Debug, E: core::fmt::Debug>(r: &Result<T, Result<soroban_sdk::Error, E>>) -> bool {
    matches!(r, Err(Ok(e)) if !e.is_type(ScErrorType::Contract))
}

struct Bench<'a> {
    env: Env,
    host_id: Address,
    host: PivotHostClient<'a>,
    native_id: Address,
    owner: Address,
    alice: Address,
    bob: Address,
}

fn bench<'a>() -> Bench<'a> {
    let env = Env::new_with_config(EnvTestConfig { capture_snapshot_at_drop: false });
    let owner = Address::generate(&env);
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let native_id = env.register_stellar_asset_contract_v2(owner.clone()).address();
    let host_id = env.register(PivotHost, (&owner, &native_id, &0i128));
    let host = PivotHostClient::new(&env, &host_id);
    StellarAssetClient::new(&env, &native_id).mock_all_auths().mint(&alice, &100);
    assert_eq!(host.mock_all_auths().add_program(&owner, &Bytes::from_slice(&env, &PROGRAM)), 1);
    Bench { env, host_id, host, native_id, owner, alice, bob }
}

impl Bench<'_> {
    /// Arguments de `invoke`, tels qu'une autorisation doit les citer.
    fn args(&self, entry: u32, value: i128, who: Option<&Address>, cosigners: &[Address]) -> (Bytes, Vec<Address>, Vec<Address>, Vec<Val>) {
        let words = match who {
            Some(a) => Bytes::from_array(&self.env, &self.host.word_of(a).to_array()),
            None => Bytes::new(&self.env),
        };
        let none: Vec<Address> = Vec::new(&self.env);
        let cosigners = Vec::from_slice(&self.env, cosigners);
        let all: Vec<Val> = (self.alice.clone(), 1u32, entry, value, words.clone(), none.clone(), cosigners.clone(), Bytes::new(&self.env)).into_val(&self.env);
        (words, none, cosigners, all)
    }
}

#[test]
fn sans_autorisation_de_l_appelant_l_appel_est_refuse() {
    let b = bench();
    let (words, none, cosigners, _) = b.args(0, 0, Some(&b.alice), &[]);
    let r = b.host.try_invoke(&b.alice, &1, &0, &0, &words, &none, &cosigners, &Bytes::new(&b.env));
    assert!(refused(&r), "{r:?}");
    // le même appel, autorisé par l'appelant : accepté (alice est signataire)
    let (_, _, _, all) = b.args(0, 0, Some(&b.alice), &[]);
    let invoke = MockAuthInvoke { contract: &b.host_id, fn_name: "invoke", args: all, sub_invokes: &[] };
    let r = b.host.mock_auths(&[MockAuth { address: &b.alice, invoke: &invoke }]).invoke(&b.alice, &1, &0, &0, &words, &none, &cosigners, &Bytes::new(&b.env));
    assert_eq!(r.to_array()[31], 1);
    // autorisé par un autre que l'appelant : refusé
    let r = b.host.mock_auths(&[MockAuth { address: &b.bob, invoke: &invoke }]).try_invoke(&b.alice, &1, &0, &0, &words, &none, &cosigners, &Bytes::new(&b.env));
    assert!(refused(&r), "{r:?}");
}

#[test]
fn un_cosignataire_doit_avoir_autorise_cet_appel() {
    let b = bench();
    let (words, none, cosigners, all) = b.args(0, 0, Some(&b.bob), &[b.bob.clone()]);
    let invoke = MockAuthInvoke { contract: &b.host_id, fn_name: "invoke", args: all, sub_invokes: &[] };
    // l'appelant seul : refusé, bob n'a rien autorisé
    let r = b.host.mock_auths(&[MockAuth { address: &b.alice, invoke: &invoke }]).try_invoke(&b.alice, &1, &0, &0, &words, &none, &cosigners, &Bytes::new(&b.env));
    assert!(refused(&r), "{r:?}");
    // les deux : accepté, et le programme voit bob comme signataire
    let r = b.host.mock_auths(&[MockAuth { address: &b.alice, invoke: &invoke }, MockAuth { address: &b.bob, invoke: &invoke }]).invoke(&b.alice, &1, &0, &0, &words, &none, &cosigners, &Bytes::new(&b.env));
    assert_eq!(r.to_array()[31], 1);
    // sans cosignataire annoncé, bob n'est pas signataire aux yeux du programme
    let (words, none, cosigners, all) = b.args(0, 0, Some(&b.bob), &[]);
    let invoke = MockAuthInvoke { contract: &b.host_id, fn_name: "invoke", args: all, sub_invokes: &[] };
    let r = b.host.mock_auths(&[MockAuth { address: &b.alice, invoke: &invoke }]).invoke(&b.alice, &1, &0, &0, &words, &none, &cosigners, &Bytes::new(&b.env));
    assert_eq!(r.to_array(), [0u8; 32]);
    // une autorisation donnée pour d'autres arguments ne vaut pas pour cet appel
    let (words, none, cosigners, _) = b.args(0, 0, Some(&b.alice), &[]);
    let r = b.host.mock_auths(&[MockAuth { address: &b.alice, invoke: &invoke }]).try_invoke(&b.alice, &1, &0, &0, &words, &none, &cosigners, &Bytes::new(&b.env));
    assert!(refused(&r), "{r:?}");
}

#[test]
fn le_montant_joint_est_preleve_avec_l_autorisation_de_l_appelant() {
    let b = bench();
    let native = TokenClient::new(&b.env, &b.native_id);
    let (words, none, cosigners, all) = b.args(1, 5, None, &[]);
    // l'appel autorisé, mais pas le transfert qu'il entraîne : refusé, rien ne bouge
    let bare = MockAuthInvoke { contract: &b.host_id, fn_name: "invoke", args: all.clone(), sub_invokes: &[] };
    let r = b.host.mock_auths(&[MockAuth { address: &b.alice, invoke: &bare }]).try_invoke(&b.alice, &1, &1, &5, &words, &none, &cosigners, &Bytes::new(&b.env));
    assert!(refused(&r), "{r:?}");
    assert_eq!((native.balance(&b.alice), native.balance(&b.host_id), b.host.native_balance(&1)), (100, 0, 0));
    // l'appel et le transfert de 5 vers l'hôte : accepté
    let transfer = MockAuthInvoke { contract: &b.native_id, fn_name: "transfer", args: (b.alice.clone(), b.host_id.clone(), 5i128).into_val(&b.env), sub_invokes: &[] };
    let subs = [transfer];
    let full = MockAuthInvoke { contract: &b.host_id, fn_name: "invoke", args: all, sub_invokes: &subs };
    b.host.mock_auths(&[MockAuth { address: &b.alice, invoke: &full }]).invoke(&b.alice, &1, &1, &5, &words, &none, &cosigners, &Bytes::new(&b.env));
    assert_eq!((native.balance(&b.alice), native.balance(&b.host_id), b.host.native_balance(&1)), (95, 5, 5));
}

#[test]
fn seul_l_exploitant_regle_la_commission() {
    let b = bench();
    let set = MockAuthInvoke { contract: &b.host_id, fn_name: "set_fee", args: (7i128,).into_val(&b.env), sub_invokes: &[] };
    assert!(b.host.mock_auths(&[MockAuth { address: &b.alice, invoke: &set }]).try_set_fee(&7).is_err());
    b.host.mock_auths(&[MockAuth { address: &b.owner, invoke: &set }]).set_fee(&7);
    assert_eq!(b.host.fee(), 7);
    // au-delà du plafond : refusé avec le sélecteur de FeeTooHigh
    let r = b.host.mock_all_auths().try_set_fee(&(pivot_host_soroban::MAX_FEE + 1));
    assert!(matches!(r, Err(Ok(e)) if e.is_type(ScErrorType::Contract) && e.get_code() == 0xcd4e6167), "{r:?}");
}
