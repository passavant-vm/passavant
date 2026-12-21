// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario (préparé par src/run-near.ts, au format de src/run-plan.ts) sur l'interpréteur
// NEAR et écrit la trace brute. Sans PIVOT_PLAN, le test `scenario` ne fait rien.
//
// Deux façons d'exécuter le contrat, sans nœud ni réseau :
// - par défaut, en natif dans l'environnement de test de near-sdk (`MockedBlockchain`, celui de
//   `testing_env!`) : les fonctions de l'hôte NEAR (stockage, SHA-256, ed25519, journal, promesses,
//   compteur de gaz) sont celles de nearcore, mais le code du contrat est du Rust natif ;
// - avec PIVOT_NEAR_WASM=<fichier .wasm> : le contrat compilé est préparé et exécuté par
//   `near-vm-runner` (la machine de nearcore), avec ses vraies entrées et sorties sérialisées et
//   le gaz de chaque instruction. C'est le binaire qu'on déploierait.
// Dans les deux cas il n'y a pas de chaîne : ce banc en tient le rôle.
// - grand livre des soldes natifs (le gaz n'est PAS facturé aux comptes) ;
// - annulation de l'état quand un appel échoue (le stockage n'est gardé que si l'appel réussit) ;
// - exécution, après chaque appel réussi, des reçus qu'il a créés : virements, `ft_transfer`
//   sur un jeton NEP-141 simulé ici, puis rappels du contrat avec le résultat de la promesse.
use ed25519_dalek::{Signer, SigningKey};
use near_sdk::json_types::U128;
use near_sdk::mock::MockAction;
use near_sdk::test_utils::{get_created_receipts, get_logs, VMContextBuilder};
use near_sdk::{borsh, env, AccountId, Gas, NearToken, PromiseError, PromiseResult};
use near_vm_runner::logic::mocks::mock_external::MockedExternal;
use near_vm_runner::logic::types::{PromiseResult as VmPromiseResult, ReturnData};
use near_vm_runner::{ContractCode, MockContractRuntimeCache};
use pivot_host_near::pivot_host::{cosign_message, implicit_account, PivotHost, TokenMetadata, Word};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Vrai pendant l'exécution d'un appel du contrat : son arrêt est alors un résultat, pas une panne du banc.
static QUIET: AtomicBool = AtomicBool::new(false);

/// Gaz joint à chaque appel : le maximum qu'un portefeuille NEAR attache d'ordinaire (300 Tgaz).
const CALL_GAS: u64 = 300_000_000_000_000;
/// Solde propre de l'hôte au départ (il paie son stockage et le yoctoNEAR de chaque `ft_transfer`).
const HOST_START: u128 = 10_000_000_000_000_000_000_000_000;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn hex(w: &[u8]) -> String {
    format!("0x{}", w.iter().map(|b| format!("{b:02x}")).collect::<String>())
}
fn word32(b: &[u8]) -> Word {
    let mut w = [0u8; 32];
    w.copy_from_slice(b);
    w
}
fn dec(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}
fn account(s: &str) -> AccountId {
    s.parse().unwrap_or_else(|_| panic!("nom de compte NEAR invalide : {s}"))
}
/// Partie d'un nom du scénario utilisable dans un nom de compte NEAR (minuscules, chiffres, tirets).
fn label(name: &str) -> String {
    let s: String = name.trim_start_matches(['@', '$']).to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    s.trim_matches('-').to_string()
}
fn to_json<T: near_sdk::serde::Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
/// Résultat JSON d'une méthode qui rend un montant (`U128` : une chaîne décimale).
fn amount(out: &[u8]) -> u128 {
    dec(&serde_json::from_slice::<Value>(out).unwrap())
}

/// Jeton NEP-141 simulé : soldes par compte ; tout compte du scénario y est inscrit.
struct Token {
    name: String,
    id: AccountId,
    balances: BTreeMap<AccountId, u128>,
}

/// Un reçu créé par un appel.
struct Rcpt {
    /// rang dans le journal d'actions de l'appel : c'est par lui qu'un rappel désigne le reçu qu'il attend
    position: u64,
    receiver: AccountId,
    waits: Vec<u64>,
    actions: Vec<MockAction>,
}

/// Résultat d'un appel réussi.
#[derive(Debug)]
struct Done {
    /// valeur rendue, sérialisée comme le contrat la rend
    ret: Vec<u8>,
    gas: u64,
    logs: Vec<String>,
}

/// Comment le contrat est exécuté.
enum Engine {
    Native,
    Wasm { code: Arc<ContractCode>, cache: MockContractRuntimeCache },
}

struct World {
    engine: Engine,
    host: AccountId,
    /// heure du bloc, en secondes
    now: u64,
    /// stockage du contrat : remplacé seulement quand un appel réussit
    storage: HashMap<Vec<u8>, Vec<u8>>,
    /// octets de stockage comptés par le protocole (ceux qui immobilisent du NEAR)
    storage_usage: u64,
    /// soldes natifs, en yoctoNEAR
    ledger: BTreeMap<AccountId, u128>,
    tokens: Vec<Token>,
    /// yoctoNEAR joints par l'hôte à ses `ft_transfer`
    yocto_spent: u128,
    /// plus grand coût en gaz observé, par méthode du contrat
    gas_max: BTreeMap<String, u64>,
    addrs: BTreeMap<String, AccountId>,
    signing: BTreeMap<String, SigningKey>,
    /// noms désignant un programme (« @contract », un voisin nommé) → son adresse de programme
    programs: BTreeMap<String, Word>,
    keys: Map<String, Value>,
    /// textes longs rencontrés : mot → octets (hex)
    texts: Map<String, Value>,
}

/// Exécution native : ce que fait l'enveloppe engendrée par `#[near]` pour le wasm — lire les
/// arguments (borsh ou JSON selon la méthode), charger l'état, appeler, ranger l'état, rendre le résultat.
fn dispatch(method: &str, input: &[u8]) -> Vec<u8> {
    let j = || -> Value { serde_json::from_slice(input).expect("arguments JSON attendus") };
    let id_of = |v: &Value, k: &str| account(v[k].as_str().unwrap());
    if method == "new" {
        assert!(!env::state_exists(), "The contract has already been initialized");
        let c = PivotHost::new(U128(dec(&j()["fee"])));
        env::state_write(&c);
        return vec![];
    }
    let mut c: PivotHost = env::state_read().expect("The contract is not initialized");
    let out = match method {
        "add_program" => to_json(&c.add_program(borsh::from_slice(input).unwrap())),
        "invoke" => {
            let (id, entry, args, accounts, texts): (u32, u8, Vec<Word>, Vec<AccountId>, Vec<u8>) = borsh::from_slice(input).unwrap();
            c.invoke(id, entry, args, accounts, texts).to_vec()
        }
        "peek" => {
            let (id, state, keyed, key, offset): (u32, u8, bool, Word, u32) = borsh::from_slice(input).unwrap();
            c.peek(id, state, keyed, key, offset).to_vec()
        }
        "hash_words" => c.hash_words(borsh::from_slice(input).unwrap()).to_vec(),
        "program_address" => c.program_address(borsh::from_slice(input).unwrap()).to_vec(),
        "native_balance" => to_json(&c.native_balance(j()["id"].as_u64().unwrap() as u32)),
        "token_balance" => to_json(&c.token_balance(j()["id"].as_u64().unwrap() as u32, id_of(&j(), "token"))),
        "purse" => to_json(&c.purse(id_of(&j(), "token"), id_of(&j(), "account"))),
        "fees_accrued" => to_json(&c.fees_accrued()),
        "register_token" => {
            drop(c.register_token(id_of(&j(), "token")));
            vec![]
        }
        "ft_on_transfer" => {
            drop(c.ft_on_transfer(id_of(&j(), "sender_id"), U128(dec(&j()["amount"])), j()["msg"].as_str().unwrap().to_string()));
            b"\"0\"".to_vec()
        }
        "withdraw" => {
            drop(c.withdraw(id_of(&j(), "token"), U128(dec(&j()["amount"]))));
            vec![]
        }
        "on_native_paid" => to_json(&c.on_native_paid(j()["id"].as_u64().unwrap() as u32, U128(dec(&j()["amount"])))),
        "on_token_paid" => to_json(&c.on_token_paid(id_of(&j(), "token"), j()["program"].as_u64().map(|x| x as u32), j()["account"].as_str().map(account), U128(dec(&j()["amount"])))),
        "on_token_metadata" => {
            // `#[callback_result]` : le résultat de la promesse attendue, désérialisé
            let metadata: Result<TokenMetadata, PromiseError> = match env::promise_result_checked(0, 4096) {
                Ok(data) => serde_json::from_slice::<Value>(&data).ok().and_then(|v| v["decimals"].as_u64()).map(|d| TokenMetadata { decimals: d as u8 }).ok_or(PromiseError::Failed),
                Err(e) => Err(e),
            };
            to_json(&c.on_token_metadata(id_of(&j(), "token"), metadata))
        }
        other => panic!("méthode inconnue du banc : {other}"),
    };
    // une lecture (`&self`) ne range rien
    if !["peek", "hash_words", "program_address", "native_balance", "token_balance", "purse", "fees_accrued"].contains(&method) {
        env::state_write(&c);
    }
    out
}

impl World {
    /// Un reçu d'appel de fonction sur l'hôte. Comme la chaîne : l'état n'est gardé que si l'appel réussit.
    /// Rend aussi les reçus créés, que l'appelant doit exécuter (`settle`).
    fn raw(&mut self, who: &AccountId, deposit: u128, results: Vec<Option<Vec<u8>>>, view: bool, method: &str, input: Vec<u8>) -> Result<(Done, Vec<Rcpt>), String> {
        if self.ledger.get(who).copied().unwrap_or(0) < deposit {
            return Err("not enough balance to cover the attached deposit".into());
        }
        let balance = self.ledger[&self.host];
        let outcome: Result<(Done, Vec<Rcpt>, HashMap<Vec<u8>, Vec<u8>>, u64), String> = match &self.engine {
            Engine::Native => {
                let mut ctx = VMContextBuilder::new();
                ctx.current_account_id(self.host.clone())
                    .predecessor_account_id(who.clone())
                    .signer_account_id(who.clone())
                    .block_timestamp(self.now * 1_000_000_000)
                    .account_balance(NearToken::from_yoctonear(balance))
                    .storage_usage(self.storage_usage)
                    .attached_deposit(NearToken::from_yoctonear(deposit))
                    .prepaid_gas(Gas::from_gas(CALL_GAS))
                    .is_view(view);
                let results: Vec<PromiseResult> = results
                    .into_iter()
                    .map(|r| match r {
                        Some(data) => PromiseResult::Successful(data),
                        None => PromiseResult::Failed,
                    })
                    .collect();
                env::set_blockchain_interface(near_sdk::MockedBlockchain::new(ctx.build(), near_sdk::test_vm_config(), near_sdk::RuntimeFeesConfig::test(), results, self.storage.clone(), Default::default(), None));
                QUIET.store(true, Ordering::Relaxed);
                let r = catch_unwind(AssertUnwindSafe(|| dispatch(method, &input)));
                QUIET.store(false, Ordering::Relaxed);
                match r {
                    Ok(ret) => {
                        let done = Done { ret, gas: if view { 0 } else { env::used_gas().as_gas() }, logs: get_logs() };
                        // le simulateur ne donne pas le rang des reçus : ils se suivent, chacun suivi de ses actions
                        let mut position = 0u64;
                        let mut receipts = vec![];
                        for r in get_created_receipts() {
                            let n = r.actions.len() as u64;
                            receipts.push(Rcpt { position, receiver: r.receiver_id, waits: r.receipt_indices, actions: r.actions });
                            position += 1 + n;
                        }
                        // (ni gaz ni taille du stockage ne se lisent dans une lecture seule)
                        let usage = if view { self.storage_usage } else { env::storage_usage() };
                        Ok((done, receipts, near_sdk::mock::with_mocked_blockchain(|b| b.take_storage()), usage))
                    }
                    Err(e) => Err(e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "panique".into())),
                }
            }
            Engine::Wasm { code, cache } => {
                let config = Arc::new(near_sdk::test_vm_config());
                let who: near_primitives_core::types::AccountId = who.as_str().parse().unwrap();
                let context = near_vm_runner::logic::VMContext {
                    current_account_id: self.host.as_str().parse().unwrap(),
                    signer_account_id: who.clone(),
                    signer_account_pk: vec![0u8; 33],
                    predecessor_account_id: who.clone(),
                    refund_to_account_id: who,
                    input: input.into(),
                    promise_results: results
                        .into_iter()
                        .map(|r| match r {
                            Some(data) => VmPromiseResult::Successful(data.into()),
                            None => VmPromiseResult::Failed,
                        })
                        .collect::<Vec<_>>()
                        .into(),
                    block_height: 1,
                    block_timestamp: self.now * 1_000_000_000,
                    epoch_height: 0,
                    account_balance: NearToken::from_yoctonear(balance),
                    account_locked_balance: NearToken::from_yoctonear(0),
                    storage_usage: self.storage_usage,
                    account_contract: near_primitives_core::account::AccountContract::None,
                    attached_deposit: NearToken::from_yoctonear(deposit),
                    prepaid_gas: near_primitives_core::gas::Gas::from_gas(CALL_GAS),
                    random_seed: vec![0u8; 32],
                    view_config: view.then(|| near_primitives_core::config::ViewConfig { max_gas_burnt: near_primitives_core::gas::Gas::from_gas(CALL_GAS) }),
                    output_data_receivers: vec![],
                };
                let mut ext = MockedExternal::new();
                ext.code = Some(code.clone());
                ext.code_hash = *code.hash();
                ext.fake_trie = self.storage.clone();
                let prepared = near_vm_runner::prepare(&ext, config.clone(), Some(cache), context.make_gas_counter(&config), method);
                let o = near_vm_runner::run(prepared, &mut ext, &context, Arc::new(near_sdk::RuntimeFeesConfig::test())).expect("la machine NEAR elle-même a échoué");
                match o.aborted {
                    Some(e) => Err(format!("{e:?}")),
                    None => {
                        let ret = match o.return_data {
                            ReturnData::Value(v) => v,
                            _ => vec![],
                        };
                        let done = Done { ret, gas: o.used_gas.as_gas(), logs: o.logs };
                        let log: Vec<MockAction> = ext.action_log.iter().cloned().map(MockAction::from).collect();
                        let mut receipts = vec![];
                        for (position, a) in log.iter().enumerate() {
                            if let MockAction::CreateReceipt { receipt_indices, receiver_id } = a {
                                let actions = log.iter().filter(|x| x.receipt_index() == Some(position as u64)).cloned().collect();
                                receipts.push(Rcpt { position: position as u64, receiver: receiver_id.clone(), waits: receipt_indices.clone(), actions });
                            }
                        }
                        Ok((done, receipts, std::mem::take(&mut ext.fake_trie), o.storage_usage))
                    }
                }
            }
        };
        let (done, receipts, storage, usage) = outcome?;
        let seen = self.gas_max.entry(method.to_string()).or_insert(0);
        *seen = (*seen).max(done.gas);
        if view {
            assert!(receipts.is_empty());
            return Ok((done, receipts));
        }
        self.storage = storage;
        self.storage_usage = usage;
        *self.ledger.get_mut(who).unwrap() -= deposit;
        *self.ledger.get_mut(&self.host.clone()).unwrap() += deposit;
        Ok((done, receipts))
    }

    /// Appel d'une méthode par un compte, puis exécution de tout ce qu'il a déclenché.
    fn exec(&mut self, who: &AccountId, deposit: u128, method: &str, input: Vec<u8>) -> Result<Done, String> {
        let (done, receipts) = self.raw(who, deposit, vec![], false, method, input)?;
        self.settle(receipts);
        Ok(done)
    }

    fn view(&mut self, method: &str, input: Vec<u8>) -> Vec<u8> {
        let host = self.host.clone();
        self.raw(&host, 0, vec![], true, method, input).unwrap_or_else(|e| panic!("la lecture {method} a échoué : {e}")).0.ret
    }

    /// Exécute les reçus créés par un appel, dans l'ordre : virements natifs, appels du jeton
    /// simulé, puis rappels de l'hôte, qui reçoivent le résultat du reçu dont ils dépendent.
    fn settle(&mut self, receipts: Vec<Rcpt>) {
        let host = self.host.clone();
        // résultat de chaque reçu, par rang : Some(données) s'il a réussi
        let mut results: HashMap<u64, Option<Vec<u8>>> = HashMap::new();
        for r in receipts.iter() {
            let mut result: Option<Vec<u8>> = Some(vec![]);
            for a in r.actions.iter() {
                match a {
                    MockAction::Transfer { deposit, .. } => {
                        let amount = deposit.as_yoctonear();
                        // un compte nommé doit exister ; un compte implicite est créé par le virement
                        let implicit = r.receiver.as_str().len() == 64 && r.receiver.as_str().bytes().all(|b| b.is_ascii_hexdigit());
                        if self.ledger.contains_key(&r.receiver) || implicit {
                            *self.ledger.get_mut(&host).unwrap() -= amount;
                            *self.ledger.entry(r.receiver.clone()).or_insert(0) += amount;
                        } else {
                            // NEAR rend le montant à l'hôte : rien ne bouge
                            result = None;
                        }
                    }
                    MockAction::FunctionCallWeight { method_name, args, attached_deposit, .. } if r.receiver == host => {
                        assert_eq!(attached_deposit.as_yoctonear(), 0);
                        let method = String::from_utf8(method_name.clone()).unwrap();
                        assert_eq!(r.waits.len(), 1, "un rappel de l'hôte attend exactement un reçu");
                        let waited = results.get(&r.waits[0]).expect("reçu attendu introuvable").clone();
                        let (done, more) = self.raw(&host, 0, vec![waited], false, &method, args.clone()).unwrap_or_else(|e| panic!("le rappel {method} a échoué : {e}"));
                        assert!(more.is_empty(), "un rappel ne crée pas de reçu");
                        result = Some(done.ret);
                    }
                    MockAction::FunctionCallWeight { method_name, args, attached_deposit, .. } => {
                        let method = String::from_utf8(method_name.clone()).unwrap();
                        let args: Value = if args.is_empty() { Value::Null } else { serde_json::from_slice(args).unwrap() };
                        let Some(t) = self.tokens.iter_mut().find(|t| t.id == r.receiver) else {
                            result = None;
                            continue;
                        };
                        match method.as_str() {
                            "ft_metadata" => result = Some(serde_json::to_vec(&json!({ "spec": "ft-1.0.0", "name": t.name, "symbol": t.name, "decimals": 9 })).unwrap()),
                            "ft_transfer" => {
                                // NEP-141 : exactement 1 yoctoNEAR joint, destinataire inscrit, solde suffisant
                                let to = account(args["receiver_id"].as_str().unwrap());
                                let amount = dec(&args["amount"]);
                                let have = t.balances.get(&host).copied().unwrap_or(0);
                                if attached_deposit.as_yoctonear() != 1 || !t.balances.contains_key(&to) || have < amount {
                                    result = None;
                                } else {
                                    *t.balances.get_mut(&host).unwrap() -= amount;
                                    *t.balances.get_mut(&to).unwrap() += amount;
                                    *self.ledger.get_mut(&host).unwrap() -= 1;
                                    self.yocto_spent += 1;
                                }
                            }
                            other => panic!("méthode de jeton inconnue : {other}"),
                        }
                    }
                    other => panic!("action inattendue : {other:?}"),
                }
            }
            results.insert(r.position, result);
        }
    }

    // ───────────────────────────── le contrat, vu par un client : arguments et résultats sérialisés

    fn peek(&mut self, id: u32, state: u8, keyed: bool, key: Word, offset: u32) -> Word {
        word32(&self.view("peek", borsh::to_vec(&(id, state, keyed, key, offset)).unwrap()))
    }

    fn program_address(&mut self, id: u32) -> Word {
        word32(&self.view("program_address", borsh::to_vec(&id).unwrap()))
    }

    fn native_balance(&mut self, id: u32) -> u128 {
        amount(&self.view("native_balance", to_json(&json!({ "id": id }))))
    }

    fn token_balance(&mut self, id: u32, token: &AccountId) -> u128 {
        amount(&self.view("token_balance", to_json(&json!({ "id": id, "token": token }))))
    }

    fn add_program(&mut self, owner: &AccountId, code: &[u8]) -> Result<u32, String> {
        let done = self.exec(owner, 0, "add_program", borsh::to_vec(&code.to_vec()).unwrap())?;
        Ok(serde_json::from_slice(&done.ret).unwrap())
    }

    fn invoke(&mut self, who: &AccountId, deposit: u128, id: u32, entry: u8, args: &[Word], accounts: &[AccountId], blob: &[u8]) -> (usize, Result<Done, String>) {
        let input = borsh::to_vec(&(id, entry, args.to_vec(), accounts.to_vec(), blob.to_vec())).unwrap();
        (input.len(), self.exec(who, deposit, "invoke", input))
    }

    /// Si ce mot désigne un texte long rangé par l'interpréteur, note son contenu.
    fn learn(&mut self, w: Word) {
        if w[31] != 0xff {
            return;
        }
        let len = self.peek(0, 255, true, w, 0);
        if len[..30].iter().any(|b| *b != 0) {
            return;
        }
        let n = ((len[30] as usize) << 8) | len[31] as usize;
        if n == 0 || n > 1024 {
            return;
        }
        let mut bytes = vec![];
        for i in 0..(n + 31) / 32 {
            bytes.extend_from_slice(&self.peek(0, 255, true, w, 1 + i as u32));
        }
        bytes.truncate(n);
        self.texts.insert(hex(&w), json!(hex(&bytes)));
    }

    /// Valeur du plan → mot ; note au passage les comptes cités.
    fn word(&mut self, v: &Value, cited: &mut Vec<AccountId>) -> Word {
        if let Some(w) = v.get("w") {
            return word32(&unhex(w.as_str().unwrap()));
        }
        if let Some(a) = v.get("a") {
            let name = a.as_str().unwrap();
            if name == "@0" {
                return [0u8; 32];
            }
            if let Some(w) = self.programs.get(name) {
                return *w;
            }
            let id = self.addrs.get(name).unwrap_or_else(|| panic!("nom {name} inconnu")).clone();
            cited.push(id.clone());
            return env::sha256_array(id.as_bytes());
        }
        let parts: Vec<Word> = v["k"].as_array().unwrap().iter().map(|p| self.word(p, cited)).collect();
        let k = word32(&self.view("hash_words", borsh::to_vec(&parts).unwrap()));
        self.keys.insert(v["id"].as_str().unwrap().to_string(), json!(hex(&k)));
        k
    }
}

/// Un monde neuf : l'hôte déployé et initialisé par `owner.test.near`.
fn world(fee: u128) -> (World, AccountId) {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !QUIET.load(Ordering::Relaxed) {
            default_hook(info)
        }
    }));
    let host = account("pivot.test.near");
    let owner = account("owner.test.near");
    let (engine, code_size) = match std::env::var("PIVOT_NEAR_WASM") {
        Ok(file) if !file.is_empty() => {
            let wasm = std::fs::read(&file).unwrap_or_else(|e| panic!("PIVOT_NEAR_WASM={file} : {e}"));
            let size = wasm.len() as u64;
            (Engine::Wasm { code: Arc::new(ContractCode::new(wasm, None)), cache: MockContractRuntimeCache::default() }, size)
        }
        _ => (Engine::Native, 0),
    };
    // un compte occupe 100 octets, plus son code
    let mut w = World { engine, host: host.clone(), now: 1, storage: HashMap::new(), storage_usage: 100 + code_size, ledger: BTreeMap::new(), tokens: vec![], yocto_spent: 0, gas_max: BTreeMap::new(), addrs: BTreeMap::new(), signing: BTreeMap::new(), programs: BTreeMap::new(), keys: Map::new(), texts: Map::new() };
    w.ledger.insert(host.clone(), HOST_START);
    w.ledger.insert(owner.clone(), 0);
    w.exec(&owner, 0, "new", to_json(&json!({ "fee": fee.to_string() }))).unwrap();
    w.addrs.insert("@contract".into(), host);
    (w, owner)
}

#[test]
fn scenario() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();
    let fee = dec(&plan["fee"]);
    let (mut w, owner) = world(fee);
    let host = w.host.clone();
    let storage_start = w.storage_usage;

    // comptes : un nom lisible, sauf ceux qui cosignent — seul un compte implicite (le nom est la
    // clé publique ed25519 en hexadécimal) permet à l'hôte de relier une signature à un compte
    let mut cosigning: Vec<String> = vec![];
    for s in plan["steps"].as_array().unwrap() {
        if let Some(c) = s.get("call") {
            for x in c["signers"].as_array().unwrap() {
                if x != &c["from"] {
                    cosigning.push(x.as_str().unwrap().to_string());
                }
            }
        }
    }
    let mut accounts: Vec<(String, AccountId)> = vec![];
    for a in plan["accounts"].as_array().unwrap() {
        let name = a["name"].as_str().unwrap().to_string();
        let id = if cosigning.contains(&name) {
            let key = SigningKey::from_bytes(&env::sha256_array(format!("pivot-test-key:{name}").as_bytes()));
            let id = account(&implicit_account(&key.verifying_key().to_bytes()));
            w.signing.insert(name.clone(), key);
            id
        } else {
            account(&format!("{}.test.near", label(&name)))
        };
        w.ledger.insert(id.clone(), dec(&a["balance"]));
        w.addrs.insert(name.clone(), id.clone());
        accounts.push((name, id));
    }
    for t in plan["tokens"].as_array().unwrap() {
        let name = t["name"].as_str().unwrap().to_string();
        let id = account(&format!("{}.token.test.near", label(&name)));
        let mut balances: BTreeMap<AccountId, u128> = accounts.iter().map(|(_, a)| (a.clone(), 0)).collect();
        balances.insert(host.clone(), 0);
        for h in t["holders"].as_array().unwrap() {
            balances.insert(w.addrs[h["name"].as_str().unwrap()].clone(), dec(&h["amount"]));
        }
        w.ledger.insert(id.clone(), 0);
        w.addrs.insert(name.clone(), id.clone());
        w.tokens.push(Token { name, id: id.clone(), balances });
        // l'hôte lit les décimales du jeton (promesse `ft_metadata`, puis rappel)
        w.exec(&owner, 0, "register_token", to_json(&json!({ "token": id }))).unwrap();
    }
    let mut ids: Vec<u32> = vec![];
    for p in plan["programs"].as_array().unwrap() {
        ids.push(w.add_program(&owner, &unhex(p.as_str().unwrap())).unwrap());
    }
    let main = *ids.last().unwrap();
    let main_address = w.program_address(main);
    w.programs.insert("@contract".into(), main_address);
    if let Some(named) = plan.get("names").and_then(|n| n.as_object()) {
        for (name, index) in named {
            let address = w.program_address(ids[index.as_u64().unwrap() as usize]);
            w.programs.insert(name.clone(), address);
        }
    }
    let host_word = env::sha256_array(host.as_bytes());

    let mut cosign_nonce: u64 = 0;
    let mut arg_bytes_max = 0usize;
    let mut out: Vec<Value> = vec![];
    for s in plan["steps"].as_array().unwrap() {
        let mut t = Map::new();
        if let Some(r) = s.get("read") {
            let id = ids[r["program"].as_u64().unwrap() as usize];
            let key = w.word(&r["key"], &mut vec![]);
            let state = r["state"].as_u64().unwrap() as u8;
            let keyed = r["keyed"].as_bool().unwrap();
            if r["record"].as_bool().unwrap() && w.peek(id, state, keyed, key, 0) == [0u8; 32] {
                t.insert("absent".into(), json!(true));
            } else {
                let raw: Vec<Word> = r["offsets"].as_array().unwrap().iter().map(|o| w.peek(id, state, keyed, key, o.as_u64().unwrap() as u32)).collect();
                for x in raw.iter() {
                    w.learn(*x);
                }
                t.insert("words".into(), json!(raw.iter().map(|x| hex(x)).collect::<Vec<_>>()));
            }
        } else {
            let c = &s["call"];
            let id = ids[c["program"].as_u64().unwrap() as usize];
            let from = c["from"].as_str().unwrap();
            let caller = w.addrs[from].clone();
            if let Some(at) = c.get("at").and_then(|x| x.as_u64()) {
                assert!(at >= w.now, "le scénario remonte le temps");
                w.now = at;
            }
            let mut cited = vec![];
            let args: Vec<Word> = c["args"].as_array().unwrap().iter().map(|a| w.word(a, &mut cited)).collect();
            let signers: Vec<&str> = c["signers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
            let value = dec(&c["value"]);
            let entry = c["entry"].as_u64().unwrap() as u8;
            // après les textes : les listes, puis une cosignature par signataire autre que l'appelant
            let mut blob = unhex(c["texts"].as_str().unwrap_or("0x"));
            for l in c["lists"].as_array().map(|x| x.as_slice()).unwrap_or(&[]) {
                let items = l["items"].as_array().unwrap();
                blob.extend_from_slice(&[0xfe, l["index"].as_u64().unwrap() as u8, (items.len() >> 8) as u8, items.len() as u8]);
                for item in items {
                    blob.extend_from_slice(&w.word(item, &mut cited));
                }
            }
            let signed = blob.clone();
            for name in signers.iter().filter(|x| **x != from) {
                cosign_nonce += 1;
                let mut nonce = [0u8; 32];
                nonce[24..].copy_from_slice(&cosign_nonce.to_be_bytes());
                let message = cosign_message(&host_word, id, entry, &env::sha256_array(caller.as_bytes()), value, &nonce, &args, &signed);
                let key = &w.signing[*name];
                let mut rec = nonce.to_vec();
                rec.extend_from_slice(&key.verifying_key().to_bytes());
                rec.extend_from_slice(&key.sign(&message).to_bytes());
                blob.extend_from_slice(&[0xff, (rec.len() >> 8) as u8, rec.len() as u8]);
                blob.extend_from_slice(&rec);
            }
            // jetons : NEP-141 n'a pas d'autorisation ; l'appelant dépose donc tout son avoir chez
            // l'hôte avant l'appel (`ft_transfer_call` → `ft_on_transfer`) et retire le reste après
            for i in 0..w.tokens.len() {
                let have = w.tokens[i].balances[&caller];
                if have > 0 {
                    let token = w.tokens[i].id.clone();
                    *w.tokens[i].balances.get_mut(&caller).unwrap() = 0;
                    *w.tokens[i].balances.get_mut(&host).unwrap() += have;
                    let kept = w.exec(&token, 0, "ft_on_transfer", to_json(&json!({ "sender_id": caller, "amount": have.to_string(), "msg": "" }))).unwrap();
                    assert_eq!(amount(&kept.ret), 0, "l'hôte garde tout le dépôt");
                }
            }
            let (size, r) = w.invoke(&caller, value + fee, id, entry, &args, &cited, &blob);
            arg_bytes_max = arg_bytes_max.max(size);
            match r {
                Ok(done) => {
                    t.insert("ok".into(), json!(true));
                    t.insert("ret".into(), json!(hex(&done.ret)));
                    t.insert("cu".into(), json!(done.gas));
                    let mut events = vec![];
                    let mut seen: Vec<Word> = vec![word32(&done.ret)];
                    for line in done.logs.iter() {
                        let Some(body) = line.strip_prefix("EVENT_JSON:") else { continue };
                        let e: Value = serde_json::from_str(body).expect("journal NEP-297 mal formé");
                        if e["standard"] != "pivot" || e["event"] != "pivot_event" {
                            continue;
                        }
                        let d = &e["data"][0];
                        if d["program"].as_u64() == Some(id as u64) {
                            for x in d["data"].as_array().unwrap() {
                                seen.push(word32(&unhex(x.as_str().unwrap())));
                            }
                            events.push(json!({ "topic": d["topic"], "data": d["data"] }));
                        }
                    }
                    t.insert("events".into(), json!(events));
                    for x in seen {
                        w.learn(x);
                    }
                }
                Err(detail) => {
                    t.insert("ok".into(), json!(false));
                    // message d'arrêt du contrat : « pivot: » puis les 8 chiffres du sélecteur
                    let code = detail.find("pivot:").and_then(|i| detail.get(i + 6..i + 14)).and_then(|h| u32::from_str_radix(h, 16).ok());
                    if let Some(code) = code {
                        t.insert("code".into(), json!(code));
                    }
                    t.insert("detail".into(), json!(detail));
                }
            }
            for i in 0..w.tokens.len() {
                let token = w.tokens[i].id.clone();
                let left = amount(&w.view("purse", to_json(&json!({ "token": token, "account": caller }))));
                if left > 0 {
                    w.exec(&caller, 0, "withdraw", to_json(&json!({ "token": token, "amount": left.to_string() }))).unwrap();
                }
            }
            if c["silent"].as_bool().unwrap_or(false) {
                continue;
            }
        }
        let mut native = Map::new();
        for (n, a) in accounts.iter() {
            native.insert(n.clone(), json!(w.ledger[a].to_string()));
        }
        native.insert("@contract".into(), json!(w.native_balance(main).to_string()));
        let mut balances = Map::new();
        balances.insert("native".into(), Value::Object(native));
        for i in 0..w.tokens.len() {
            let mut b = Map::new();
            for (n, a) in accounts.iter() {
                b.insert(n.clone(), json!(w.tokens[i].balances[a].to_string()));
            }
            let token = w.tokens[i].id.clone();
            b.insert("@contract".into(), json!(w.token_balance(main, &token).to_string()));
            balances.insert(w.tokens[i].name.clone(), Value::Object(b));
        }
        t.insert("balances".into(), Value::Object(balances));
        out.push(Value::Object(t));
    }

    // comptabilité : ce que l'hôte détient réellement = son solde de départ + ce que détiennent les
    // programmes + les commissions − les yoctoNEAR joints aux `ft_transfer` ; idem pour chaque jeton
    let fees = amount(&w.view("fees_accrued", b"{}".to_vec()));
    let held: u128 = ids.iter().map(|id| w.native_balance(*id)).sum();
    assert_eq!(w.ledger[&host], HOST_START + held + fees - w.yocto_spent, "le solde de l'hôte ne correspond pas à sa comptabilité");
    for i in 0..w.tokens.len() {
        let token = w.tokens[i].id.clone();
        let held: u128 = ids.iter().map(|id| w.token_balance(*id, &token)).sum();
        assert_eq!(w.tokens[i].balances[&host], held, "les jetons détenus par l'hôte ne correspondent pas à sa comptabilité");
    }

    let mut names = Map::new();
    for (n, a) in w.addrs.iter() {
        names.insert(n.clone(), json!(hex(&env::sha256_array(a.as_bytes()))));
    }
    for (n, word) in w.programs.iter() {
        names.insert(n.clone(), json!(hex(word)));
    }
    let accounts_used: Map<String, Value> = w.addrs.iter().map(|(n, a)| (n.clone(), json!(a.as_str()))).collect();
    // mesures propres à NEAR (ignorées par src/run-plan.ts ; PIVOT_NEAR_STATS=<fichier> pour les garder)
    let near = json!({
        "engine": if matches!(w.engine, Engine::Wasm { .. }) { "wasm" } else { "native" },
        "accounts": accounts_used,
        "gasMax": w.gas_max,
        "argBytesMax": arg_bytes_max,
        "storageBytes": w.storage_usage - storage_start,
        "yoctoSpent": w.yocto_spent.to_string(),
    });
    let result = json!({ "steps": out, "addrs": names, "keys": w.keys, "texts": w.texts, "feesAccrued": fees.to_string(), "near": near });
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&result).unwrap()).unwrap();
    if let Some(file) = std::env::var("PIVOT_NEAR_STATS").ok().filter(|f| !f.is_empty()) {
        std::fs::write(file, serde_json::to_string(&near).unwrap()).unwrap();
    }
}

/// Paiements sortants : ce sont des promesses. Quand le virement échoue (compte inexistant), NEAR
/// rend le montant à l'hôte et le rappel le recrédite au programme ; quand il réussit, rien d'autre ne bouge.
/// Programme écrit à la main : `fund()` (payable) et `pay(to, amount)` (du programme vers `to`).
#[test]
fn refund_when_a_payout_fails() {
    let (mut w, owner) = world(0);
    let host = w.host.clone();
    let (alice, bob, ghost) = (account("alice.test.near"), account("bob.test.near"), account("ghost.test.near"));
    w.ledger.insert(alice.clone(), 100);
    w.ledger.insert(bob.clone(), 0);
    let mut code = b"PV1".to_vec();
    code.push(2);
    code.extend_from_slice(&[0, 16, 0, 0, 1, 0]); // fund : payable
    code.extend_from_slice(&[0, 17, 2, 2, 0, 0]); // pay(to, amount)
    code.push(0x45); // 16 : RET0
    code.extend_from_slice(&[0x13, 0x10, 0, 0x10, 1, 0x60, 0x45]); // 17 : SELF, to, amount, NATIVE, RET0
    assert!(w.add_program(&owner, b"PV2?").unwrap_err().contains("pivot:763c9dd0"), "un programme mal formé est refusé (BadProgram)");
    let id = w.add_program(&owner, &code).unwrap();
    w.invoke(&alice, 100, id, 0, &[], &[], &[]).1.unwrap();
    assert_eq!((w.native_balance(id), w.ledger[&alice], w.ledger[&host]), (100, 0, HOST_START + 100));
    let amount = |n: u8| {
        let mut x = [0u8; 32];
        x[31] = n;
        x
    };
    // vers un compte que la table ne connaît pas : refusé pendant l'appel
    let unknown = w.invoke(&alice, 0, id, 1, &[env::sha256_array(ghost.as_bytes()), amount(40)], &[], &[]).1.unwrap_err();
    assert!(unknown.contains("pivot:27f5ce6b"), "{unknown}");
    // vers un compte cité mais qui n'existe pas : l'appel réussit, le virement échoue, le rappel recrédite
    w.invoke(&alice, 0, id, 1, &[env::sha256_array(ghost.as_bytes()), amount(40)], &[ghost.clone()], &[]).1.unwrap();
    assert_eq!((w.native_balance(id), w.ledger[&host]), (100, HOST_START + 100));
    assert!(!w.ledger.contains_key(&ghost));
    // vers un compte qui existe : payé
    w.invoke(&alice, 0, id, 1, &[env::sha256_array(bob.as_bytes()), amount(40)], &[bob.clone()], &[]).1.unwrap();
    assert_eq!((w.native_balance(id), w.ledger[&bob], w.ledger[&host]), (60, 40, HOST_START + 60));
    // plus que ce que le programme détient : InsufficientBalance, rien ne bouge
    let poor = w.invoke(&alice, 0, id, 1, &[env::sha256_array(bob.as_bytes()), amount(61)], &[], &[]).1.unwrap_err();
    assert!(poor.contains("pivot:f4d678b8"), "{poor}");
    assert_eq!((w.native_balance(id), w.ledger[&bob]), (60, 40));
    // un point d'entrée non payable refuse un montant joint, et NEAR rend ce montant
    w.ledger.insert(alice.clone(), 5);
    let refused = w.invoke(&alice, 5, id, 1, &[env::sha256_array(bob.as_bytes()), amount(1)], &[], &[]).1.unwrap_err();
    assert!(refused.contains("pivot:1574f9f3"), "{refused}");
    assert_eq!(w.ledger[&alice], 5);
}
