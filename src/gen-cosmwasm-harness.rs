// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Banc d'essai d'un contrat CosmWasm GÉNÉRÉ par src/gen-cosmwasm.ts : rejoue un scénario
// (préparé par src/run-gen-cosmwasm.ts) dans la machine de test cw-multi-test — aucun nœud,
// aucun réseau — et écrit la trace brute. Copié dans `tests/scenario.rs` du crate généré ;
// `CRATE` y est remplacé par le nom du crate. Sans PIVOT_PLAN, le test ne fait rien.
//
// Le banc ne connaît pas le contrat : les messages du plan sont du JSON, envoyés tels quels.
// Seules trois sortes de textes y sont remplacées : « addr:<nom> » par l'adresse réelle du compte,
// « addrkey:<nom> » par le SHA-256 du texte de cette adresse (une adresse convertie en bytes32 par le
// contrat), « key:<id> » par la clé que le contrat lui-même dérive (requête `derive_<clé>_key`).
//
// Cosignataires : chaque compte du scénario a une clé secp256k1 d'essai, et son adresse est celle
// d'un compte Cosmos ordinaire (RIPEMD-160 du SHA-256 de la clé compressée). Pour un appel cosigné,
// le banc demande au contrat l'empreinte à signer (requête `cosign_digest`), la signe pour chaque
// signataire autre que l'appelant avec un nonce neuf, et joint les cosignatures au message. Avec
// `replay`, il présente à nouveau les cosignatures du dernier appel cosigné, telles quelles.
use cosmwasm_std::{to_json_binary, to_json_vec, Addr, Api, Binary, CanonicalAddr, Coin, ContractResult, CosmosMsg, Deps, DepsMut, Empty, Env, MessageInfo, Querier, QueryRequest, Response, StdError, StdResult, Storage, SystemResult, Timestamp, Uint128, WasmMsg, WasmQuery};
use cosmwasm_schema::cw_serde;
use cw_multi_test::{App, ContractWrapper, Executor};
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use ripemd::Ripemd160;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use CRATE::contract::{execute, instantiate, query};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Clé secp256k1 d'un compte du scénario (clé d'essai, dérivée de son nom) et son adresse Cosmos.
fn account(api: &dyn Api, name: &str) -> (SigningKey, Addr) {
    let secret: [u8; 32] = Sha256::digest(format!("pivot-compte-d-essai-{name}")).into();
    let key = SigningKey::from_slice(&secret).unwrap();
    let public = key.verifying_key().to_encoded_point(true);
    let address = api.addr_humanize(&CanonicalAddr::from(Ripemd160::digest(Sha256::digest(public.as_bytes())).to_vec())).unwrap();
    (key, address)
}

// ───────────────────────────── jeton CW20 minimal
// Mêmes messages qu'un CW20 pour ce que le contrat généré envoie (transfer, transfer_from,
// balance, token_info) ; `mint` et `approve` ne servent qu'au banc d'essai.

fn amount_at(s: &dyn Storage, k: &str) -> u128 {
    s.get(k.as_bytes()).map(|b| u128::from_be_bytes(b.try_into().unwrap())).unwrap_or(0)
}

fn move_tokens(s: &mut dyn Storage, from: &str, to: &str, amount: u128) -> StdResult<()> {
    let have = amount_at(s, &format!("b:{from}"));
    if have < amount {
        return Err(StdError::generic_err("token: insufficient balance"));
    }
    s.set(format!("b:{from}").as_bytes(), &(have - amount).to_be_bytes());
    let theirs = amount_at(s, &format!("b:{to}"));
    s.set(format!("b:{to}").as_bytes(), &(theirs + amount).to_be_bytes());
    Ok(())
}

#[cw_serde]
enum TokenExecute {
    Mint { to: String, amount: Uint128 },
    Approve { spender: String, amount: Uint128 },
    Transfer { recipient: String, amount: Uint128 },
    TransferFrom { owner: String, recipient: String, amount: Uint128 },
}

#[cw_serde]
enum TokenQuery {
    Balance { address: String },
    TokenInfo {},
}

fn token_instantiate(_: DepsMut, _: Env, _: MessageInfo, _: Empty) -> StdResult<Response> {
    Ok(Response::new())
}

fn token_execute(deps: DepsMut, _: Env, info: MessageInfo, msg: TokenExecute) -> StdResult<Response> {
    let s = deps.storage;
    match msg {
        TokenExecute::Mint { to, amount } => {
            let k = format!("b:{to}");
            let have = amount_at(s, &k);
            s.set(k.as_bytes(), &(have + amount.u128()).to_be_bytes());
        }
        TokenExecute::Approve { spender, amount } => s.set(format!("a:{}:{spender}", info.sender).as_bytes(), &amount.u128().to_be_bytes()),
        TokenExecute::Transfer { recipient, amount } => move_tokens(s, info.sender.as_str(), &recipient, amount.u128())?,
        TokenExecute::TransferFrom { owner, recipient, amount } => {
            let k = format!("a:{owner}:{}", info.sender);
            let allowed = amount_at(s, &k);
            if allowed < amount.u128() {
                return Err(StdError::generic_err("token: insufficient allowance"));
            }
            s.set(k.as_bytes(), &(allowed - amount.u128()).to_be_bytes());
            move_tokens(s, &owner, &recipient, amount.u128())?;
        }
    }
    Ok(Response::new())
}

fn token_query(deps: Deps, _: Env, msg: TokenQuery) -> StdResult<Binary> {
    match msg {
        TokenQuery::Balance { address } => to_json_binary(&json!({ "balance": amount_at(deps.storage, &format!("b:{address}")).to_string() })),
        TokenQuery::TokenInfo {} => to_json_binary(&json!({ "name": "Jeton d'essai", "symbol": "TOK", "decimals": 9, "total_supply": "0" })),
    }
}

// ───────────────────────────── banc d'essai

const DENOM: &str = "upivot";

fn dec(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

/// Requête envoyée en JSON brut ; la réponse est relue en JSON brut.
fn smart(app: &App, contract: &Addr, msg: &Value) -> Result<Value, String> {
    let req: QueryRequest<Empty> = QueryRequest::Wasm(WasmQuery::Smart { contract_addr: contract.to_string(), msg: Binary::from(serde_json::to_vec(msg).unwrap()) });
    match app.raw_query(&to_json_vec(&req).unwrap()) {
        SystemResult::Ok(ContractResult::Ok(bin)) => serde_json::from_slice(bin.as_slice()).map_err(|e| e.to_string()),
        SystemResult::Ok(ContractResult::Err(e)) => Err(e),
        SystemResult::Err(e) => Err(e.to_string()),
    }
}

/// Donnée renvoyée par un `execute` : la chaîne l'enveloppe dans un `MsgExecuteContractResponse`
/// (protobuf : champ 1, longueur, octets). Rend les octets posés par le contrat (`set_data`).
fn execute_data(d: &[u8]) -> &[u8] {
    if d.first() != Some(&0x0a) {
        return d;
    }
    let mut len = 0usize;
    let mut shift = 0;
    let mut i = 1;
    while i < d.len() {
        len |= ((d[i] & 0x7f) as usize) << shift;
        shift += 7;
        i += 1;
        if d[i - 1] & 0x80 == 0 {
            break;
        }
    }
    if i + len == d.len() {
        &d[i..]
    } else {
        d
    }
}

struct World {
    app: App,
    contract: Addr,
    addrs: BTreeMap<String, Addr>,
    /// id d'une clé → requête qui la dérive (encore à résoudre)
    pending: BTreeMap<String, Value>,
    keys: Map<String, Value>,
}

impl World {
    /// Remplace « addr:<nom> » et « key:<id> » dans une valeur du plan.
    fn resolve(&mut self, v: &Value) -> Value {
        match v {
            Value::String(s) => {
                if let Some(name) = s.strip_prefix("addr:") {
                    if name == "@0" {
                        return json!("");
                    }
                    return json!(self.addrs.get(name).unwrap_or_else(|| panic!("nom {name} inconnu")).to_string());
                }
                if let Some(name) = s.strip_prefix("addrkey:") {
                    let a = if name == "@0" { String::new() } else { self.addrs.get(name).unwrap_or_else(|| panic!("nom {name} inconnu")).to_string() };
                    return json!(hex(&Sha256::digest(a.as_bytes())));
                }
                if s.starts_with("key:") {
                    return json!(self.key(s));
                }
                v.clone()
            }
            Value::Array(a) => Value::Array(a.iter().map(|x| self.resolve(x)).collect()),
            Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), self.resolve(x))).collect()),
            _ => v.clone(),
        }
    }

    /// Clé dérivée par le contrat lui-même (hex), calculée une fois.
    fn key(&mut self, id: &str) -> String {
        if let Some(k) = self.keys.get(id) {
            return k.as_str().unwrap().to_string();
        }
        let msg = self.pending.get(id).unwrap_or_else(|| panic!("clé {id} inconnue")).clone();
        let msg = self.resolve(&msg);
        let k = smart(&self.app, &self.contract, &msg).unwrap_or_else(|e| panic!("dérivation de la clé {id} : {e}"));
        self.keys.insert(id.to_string(), k.clone());
        k.as_str().unwrap().to_string()
    }

    fn native_of(&self, a: &Addr) -> u128 {
        self.app.wrap().query_balance(a, DENOM).unwrap().amount.u128()
    }
}

#[test]
fn scenario() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();

    // comptes : créés avec exactement le solde natif voulu par le scénario
    let mut accounts: Vec<(String, Addr)> = vec![];
    let mut signing: BTreeMap<String, SigningKey> = BTreeMap::new();
    let mut app = App::new(|router, api, storage| {
        for a in plan["accounts"].as_array().unwrap() {
            let name = a["name"].as_str().unwrap();
            let (key, address) = account(api, name);
            signing.insert(name.to_string(), key);
            let balance = dec(&a["balance"]);
            if balance > 0 {
                router.bank.init_balance(storage, &address, vec![Coin::new(balance, DENOM)]).unwrap();
            }
            accounts.push((name.to_string(), address));
        }
    });
    // même heure de départ que la machine de référence
    app.update_block(|b| b.time = Timestamp::from_seconds(1));
    let deployer = app.api().addr_make("deployer");
    let code = app.store_code(Box::new(ContractWrapper::new(execute, instantiate, query)));
    let token_code = app.store_code(Box::new(ContractWrapper::new(token_execute, token_instantiate, token_query)));
    let contract = app.instantiate_contract(code, deployer.clone(), &json!({ "denom": DENOM }), &[], "contrat", None).unwrap();
    let mut w = World { app, contract: contract.clone(), addrs: BTreeMap::new(), pending: BTreeMap::new(), keys: Map::new() };
    w.addrs.insert("@contract".into(), contract.clone());
    for (n, a) in accounts.iter() {
        w.addrs.insert(n.clone(), a.clone());
    }
    // adresses écrites en clair dans le programme ou le scénario (« 0x… ») : le compte Cosmos de mêmes octets
    for l in plan["literals"].as_array().unwrap() {
        let hex_text = l.as_str().unwrap();
        let address = w.app.api().addr_humanize(&CanonicalAddr::from(unhex(&hex_text[2..]))).unwrap();
        w.addrs.insert(hex_text.to_string(), address);
    }
    for k in plan["keys"].as_array().unwrap() {
        w.pending.insert(k["id"].as_str().unwrap().to_string(), k["msg"].clone());
    }

    // jetons : soldes de départ, et autorisation donnée au contrat par chaque compte (sur la machine
    // de référence l'appelant paie sans étape d'autorisation)
    let mut tokens: Vec<(String, Addr)> = vec![];
    for t in plan["tokens"].as_array().unwrap() {
        let token = w.app.instantiate_contract(token_code, deployer.clone(), &Empty {}, &[], "jeton", None).unwrap();
        for h in t["holders"].as_array().unwrap() {
            let to = w.addrs[h["name"].as_str().unwrap()].to_string();
            w.app.execute_contract(deployer.clone(), token.clone(), &TokenExecute::Mint { to, amount: dec(&h["amount"]).into() }, &[]).unwrap();
        }
        for (_, a) in accounts.iter() {
            w.app.execute_contract(a.clone(), token.clone(), &TokenExecute::Approve { spender: contract.to_string(), amount: u128::MAX.into() }, &[]).unwrap();
        }
        w.addrs.insert(t["name"].as_str().unwrap().into(), token.clone());
        tokens.push((t["name"].as_str().unwrap().into(), token));
    }

    let mut out = vec![];
    let mut cosign_nonce: u64 = 0;
    let mut last_records: Vec<Value> = vec![];
    for step in plan["steps"].as_array().unwrap() {
        let mut o = Map::new();
        if let Some(c) = step.get("call") {
            if let Some(at) = c.get("at").and_then(|v| v.as_u64()) {
                w.app.update_block(|b| b.time = Timestamp::from_seconds(at));
            }
            let from = w.addrs[c["from"].as_str().unwrap()].clone();
            let mut msg = w.resolve(&c["msg"]);
            let value = dec(&c["value"]);
            if let Some(cs) = c.get("cosign") {
                // une cosignature par signataire autre que l'appelant ; ou, pour un rejeu, celles du dernier appel cosigné
                let records: Vec<Value> = if c["replay"].as_bool().unwrap_or(false) {
                    last_records.clone()
                } else {
                    let mut records = vec![];
                    for name in c["signers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).filter(|n| *n != c["from"].as_str().unwrap()) {
                        cosign_nonce += 1;
                        let mut nonce = [0u8; 32];
                        nonce[24..].copy_from_slice(&cosign_nonce.to_be_bytes());
                        let ask = json!({ cs["query"].as_str().unwrap(): { "caller": from.to_string(), "attached": value.to_string(), "nonce": hex(&nonce), "call": msg } });
                        let digest = smart(&w.app, &contract, &ask).unwrap_or_else(|e| panic!("empreinte à cosigner : {e}"));
                        let key = &signing[name];
                        let signature: Signature = key.sign_prehash(&unhex(digest.as_str().unwrap())).unwrap();
                        let mut record = nonce.to_vec();
                        record.extend_from_slice(key.verifying_key().to_encoded_point(true).as_bytes());
                        record.extend_from_slice(&signature.to_bytes());
                        records.push(json!(hex(&record)));
                    }
                    last_records = records.clone();
                    records
                };
                let body = msg.as_object_mut().unwrap().values_mut().next().unwrap();
                body[cs["field"].as_str().unwrap()] = json!(records);
            }
            let funds = if value > 0 { vec![Coin::new(value, DENOM)] } else { vec![] };
            let r = w.app.execute(from, CosmosMsg::Wasm(WasmMsg::Execute { contract_addr: contract.to_string(), msg: Binary::from(serde_json::to_vec(&msg).unwrap()), funds }));
            match r {
                Ok(res) => {
                    o.insert("ok".into(), json!(true));
                    if let Some(d) = res.data {
                        if let Ok(v) = serde_json::from_slice::<Value>(execute_data(d.as_slice())) {
                            o.insert("data".into(), v);
                        }
                    }
                    // événements du contrat : « wasm-<nom> », sans l'attribut ajouté par la chaîne
                    let events: Vec<Value> = res
                        .events
                        .iter()
                        .filter(|e| e.ty.starts_with("wasm-"))
                        .map(|e| json!({ "name": &e.ty[5..], "attrs": e.attributes.iter().filter(|a| a.key != "_contract_address").map(|a| json!([a.key, a.value])).collect::<Vec<_>>() }))
                        .collect();
                    o.insert("events".into(), json!(events));
                }
                Err(e) => {
                    o.insert("ok".into(), json!(false));
                    o.insert("error".into(), json!(e.chain().map(|c| c.to_string()).collect::<Vec<_>>()));
                }
            }
        } else {
            // lecture d'état, ou point d'entrée `view` (requête) à l'heure de l'étape
            if let Some(at) = step["read"].get("at").and_then(|v| v.as_u64()) {
                w.app.update_block(|b| b.time = Timestamp::from_seconds(at));
            }
            let msg = w.resolve(&step["read"]["msg"]);
            match smart(&w.app, &contract, &msg) {
                Ok(v) => o.insert("read".into(), v),
                Err(e) => o.insert("error".into(), json!([e])),
            };
        }
        let mut balances = Map::new();
        let mut native = Map::new();
        for (n, a) in w.addrs.iter().filter(|(n, _)| n.starts_with('@')) {
            native.insert(n.clone(), json!(w.native_of(a).to_string()));
        }
        balances.insert("native".into(), Value::Object(native));
        for (tn, token) in tokens.iter() {
            let mut b = Map::new();
            for (n, a) in w.addrs.iter().filter(|(n, _)| n.starts_with('@')) {
                let r = smart(&w.app, token, &json!({ "balance": { "address": a.to_string() } })).unwrap();
                b.insert(n.clone(), r["balance"].clone());
            }
            balances.insert(tn.clone(), Value::Object(b));
        }
        o.insert("balances".into(), Value::Object(balances));
        out.push(Value::Object(o));
    }
    // toutes les clés du plan, même celles qu'aucun appel réussi n'a citées
    let ids: Vec<String> = w.pending.keys().cloned().collect();
    for id in ids {
        w.key(&id);
    }
    let addrs: Map<String, Value> = w.addrs.iter().map(|(n, a)| (n.clone(), json!(a.to_string()))).collect();
    let result = json!({ "steps": out, "addrs": addrs, "keys": w.keys });
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&result).unwrap()).unwrap();
}
