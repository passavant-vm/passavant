// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario (préparé par src/run-cosmwasm.ts) sur l'interpréteur CosmWasm, dans la
// machine de test cw-multi-test (aucun nœud, aucun réseau), et écrit la trace brute.
// Sans PIVOT_PLAN, le test ne fait rien.
use cosmwasm_std::{to_json_binary, Addr, Api, Binary, CanonicalAddr, Coin, Deps, DepsMut, Empty, Env, HexBinary, MessageInfo, Response, StdError, StdResult, Storage, Timestamp, Uint128};
use cw_multi_test::{App, ContractWrapper, Executor};
use k256::ecdsa::signature::Signer;
use k256::ecdsa::{Signature, SigningKey};
use pivot_host_cosmwasm::pivot_host::{self as host, account_of_key, cosign_message, ExecuteMsg, InstantiateMsg, QueryMsg};
use primitive_types::U256;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const DENOM: &str = "upivot";

// ───────────────────────────── jeton CW20 minimal
// Mêmes messages et mêmes requêtes qu'un CW20 (transfer, transfer_from, balance, token_info,
// allowance) ; `mint` et `approve` (montant fixé tel quel) ne servent qu'au banc d'essai.

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
enum TokenExecute {
    Mint { to: String, amount: Uint128 },
    Approve { spender: String, amount: Uint128 },
    Transfer { recipient: String, amount: Uint128 },
    TransferFrom { owner: String, recipient: String, amount: Uint128 },
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
enum TokenQuery {
    Balance { address: String },
    TokenInfo {},
    Allowance { owner: String, spender: String },
}

fn amount_at(s: &dyn Storage, k: &str) -> u128 {
    s.get(k.as_bytes()).map(|b| u128::from_be_bytes(b.try_into().unwrap())).unwrap_or(0)
}

fn move_tokens(s: &mut dyn Storage, from: &str, to: &str, amount: u128) -> StdResult<()> {
    let have = amount_at(s, &format!("b:{from}"));
    if have < amount {
        return Err(StdError::generic_err("jeton : solde insuffisant"));
    }
    s.set(format!("b:{from}").as_bytes(), &(have - amount).to_be_bytes());
    let theirs = amount_at(s, &format!("b:{to}"));
    s.set(format!("b:{to}").as_bytes(), &(theirs + amount).to_be_bytes());
    Ok(())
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
            // autorisation vérifiée avant le solde, comme un ERC-20
            let k = format!("a:{owner}:{}", info.sender);
            let allowed = amount_at(s, &k);
            if allowed < amount.u128() {
                return Err(StdError::generic_err("jeton : autorisation insuffisante"));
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
        TokenQuery::Allowance { owner, spender } => to_json_binary(&json!({ "allowance": amount_at(deps.storage, &format!("a:{owner}:{spender}")).to_string(), "expires": { "never": {} } })),
    }
}

// ───────────────────────────── banc d'essai

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn hex(v: U256) -> String {
    format!("0x{:064x}", v)
}
fn be32(v: U256) -> [u8; 32] {
    let mut b = [0u8; 32];
    v.to_big_endian(&mut b);
    b
}
fn dec(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}
fn concat(words: &[U256]) -> HexBinary {
    HexBinary::from(words.iter().flat_map(|w| be32(*w)).collect::<Vec<u8>>())
}

/// Clé secp256k1 d'un compte du scénario (clé d'essai, dérivée de son rang) et son adresse Cosmos.
fn account(api: &dyn Api, i: usize) -> (SigningKey, Addr) {
    let secret: [u8; 32] = Sha256::digest(format!("pivot-compte-d-essai-{i}")).into();
    let key = SigningKey::from_slice(&secret).unwrap();
    let public = key.verifying_key().to_encoded_point(true);
    let address = api.addr_humanize(&CanonicalAddr::from(account_of_key(public.as_bytes()))).unwrap();
    (key, address)
}

struct World {
    app: App,
    host: Addr,
    addrs: BTreeMap<String, Addr>,
    /// noms désignant un programme (« @contract », un voisin nommé) → son adresse de programme
    programs: BTreeMap<String, U256>,
    keys: Map<String, Value>,
    /// textes longs rencontrés : mot → octets (hex)
    texts: Map<String, Value>,
}

impl World {
    fn query<T: DeserializeOwned>(&self, msg: &QueryMsg) -> T {
        self.app.wrap().query_wasm_smart(&self.host, msg).unwrap()
    }

    fn query_word(&self, msg: &QueryMsg) -> U256 {
        U256::from_big_endian(self.query::<HexBinary>(msg).as_slice())
    }

    fn peek(&self, id: u32, state: u8, keyed: bool, key: U256, offset: u32) -> U256 {
        self.query_word(&QueryMsg::Peek { id, state, keyed, key: HexBinary::from(be32(key)), offset })
    }

    fn native_of(&self, a: &Addr) -> u128 {
        self.app.wrap().query_balance(a, DENOM).unwrap().amount.u128()
    }

    /// Si ce mot désigne un texte long rangé par l'interpréteur, note son contenu.
    fn learn(&mut self, w: U256) {
        if w.low_u32() & 0xff != 0xff {
            return;
        }
        let len = self.peek(0, 255, true, w, 0);
        if len.is_zero() || len > U256::from(1024) {
            return;
        }
        let n = len.as_usize();
        let mut bytes = vec![];
        for i in 0..(n + 31) / 32 {
            bytes.extend_from_slice(&be32(self.peek(0, 255, true, w, 1 + i as u32)));
        }
        bytes.truncate(n);
        self.texts.insert(hex(w), json!(format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())));
    }

    /// Valeur du plan → mot ; note au passage les adresses citées.
    fn word(&mut self, v: &Value, cited: &mut Vec<String>) -> U256 {
        if let Some(w) = v.get("w") {
            return U256::from_big_endian(&unhex(w.as_str().unwrap()));
        }
        if let Some(a) = v.get("a") {
            let name = a.as_str().unwrap();
            if name == "@0" {
                return U256::zero();
            }
            if let Some(w) = self.programs.get(name) {
                return *w;
            }
            let address = self.addrs.get(name).unwrap_or_else(|| panic!("nom {name} inconnu")).clone();
            cited.push(address.to_string());
            return host::word_of(address.as_str());
        }
        let parts: Vec<U256> = v["k"].as_array().unwrap().iter().map(|p| self.word(p, cited)).collect();
        let k = self.query_word(&QueryMsg::HashWords { words: concat(&parts) });
        self.keys.insert(v["id"].as_str().unwrap().to_string(), json!(hex(k)));
        k
    }
}

/// Sélecteur d'une erreur `pivot:xxxxxxxx` trouvée dans le texte d'un refus.
fn selector_in(text: &str) -> Option<u32> {
    let at = text.find("pivot:")? + 6;
    u32::from_str_radix(text.get(at..at + 8)?, 16).ok()
}

#[test]
fn scenario() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();
    let fee = dec(&plan["fee"]);

    // comptes : créés avec exactement le solde natif voulu par le scénario
    let mut accounts: Vec<(String, Addr)> = vec![];
    let mut signing: BTreeMap<String, SigningKey> = BTreeMap::new();
    let mut app = App::new(|router, api, storage| {
        for (i, a) in plan["accounts"].as_array().unwrap().iter().enumerate() {
            let (key, address) = account(api, i);
            let balance = dec(&a["balance"]);
            if balance > 0 {
                router.bank.init_balance(storage, &address, vec![Coin::new(balance, DENOM)]).unwrap();
            }
            signing.insert(a["name"].as_str().unwrap().into(), key);
            accounts.push((a["name"].as_str().unwrap().into(), address));
        }
    });
    // même heure de départ que la machine de référence
    app.update_block(|b| b.time = Timestamp::from_seconds(1));
    let deployer = app.api().addr_make("deployer");
    let host_code = app.store_code(Box::new(ContractWrapper::new(host::execute, host::instantiate, host::query)));
    let token_code = app.store_code(Box::new(ContractWrapper::new(token_execute, token_instantiate, token_query)));
    let host_address = app.instantiate_contract(host_code, deployer.clone(), &InstantiateMsg { denom: DENOM.into(), fee: fee.into() }, &[], "pivot-host", None).unwrap();
    let chain_id = app.block_info().chain_id;
    let mut w = World { app, host: host_address.clone(), addrs: BTreeMap::new(), programs: BTreeMap::new(), keys: Map::new(), texts: Map::new() };
    assert_eq!(w.query::<HexBinary>(&QueryMsg::CosignHost {}).as_slice(), host::cosign_host(&chain_id, host_address.as_str()));
    w.addrs.insert("@contract".into(), host_address.clone());
    for (n, a) in accounts.iter() {
        w.addrs.insert(n.clone(), a.clone());
    }

    let mut tokens: Vec<(String, Addr)> = vec![];
    for t in plan["tokens"].as_array().unwrap() {
        let token = w.app.instantiate_contract(token_code, deployer.clone(), &Empty {}, &[], "jeton", None).unwrap();
        for h in t["holders"].as_array().unwrap() {
            let to = w.addrs[h["name"].as_str().unwrap()].to_string();
            w.app.execute_contract(deployer.clone(), token.clone(), &TokenExecute::Mint { to, amount: dec(&h["amount"]).into() }, &[]).unwrap();
        }
        w.addrs.insert(t["name"].as_str().unwrap().into(), token.clone());
        tokens.push((t["name"].as_str().unwrap().into(), token));
    }
    let mut ids: Vec<u32> = vec![];
    for p in plan["programs"].as_array().unwrap() {
        let r = w.app.execute_contract(deployer.clone(), host_address.clone(), &ExecuteMsg::AddProgram { program: HexBinary::from(unhex(p.as_str().unwrap())) }, &[]).unwrap();
        ids.push(u32::from_be_bytes(r.data.unwrap().as_slice().try_into().unwrap()));
    }
    let main = *ids.last().unwrap();
    let main_address = w.query_word(&QueryMsg::ProgramAddress { id: main });
    w.programs.insert("@contract".into(), main_address);
    if let Some(named) = plan.get("names").and_then(|n| n.as_object()) {
        for (name, index) in named {
            let address = w.query_word(&QueryMsg::ProgramAddress { id: ids[index.as_u64().unwrap() as usize] });
            w.programs.insert(name.clone(), address);
        }
    }

    let mut cosign_nonce: u64 = 0;
    let mut allowed: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut out: Vec<Value> = vec![];
    for s in plan["steps"].as_array().unwrap() {
        let mut t = Map::new();
        if let Some(r) = s.get("read") {
            let id = ids[r["program"].as_u64().unwrap() as usize];
            let key = w.word(&r["key"], &mut vec![]);
            let state = r["state"].as_u64().unwrap() as u8;
            let keyed = r["keyed"].as_bool().unwrap();
            if r["record"].as_bool().unwrap() && w.peek(id, state, keyed, key, 0).is_zero() {
                t.insert("absent".into(), json!(true));
            } else {
                let raw: Vec<U256> = r["offsets"].as_array().unwrap().iter().map(|o| w.peek(id, state, keyed, key, o.as_u64().unwrap() as u32)).collect();
                for x in raw.iter() {
                    w.learn(*x);
                }
                let words: Vec<String> = raw.iter().map(|x| hex(*x)).collect();
                t.insert("words".into(), json!(words));
            }
        } else {
            let c = &s["call"];
            let id = ids[c["program"].as_u64().unwrap() as usize];
            let from = c["from"].as_str().unwrap();
            let caller = w.addrs[from].clone();
            if let Some(at) = c.get("at").and_then(|x| x.as_u64()) {
                assert!(at >= w.app.block_info().time.seconds(), "le scénario remonte le temps");
                w.app.update_block(|b| {
                    b.time = Timestamp::from_seconds(at);
                    b.height += 1;
                });
            }
            let mut cited = vec![];
            let args: Vec<U256> = c["args"].as_array().unwrap().iter().map(|a| w.word(a, &mut cited)).collect();
            // autorisation de débiter en jetons : seulement pour l'appelant et les signataires de l'étape
            let signers: Vec<&str> = c["signers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
            for (tn, token) in tokens.iter() {
                for (an, address) in accounts.iter() {
                    let want = an == from || signers.contains(&an.as_str());
                    let slot = allowed.entry((tn.clone(), an.clone())).or_insert(false);
                    if *slot != want {
                        *slot = want;
                        let amount = Uint128::new(if want { u128::MAX } else { 0 });
                        w.app.execute_contract(address.clone(), token.clone(), &TokenExecute::Approve { spender: host_address.to_string(), amount }, &[]).unwrap();
                    }
                }
            }
            let attached = dec(&c["value"]);
            let value = attached + fee;
            let entry = c["entry"].as_u64().unwrap() as u8;
            // après les textes : les listes, puis une cosignature par signataire autre que l'appelant
            let mut blob = unhex(c["texts"].as_str().unwrap_or("0x"));
            for l in c["lists"].as_array().map(|x| x.as_slice()).unwrap_or(&[]) {
                let items = l["items"].as_array().unwrap();
                blob.extend_from_slice(&[0xfe, l["index"].as_u64().unwrap() as u8, (items.len() >> 8) as u8, items.len() as u8]);
                for item in items {
                    blob.extend_from_slice(&be32(w.word(item, &mut cited)));
                }
            }
            let signed = blob.clone();
            for name in signers.iter().filter(|x| **x != from) {
                cosign_nonce += 1;
                let mut nonce = [0u8; 32];
                nonce[24..].copy_from_slice(&cosign_nonce.to_be_bytes());
                let message = cosign_message(&host::cosign_host(&chain_id, host_address.as_str()), id, entry, host::word_of(caller.as_str()), U256::from(attached), &nonce, &args, &signed);
                let key = &signing[*name];
                // signature ECDSA du SHA-256 du message, 64 octets (r, s)
                let signature: Signature = key.sign(&message);
                let mut rec = nonce.to_vec();
                rec.extend_from_slice(key.verifying_key().to_encoded_point(true).as_bytes());
                rec.extend_from_slice(&signature.to_bytes());
                blob.extend_from_slice(&[0xff, (rec.len() >> 8) as u8, rec.len() as u8]);
                blob.extend_from_slice(&rec);
            }
            let funds: Vec<Coin> = if value > 0 { vec![Coin::new(value, DENOM)] } else { vec![] };
            let poor = w.native_of(&caller) < value;
            let msg = ExecuteMsg::Invoke { id, entry, args: concat(&args), addresses: cited, texts: HexBinary::from(blob) };
            match w.app.execute_contract(caller.clone(), host_address.clone(), &msg, &funds) {
                Ok(r) => {
                    let v = U256::from_big_endian(r.data.as_ref().expect("l'appel ne renvoie pas de mot").as_slice());
                    t.insert("ok".into(), json!(true));
                    t.insert("ret".into(), json!(hex(v)));
                    let mut events = vec![];
                    let mut seen: Vec<U256> = vec![v];
                    for e in r.events.iter().filter(|e| e.ty == "wasm-pivot") {
                        let attr = |k: &str| e.attributes.iter().find(|a| a.key == k).map(|a| a.value.clone()).unwrap_or_default();
                        if attr("_contract_address") != host_address.as_str() || attr("program") != id.to_string() {
                            continue;
                        }
                        let data: Vec<U256> = unhex(&attr("data")).chunks(32).map(U256::from_big_endian).collect();
                        seen.extend(data.iter().copied());
                        events.push(json!({ "topic": format!("0x{}", attr("topic")), "data": data.iter().map(|x| hex(*x)).collect::<Vec<_>>() }));
                    }
                    t.insert("events".into(), json!(events));
                    for x in seen {
                        w.learn(x);
                    }
                }
                Err(e) => {
                    // le texte du refus, avec toutes ses causes
                    let text = format!("{e:#} | {e:?}");
                    t.insert("ok".into(), json!(false));
                    if let Some(code) = selector_in(&text) {
                        t.insert("code".into(), json!(code));
                    }
                    // sans code : la banque a refusé avant d'entrer dans le contrat (montant joint supérieur au solde)
                    t.insert("detail".into(), json!(if poor { format!("insufficient funds : {text}") } else { text }));
                }
            }
            if c["silent"].as_bool().unwrap_or(false) {
                continue;
            }
        }
        let mut native = Map::new();
        for (n, a) in accounts.iter() {
            native.insert(n.clone(), json!(w.native_of(a).to_string()));
        }
        native.insert("@contract".into(), json!(w.query::<String>(&QueryMsg::NativeBalance { id: main })));
        let mut balances = Map::new();
        balances.insert("native".into(), Value::Object(native));
        for (tn, token) in tokens.iter() {
            let mut b = Map::new();
            for (n, a) in accounts.iter() {
                let r: Value = w.app.wrap().query_wasm_smart(token, &TokenQuery::Balance { address: a.to_string() }).unwrap();
                b.insert(n.clone(), r["balance"].clone());
            }
            b.insert("@contract".into(), json!(w.query::<String>(&QueryMsg::TokenBalance { id: main, token: token.to_string() })));
            balances.insert(tn.clone(), Value::Object(b));
        }
        t.insert("balances".into(), Value::Object(balances));
        out.push(Value::Object(t));
    }
    // l'hôte détient réellement tout ce que ses comptes disent : soldes des programmes et commissions
    let fees: String = w.query(&QueryMsg::FeesAccrued {});
    let held: u128 = ids.iter().map(|id| w.query::<String>(&QueryMsg::NativeBalance { id: *id }).parse::<u128>().unwrap()).sum();
    assert_eq!(w.native_of(&host_address), held + fees.parse::<u128>().unwrap(), "l'hôte ne détient pas ce que disent ses comptes");

    let mut names = Map::new();
    for (n, a) in w.addrs.iter() {
        names.insert(n.clone(), json!(hex(host::word_of(a.as_str()))));
    }
    for (n, word) in w.programs.iter() {
        names.insert(n.clone(), json!(hex(*word)));
    }
    let result = json!({ "steps": out, "addrs": names, "keys": w.keys, "texts": w.texts, "feesAccrued": fees });
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&result).unwrap()).unwrap();
}
