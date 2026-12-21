// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario (préparé par src/run-gen-soroban.ts) sur un contrat Soroban GÉNÉRÉ par
// src/gen-soroban.ts, dans la machine de test du SDK (`Env`, sans nœud ni réseau), et écrit la
// trace brute. Sans PIVOT_PLAN, le test ne fait rien.
//
// Ce fichier est un gabarit : `__CRATE__`, `__CONTRACT__` et `__CTOR__` sont remplacés par le nom
// du crate, celui du contrat et les arguments de son constructeur.
//
// - La monnaie native et les jetons sont des contrats d'actif Stellar (SAC) de test.
// - Les autorisations sont simulées (`mock_all_auths`), mais le banc vérifie après chaque appel
//   réussi que seuls l'appelant de l'étape et ses cosignataires ont eu à autoriser quelque chose.
//   Une étape `strict` est jouée avec la seule autorisation de l'appelant, exacte (`mock_auths`).
// - Un point d'entrée non payable n'a pas d'argument « montant joint » : y joindre un montant est
//   impossible à exprimer sur Soroban. Le plan le dit (`refuse`), et c'est le banc — pas le
//   contrat — qui rend alors le refus de la machine de référence.
use __CRATE__::__CONTRACT__;
use serde_json::{json, Map, Value};
use soroban_sdk::testutils::{Address as _, EnvTestConfig, Events as _, Ledger as _, MockAuth, MockAuthInvoke};
use soroban_sdk::token::{StellarAssetClient, TokenClient};
use soroban_sdk::xdr::{ContractEventBody, ContractId, Hash, ScAddress, ScErrorType, ScVal, ToXdr};
use soroban_sdk::{Address, Bytes, BytesN, Env, IntoVal, Map as SMap, String as SString, Symbol, TryFromVal, Val, Vec as SVec, I256, U256};
use std::collections::BTreeMap;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}
fn amount(v: &Value) -> i128 {
    v.as_str().unwrap().parse().unwrap()
}

struct World {
    env: Env,
    id: Address,
    addrs: BTreeMap<String, Address>,
    keys: Map<String, Value>,
}

impl World {
    /// Valeur du plan → valeur Soroban.
    fn val(&mut self, v: &Value) -> Val {
        let env = self.env.clone();
        let t = v["t"].as_str().unwrap();
        let s = || v["v"].as_str().unwrap();
        match t {
            "u32" => s().parse::<u32>().unwrap().into_val(&env),
            "i32" => s().parse::<i32>().unwrap().into_val(&env),
            "u64" => s().parse::<u64>().unwrap().into_val(&env),
            "i64" => s().parse::<i64>().unwrap().into_val(&env),
            "u128" => s().parse::<u128>().unwrap().into_val(&env),
            "i128" => s().parse::<i128>().unwrap().into_val(&env),
            // 64 chiffres hexadécimaux
            "u256" => U256::from_be_bytes(&env, &Bytes::from_slice(&env, &unhex(s()))).into_val(&env),
            // 64 chiffres hexadécimaux, complément à deux
            "i256" => I256::from_be_bytes(&env, &Bytes::from_slice(&env, &unhex(s()))).into_val(&env),
            // une adresse convertie en bytes32 par le contrat : le SHA-256 de son XDR
            "addrkey" => {
                let a = self.addrs.get(s()).unwrap_or_else(|| panic!("nom {} inconnu", s())).clone();
                let k: BytesN<32> = env.crypto().sha256(&a.to_xdr(&env)).into();
                self.keys.insert(s().to_string(), json!(hex(&k.to_array())));
                k.into_val(&env)
            }
            "bool" => v["v"].as_bool().unwrap().into_val(&env),
            "addr" => self.addrs.get(s()).unwrap_or_else(|| panic!("nom {} inconnu", s())).to_val(),
            "bytes" => Bytes::from_slice(&env, &unhex(s())).into_val(&env),
            "bytesn" => {
                let b = unhex(s());
                match b.len() {
                    32 => BytesN::<32>::from_array(&env, &b.try_into().unwrap()).into_val(&env),
                    // même représentation qu'un BytesN<N> : des octets, dont le contrat vérifie la longueur
                    _ => Bytes::from_slice(&env, &b).into_val(&env),
                }
            }
            "str" => SString::from_str(&env, s()).into_val(&env),
            "vec" => {
                let mut out: SVec<Val> = SVec::new(&env);
                for x in v["v"].as_array().unwrap() {
                    out.push_back(self.val(x));
                }
                out.into_val(&env)
            }
            "struct" => {
                let mut out: SMap<Symbol, Val> = SMap::new(&env);
                for (k, x) in v["v"].as_object().unwrap() {
                    let x = self.val(x);
                    out.set(Symbol::new(&env, k), x);
                }
                out.into_val(&env)
            }
            // clé dérivée : calculée par le contrat lui-même
            "key" => {
                let mut args: SVec<Val> = SVec::new(&env);
                for x in v["args"].as_array().unwrap() {
                    args.push_back(self.val(x));
                }
                let k: BytesN<32> = env.invoke_contract(&self.id, &Symbol::new(&env, v["fn"].as_str().unwrap()), args);
                self.keys.insert(v["id"].as_str().unwrap().to_string(), json!(hex(&k.to_array())));
                k.into_val(&env)
            }
            other => panic!("type de plan {other} inconnu"),
        }
    }

    /// Valeur Soroban → JSON brut (entiers en décimal, U256 et octets en hexadécimal, adresses en strkey).
    fn out(&self, v: &Val) -> Value {
        match ScVal::try_from_val(&self.env, v) {
            Ok(sc) => out_sc(&sc),
            Err(_) => json!("?"),
        }
    }
    fn strkey(&self, a: &Address) -> String {
        self.out(&a.to_val()).as_str().unwrap().to_string()
    }
}

fn out_sc(v: &ScVal) -> Value {
    match v {
        ScVal::Bool(b) => json!(b),
        ScVal::Void => Value::Null,
        ScVal::U32(x) => json!(x.to_string()),
        ScVal::I32(x) => json!(x.to_string()),
        ScVal::U64(x) => json!(x.to_string()),
        ScVal::I64(x) => json!(x.to_string()),
        ScVal::U128(p) => json!((((p.hi as u128) << 64) | p.lo as u128).to_string()),
        ScVal::I128(p) => json!((((p.hi as i128) << 64) | p.lo as i128).to_string()),
        ScVal::U256(p) => json!(format!("0x{:016x}{:016x}{:016x}{:016x}", p.hi_hi, p.hi_lo, p.lo_hi, p.lo_lo)),
        ScVal::I256(p) => json!(format!("0x{:016x}{:016x}{:016x}{:016x}", p.hi_hi, p.hi_lo, p.lo_hi, p.lo_lo)),
        ScVal::Bytes(b) => json!(hex(b.as_slice())),
        ScVal::String(s) => json!(s.to_utf8_string_lossy()),
        ScVal::Symbol(s) => json!(s.to_utf8_string_lossy()),
        ScVal::Address(a) => json!(a.to_string()),
        ScVal::Vec(Some(items)) => Value::Array(items.iter().map(out_sc).collect()),
        ScVal::Vec(None) => json!([]),
        ScVal::Map(Some(m)) => {
            let mut o = Map::new();
            for e in m.iter() {
                let k = match out_sc(&e.key) {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                o.insert(k, out_sc(&e.val));
            }
            Value::Object(o)
        }
        other => json!(format!("{other:?}")),
    }
}

#[test]
fn scenario() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();
    let env = Env::new_with_config(EnvTestConfig { capture_snapshot_at_drop: false });
    env.mock_all_auths();
    let owner = Address::generate(&env);
    // la monnaie native : un contrat d'actif Stellar de test, dont le contrat reçoit l'adresse
    let native_id = env.register_stellar_asset_contract_v2(owner.clone()).address();
    let native = TokenClient::new(&env, &native_id);
    let id = env.register(__CONTRACT__, __CTOR__);
    let mut w = World { env: env.clone(), id: id.clone(), addrs: BTreeMap::new(), keys: Map::new() };
    w.addrs.insert("@contract".into(), id.clone());
    w.addrs.insert("@0".into(), Address::from_str(&env, plan["zero"].as_str().unwrap()));

    // adresses écrites en clair dans le programme ou le scénario (« 0x… ») : l'adresse de contrat de même hash
    for l in plan["literals"].as_array().unwrap() {
        let text = l.as_str().unwrap();
        let mut hash = [0u8; 32];
        let b = unhex(text);
        hash[32 - b.len()..].copy_from_slice(&b);
        let address = Address::try_from_val(&env, &ScVal::Address(ScAddress::Contract(ContractId(Hash(hash))))).unwrap();
        w.addrs.insert(text.to_string(), address);
    }
    let mut accounts: Vec<(String, Address)> = vec![];
    for a in plan["accounts"].as_array().unwrap() {
        let address = Address::generate(&env);
        let want = amount(&a["balance"]);
        if want > 0 {
            StellarAssetClient::new(&env, &native_id).mint(&address, &want);
        }
        w.addrs.insert(a["name"].as_str().unwrap().into(), address.clone());
        accounts.push((a["name"].as_str().unwrap().into(), address));
    }
    let mut tokens: Vec<(String, Address)> = vec![];
    for t in plan["tokens"].as_array().unwrap() {
        let token = env.register_stellar_asset_contract_v2(owner.clone()).address();
        for h in t["holders"].as_array().unwrap() {
            StellarAssetClient::new(&env, &token).mint(&w.addrs[h["name"].as_str().unwrap()], &amount(&h["amount"]));
        }
        w.addrs.insert(t["name"].as_str().unwrap().into(), token.clone());
        tokens.push((t["name"].as_str().unwrap().into(), token));
    }
    // même heure de départ que la machine de référence
    env.ledger().set_timestamp(1);

    let mut out: Vec<Value> = vec![];
    for s in plan["steps"].as_array().unwrap() {
        let mut t = Map::new();
        if let Some(r) = s.get("read") {
            let mut args: SVec<Val> = SVec::new(&env);
            for a in r["args"].as_array().unwrap() {
                args.push_back(w.val(a));
            }
            let v: Val = env.invoke_contract(&id, &Symbol::new(&env, r["fn"].as_str().unwrap()), args);
            t.insert("read".into(), w.out(&v));
        } else {
            let c = &s["call"];
            let from = c["from"].as_str().unwrap();
            let caller = w.addrs[from].clone();
            if let Some(at) = c.get("at").and_then(|x| x.as_u64()) {
                assert!(at >= env.ledger().timestamp(), "le scénario remonte le temps");
                env.ledger().set_timestamp(at);
            }
            let value = amount(&c["value"]);
            if c["refuse"].as_bool().unwrap_or(false) {
                // montant joint à un point d'entrée qui n'en accepte pas : l'appel ne peut pas être écrit.
                // Même ordre que la machine de référence : d'abord les fonds, ensuite le droit de joindre.
                t.insert("ok".into(), json!(false));
                t.insert("client".into(), json!(if native.balance(&caller) < value { "InsufficientBalance" } else { "NotPayable" }));
            } else {
                let mut args: SVec<Val> = SVec::new(&env);
                if c["caller"].as_bool().unwrap() {
                    args.push_back(caller.to_val());
                }
                if c["attached"].as_bool().unwrap() {
                    args.push_back(value.into_val(&env));
                }
                let mut allowed: Vec<Address> = vec![caller.clone()];
                if let Some(cs) = c.get("cosigners").and_then(|x| x.as_array()) {
                    let mut list: SVec<Address> = SVec::new(&env);
                    for x in cs {
                        let a = w.addrs[x.as_str().unwrap()].clone();
                        list.push_back(a.clone());
                        allowed.push(a);
                    }
                    args.push_back(list.into_val(&env));
                }
                for a in c["args"].as_array().unwrap() {
                    args.push_back(w.val(a));
                }
                let strict = c["strict"].as_bool().unwrap_or(false);
                if strict {
                    // seule l'autorisation de l'appelant, pour cet appel exact : un cosignataire n'a rien autorisé
                    env.mock_auths(&[MockAuth { address: &caller, invoke: &MockAuthInvoke { contract: &id, fn_name: c["fn"].as_str().unwrap(), args: args.clone(), sub_invokes: &[] } }]);
                }
                let r = env.try_invoke_contract::<Val, soroban_sdk::Error>(&id, &Symbol::new(&env, c["fn"].as_str().unwrap()), args);
                match r {
                    Ok(Ok(v)) => {
                        // personne d'autre que l'appelant n'a eu à autoriser quoi que ce soit
                        for (who, _) in env.auths() {
                            assert!(allowed.contains(&who), "autorisation inattendue de {who:?}");
                        }
                        t.insert("ok".into(), json!(true));
                        t.insert("ret".into(), w.out(&v));
                        let mut events = vec![];
                        for e in env.events().all().filter_by_contract(&id).events() {
                            let ContractEventBody::V0(body) = &e.body;
                            let Some(ScVal::Symbol(name)) = body.topics.first() else { continue };
                            // champs : les sujets après le nom, puis les données
                            let mut data: Vec<Value> = body.topics.iter().skip(1).map(out_sc).collect();
                            match out_sc(&body.data) {
                                Value::Array(items) => data.extend(items),
                                Value::Null => {}
                                other => data.push(other),
                            }
                            events.push(json!({ "name": name.to_utf8_string_lossy(), "data": data }));
                        }
                        t.insert("events".into(), json!(events));
                    }
                    Err(Ok(e)) if e.is_type(ScErrorType::Contract) => {
                        t.insert("ok".into(), json!(false));
                        t.insert("code".into(), json!(e.get_code()));
                        t.insert("detail".into(), json!(format!("{e:?}")));
                    }
                    other => {
                        t.insert("ok".into(), json!(false));
                        t.insert("code".into(), json!(0));
                        t.insert("detail".into(), json!(format!("{other:?}")));
                    }
                }
                if strict {
                    env.mock_all_auths();
                }
            }
        }
        let mut balances = Map::new();
        let mut b = Map::new();
        for (n, a) in accounts.iter() {
            b.insert(n.clone(), json!(native.balance(a).to_string()));
        }
        b.insert("@contract".into(), json!(native.balance(&id).to_string()));
        balances.insert("native".into(), Value::Object(b));
        for (tn, token) in tokens.iter() {
            let client = TokenClient::new(&env, token);
            let mut b = Map::new();
            for (n, a) in accounts.iter() {
                b.insert(n.clone(), json!(client.balance(a).to_string()));
            }
            b.insert("@contract".into(), json!(client.balance(&id).to_string()));
            balances.insert(tn.clone(), Value::Object(b));
        }
        t.insert("balances".into(), Value::Object(balances));
        out.push(Value::Object(t));
    }
    let mut names = Map::new();
    for (n, a) in w.addrs.iter() {
        names.insert(n.clone(), json!(w.strkey(a)));
    }
    let result = json!({ "steps": out, "addrs": names, "keys": w.keys });
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&result).unwrap()).unwrap();
}
