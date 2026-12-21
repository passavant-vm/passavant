// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario (préparé par src/run-casper.ts) sur l'interpréteur Casper, dans la VM de
// test Odra, et écrit la trace brute. Sans PIVOT_PLAN, le test ne fait rien.
use odra::casper_types::bytesrepr::{Bytes, FromBytes, ToBytes};
use odra::casper_types::{U256, U512};
use odra::host::{Deployer, HostEnv, HostRef};
use odra::prelude::*;
use pivot_host_casper::pivot_host::{cosign_message, PivotEvent, PivotHost, PivotHostHostRef, PivotHostInitArgs};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Jeton CEP-18 minimal, avec les mêmes refus qu'un ERC-20 (autorisation vérifiée avant le solde).
#[odra::module]
pub struct TestToken {
    balances: Mapping<Address, U256>,
    allowances: Mapping<(Address, Address), U256>,
}

#[odra::module]
impl TestToken {
    pub fn mint(&mut self, to: Address, amount: U256) {
        self.balances.add(&to, amount);
    }
    pub fn approve(&mut self, spender: Address, amount: U256) {
        let owner = self.env().caller();
        self.allowances.set(&(owner, spender), amount);
    }
    pub fn transfer(&mut self, recipient: Address, amount: U256) {
        let from = self.env().caller();
        self.debit(from, amount);
        self.balances.add(&recipient, amount);
    }
    pub fn transfer_from(&mut self, owner: Address, recipient: Address, amount: U256) {
        let spender = self.env().caller();
        let allowed = self.allowances.get_or_default(&(owner, spender));
        if allowed < amount {
            self.env().revert(OdraError::user(36335, "MissingAuthorization"));
        }
        if allowed != U256::MAX {
            self.allowances.set(&(owner, spender), allowed - amount);
        }
        self.debit(owner, amount);
        self.balances.add(&recipient, amount);
    }
    pub fn balance_of(&self, address: Address) -> U256 {
        self.balances.get_or_default(&address)
    }
    pub fn decimals(&self) -> u8 {
        9
    }
}

impl TestToken {
    fn debit(&mut self, from: Address, amount: U256) {
        let have = self.balances.get_or_default(&from);
        if have < amount {
            self.env().revert(OdraError::user(2678, "InsufficientBalance"));
        }
        self.balances.set(&from, have - amount);
    }
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn hex(v: U256) -> String {
    format!("0x{:064x}", v)
}
fn dec256(v: &Value) -> U256 {
    U256::from_dec_str(v.as_str().unwrap()).unwrap()
}
fn dec512(v: &Value) -> U512 {
    U512::from_dec_str(v.as_str().unwrap()).unwrap()
}

struct World {
    env: HostEnv,
    host: PivotHostHostRef,
    addrs: BTreeMap<String, Address>,
    /// noms désignant un programme (« @contract », un voisin nommé) → son adresse de programme
    programs: BTreeMap<String, U256>,
    keys: Map<String, Value>,
    /// textes longs rencontrés : mot → octets (hex)
    texts: Map<String, Value>,
}

impl World {
    /// Si ce mot désigne un texte long rangé par l'interpréteur, note son contenu.
    fn learn(&mut self, w: U256) {
        if w.low_u32() & 0xff != 0xff {
            return;
        }
        let len = self.host.peek(0, 255, true, w, 0);
        if len.is_zero() || len > U256::from(1024) {
            return;
        }
        let n = len.as_usize();
        let mut bytes = vec![];
        for i in 0..(n + 31) / 32 {
            let mut x = [0u8; 32];
            self.host.peek(0, 255, true, w, 1 + i as u32).to_big_endian(&mut x);
            bytes.extend_from_slice(&x);
        }
        bytes.truncate(n);
        self.texts.insert(hex(w), json!(format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())));
    }

    /// Valeur du plan → mot ; note au passage les adresses citées.
    fn word(&mut self, v: &Value, cited: &mut Vec<Address>) -> U256 {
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
            let address = *self.addrs.get(name).unwrap_or_else(|| panic!("nom {name} inconnu"));
            cited.push(address);
            return self.host.word_of(address);
        }
        let parts: Vec<U256> = v["k"].as_array().unwrap().iter().map(|p| self.word(p, cited)).collect();
        let k = self.host.hash_words(parts);
        self.keys.insert(v["id"].as_str().unwrap().to_string(), json!(hex(k)));
        k
    }
}

#[test]
fn scenario() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();
    let env = odra_test::env();
    let deployer = env.get_account(0);
    // la VM de test a 20 comptes : le n° 0 déploie et reçoit le trop-perçu, les 19 autres sont ceux du scénario
    let sink = env.get_account(0);
    assert!(plan["accounts"].as_array().unwrap().len() <= 19, "la VM de test Casper n'a que 19 comptes pour un scénario");
    let fee = dec512(&plan["fee"]);
    env.set_caller(deployer);
    let host = PivotHost::deploy(&env, PivotHostInitArgs { fee });
    let host_address = host.address().clone();
    let mut w = World { env: env.clone(), host, addrs: BTreeMap::new(), programs: BTreeMap::new(), keys: Map::new(), texts: Map::new() };
    w.addrs.insert("@contract".into(), host_address);

    // comptes : ramenés exactement au solde natif voulu par le scénario
    let mut accounts: Vec<(String, Address)> = vec![];
    for (i, a) in plan["accounts"].as_array().unwrap().iter().enumerate() {
        let address = env.get_account(i + 1);
        let want = dec512(&a["balance"]);
        let have = env.balance_of(&address);
        assert!(have >= want, "solde de départ trop grand pour la VM de test");
        env.set_caller(address);
        env.transfer(sink, have - want).unwrap();
        assert_eq!(env.balance_of(&address), want);
        w.addrs.insert(a["name"].as_str().unwrap().into(), address);
        accounts.push((a["name"].as_str().unwrap().into(), address));
    }
    let mut tokens: Vec<(String, TestTokenHostRef)> = vec![];
    for t in plan["tokens"].as_array().unwrap() {
        env.set_caller(deployer);
        let mut token = TestToken::deploy(&env, odra::host::NoArgs);
        for h in t["holders"].as_array().unwrap() {
            token.mint(w.addrs[h["name"].as_str().unwrap()], dec256(&h["amount"]));
        }
        w.addrs.insert(t["name"].as_str().unwrap().into(), token.address().clone());
        tokens.push((t["name"].as_str().unwrap().into(), token));
    }
    let mut ids: Vec<u32> = vec![];
    for p in plan["programs"].as_array().unwrap() {
        env.set_caller(deployer);
        ids.push(w.host.add_program(Bytes::from(unhex(p.as_str().unwrap()))));
    }
    let main = *ids.last().unwrap();
    w.programs.insert("@contract".into(), w.host.program_address(main));
    if let Some(named) = plan.get("names").and_then(|n| n.as_object()) {
        for (name, index) in named {
            w.programs.insert(name.clone(), w.host.program_address(ids[index.as_u64().unwrap() as usize]));
        }
    }
    if env.block_time_secs() < 1 {
        env.advance_block_time(1000u64 - env.block_time_millis());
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
            if r["record"].as_bool().unwrap() && w.host.peek(id, state, keyed, key, 0).is_zero() {
                t.insert("absent".into(), json!(true));
            } else {
                let raw: Vec<U256> = r["offsets"].as_array().unwrap().iter().map(|o| w.host.peek(id, state, keyed, key, o.as_u64().unwrap() as u32)).collect();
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
            let caller = w.addrs[from];
            if let Some(at) = c.get("at").and_then(|x| x.as_u64()) {
                let now = env.block_time_millis();
                assert!(at * 1000 >= now, "le scénario remonte le temps");
                env.advance_block_time(at * 1000 - now);
            }
            let mut cited = vec![];
            let args: Vec<U256> = c["args"].as_array().unwrap().iter().map(|a| w.word(a, &mut cited)).collect();
            // autorisation de débiter en jetons : seulement pour l'appelant et les signataires de l'étape
            let signers: Vec<&str> = c["signers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
            for (tn, token) in tokens.iter_mut() {
                for (an, address) in accounts.iter() {
                    let want = an == from || signers.contains(&an.as_str());
                    let slot = allowed.entry((tn.clone(), an.clone())).or_insert(false);
                    if *slot != want {
                        *slot = want;
                        env.set_caller(*address);
                        token.approve(host_address, if want { U256::MAX } else { U256::zero() });
                    }
                }
            }
            env.set_caller(caller);
            let value = dec512(&c["value"]) + fee;
            let entry = c["entry"].as_u64().unwrap() as u8;
            // après les textes : les listes, puis une cosignature par signataire autre que l'appelant
            let mut blob = unhex(c["texts"].as_str().unwrap_or("0x"));
            for l in c["lists"].as_array().map(|x| x.as_slice()).unwrap_or(&[]) {
                let items = l["items"].as_array().unwrap();
                blob.extend_from_slice(&[0xfe, l["index"].as_u64().unwrap() as u8, (items.len() >> 8) as u8, items.len() as u8]);
                for item in items {
                    let mut b = [0u8; 32];
                    w.word(item, &mut cited).to_big_endian(&mut b);
                    blob.extend_from_slice(&b);
                }
            }
            let signed = blob.clone();
            for name in signers.iter().filter(|x| **x != from) {
                let who = w.addrs[*name];
                cosign_nonce += 1;
                let mut nonce = [0u8; 32];
                nonce[24..].copy_from_slice(&cosign_nonce.to_be_bytes());
                let message = cosign_message(&host_address.value(), id, entry, U256::from_big_endian(&caller.value()), U256::from_dec_str(c["value"].as_str().unwrap()).unwrap(), &nonce, &args, &signed);
                let mut rec = nonce.to_vec();
                rec.extend_from_slice(&env.public_key(&who).to_bytes().unwrap());
                rec.extend_from_slice(&env.sign_message(&Bytes::from(message), &who));
                blob.extend_from_slice(&[0xff, (rec.len() >> 8) as u8, rec.len() as u8]);
                blob.extend_from_slice(&rec);
            }
            let r = w.host.with_tokens(value).try_invoke(id, entry, args, cited, Bytes::from(blob));
            match r {
                Ok(v) => {
                    t.insert("ok".into(), json!(true));
                    t.insert("ret".into(), json!(hex(v)));
                    let res = env.last_call_result(host_address);
                    let names = res.event_names();
                    let mut events = vec![];
                    let mut seen: Vec<U256> = vec![v];
                    for (i, b) in res.events().iter().enumerate() {
                        if names[i] != "PivotEvent" {
                            continue;
                        }
                        let (e, _) = PivotEvent::from_bytes(b).unwrap();
                        if e.program == id {
                            seen.extend(e.data.iter().copied());
                            events.push(json!({ "topic": hex(e.topic), "data": e.data.iter().map(|x| hex(*x)).collect::<Vec<_>>() }));
                        }
                    }
                    t.insert("events".into(), json!(events));
                    // après avoir lu les événements : une lecture de l'état remplace « le dernier appel »
                    for x in seen {
                        w.learn(x);
                    }
                }
                Err(e) => {
                    t.insert("ok".into(), json!(false));
                    t.insert("code".into(), json!(e.code()));
                    t.insert("detail".into(), json!(format!("{:?}", e)));
                }
            }
            if c["silent"].as_bool().unwrap_or(false) {
                continue;
            }
        }
        let mut native = Map::new();
        for (n, a) in accounts.iter() {
            native.insert(n.clone(), json!(env.balance_of(a).to_string()));
        }
        native.insert("@contract".into(), json!(w.host.native_balance(main).to_string()));
        let mut balances = Map::new();
        balances.insert("native".into(), Value::Object(native));
        for (tn, token) in tokens.iter() {
            let mut b = Map::new();
            for (n, a) in accounts.iter() {
                b.insert(n.clone(), json!(token.balance_of(*a).to_string()));
            }
            b.insert("@contract".into(), json!(w.host.token_balance(main, token.address().clone()).to_string()));
            balances.insert(tn.clone(), Value::Object(b));
        }
        t.insert("balances".into(), Value::Object(balances));
        out.push(Value::Object(t));
    }
    let mut names = Map::new();
    for (n, a) in w.addrs.iter() {
        names.insert(n.clone(), json!(hex(w.host.word_of(*a))));
    }
    for (n, word) in w.programs.iter() {
        names.insert(n.clone(), json!(hex(*word)));
    }
    let result = json!({ "steps": out, "addrs": names, "keys": w.keys, "texts": w.texts, "feesAccrued": w.host.fees_accrued().to_string() });
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&result).unwrap()).unwrap();
}
