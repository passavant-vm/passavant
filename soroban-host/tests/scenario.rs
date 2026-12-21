// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario (préparé par src/run-plan.ts) sur l'interpréteur Soroban, dans la machine
// de test du SDK (`Env`, sans nœud ni réseau), et écrit la trace brute. Sans PIVOT_PLAN, le
// test ne fait rien.
//
// - PIVOT_SOROBAN_WASM_FILE : chemin du contrat compilé en Wasm. S'il est donné, c'est ce binaire
//   qui est exécuté (et mesuré) par la machine Soroban ; sinon le contrat est exécuté en natif.
// - La monnaie native et les jetons sont des contrats d'actif Stellar (SAC) de test.
// - Les autorisations sont simulées (`mock_all_auths`), mais le banc vérifie après chaque appel
//   réussi que seuls l'appelant et les signataires de l'étape ont eu à autoriser quelque chose.
// - Les limites de ressources du réseau principal (celles du SDK) restent appliquées à chaque appel.
use pivot_host_soroban::{PivotHost, PivotHostClient};
use serde_json::{json, Map, Value};
use soroban_sdk::testutils::{Address as _, EnvTestConfig, Events as _, Ledger as _};
use soroban_sdk::token::{StellarAssetClient, TokenClient};
use soroban_sdk::xdr::{ContractEventBody, ScErrorType, ScVal};
use soroban_sdk::{Address, Bytes, BytesN, Env, Vec as SVec};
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

struct World<'a> {
    env: Env,
    host: PivotHostClient<'a>,
    addrs: BTreeMap<String, Address>,
    /// noms désignant un programme (« @contract », un voisin nommé) → son adresse de programme
    programs: BTreeMap<String, [u8; 32]>,
    keys: Map<String, Value>,
    /// textes longs rencontrés : mot → octets (hex)
    texts: Map<String, Value>,
}

impl World<'_> {
    fn peek(&self, id: u32, state: u32, keyed: bool, key: &[u8; 32], offset: u32) -> [u8; 32] {
        self.host.peek(&id, &state, &keyed, &BytesN::from_array(&self.env, key), &offset).to_array()
    }

    /// Si ce mot désigne un texte long rangé par l'interpréteur, note son contenu.
    fn learn(&mut self, w: &[u8; 32]) {
        if w[31] != 0xff {
            return;
        }
        let len = self.peek(0, 255, true, w, 0);
        let n = u64::from_be_bytes(len[24..].try_into().unwrap()) as usize;
        if len[..24].iter().any(|x| *x != 0) || n == 0 || n > 1024 {
            return;
        }
        let mut bytes = vec![];
        for i in 0..(n + 31) / 32 {
            bytes.extend_from_slice(&self.peek(0, 255, true, w, 1 + i as u32));
        }
        bytes.truncate(n);
        self.texts.insert(hex(w), json!(hex(&bytes)));
    }

    /// Valeur du plan → mot ; note au passage les adresses citées.
    fn word(&mut self, v: &Value, cited: &mut Vec<Address>) -> [u8; 32] {
        if let Some(w) = v.get("w") {
            return unhex(w.as_str().unwrap()).try_into().unwrap();
        }
        if let Some(a) = v.get("a") {
            let name = a.as_str().unwrap();
            if name == "@0" {
                return [0u8; 32];
            }
            if let Some(w) = self.programs.get(name) {
                return *w;
            }
            let address = self.addrs.get(name).unwrap_or_else(|| panic!("nom {name} inconnu")).clone();
            let w = self.host.word_of(&address).to_array();
            cited.push(address);
            return w;
        }
        let mut parts = vec![];
        for p in v["k"].as_array().unwrap() {
            parts.extend_from_slice(&self.word(p, cited));
        }
        let k = self.host.hash_words(&Bytes::from_slice(&self.env, &parts)).to_array();
        self.keys.insert(v["id"].as_str().unwrap().to_string(), json!(hex(&k)));
        k
    }
}

#[test]
fn scenario() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();
    let env = Env::new_with_config(EnvTestConfig { capture_snapshot_at_drop: false });
    env.mock_all_auths();
    let owner = Address::generate(&env);
    let fee = amount(&plan["fee"]);
    // la monnaie native : un contrat d'actif Stellar de test, dont l'hôte reçoit l'adresse
    let native_id = env.register_stellar_asset_contract_v2(owner.clone()).address();
    let native = TokenClient::new(&env, &native_id);
    let host_id = match std::env::var("PIVOT_SOROBAN_WASM_FILE") {
        Ok(path) => env.register(std::fs::read(path).unwrap().as_slice(), (&owner, &native_id, &fee)),
        Err(_) => env.register(PivotHost, (&owner, &native_id, &fee)),
    };
    let host = PivotHostClient::new(&env, &host_id);
    let mut w = World { env: env.clone(), host, addrs: BTreeMap::new(), programs: BTreeMap::new(), keys: Map::new(), texts: Map::new() };
    w.addrs.insert("@contract".into(), host_id.clone());

    let mut accounts: Vec<(String, Address)> = vec![];
    for a in plan["accounts"].as_array().unwrap() {
        let address = Address::generate(&env);
        let want = amount(&a["balance"]);
        if want > 0 {
            StellarAssetClient::new(&env, &native_id).mint(&address, &want);
        }
        assert_eq!(native.balance(&address), want);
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
    let mut ids: Vec<u32> = vec![];
    for p in plan["programs"].as_array().unwrap() {
        ids.push(w.host.add_program(&owner, &Bytes::from_slice(&env, &unhex(p.as_str().unwrap()))));
    }
    let main = *ids.last().unwrap();
    w.programs.insert("@contract".into(), w.host.program_address(&main).to_array());
    if let Some(named) = plan.get("names").and_then(|n| n.as_object()) {
        for (name, index) in named {
            w.programs.insert(name.clone(), w.host.program_address(&ids[index.as_u64().unwrap() as usize]).to_array());
        }
    }
    // même heure de départ que la machine de référence
    env.ledger().set_timestamp(1);

    let mut out: Vec<Value> = vec![];
    for s in plan["steps"].as_array().unwrap() {
        let mut t = Map::new();
        if let Some(r) = s.get("read") {
            let id = ids[r["program"].as_u64().unwrap() as usize];
            let key = w.word(&r["key"], &mut vec![]);
            let state = r["state"].as_u64().unwrap() as u32;
            let keyed = r["keyed"].as_bool().unwrap();
            if r["record"].as_bool().unwrap() && w.peek(id, state, keyed, &key, 0) == [0u8; 32] {
                t.insert("absent".into(), json!(true));
            } else {
                let raw: Vec<[u8; 32]> = r["offsets"].as_array().unwrap().iter().map(|o| w.peek(id, state, keyed, &key, o.as_u64().unwrap() as u32)).collect();
                for x in raw.iter() {
                    w.learn(x);
                }
                t.insert("words".into(), json!(raw.iter().map(|x| hex(x)).collect::<Vec<_>>()));
            }
        } else {
            let c = &s["call"];
            let id = ids[c["program"].as_u64().unwrap() as usize];
            let from = c["from"].as_str().unwrap();
            let caller = w.addrs[from].clone();
            if let Some(at) = c.get("at").and_then(|x| x.as_u64()) {
                assert!(at >= env.ledger().timestamp(), "le scénario remonte le temps");
                env.ledger().set_timestamp(at);
            }
            let mut cited = vec![];
            let mut args = vec![];
            for a in c["args"].as_array().unwrap() {
                args.extend_from_slice(&w.word(a, &mut cited));
            }
            // après les textes : les listes
            let mut blob = unhex(c["texts"].as_str().unwrap_or("0x"));
            for l in c["lists"].as_array().map(|x| x.as_slice()).unwrap_or(&[]) {
                let items = l["items"].as_array().unwrap();
                blob.extend_from_slice(&[0xfe, l["index"].as_u64().unwrap() as u8, (items.len() >> 8) as u8, items.len() as u8]);
                for item in items {
                    blob.extend_from_slice(&w.word(item, &mut cited));
                }
            }
            // les signataires autres que l'appelant cosignent : l'hôte exige leur autorisation
            let signers: Vec<&str> = c["signers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
            let mut cosigners = SVec::new(&env);
            for name in signers.iter().filter(|x| **x != from) {
                cosigners.push_back(w.addrs[*name].clone());
            }
            let mut addresses = SVec::new(&env);
            for a in cited {
                addresses.push_back(a);
            }
            let entry = c["entry"].as_u64().unwrap() as u32;
            let r = w.host.try_invoke(&caller, &id, &entry, &amount(&c["value"]), &Bytes::from_slice(&env, &args), &addresses, &cosigners, &Bytes::from_slice(&env, &blob));
            // coût de l'appel, tel que la machine le mesure (instructions modélisées)
            t.insert("cu".into(), json!(env.cost_estimate().resources().instructions));
            match r {
                Ok(Ok(v)) => {
                    // personne d'autre que l'appelant et les signataires de l'étape n'a eu à autoriser quoi que ce soit
                    for (who, _) in env.auths() {
                        assert!(who == caller || signers.iter().any(|n| w.addrs[*n] == who), "autorisation inattendue de {who:?}");
                    }
                    let v = v.to_array();
                    t.insert("ok".into(), json!(true));
                    t.insert("ret".into(), json!(hex(&v)));
                    let mut events = vec![];
                    let mut seen: Vec<[u8; 32]> = vec![v];
                    for e in env.events().all().filter_by_contract(&host_id).events() {
                        let ContractEventBody::V0(body) = &e.body;
                        let (Some(ScVal::Symbol(kind)), Some(ScVal::U32(program)), Some(ScVal::Bytes(topic)), ScVal::Bytes(data)) = (body.topics.first(), body.topics.get(1), body.topics.get(2), &body.data) else { continue };
                        if kind.to_utf8_string_lossy() != "pivot" || *program != id {
                            continue;
                        }
                        let words: Vec<[u8; 32]> = data.as_slice().chunks(32).map(|x| x.try_into().unwrap()).collect();
                        seen.extend(words.iter().copied());
                        events.push(json!({ "topic": hex(topic.as_slice()), "data": words.iter().map(|x| hex(x)).collect::<Vec<_>>() }));
                    }
                    t.insert("events".into(), json!(events));
                    for x in seen {
                        w.learn(&x);
                    }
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
            if c["silent"].as_bool().unwrap_or(false) {
                continue;
            }
        }
        let mut balances = Map::new();
        let mut b = Map::new();
        for (n, a) in accounts.iter() {
            b.insert(n.clone(), json!(native.balance(a).to_string()));
        }
        b.insert("@contract".into(), json!(w.host.native_balance(&main).to_string()));
        balances.insert("native".into(), Value::Object(b));
        for (tn, token) in tokens.iter() {
            let client = TokenClient::new(&env, token);
            let mut b = Map::new();
            for (n, a) in accounts.iter() {
                b.insert(n.clone(), json!(client.balance(a).to_string()));
            }
            b.insert("@contract".into(), json!(w.host.token_balance(&main, token).to_string()));
            balances.insert(tn.clone(), Value::Object(b));
        }
        t.insert("balances".into(), Value::Object(balances));
        out.push(Value::Object(t));
    }
    let mut names = Map::new();
    for (n, a) in w.addrs.iter() {
        names.insert(n.clone(), json!(hex(&w.host.word_of(a).to_array())));
    }
    for (n, word) in w.programs.iter() {
        names.insert(n.clone(), json!(hex(word)));
    }
    // ce que l'hôte détient réellement en natif : les commissions et les avoirs de tous les programmes
    let held: i128 = ids.iter().map(|id| w.host.native_balance(id)).sum::<i128>() + w.host.fees_accrued();
    assert_eq!(native.balance(&host_id), held, "l'hôte ne détient pas ce que ses comptes annoncent");
    let result = json!({ "steps": out, "addrs": names, "keys": w.keys, "texts": w.texts, "feesAccrued": w.host.fees_accrued().to_string() });
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&result).unwrap()).unwrap();
}
