// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario (préparé par src/run-plan.ts) sur l'interpréteur Solana, dans une machine
// Solana locale (LiteSVM), et écrit la trace brute. Sans PIVOT_PLAN, le test ne fait rien.
//
// Deux réglages propres au banc d'essai, pour que les soldes soient comparables au lamport près :
// - le loyer est mis à zéro (sinon un compte de 100 lamports ne pourrait rien recevoir) ;
// - les frais de transaction sont payés par un compte à part (`payer`), jamais par l'appelant.
use base64::Engine;
use litesvm::LiteSVM;
use serde_json::{json, Map, Value};
use sha3::{Digest, Keccak256};
use solana_account::Account;
use solana_address::{address, Address};
use solana_clock::Clock;
use solana_instruction::{account_meta::AccountMeta, error::InstructionError, Instruction};
use solana_keypair::Keypair;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;
use std::collections::BTreeMap;

const SYSTEM: Address = address!("11111111111111111111111111111111");
const TOKEN: Address = address!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const BUDGET: Address = address!("ComputeBudget111111111111111111111111111111");
const STATE_HEAD: usize = 24;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    format!("0x{}", b.iter().map(|x| format!("{:02x}", x)).collect::<String>())
}
fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
fn u64_of(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}
/// Ajoute `n` à un mot de 256 bits (gros-boutiste).
fn add(word: [u8; 32], n: u64) -> [u8; 32] {
    let mut out = word;
    let mut carry = n as u128;
    for i in (0..32).rev() {
        let v = out[i] as u128 + (carry & 0xff);
        out[i] = v as u8;
        carry = (carry >> 8) + (v >> 8);
    }
    out
}

struct World {
    svm: LiteSVM,
    host: Address,
    payer: Keypair,
    config: Address,
    authority: Address,
    keys: BTreeMap<String, Keypair>,
    addrs: BTreeMap<String, Address>,
    /// (code, état) de chaque programme pivot déposé
    programs: Vec<(Address, Address)>,
    key_words: Map<String, Value>,
    rest: Vec<AccountMeta>,
    /// programmes que le scénario désigne par leur adresse (un programme peut en appeler un autre)
    named: Vec<usize>,
    /// textes longs rencontrés : mot → octets (hex)
    texts: Map<String, Value>,
}

impl World {
    fn send(&mut self, ixs: &[Instruction], extra: &[&Keypair]) -> litesvm::types::TransactionResult {
        self.svm.expire_blockhash();
        let mut signers: Vec<&Keypair> = vec![&self.payer];
        signers.extend(extra.iter().copied());
        let tx = Transaction::new_signed_with_payer(ixs, Some(&self.payer.pubkey()), &signers, self.svm.latest_blockhash());
        self.svm.send_transaction(tx)
    }

    /// Valeur du plan → mot, pour le programme `program`.
    fn word(&mut self, v: &Value, program: usize) -> [u8; 32] {
        if let Some(w) = v.get("w") {
            return unhex(w.as_str().unwrap()).try_into().unwrap();
        }
        // essais de cloisonnement : keccak de morceaux mis bout à bout, octets bruts (`hex`) ou valeurs.
        // Sert à viser un emplacement qui dépend d'une adresse que seul ce banc connaît (un mint).
        if let Some(parts) = v.get("hash").and_then(|x| x.as_array()) {
            let mut data = vec![];
            for p in parts {
                match p.get("hex") {
                    Some(h) => data.extend_from_slice(&unhex(h.as_str().unwrap())),
                    None => data.extend_from_slice(&self.word(p, program)),
                }
            }
            return keccak(&[&data]);
        }
        if let Some(a) = v.get("a") {
            return match a.as_str().unwrap() {
                "@0" => [0u8; 32],
                "@contract" => self.programs[program].1.to_bytes(),
                name => self.addrs.get(name).unwrap_or_else(|| panic!("nom {name} inconnu")).to_bytes(),
            };
        }
        let mut data = vec![];
        for p in v["k"].as_array().unwrap() {
            data.extend_from_slice(&self.word(p, program));
        }
        let k = keccak(&[&data]);
        self.key_words.insert(v["id"].as_str().unwrap().to_string(), json!(hex(&k)));
        k
    }

    /// Si ce mot désigne un texte long rangé dans l'état du programme, note son contenu.
    fn learn(&mut self, program: usize, w: &[u8]) {
        if w.len() != 32 || w[31] != 0xff {
            return;
        }
        let slot = keccak(&[&0u32.to_be_bytes(), &[255u8], &[1u8], w]);
        let head = self.peek(program, slot);
        let n = u64::from_be_bytes(head[24..32].try_into().unwrap()) as usize;
        if n == 0 || n > 1024 || head[..24] != [0u8; 24] {
            return;
        }
        let mut bytes = vec![];
        for i in 0..(n + 31) / 32 {
            bytes.extend_from_slice(&self.peek(program, add(slot, 1 + i as u64)));
        }
        bytes.truncate(n);
        self.texts.insert(hex(w), json!(hex(&bytes)));
    }

    /// Solde d'un jeton tenu par le programme, dans la table qui suit l'état.
    fn token_held(&self, program: usize, mint: &[u8]) -> [u8; 32] {
        let d = self.svm.get_account(&self.programs[program].1).unwrap().data;
        let states = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
        let tokens = u32::from_le_bytes(d[20..24].try_into().unwrap()) as usize;
        let base = STATE_HEAD + states * 64;
        for i in 0..tokens {
            let at = base + i * 64;
            if at + 64 <= d.len() && &d[at..at + 32] == mint {
                return d[at + 32..at + 64].try_into().unwrap();
            }
        }
        [0u8; 32]
    }

    /// Lit un mot de l'état d'un programme, directement dans son compte.
    fn peek(&self, program: usize, slot: [u8; 32]) -> [u8; 32] {
        let d = self.svm.get_account(&self.programs[program].1).unwrap().data;
        let n = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
        for i in 0..n {
            let at = STATE_HEAD + i * 64;
            if d[at..at + 32] == slot {
                return d[at + 32..at + 64].try_into().unwrap();
            }
        }
        [0u8; 32]
    }

    fn token_amount(&self, account: &Address) -> u64 {
        self.svm.get_account(account).map(|a| u64::from_le_bytes(a.data[64..72].try_into().unwrap())).unwrap_or(0)
    }
}

fn mint_data(decimals: u8) -> Vec<u8> {
    let mut d = vec![0u8; 82];
    d[44] = decimals;
    d[45] = 1;
    d
}
fn token_data(mint: &Address, owner: &Address, amount: u64) -> Vec<u8> {
    let mut d = vec![0u8; 165];
    d[0..32].copy_from_slice(&mint.to_bytes());
    d[32..64].copy_from_slice(&owner.to_bytes());
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1;
    d
}

#[test]
fn scenario() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();
    let mut svm = LiteSVM::new();
    let mut rent: Rent = svm.get_sysvar();
    rent.lamports_per_byte = 0;
    svm.set_sysvar(&rent);
    let host = Keypair::new().pubkey();
    svm.add_program_from_file(host, std::env::var("PIVOT_SOLANA_SO").unwrap()).unwrap();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    let (config, _) = Address::find_program_address(&[b"config"], &host);
    let (authority, _) = Address::find_program_address(&[b"authority"], &host);
    let mut w = World { svm, host, payer, config, authority, keys: BTreeMap::new(), addrs: BTreeMap::new(), programs: vec![], key_words: Map::new(), rest: vec![], named: vec![], texts: Map::new() };

    // essais de cloisonnement : un tiers a versé des lamports aux adresses (connues d'avance) que
    // l'hôte va créer ; l'initialisation et les dépôts de programmes doivent réussir quand même
    let prefund = plan.get("prefund").and_then(|x| x.as_bool()).unwrap_or(false);
    if prefund {
        w.svm.airdrop(&config, 1_000_000).unwrap();
    }
    let fee = u64_of(&plan["fee"]);
    let mut data = vec![0u8];
    data.extend_from_slice(&fee.to_le_bytes());
    let ix = Instruction { program_id: host, accounts: vec![AccountMeta::new(config, false), AccountMeta::new(w.payer.pubkey(), true), AccountMeta::new_readonly(SYSTEM, false)], data };
    w.send(&[ix], &[]).unwrap();

    // comptes : exactement le solde natif voulu par le scénario
    let mut accounts: Vec<String> = vec![];
    for a in plan["accounts"].as_array().unwrap() {
        let name = a["name"].as_str().unwrap().to_string();
        let kp = Keypair::new();
        let lamports = u64_of(&a["balance"]);
        if lamports > 0 {
            w.svm.set_account(kp.pubkey(), Account { lamports, data: vec![], owner: SYSTEM, executable: false, rent_epoch: 0 }).unwrap();
        }
        w.rest.push(AccountMeta::new(kp.pubkey(), false));
        w.addrs.insert(name.clone(), kp.pubkey());
        w.keys.insert(name.clone(), kp);
        accounts.push(name);
    }
    // jetons SPL : un mint par jeton, un compte de jetons par (compte, jeton) et un pour l'hôte
    let mut tokens: Vec<(String, Address, BTreeMap<String, Address>)> = vec![];
    for t in plan["tokens"].as_array().unwrap() {
        let name = t["name"].as_str().unwrap().to_string();
        let mint = Keypair::new().pubkey();
        w.svm.set_account(mint, Account { lamports: 1_000_000, data: mint_data(9), owner: TOKEN, executable: false, rent_epoch: 0 }).unwrap();
        w.rest.push(AccountMeta::new_readonly(mint, false));
        let mut holders = BTreeMap::new();
        let mut owners: Vec<(String, Address)> = accounts.iter().map(|n| (n.clone(), w.addrs[n])).collect();
        owners.push(("@contract".into(), w.authority));
        for (owner_name, owner) in owners {
            let amount = t["holders"].as_array().unwrap().iter().find(|h| h["name"].as_str().unwrap() == owner_name).map(|h| u64_of(&h["amount"])).unwrap_or(0);
            let ta = Keypair::new().pubkey();
            w.svm.set_account(ta, Account { lamports: 1_000_000, data: token_data(&mint, &owner, amount), owner: TOKEN, executable: false, rent_epoch: 0 }).unwrap();
            w.rest.push(AccountMeta::new(ta, false));
            holders.insert(owner_name, ta);
        }
        w.addrs.insert(name.clone(), mint);
        tokens.push((name, mint, holders));
    }
    // dépôt des programmes pivot, par morceaux (un programme peut dépasser la taille d'une transaction)
    for (i, p) in plan["programs"].as_array().unwrap().iter().enumerate() {
        let id = (i as u32 + 1).to_le_bytes();
        let (code, _) = Address::find_program_address(&[b"program", &id], &host);
        let (state, _) = Address::find_program_address(&[b"state", &id], &host);
        let bytes = unhex(p.as_str().unwrap());
        if prefund {
            w.svm.airdrop(&code, 1_000_000).unwrap();
            w.svm.airdrop(&state, 1_000_000).unwrap();
        }
        let mut chunks = bytes.chunks(700);
        let mut data = vec![1u8, (bytes.len() >> 8) as u8, bytes.len() as u8];
        data.extend_from_slice(chunks.next().unwrap());
        let ix = Instruction { program_id: host, accounts: vec![AccountMeta::new(config, false), AccountMeta::new(code, false), AccountMeta::new(state, false), AccountMeta::new(w.payer.pubkey(), true), AccountMeta::new_readonly(SYSTEM, false)], data };
        w.send(&[ix], &[]).unwrap();
        for chunk in chunks {
            let mut data = vec![5u8];
            data.extend_from_slice(chunk);
            let ix = Instruction { program_id: host, accounts: vec![AccountMeta::new(code, false), AccountMeta::new(w.payer.pubkey(), true), AccountMeta::new_readonly(SYSTEM, false)], data };
            w.send(&[ix], &[]).unwrap();
        }
        w.programs.push((code, state));
    }
    let main = w.programs.len() - 1;
    let mut clock: Clock = w.svm.get_sysvar();
    clock.unix_timestamp = 1;
    w.svm.set_sysvar(&clock);

    // un programme nommé est désigné par l'adresse de son compte d'état
    if let Some(named) = plan.get("names").and_then(|n| n.as_object()) {
        for (name, index) in named {
            let i = index.as_u64().unwrap() as usize;
            w.addrs.insert(name.clone(), w.programs[i].1);
            w.named.push(i);
        }
    }

    let mut out: Vec<Value> = vec![];
    for s in plan["steps"].as_array().unwrap() {
        let mut t = Map::new();
        if let Some(r) = s.get("read") {
            let p = r["program"].as_u64().unwrap() as usize;
            let key = w.word(&r["key"], p);
            let id = (p as u32 + 1).to_be_bytes();
            let logical = keccak(&[&id, &[r["state"].as_u64().unwrap() as u8], &[r["keyed"].as_bool().unwrap() as u8], &key]);
            // même clé que `cell_of` : keccak(id || emplacement logique), décalage compris
            let phys = |o: u64| keccak(&[&id, &add(logical, o)]);
            if r["record"].as_bool().unwrap() && w.peek(p, phys(0)) == [0u8; 32] {
                t.insert("absent".into(), json!(true));
            } else {
                let raw: Vec<[u8; 32]> = r["offsets"].as_array().unwrap().iter().map(|o| w.peek(p, phys(o.as_u64().unwrap()))).collect();
                for x in raw.iter() {
                    w.learn(p, x);
                }
                let words: Vec<String> = raw.iter().map(|x| hex(x)).collect();
                t.insert("words".into(), json!(words));
            }
        } else {
            let c = &s["call"];
            let p = c["program"].as_u64().unwrap() as usize;
            if let Some(at) = c.get("at").and_then(|x| x.as_i64()) {
                let mut clock: Clock = w.svm.get_sysvar();
                assert!(at >= clock.unix_timestamp, "le scénario remonte le temps");
                clock.unix_timestamp = at;
                w.svm.set_sysvar(&clock);
            }
            let from = c["from"].as_str().unwrap().to_string();
            let args = c["args"].as_array().unwrap();
            let mut data = vec![2u8, c["entry"].as_u64().unwrap() as u8];
            data.extend_from_slice(&u64_of(&c["value"]).to_le_bytes());
            data.push(args.len() as u8);
            for a in args {
                let word = w.word(a, p);
                data.extend_from_slice(&word);
            }
            // textes longs passés en arguments, à la suite des mots
            data.extend_from_slice(&unhex(c["texts"].as_str().unwrap_or("0x")));
            // puis les listes : 0xFE, rang de l'argument, nombre d'éléments (2 octets), un mot par élément
            for l in c["lists"].as_array().map(|x| x.as_slice()).unwrap_or(&[]) {
                let items = l["items"].as_array().unwrap();
                data.extend_from_slice(&[0xfe, l["index"].as_u64().unwrap() as u8, (items.len() >> 8) as u8, items.len() as u8]);
                for item in items {
                    let word = w.word(item, p);
                    data.extend_from_slice(&word);
                }
            }
            // cosignataires : ils signent la transaction, et leur compte est marqué signataire
            let cosigners: Vec<Keypair> = c["signers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).filter(|x| *x != from).map(|x| w.keys[x].insecure_clone()).collect();
            let caller = w.keys[&from].insecure_clone();
            let (code, state) = w.programs[p];
            let mut metas = vec![
                AccountMeta::new(config, false),
                AccountMeta::new_readonly(code, false),
                AccountMeta::new(state, false),
                AccountMeta::new(caller.pubkey(), true),
                AccountMeta::new(w.payer.pubkey(), true),
                AccountMeta::new_readonly(SYSTEM, false),
                AccountMeta::new_readonly(TOKEN, false),
                // essais de cloisonnement : `authority` nomme un compte du scénario fourni À LA PLACE du
                // PDA de l'hôte (substitution de compte) ; l'interpréteur doit le refuser
                AccountMeta::new_readonly(c.get("authority").and_then(|x| x.as_str()).map(|n| w.addrs[n]).unwrap_or(authority), false),
            ];
            metas.extend(w.rest.iter().filter(|m| m.pubkey != caller.pubkey()).cloned().map(|mut m| {
                m.is_signer = cosigners.iter().any(|k| k.pubkey() == m.pubkey);
                m
            }));
            // comptes (code, état) des programmes que celui-ci peut appeler
            for &i in w.named.iter().filter(|&&i| i != p) {
                metas.push(AccountMeta::new_readonly(w.programs[i].0, false));
                metas.push(AccountMeta::new(w.programs[i].1, false));
            }
            let mut budget = vec![2u8];
            budget.extend_from_slice(&1_400_000u32.to_le_bytes());
            let ixs = [Instruction { program_id: BUDGET, accounts: vec![], data: budget }, Instruction { program_id: host, accounts: metas, data }];
            let mut keys: Vec<&Keypair> = vec![&caller];
            keys.extend(cosigners.iter());
            match w.send(&ixs, &keys) {
                Ok(meta) => {
                    t.insert("ok".into(), json!(true));
                    t.insert("ret".into(), json!(hex(&meta.return_data.data)));
                    w.learn(p, &meta.return_data.data);
                    t.insert("cu".into(), json!(meta.compute_units_consumed));
                    let mut events = vec![];
                    for line in meta.logs.iter() {
                        let Some(rest) = line.strip_prefix("Program data: ") else { continue };
                        let f: Vec<Vec<u8>> = rest.split(' ').map(|x| base64::engine::general_purpose::STANDARD.decode(x).unwrap()).collect();
                        if f.len() != 3 || f[0].len() != 32 || f[1] != (p as u32 + 1).to_le_bytes() {
                            continue;
                        }
                        for x in f[2].chunks(32) {
                            w.learn(p, x);
                        }
                        events.push(json!({ "topic": hex(&f[0]), "data": f[2].chunks(32).map(hex).collect::<Vec<_>>() }));
                    }
                    t.insert("events".into(), json!(events));
                }
                Err(e) => {
                    t.insert("ok".into(), json!(false));
                    t.insert("cu".into(), json!(e.meta.compute_units_consumed));
                    if let TransactionError::InstructionError(_, InstructionError::Custom(code)) = e.err {
                        t.insert("code".into(), json!(code));
                    }
                    t.insert("detail".into(), json!(format!("{:?} | {}", e.err, e.meta.logs.join(" / "))));
                }
            }
            if c["silent"].as_bool().unwrap_or(false) {
                continue;
            }
        }
        let state = w.svm.get_account(&w.programs[main].1).unwrap();
        let mut native = Map::new();
        for n in accounts.iter() {
            native.insert(n.clone(), json!(w.svm.get_balance(&w.addrs[n]).unwrap_or(0).to_string()));
        }
        native.insert("@contract".into(), json!(u64::from_le_bytes(state.data[8..16].try_into().unwrap()).to_string()));
        let mut balances = Map::new();
        balances.insert("native".into(), Value::Object(native));
        for (tn, mint, holders) in tokens.iter() {
            let mut b = Map::new();
            for n in accounts.iter() {
                b.insert(n.clone(), json!(w.token_amount(&holders[n]).to_string()));
            }
            // la part du programme : table des jetons en fin de compte, pas la table d'état
            let held = w.token_held(main, &mint.to_bytes());
            b.insert("@contract".into(), json!(u128::from_be_bytes(held[16..32].try_into().unwrap()).to_string()));
            // ce que l'hôte détient vraiment pour tous ses programmes (compte de jetons du PDA `authority`)
            b.insert("@authority".into(), json!(w.token_amount(&holders["@contract"]).to_string()));
            balances.insert(tn.clone(), Value::Object(b));
        }
        t.insert("balances".into(), Value::Object(balances));
        out.push(Value::Object(t));
    }
    let mut names = Map::new();
    for (n, a) in w.addrs.iter() {
        names.insert(n.clone(), json!(hex(&a.to_bytes())));
    }
    names.insert("@contract".into(), json!(hex(&w.programs[main].1.to_bytes())));
    let config_data = w.svm.get_account(&config).unwrap().data;
    let fees = u64::from_le_bytes(config_data[41..49].try_into().unwrap());
    let result = json!({ "steps": out, "addrs": names, "keys": w.key_words, "texts": w.texts, "feesAccrued": fees.to_string() });
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&result).unwrap()).unwrap();
}
