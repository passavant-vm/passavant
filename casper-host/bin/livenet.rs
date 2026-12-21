// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
//! L'interpréteur Casper sur un vrai nœud, piloté ligne à ligne (JSON) par src/casper-anchor.ts.
//!
//! Environnement Odra « livenet » : le nœud, la chaîne et la clé viennent des variables
//! ODRA_CASPER_LIVENET_NODE_ADDRESS, _CHAIN_NAME, _SECRET_KEY_PATH, _EVENTS_URL.
//! Une ligne lue = une opération ; une ligne écrite = sa réponse.
//!   {"op":"deploy"}                               → {"address":"…"}
//!   {"op":"load","address":"…"}                   → {}
//!   {"op":"add_program","code":"0x…"}             → {"id":1}
//!   {"op":"invoke","id":1,"entry":0,"args":["0x…"],"blob":"0x…","value":"0","gas":"…"} → {"ok":true,"ret":"0x…"} | {"ok":false,"code":123}
//!   {"op":"peek","id":1,"state":0,"keyed":false,"key":"0x…"} → {"word":"0x…"}
//!   {"op":"cosign","id":1,"entry":0,"args":["0x…"],"blob":"0x…","caller":"0x…","value":"0","nonce":"0x…"} → {"record":"0x…"}
//!   {"op":"me"}                                   → {"word":"0x…"} (l'adresse de ce compte, vue par les programmes)
use odra::casper_types::bytesrepr::Bytes;
use odra::casper_types::{U256, U512};
use odra::host::{Deployer, HostRef, HostRefLoader};
use odra::prelude::*;
use odra::casper_types::bytesrepr::ToBytes;
use pivot_host_casper::pivot_host::{cosign_message, PivotHost, PivotHostHostRef, PivotHostInitArgs};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::str::FromStr;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn word(s: &str) -> U256 {
    U256::from_big_endian(&unhex(s))
}
fn hex(v: U256) -> String {
    let mut b = [0u8; 32];
    v.to_big_endian(&mut b);
    format!("0x{}", b.iter().map(|x| format!("{:02x}", x)).collect::<String>())
}

/// Arguments qu'un seul appel peut porter (limite du réseau : 2 048 octets en production, 1 024 sur le réseau local, enveloppe comprise).
const DIRECT: usize = 600;
const CHUNK: usize = 800;

fn stage(host: &mut PivotHostHostRef, data: &[u8]) {
    for (i, chunk) in data.chunks(CHUNK).enumerate() {
        host.stage(i == 0, Bytes::from(chunk.to_vec()));
    }
}

fn main() {
    let env = odra_casper_livenet_env::env();
    let mut host: Option<PivotHostHostRef> = None;
    // Lectures : par un client à part, refait dès qu'il a plus d'une seconde. Un client qui vit
    // longtemps garde ce qu'il a lu et ne voit pas les transactions des autres comptes.
    let mut reader: Option<(std::time::Instant, PivotHostHostRef)> = None;
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        if line.trim().is_empty() {
            continue;
        }
        let c: Value = serde_json::from_str(&line).unwrap();
        env.set_gas(c["gas"].as_str().and_then(|g| g.parse().ok()).unwrap_or(300_000_000_000u64));
        let out = match c["op"].as_str().unwrap() {
            "deploy" => {
                let h = PivotHost::deploy(&env, PivotHostInitArgs { fee: U512::zero() });
                let a = h.address().to_string();
                host = Some(h);
                json!({ "address": a })
            }
            "load" => {
                host = Some(PivotHost::load(&env, Address::from_str(c["address"].as_str().unwrap()).unwrap()));
                json!({})
            }
            "me" => json!({ "word": hex(host.as_ref().unwrap().word_of(env.caller())) }),
            "add_program" => {
                let h = host.as_mut().unwrap();
                let code = unhex(c["code"].as_str().unwrap());
                let id = if code.len() <= DIRECT {
                    h.add_program(Bytes::from(code))
                } else {
                    stage(h, &code);
                    h.add_program_staged()
                };
                json!({ "id": id })
            }
            "cosign" => {
                // ce compte cosigne un appel qu'un autre enverra : il signe lui-même ce que l'interpréteur recalculera
                let h = host.as_ref().unwrap();
                let args: Vec<U256> = c["args"].as_array().unwrap().iter().map(|x| word(x.as_str().unwrap())).collect();
                let nonce = unhex(c["nonce"].as_str().unwrap());
                let value = U256::from_dec_str(c["value"].as_str().unwrap_or("0")).unwrap();
                let message = cosign_message(&h.address().value(), c["id"].as_u64().unwrap() as u32, c["entry"].as_u64().unwrap() as u8, word(c["caller"].as_str().unwrap()), value, &nonce, &args, &unhex(c["blob"].as_str().unwrap_or("0x")));
                let me = env.caller();
                let mut rec = nonce.clone();
                rec.extend_from_slice(&env.public_key(&me).to_bytes().unwrap());
                rec.extend_from_slice(&env.sign_message(&Bytes::from(message), &me));
                let mut out = vec![0xff, (rec.len() >> 8) as u8, rec.len() as u8];
                out.extend_from_slice(&rec);
                json!({ "record": format!("0x{}", out.iter().map(|x| format!("{:02x}", x)).collect::<String>()) })
            }
            "peek" => {
                if reader.as_ref().map(|(at, _)| at.elapsed().as_millis() > 1000).unwrap_or(true) {
                    let fresh = odra_casper_livenet_env::env();
                    reader = Some((std::time::Instant::now(), PivotHost::load(&fresh, host.as_ref().unwrap().address())));
                }
                let h = &reader.as_ref().unwrap().1;
                json!({ "word": hex(h.peek(c["id"].as_u64().unwrap() as u32, c["state"].as_u64().unwrap() as u8, c["keyed"].as_bool().unwrap(), word(c["key"].as_str().unwrap()), 0)) })
            }
            "invoke" => {
                let args: Vec<U256> = c["args"].as_array().unwrap().iter().map(|x| word(x.as_str().unwrap())).collect();
                let value = U512::from_dec_str(c["value"].as_str().unwrap_or("0")).unwrap();
                let blob = unhex(c["blob"].as_str().unwrap_or("0x"));
                let (id, entry) = (c["id"].as_u64().unwrap() as u32, c["entry"].as_u64().unwrap() as u8);
                reader = None;
                let h = host.as_mut().unwrap();
                let r = if 32 * args.len() + blob.len() <= DIRECT {
                    h.with_tokens(value).try_invoke(id, entry, args, vec![], Bytes::from(blob))
                } else {
                    // trop gros pour un appel : déposé par morceaux, puis appelé
                    let mut data = vec![(args.len() >> 8) as u8, args.len() as u8];
                    for a in args.iter() {
                        let mut b = [0u8; 32];
                        a.to_big_endian(&mut b);
                        data.extend_from_slice(&b);
                    }
                    data.extend_from_slice(&blob);
                    stage(h, &data);
                    h.with_tokens(value).try_invoke_staged(id, entry, vec![])
                };
                match r {
                    Ok(v) => json!({ "ok": true, "ret": hex(v) }),
                    Err(e) => json!({ "ok": false, "code": e.code(), "detail": format!("{:?}", e) }),
                }
            }
            other => json!({ "error": format!("opération inconnue : {other}") }),
        };
        println!("{out}");
        std::io::stdout().flush().unwrap();
    }
}
