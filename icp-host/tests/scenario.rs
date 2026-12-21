// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Joue un scénario (préparé par src/run-icp.ts, au format de src/run-plan.ts) sur l'interpréteur
// Internet Computer et écrit la trace brute. Sans PIVOT_PLAN, le test `scenario` ne fait rien.
//
// Le canister compilé en wasm (celui qu'on installerait) est exécuté par PocketIC : le serveur
// `pocket-ic` de DFINITY, qui contient la vraie couche d'exécution du protocole (messages, appels
// asynchrones entre canisters, annulation de l'état sur `trap`, compteur d'instructions, cycles),
// sans consensus ni réseau. Son binaire est donné par POCKET_IC_BIN.
//
// Ce que le banc ajoute, et qui n'est PAS le réseau :
// - les grands livres (monnaie native et jetons) sont le canister d'essai `test-ledger/` (ICRC-1 et
//   ICRC-2 minimal), pas ceux de DFINITY ; ses frais de transfert sont nuls dans les scénarios
//   (la référence ne connaît pas de frais), non nuls dans le test `ledger_fees` ;
// - le banc tient le rôle de chaque compte : avant un appel, l'appelant autorise l'hôte
//   (`icrc2_approve`) et dépose (`deposit`) la valeur et la commission, ainsi que tous ses jetons ;
//   après l'appel il retire (`withdraw`) ce qui reste dans sa bourse ;
// - l'heure : PocketIC refuse une heure antérieure au 6 mai 2021, et un scénario commence à
//   l'heure 1. L'hôte est donc installé avec `time_origin` = cette date : les programmes voient
//   l'heure du protocole moins l'origine.
use candid::{decode_one, encode_args, encode_one, CandidType, Nat, Principal};
use ed25519_dalek::{Signer, SigningKey};
use pivot_host_icp::pivot_host::{cosign_message, principal_of_key, principal_word, sha256, Account, InitArgs, InvokeArgs, InvokeResult, LedgerInfo, Word};
use pocket_ic::{PocketIc, PocketIcBuilder, Time};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Plus petite heure que PocketIC accepte (6 mai 2021, 19:17:10 UTC), en secondes.
const ORIGIN: u64 = 1_620_328_630;
/// Cycles donnés à chaque canister (assez pour ne jamais en manquer pendant un essai).
const CYCLES: u128 = 1_000_000_000_000_000;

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
fn nat(n: &Nat) -> u128 {
    u128::try_from(&n.0).unwrap()
}
fn blob(w: &Word) -> ByteBuf {
    ByteBuf::from(w.to_vec())
}

/// Arguments d'installation du grand livre d'essai (test-ledger/src/lib.rs).
#[derive(CandidType)]
struct LedgerInit {
    decimals: u8,
    fee: Nat,
    balances: Vec<(Principal, Nat)>,
}

#[derive(CandidType)]
struct ApproveArgs {
    from_subaccount: Option<ByteBuf>,
    spender: Account,
    amount: Nat,
    expected_allowance: Option<Nat>,
    expires_at: Option<u64>,
    fee: Option<Nat>,
    memo: Option<ByteBuf>,
    created_at_time: Option<u64>,
}

fn wasm_file(var: &str, name: &str) -> Vec<u8> {
    let file = std::env::var(var).ok().filter(|f| !f.is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/wasm32-unknown-unknown/release").join(name));
    std::fs::read(&file).unwrap_or_else(|e| panic!("{} : {e} — compiler d'abord : cargo build --target wasm32-unknown-unknown --release -p pivot_host_icp -p pivot_test_ledger --lib", file.display()))
}

/// Résultat d'un `invoke` réussi.
struct Done {
    result: InvokeResult,
    /// cycles brûlés par le canister hôte pour cet appel
    cycles: u128,
}

/// Le serveur PocketIC, lancé pour ce test et arrêté avec lui. (Le client sait le lancer lui-même,
/// mais il le laisse alors vivre une minute de plus, en gardant ouverte la sortie du test.)
struct Server {
    process: std::process::Child,
    url: url::Url,
}

impl Server {
    fn start() -> Server {
        let bin = std::env::var_os("POCKET_IC_BIN").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".cache/pivot-tools/pocketic/pocket-ic"));
        assert!(bin.exists(), "serveur PocketIC introuvable : {} (POCKET_IC_BIN)", bin.display());
        let port_file = std::env::temp_dir().join(format!("pivot-icp-{}-{:?}.port", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_file(&port_file);
        let process = std::process::Command::new(&bin).arg("--ttl").arg("30").arg("--port-file").arg(&port_file).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap_or_else(|e| panic!("{} : {e}", bin.display()));
        let started = std::time::Instant::now();
        loop {
            if let Ok(port) = std::fs::read_to_string(&port_file) {
                if port.ends_with('\n') {
                    let _ = std::fs::remove_file(&port_file);
                    return Server { process, url: format!("http://127.0.0.1:{}/", port.trim()).parse().unwrap() };
                }
            }
            assert!(started.elapsed().as_secs() < 60, "le serveur PocketIC ne démarre pas");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

struct World {
    // (l'instance est rendue avant l'arrêt du serveur : les champs sont détruits dans cet ordre)
    pic: PocketIc,
    _server: Server,
    host: Principal,
    owner: Principal,
    /// grand livre natif
    native: Principal,
    ledger_wasm: Vec<u8>,
    host_wasm_len: usize,
    /// heure du scénario, en secondes
    now: u64,
    addrs: BTreeMap<String, Principal>,
    signing: BTreeMap<String, SigningKey>,
    /// noms désignant un programme (« @contract », un voisin nommé) → son adresse de programme
    programs: BTreeMap<String, Word>,
    keys: Map<String, Value>,
    /// textes longs rencontrés : mot → octets (hex)
    texts: Map<String, Value>,
    /// plus grands coûts observés d'un `invoke` réussi
    instructions_max: u64,
    cycles_max: u128,
}

impl World {
    fn update<T: CandidType + for<'a> Deserialize<'a>>(&self, canister: Principal, who: Principal, method: &str, args: Vec<u8>) -> Result<T, String> {
        let out = self.pic.update_call(canister, who, method, args).map_err(|e| e.reject_message)?;
        Ok(decode_one(&out).unwrap_or_else(|e| panic!("réponse de {method} illisible : {e}")))
    }

    fn query<T: CandidType + for<'a> Deserialize<'a>>(&self, canister: Principal, method: &str, args: Vec<u8>) -> T {
        let out = self.pic.query_call(canister, Principal::anonymous(), method, args).unwrap_or_else(|e| panic!("la lecture {method} a échoué : {}", e.reject_message));
        decode_one(&out).unwrap_or_else(|e| panic!("réponse de {method} illisible : {e}"))
    }

    /// Installe un grand livre d'essai et l'inscrit auprès de l'hôte (qui lit ses décimales et ses frais).
    fn ledger(&self, decimals: u8, fee: u128, balances: Vec<(Principal, u128)>) -> Principal {
        let id = self.pic.create_canister_with_settings(Some(self.owner), None);
        self.pic.add_cycles(id, CYCLES);
        let init = LedgerInit { decimals, fee: Nat::from(fee), balances: balances.into_iter().map(|(p, n)| (p, Nat::from(n))).collect() };
        self.pic.install_canister(id, self.ledger_wasm.clone(), encode_one(init).unwrap(), Some(self.owner));
        id
    }

    fn register(&self, ledger: Principal) -> LedgerInfo {
        self.update(self.host, self.owner, "register_token", encode_one(ledger).unwrap()).unwrap()
    }

    fn balance(&self, ledger: Principal, who: Principal) -> u128 {
        nat(&self.query::<Nat>(ledger, "icrc1_balance_of", encode_one(Account { owner: who, subaccount: None }).unwrap()))
    }

    fn purse(&self, ledger: Principal, who: Principal) -> u128 {
        nat(&self.query::<Nat>(self.host, "purse", encode_args((ledger, who)).unwrap()))
    }

    /// Ce que fait un compte pour alimenter sa bourse : autoriser l'hôte auprès du grand livre, puis `deposit`.
    fn deposit(&self, ledger: Principal, who: Principal, amount: u128, ledger_fee: u128) -> Result<u128, String> {
        let approve = ApproveArgs { from_subaccount: None, spender: Account { owner: self.host, subaccount: None }, amount: Nat::from(amount + ledger_fee), expected_allowance: None, expires_at: None, fee: None, memo: None, created_at_time: None };
        // (le grand livre d'essai et l'hôte rendent tous deux `variant { Ok : nat; Err : … }` ; seul le texte de l'erreur sert ici)
        let approved: Result<Nat, ApproveErr> = self.update(ledger, who, "icrc2_approve", encode_one(approve).unwrap())?;
        approved.map_err(|e| format!("icrc2_approve : {e:?}"))?;
        let r: Result<Nat, String> = self.update(self.host, who, "deposit", encode_args((ledger, Nat::from(amount))).unwrap())?;
        r.map(|n| nat(&n))
    }

    fn withdraw(&self, ledger: Principal, who: Principal, amount: u128) -> Result<u128, String> {
        let r: Result<Nat, String> = self.update(self.host, who, "withdraw", encode_args((ledger, Nat::from(amount))).unwrap())?;
        r.map(|n| nat(&n))
    }

    fn peek(&self, id: u32, state: u8, keyed: bool, key: Word, offset: u32) -> Word {
        word32(&self.query::<ByteBuf>(self.host, "peek", encode_args((id, state, keyed, blob(&key), offset)).unwrap()))
    }

    fn program_address(&self, id: u32) -> Word {
        word32(&self.query::<ByteBuf>(self.host, "program_address", encode_one(id).unwrap()))
    }

    fn native_balance(&self, id: u32) -> u128 {
        nat(&self.query::<Nat>(self.host, "native_balance", encode_one(id).unwrap()))
    }

    fn token_balance(&self, id: u32, token: Principal) -> u128 {
        nat(&self.query::<Nat>(self.host, "token_balance", encode_args((id, token)).unwrap()))
    }

    fn fees_accrued(&self) -> u128 {
        nat(&self.query::<Nat>(self.host, "fees_accrued", encode_args(()).unwrap()))
    }

    fn add_program(&self, code: &[u8]) -> Result<u32, String> {
        self.update(self.host, self.owner, "add_program", encode_one(ByteBuf::from(code.to_vec())).unwrap())
    }

    /// Un `invoke` tel qu'un client l'envoie. Rend aussi la taille du message (arguments Candid).
    fn invoke(&mut self, who: Principal, value: u128, id: u32, entry: u8, args: &[Word], accounts: &[Principal], texts: &[u8]) -> (usize, Result<Done, String>) {
        let a = InvokeArgs { id, entry, args: args.iter().map(blob).collect(), accounts: accounts.to_vec(), texts: ByteBuf::from(texts.to_vec()), value: Nat::from(value) };
        let input = encode_one(a).unwrap();
        let size = input.len();
        let before = self.pic.cycle_balance(self.host);
        let r: Result<InvokeResult, String> = self.update(self.host, who, "invoke", input);
        let cycles = before.saturating_sub(self.pic.cycle_balance(self.host));
        (
            size,
            r.map(|result| {
                self.instructions_max = self.instructions_max.max(result.instructions);
                self.cycles_max = self.cycles_max.max(cycles);
                Done { result, cycles }
            }),
        )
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
    fn word(&mut self, v: &Value, cited: &mut Vec<Principal>) -> Word {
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
            let id = *self.addrs.get(name).unwrap_or_else(|| panic!("nom {name} inconnu"));
            cited.push(id);
            return principal_word(&id);
        }
        let parts: Vec<ByteBuf> = v["k"].as_array().unwrap().iter().map(|p| blob(&self.word(p, cited))).collect();
        let k = word32(&self.query::<ByteBuf>(self.host, "hash_words", encode_one(parts).unwrap()));
        self.keys.insert(v["id"].as_str().unwrap().to_string(), json!(hex(&k)));
        k
    }

    fn set_time(&mut self, at: u64) {
        assert!(at >= self.now, "le scénario remonte le temps");
        if at > self.now {
            self.pic.set_time(Time::from_nanos_since_unix_epoch((ORIGIN + at) * 1_000_000_000));
            // un tour à vide : le protocole facture ici la mémoire occupée pendant le temps écoulé, pas dans la mesure de l'appel suivant
            self.pic.tick();
            self.now = at;
        }
    }
}

/// Clé ed25519 d'un compte nommé (dérivée de son nom) et son principal auto-authentifié.
fn account_key(name: &str) -> (SigningKey, Principal) {
    let key = SigningKey::from_bytes(&sha256(format!("pivot-test-key:{name}").as_bytes()));
    let id = principal_of_key(&key.verifying_key().to_bytes());
    (key, id)
}

/// Erreur d'`icrc2_approve` : seul son texte sert au banc.
#[derive(CandidType, Deserialize, Debug)]
enum ApproveErr {
    BadFee { expected_fee: Nat },
    InsufficientFunds { balance: Nat },
    AllowanceChanged { current_allowance: Nat },
    Expired { ledger_time: u64 },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

/// Un monde neuf : PocketIC (un sous-réseau d'applications, où les cycles sont facturés), le grand
/// livre natif avec les soldes donnés et les frais `ledger_fee`, l'hôte installé par `owner`.
fn world(fee: u128, ledger_fee: u128, native_balances: Vec<(Principal, u128)>) -> World {
    let server = Server::start();
    let pic = PocketIcBuilder::new().with_server_url(server.url.clone()).with_application_subnet().with_initial_time(Time::from_nanos_since_unix_epoch((ORIGIN + 1) * 1_000_000_000)).build();
    let owner = account_key("owner").1;
    let host_wasm = wasm_file("PIVOT_ICP_WASM", "pivot_host_icp.wasm");
    let host = pic.create_canister_with_settings(Some(owner), None);
    pic.add_cycles(host, CYCLES);
    let mut w = World {
        pic,
        _server: server,
        host,
        owner,
        native: Principal::anonymous(),
        ledger_wasm: wasm_file("PIVOT_ICP_LEDGER_WASM", "pivot_test_ledger.wasm"),
        host_wasm_len: host_wasm.len(),
        now: 1,
        addrs: BTreeMap::new(),
        signing: BTreeMap::new(),
        programs: BTreeMap::new(),
        keys: Map::new(),
        texts: Map::new(),
        instructions_max: 0,
        cycles_max: 0,
    };
    w.native = w.ledger(8, ledger_fee, native_balances);
    w.pic.install_canister(host, host_wasm, encode_one(InitArgs { fee: Nat::from(fee), native_ledger: w.native, time_origin: ORIGIN }).unwrap(), Some(owner));
    let info = w.register(w.native);
    assert_eq!((info.decimals, nat(&info.fee)), (8, ledger_fee));
    w.addrs.insert("@contract".into(), host);
    w
}

#[test]
fn scenario() {
    let Ok(plan_file) = std::env::var("PIVOT_PLAN") else { return };
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(plan_file).unwrap()).unwrap();
    let fee = dec(&plan["fee"]);

    // tout compte du scénario est le principal auto-authentifié d'une clé ed25519 : c'est ce qu'est
    // un utilisateur sur Internet Computer, et c'est ce qui lui permet de cosigner
    let mut names: Vec<(String, Principal, u128)> = vec![];
    let mut signing = BTreeMap::new();
    for a in plan["accounts"].as_array().unwrap() {
        let name = a["name"].as_str().unwrap().to_string();
        let (key, id) = account_key(&name);
        signing.insert(name.clone(), key);
        names.push((name, id, dec(&a["balance"])));
    }
    let mut w = world(fee, 0, names.iter().map(|(_, id, n)| (*id, *n)).collect());
    w.signing = signing;
    for (name, id, _) in names.iter() {
        w.addrs.insert(name.clone(), *id);
    }
    let accounts: Vec<(String, Principal)> = names.iter().map(|(n, id, _)| (n.clone(), *id)).collect();
    let host = w.host;
    let native = w.native;

    let mut tokens: Vec<(String, Principal)> = vec![];
    for t in plan["tokens"].as_array().unwrap() {
        let name = t["name"].as_str().unwrap().to_string();
        let holders = t["holders"].as_array().unwrap().iter().map(|h| (w.addrs[h["name"].as_str().unwrap()], dec(&h["amount"]))).collect();
        let id = w.ledger(9, 0, holders);
        // l'hôte lit les décimales et les frais du jeton (deux appels entre canisters)
        w.register(id);
        w.addrs.insert(name.clone(), id);
        tokens.push((name, id));
    }
    let mut ids: Vec<u32> = vec![];
    for p in plan["programs"].as_array().unwrap() {
        ids.push(w.add_program(&unhex(p.as_str().unwrap())).unwrap());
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
    let host_word = principal_word(&host);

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
            let caller = w.addrs[from];
            if let Some(at) = c.get("at").and_then(|x| x.as_u64()) {
                w.set_time(at);
            }
            let mut cited = vec![];
            let args: Vec<Word> = c["args"].as_array().unwrap().iter().map(|a| w.word(a, &mut cited)).collect();
            let signers: Vec<&str> = c["signers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
            let value = dec(&c["value"]);
            let entry = c["entry"].as_u64().unwrap() as u8;
            // après les textes : les listes, puis une cosignature par signataire autre que l'appelant
            let mut texts = unhex(c["texts"].as_str().unwrap_or("0x"));
            for l in c["lists"].as_array().map(|x| x.as_slice()).unwrap_or(&[]) {
                let items = l["items"].as_array().unwrap();
                texts.extend_from_slice(&[0xfe, l["index"].as_u64().unwrap() as u8, (items.len() >> 8) as u8, items.len() as u8]);
                for item in items {
                    texts.extend_from_slice(&w.word(item, &mut cited));
                }
            }
            let signed = texts.clone();
            for name in signers.iter().filter(|x| **x != from) {
                cosign_nonce += 1;
                let mut nonce = [0u8; 32];
                nonce[24..].copy_from_slice(&cosign_nonce.to_be_bytes());
                let message = cosign_message(&host_word, id, entry, &principal_word(&caller), value, &nonce, &args, &signed);
                let key = &w.signing[*name];
                let mut rec = nonce.to_vec();
                rec.extend_from_slice(&key.verifying_key().to_bytes());
                rec.extend_from_slice(&key.sign(&message).to_bytes());
                texts.extend_from_slice(&[0xff, (rec.len() >> 8) as u8, rec.len() as u8]);
                texts.extend_from_slice(&rec);
            }
            // l'appelant alimente sa bourse : valeur et commission en natif, et tout son avoir en jetons
            // (un programme ne prélève que dans la bourse de son appelant)
            let mut funded: Result<(), String> = Ok(());
            if value + fee > 0 {
                funded = w.deposit(native, caller, value + fee, 0).map(|_| ());
            }
            if funded.is_ok() {
                for (_, token) in tokens.iter() {
                    let have = w.balance(*token, caller);
                    if have > 0 {
                        w.deposit(*token, caller, have, 0).unwrap();
                    }
                }
            }
            let r = match funded {
                // le grand livre a refusé le dépôt (solde insuffisant) : l'appel n'a pas lieu
                Err(e) => Err(e),
                Ok(()) => {
                    let (size, r) = w.invoke(caller, value, id, entry, &args, &cited, &texts);
                    arg_bytes_max = arg_bytes_max.max(size);
                    r
                }
            };
            match r {
                Ok(done) => {
                    assert_eq!(done.result.unpaid, 0, "un paiement sortant est resté dans une bourse");
                    let ret = word32(&done.result.ret);
                    t.insert("ok".into(), json!(true));
                    t.insert("ret".into(), json!(hex(&ret)));
                    t.insert("cu".into(), json!(done.result.instructions));
                    t.insert("cycles".into(), json!(done.cycles.to_string()));
                    let mut events = vec![];
                    let mut seen: Vec<Word> = vec![ret];
                    for e in done.result.events.iter().filter(|e| e.program == id) {
                        for x in e.data.iter() {
                            seen.push(word32(x));
                        }
                        events.push(json!({ "topic": hex(&e.topic), "data": e.data.iter().map(|x| hex(x)).collect::<Vec<_>>() }));
                    }
                    t.insert("events".into(), json!(events));
                    for x in seen {
                        w.learn(x);
                    }
                }
                Err(detail) => {
                    t.insert("ok".into(), json!(false));
                    // texte du rejet : « pivot: » puis les 8 chiffres du sélecteur
                    let code = detail.find("pivot:").and_then(|i| detail.get(i + 6..i + 14)).and_then(|h| u32::from_str_radix(h, 16).ok());
                    if let Some(code) = code {
                        t.insert("code".into(), json!(code));
                    }
                    t.insert("detail".into(), json!(detail));
                }
            }
            // l'appelant retire ce qui reste dans sa bourse
            for ledger in std::iter::once(native).chain(tokens.iter().map(|(_, t)| *t)) {
                let left = w.purse(ledger, caller);
                if left > 0 {
                    w.withdraw(ledger, caller, left).unwrap();
                }
            }
            if c["silent"].as_bool().unwrap_or(false) {
                continue;
            }
        }
        let mut native_balances = Map::new();
        for (n, a) in accounts.iter() {
            native_balances.insert(n.clone(), json!(w.balance(native, *a).to_string()));
        }
        native_balances.insert("@contract".into(), json!(w.native_balance(main).to_string()));
        let mut balances = Map::new();
        balances.insert("native".into(), Value::Object(native_balances));
        for (name, token) in tokens.iter() {
            let mut b = Map::new();
            for (n, a) in accounts.iter() {
                b.insert(n.clone(), json!(w.balance(*token, *a).to_string()));
            }
            b.insert("@contract".into(), json!(w.token_balance(main, *token).to_string()));
            balances.insert(name.clone(), Value::Object(b));
        }
        t.insert("balances".into(), Value::Object(balances));
        out.push(Value::Object(t));
    }

    // comptabilité : ce que l'hôte détient réellement auprès de chaque grand livre = ce que détiennent
    // les programmes + les commissions (toutes les bourses ont été vidées)
    let fees = w.fees_accrued();
    let held: u128 = ids.iter().map(|id| w.native_balance(*id)).sum();
    assert_eq!(w.balance(native, host), held + fees, "le solde natif de l'hôte ne correspond pas à sa comptabilité");
    for (_, token) in tokens.iter() {
        let held: u128 = ids.iter().map(|id| w.token_balance(*id, *token)).sum();
        assert_eq!(w.balance(*token, host), held, "les jetons détenus par l'hôte ne correspondent pas à sa comptabilité");
    }

    let mut addrs = Map::new();
    for (n, a) in w.addrs.iter() {
        addrs.insert(n.clone(), json!(hex(&principal_word(a))));
    }
    for (n, word) in w.programs.iter() {
        addrs.insert(n.clone(), json!(hex(word)));
    }
    let principals: Map<String, Value> = w.addrs.iter().map(|(n, a)| (n.clone(), json!(a.to_text()))).collect();
    // mesures propres à Internet Computer (ignorées par src/run-plan.ts ; PIVOT_ICP_STATS=<fichier> pour les garder)
    let icp = json!({
        "accounts": principals,
        "instructionsMax": w.instructions_max,
        "cyclesMax": w.cycles_max.to_string(),
        "argBytesMax": arg_bytes_max,
        "wasmBytes": w.host_wasm_len,
        "stableBytes": w.pic.get_stable_memory(host).len(),
    });
    let result = json!({ "steps": out, "addrs": addrs, "keys": w.keys, "texts": w.texts, "feesAccrued": fees.to_string(), "icp": icp });
    std::fs::write(std::env::var("PIVOT_OUT").unwrap(), serde_json::to_string(&result).unwrap()).unwrap();
    if let Some(file) = std::env::var("PIVOT_ICP_STATS").ok().filter(|f| !f.is_empty()) {
        std::fs::write(file, serde_json::to_string(&icp).unwrap()).unwrap();
    }
}

// ───────────────────────────── essais propres à Internet Computer

fn amount(n: u8) -> Word {
    let mut x = [0u8; 32];
    x[31] = n;
    x
}

/// Programme écrit à la main : `fund()` (payable), `pay(to, amount)` (du programme vers `to`) et
/// `spin()` (une boucle sans fin).
fn hand_program() -> Vec<u8> {
    let mut code = b"PV1".to_vec();
    code.push(3);
    code.extend_from_slice(&[0, 22, 0, 0, 1, 0]); // fund : payable
    code.extend_from_slice(&[0, 23, 2, 2, 0, 0]); // pay(to, amount)
    code.extend_from_slice(&[0, 30, 0, 0, 0, 0]); // spin
    code.push(0x45); // 22 : RET0
    code.extend_from_slice(&[0x13, 0x10, 0, 0x10, 1, 0x60, 0x45]); // 23 : SELF, to, amount, NATIVE, RET0
    code.extend_from_slice(&[0x40, 0, 30]); // 30 : JMP 30
    code
}

/// Paiements sortants et refus. Un paiement est inscrit dans la bourse du bénéficiaire pendant
/// l'appel, puis poussé vers le grand livre : si le grand livre refuse, l'appel a tout de même
/// réussi et le montant attend dans la bourse (`unpaid`), d'où le bénéficiaire le retire plus tard.
#[test]
fn payouts_and_refusals() {
    let (alice, bob, ghost) = (account_key("alice").1, account_key("bob").1, account_key("ghost").1);
    let mut w = world(0, 0, vec![(alice, 100)]);
    let (host, native) = (w.host, w.native);
    assert!(w.add_program(b"PV2?").unwrap_err().contains("pivot:763c9dd0"), "un programme mal formé est refusé (BadProgram)");
    let id = w.add_program(&hand_program()).unwrap();

    // sans autorisation préalable auprès du grand livre, le dépôt échoue et la bourse reste vide
    let refused: Result<Nat, String> = w.update(host, alice, "deposit", encode_args((native, Nat::from(100u8))).unwrap()).unwrap();
    assert!(refused.unwrap_err().contains("InsufficientAllowance"));
    assert_eq!((w.purse(native, alice), w.balance(native, alice)), (0, 100));
    // une valeur que la bourse ne contient pas : InsufficientBalance
    let poor = w.invoke(alice, 100, id, 0, &[], &[], &[]).1.err().unwrap();
    assert!(poor.contains("pivot:f4d678b8"), "{poor}");

    assert_eq!(w.deposit(native, alice, 100, 0).unwrap(), 100);
    assert_eq!((w.purse(native, alice), w.balance(native, alice), w.balance(native, host)), (100, 0, 100));
    // un point d'entrée non payable refuse une valeur ; l'arrêt annule tout : la bourse est intacte
    let refused = w.invoke(alice, 5, id, 1, &[principal_word(&bob), amount(1)], &[bob], &[]).1.err().unwrap();
    assert!(refused.contains("pivot:1574f9f3"), "{refused}");
    assert_eq!(w.purse(native, alice), 100);
    w.invoke(alice, 100, id, 0, &[], &[], &[]).1.unwrap();
    assert_eq!((w.native_balance(id), w.purse(native, alice), w.balance(native, host)), (100, 0, 100));

    // vers un mot que la table ne connaît pas : refusé pendant l'appel
    let unknown = w.invoke(alice, 0, id, 1, &[principal_word(&ghost), amount(40)], &[], &[]).1.err().unwrap();
    assert!(unknown.contains("pivot:27f5ce6b"), "{unknown}");
    // le grand livre refuse les transferts : l'appel réussit, le paiement reste dans la bourse de bob
    w.update::<()>(native, w.owner, "test_set_down", encode_one(true).unwrap()).unwrap();
    let done = w.invoke(alice, 0, id, 1, &[principal_word(&bob), amount(40)], &[bob], &[]).1.unwrap();
    assert_eq!(done.result.unpaid, 1);
    assert_eq!((w.native_balance(id), w.purse(native, bob), w.balance(native, bob), w.balance(native, host)), (60, 40, 0, 100));
    assert!(w.withdraw(native, bob, 40).is_err(), "tant que le grand livre refuse, le retrait échoue aussi");
    assert_eq!(w.purse(native, bob), 40, "et la bourse est recréditée");
    // le grand livre répond de nouveau : bob retire
    w.update::<()>(native, w.owner, "test_set_down", encode_one(false).unwrap()).unwrap();
    assert!(w.withdraw(native, bob, 41).is_err(), "pas plus que la bourse");
    assert_eq!(w.withdraw(native, bob, 40).unwrap(), 40);
    assert_eq!((w.purse(native, bob), w.balance(native, bob), w.balance(native, host)), (0, 40, 60));
    // paiement ordinaire : poussé dans le même appel
    let done = w.invoke(alice, 0, id, 1, &[principal_word(&bob), amount(10)], &[], &[]).1.unwrap();
    assert_eq!(done.result.unpaid, 0);
    assert_eq!((w.native_balance(id), w.purse(native, bob), w.balance(native, bob), w.balance(native, host)), (50, 0, 50, 50));
    // plus que ce que le programme détient : InsufficientBalance, rien ne bouge
    let poor = w.invoke(alice, 0, id, 1, &[principal_word(&bob), amount(51)], &[], &[]).1.err().unwrap();
    assert!(poor.contains("pivot:f4d678b8"), "{poor}");
    assert_eq!((w.native_balance(id), w.balance(native, bob)), (50, 50));
    // réservé à l'exploitant
    let not_owner = w.update::<()>(host, alice, "set_fee", encode_one(Nat::from(1u8)).unwrap()).unwrap_err();
    assert!(not_owner.contains("pivot:30cd7471"), "{not_owner}");
}

/// Avec un grand livre qui prélève des frais (c'est le cas de tous les grands livres ICRC réels) :
/// le déposant les paie en plus, un paiement sortant arrive diminué des frais, un paiement qui ne
/// les dépasse pas reste dans la bourse — et l'hôte détient toujours exactement ce qu'il doit.
#[test]
fn ledger_fees() {
    const LEDGER_FEE: u128 = 10;
    let (alice, bob) = (account_key("alice").1, account_key("bob").1);
    let mut w = world(3, LEDGER_FEE, vec![(alice, 1000)]);
    let (host, native, owner) = (w.host, w.native, w.owner);
    let id = w.add_program(&hand_program()).unwrap();
    // alice paie 10 pour l'autorisation et 10 pour le transfert, en plus des 103 déposés
    assert_eq!(w.deposit(native, alice, 103, LEDGER_FEE).unwrap(), 103);
    assert_eq!((w.balance(native, alice), w.balance(native, host)), (1000 - 103 - 20, 103));
    // sans commission dans la bourse : FeeRequired
    let unpaid = w.invoke(bob, 0, id, 0, &[], &[], &[]).1.err().unwrap();
    assert!(unpaid.contains("pivot:6604042a"), "{unpaid}");
    w.invoke(alice, 100, id, 0, &[], &[], &[]).1.unwrap();
    assert_eq!((w.native_balance(id), w.fees_accrued(), w.purse(native, alice)), (100, 3, 0));
    // bob reçoit 40 − 10 ; la commission de cet appel manque à alice : elle redépose
    w.deposit(native, alice, 9, LEDGER_FEE).unwrap();
    let done = w.invoke(alice, 0, id, 1, &[principal_word(&bob), amount(40)], &[bob], &[]).1.unwrap();
    assert_eq!(done.result.unpaid, 0);
    assert_eq!((w.native_balance(id), w.balance(native, bob), w.purse(native, bob)), (60, 30, 0));
    // un paiement de 5 ne dépasse pas les frais : il reste dans la bourse de bob
    let done = w.invoke(alice, 0, id, 1, &[principal_word(&bob), amount(5)], &[], &[]).1.unwrap();
    assert_eq!(done.result.unpaid, 1);
    assert_eq!((w.native_balance(id), w.balance(native, bob), w.purse(native, bob)), (55, 30, 5));
    assert!(w.withdraw(native, bob, 5).is_err());
    // le suivant (20) part seul ; les 5 attendent toujours
    w.invoke(alice, 0, id, 1, &[principal_word(&bob), amount(20)], &[], &[]).1.unwrap();
    assert_eq!((w.native_balance(id), w.balance(native, bob), w.purse(native, bob)), (35, 40, 5));
    assert!(w.withdraw(native, bob, 5).is_err(), "5 ne dépasse toujours pas les frais");
    // l'exploitant retire les commissions des quatre appels réussis (12), diminuées des frais
    assert_eq!(w.fees_accrued(), 12);
    let not_owner = w.update::<bool>(host, alice, "withdraw_fees", encode_one(alice).unwrap()).unwrap_err();
    assert!(not_owner.contains("pivot:30cd7471"), "{not_owner}");
    assert!(w.update::<bool>(host, owner, "withdraw_fees", encode_one(owner).unwrap()).unwrap());
    assert_eq!((w.fees_accrued(), w.balance(native, owner)), (0, 2));
    assert!(!w.update::<bool>(host, owner, "withdraw_fees", encode_one(owner).unwrap()).unwrap(), "plus rien à verser");
    // comptabilité : ce que l'hôte détient = programmes + commissions + bourses
    assert_eq!(w.balance(native, host), w.native_balance(id) + w.fees_accrued() + w.purse(native, bob) + w.purse(native, alice));
    assert_eq!(w.balance(native, host), 35 + 5);
}

/// L'état est en mémoire stable : il survit à une mise à jour du code, sans étape de sauvegarde.
#[test]
fn upgrade_keeps_state() {
    let alice = account_key("alice").1;
    let mut w = world(0, 0, vec![(alice, 100)]);
    let (host, native) = (w.host, w.native);
    let id = w.add_program(&hand_program()).unwrap();
    w.deposit(native, alice, 70, 0).unwrap();
    w.invoke(alice, 30, id, 0, &[], &[], &[]).1.unwrap();
    let before = (w.native_balance(id), w.purse(native, alice), w.program_address(id), w.query::<u32>(host, "program_count", encode_args(()).unwrap()), w.query::<Principal>(host, "owner", encode_args(()).unwrap()));
    assert_eq!((before.0, before.1, before.3, before.4), (30, 40, 1, w.owner));
    w.pic.upgrade_canister(host, wasm_file("PIVOT_ICP_WASM", "pivot_host_icp.wasm"), encode_args(()).unwrap(), Some(w.owner)).unwrap();
    let after = (w.native_balance(id), w.purse(native, alice), w.program_address(id), w.query::<u32>(host, "program_count", encode_args(()).unwrap()), w.query::<Principal>(host, "owner", encode_args(()).unwrap()));
    assert_eq!(before, after);
    // et le canister mis à jour sert toujours : le programme paie alice
    w.invoke(alice, 0, id, 1, &[principal_word(&alice), amount(30)], &[], &[]).1.unwrap();
    assert_eq!((w.native_balance(id), w.balance(native, alice)), (0, 60));
    // seul un contrôleur du canister peut le mettre à jour
    assert!(w.pic.upgrade_canister(host, wasm_file("PIVOT_ICP_WASM", "pivot_host_icp.wasm"), encode_args(()).unwrap(), Some(alice)).is_err());
}

/// Limites du protocole, MESURÉES dans PocketIC (PIVOT_ICP_LIMITS=1 ; long : une boucle sans fin
/// tourne jusqu'au plafond d'instructions). Les textes observés sont affichés (`--nocapture`).
#[test]
fn limits() {
    if std::env::var("PIVOT_ICP_LIMITS").ok().as_deref() != Some("1") {
        return;
    }
    let alice = account_key("alice").1;
    let mut w = world(0, 0, vec![]);
    let id = w.add_program(&hand_program()).unwrap();
    // plafond d'instructions d'un message : la boucle sans fin est arrêtée par le protocole, et l'état annulé
    let started = std::time::Instant::now();
    let before = w.pic.cycle_balance(w.host);
    let spin = w.invoke(alice, 0, id, 2, &[], &[], &[]).1.err().unwrap();
    println!("boucle sans fin ({} s, {} cycles brûlés) : {spin}", started.elapsed().as_secs(), before - w.pic.cycle_balance(w.host));
    assert!(spin.contains("exceeded the limit of 40000000000 instructions for single message execution"), "{spin}");
    // taille d'un message entrant : un programme tient sur 65 535 octets au plus (BadProgram au-delà)…
    let big = w.add_program(&[b"PV1\x00".to_vec(), vec![0u8; 70_000]].concat()).unwrap_err();
    assert!(big.contains("pivot:763c9dd0"), "{big}");
    // … et le protocole refuse un message plus gros que sa limite (le client PocketIC s'arrête alors sur l'erreur du serveur)
    let small = w.pic.update_call(w.host, alice, "add_program", encode_one(ByteBuf::from(vec![0u8; 2_000_000])).unwrap()).unwrap_err();
    assert!(small.reject_message.contains("pivot:763c9dd0"), "un message de 2 000 000 octets atteint le canister");
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.pic.update_call(w.host, alice, "add_program", encode_one(ByteBuf::from(vec![0u8; 2_200_000])).unwrap())));
    let text = match refused {
        Err(e) => e.downcast_ref::<String>().cloned().unwrap_or_default(),
        Ok(r) => format!("{r:?}"),
    };
    println!("message entrant de 2 200 000 octets : {text}");
    assert!(text.contains("larger than the max allowed 2097152"), "{text}");
}

/// Le fichier pivot_host.did est l'interface engendrée depuis le code (PIVOT_ICP_WRITE_DID=1 pour le récrire).
#[test]
fn candid_interface() {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("pivot_host.did");
    let generated = pivot_host_icp::pivot_host::candid_interface();
    if std::env::var("PIVOT_ICP_WRITE_DID").ok().as_deref() == Some("1") {
        std::fs::write(&file, &generated).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap_or_default(), generated, "pivot_host.did n'est plus à jour : PIVOT_ICP_WRITE_DID=1 cargo test --test scenario candid_interface");
}
