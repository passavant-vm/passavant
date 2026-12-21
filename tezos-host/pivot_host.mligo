(* PivotHost — interpréteur du format pivot pour Tezos (CameLIGO, compilé en Michelson).

   Exécute les MÊMES programmes que `contracts/PivotHost.sol` (compilés par `src/bytecode.ts`), avec les
   règles de `near-host/src/pivot_host.rs` dont ce fichier est le portage : chaque programme a son espace
   de stockage et sa comptabilité, ne dépense que ce qu'il détient, et ne peut prélever des jetons que
   chez l'appelant. Commission fixe par appel pour l'exploitant.

   Ce qui est propre à Tezos :
   - un mot de la machine est un `nat` inférieur à 2^256 ; une adresse Tezos (22 octets : tz1…, KT1…)
     tient telle quelle dans un mot, sans table. L'adresse d'un programme est 0xFF suivi de son numéro,
     sur 22 octets : aucune adresse Tezos ne commence par 0xFF, elle ne peut donc pas être confondue
     avec un compte ;
   - une erreur arrête l'appel par FAILWITH avec le sélecteur de 4 octets (un `nat`, le même nombre que
     sur l'EVM) : Tezos annule alors tout, le montant joint compris ;
   - un contrat Tezos n'appelle personne pendant son exécution : il ÉMET des opérations, exécutées après
     son retour, dans la même opération atomique. Un paiement en tez ou un transfert de jetons part donc
     après la fin du programme ; s'il échoue, tout l'appel est annulé (rien à recréditer). Le programme
     est débité ou crédité tout de suite dans les comptes de l'hôte ;
   - jetons : FA2 (TZIP-12). Le mot d'un jeton est l'adresse du contrat, avec le `token_id` dans les
     octets au-dessus (mot = token_id × 2^176 + adresse). L'appelant autorise l'hôte une fois
     (`update_operators`) ; un programme ne prélève que chez son appelant direct. FA1.2 n'est pas porté ;
   - le solde en jetons d'un COMPTE ne se lit que si le jeton expose la vue en chaîne
     `get_balance : pair address nat -> nat` ; sinon `NotPorted`. Les décimales (0x68) : `NotPorted` ;
   - une opération Tezos n'a qu'un signataire : un cosignataire approuve d'abord l'appel par
     `cosign(empreinte)`, et l'appel cite ses cosignataires ; chaque accord ne sert qu'une fois ;
   - les montants natifs sont en mutez ; l'heure est celle du bloc, en secondes ;
   - clés dérivées (0x50) : Keccak-256 ; emplacements, textes, instruction 0x19 : SHA-256 ;
   - les événements sont des opérations EMIT : `%pivot` (programme, sujet, mots), `%ret` (mot renvoyé).

   CLOISONNEMENT. L'état des programmes est une seule table `store`, dont la clé est le couple
   (numéro du programme, emplacement) : un emplacement qu'un programme empile lui-même (code écrit à la
   main) ne désigne jamais que SON espace. La comptabilité de l'hôte (tez et jetons dus à chaque
   programme, textes, accords des cosignataires, commissions, code des programmes) est dans d'autres
   tables, qu'aucune instruction ne peut adresser par un emplacement.

   NON AUDITÉ. Ne pas y déposer de valeur réelle. *)

type storage = {
  owner : address;
  fee : nat;                               (* commission par appel, en mutez *)
  fees : nat;                              (* commissions perçues, non retirées *)
  count : nat;                             (* nombre de programmes ; ils sont numérotés à partir de 1 *)
  code : (nat, bytes) big_map;             (* programme → code *)
  store : (nat * nat, nat) big_map;        (* (programme, emplacement) → mot ; un mot nul n'est pas rangé *)
  native : (nat, nat) big_map;             (* programme → mutez que l'hôte lui doit *)
  tokens : (nat * nat, nat) big_map;       (* (programme, jeton) → jetons que l'hôte lui doit *)
  texts : (nat, bytes) big_map;            (* mot d'un texte long → ses octets (rangés une fois, jamais modifiés) *)
  cosign : (address * bytes, unit) big_map (* (cosignataire, empreinte de l'appel) → accord en attente *)
}

(* sélecteurs d'erreur : 4 premiers octets de keccak("Nom()") — voir src/bytecode.ts *)
let e_not_ported : nat = 1716285405n (* 0x664c6fdd NotPorted *)
let e_not_payable : nat = 359987699n (* 0x1574f9f3 NotPayable *)
let e_record_missing : nat = 399803964n (* 0x17d4863c RecordMissing *)
let e_division_by_zero : nat = 601053603n (* 0x23d359a3 DivisionByZero *)
let e_incorrect_native_amount : nat = 1543064228n (* 0x5bf94aa4 IncorrectNativeAmount *)
let e_missing_authorization : nat = 2381313295n (* 0x8deff50f MissingAuthorization *)
let e_insufficient_balance : nat = 4107696312n (* 0xf4d678b8 InsufficientBalance *)
let e_native_transfer_failed : nat = 4105417148n (* 0xf4b3b1bc NativeTransferFailed *)
let e_bad_program : nat = 1983684048n (* 0x763c9dd0 BadProgram *)
let e_unknown_program : nat = 2182767349n (* 0x821a62f5 UnknownProgram *)
let e_unknown_entry : nat = 910072508n (* 0x363e9abc UnknownEntry *)
let e_bad_arguments : nat = 389659546n (* 0x1739bb9a BadArguments *)
let e_fee_required : nat = 1711539242n (* 0x6604042a FeeRequired *)
let e_fee_too_high : nat = 3444466023n (* 0xcd4e6167 FeeTooHigh *)
let e_not_owner : nat = 818771057n (* 0x30cd7471 NotOwner *)
let e_unknown_address : nat = 670420587n (* 0x27f5ce6b UnknownAddress *)
let e_call_too_deep : nat = 4276570472n (* 0xfee74968 CallTooDeep *)
let e_text_too_long : nat = 3632288181n (* 0xd88051b5 TextTooLong *)
let e_index_out_of_bounds : nat = 1310969909n (* 0x4e23d035 IndexOutOfBounds *)
let e_bad_signature : nat = 1557516851n (* 0x5cd5d233 BadSignature *)

(* (le compilateur LIGO 1.16.2 ne sait pas écrire un littéral de plus de 62 bits : les grandes constantes sont calculées) *)
let two256 : nat = 1n lsl 256n
let two255 : nat = 1n lsl 255n
let max256 : nat = nat 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
(* 22 octets : la largeur d'une adresse Tezos *)
let two176 : nat = 1n lsl 176n
let two168 : nat = 1n lsl 168n
(* 0xFF en tête des 22 octets : l'espace des adresses de programmes *)
let program_base : nat = 255n lsl 168n
(* plafond de la commission par appel : 1 tez *)
let max_fee : nat = 1000000n
let zeros32 : bytes = 0x0000000000000000000000000000000000000000000000000000000000000000
(* l'octet de rang i est i (0 à 66) *)
let byte_table : bytes = 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142

[@inline] let fail (type a) (selector : nat) : a = failwith selector

[@inline] let slice (o, l, b : nat * nat * bytes) : bytes option =
  [%Michelson ({| { UNPAIR 3 ; SLICE } |} : nat * nat * bytes -> bytes option)] (o, l, b)

(* n octets du code à la position p, lus comme un entier gros-boutiste ; hors du code : BadProgram *)
[@inline] let rd (c, p, n : bytes * nat * nat) : nat =
  match slice (p, n, c) with Some b -> nat b | None -> fail e_bad_program

(* même lecture dans les arguments d'un appel : BadArguments *)
[@inline] let rda (c, p, n : bytes * nat * nat) : nat =
  match slice (p, n, c) with Some b -> nat b | None -> fail e_bad_arguments

(* entier → n octets gros-boutistes (l'entier doit y tenir) *)
let be (n, v : nat * nat) : bytes =
  let b = bytes v in
  let l = Bytes.length b in
  if l >= n then b else Bytes.concat (Bytes.sub 0n (abs (n - l)) zeros32) b

[@inline] let be32 (v : nat) : bytes = be (32n, v)

[@inline] let truth (b : bool) : nat = if b then 1n else 0n

let rec has (w, l : nat * nat list) : bool =
  match l with [] -> false | x :: r -> if x = w then true else has (w, r)

(* mot → entier signé (complément à deux sur 256 bits), et retour *)
[@inline] let sint (w : nat) : int = if w >= two255 then w - two256 else int w
[@inline] let word (x : int) : nat = abs (if x < 0 then x + two256 else x)

(* Replie une valeur dans son type (octet de type : nombre d'octets, 0 = 32 ; 0x80 = signé). *)
let wrap (v, ty : nat * nat) : nat =
  let b = ty land 127n in
  if b = 0n then v else if b >= 32n then v else
  let m = 1n lsl (b * 8n) in
  let low = v mod m in
  if ty land 128n <> 0n then (if low >= m lsr 1n then low + abs (two256 - m) else low) else low

let cmp (op, sg, l, r : nat * bool * nat * nat) : bool =
  if op = 0n then l = r else if op = 1n then l <> r else
  let a = if sg then sint l else int l in
  let b = if sg then sint r else int r in
  if op = 2n then a < b else if op = 3n then a <= b else if op = 4n then a > b else a >= b

(* puissance non signée, arrêtée dès que le plafond est atteint (la base vaut au moins 2 : 256 tours au plus) *)
let rec upow (acc, b, e, lim : nat * nat * nat * nat) : nat =
  if e = 0n then acc else if acc >= lim then acc else upow (acc * b, b, abs (e - 1n), lim)

(* Arithmétique vérifiée dans les bornes du type ; None = dépassement. Le diviseur n'est pas nul. *)
let arith (o, ty, l, r : nat * nat * nat * nat) : nat option =
  let b = ty land 127n in
  let bits = if b = 0n then 256n else if b > 32n then 256n else b * 8n in
  if ty land 128n = 0n then
    let lim = 1n lsl bits in
    let v : int =
      if o = 0n then int (l + r) else if o = 1n then l - r else if o = 2n then int (l * r)
      else if o = 3n then int (l / r) else if o = 4n then int (l mod r)
      else if l = 0n then (if r = 0n then 1 else 0) else if l = 1n then 1
      else int (upow (1n, l, r, lim)) in
    if v < 0 then None else if v >= int lim then None else Some (abs v)
  else
    let a = sint l in
    let c = sint r in
    let half = int (1n lsl abs (bits - 1n)) in
    let x : int option =
      if o = 0n then Some (a + c) else if o = 1n then Some (a - c) else if o = 2n then Some (a * c)
      else if o = 3n then (let q = int (abs a / abs c) in Some (if (a < 0) <> (c < 0) then 0 - q else q))
      else if o = 4n then (let q = int (abs a mod abs c) in Some (if a < 0 then 0 - q else q))
      else None in
    match x with
    | None -> None
    | Some x -> if x < 0 - half then None else if x >= half then None else Some (word x)

(* ───────────────────────────── stockage *)

(* CLOISON : la clé d'un mot d'état est (programme, emplacement), jamais l'emplacement seul. *)
[@inline] let cell (id, slot : nat * nat) : nat * nat = (id, slot)

[@inline] let sload (s, id, slot : storage * nat * nat) : nat =
  match Big_map.find_opt (cell (id, slot)) s.store with Some v -> v | None -> 0n

[@inline] let sstore (s, id, slot, v : storage * nat * nat * nat) : storage =
  { s with store = Big_map.update (cell (id, slot)) (if v = 0n then None else Some v) s.store }

[@inline] let native_of (s, id : storage * nat) : nat =
  match Big_map.find_opt id s.native with Some v -> v | None -> 0n

[@inline] let set_native (s, id, v : storage * nat * nat) : storage =
  { s with native = Big_map.update id (if v = 0n then None else Some v) s.native }

[@inline] let token_of (s, id, token : storage * nat * nat) : nat =
  match Big_map.find_opt (id, token) s.tokens with Some v -> v | None -> 0n

[@inline] let set_token (s, id, token, v : storage * nat * nat * nat) : storage =
  { s with tokens = Big_map.update (id, token) (if v = 0n then None else Some v) s.tokens }

(* Emplacement d'un état : SHA-256 de (programme sur 4 octets, état sur 1 octet, « indexé » sur 1 octet,
   clé sur 32 octets). `state` est l'octet tel qu'il est écrit dans le code. *)
let slot_of (id, state, keyed, key : nat * bytes * bytes * nat) : nat =
  nat (Crypto.sha256 (Bytes.concats [be (4n, id); state; keyed; be32 key]))

(* Programme désigné par un mot (0xFF, puis son numéro), s'il existe. *)
let program_of (w, count : nat * nat) : nat option =
  if w / two168 <> 255n then None else
  let id = w mod two168 in
  if id = 0n then None else if id > count then None else Some id

(* mot → adresse Tezos ; UnknownAddress si le mot n'en est pas une *)
let address_of (w : nat) : address =
  if w >= two176 then fail e_unknown_address else
  match (Bytes.unpack (Bytes.concat 0x050a00000016 (be (22n, w))) : address option) with
  | Some a -> a
  | None -> fail e_unknown_address

let word_of (a : address) : nat = nat (Bytes.sub 6n 22n (Bytes.pack a))

(* les n mots du haut de la pile mis bout à bout, dans l'ordre où ils ont été empilés *)
let rec take (n, st, acc : nat * nat list * bytes) : bytes * nat list =
  if n = 0n then (acc, st) else
  match st with
  | x :: r -> take (abs (n - 1n), r, Bytes.concat (be32 x) acc)
  | [] -> fail e_bad_program

(* les n mots du haut de la pile, en liste, dans l'ordre où ils ont été empilés *)
let rec take_words (n, st, acc : nat * nat list * nat list) : nat list * nat list =
  if n = 0n then (acc, st) else
  match st with
  | x :: r -> take_words (abs (n - 1n), r, x :: acc)
  | [] -> fail e_bad_program

(* les n mots du haut de la pile deviennent les variables 0 à n−1 *)
let rec take_args (n, st, locals : nat * nat list * (nat, nat) map) : (nat, nat) map * nat list =
  if n = 0n then (locals, st) else
  match st with
  | x :: r -> let i = abs (n - 1n) in take_args (i, r, Map.add i x locals)
  | [] -> fail e_bad_program

(* ───────────────────────────── textes
   Jusqu'à 31 octets : dans le mot (octets à gauche, longueur dans le dernier octet). Au-delà (1 024 au
   plus) : le mot est l'empreinte SHA-256 du contenu terminée par 0xFF, et les octets sont rangés une fois
   pour toutes, communs à tous les programmes. *)

let intern (s, b : storage * bytes) : nat * storage =
  let n = Bytes.length b in
  if n = 0n then (0n, s) else
  if n <= 31n then (nat (Bytes.concats [b; Bytes.sub 0n (abs (31n - n)) zeros32; Bytes.sub n 1n byte_table]), s) else
  if n > 1024n then fail e_text_too_long else
  let h = nat (Bytes.concat (Bytes.sub 0n 31n (Crypto.sha256 b)) 0xff) in
  (h, (if Big_map.mem h s.texts then s else { s with texts = Big_map.add h b s.texts }))

let bytes_of (s, w : storage * nat) : bytes =
  let last = w land 255n in
  if last <> 255n then Bytes.sub 0n (if last > 31n then 31n else last) (be32 w) else
  match Big_map.find_opt w s.texts with Some b -> b | None -> fail e_bad_arguments

(* écriture décimale. Le chiffre est pris dans `byte_table` (0x30 + chiffre) : LIGO 1.16.2 compile de travers un
   littéral d'octets fait seulement de caractères hexadécimaux ASCII (0x30313233… devient 0x0123…) *)
let rec decimal (v, acc : nat * bytes) : bytes =
  let acc = Bytes.concat (Bytes.sub (48n + v mod 10n) 1n byte_table) acc in
  if v < 10n then acc else decimal (v / 10n, acc)

(* ───────────────────────────── signature à usage unique (Winternitz, w = 16, SHA-256) : voir src/wots.ts *)

let rec ots_walk (x, i, j : bytes * bytes * nat) : bytes =
  if j >= 15n then x else ots_walk (Crypto.sha256 (Bytes.concats [x; i; Bytes.sub j 1n byte_table]), i, j + 1n)

let rec ots_ends (i, start, digest, sum, lists, acc : nat * nat * nat * nat * (nat, nat) map * bytes) : bytes option =
  if i >= 67n then Some acc else
  match Map.find_opt (start + i) lists with
  | None -> None
  | Some sg ->
    let d = if i < 64n then (digest lsr (4n * abs (63n - i))) land 15n else (sum lsr (4n * abs (66n - i))) land 15n in
    let sum = if i < 64n then sum + abs (15n - d) else sum in
    ots_ends (i + 1n, start, digest, sum, lists, Bytes.concat acc (ots_walk (be32 sg, Bytes.sub i 1n byte_table, d)))

(* ───────────────────────────── la machine *)

type frame = {
  id : nat;
  code : bytes;
  locals : (nat, nat) map;                        (* variable → mot ; absente = zéro *)
  nloc : nat;                                     (* nombre de variables *)
  calls : (nat * ((nat, nat) map * nat)) list;    (* sous-programmes en cours : retour, variables de l'appelant *)
  ncalls : nat;
  caller : nat;
  this : nat;
  attached : nat;
  depth : nat;                                    (* profondeur des appels entre programmes *)
  lists : (nat, nat) map;                         (* listes passées en arguments, bout à bout ; l'argument vaut (début << 16) | longueur *)
  cosigners : nat list
}

type env = {
  s : storage;
  ops : operation list;                           (* opérations émises, la dernière en tête *)
  pend : (nat * nat, int) map;                    (* (jeton, compte) → jetons en route dans cet appel (transferts émis, pas encore exécutés) *)
  outer : (nat * (nat list * frame)) list         (* programmes appelants en attente : retour, pile, cadre *)
}

type transfer_param = (address * (address * (nat * nat)) list) list

(* Transfert FA2 émis par l'hôte (en son nom, ou comme opérateur de l'appelant). *)
let fa2_transfer (e, token, from_, from_word, to_word, amount : env * nat * address * nat * nat * nat) : env =
  if amount = 0n then e else
  let c : transfer_param contract =
    match Tezos.get_entrypoint_opt "%transfer" (address_of (token mod two176)) with
    | Some c -> c
    | None -> fail e_unknown_address in
  let op = Tezos.transaction [(from_, [(address_of to_word, (token / two176, amount))])] 0mutez c in
  let bump (p, who, d : (nat * nat, int) map * nat * int) : (nat * nat, int) map =
    Map.update (token, who) (Some ((match Map.find_opt (token, who) p with Some v -> v | None -> 0) + d)) p in
  { e with ops = op :: e.ops; pend = bump (bump (e.pend, from_word, 0 - amount), to_word, int amount) }

(* Solde d'un compte auprès d'un jeton, par sa vue en chaîne, corrigé des transferts déjà émis dans cet appel. *)
let fa2_balance (e, token, who : env * nat * nat) : nat option =
  match (Tezos.call_view "get_balance" (address_of who, token / two176) (address_of (token mod two176)) : nat option) with
  | None -> None
  | Some b -> Some (abs (b + (match Map.find_opt (token, who) e.pend with Some v -> v | None -> 0)))

let pay_native (id, to_, amount, e : nat * nat * nat * env) : env =
  let s = e.s in
  let have = native_of (s, id) in
  if have < amount then fail e_insufficient_balance else
  let s = set_native (s, id, abs (have - amount)) in
  (* un programme est crédité dans les comptes de l'hôte, un compte est payé réellement *)
  match program_of (to_, s.count) with
  | Some pid -> { e with s = set_native (s, pid, native_of (s, pid) + amount) }
  | None ->
    let a = address_of to_ in
    if amount = 0n then { e with s = s } else
    let c : unit contract = match Tezos.get_contract_opt a with Some c -> c | None -> fail e_native_transfer_failed in
    { e with s = s; ops = Tezos.transaction () (amount * 1mutez) c :: e.ops }

(* Pile : from, to, amount. *)
let native (st, f, e : nat list * frame * env) : nat list * env =
  match st with
  | amount :: to_ :: from_ :: r ->
    if from_ = f.this then (r, (if to_ = f.this then e else pay_native (f.id, to_, amount, e)))
    else if from_ = f.caller then
      (* l'appelant ne paie en natif que par le montant joint, déjà crédité au programme *)
      if f.attached <> amount then fail e_incorrect_native_amount
      else (r, (if to_ = f.this then e else pay_native (f.id, to_, amount, e)))
    else fail e_missing_authorization
  | _ -> fail e_bad_program

(* Pile : token, from, to, amount. *)
let token (st, f, e : nat list * frame * env) : nat list * env =
  match st with
  | amount :: to_ :: from_ :: token :: r ->
    let s = e.s in
    if from_ = f.this then
      if to_ = f.this then (r, e) else
      let have = token_of (s, f.id, token) in
      if have < amount then fail e_insufficient_balance else
      let s = set_token (s, f.id, token, abs (have - amount)) in
      (* vers un autre programme : les jetons restent chez l'hôte, seul le compte change *)
      (match program_of (to_, s.count) with
       | Some pid -> (r, { e with s = set_token (s, pid, token, token_of (s, pid, token) + amount) })
       | None -> (r, fa2_transfer ({ e with s = s }, token, Tezos.get_self_address (), 0n, to_, amount)))
    else if from_ = f.caller then
      if f.depth <> 0n then fail e_missing_authorization else
      (* chez l'appelant : par le droit d'opérateur qu'il a donné à l'hôte ; si le jeton montre ses soldes, on vérifie avant *)
      let _ = match fa2_balance (e, token, from_) with
        | Some b -> if b < amount then fail e_insufficient_balance else unit
        | None -> unit in
      (match program_of (to_, s.count) with
       | Some pid ->
         let e = fa2_transfer (e, token, Tezos.get_sender (), from_, word_of (Tezos.get_self_address ()), amount) in
         (r, { e with s = set_token (s, pid, token, token_of (s, pid, token) + amount) })
       | None -> (r, fa2_transfer (e, token, Tezos.get_sender (), from_, to_, amount)))
    (* jamais chez un tiers, même cosignataire *)
    else fail e_missing_authorization
  | _ -> fail e_bad_program

let rec delete_words (s, id, slot, n : storage * nat * nat * nat) : storage =
  let s = sstore (s, id, (slot + n) mod two256, 0n) in
  if n = 0n then s else delete_words (s, id, slot, abs (n - 1n))

(* En-tête d'un point d'entrée : (adresse, nombre de paramètres, nombre de variables, drapeaux). *)
[@inline] let header (code, entry : bytes * nat) : nat * nat * nat * nat =
  let h = rd (code, 4n + 6n * entry, 6n) in
  (h lsr 32n, (h lsr 24n) land 255n, (h lsr 16n) land 255n, (h lsr 8n) land 255n)

(* État de la machine : position dans le code, pile, cadre du programme en cours, monde. *)
type mach = nat * nat list * frame * env

(* position que le code ne peut pas atteindre (il fait 65 535 octets au plus) : la machine est arrêtée,
   et le mot renvoyé est au sommet de la pile *)
let halted : nat = 1048576n

(* Une instruction. *)
let step (pc, st, f, e : mach) : mach =
  let c = f.code in
  let op = rd (c, pc, 1n) in
  let pc = pc + 1n in
  if op < 32n then
    if op = 16n then (* LOADL *)
      let i = rd (c, pc, 1n) in
      (match Map.find_opt i f.locals with
       | Some v -> (pc + 1n, v :: st, f, e)
       | None -> if i < f.nloc then (pc + 1n, 0n :: st, f, e) else fail e_bad_program)
    else if op = 17n then (* STOREL *)
      let i = rd (c, pc, 1n) in
      if i >= f.nloc then fail e_bad_program else
      (match st with
       | v :: r -> (pc + 1n, r, { f with locals = Map.update i (Some v) f.locals }, e)
       | [] -> fail e_bad_program)
    else if op = 2n then (pc + 1n, rd (c, pc, 1n) :: st, f, e)
    else if op = 1n then (pc + 32n, rd (c, pc, 32n) :: st, f, e)
    else if op = 18n then (pc, f.caller :: st, f, e)
    else if op = 19n then (pc, f.this :: st, f, e)
    else if op = 20n then (pc, abs (Tezos.get_now () - (0 : timestamp)) :: st, f, e)
    else if op = 21n then (pc, f.attached :: st, f, e)
    else if op = 22n then (match st with _ :: r -> (pc, r, f, e) | [] -> fail e_bad_program)
    else if op = 23n then (* SIGNED : cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un cosignataire *)
      (match st with
       | who :: r -> (pc, truth (who = f.caller || has (who, f.cosigners)) :: r, f, e)
       | [] -> fail e_bad_program)
    else if op = 24n then (* CALLI : adresse (2 octets), nombre d'arguments, nombre de variables *)
      if f.ncalls >= 16n then fail e_call_too_deep else
      let h = rd (c, pc, 4n) in
      let n = (h lsr 8n) land 255n in
      let nl = h land 255n in
      let (locals, r) = take_args (n, st, (Map.empty : (nat, nat) map)) in
      (h lsr 16n, r, { f with locals = locals; nloc = (if nl > n then nl else n); calls = (pc + 4n, (f.locals, f.nloc)) :: f.calls; ncalls = f.ncalls + 1n }, e)
    else if op = 25n then (* HASH : SHA-256 des n mots du haut de la pile *)
      let (b, r) = take (rd (c, pc, 1n), st, 0x) in
      (pc + 1n, nat (Crypto.sha256 b) :: r, f, e)
    else if op = 26n then (* OTSV *)
      (match st with
       | l :: digest :: key :: r ->
         let ok = if l land 65535n <> 67n then false else
           (match ots_ends (0n, l lsr 16n, digest, 0n, f.lists, 0x) with
            | Some ends -> nat (Crypto.sha256 ends) = key
            | None -> false) in
         (pc, truth ok :: r, f, e)
       | _ -> fail e_bad_program)
    else fail e_bad_program
  else if op < 48n then
    if op = 32n then (* SLOTK *)
      (match st with
       | key :: r -> (pc + 1n, slot_of (f.id, Bytes.sub pc 1n c, 0x01, key) :: r, f, e)
       | [] -> fail e_bad_program)
    else if op = 33n then (* SLOTV *)
      (match slice (pc, 1n, c) with
       | Some sb -> (pc + 1n, slot_of (f.id, sb, 0x00, 0n) :: st, f, e)
       | None -> fail e_bad_program)
    else if op = 34n then (* ADDK *)
      (match st with
       | v :: r -> (pc + 1n, ((v + rd (c, pc, 1n)) mod two256) :: r, f, e)
       | [] -> fail e_bad_program)
    else if op = 35n then (* SLOAD *)
      (match st with
       | slot :: r -> (pc, sload (e.s, f.id, slot) :: r, f, e)
       | [] -> fail e_bad_program)
    else if op = 36n then (* SSTORE *)
      (match st with
       | slot :: v :: r -> (pc, r, f, { e with s = sstore (e.s, f.id, slot, v) })
       | _ -> fail e_bad_program)
    else if op = 37n then (* RECCHK : lire ou modifier un enregistrement absent échoue *)
      (match st with
       | slot :: _ -> if sload (e.s, f.id, slot) = 0n then fail e_record_missing else (pc, st, f, e)
       | [] -> fail e_bad_program)
    else if op = 38n then (* CREATE *)
      (match st with
       | slot :: r ->
         if sload (e.s, f.id, slot) <> 0n then fail (rd (c, pc, 4n))
         else (pc + 4n, r, f, { e with s = sstore (e.s, f.id, slot, 1n) })
       | [] -> fail e_bad_program)
    else if op = 39n then (* DELETE *)
      (match st with
       | slot :: r -> (pc + 1n, r, f, { e with s = delete_words (e.s, f.id, slot, rd (c, pc, 1n)) })
       | [] -> fail e_bad_program)
    else fail e_bad_program
  else if op < 64n then
    if op = 50n then (* NOT *)
      (match st with v :: r -> (pc, truth (v = 0n) :: r, f, e) | [] -> fail e_bad_program)
    else if op = 52n then (* BNOT *)
      (match st with v :: r -> (pc + 1n, wrap (abs (max256 - v), rd (c, pc, 1n)) :: r, f, e) | [] -> fail e_bad_program)
    else if op = 53n then (* CAST *)
      (match st with v :: r -> (pc + 1n, wrap (v, rd (c, pc, 1n)) :: r, f, e) | [] -> fail e_bad_program)
    else if op = 55n then (* MASKADDR : une adresse tient sur 22 octets *)
      (match st with v :: r -> (pc, (v mod two176) :: r, f, e) | [] -> fail e_bad_program)
    else
      (match st with
       | r :: l :: rest ->
         if op = 48n then (* ARITH : opération, type, sélecteur de l'erreur de dépassement *)
           let h = rd (c, pc, 6n) in
           let o = h lsr 40n in
           if (if o = 3n then r = 0n else if o = 4n then r = 0n else false) then fail e_division_by_zero else
           (match arith (o, (h lsr 32n) land 255n, l, r) with
            | Some v -> (pc + 6n, v :: rest, f, e)
            | None -> fail (h land 4294967295n))
         else if op = 49n then (* CMP *)
           let h = rd (c, pc, 2n) in
           (pc + 2n, truth (cmp (h lsr 8n, h land 255n <> 0n, l, r)) :: rest, f, e)
         else if op = 51n then (* BIT *)
           let h = rd (c, pc, 2n) in
           let o = h lsr 8n in
           let ty = h land 255n in
           let big = r >= 256n in
           let v =
             if o = 0n then l land r else if o = 1n then l lor r else if o = 2n then l lxor r
             else if o = 3n then wrap ((if big then 0n else (l lsl r) mod two256), ty)
             else if (if ty land 128n <> 0n then l >= two255 else false) then
               (* décalage arithmétique : le signe est propagé *)
               (if big then max256 else abs (max256 - (abs (max256 - l) lsr r)))
             else if big then 0n else l lsr r in
           (pc + 2n, v :: rest, f, e)
         else if op = 54n then (* MINMAX *)
           let h = rd (c, pc, 2n) in
           let less = cmp (2n, h land 255n <> 0n, l, r) in
           (pc + 2n, (if (h lsr 8n = 0n) = less then l else r) :: rest, f, e)
         else fail e_bad_program
       | _ -> fail e_bad_program)
  else if op < 80n then
    if op = 64n then (rd (c, pc, 2n), st, f, e) (* JUMP *)
    else if op = 65n then (* JZ *)
      (match st with v :: r -> ((if v = 0n then rd (c, pc, 2n) else pc + 2n), r, f, e) | [] -> fail e_bad_program)
    else if op = 66n then (* JNZ *)
      (match st with v :: r -> ((if v <> 0n then rd (c, pc, 2n) else pc + 2n), r, f, e) | [] -> fail e_bad_program)
    else if op = 67n then fail (rd (c, pc, 4n)) (* REVERT *)
    else if op = 68n then (* EMIT : sujet (32 octets), nombre de mots *)
      let (words, r) = take_words (rd (c, pc + 32n, 1n), st, ([] : nat list)) in
      (pc + 33n, r, f, { e with ops = Tezos.emit "%pivot" (f.id, (rd (c, pc, 32n), words)) :: e.ops })
    else if op < 71n then (* RET0, RET1 *)
      let (v, st) = if op = 69n then (0n, st) else (match st with v :: r -> (v, r) | [] -> fail e_bad_program) in
      (* fin d'un sous-programme : on reprend chez l'appelant, avec ses variables *)
      (match f.calls with
       | (rpc, (locals, nloc)) :: calls ->
         (rpc, v :: st, { f with locals = locals; nloc = nloc; calls = calls; ncalls = abs (f.ncalls - 1n) }, e)
       | [] ->
         (* fin d'un programme : s'il était appelé par un autre, celui-ci reprend, avec sa pile *)
         (match e.outer with
          | (opc, (ost, outer)) :: rest -> (opc, v :: ost, outer, { e with outer = rest })
          | [] -> (halted, [v], f, e)))
    else fail e_bad_program
  else if op < 112n then
    if op = 80n then (* KEY : Keccak-256 des n mots du haut de la pile *)
      let (b, r) = take (rd (c, pc, 1n), st, 0x) in
      (pc + 1n, nat (Crypto.keccak b) :: r, f, e)
    else if op = 96n then let (r, e) = native (st, f, e) in (pc, r, f, e)
    else if op = 97n then let (r, e) = token (st, f, e) in (pc, r, f, e)
    else if op = 101n then (pc, native_of (e.s, f.id) :: st, f, e) (* NATBAL *)
    else if op = 102n then (* TOKBAL *)
      (match st with
       | token :: r -> let _ = address_of (token mod two176) in (pc, token_of (e.s, f.id, token) :: r, f, e)
       | [] -> fail e_bad_program)
    else if op = 103n then (* TOKBALOF *)
      (match st with
       | who :: token :: r ->
         let v = match program_of (who, e.s.count) with
           | Some pid -> token_of (e.s, pid, token)
           | None -> (match fa2_balance (e, token, who) with Some b -> b | None -> fail e_not_ported) in
         (pc, v :: r, f, e)
       | _ -> fail e_bad_program)
    (* TOKDEC : les décimales d'un jeton FA2 sont dans ses métadonnées, illisibles d'un contrat *)
    else if op = 104n then fail e_not_ported
    else fail e_bad_program
  else if op = 112n then (* XCALL : entrée (1 octet), nombre d'arguments (1 octet) ; pile : adresse visée, arguments *)
    let h = rd (c, pc, 2n) in
    let n = h land 255n in
    if f.depth >= 8n then fail e_call_too_deep else
    let (locals, r) = take_args (n, st, (Map.empty : (nat, nat) map)) in
    (match r with
     | target :: r ->
       let id = match program_of (target, e.s.count) with Some id -> id | None -> fail e_unknown_program in
       let code = match Big_map.find_opt id e.s.code with Some x -> x | None -> fail e_unknown_program in
       let entry = h lsr 8n in
       if entry >= rd (code, 3n, 1n) then fail e_unknown_entry else
       let (off, np, nl, flags) = header (code, entry) in
       if flags land 2n <> 0n then fail e_not_ported else
       if np <> n then fail e_bad_arguments else
       let g = { id = id; code = code; locals = locals; nloc = (if nl > n then nl else n); calls = ([] : (nat * ((nat, nat) map * nat)) list); ncalls = 0n;
                 caller = f.this; this = target; attached = 0n; depth = f.depth + 1n; lists = (Map.empty : (nat, nat) map); cosigners = ([] : nat list) } in
       (off, ([] : nat list), g, { e with outer = (pc + 2n, (r, f)) :: e.outer })
     | [] -> fail e_bad_program)
  else if op = 113n then (* TLIT *)
    let len = rd (c, pc, 2n) in
    (match slice (pc + 2n, len, c) with
     | Some b -> let (w, s) = intern (e.s, b) in (pc + 2n + len, w :: st, f, { e with s = s })
     | None -> fail e_bad_program)
  else if op = 114n then (* TCAT *)
    (match st with
     | right :: left :: r ->
       let (w, s) = intern (e.s, Bytes.concat (bytes_of (e.s, left)) (bytes_of (e.s, right))) in
       (pc, w :: r, f, { e with s = s })
     | _ -> fail e_bad_program)
  else if op = 115n then (* TDEC *)
    (match st with
     | v :: r -> let (w, s) = intern (e.s, decimal (v, 0x)) in (pc, w :: r, f, { e with s = s })
     | [] -> fail e_bad_program)
  else if op = 116n then (* TLEN *)
    (match st with
     | w :: r ->
       let last = w land 255n in
       let n = if last <> 255n then (if last > 31n then 31n else last)
         else (match Big_map.find_opt w e.s.texts with Some b -> Bytes.length b | None -> 0n) in
       (pc, n :: r, f, e)
     | [] -> fail e_bad_program)
  else if op = 117n then (* ALEN *)
    (match st with l :: r -> (pc, (l land 65535n) :: r, f, e) | [] -> fail e_bad_program)
  else if op = 118n then (* AGET *)
    (match st with
     | i :: l :: r ->
       if i >= l land 65535n then fail e_index_out_of_bounds else
       (match Map.find_opt ((l lsr 16n) + i) f.lists with
        | Some v -> (pc, v :: r, f, e)
        | None -> fail e_index_out_of_bounds)
     | _ -> fail e_bad_program)
  else fail e_bad_program

let rec run (pc, st, f, e : mach) : mach =
  if pc = halted then (pc, st, f, e) else run (step (pc, st, f, e))

(* ───────────────────────────── arguments d'un appel
   Après les mots des arguments, dans cet ordre : textes longs et listes, puis cosignataires.
     texte long   : rang de l'argument (1 octet), longueur (2 octets), octets
     liste        : 0xFE, rang de l'argument, nombre d'éléments (2 octets), un mot par élément
     cosignataire : 0xFF, son adresse (un mot de 32 octets) *)

type parsed = {
  locals : (nat, nat) map;
  lists : (nat, nat) map;
  nlists : nat;
  cosigners : nat list;
  signed_end : nat;       (* fin de ce que les cosignataires approuvent : là où commence le premier d'entre eux *)
  ps : storage
}

let rec copy_args (args, i, n, locals : bytes * nat * nat * (nat, nat) map) : (nat, nat) map =
  if i >= n then locals else copy_args (args, i + 1n, n, Map.add i (rda (args, i * 32n, 32n)) locals)

let rec copy_list (b, p, i, n, lists : bytes * nat * nat * nat * (nat, nat) map) : (nat, nat) map =
  if n = 0n then lists else copy_list (b, p + 32n, i + 1n, abs (n - 1n), Map.add i (rda (b, p, 32n)) lists)

let rec parse (b, p, np, a : bytes * nat * nat * parsed) : parsed =
  if p >= Bytes.length b then a else
  let tag = rda (b, p, 1n) in
  if tag = 255n then
    parse (b, p + 33n, np, { a with cosigners = rda (b, p + 1n, 32n) :: a.cosigners; signed_end = (match a.cosigners with [] -> p | _ -> a.signed_end) })
  else if (match a.cosigners with [] -> false | _ -> true) then fail e_bad_arguments
  else if tag = 254n then
    let h = rda (b, p + 1n, 3n) in
    let index = h lsr 16n in
    let n = h land 65535n in
    if index >= np then fail e_bad_arguments else
    parse (b, p + 4n + n * 32n, np,
      { a with locals = Map.update index (Some ((a.nlists lsl 16n) lor n)) a.locals; lists = copy_list (b, p + 4n, a.nlists, n, a.lists); nlists = a.nlists + n })
  else
    let len = rda (b, p + 1n, 2n) in
    if tag >= np then fail e_bad_arguments else
    (match slice (p + 3n, len, b) with
     | Some text ->
       let (w, s) = intern (a.ps, text) in
       parse (b, p + 3n + len, np, { a with locals = Map.update tag (Some w) a.locals; ps = s })
     | None -> fail e_bad_arguments)

(* Ce qu'un cosignataire approuve : le programme, le point d'entrée, l'appelant, le montant joint, les
   arguments, les textes et les listes. *)
let cosign_digest (id, entry, caller, attached, args, blob : nat * nat * nat * nat * bytes * bytes) : bytes =
  Crypto.sha256 (Bytes.concats [0x5069766f74436f7369676e; be32 id; be32 entry; be32 caller; be32 attached; args; blob])

(* chaque accord cité doit exister ; il est consommé *)
let rec consume (cosigners, digest, s : nat list * bytes * storage) : storage =
  match cosigners with
  | [] -> s
  | w :: r ->
    let k = (address_of w, digest) in
    if Big_map.mem k s.cosign then consume (r, digest, { s with cosign = Big_map.remove k s.cosign })
    else fail e_bad_signature

(* ───────────────────────────── points d'entrée du contrat *)

(* Appelle le point d'entrée `entry` du programme `id`. `args` : un mot de 32 octets par argument ;
   `blob` : textes longs, listes, cosignataires. Montant joint = commission + montant pour le programme. *)
[@entry] let call (p : nat * nat * bytes * bytes) (s : storage) : operation list * storage =
  let (id, entry, args, blob) = p in
  let sent = Tezos.get_amount () / 1mutez in
  if sent < s.fee then fail e_fee_required else
  let code = match Big_map.find_opt id s.code with Some c -> c | None -> fail e_unknown_program in
  if entry >= rd (code, 3n, 1n) then fail e_unknown_entry else
  let (off, np, nl, flags) = header (code, entry) in
  if flags land 2n <> 0n then fail e_not_ported else
  let attached = abs (sent - s.fee) in
  if (if attached <> 0n then flags land 1n = 0n else false) then fail e_not_payable else
  let s = if attached = 0n then s else set_native (s, id, native_of (s, id) + attached) in
  let s = { s with fees = s.fees + s.fee } in
  if Bytes.length args <> np * 32n then fail e_bad_arguments else
  let caller = word_of (Tezos.get_sender ()) in
  let a = parse (blob, 0n, np,
    { locals = copy_args (args, 0n, np, (Map.empty : (nat, nat) map)); lists = (Map.empty : (nat, nat) map); nlists = 0n;
      cosigners = ([] : nat list); signed_end = Bytes.length blob; ps = s }) in
  let s = match a.cosigners with
    | [] -> a.ps
    | _ -> consume (a.cosigners, cosign_digest (id, entry, caller, attached, args, Bytes.sub 0n a.signed_end blob), a.ps) in
  let f = { id = id; code = code; locals = a.locals; nloc = (if nl > np then nl else np); calls = ([] : (nat * ((nat, nat) map * nat)) list); ncalls = 0n;
            caller = caller; this = program_base + id; attached = attached; depth = 0n; lists = a.lists; cosigners = a.cosigners } in
  let (_, st, _, e) = run (off, ([] : nat list), f,
    { s = s; ops = ([] : operation list); pend = (Map.empty : (nat * nat, int) map); outer = ([] : (nat * (nat list * frame)) list) }) in
  let v = match st with v :: _ -> v | [] -> 0n in
  let ops = if flags land 4n <> 0n then Tezos.emit "%ret" v :: e.ops else e.ops in
  (List.fold_left (fun (acc, o : operation list * operation) -> o :: acc) ([] : operation list) ops, e.s)

(* Dépose un programme pivot compilé (immuable) ; son numéro est annoncé par l'événement `%deployed`. *)
[@entry] let deploy (code : bytes) (s : storage) : operation list * storage =
  let n = Bytes.length code in
  if n < 4n then fail e_bad_program else if n > 65535n then fail e_bad_program else
  if Bytes.sub 0n 3n code <> 0x505631 then fail e_bad_program else
  if 4n + 6n * rd (code, 3n, 1n) > n then fail e_bad_program else
  if Tezos.get_amount () <> 0mutez then fail e_not_payable else
  let id = s.count + 1n in
  ([Tezos.emit "%deployed" (id, Tezos.get_sender ())], { s with count = id; code = Big_map.add id code s.code })

(* Accord d'un cosignataire pour UN appel (empreinte : `cosign_digest`) ; `false` le retire. *)
[@entry] let cosign (p : bytes * bool) (s : storage) : operation list * storage =
  if Tezos.get_amount () <> 0mutez then fail e_not_payable else
  let k = (Tezos.get_sender (), p.0) in
  (([] : operation list), { s with cosign = Big_map.update k (if p.1 then Some unit else None) s.cosign })

[@entry] let set_fee (fee : nat) (s : storage) : operation list * storage =
  if Tezos.get_sender () <> s.owner then fail e_not_owner else
  if Tezos.get_amount () <> 0mutez then fail e_not_payable else
  if fee > max_fee then fail e_fee_too_high else
  (([] : operation list), { s with fee = fee })

(* Verse les commissions perçues. *)
[@entry] let withdraw_fees (to_ : address) (s : storage) : operation list * storage =
  if Tezos.get_sender () <> s.owner then fail e_not_owner else
  if Tezos.get_amount () <> 0mutez then fail e_not_payable else
  let c : unit contract = match Tezos.get_contract_opt to_ with Some c -> c | None -> fail e_native_transfer_failed in
  ((if s.fees = 0n then ([] : operation list) else [Tezos.transaction () (s.fees * 1mutez) c]), { s with fees = 0n })

[@entry] let transfer_ownership (owner : address) (s : storage) : operation list * storage =
  if Tezos.get_sender () <> s.owner then fail e_not_owner else
  if Tezos.get_amount () <> 0mutez then fail e_not_payable else
  (([] : operation list), { s with owner = owner })

(* ───────────────────────────── lectures (vues en chaîne) *)

(* Lecture brute de l'état d'un programme : (programme, emplacement). *)
[@view] let peek (p : nat * nat) (s : storage) : nat = sload (s, p.0, p.1)

(* Mutez détenus par un programme. *)
[@view] let native_balance (id : nat) (s : storage) : nat = native_of (s, id)

(* Jetons détenus par un programme : (programme, mot du jeton). *)
[@view] let token_balance (p : nat * nat) (s : storage) : nat = token_of (s, p.0, p.1)
