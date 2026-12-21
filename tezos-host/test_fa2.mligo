(* Jeton FA2 (TZIP-12) d'ESSAI : plusieurs jetons dans un contrat, création libre par l'administrateur.
   Il sert au banc de l'interpréteur Tezos (src/run-tezos.ts) ; ce n'est pas un jeton à déployer.

   Ce que l'interpréteur attend d'un jeton FA2 :
   - le point d'entrée standard `transfer` ;
   - les erreurs standard FA2_INSUFFICIENT_BALANCE et FA2_NOT_OPERATOR ;
   - pour lire le solde d'un compte pendant un appel : la vue en chaîne
     `get_balance : pair address nat -> nat` (facultative ; sans elle l'interpréteur répond NotPorted). *)

type storage = {
  admin : address;
  ledger : (address * nat, nat) big_map;                  (* (détenteur, jeton) → solde *)
  operators : (address * (address * nat), unit) big_map   (* (détenteur, (opérateur, jeton)) *)
}

type transfer_param = (address * (address * (nat * nat)) list) list

type operator_update =
  | Add_operator of address * (address * nat)
  | Remove_operator of address * (address * nat)

let balance_of_ (s, who, id : storage * address * nat) : nat =
  match Big_map.find_opt (who, id) s.ledger with Some v -> v | None -> 0n

let credit (s, who, id, amount : storage * address * nat * nat) : storage =
  let v = balance_of_ (s, who, id) + amount in
  { s with ledger = Big_map.update (who, id) (if v = 0n then None else Some v) s.ledger }

[@entry] let transfer (p : transfer_param) (s : storage) : operation list * storage =
  let one (s, x : storage * (address * (address * (nat * nat)) list)) : storage =
    let (from_, txs) = x in
    List.fold_left
      (fun (s, tx : storage * (address * (nat * nat))) ->
        let (to_, (id, amount)) = tx in
        let _ = if Tezos.get_sender () <> from_ then
          (if Big_map.mem (from_, (Tezos.get_sender (), id)) s.operators then unit else failwith "FA2_NOT_OPERATOR") else unit in
        let have = balance_of_ (s, from_, id) in
        if have < amount then failwith "FA2_INSUFFICIENT_BALANCE" else
        let v = abs (have - amount) in
        credit ({ s with ledger = Big_map.update (from_, id) (if v = 0n then None else Some v) s.ledger }, to_, id, amount))
      s txs in
  (([] : operation list), List.fold_left one s p)

[@entry] let update_operators (p : operator_update list) (s : storage) : operation list * storage =
  let one (s, u : storage * operator_update) : storage =
    match u with
    | Add_operator (owner, k) ->
      if Tezos.get_sender () <> owner then failwith "FA2_NOT_OWNER" else { s with operators = Big_map.update (owner, k) (Some unit) s.operators }
    | Remove_operator (owner, k) ->
      if Tezos.get_sender () <> owner then failwith "FA2_NOT_OWNER" else { s with operators = Big_map.update (owner, k) None s.operators } in
  (([] : operation list), List.fold_left one s p)

[@entry] let balance_of (p : (address * nat) list * ((address * nat) * nat) list contract) (s : storage) : operation list * storage =
  let (requests, callback) = p in
  let answers = List.map (fun (r : address * nat) -> (r, balance_of_ (s, r.0, r.1))) requests in
  ([Tezos.transaction answers 0mutez callback], s)

(* ESSAIS : l'administrateur crée des jetons (détenteur, jeton, montant). *)
[@entry] let mint (p : (address * (nat * nat)) list) (s : storage) : operation list * storage =
  if Tezos.get_sender () <> s.admin then failwith "NOT_ADMIN" else
  (([] : operation list), List.fold_left (fun (s, x : storage * (address * (nat * nat))) -> credit (s, x.0, x.1.0, x.1.1)) s p)

[@view] let get_balance (p : address * nat) (s : storage) : nat = balance_of_ (s, p.0, p.1)
