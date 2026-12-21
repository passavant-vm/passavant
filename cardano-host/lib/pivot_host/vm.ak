//// Machine pivot pour Cardano : exécute les MÊMES programmes que `contracts/PivotHost.sol`
//// (compilés par `src/bytecode.ts`). Ce module ne connaît pas les transactions : il calcule,
//// à partir de l'état et de l'appel, le nouvel état et les mouvements d'actifs attendus.
//// Le validateur (`validators/pivot_host.ak`) vérifie ensuite que la transaction s'y conforme.
////
//// Un mot est un entier de 0 à 2^256 - 1 ; les nombres signés sont en complément à deux.
//// NON AUDITÉ.

use aiken/builtin
use aiken/collection/list

pub const two256 =
  115792089237316195423570985008687907853269984665640564039457584007913129639936

const two255 =
  57896044618658097711785492504343953926634992332820282019728792003956564819968

// erreurs : 4 premiers octets de keccak("Nom()") — voir src/bytecode.ts
pub const not_ported = 0x664c6fdd

pub const not_payable = 0x1574f9f3

pub const record_missing = 0x17d4863c

pub const division_by_zero = 0x23d359a3

pub const incorrect_native_amount = 0x5bf94aa4

pub const missing_authorization = 0x8deff50f

pub const insufficient_balance = 0xf4d678b8

pub const unknown_entry = 0x363e9abc

pub const bad_arguments = 0x1739bb9a

pub const unknown_address = 0x27f5ce6b

pub const text_too_long = 0xd88051b5

pub const index_out_of_bounds = 0x4e23d035

pub const call_too_deep = 0xfee74968

/// Longueur maximale d'un texte, en octets.
const max_text_length = 1024

/// Contexte d'un appel. Les actifs sont désignés par leur « unité » : #"" pour l'ADA,
/// sinon l'identifiant de politique (28 octets ; nom d'actif vide).
/// - held : ce que le programme détient avant l'appel ;
/// - wallet : ce que l'appelant apporte dans la transaction.
pub type Env {
  caller: Int,
  this: Int,
  attached: Int,
  now: Int,
  held: Pairs<ByteArray, Int>,
  wallet: Pairs<ByteArray, Int>,
  /// comptes qui ont signé la transaction, en plus de l'appelant
  signers: List<Int>,
  /// listes passées en arguments, bout à bout (rempli par exec) ; l'argument vaut début * 65536 + longueur
  lists: List<Int>,
}

/// Mouvements d'actifs demandés par le programme :
/// - delta : variation de ce que détient le programme, par unité ;
/// - pays : paiements exigés (destinataire, unité, montant).
pub type Fx {
  delta: Pairs<ByteArray, Int>,
  pays: List<(Int, ByteArray, Int)>,
}

pub type Outcome {
  Done {
    store: Pairs<Int, Int>,
    fx: Fx,
    ret: Int,
    events: List<(Int, List<Int>)>,
  }
  Failed { code: Int }
}

type M {
  pc: Int,
  stack: List<Int>,
  /// variables : 32 octets chacune, bout à bout (lecture et écriture en temps constant)
  locals: ByteArray,
  /// l'état, en arbre de recherche le temps de l'exécution (voir `Tree`)
  store: Tree,
  fx: Fx,
  events: List<(Int, List<Int>)>,
  /// sous-programmes en cours : adresse de retour et variables de l'appelant
  calls: List<(Int, ByteArray)>,
}

// ───────────────────────────── octets et mots

fn b32(w: Int) -> ByteArray {
  builtin.integer_to_bytearray(True, 32, w)
}

fn int_of(b: ByteArray) -> Int {
  builtin.bytearray_to_integer(True, b)
}

fn u8(c: ByteArray, p: Int) -> Int {
  builtin.index_bytearray(c, p)
}

fn u16(c: ByteArray, p: Int) -> Int {
  u8(c, p) * 256 + u8(c, p + 1)
}

fn sel(c: ByteArray, p: Int) -> Int {
  int_of(builtin.slice_bytearray(p, 4, c))
}

fn word_at(c: ByteArray, p: Int) -> Int {
  int_of(builtin.slice_bytearray(p, 32, c))
}

/// 2^(8n)
/// 256^n, sans calcul pour les largeurs courantes (8, 32 et 1 octets).
fn limit(n: Int) -> Int {
  if n == 32 {
    two256
  } else if n == 8 {
    18446744073709551616
  } else if n == 1 {
    256
  } else {
    pow256(n)
  }
}

fn pow256(n: Int) -> Int {
  int_of(builtin.cons_bytearray(1, builtin.replicate_byte(n, 0)))
}

/// 2^r, pour r de 0 à 255
fn pow2(r: Int) -> Int {
  let small =
    when r % 8 is {
      0 -> 1
      1 -> 2
      2 -> 4
      3 -> 8
      4 -> 16
      5 -> 32
      6 -> 64
      _ -> 128
    }
  pow256(r / 8) * small
}

fn signed(w: Int) -> Int {
  if w >= two255 {
    w - two256
  } else {
    w
  }
}

fn unsigned(x: Int) -> Int {
  if x < 0 {
    x + two256
  } else {
    x
  }
}

fn truth(b: Bool) -> Int {
  if b {
    1
  } else {
    0
  }
}

/// Unité d'un jeton à partir de son mot.
pub fn unit_of(token: Int) -> ByteArray {
  builtin.integer_to_bytearray(True, 28, token)
}

/// Replie une valeur dans son type (octet de type : nombre d'octets, 0 = 32 ; 128 = signé).
fn wrap(v: Int, ty: Int) -> Int {
  let n = ty % 128
  if n == 0 || n >= 32 {
    v
  } else {
    let m = limit(n)
    let low = v % m
    if ty >= 128 && low >= m / 2 {
      low + two256 - m
    } else {
      low
    }
  }
}

fn cmp(op: Int, sg: Bool, l: Int, r: Int) -> Bool {
  let a =
    if sg {
      signed(l)
    } else {
      l
    }
  let b =
    if sg {
      signed(r)
    } else {
      r
    }
  when op is {
    0 -> a == b
    1 -> a != b
    2 -> a < b
    3 -> a <= b
    4 -> a > b
    _ -> a >= b
  }
}

fn upow(b: Int, e: Int, acc: Int, lim: Int) -> Int {
  if e == 0 {
    acc
  } else if b == 0 {
    0
  } else if b == 1 {
    acc
  } else if acc >= lim {
    lim
  } else {
    upow(b, e - 1, acc * b, lim)
  }
}

/// Arithmétique vérifiée dans les bornes du type ; None = dépassement.
fn arith(op: Int, ty: Int, l: Int, r: Int) -> Option<Int> {
  let n0 = ty % 128
  let n =
    if n0 == 0 || n0 > 32 {
      32
    } else {
      n0
    }
  let lim = limit(n)
  if ty < 128 {
    let v =
      when op is {
        0 -> l + r
        1 -> l - r
        2 -> l * r
        3 -> l / r
        4 -> l % r
        _ -> upow(l, r, 1, lim)
      }
    if v >= 0 && v < lim {
      Some(v)
    } else {
      None
    }
  } else if op > 4 {
    None
  } else {
    let a = signed(l)
    let b = signed(r)
    let half = lim / 2
    let x =
      when op is {
        0 -> a + b
        1 -> a - b
        2 -> a * b
        // division et reste tronqués vers zéro, comme Solidity
        3 -> builtin.quotient_integer(a, b)
        _ -> builtin.remainder_integer(a, b)
      }
    if x >= -half && x < half {
      Some(unsigned(x))
    } else {
      None
    }
  }
}

fn bit(op: Int, ty: Int, l: Int, r: Int) -> Int {
  when op is {
    0 -> int_of(builtin.and_bytearray(False, b32(l), b32(r)))
    1 -> int_of(builtin.or_bytearray(False, b32(l), b32(r)))
    2 -> int_of(builtin.xor_bytearray(False, b32(l), b32(r)))
    3 ->
      if r >= 256 {
        0
      } else {
        wrap(l * pow2(r) % two256, ty)
      }
    _ ->
      if ty >= 128 && l >= two255 {
        // décalage arithmétique : le signe est propagé
        if r >= 256 {
          two256 - 1
        } else {
          unsigned(signed(l) / pow2(r))
        }
      } else if r >= 256 {
        0
      } else {
        l / pow2(r)
      }
  }
}

// ───────────────────────────── listes

fn nth(xs: List<Int>, i: Int) -> Int {
  when xs is {
    [] -> fail @"BadProgram"
    [x, ..rest] ->
      if i == 0 {
        x
      } else {
        nth(rest, i - 1)
      }
  }
}

fn set_nth(xs: List<Int>, i: Int, v: Int) -> List<Int> {
  when xs is {
    [] -> fail @"BadProgram"
    [x, ..rest] ->
      if i == 0 {
        [v, ..rest]
      } else {
        [x, ..set_nth(rest, i - 1, v)]
      }
  }
}

/// Retire les n mots du sommet de la pile ; les rend dans l'ordre où ils ont été empilés.
fn take(stack: List<Int>, n: Int, acc: List<Int>) -> (List<Int>, List<Int>) {
  if n == 0 {
    (acc, stack)
  } else {
    expect [x, ..rest] = stack
    take(rest, n - 1, [x, ..acc])
  }
}

// Signature à usage unique à base de hachage (Winternitz, w = 16, SHA-256) : voir src/wots.ts.

fn ots_walk(x: ByteArray, chain: Int, from: Int) -> ByteArray {
  if from >= 15 {
    x
  } else {
    ots_walk(
      builtin.sha2_256(builtin.append_bytearray(x, builtin.integer_to_bytearray(True, 2, chain * 256 + from))),
      chain,
      from + 1,
    )
  }
}

/// Bouts de chaîne mis bout à bout ; `sum` accumule le contrôle (somme des 15 − chiffre).
fn ots_ends(digest: ByteArray, sig: List<Int>, i: Int, sum: Int) -> ByteArray {
  when sig is {
    [] -> #""
    [s, ..rest] -> {
      let d =
        if i < 64 {
          let byte = builtin.index_bytearray(digest, i / 2)
          if i % 2 == 0 {
            byte / 16
          } else {
            byte % 16
          }
        } else if i == 64 {
          sum / 256 % 16
        } else if i == 65 {
          sum / 16 % 16
        } else {
          sum % 16
        }
      let next =
        if i < 64 {
          sum + 15 - d
        } else {
          sum
        }
      builtin.append_bytearray(ots_walk(b32(s), i, d), ots_ends(digest, rest, i + 1, next))
    }
  }
}

pub fn ots_verify(key: Int, digest: Int, sig: List<Int>) -> Bool {
  int_of(builtin.sha2_256(ots_ends(b32(digest), sig, 0, 0))) == key
}

fn concat_words(ws: List<Int>) -> ByteArray {
  when ws is {
    [] -> #""
    [w, ..rest] -> builtin.append_bytearray(b32(w), concat_words(rest))
  }
}

// ───────────────────────────── état : table emplacement → mot (un mot nul n'est pas stocké)

/// Emplacement d'un état : keccak(état, à clé ?, clé).
pub fn slot_of(state: Int, keyed: Bool, key: Int) -> Int {
  int_of(
    builtin.keccak_256(
      builtin.cons_bytearray(state, builtin.cons_bytearray(truth(keyed), b32(key))),
    ),
  )
}

pub fn load(store: Pairs<Int, Int>, slot: Int) -> Int {
  when store is {
    [] -> 0
    [Pair(k, v), ..rest] ->
      if k == slot {
        v
      } else if k > slot {
        0
      } else {
        load(rest, slot)
      }
  }
}

/// L'état est tenu trié par emplacement croissant : c'est l'ordre canonique d'une table dans
/// une donnée Cardano, celui que les outils qui construisent les transactions écrivent.
pub fn save(store: Pairs<Int, Int>, slot: Int, value: Int) -> Pairs<Int, Int> {
  when store is {
    [] ->
      if value == 0 {
        []
      } else {
        [Pair(slot, value)]
      }
    [Pair(k, v), ..rest] ->
      if k == slot {
        if value == 0 {
          rest
        } else {
          [Pair(k, value), ..rest]
        }
      } else if k > slot {
        if value == 0 {
          store
        } else {
          [Pair(slot, value), ..store]
        }
      } else {
        [Pair(k, v), ..save(rest, slot, value)]
      }
  }
}

/// L'état pendant l'exécution : un arbre binaire de recherche par emplacement, construit
/// depuis la table triée de la donnée et remis à plat à la fin. Une lecture ou une écriture
/// coûte la hauteur de l'arbre, plus la taille de l'état. Une cellule remise à zéro reste
/// dans l'arbre (valeur 0) et disparaît à la mise à plat.
pub type Tree {
  Leaf
  Node { left: Tree, key: Int, value: Int, right: Tree }
}

fn tget(t: Tree, slot: Int) -> Int {
  when t is {
    Leaf -> 0
    Node { left, key, value, right } ->
      if slot == key {
        value
      } else if slot < key {
        tget(left, slot)
      } else {
        tget(right, slot)
      }
  }
}

fn tput(t: Tree, slot: Int, v: Int) -> Tree {
  when t is {
    Leaf ->
      if v == 0 {
        Leaf
      } else {
        Node { left: Leaf, key: slot, value: v, right: Leaf }
      }
    Node { left, key, value, right } ->
      if slot == key {
        Node { left, key, value: v, right }
      } else if slot < key {
        Node { left: tput(left, slot, v), key, value, right }
      } else {
        Node { left, key, value, right: tput(right, slot, v) }
      }
  }
}

/// Arbre équilibré des `n` premières cellules d'une table triée ; rend aussi le reste.
fn build(xs: Pairs<Int, Int>, n: Int) -> (Tree, Pairs<Int, Int>) {
  if n == 0 {
    (Leaf, xs)
  } else {
    let half = n / 2
    let (left, rest) = build(xs, half)
    expect [Pair(k, v), ..more] = rest
    let (right, after) = build(more, n - half - 1)
    (Node { left, key: k, value: v, right }, after)
  }
}

pub fn tree_of(store: Pairs<Int, Int>) -> Tree {
  let (t, _) = build(store, list.length(store))
  t
}

/// Table triée des cellules non nulles de l'arbre.
pub fn flatten(t: Tree, acc: Pairs<Int, Int>) -> Pairs<Int, Int> {
  when t is {
    Leaf -> acc
    Node { left, key, value, right } -> {
      let r = flatten(right, acc)
      if value == 0 {
        flatten(left, r)
      } else {
        flatten(left, [Pair(key, value), ..r])
      }
    }
  }
}

fn clear(store: Tree, slot: Int, n: Int) -> Tree {
  let s = tput(store, ( slot + n ) % two256, 0)
  if n == 0 {
    s
  } else {
    clear(s, slot, n - 1)
  }
}

// ───────────────────────────── actifs

/// Somme des quantités d'une unité (une unité peut apparaître plusieurs fois).
pub fn amount_of(xs: Pairs<ByteArray, Int>, unit: ByteArray) -> Int {
  list.foldl(
    xs,
    0,
    fn(p, acc) {
      let Pair(u, q) = p
      if u == unit {
        acc + q
      } else {
        acc
      }
    },
  )
}

fn bump(xs: Pairs<ByteArray, Int>, unit: ByteArray, by: Int) -> Pairs<ByteArray, Int> {
  when xs is {
    [] -> [Pair(unit, by)]
    [Pair(u, q), ..rest] ->
      if u == unit {
        [Pair(u, q + by), ..rest]
      } else {
        [Pair(u, q), ..bump(rest, unit, by)]
      }
  }
}

fn balance(env: Env, fx: Fx, unit: ByteArray) -> Int {
  amount_of(env.held, unit) + amount_of(fx.delta, unit)
}

/// Le programme paie `amount` à `to` ; None s'il ne détient pas assez.
fn pay(env: Env, fx: Fx, unit: ByteArray, to: Int, amount: Int) -> Option<Fx> {
  if balance(env, fx, unit) < amount {
    None
  } else {
    Some(Fx { delta: bump(fx.delta, unit, -amount), pays: [(to, unit, amount), ..fx.pays] })
  }
}

// ───────────────────────────── exécution

/// Exécute le point d'entrée `entry` du programme `code` sur l'état `store`.
// ───────────────────────────── textes
// Jusqu'à 31 octets : dans le mot (octets à gauche, longueur dans le dernier octet). Au-delà
// (1 024 au plus) : le mot est l'empreinte keccak du contenu terminée par 0xFF, et les octets
// sont rangés dans l'état du programme, à l'« état » réservé 255 : longueur, puis données.

fn put_text(store: Tree, slot: Int, b: ByteArray, i: Int, n: Int) -> Tree {
  if i * 32 >= n {
    store
  } else {
    let chunk = builtin.slice_bytearray(i * 32, 32, b)
    let v = int_of(chunk) * pow256(32 - builtin.length_of_bytearray(chunk))
    put_text(tput(store, ( slot + 1 + i ) % pow256(32), v), slot, b, i + 1, n)
  }
}

/// Texte → mot ; `None` s'il dépasse la longueur maximale.
pub fn intern(store: Tree, b: ByteArray) -> Option<(Int, Tree)> {
  let n = builtin.length_of_bytearray(b)
  if n == 0 {
    Some((0, store))
  } else if n <= 31 {
    Some((int_of(b) * pow256(32 - n) + n, store))
  } else if n > max_text_length {
    None
  } else {
    let h = int_of(builtin.keccak_256(b))
    let w = h - h % 256 + 255
    let slot = slot_of(255, True, w)
    if tget(store, slot) != 0 {
      Some((w, store))
    } else {
      Some((w, put_text(tput(store, slot, n), slot, b, 0, n)))
    }
  }
}

fn get_text(store: Tree, slot: Int, i: Int, n: Int, acc: ByteArray) -> ByteArray {
  if i * 32 >= n {
    builtin.slice_bytearray(0, n, acc)
  } else {
    get_text(
      store,
      slot,
      i + 1,
      n,
      builtin.append_bytearray(acc, b32(tget(store, ( slot + 1 + i ) % pow256(32)))),
    )
  }
}

/// Mot → octets du texte ; `None` si le mot ne désigne aucun texte connu.
pub fn bytes_of(store: Tree, w: Int) -> Option<ByteArray> {
  let last = w % 256
  if last != 255 {
    let n =
      if last > 31 {
        31
      } else {
        last
      }
    Some(builtin.slice_bytearray(0, n, b32(w)))
  } else {
    let slot = slot_of(255, True, w)
    let n = tget(store, slot)
    if n == 0 || n > max_text_length {
      None
    } else {
      Some(get_text(store, slot, 0, n, #""))
    }
  }
}

/// Écriture décimale d'un entier non signé.
fn decimal(v: Int, acc: ByteArray) -> ByteArray {
  let acc = builtin.cons_bytearray(48 + v % 10, acc)
  if v < 10 {
    acc
  } else {
    decimal(v / 10, acc)
  }
}

/// Range les textes longs passés en arguments et met leur mot à la place de l'argument.
fn bind_texts(
  texts: List<(Int, ByteArray)>,
  locals: List<Int>,
  store: Tree,
  n_args: Int,
) -> Option<(List<Int>, Tree)> {
  when texts is {
    [] -> Some((locals, store))
    [(i, b), ..rest] ->
      if i >= n_args {
        None
      } else {
        when intern(store, b) is {
          None -> None
          Some((w, store)) -> bind_texts(rest, set_nth(locals, i, w), store, n_args)
        }
      }
  }
}

/// Met bout à bout les listes passées en arguments et leur désignation à la place de l'argument.
fn bind_lists(
  lists: List<(Int, List<Int>)>,
  locals: List<Int>,
  flat: List<Int>,
  n_args: Int,
) -> Option<(List<Int>, List<Int>)> {
  when lists is {
    [] -> Some((locals, flat))
    [(i, items), ..rest] ->
      if i >= n_args {
        None
      } else {
        bind_lists(
          rest,
          set_nth(locals, i, list.length(flat) * 65536 + list.length(items)),
          list.concat(flat, items),
          n_args,
        )
      }
  }
}

/// `texts` : les textes longs passés en arguments (rang de l'argument, octets) ;
/// `lists` : les listes passées en arguments (rang de l'argument, éléments).
pub fn exec(
  code: ByteArray,
  store: Pairs<Int, Int>,
  env: Env,
  entry: Int,
  args: List<Int>,
  texts: List<(Int, ByteArray)>,
  lists: List<(Int, List<Int>)>,
) -> Outcome {
  // les fonds d'abord : sans eux, l'appel n'a pas lieu
  if env.attached > amount_of(env.wallet, #"") {
    Failed(insufficient_balance)
  } else if entry >= u8(code, 3) {
    Failed(unknown_entry)
  } else {
    let h = 4 + entry * 6
    let flags = u8(code, h + 4)
    let n_args = list.length(args)
    if flags % 4 >= 2 {
      Failed(not_ported)
    } else if env.attached > 0 && flags % 2 == 0 {
      Failed(not_payable)
    } else if n_args != u8(code, h + 2) {
      Failed(bad_arguments)
    } else {
      let extra = u8(code, h + 3) - n_args
      let locals =
        if extra > 0 {
          list.concat(args, list.repeat(0, extra))
        } else {
          args
        }
      // le montant joint est crédité au programme avant l'exécution
      let delta =
        if env.attached > 0 {
          [Pair(#"", env.attached)]
        } else {
          []
        }
      when bind_texts(texts, locals, tree_of(store), n_args) is {
        None -> Failed(bad_arguments)
        Some((locals, store)) ->
          when bind_lists(lists, locals, [], n_args) is {
            None -> Failed(bad_arguments)
            Some((locals, flat)) ->
              run(
                code,
                Env { ..env, lists: flat },
                M { pc: u16(code, h), stack: [], locals: concat_words(locals), store, fx: Fx { delta, pays: [] }, events: [], calls: [] },
              )
          }
      }
    }
  }
}

/// Rarement changé pendant l'exécution : gardé à part de la boucle principale.
type Cold {
  fx: Fx,
  events: List<(Int, List<Int>)>,
  calls: List<(Int, ByteArray)>,
}

fn local(locals: ByteArray, i: Int) -> Int {
  int_of(builtin.slice_bytearray(i * 32, 32, locals))
}

fn set_local(locals: ByteArray, i: Int, v: Int) -> ByteArray {
  let at = i * 32
  builtin.append_bytearray(
    builtin.slice_bytearray(0, at, locals),
    builtin.append_bytearray(
      b32(v),
      builtin.slice_bytearray(at + 32, builtin.length_of_bytearray(locals), locals),
    ),
  )
}

fn run(c: ByteArray, env: Env, m: M) -> Outcome {
  go(c, env, m.pc, m.stack, m.locals, m.store, Cold { fx: m.fx, events: m.events, calls: m.calls })
}

/// Boucle principale : les instructions courantes, l'état de la machine passé en arguments
/// (pas d'enregistrement à refaire à chaque pas). Le reste est traité par `cold`.
fn go(
  c: ByteArray,
  env: Env,
  pc: Int,
  stack: List<Int>,
  locals: ByteArray,
  store: Tree,
  k: Cold,
) -> Outcome {
  let op = builtin.index_bytearray(c, pc)
  let p = pc + 1
  if op < 0x20 {
    if op == 0x10 {
      go(c, env, p + 1, [local(locals, builtin.index_bytearray(c, p)), ..stack], locals, store, k)
    } else if op == 0x02 {
      go(c, env, p + 1, [builtin.index_bytearray(c, p), ..stack], locals, store, k)
    } else if op == 0x11 {
      expect [v, ..rest] = stack
      go(c, env, p + 1, rest, set_local(locals, builtin.index_bytearray(c, p), v), store, k)
    } else if op == 0x01 {
      go(c, env, p + 32, [word_at(c, p), ..stack], locals, store, k)
    } else if op == 0x16 {
      expect [_, ..rest] = stack
      go(c, env, p, rest, locals, store, k)
    } else if op == 0x19 {
      let (words, rest) = take(stack, builtin.index_bytearray(c, p), [])
      go(c, env, p + 1, [int_of(builtin.sha2_256(concat_words(words))), ..rest], locals, store, k)
    } else if op == 0x18 {
      // sous-programme : adresse (2 octets), nombre d'arguments, nombre de variables
      if list.length(k.calls) >= 16 {
        Failed(call_too_deep)
      } else {
        let n = builtin.index_bytearray(c, p + 2)
        let (args, rest) = take(stack, n, [])
        let extra = builtin.index_bytearray(c, p + 3) - n
        let fresh =
          if extra > 0 {
            builtin.append_bytearray(concat_words(args), builtin.replicate_byte(extra * 32, 0))
          } else {
            concat_words(args)
          }
        go(c, env, u16(c, p), rest, fresh, store, Cold { ..k, calls: [(p + 4, locals), ..k.calls] })
      }
    } else {
      cold(c, env, M { pc, stack, locals, store, fx: k.fx, events: k.events, calls: k.calls })
    }
  } else if op < 0x40 {
    if op == 0x30 {
      expect [r, l, ..rest] = stack
      let o = builtin.index_bytearray(c, p)
      let ty = builtin.index_bytearray(c, p + 1)
      if o == 0 && ty < 128 {
        // addition non signée : le cas de loin le plus courant
        let v = l + r
        if v < limit(
          if ty == 0 || ty > 32 {
            32
          } else {
            ty
          },
        ) {
          go(c, env, p + 6, [v, ..rest], locals, store, k)
        } else {
          Failed(sel(c, p + 2))
        }
      } else if ( o == 3 || o == 4 ) && r == 0 {
        Failed(division_by_zero)
      } else {
        when arith(o, ty, l, r) is {
          Some(v) -> go(c, env, p + 6, [v, ..rest], locals, store, k)
          None -> Failed(sel(c, p + 2))
        }
      }
    } else if op == 0x31 {
      expect [r, l, ..rest] = stack
      let o = builtin.index_bytearray(c, p)
      let v =
        if builtin.index_bytearray(c, p + 1) != 0 {
          truth(cmp(o, True, l, r))
        } else if o == 2 {
          truth(l < r)
        } else if o == 0 {
          truth(l == r)
        } else {
          truth(cmp(o, False, l, r))
        }
      go(c, env, p + 2, [v, ..rest], locals, store, k)
    } else if op == 0x35 {
      expect [v, ..rest] = stack
      go(c, env, p + 1, [wrap(v, builtin.index_bytearray(c, p)), ..rest], locals, store, k)
    } else if op == 0x23 {
      expect [slot, ..rest] = stack
      go(c, env, p, [tget(store, slot), ..rest], locals, store, k)
    } else if op == 0x20 {
      expect [key, ..rest] = stack
      go(c, env, p + 1, [slot_of(builtin.index_bytearray(c, p), True, key), ..rest], locals, store, k)
    } else if op == 0x24 {
      expect [slot, v, ..rest] = stack
      go(c, env, p, rest, locals, tput(store, slot, v), k)
    } else if op == 0x21 {
      go(c, env, p + 1, [slot_of(builtin.index_bytearray(c, p), False, 0), ..stack], locals, store, k)
    } else if op == 0x32 {
      expect [v, ..rest] = stack
      go(c, env, p, [truth(v == 0), ..rest], locals, store, k)
    } else if op == 0x22 {
      expect [slot, ..rest] = stack
      go(c, env, p + 1, [( slot + builtin.index_bytearray(c, p) ) % two256, ..rest], locals, store, k)
    } else {
      cold(c, env, M { pc, stack, locals, store, fx: k.fx, events: k.events, calls: k.calls })
    }
  } else if op == 0x41 {
    expect [v, ..rest] = stack
    if v == 0 {
      go(c, env, u16(c, p), rest, locals, store, k)
    } else {
      go(c, env, p + 2, rest, locals, store, k)
    }
  } else if op == 0x40 {
    go(c, env, u16(c, p), stack, locals, store, k)
  } else if op == 0x42 {
    expect [v, ..rest] = stack
    if v != 0 {
      go(c, env, u16(c, p), rest, locals, store, k)
    } else {
      go(c, env, p + 2, rest, locals, store, k)
    }
  } else if op == 0x76 {
    expect [i, l, ..rest] = stack
    if i >= l % 65536 {
      Failed(index_out_of_bounds)
    } else {
      when list.at(env.lists, l / 65536 + i) is {
        Some(x) -> go(c, env, p, [x, ..rest], locals, store, k)
        None -> Failed(index_out_of_bounds)
      }
    }
  } else if op == 0x46 {
    expect [v, ..rest] = stack
    when k.calls is {
      [] -> Done { store: flatten(store, []), fx: k.fx, ret: v, events: list.reverse(k.events) }
      [(back, saved), ..calls] -> go(c, env, back, [v, ..rest], saved, store, Cold { ..k, calls })
    }
  } else if op == 0x45 {
    when k.calls is {
      [] -> Done { store: flatten(store, []), fx: k.fx, ret: 0, events: list.reverse(k.events) }
      [(back, saved), ..calls] -> go(c, env, back, [0, ..stack], saved, store, Cold { ..k, calls })
    }
  } else if op == 0x75 {
    expect [l, ..rest] = stack
    go(c, env, p, [l % 65536, ..rest], locals, store, k)
  } else {
    cold(c, env, M { pc, stack, locals, store, fx: k.fx, events: k.events, calls: k.calls })
  }
}

fn cold(c: ByteArray, env: Env, m: M) -> Outcome {
  let op = u8(c, m.pc)
  let p = m.pc + 1
  if op == 0x12 {
    run(c, env, M { ..m, pc: p, stack: [env.caller, ..m.stack] })
  } else if op == 0x13 {
    run(c, env, M { ..m, pc: p, stack: [env.this, ..m.stack] })
  } else if op == 0x14 {
    run(c, env, M { ..m, pc: p, stack: [env.now, ..m.stack] })
  } else if op == 0x15 {
    run(c, env, M { ..m, pc: p, stack: [env.attached, ..m.stack] })
  } else if op == 0x25 {
    expect [slot, ..] = m.stack
    if tget(m.store, slot) == 0 {
      Failed(record_missing)
    } else {
      run(c, env, M { ..m, pc: p })
    }
  } else if op == 0x26 {
    expect [slot, ..rest] = m.stack
    if tget(m.store, slot) != 0 {
      Failed(sel(c, p))
    } else {
      run(c, env, M { ..m, pc: p + 4, stack: rest, store: tput(m.store, slot, 1) })
    }
  } else if op == 0x27 {
    expect [slot, ..rest] = m.stack
    run(c, env, M { ..m, pc: p + 1, stack: rest, store: clear(m.store, slot, u8(c, p)) })
  } else if op == 0x33 {
    expect [r, l, ..rest] = m.stack
    run(c, env, M { ..m, pc: p + 2, stack: [bit(u8(c, p), u8(c, p + 1), l, r), ..rest] })
  } else if op == 0x34 {
    expect [v, ..rest] = m.stack
    run(c, env, M { ..m, pc: p + 1, stack: [wrap(two256 - 1 - v, u8(c, p)), ..rest] })
  } else if op == 0x36 {
    expect [r, l, ..rest] = m.stack
    let less = cmp(2, u8(c, p + 1) != 0, l, r)
    let v =
      if ( u8(c, p) == 0 ) == less {
        l
      } else {
        r
      }
    run(c, env, M { ..m, pc: p + 2, stack: [v, ..rest] })
  } else if op == 0x37 {
    // adresse dérivée d'une clé : rien à tronquer ici
    run(c, env, M { ..m, pc: p })
  } else if op == 0x43 {
    Failed(sel(c, p))
  } else if op == 0x44 {
    let (words, rest) = take(m.stack, u8(c, p + 32), [])
    run(
      c,
      env,
      M { ..m, pc: p + 33, stack: rest, events: [(word_at(c, p), words), ..m.events] },
    )
  } else if op == 0x50 {
    let (words, rest) = take(m.stack, u8(c, p), [])
    let k = int_of(builtin.keccak_256(concat_words(words)))
    run(c, env, M { ..m, pc: p + 1, stack: [k, ..rest] })
  } else if op == 0x60 {
    // pile : from, to, amount
    expect [amount, to, from, ..rest] = m.stack
    if from == env.caller {
      // l'appelant ne paie en ADA que par le montant joint, déjà crédité au programme
      if env.attached != amount {
        Failed(incorrect_native_amount)
      } else if to == env.this {
        run(c, env, M { ..m, pc: p, stack: rest })
      } else {
        paid(c, env, m, p, rest, pay(env, m.fx, #"", to, amount))
      }
    } else if from != env.this {
      Failed(missing_authorization)
    } else if to == env.this {
      run(c, env, M { ..m, pc: p, stack: rest })
    } else {
      paid(c, env, m, p, rest, pay(env, m.fx, #"", to, amount))
    }
  } else if op == 0x61 {
    // pile : token, from, to, amount
    expect [amount, to, from, token, ..rest] = m.stack
    let unit = unit_of(token)
    if from == env.this {
      if to == env.this {
        run(c, env, M { ..m, pc: p, stack: rest })
      } else {
        paid(c, env, m, p, rest, pay(env, m.fx, unit, to, amount))
      }
    } else if from == env.caller {
      if amount_of(env.wallet, unit) < amount {
        Failed(insufficient_balance)
      } else if to == env.this {
        // l'appelant apporte les jetons dans la transaction
        let fx = Fx { ..m.fx, delta: bump(m.fx.delta, unit, amount) }
        run(c, env, M { ..m, pc: p, stack: rest, fx: fx })
      } else {
        let fx = Fx { ..m.fx, pays: [(to, unit, amount), ..m.fx.pays] }
        run(c, env, M { ..m, pc: p, stack: rest, fx: fx })
      }
    } else {
      // jamais chez un tiers, même s'il a signé la transaction
      Failed(missing_authorization)
    }
  } else if op == 0x65 {
    run(c, env, M { ..m, pc: p, stack: [balance(env, m.fx, #""), ..m.stack] })
  } else if op == 0x66 {
    expect [token, ..rest] = m.stack
    run(c, env, M { ..m, pc: p, stack: [balance(env, m.fx, unit_of(token)), ..rest] })
  } else if op == 0x67 {
    expect [who, token, ..rest] = m.stack
    if who == env.this {
      run(c, env, M { ..m, pc: p, stack: [balance(env, m.fx, unit_of(token)), ..rest] })
    } else if who == env.caller {
      run(c, env, M { ..m, pc: p, stack: [amount_of(env.wallet, unit_of(token)), ..rest] })
    } else {
      // un validateur Cardano ne voit pas le solde d'un tiers
      Failed(unknown_address)
    }
  } else if op == 0x71 {
    let len = u16(c, p)
    when intern(m.store, builtin.slice_bytearray(p + 2, len, c)) is {
      None -> Failed(text_too_long)
      Some((w, store)) -> run(c, env, M { ..m, pc: p + 2 + len, stack: [w, ..m.stack], store: store })
    }
  } else if op == 0x72 {
    expect [right, left, ..rest] = m.stack
    when (bytes_of(m.store, left), bytes_of(m.store, right)) is {
      (Some(l), Some(r)) ->
        when intern(m.store, builtin.append_bytearray(l, r)) is {
          None -> Failed(text_too_long)
          Some((w, store)) -> run(c, env, M { ..m, pc: p, stack: [w, ..rest], store: store })
        }
      _ -> Failed(bad_arguments)
    }
  } else if op == 0x73 {
    expect [v, ..rest] = m.stack
    when intern(m.store, decimal(v, #"")) is {
      None -> Failed(text_too_long)
      Some((w, store)) -> run(c, env, M { ..m, pc: p, stack: [w, ..rest], store: store })
    }
  } else if op == 0x74 {
    expect [w, ..rest] = m.stack
    let last = w % 256
    let n =
      if last == 255 {
        tget(m.store, slot_of(255, True, w))
      } else if last > 31 {
        31
      } else {
        last
      }
    run(c, env, M { ..m, pc: p, stack: [n, ..rest] })
  } else if op == 0x17 {
    // cette adresse a-t-elle autorisé l'appel ? l'appelant, ou un autre signataire de la transaction
    expect [who, ..rest] = m.stack
    run(c, env, M { ..m, pc: p, stack: [truth(who == env.caller || list.has(env.signers, who)), ..rest] })
  } else if op == 0x1a {
    expect [l, digest, key, ..rest] = m.stack
    let sig = list.take(list.drop(env.lists, l / 65536), l % 65536)
    let ok = list.length(sig) == 67 && ots_verify(key, digest, sig)
    run(c, env, M { ..m, pc: p, stack: [truth(ok), ..rest] })
  } else {
    // 0x68 (décimales d'un jeton) : information absente de la chaîne ; tout autre code : programme invalide
    Failed(unknown_address)
  }
}

fn paid(c: ByteArray, env: Env, m: M, p: Int, rest: List<Int>, fx: Option<Fx>) -> Outcome {
  when fx is {
    Some(f) -> run(c, env, M { ..m, pc: p, stack: rest, fx: f })
    None -> Failed(insufficient_balance)
  }
}
