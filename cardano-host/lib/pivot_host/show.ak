//// Aides de banc d'essai : état suivant et textes de trace relus par src/run-cardano.ts.
//// Rien ici n'est utilisé par le validateur.

use aiken/builtin
use aiken/collection/list
use aiken/primitive/string
use pivot_host/vm.{Done, Failed, Outcome}

fn join(xs: List<String>, sep: String) -> String {
  when xs is {
    [] -> @""
    [x] -> x
    [x, ..rest] -> string.concat(x, string.concat(sep, join(rest, sep)))
  }
}

fn ints(xs: List<Int>) -> String {
  join(list.map(xs, string.from_int), @",")
}

fn unit_int(u: ByteArray) -> String {
  if u == #"" {
    @"0"
  } else {
    string.from_int(builtin.bytearray_to_integer(True, u))
  }
}

fn units(xs: Pairs<ByteArray, Int>) -> String {
  join(
    list.map(
      xs,
      fn(p) {
        let Pair(u, q) = p
        string.concat(unit_int(u), string.concat(@"=", string.from_int(q)))
      },
    ),
    @";",
  )
}

/// C|ok|valeur renvoyée|événements|variations|paiements   ou   C|err|code
pub fn show(o: Outcome) -> String {
  when o is {
    Failed { code } -> string.concat(@"C|err|", string.from_int(code))
    Done { fx, ret, events, .. } ->
      join(
        [
          @"C|ok",
          string.from_int(ret),
          join(
            list.map(
              events,
              fn(e) { string.concat(string.from_int(e.1st), string.concat(@":", ints(e.2nd))) },
            ),
            @";",
          ),
          units(fx.delta),
          join(
            list.map(
              fx.pays,
              fn(p) {
                join([string.from_int(p.1st), unit_int(p.2nd), string.from_int(p.3rd)], @"=")
              },
            ),
            @";",
          ),
        ],
        @"|",
      )
  }
}

pub fn show_store(s: Pairs<Int, Int>) -> String {
  string.concat(
    @"S|",
    join(
      list.map(
        s,
        fn(p) {
          let Pair(k, v) = p
          string.concat(string.from_int(k), string.concat(@"=", string.from_int(v)))
        },
      ),
      @",",
    ),
  )
}

pub fn show_read(ws: List<Int>) -> String {
  string.concat(@"R|", ints(ws))
}

pub fn show_held(h: Pairs<ByteArray, Int>) -> String {
  string.concat(@"H|", units(h))
}

pub fn next_store(o: Outcome, before: Pairs<Int, Int>) -> Pairs<Int, Int> {
  when o is {
    Done { store, .. } -> store
    Failed { .. } -> before
  }
}

/// Ce que le programme détient après l'appel (inchangé si l'appel a échoué).
pub fn next_held(o: Outcome, before: Pairs<ByteArray, Int>) -> Pairs<ByteArray, Int> {
  when o is {
    Failed { .. } -> before
    Done { fx, .. } -> list.foldl(fx.delta, before, fn(d, acc) { add(acc, d.1st, d.2nd) })
  }
}

fn add(xs: Pairs<ByteArray, Int>, unit: ByteArray, by: Int) -> Pairs<ByteArray, Int> {
  when xs is {
    [] -> [Pair(unit, by)]
    [Pair(u, q), ..rest] ->
      if u == unit {
        [Pair(u, q + by), ..rest]
      } else {
        [Pair(u, q), ..add(rest, unit, by)]
      }
  }
}
