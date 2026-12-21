// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 matter-x
// Calcul sur les mots de 256 bits de la machine pivot : mêmes règles que la machine de
// référence (src/vm.ts) et que contracts/PivotHostBase.sol. Cairo n'a que des entiers non
// signés vérifiés : les opérations signées (complément à deux), les décalages et les
// conversions sont écrits ici, sans rien emprunter d'implicite au langage.
use core::integer::u128_byte_reverse;
use core::num::traits::{OverflowingAdd, OverflowingMul, OverflowingSub, Pow, WrappingAdd, WrappingMul, WrappingSub};

/// Bit de signe du demi-mot de poids fort.
const SIGN: u128 = 0x80000000000000000000000000000000;
/// 2^255 : valeur absolue du plus petit entier signé.
const MIN_MAG: u256 = 0x8000000000000000000000000000000000000000000000000000000000000000;
const MAX: u256 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;

pub fn is_neg(x: u256) -> bool {
    x.high >= SIGN
}

/// Opposé en complément à deux.
pub fn neg(x: u256) -> u256 {
    (~x).wrapping_add(1)
}

fn abs(x: u256) -> u256 {
    if is_neg(x) {
        neg(x)
    } else {
        x
    }
}

/// a < b, les deux lus comme des entiers signés.
pub fn slt(a: u256, b: u256) -> bool {
    let na = is_neg(a);
    if na != is_neg(b) {
        na
    } else {
        a < b
    }
}

/// 2^n, pour n < 128.
pub fn pow2_128(n: u32) -> u128 {
    2_u128.pow(n)
}

/// 2^n, pour n < 256.
pub fn pow2(n: u32) -> u256 {
    if n < 128 {
        u256 { low: pow2_128(n), high: 0 }
    } else {
        u256 { low: 0, high: pow2_128(n - 128) }
    }
}

pub fn shl(l: u256, r: u256) -> u256 {
    if r >= 256 {
        0
    } else {
        l.wrapping_mul(pow2(r.low.try_into().unwrap()))
    }
}

pub fn shr(l: u256, r: u256) -> u256 {
    if r >= 256 {
        0
    } else {
        l / pow2(r.low.try_into().unwrap())
    }
}

/// Décalage à droite arithmétique (le signe est recopié).
pub fn sar(l: u256, r: u256) -> u256 {
    if !is_neg(l) {
        shr(l, r)
    } else if r >= 256 {
        MAX
    } else {
        ~shr(~l, r)
    }
}

/// Octet de type → (signé, largeur en bits ; 256 pour « un mot entier »).
fn type_of(ty: u32) -> (bool, u32) {
    let signed = ty >= 128;
    let bytes = if signed {
        ty - 128
    } else {
        ty
    };
    (signed, if bytes == 0 || bytes >= 32 {
        256
    } else {
        bytes * 8
    })
}

/// Repli d'un mot dans un type entier : tronqué (non signé) ou signe étendu (signé).
pub fn wrap(v: u256, ty: u32) -> u256 {
    let (signed, bits) = type_of(ty);
    if bits == 256 {
        return v;
    }
    let mask = pow2(bits) - 1;
    if signed && (v & pow2(bits - 1)) != 0 {
        v | ~mask
    } else {
        v & mask
    }
}

/// Comparaison : 0 ==, 1 !=, 2 <, 3 <=, 4 >, 5 >=.
pub fn cmp(op: u32, signed: bool, l: u256, r: u256) -> bool {
    if op == 0 {
        return l == r;
    }
    if op == 1 {
        return l != r;
    }
    if signed {
        if op == 2 {
            slt(l, r)
        } else if op == 3 {
            !slt(r, l)
        } else if op == 4 {
            slt(r, l)
        } else {
            !slt(l, r)
        }
    } else if op == 2 {
        l < r
    } else if op == 3 {
        l <= r
    } else if op == 4 {
        l > r
    } else {
        l >= r
    }
}

/// Opération binaire sur les bits : 0 &, 1 |, 2 ^, 3 <<, 4 >>.
pub fn bit(op: u32, ty: u32, l: u256, r: u256) -> u256 {
    if op == 0 {
        l & r
    } else if op == 1 {
        l | r
    } else if op == 2 {
        l ^ r
    } else if op == 3 {
        wrap(shl(l, r), ty)
    } else if ty >= 128 {
        sar(l, r)
    } else {
        shr(l, r)
    }
}

/// Puissance non signée par carrés successifs ; vrai en second si elle dépasse 256 bits.
/// Un carré n'est calculé que s'il reste de l'exposant (aucun dépassement signalé à tort).
fn upow(b: u256, e: u256) -> (u256, bool) {
    let mut r: u256 = 1;
    let mut b = b;
    let mut e = e;
    loop {
        if e == 0 {
            break (r, false);
        }
        if e.low % 2 == 1 {
            let (n, over) = r.overflowing_mul(b);
            if over {
                break (0, true);
            }
            r = n;
        }
        e = e / 2;
        if e != 0 {
            let (s, over) = b.overflowing_mul(b);
            if over {
                break (0, true);
            }
            b = s;
        }
    }
}

/// Arithmétique vérifiée dans les bornes du type : 0 +, 1 −, 2 ×, 3 ÷, 4 reste, 5 puissance.
/// `None` : le résultat sort du type. Le diviseur nul est refusé par l'appelant, avant.
pub fn arith(op: u32, ty: u32, l: u256, r: u256) -> Option<u256> {
    let (signed, bits) = type_of(ty);
    if !signed {
        let (v, over) = if op == 0 {
            l.overflowing_add(r)
        } else if op == 1 {
            l.overflowing_sub(r)
        } else if op == 2 {
            l.overflowing_mul(r)
        } else if op == 3 {
            (l / r, false)
        } else if op == 4 {
            (l % r, false)
        } else {
            upow(l, r)
        };
        if over || (bits < 256 && v >= pow2(bits)) {
            return None;
        }
        return Some(v);
    }
    let ln = is_neg(l);
    let rn = is_neg(r);
    let x = if op == 0 {
        let x = l.wrapping_add(r);
        // ajouter un nombre positif ne peut pas faire baisser, ni un négatif monter
        if rn != slt(x, l) {
            return None;
        }
        x
    } else if op == 1 {
        let x = l.wrapping_sub(r);
        if rn != slt(l, x) {
            return None;
        }
        x
    } else if op == 2 {
        let (m, over) = abs(l).overflowing_mul(abs(r));
        if over {
            return None;
        }
        if ln != rn {
            if m > MIN_MAG {
                return None;
            }
            neg(m)
        } else {
            if m >= MIN_MAG {
                return None;
            }
            m
        }
    } else if op == 3 {
        // tronquée vers zéro ; seul −2^255 ÷ −1 déborde
        let m = abs(l) / abs(r);
        if ln != rn {
            neg(m)
        } else {
            if m >= MIN_MAG {
                return None;
            }
            m
        }
    } else if op == 4 {
        // le reste a le signe du dividende
        let m = abs(l) % abs(r);
        if ln {
            neg(m)
        } else {
            m
        }
    } else {
        // la puissance signée est dépliée par le compilateur (src/bytecode.ts, signedPow)
        return None;
    };
    if bits < 256 {
        let lim = pow2(bits - 1);
        if is_neg(x) {
            if neg(x) > lim {
                return None;
            }
        } else if x >= lim {
            return None;
        }
    }
    Some(x)
}

// ───────────────────────────── octets et mots

/// Inverse l'ordre des 32 octets (les hachages de Cairo sortent petit-boutistes).
pub fn reverse(x: u256) -> u256 {
    u256 { low: u128_byte_reverse(x.high), high: u128_byte_reverse(x.low) }
}

/// Octet de poids faible de `rev`, ajouté à `out` ; rend le reste.
#[inline]
fn shift_byte(ref out: Array<u8>, rev: u128) -> u128 {
    let (q, r) = DivRem::div_rem(rev, 256);
    out.append(r.try_into().unwrap());
    q
}

#[inline]
fn shift_4(ref out: Array<u8>, rev: u128) -> u128 {
    let rev = shift_byte(ref out, rev);
    let rev = shift_byte(ref out, rev);
    let rev = shift_byte(ref out, rev);
    shift_byte(ref out, rev)
}

/// Ajoute à `out` les `take` premiers octets (poids fort d'abord) de `v`, lu sur 16 octets.
/// Déroulé par paquets de quatre : c'est le chargement du programme, payé à chaque appel.
pub fn append_be(ref out: Array<u8>, v: u128, take: u32) {
    let mut rev = u128_byte_reverse(v);
    let mut left = take;
    while left >= 4 {
        rev = shift_4(ref out, rev);
        left -= 4;
    }
    while left != 0 {
        rev = shift_byte(ref out, rev);
        left -= 1;
    }
}

/// Demi-mot → 4 mots de 32 bits, poids fort d'abord.
fn append_u32s(ref out: Array<u32>, v: u128) {
    let (q, d) = DivRem::div_rem(v, 0x100000000);
    let (q, c) = DivRem::div_rem(q, 0x100000000);
    let (a, b) = DivRem::div_rem(q, 0x100000000);
    out.append(a.try_into().unwrap());
    out.append(b.try_into().unwrap());
    out.append(c.try_into().unwrap());
    out.append(d.try_into().unwrap());
}

/// Mot → 8 mots de 32 bits, poids fort d'abord (entrée de SHA-256).
pub fn append_word_u32s(ref out: Array<u32>, w: u256) {
    append_u32s(ref out, w.high);
    append_u32s(ref out, w.low);
}

/// 8 mots de 32 bits (sortie de SHA-256) → mot.
pub fn word_of_u32s(h: [u32; 8]) -> u256 {
    let [a, b, c, d, e, f, g, i] = h;
    let hi: felt252 = ((a.into() * 0x100000000 + b.into()) * 0x100000000 + c.into()) * 0x100000000 + d.into();
    let lo: felt252 = ((e.into() * 0x100000000 + f.into()) * 0x100000000 + g.into()) * 0x100000000 + i.into();
    u256 { low: lo.try_into().unwrap(), high: hi.try_into().unwrap() }
}

#[cfg(test)]
mod tests {
    use super::{arith, bit, cmp, neg, reverse, wrap};

    const I64: u32 = 0x88;
    const MIN: u256 = 0x8000000000000000000000000000000000000000000000000000000000000000;

    fn m(x: u256) -> u256 {
        neg(x)
    }

    #[test]
    fn non_signe() {
        assert!(arith(0, 8, 1, 2) == Some(3));
        assert!(arith(0, 8, 0xffffffffffffffff, 1) == None);
        assert!(arith(1, 8, 1, 2) == None);
        assert!(arith(2, 1, 16, 16) == None);
        assert!(arith(5, 8, 2, 63) == Some(0x8000000000000000));
        assert!(arith(5, 8, 2, 64) == None);
        assert!(arith(5, 8, 0, 0) == Some(1));
        assert!(arith(5, 8, 1, 0xffffffffffffffff) == Some(1));
        assert!(arith(5, 0, 2, 255) == Some(MIN));
        assert!(arith(5, 0, 2, 256) == None);
        assert!(arith(3, 0, 7, 2) == Some(3));
        assert!(arith(4, 0, 7, 2) == Some(1));
    }

    #[test]
    fn signe() {
        assert!(arith(3, I64, 7, m(2)) == Some(m(3)));
        assert!(arith(3, I64, m(7), 2) == Some(m(3)));
        assert!(arith(3, I64, m(7), m(2)) == Some(3));
        assert!(arith(4, I64, m(7), 2) == Some(m(1)));
        assert!(arith(4, I64, 7, m(2)) == Some(1));
        assert!(arith(4, I64, 7, m(1)) == Some(0));
        assert!(arith(1, I64, 0, m(0x8000000000000000)) == None);
        assert!(arith(1, I64, 0, 0x7fffffffffffffff) == Some(m(0x7fffffffffffffff)));
        assert!(arith(0, I64, 0x7fffffffffffffff, 1) == None);
        assert!(arith(0, I64, m(1), 1) == Some(0));
        assert!(arith(2, I64, m(3), 4) == Some(m(12)));
        assert!(arith(2, 0x80, m(1), MIN) == None);
        assert!(arith(2, 0x80, 1, MIN) == Some(MIN));
        assert!(arith(3, 0x80, MIN, m(1)) == None);
        assert!(arith(3, 0x80, MIN, 1) == Some(MIN));
        assert!(arith(0, 0x80, MIN, m(1)) == None);
        assert!(arith(1, 0x80, MIN, 1) == None);
        assert!(arith(1, I64, m(0x8000000000000000), 1) == None);
        assert!(arith(5, I64, 2, 2) == None);
    }

    #[test]
    fn bits_et_conversions() {
        assert!(wrap(0x1ff, 1) == 0xff);
        assert!(wrap(0xff, 0x81) == m(1));
        assert!(wrap(0x7f, 0x81) == 0x7f);
        assert!(wrap(m(129), 0x81) == 0x7f);
        assert!(wrap(m(1), 8) == 0xffffffffffffffff);
        assert!(wrap(m(1), 0) == m(1));
        assert!(bit(3, 8, 1, 63) == 0x8000000000000000);
        assert!(bit(3, 8, 1, 64) == 0);
        assert!(bit(3, 8, 5, 300) == 0);
        assert!(bit(4, 8, 0xffffffffffffffff, 1) == 0x7fffffffffffffff);
        assert!(bit(4, 0x88, m(8), 1) == m(4));
        assert!(bit(4, 0x88, m(8), 300) == m(1));
        assert!(bit(4, 0x88, 8, 300) == 0);
        assert!(cmp(2, true, m(1), 0));
        assert!(!cmp(2, false, m(1), 0));
        assert!(cmp(5, true, 0, m(1)));
        assert!(cmp(3, true, m(2), m(2)));
        assert!(reverse(1) == 0x0100000000000000000000000000000000000000000000000000000000000000);
    }
}
