//! PORT of curve25519-dalek 4.1.3 (BSD-3-Clause), statement by statement:
//! `CompressedEdwardsY::decompress` and `decompress::step_1` / `step_2`
//! (src/edwards.rs) and `FieldElement::sqrt_ratio_i` (src/field.rs).
//! Copyright (c) 2016-2021 isis agora lovecruft and Henry de Valence. The
//! BSD-3-Clause text is reproduced in full in the repository NOTICE file.
//! This is a port, not a clean-room rewrite.
//!
//! Edwards25519 point decoding with curve25519-dalek semantics.
//!
//! Every consensus path that turns 32 wire bytes into an Edwards25519 point
//! goes through `decode` in this file: the curve25519 syscalls
//! (`sol_curve_validate_point`, `sol_curve_group_op`,
//! `sol_curve_multiscalar_mul`), the program-derived-address on-curve test,
//! the ed25519 precompile and signature verification.
//!
//! Agave decodes these points with `CompressedEdwardsY::decompress`
//! (curve25519-dalek 4.1.3 `src/edwards.rs`, and the vendored copy of the same
//! code in solana-ed25519 0.2.4). `decode` follows that function and
//! `FieldElement::sqrt_ratio_i` (`src/field.rs`) one statement at a time, so
//! the accept set and the decoded point are dalek's for all 2^256 inputs:
//!
//!   * bit 255 is the sign of x and is masked off before y is read;
//!   * y is NOT required to be canonical: 2^255-19 <= y < 2^255 is accepted
//!     and taken modulo p;
//!   * x = 0 with the sign bit set is accepted (negating zero gives zero);
//!   * no small-order, identity or subgroup check of any kind.
//!
//! The Zig standard library decoder is deliberately not used. Its accept set
//! is not stable across toolchains: `std.crypto.ecc.Edwards25519.fromBytes`
//! in Zig 0.15.2 equals dalek, while Zig 0.17 rejects x = 0 with the sign bit
//! set (`01 00..00 80`, `ec ff..ff ff`, `ee ff..ff ff`), which Agave accepts.
//!
//! What this file takes from `std`: the field type `Fe` (the result must be a
//! `std.crypto.ecc.Edwards25519`, whose coordinates are `Fe`) and its ring
//! operations `mul`, `sq`, `add`, `sub`, `neg`, plus `Fe.fromBytes` on input
//! with bit 255 already cleared and `Fe.toBytes`. None of these can move the
//! accept rule: the rule below is a polynomial identity over GF(2^255-19), so
//! any correct field implementation gives the same answer, and every
//! predicate (equality, sign) is taken here on the canonical 32-byte encoding
//! exactly as dalek's `ct_eq` and `is_negative` do. The vectors in
//! `edwards_decode_dalek_vectors.txt`, produced by the real dalek code, pin
//! the result on whatever toolchain builds the tree (`zig build
//! test-edwards-decode`).
//!
//! Not constant time. All callers decode public data.

const std = @import("std");

pub const Edwards25519 = std.crypto.ecc.Edwards25519;
const Fe = Edwards25519.Fe;

pub const DecodeError = error{InvalidEncoding};

/// d = -121665/121666, dalek `constants::EDWARDS_D`.
const EDWARDS_D: Fe = Fe.edwards25519d;
/// sqrt(-1), dalek `constants::SQRT_M1`.
const SQRT_M1: Fe = Fe.sqrtm1;

/// dalek `FieldElement::from_bytes`: little-endian, bit 255 ignored, no range
/// check. The bit is cleared here, so the result does not depend on how the
/// field loader treats it.
fn feFromBytes(s: [32]u8) Fe {
    var masked = s;
    masked[31] &= 0x7f;
    return Fe.fromBytes(masked);
}

/// dalek `FieldElement::ct_eq`: equality of the canonical encodings.
fn feEql(a: Fe, b: Fe) bool {
    return std.mem.eql(u8, &a.toBytes(), &b.toBytes());
}

/// dalek `FieldElement::is_negative`: low bit of the canonical encoding.
fn feIsNegative(a: Fe) bool {
    return (a.toBytes()[0] & 1) != 0;
}

/// dalek `FieldElement::pow2k`: a^(2^k).
fn pow2k(a: Fe, k: usize) Fe {
    var r = a;
    var i: usize = 0;
    while (i < k) : (i += 1) r = r.sq();
    return r;
}

/// dalek `FieldElement::pow_p58`: a^((p-5)/8) = a^(2^252 - 3), same addition
/// chain as `pow22501` followed by `pow_p58`.
fn powP58(a: Fe) Fe {
    const t0 = a.sq(); //            2^1
    const t1 = t0.sq().sq(); //      2^3
    const t2 = a.mul(t1); //         2^3 + 2^0
    const t3 = t0.mul(t2); //        2^3 + 2^1 + 2^0
    const t4 = t3.sq(); //           2^4 + 2^2 + 2^1
    const t5 = t2.mul(t4); //        2^5 - 1
    const t6 = pow2k(t5, 5);
    const t7 = t6.mul(t5); //        2^10 - 1
    const t8 = pow2k(t7, 10);
    const t9 = t8.mul(t7); //        2^20 - 1
    const t10 = pow2k(t9, 20);
    const t11 = t10.mul(t9); //      2^40 - 1
    const t12 = pow2k(t11, 10);
    const t13 = t12.mul(t7); //      2^50 - 1
    const t14 = pow2k(t13, 50);
    const t15 = t14.mul(t13); //     2^100 - 1
    const t16 = pow2k(t15, 100);
    const t17 = t16.mul(t15); //     2^200 - 1
    const t18 = pow2k(t17, 50);
    const t19 = t18.mul(t13); //     2^250 - 1
    const t20 = pow2k(t19, 2); //    2^252 - 4
    return a.mul(t20); //            2^252 - 3
}

const SqrtRatio = struct {
    was_nonzero_square: bool,
    root: Fe,
};

/// dalek `FieldElement::sqrt_ratio_i(u, v)`.
///
///   (true,  +sqrt(u/v))   if v is nonzero and u/v is square
///   (true,  0)            if u is zero
///   (false, 0)            if v is zero and u is nonzero
///   (false, +sqrt(i*u/v)) if u/v is nonsquare
///
/// The root returned is the nonnegative one (canonical encoding even).
fn sqrtRatioI(u: Fe, v: Fe) SqrtRatio {
    const v3 = v.sq().mul(v);
    const v7 = v3.sq().mul(v);
    var r = u.mul(v3).mul(powP58(u.mul(v7)));
    const check = v.mul(r.sq());

    const neg_u = u.neg();
    const correct_sign_sqrt = feEql(check, u);
    const flipped_sign_sqrt = feEql(check, neg_u);
    const flipped_sign_sqrt_i = feEql(check, neg_u.mul(SQRT_M1));

    const r_prime = SQRT_M1.mul(r);
    if (flipped_sign_sqrt or flipped_sign_sqrt_i) r = r_prime;

    // Choose the nonnegative square root.
    if (feIsNegative(r)) r = r.neg();

    return .{
        .was_nonzero_square = correct_sign_sqrt or flipped_sign_sqrt,
        .root = r,
    };
}

/// Decode a compressed Edwards25519 point exactly as curve25519-dalek
/// `CompressedEdwardsY::decompress` does. `error.InvalidEncoding` is dalek's
/// `None`.
pub fn decode(s: [32]u8) DecodeError!Edwards25519 {
    // decompress::step_1
    const y = feFromBytes(s);
    const z = Fe.one;
    const yy = y.sq();
    const u = yy.sub(z); //                 u = y^2 - 1
    const v = yy.mul(EDWARDS_D).add(z); //  v = d*y^2 + 1
    const sr = sqrtRatioI(u, v);
    if (!sr.was_nonzero_square) return error.InvalidEncoding;

    // decompress::step_2: sqrt_ratio_i returns the nonnegative root, negate
    // it when the sign bit is set. Applied when x = 0 as well.
    var x = sr.root;
    if ((s[31] >> 7) != 0) x = x.neg();

    return .{ .x = x, .y = y, .z = z, .t = x.mul(y) };
}

/// True iff `decode(s)` succeeds: dalek `decompress().is_some()`, which is
/// Agave's `validate_edwards` and `bytes_are_curve_point`.
pub fn isOnCurve(s: [32]u8) bool {
    _ = decode(s) catch return false;
    return true;
}

/// True iff the y coordinate carried by `s` (bit 255 ignored) is below
/// p = 2^255 - 19, i.e. it is the reduced representative.
pub fn isCanonicalY(s: [32]u8) bool {
    // y >= p  <=>  bytes 1..30 are 0xff, byte 31 (masked) is 0x7f, byte 0 >= 0xed
    if ((s[31] & 0x7f) != 0x7f) return true;
    for (s[1..31]) |b| {
        if (b != 0xff) return true;
    }
    return s[0] < 0xed;
}
