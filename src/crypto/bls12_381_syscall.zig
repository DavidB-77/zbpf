//! bls12_381_syscall.zig — M1 STUB (no blst FFI).
//!
//! Provenance: the in-tree Vexor `src/vex_crypto/bls12_381_syscall.zig`
//! implements the SIMD-0388 BLS12-381 syscall arms by calling into the `blst`
//! C library (`extern fn blst_*`). That FFI is a C link-time dependency zbpf
//! does not carry in M1 (zbpf links pure-Zig only; blst is not vendored).
//!
//! BLS12-381 is gated behind the `enable_bls12_381_syscall` feature, which is
//! FALSE under zbpf's default (pre-activation) feature set — so `syscalls.zig`'s
//! BLS arms are never reached. This stub provides the exact public surface
//! `syscalls.zig` references (types, size constants, and each op) so the VM
//! compiles and links, with every operation returning "unsupported" (false).
//! An embedder that flips `enable_bls12_381_syscall = true` reaches this stub
//! and gets a clean "unsupported" result, never a wrong answer — the gate is a
//! documented dead-end until a real implementation lands.
//!
//! ── M3 SCOPE NOTE (operator-ratified split) ────────────────────────────────
//! A pure-Zig BLS12-381 implementation is explicitly OUT of M3 scope. It is a
//! major standalone crypto initiative (a full field/tower/pairing build,
//! KAT-gated like the BN254 tower) that belongs in `zolcrypt`, queued as its
//! own effort — NOT gating zbpf M3. When that lands in `zolcrypt`,
//! `crypto/compat.zig` re-points at it and this stub is deleted. Until then,
//! this file stays a clearly-documented gated stub. See README "Scope and
//! status" and CHANGELOG (M3).

const std = @import("std");

// Field/point element byte sizes (matches the in-tree module + Agave).
const FQ_SIZE: usize = 48;
const FQ2_SIZE: usize = 96;

pub const GT_SIZE: usize = 12 * FQ_SIZE; // 576
pub const G1_UNCOMPRESSED_SIZE: usize = 2 * FQ_SIZE; // 96
pub const G1_COMPRESSED_SIZE: usize = FQ_SIZE; // 48
pub const G2_UNCOMPRESSED_SIZE: usize = 2 * FQ2_SIZE; // 192
pub const G2_COMPRESSED_SIZE: usize = FQ2_SIZE; // 96
pub const SCALAR_SIZE: usize = 32;
pub const MAX_PAIRING_LENGTH: usize = 8;

pub const Endianness = enum { be, le };

// ── Operations (M1: unsupported → false; out buffers left untouched) ─────────

pub fn g1Validate(input: *const [96]u8, endianness: Endianness) bool {
    _ = input;
    _ = endianness;
    return false;
}

pub fn g2Validate(input: *const [192]u8, endianness: Endianness) bool {
    _ = input;
    _ = endianness;
    return false;
}

pub fn g1Decompress(compressed: *const [48]u8, endianness: Endianness, out: *[96]u8) bool {
    _ = compressed;
    _ = endianness;
    _ = out;
    return false;
}

pub fn g2Decompress(compressed: *const [96]u8, endianness: Endianness, out: *[192]u8) bool {
    _ = compressed;
    _ = endianness;
    _ = out;
    return false;
}

pub fn g1Add(left: *const [96]u8, right: *const [96]u8, endianness: Endianness, out: *[96]u8) bool {
    _ = left;
    _ = right;
    _ = endianness;
    _ = out;
    return false;
}

pub fn g1Sub(left: *const [96]u8, right: *const [96]u8, endianness: Endianness, out: *[96]u8) bool {
    _ = left;
    _ = right;
    _ = endianness;
    _ = out;
    return false;
}

pub fn g1Mul(point: *const [96]u8, scalar: *const [32]u8, endianness: Endianness, out: *[96]u8) bool {
    _ = point;
    _ = scalar;
    _ = endianness;
    _ = out;
    return false;
}

pub fn g2Add(left: *const [192]u8, right: *const [192]u8, endianness: Endianness, out: *[192]u8) bool {
    _ = left;
    _ = right;
    _ = endianness;
    _ = out;
    return false;
}

pub fn g2Sub(left: *const [192]u8, right: *const [192]u8, endianness: Endianness, out: *[192]u8) bool {
    _ = left;
    _ = right;
    _ = endianness;
    _ = out;
    return false;
}

pub fn g2Mul(point: *const [192]u8, scalar: *const [32]u8, endianness: Endianness, out: *[192]u8) bool {
    _ = point;
    _ = scalar;
    _ = endianness;
    _ = out;
    return false;
}

pub fn pairingMap(
    g1_bytes: []const u8,
    g2_bytes: []const u8,
    num_pairs: usize,
    endianness: Endianness,
    out: *[GT_SIZE]u8,
) bool {
    _ = g1_bytes;
    _ = g2_bytes;
    _ = num_pairs;
    _ = endianness;
    _ = out;
    return false;
}
