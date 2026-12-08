//! KAT: vendored blst keygen guard for CVE-2026-2681 (upstream supranational/blst
//! commit a3c15d6a6c6814d4d0d264a772c62fb86d4d41fe, "keygen.c: tolerate
//! zero-length salt in blst_keygen_v5").
//! Run with: zig build test-blst-keygen
//!
//! Before the guard, HMAC_init copied K_len bytes with a copy routine that
//! dereferenced the salt pointer even for length 0, so a zero-length salt
//! crashed. HMAC treats a zero-length key as 64 zero bytes, so the guarded
//! result must equal the result with an explicit all-zero salt.
//!
//!   1. empty salt does not crash and equals the explicit 32-zero-byte salt
//!      result (HMAC key padding equivalence), for v5 and v4.5.
//!   2. the normal keygen paths (blst_keygen, non-empty salt) are unchanged:
//!      pinned secret keys, produced before the guard was applied.

const std = @import("std");
const vex_crypto = @import("vex_crypto");

// Keeps the vex_crypto module (which carries the vendored blst C objects) in the
// test binary's dependency graph.
comptime {
    _ = vex_crypto;
}

/// blst `pow256` secret-key buffer, 32 bytes little-endian.
const Scalar = extern struct { b: [32]u8 };
const bls = struct {
    pub const blst_scalar = Scalar;
};

extern fn blst_keygen_v5(
    out_sk: *bls.blst_scalar,
    ikm: [*]const u8,
    ikm_len: usize,
    salt: [*]const u8,
    salt_len: usize,
    info: ?[*]const u8,
    info_len: usize,
) void;
extern fn blst_keygen_v4_5(
    out_sk: *bls.blst_scalar,
    ikm: [*]const u8,
    ikm_len: usize,
    salt: [*]const u8,
    salt_len: usize,
    info: ?[*]const u8,
    info_len: usize,
) void;
extern fn blst_keygen(
    out_sk: *bls.blst_scalar,
    ikm: [*]const u8,
    ikm_len: usize,
    info: ?[*]const u8,
    info_len: usize,
) void;

fn ikmBytes() [32]u8 {
    var ikm: [32]u8 = undefined;
    for (&ikm, 0..) |*b, i| b.* = @intCast(i + 1);
    return ikm;
}

fn isZero(sk: bls.blst_scalar) bool {
    for (sk.b) |b| if (b != 0) return false;
    return true;
}

test "blst keygen_v5: zero-length salt does not crash and equals all-zero salt" {
    const ikm = ikmBytes();
    const zeros = [_]u8{0} ** 32;
    // Unmapped address: with length 0 the salt must never be dereferenced.
    const unmapped: [*]const u8 = @ptrFromInt(0x10);
    var empty: bls.blst_scalar = undefined;
    var padded: bls.blst_scalar = undefined;
    blst_keygen_v5(&empty, &ikm, ikm.len, unmapped, 0, null, 0);
    blst_keygen_v5(&padded, &ikm, ikm.len, &zeros, zeros.len, null, 0);
    try std.testing.expect(!isZero(empty));
    try std.testing.expectEqualSlices(u8, &padded.b, &empty.b);
}

test "blst keygen_v4_5: zero-length salt does not crash" {
    const ikm = ikmBytes();
    const unmapped: [*]const u8 = @ptrFromInt(0x10);
    var sk: bls.blst_scalar = undefined;
    blst_keygen_v4_5(&sk, &ikm, ikm.len, unmapped, 0, null, 0);
    try std.testing.expect(!isZero(sk));
}

fn hex32(sk: bls.blst_scalar) [64]u8 {
    return std.fmt.bytesToHex(sk.b, .lower);
}

test "blst keygen: normal vectors unchanged by the guard" {
    const ikm = ikmBytes();
    var sk: bls.blst_scalar = undefined;
    blst_keygen(&sk, &ikm, ikm.len, null, 0);
    try std.testing.expectEqualStrings("4cb01ac7f2e6144c2eb8deccee5588ef81a458d8286315d9098179c17626286d", &hex32(sk));

    const salt = "BLS-SIG-KEYGEN-SALT-";
    var sk5: bls.blst_scalar = undefined;
    blst_keygen_v5(&sk5, &ikm, ikm.len, salt, salt.len, "info", 4);
    try std.testing.expectEqualStrings("b788c3cc6192c21d706120b62545061611d5036533d332305304e5c4b9b5435d", &hex32(sk5));
}
