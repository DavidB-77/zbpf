//! KATs for `edwards_decode.zig` against real curve25519-dalek output.
//!
//! `edwards_decode_dalek_vectors.txt` was printed by a Rust program linking
//! the crates Agave v4.5.0-rc.1 pins (curve25519-dalek 4.1.3 and 3.2.0,
//! solana-curve25519 4.0.1, solana-address 2.9.0, solana-ed25519 0.2.4). The
//! `D` lines hold, per 32-byte input: dalek's accept/reject, dalek's
//! `compress()` of the decoded point, `is_small_order()`, and
//! solana-curve25519 `add_edwards(input, basepoint)`.
//!
//! This file uses only `std` and the decoder, and only language forms that
//! both Zig 0.15.2 and Zig 0.17 accept, so the same source runs under either
//! toolchain: `zig test src/crypto/edwards_decode_kat.zig`.

const std = @import("std");
const builtin = @import("builtin");
const edwards_decode = @import("edwards_decode.zig");

const Edwards25519 = std.crypto.ecc.Edwards25519;
const Fe = Edwards25519.Fe;

const vectors = @embedFile("edwards_decode_dalek_vectors.txt");

/// Number of `D` lines in the vector file. A truncated or regenerated file
/// must not pass silently.
const expected_d_lines: usize = 5261;
/// Totals over the `D` lines of the vector file: accepted inputs, accepted
/// inputs that are small-order points, accepted inputs whose encoding is not
/// canonical (dalek's re-encoding differs from the input).
const expected_accept: usize = 2756;
const expected_small: usize = 34;
const expected_noncanonical_accept: usize = 36;

fn hexNibble(c: u8) u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => unreachable,
    };
}

fn hex32(s: []const u8) [32]u8 {
    std.debug.assert(s.len == 64);
    var out: [32]u8 = undefined;
    for (&out, 0..) |*b, i| b.* = (hexNibble(s[2 * i]) << 4) | hexNibble(s[2 * i + 1]);
    return out;
}

const DLine = struct {
    tag: []const u8,
    input: [32]u8,
    accept: bool,
    out: [32]u8,
    small_order: bool,
    add_base: [32]u8,
};

const DIter = struct {
    lines: std.mem.TokenIterator(u8, .scalar),

    fn init() DIter {
        return .{ .lines = std.mem.tokenizeScalar(u8, vectors, '\n') };
    }

    fn next(self: *DIter) ?DLine {
        while (self.lines.next()) |line| {
            if (line.len < 2 or line[0] != 'D' or line[1] != ' ') continue;
            var f = std.mem.tokenizeScalar(u8, line, ' ');
            _ = f.next().?;
            const tag = f.next().?;
            const input = hex32(f.next().?);
            const accept = f.next().?[0] == '1';
            const out_s = f.next().?;
            const small_s = f.next().?;
            const add_s = f.next().?;
            const zero: [32]u8 = @splat(0);
            return .{
                .tag = tag,
                .input = input,
                .accept = accept,
                .out = if (accept) hex32(out_s) else zero,
                .small_order = accept and small_s[0] == '1',
                .add_base = if (accept) hex32(add_s) else zero,
            };
        }
        return null;
    }
};

fn feEql(a: Fe, b: Fe) bool {
    return std.mem.eql(u8, &a.toBytes(), &b.toBytes());
}

fn feSmall(n: u8) Fe {
    var b: [32]u8 = @splat(0);
    b[0] = n;
    return Fe.fromBytes(b);
}

const identity_bytes: [32]u8 = blk: {
    var b: [32]u8 = @splat(0);
    b[0] = 1;
    break :blk b;
};

const basepoint_bytes = hex32("5866666666666666666666666666666666666666666666666666666666666666");

test "edwards_decode: field constants are dalek's EDWARDS_D and SQRT_M1" {
    // Canonical little-endian encodings of the two constants.
    const d_bytes = hex32("a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352");
    const i_bytes = hex32("b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b");
    try std.testing.expectEqualSlices(u8, &d_bytes, &Fe.edwards25519d.toBytes());
    try std.testing.expectEqualSlices(u8, &i_bytes, &Fe.sqrtm1.toBytes());

    // Independent of the bytes above: d * 121666 = -121665 and i^2 = -1.
    var n121666: [32]u8 = @splat(0);
    n121666[0] = 0x42;
    n121666[1] = 0xdb;
    n121666[2] = 0x01;
    var n121665 = n121666;
    n121665[0] = 0x41;
    const lhs = Fe.edwards25519d.mul(Fe.fromBytes(n121666)).add(Fe.fromBytes(n121665));
    try std.testing.expect(feEql(lhs, Fe.zero));
    try std.testing.expect(feEql(Fe.sqrtm1.sq().add(Fe.one), Fe.zero));
}

test "edwards_decode: field loader and encoder behave as the decoder assumes" {
    // y = p + k (bit 255 clear) must load as k, for every non-canonical value.
    var k: u8 = 0;
    while (k < 19) : (k += 1) {
        var b: [32]u8 = @splat(0xff);
        b[31] = 0x7f;
        b[0] = 0xed + k;
        try std.testing.expect(!edwards_decode.isCanonicalY(b));
        try std.testing.expect(feEql(Fe.fromBytes(b), feSmall(k)));
        var expect: [32]u8 = @splat(0);
        expect[0] = k;
        try std.testing.expectEqualSlices(u8, &expect, &Fe.fromBytes(b).toBytes());
        // the sign bit never changes the canonical-y answer
        b[31] = 0xff;
        try std.testing.expect(!edwards_decode.isCanonicalY(b));
    }
    // p - 1 is the largest canonical y.
    var pm1: [32]u8 = @splat(0xff);
    pm1[31] = 0x7f;
    pm1[0] = 0xec;
    try std.testing.expect(edwards_decode.isCanonicalY(pm1));
    try std.testing.expectEqualSlices(u8, &pm1, &Fe.fromBytes(pm1).toBytes());
    pm1[31] = 0xff;
    try std.testing.expect(edwards_decode.isCanonicalY(pm1));
    // negation and subtraction round-trip through the canonical encoding
    try std.testing.expect(feEql(feSmall(5).neg().add(feSmall(5)), Fe.zero));
    try std.testing.expect(feEql(Fe.zero.neg(), Fe.zero));
    try std.testing.expect(feEql(feSmall(3).sub(feSmall(5)).add(feSmall(2)), Fe.zero));
}

test "edwards_decode: x = 0 with the sign bit set is accepted (dalek), three encodings" {
    // curve25519-dalek accepts all three; Zig 0.17 std rejects all three.
    const y1_sign = hex32("0100000000000000000000000000000000000000000000000000000000000080");
    const ypm1_sign = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    const ypp1_sign = hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    const order2 = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");

    const a = try edwards_decode.decode(y1_sign);
    try std.testing.expectEqualSlices(u8, &identity_bytes, &a.toBytes());
    const b = try edwards_decode.decode(ypm1_sign);
    try std.testing.expectEqualSlices(u8, &order2, &b.toBytes());
    const c = try edwards_decode.decode(ypp1_sign);
    try std.testing.expectEqualSlices(u8, &identity_bytes, &c.toBytes());

    try std.testing.expect(edwards_decode.isOnCurve(y1_sign));
    try std.testing.expect(edwards_decode.isOnCurve(ypm1_sign));
    try std.testing.expect(edwards_decode.isOnCurve(ypp1_sign));
}

test "edwards_decode: every dalek vector decodes to dalek's answer" {
    const base = try edwards_decode.decode(basepoint_bytes);
    var it = DIter.init();
    var n: usize = 0;
    var n_accept: usize = 0;
    var n_small: usize = 0;
    var n_noncanonical_accept: usize = 0;
    while (it.next()) |v| {
        n += 1;
        try std.testing.expectEqual(v.accept, edwards_decode.isOnCurve(v.input));
        const p = edwards_decode.decode(v.input) catch {
            try std.testing.expect(!v.accept);
            continue;
        };
        try std.testing.expect(v.accept);
        n_accept += 1;

        // Same point as dalek: canonical re-encoding matches compress().
        try std.testing.expectEqualSlices(u8, &v.out, &p.toBytes());

        // Coordinates are what dalek's step_2 builds: Z = 1, T = X*Y, Y is the
        // input y, X has the requested sign unless it is zero, and (X, Y) is
        // on the curve: -x^2 + y^2 = 1 + d*x^2*y^2.
        try std.testing.expect(feEql(p.z, Fe.one));
        try std.testing.expect(feEql(p.t, p.x.mul(p.y)));
        var masked = v.input;
        masked[31] &= 0x7f;
        try std.testing.expect(feEql(p.y, Fe.fromBytes(masked)));
        const sign: u8 = v.input[31] >> 7;
        const x_is_zero = feEql(p.x, Fe.zero);
        if (!x_is_zero) try std.testing.expectEqual(sign, p.x.toBytes()[0] & 1);
        const xx = p.x.sq();
        const yy = p.y.sq();
        try std.testing.expect(feEql(yy.sub(xx), Fe.one.add(Fe.edwards25519d.mul(xx).mul(yy))));

        // The encoding is canonical exactly when re-encoding returns the input.
        const canonical = std.mem.eql(u8, &v.input, &v.out);
        try std.testing.expectEqual(canonical, edwards_decode.isCanonicalY(v.input) and !(x_is_zero and sign == 1));
        if (!canonical) n_noncanonical_accept += 1;

        // The decoded point works in the group law the way dalek's does:
        // P + B equals solana-curve25519 add_edwards(P, B).
        try std.testing.expectEqualSlices(u8, &v.add_base, &p.add(base).toBytes());

        // dalek is_small_order(): [8]P is the identity.
        const p8 = p.dbl().dbl().dbl();
        const is_small = std.mem.eql(u8, &identity_bytes, &p8.toBytes());
        try std.testing.expectEqual(v.small_order, is_small);
        if (is_small) n_small += 1;
    }
    try std.testing.expectEqual(expected_d_lines, n);
    try std.testing.expectEqual(expected_accept, n_accept);
    try std.testing.expectEqual(expected_small, n_small);
    try std.testing.expectEqual(expected_noncanonical_accept, n_noncanonical_accept);
}

test "edwards_decode: relation to the standard library decoder" {
    // The standard library decoder is not used by zbpf any more. This test
    // records how it relates to dalek on the toolchain running the test:
    // wherever the two disagree, dalek accepts an x = 0 encoding with the sign
    // bit set and the standard library rejects it. On Zig 0.15 there is no
    // disagreement at all, which is why moving the call sites to
    // `edwards_decode.decode` changes no result on 0.15.2.
    var it = DIter.init();
    var disagreements: usize = 0;
    while (it.next()) |v| {
        const ours = edwards_decode.decode(v.input) catch null;
        const theirs = Edwards25519.fromBytes(v.input) catch null;
        if (ours != null and theirs != null) {
            try std.testing.expectEqualSlices(u8, &ours.?.toBytes(), &theirs.?.toBytes());
            continue;
        }
        if (ours == null and theirs == null) continue;
        disagreements += 1;
        try std.testing.expect(ours != null and theirs == null);
        try std.testing.expect(feEql(ours.?.x, Fe.zero));
        try std.testing.expectEqual(@as(u8, 1), v.input[31] >> 7);
    }
    if (builtin.zig_version.major == 0 and builtin.zig_version.minor == 15) {
        try std.testing.expectEqual(@as(usize, 0), disagreements);
    }
}
