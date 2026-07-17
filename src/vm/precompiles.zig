//! precompiles.zig — Ed25519 / secp256k1 / secp256r1 precompile verification.
//!
//! ── Why this exists (vexor-conformance M2.3) ─────────────────────────────
//! M2's own RESULTS-M2.md classified all 19,292 `precompile/` corpus
//! fixtures as known-gap, reasoning "Agave verifies these against raw
//! transaction signature data before the SVM even runs -- a fundamentally
//! different check than instruction dispatch. No seam for this exists in
//! zbpf or the parts of vex_svm this harness can reach." That reasoning does
//! not survive reading Agave's own conformance harness primary source:
//!
//!   agave-4.3.0-alpha.1-src/program-runtime/src/invoke_context.rs:508-522
//!   (`process_message`):
//!     for (top_level_instruction_index, (program_id, instruction)) in
//!         message.program_instructions_iter().enumerate() {
//!         ...
//!         if self.is_precompile(program_id) {
//!             self.process_precompile(program_id, instruction.data, ...)
//!         } else {
//!             self.process_instruction(...)
//!         }
//!     }
//!
//! A precompile program_id is dispatched INSIDE `process_message`'s
//! top-level-instruction loop -- the exact same loop, same InstrContext/
//! InstrEffects-shaped fixture, same `InstrHarness` the other 8 native
//! builtins already use (see `svm/src/conformance/instr/harness.rs`'s
//! `execute_instr_with_callback` -> `process_message`). There is no separate
//! harness type and no pre-SVM stage: `ConformanceCallback::process_precompile`
//! (`svm/src/conformance/callback.rs:27-38`) calls
//! `agave_precompiles::get_precompile(program_id).verify(data,
//! instruction_datas, FeatureSet::all_enabled())` -- `precompiles/src/lib.rs`
//! -- and the result is folded into the SAME `InstrEffects.result`/
//! `custom_err` fields (`instr/harness.rs:173-179`: precompile failures
//! surface as `InstructionError::Custom`, and Firedancer's own fixture
//! generator normalizes every precompile custom code to `0`).
//!
//! Because `InstrContext` carries exactly one instruction's `data` (no
//! sibling-instruction list field exists in `protosol/proto/instr.proto`),
//! the `instruction_datas` Agave's `verify()` receives is always a
//! single-element slice containing that same `data` -- confirmed empirically
//! by decoding the full 19,292-fixture `precompile/` corpus (2026-07-17):
//! every fixture's `output.cu_avail == input.cu_avail` (precompile
//! verification burns zero CU) and `output.modified_accounts ==
//! input.accounts` byte-for-byte (no account is ever touched); the only two
//! `(result, custom_err)` pairs across the entire corpus are `(0, 0)`
//! (6,088 pass) and `(26, 0)` (13,204 fail, `Custom` ordinal 25 + 1, code
//! forced to 0 per the Firedancer normalization above).
//!
//! ── Provenance of the verify() functions below ───────────────────────────
//! The three `verify()` implementations are NOT reimplemented here. They are
//! `vex_crypto`'s (`src/crypto/compat.zig`'s already-wired `zolcrypt`
//! re-exports: `ed25519_precompile`, `secp256k1`, `secp256r1`) -- confirmed
//! by direct `diff` (2026-07-17) to be functionally byte-identical to
//! `vexor-deploy-fec-sp2m1/src/vex_crypto/{ed25519_precompile,secp256k1,
//! secp256r1}.zig`, the code the LIVE Vexor validator actually runs for
//! these three program IDs (only test-code comments/buffer-sizing differ,
//! zero differences in any `pub fn verify`/`recoverPublicKey`/
//! `ethereumAddress` body). This file therefore calls Vexor's REAL
//! precompile verification, not a fresh reimplementation -- it adds only a
//! thin identity-dispatch wrapper mirroring the shape
//! `agave_precompiles::{is_precompile,get_precompile}` exposes upstream, and
//! the shape `vexor-deploy-fec-sp2m1/src/vex_svm/native/precompiles.zig`'s
//! `PRECOMPILES` table already uses one level up in the (read-only,
//! untouched) validator tree.
//!
//! `verify()` always applies the "strict"/"ungated" semantics
//! (`FeatureSet::all_enabled()`, per `callback.rs:34`) -- matching exactly
//! what all three `vex_crypto` modules already hardcode unconditionally
//! (each takes no `feature_set` parameter at all; see their own module docs
//! for the P0-1 unconditional-strict-mode history), so no feature-gating
//! logic is needed here.

const std = @import("std");
const vex_crypto = @import("vex_crypto");

pub const ed25519_precompile = vex_crypto.ed25519_precompile;
pub const secp256k1 = vex_crypto.secp256k1;
pub const secp256r1 = vex_crypto.secp256r1;

pub const PrecompileKind = enum { ed25519, secp256k1, secp256r1 };

/// Identify which (if any) precompile owns `program_id`. Mirrors
/// `agave_precompiles::get_precompile`'s identity match (`precompiles/src/
/// lib.rs:85-92`) -- no feature gate consulted (all three are unconditionally
/// enabled per this file's module doc).
pub fn classify(program_id: *const [32]u8) ?PrecompileKind {
    if (std.mem.eql(u8, program_id, &ed25519_precompile.PROGRAM_ID)) return .ed25519;
    if (std.mem.eql(u8, program_id, &secp256k1.PROGRAM_ID)) return .secp256k1;
    if (std.mem.eql(u8, program_id, &secp256r1.PROGRAM_ID)) return .secp256r1;
    return null;
}

/// Mirrors `agave_precompiles::is_precompile` (`precompiles/src/lib.rs:75-82`).
pub fn isPrecompile(program_id: *const [32]u8) bool {
    return classify(program_id) != null;
}

/// Verify `data` (the precompile instruction's own data) against
/// `all_instr_datas` (every instruction's data in the enclosing message, in
/// order -- index 0 = instruction 0, etc.) for whichever precompile
/// `program_id` identifies. Returns `true` on success, `false` on ANY
/// validation/signature failure -- matching
/// `agave_precompiles::verify_if_precompile`'s Ok(())/Err(_) shape collapsed
/// to a bool, since every real Agave `PrecompileError` variant maps to the
/// SAME `InstructionError::Custom(_)` ordinal (25, "Custom") and the fixture
/// corpus's own custom-error-code-0 normalization means no caller needs the
/// specific variant to score a fixture (see this file's module doc). Returns
/// `false` (not a compile error / unreachable) when `program_id` is not a
/// precompile at all -- callers must gate on `isPrecompile` first, same
/// contract `zbpf.dispatchBuiltinNamed` places on its own callers re:
/// `isBuiltin`.
pub fn verify(program_id: *const [32]u8, data: []const u8, all_instr_datas: []const []const u8) bool {
    const kind = classify(program_id) orelse return false;
    switch (kind) {
        .ed25519 => ed25519_precompile.verify(data, all_instr_datas) catch return false,
        .secp256k1 => secp256k1.verify(data, all_instr_datas) catch return false,
        .secp256r1 => secp256r1.verify(data, all_instr_datas) catch return false,
    }
    return true;
}

// ── tests ─────────────────────────────────────────────────────────────────

const t = std.testing;

test "classify: identifies all three precompile program ids, rejects a random id" {
    try t.expectEqual(PrecompileKind.ed25519, classify(&ed25519_precompile.PROGRAM_ID).?);
    try t.expectEqual(PrecompileKind.secp256k1, classify(&secp256k1.PROGRAM_ID).?);
    try t.expectEqual(PrecompileKind.secp256r1, classify(&secp256r1.PROGRAM_ID).?);
    const junk = [_]u8{0xAB} ** 32;
    try t.expectEqual(@as(?PrecompileKind, null), classify(&junk));
    try t.expect(!isPrecompile(&junk));
    try t.expect(isPrecompile(&ed25519_precompile.PROGRAM_ID));
}

test "verify: ed25519 zero-sig instruction (self-referential, single-instruction message) succeeds" {
    const data = [_]u8{ 0, 0 };
    try t.expect(verify(&ed25519_precompile.PROGRAM_ID, &data, &.{&data}));
}

test "verify: ed25519 malformed data fails cleanly (no crash on adversarial input)" {
    const data = [_]u8{1}; // claims 1 sig, no room for the offset struct
    try t.expect(!verify(&ed25519_precompile.PROGRAM_ID, &data, &.{&data}));
}

test "verify: secp256k1 zero-sig instruction succeeds" {
    const data = [_]u8{0};
    try t.expect(verify(&secp256k1.PROGRAM_ID, &data, &.{&data}));
}

test "verify: secp256r1 zero declared signatures fails (unlike ed25519/secp256k1, secp256r1 requires n_sigs>=1)" {
    const data = [_]u8{ 0, 0 };
    try t.expect(!verify(&secp256r1.PROGRAM_ID, &data, &.{&data}));
}

test "verify: a non-precompile program id returns false, does not crash" {
    const junk = [_]u8{0xCD} ** 32;
    const data = [_]u8{0};
    try t.expect(!verify(&junk, &data, &.{&data}));
}

test "verify: secp256r1 full round-trip through the dispatcher (real ECDSA sign+verify, low-S enforced)" {
    const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const P256 = std.crypto.ecc.P256;
    const allocator = t.allocator;
    const message = "zbpf precompile dispatcher KAT";

    const keypair = EcdsaP256.KeyPair.generate();
    const raw_sig = try keypair.sign(message, null);

    var s = try P256.scalar.Scalar.fromBytes(raw_sig.s, .big);
    const s_big: u256 = @byteSwap(@as(u256, @bitCast(raw_sig.s)));
    const half_order: u256 = (0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551 - 1) / 2;
    if (s_big > half_order) s = s.neg();
    const signature: EcdsaP256.Signature = .{ .r = raw_sig.r, .s = s.toBytes(.big) };

    const pubkey_off: u16 = secp256r1.DATA_START;
    const sig_off: u16 = pubkey_off + secp256r1.PUBKEY_SIZE;
    const msg_off: u16 = sig_off + secp256r1.SIGNATURE_SIZE;

    const offsets: secp256r1.SignatureOffsets = .{
        .sig_offset = sig_off,
        .sig_instr_idx = std.math.maxInt(u16),
        .pubkey_offset = pubkey_off,
        .pubkey_instr_idx = std.math.maxInt(u16),
        .msg_offset = msg_off,
        .msg_size = @intCast(message.len),
        .msg_instr_idx = std.math.maxInt(u16),
    };

    const total = msg_off + message.len;
    const buf = try allocator.alloc(u8, total);
    defer allocator.free(buf);
    @memset(buf, 0);
    buf[0] = 1;
    @memcpy(buf[secp256r1.OFFSETS_START..][0..secp256r1.OFFSETS_SERIALIZED_SIZE], std.mem.asBytes(&offsets));
    @memcpy(buf[pubkey_off..][0..secp256r1.PUBKEY_SIZE], &keypair.public_key.toCompressedSec1());
    @memcpy(buf[sig_off..][0..secp256r1.SIGNATURE_SIZE], &signature.toBytes());
    @memcpy(buf[msg_off..][0..message.len], message);

    try t.expect(verify(&secp256r1.PROGRAM_ID, buf, &.{buf}));

    // Corrupt one signature byte -- must now fail.
    buf[sig_off] ^= 0xff;
    try t.expect(!verify(&secp256r1.PROGRAM_ID, buf, &.{buf}));
}
