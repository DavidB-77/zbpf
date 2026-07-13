//! native_resolver.zig — pluggable native-program (builtin) dispatch for CPI.
//!
//! Provenance: this file replaces the hard-wired `builtins/mod.zig` coupling
//! that the in-tree Vexor VM (`src/vex_bpf2/cpi.zig`) uses. In the validator,
//! `cpi.zig` imports `builtins/mod.zig` directly, so a CPI into a Solana native
//! program (System / Vote / Stake / Config / ComputeBudget / ALT / ZkElGamal)
//! is always routed to the built-in Rust-equivalent implementations. That makes
//! "just the sBPF VM, no Solana native programs" impossible for an embedder
//! (a fuzzer targeting only BPF opcodes, or a chain reusing sBPF as a bytecode
//! format).
//!
//! zbpf M1 breaks that coupling with a minimal `NativeProgramResolver` vtable
//! (mirroring the shape of `SyscallRegistry.asTrait()`), plus a **default
//! no-native-programs resolver**: `isBuiltin` returns false for every program
//! id, and `dispatch` returns a clean `error.UnsupportedProgram`. Pure-BPF
//! programs run; a CPI into a native program fails cleanly rather than
//! silently mis-executing.
//!
//! The full native-program set (`builtins/`) is an OPTIONAL layer, wired behind
//! this interface as the default implementation in a later milestone (M2). It
//! is deliberately NOT vendored into zbpf M1.
//!
//! The program-id constants and the comptime base58 decoder below are copied
//! verbatim from `builtins/mod.zig` because `cpi.zig`'s CPI-routing gates
//! (route_stake_bpf / route_alt_bpf) compare against them; they are pure data,
//! independent of whether any native program is actually implemented.

const std = @import("std");
const ic = @import("invoke_ctx.zig");

pub const InvokeContext = ic.InvokeContext;
pub const Pubkey32 = ic.Pubkey32;

// ── comptime base58 pubkey decoder (from builtins/mod.zig) ───────────────────

const BASE58_ALPHABET: []const u8 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn b58CharToDigit(comptime c: u8) u8 {
    inline for (BASE58_ALPHABET, 0..) |a, i| {
        if (a == c) return @intCast(i);
    }
    @compileError("invalid base58 char in comptime decode");
}

pub fn decodeBase58Pubkey(comptime s: []const u8) Pubkey32 {
    @setEvalBranchQuota(20000);
    var bytes: [64]u8 = .{0} ** 64;
    var bytes_len: usize = 0;

    inline for (s) |c| {
        var carry: u32 = b58CharToDigit(c);
        var idx: usize = 0;
        while (idx < bytes_len or carry != 0) : (idx += 1) {
            if (idx < bytes_len) carry += @as(u32, bytes[idx]) * 58;
            bytes[idx] = @intCast(carry & 0xff);
            if (idx >= bytes_len) bytes_len = idx + 1;
            carry >>= 8;
        }
    }

    var leading_ones: usize = 0;
    inline for (s) |c| {
        if (c != '1') break;
        leading_ones += 1;
    }

    const total = leading_ones + bytes_len;
    if (total != 32) @compileError("base58 pubkey did not decode to 32 bytes");

    var out: Pubkey32 = .{0} ** 32;
    var i: usize = 0;
    while (i < bytes_len) : (i += 1) {
        out[leading_ones + i] = bytes[bytes_len - 1 - i];
    }
    return out;
}

// ── native program ids (pure data; used by cpi.zig routing gates) ────────────

pub const SYSTEM_PROGRAM_ID: Pubkey32 = decodeBase58Pubkey("11111111111111111111111111111111");
pub const VOTE_PROGRAM_ID: Pubkey32 = decodeBase58Pubkey("Vote111111111111111111111111111111111111111");
pub const STAKE_PROGRAM_ID: Pubkey32 = decodeBase58Pubkey("Stake11111111111111111111111111111111111111");
pub const CONFIG_PROGRAM_ID: Pubkey32 = decodeBase58Pubkey("Config1111111111111111111111111111111111111");
pub const COMPUTE_BUDGET_PROGRAM_ID: Pubkey32 = decodeBase58Pubkey("ComputeBudget111111111111111111111111111111");
pub const ADDRESS_LOOKUP_TABLE_PROGRAM_ID: Pubkey32 = decodeBase58Pubkey("AddressLookupTab1e1111111111111111111111111");
pub const ZK_ELGAMAL_PROOF_PROGRAM_ID: Pubkey32 = decodeBase58Pubkey("ZkE1Gama1Proof11111111111111111111111111111");

// ── resolver interface + errors ──────────────────────────────────────────────

/// The errors a native-program dispatch may surface into `cpi.zig`.
///   • `UnsupportedProgram`   — the resolver does not implement this program id
///     (the no-native default resolver returns this for every id; a swappable
///     resolver may return it for ids outside its set).
///   • `BuiltinExecutionFailed` — (M3) the resolver recognised the program and
///     ran it, but the builtin itself failed (e.g. a System transfer with
///     insufficient lamports). The real builtins bridge
///     (`builtins_resolver.zig`) maps every rich `builtins.BuiltinError` onto
///     this after logging the specific error name, so `cpi.zig` can tell a
///     genuine builtin revert apart from an unresolvable program id while the
///     vtable signature stays small and stable.
pub const ResolverError = error{ UnsupportedProgram, BuiltinExecutionFailed };

/// Vtable-based native-program resolver, mirroring the shape of
/// `SyscallRegistry.asTrait()`. Embedders may supply their own implementation
/// (e.g. Vexor wires `builtins/` behind this in M2). M1 ships only the
/// default no-native-programs resolver below.
pub const NativeProgramResolver = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        is_builtin: *const fn (ctx: *anyopaque, program_id: *const [32]u8) bool,
        dispatch: *const fn (ctx: *anyopaque, ic_ctx: *InvokeContext, program_id: *const [32]u8, ix_data: []const u8) ResolverError!void,
    };

    pub fn isBuiltin(self: NativeProgramResolver, program_id: *const [32]u8) bool {
        return self.vtable.is_builtin(self.ctx, program_id);
    }

    pub fn dispatch(self: NativeProgramResolver, ic_ctx: *InvokeContext, program_id: *const [32]u8, ix_data: []const u8) ResolverError!void {
        return self.vtable.dispatch(self.ctx, ic_ctx, program_id, ix_data);
    }
};

// ── default no-native-programs resolver ──────────────────────────────────────

var default_ctx: u8 = 0;

const default_vtable = NativeProgramResolver.VTable{
    .is_builtin = defaultIsBuiltin,
    .dispatch = defaultDispatch,
};

fn defaultIsBuiltin(_: *anyopaque, _: *const [32]u8) bool {
    return false;
}

fn defaultDispatch(_: *anyopaque, _: *InvokeContext, _: *const [32]u8, _: []const u8) ResolverError!void {
    return error.UnsupportedProgram;
}

/// The default resolver: no native programs. A CPI into any native program
/// fails cleanly with `error.UnsupportedProgram`; pure-BPF programs are
/// unaffected (this path is only taken for `isBuiltin(pid) == true`, which is
/// never true under the default).
pub fn defaultResolver() NativeProgramResolver {
    return .{ .ctx = &default_ctx, .vtable = &default_vtable };
}

// ── module-level shims that `cpi.zig` calls (the default resolver, inlined) ──
//
// `cpi.zig` invokes `native_resolver.isBuiltin(pid)` / `.dispatch(...)` at
// module scope (matching the old `builtins_mod.*` call shape). These forward to
// the default resolver so the M1 build wires the no-native behavior with zero
// churn in `cpi.zig`'s control flow. When M2 threads a caller-supplied resolver
// through `InvokeContext`, these module-level entry points are replaced by
// `ctx`-carried vtable calls.

pub fn isBuiltin(program_id: *const [32]u8) bool {
    return defaultResolver().isBuiltin(program_id);
}

pub fn dispatch(ctx: *InvokeContext, program_id: *const [32]u8, ix_data: []const u8) ResolverError!void {
    return defaultResolver().dispatch(ctx, program_id, ix_data);
}
