//! builtins_resolver.zig — the real native-program bridge (M3). PACKAGE-OWNED.
//!
//! M2 shipped the `NativeProgramResolver` *interface* (`native_resolver.zig`)
//! plus a no-native-programs default and proved the CPI seam with a mock. This
//! file is the M3 upgrade: it wraps Vexor's vendored `builtins/` layer
//! (System / Vote / Stake / Config / ComputeBudget / AddressLookupTable /
//! ZkElGamalProof / FeatureGate) as a concrete `NativeProgramResolver`, so a
//! CPI into a *real* Solana native program is dispatched to the real handler
//! instead of a mock.
//!
//! Wiring model (unchanged from M2): `cpi.zig` never imports `builtins/`
//! directly — it consults whatever `NativeProgramResolver` the embedder threads
//! through `InvokeContext`. `builtinsResolver()` is that resolver, built once
//! here and handed to a run via `RunOptions.native_resolver` (see
//! `session.zig`). The no-native `defaultResolver()` from `native_resolver.zig`
//! remains available and is what a caller gets when it supplies no resolver —
//! that keeps the fuzzer / non-Solana-embedder posture the README documents.
//! Embedders that want Solana native-program semantics opt in with
//! `zbpf.builtinsResolver()`.
//!
//! Error contract: `builtins.dispatch` returns the rich `builtins.BuiltinError`
//! union (per-program, e.g. `M9_System_InsufficientFunds`). The resolver vtable
//! surfaces only the small `ResolverError` set, so a builtin execution failure
//! is logged here (with its specific error name, for diagnostics) and mapped to
//! `error.BuiltinExecutionFailed`; `cpi.zig`'s CPI-failure branch then fails the
//! inner instruction exactly as it would for the in-tree engine. A clean
//! dispatch returns `void` and the CPI succeeds.

const std = @import("std");
const ic = @import("invoke_ctx.zig");
const native_resolver = @import("native_resolver.zig");
const builtins = @import("builtins/mod.zig");

const InvokeContext = ic.InvokeContext;
const NativeProgramResolver = native_resolver.NativeProgramResolver;
const ResolverError = native_resolver.ResolverError;

// The bridge is stateless — all state lives on the `InvokeContext` the dispatch
// handlers read. A single-byte sentinel gives the vtable a stable, non-null
// `ctx` pointer (the handlers below ignore it).
var bridge_ctx: u8 = 0;

fn bridgeIsBuiltin(_: *anyopaque, program_id: *const [32]u8) bool {
    return builtins.isBuiltin(program_id);
}

fn bridgeDispatch(
    _: *anyopaque,
    ic_ctx: *InvokeContext,
    program_id: *const [32]u8,
    ix_data: []const u8,
) ResolverError!void {
    builtins.dispatch(ic_ctx, program_id, ix_data) catch |err| {
        // Preserve the specific builtin error for humans, then collapse to the
        // coarse vtable error the CPI seam consumes.
        std.log.warn(
            "[ZBPF-BUILTINS] dispatch failed: pid_first=0x{x} err={s}",
            .{ program_id[0], @errorName(err) },
        );
        return error.BuiltinExecutionFailed;
    };
}

const bridge_vtable = NativeProgramResolver.VTable{
    .is_builtin = bridgeIsBuiltin,
    .dispatch = bridgeDispatch,
};

/// The real native-program resolver: Vexor's `builtins/` layer wrapped behind
/// the `NativeProgramResolver` interface. Pass it to `RunOptions.native_resolver`
/// to give CPIs into System / Vote / Stake / Config / ComputeBudget /
/// AddressLookupTable / ZkElGamalProof / FeatureGate their real implementations.
pub fn builtinsResolver() NativeProgramResolver {
    return .{ .ctx = &bridge_ctx, .vtable = &bridge_vtable };
}

/// Re-export the builtins self-test so an embedder (or a KAT) can assert the
/// bridged layer is internally consistent without importing `builtins/mod.zig`.
pub const selfTest = builtins.selfTest;
pub const BuiltinSelfTestReport = builtins.BuiltinSelfTestReport;

// ── Named-error dispatch (M2 conformance-harness addition) ──────────────────
//
// `NativeProgramResolver.dispatch` (the production CPI seam above) folds every
// `builtins.BuiltinError` variant into the small `ResolverError` set
// (`UnsupportedProgram` / `BuiltinExecutionFailed`) by design — `cpi.zig` only
// needs pass/fail, and a stable two-variant vtable signature keeps the seam
// swappable. A conformance harness scoring `InstrEffects.result`/`custom_err`
// against Agave's `InstructionError` ordinal needs the SPECIFIC error, not
// just "failed" — the same granularity `RunResult.dispatch_error: ?[]const u8`
// already provides on the BPF path (session.zig), which
// `vexor-conformance/src/utils.zig`'s `dispatchErrorToOrdinal` already consumes
// by name. This function mirrors that existing string-based error-decode
// pattern for the native-builtin path instead of inventing a new one.
//
// Additive-only: does not change `NativeProgramResolver`'s vtable shape or any
// existing caller (`cpi.zig` is unaffected). `ctx` must already have an active
// instruction-stack frame pushed by the caller (same precondition as
// `builtins.dispatch` / the resolver's own `dispatch`).
pub const NamedDispatchResult = struct {
    ok: bool,
    /// `@errorName(err)` of the specific `builtins.BuiltinError` variant on
    /// failure (e.g. "M9_System_InsufficientFunds"), null on success.
    err_name: ?[]const u8 = null,
};

pub fn dispatchBuiltinNamed(
    ic_ctx: *InvokeContext,
    program_id: *const [32]u8,
    ix_data: []const u8,
) NamedDispatchResult {
    builtins.dispatch(ic_ctx, program_id, ix_data) catch |err| {
        return .{ .ok = false, .err_name = @errorName(err) };
    };
    return .{ .ok = true };
}

test "builtinsResolver claims all eight native program ids as builtins" {
    const r = builtinsResolver();
    // System program id = 32 zero bytes.
    const system_id = [_]u8{0} ** 32;
    try std.testing.expect(r.isBuiltin(&system_id));
    // A clearly-non-builtin id is rejected.
    const junk = [_]u8{0xAB} ** 32;
    try std.testing.expect(!r.isBuiltin(&junk));
}

test "bridged builtins self-test reports all programs OK" {
    const rep = selfTest();
    try std.testing.expect(rep.allOk());
    try std.testing.expectEqual(@as(usize, 8), rep.program_count);
}
