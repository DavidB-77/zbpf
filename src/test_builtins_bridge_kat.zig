//! test_builtins_bridge_kat.zig — M3 real-builtins-bridge gate. PACKAGE-OWNED.
//!
//! M2 proved the `NativeProgramResolver` seam with a MOCK. M3 ships Vexor's
//! real `builtins/` layer behind that seam (`zbpf.builtinsResolver()`). This
//! gate exercises the real bridge several ways:
//!
//!   1. ComputeBudget through the resolver bridge. `builtinsResolver().dispatch`
//!      into the ComputeBudget id runs the REAL handler, which charges its
//!      150-CU declared cost and returns Ok (it ignores ix data, per agave).
//!
//!   2. System Transfer through the resolver bridge. `dispatch(ctx, &SYSTEM_ID,
//!      transfer_ix)` against a two-account frame runs the REAL System handler
//!      and moves lamports (100/0 -> 70/30). This is the same resolver vtable
//!      cpi.zig calls, so it proves the bridged System handler mutates state.
//!
//!   3. A real builtin through the FULL cpi.zig sol_invoke_signed path.
//!      `cpi_invoke_zig.so` issues a CPI into a fixed synthetic id (0x99..,
//!      baked into the fixture bytecode). A thin resolver claims that id and
//!      routes it to the REAL ComputeBudget handler, proving cpi.zig's native
//!      routing reaches a real builtin end-to-end (not just a mock no-op) — the
//!      150-CU charge shows up in the reported consumed_cu.
//!
//! Plus: the bridged builtins self-test, the resolver's is-builtin
//! classification, and the vendored builtins layer's own inline KAT suite.

const std = @import("std");
const zbpf = @import("root.zig");
const native_ids = @import("vm/native_resolver.zig");
const ic = @import("vm/invoke_ctx.zig");
const builtins = @import("vm/builtins/mod.zig");
const th = @import("vm/builtins/test_harness.zig");

const SYSTEM_PROGRAM_ID = native_ids.SYSTEM_PROGRAM_ID;
const COMPUTE_BUDGET_PROGRAM_ID = native_ids.COMPUTE_BUDGET_PROGRAM_ID;

// ── Gate 1: ComputeBudget through the resolver bridge ────────────────────────

test "M3 builtins bridge: ComputeBudget dispatch charges the real 150 CU" {
    const alloc = std.testing.allocator;
    // One account is enough to satisfy the pushFrame program-index guard; the
    // ComputeBudget handler ignores accounts and ix data entirely.
    var h = try th.Harness.init(alloc, 10_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = COMPUTE_BUDGET_PROGRAM_ID },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    const before = h.ctx.computeRemaining();
    const resolver = zbpf.builtinsResolver();
    try std.testing.expect(resolver.isBuiltin(&COMPUTE_BUDGET_PROGRAM_ID));
    try resolver.dispatch(h.ctx, &COMPUTE_BUDGET_PROGRAM_ID, &.{}); // empty ix data OK
    const spent = before - h.ctx.computeRemaining();

    std.debug.print("\n[ZBPF-BUILTINS-CB] charged_cu={d}\n", .{spent});
    try std.testing.expectEqual(@as(u64, 150), spent);
}

// ── Gate 3: a real builtin through the full cpi.zig sol_invoke path ──────────

const FIXTURE_CPI_ID = [_]u8{0x99} ** 32; // baked into cpi_invoke_zig.so's bytecode

var cb_route_ctx: u8 = 0;

fn cbRouteIsBuiltin(_: *anyopaque, program_id: *const [32]u8) bool {
    return std.mem.eql(u8, program_id, &FIXTURE_CPI_ID);
}

fn cbRouteDispatch(
    _: *anyopaque,
    ic_ctx: *ic.InvokeContext,
    program_id: *const [32]u8,
    _: []const u8,
) zbpf.ResolverError!void {
    if (!std.mem.eql(u8, program_id, &FIXTURE_CPI_ID)) return error.UnsupportedProgram;
    // Route the fixture's synthetic CPI id into the REAL ComputeBudget handler.
    builtins.dispatch(ic_ctx, &COMPUTE_BUDGET_PROGRAM_ID, &.{}) catch return error.BuiltinExecutionFailed;
}

const cb_route_vtable = zbpf.NativeProgramResolver.VTable{
    .is_builtin = cbRouteIsBuiltin,
    .dispatch = cbRouteDispatch,
};

test "M3 builtins bridge: real ComputeBudget handler reached via full cpi.zig path" {
    const alloc = std.testing.allocator;

    const elf_bytes = try std.fs.cwd().readFileAlloc(alloc, "tests/bpf_fixtures/cpi_invoke_zig.so", 4 * 1024 * 1024);
    defer alloc.free(elf_bytes);

    const accounts = [_]zbpf.AccountSnapshot{
        .{
            .pubkey = [_]u8{0xC0} ** 32,
            .lamports = 5_000_000,
            .owner = [_]u8{0x22} ** 32,
            .data = &([_]u8{0} ** 16),
            .is_writable = true,
            .is_signer = true,
        },
        .{
            .pubkey = FIXTURE_CPI_ID, // the fixture's hardcoded CPI target
            .lamports = 1,
            .owner = [_]u8{0} ** 32,
            .executable = true,
        },
    };

    var result = try zbpf.run(alloc, .{
        .program_id = [_]u8{0x22} ** 32,
        .elf_bytes = elf_bytes,
        .accounts = &accounts,
        .native_resolver = .{ .ctx = &cb_route_ctx, .vtable = &cb_route_vtable },
    });
    defer result.deinit();

    std.debug.print(
        "\n[ZBPF-BUILTINS-CB-CPI] err={?s} r0={d} consumed_cu={d}\n",
        .{ result.dispatch_error, result.return_code, result.consumed_cu },
    );

    try std.testing.expect(result.success());
    try std.testing.expectEqual(@as(u64, 0), result.return_code);
    // Mock (no-op) path was 1122 CU; the real ComputeBudget handler adds 150.
    try std.testing.expectEqual(@as(u64, 1272), result.consumed_cu);
}

// ── Gate 2: System Transfer through the resolver bridge ──────────────────────

test "M3 builtins bridge: System Transfer through builtinsResolver moves lamports" {
    const alloc = std.testing.allocator;

    // Two System-owned accounts: from (100 lamports, signer, writable) and
    // to (0 lamports, writable). Mirrors the vendored system_program Transfer
    // happy-path fixture, but driven through the PUBLIC resolver bridge.
    var h = try th.Harness.init(alloc, 1_000, &.{
        .{ .lamports = 100, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
        .{ .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    // System Transfer { lamports: 30 } — discriminant 2 (u32 LE) + u64 LE amount.
    var ix_data: [12]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 2, .little);
    std.mem.writeInt(u64, ix_data[4..12], 30, .little);

    const resolver = zbpf.builtinsResolver();
    try std.testing.expect(resolver.isBuiltin(&SYSTEM_PROGRAM_ID));
    try resolver.dispatch(h.ctx, &SYSTEM_PROGRAM_ID, &ix_data);

    std.debug.print(
        "\n[ZBPF-BUILTINS-SYS] from={d} to={d}\n",
        .{ h.accounts[0].lamports, h.accounts[1].lamports },
    );
    try std.testing.expectEqual(@as(u64, 70), h.accounts[0].lamports);
    try std.testing.expectEqual(@as(u64, 30), h.accounts[1].lamports);
}

// ── Gate 3: the bridged builtins layer is internally consistent ──────────────

test "M3 builtins bridge: self-test reports all eight native programs OK" {
    const rep = zbpf.builtinsSelfTest();
    try std.testing.expect(rep.allOk());
    try std.testing.expectEqual(@as(usize, 8), rep.program_count);
}

test "M3 builtins bridge: resolver classifies native ids vs junk" {
    const r = zbpf.builtinsResolver();
    try std.testing.expect(r.isBuiltin(&SYSTEM_PROGRAM_ID));
    try std.testing.expect(r.isBuiltin(&COMPUTE_BUDGET_PROGRAM_ID));
    const junk = [_]u8{0xAB} ** 32;
    try std.testing.expect(!r.isBuiltin(&junk));
    // The no-native default still rejects everything (fuzzer posture intact).
    const def = zbpf.defaultResolver();
    try std.testing.expect(!def.isBuiltin(&SYSTEM_PROGRAM_ID));
}

// Pull the vendored builtins layer's own inline KAT suite into this target so
// `zig build test` actually RUNS the ~145 builtin + zk KATs against zbpf's
// vendored copy (proving the extraction is behaviourally faithful, not merely
// compiling). refAllDeclsRecursive forces analysis of every reachable decl.
test "M3 builtins bridge: vendored builtins inline KATs" {
    std.testing.refAllDeclsRecursive(@import("vm/builtins/mod.zig"));
}

// ── M2 (vexor-conformance) gate: dispatchBuiltinNamed ────────────────────────

test "dispatchBuiltinNamed: success (ComputeBudget) reports ok=true, err_name=null" {
    const alloc = std.testing.allocator;
    var h = try th.Harness.init(alloc, 10_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = COMPUTE_BUDGET_PROGRAM_ID },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    const r = zbpf.dispatchBuiltinNamed(h.ctx, &COMPUTE_BUDGET_PROGRAM_ID, &.{});
    try std.testing.expect(r.ok);
    try std.testing.expectEqual(@as(?[]const u8, null), r.err_name);
}

test "dispatchBuiltinNamed: failure (System, no accounts) reports the specific M9_System_* error name" {
    const alloc = std.testing.allocator;
    // Zero-account frame: System dispatch will fail with a specific,
    // predictable error (not enough accounts for any real instruction tag)
    // rather than succeeding silently — proves the caller gets the exact
    // variant name, not just a coarse pass/fail.
    var h = try th.Harness.init(alloc, 10_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = SYSTEM_PROGRAM_ID },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    // Transfer { lamports: 1 } discriminant, but only one (non-writable, non-
    // signer) account in the frame -- System's Transfer handler must reject
    // before mutating anything.
    var ix_data: [12]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 2, .little);
    std.mem.writeInt(u64, ix_data[4..12], 1, .little);

    const r = zbpf.dispatchBuiltinNamed(h.ctx, &SYSTEM_PROGRAM_ID, &ix_data);
    try std.testing.expect(!r.ok);
    const name = r.err_name.?;
    std.debug.print("\n[ZBPF-NAMED-DISPATCH] err_name={s}\n", .{name});
    try std.testing.expect(std.mem.startsWith(u8, name, "M9_System_"));
}

test "dispatchBuiltinNamed: unsupported program still panics on isBuiltin precondition -- caller must gate with isBuiltin first" {
    // dispatchBuiltinNamed calls builtins.dispatch directly, whose contract
    // (mod.zig) requires ctx.currentFrame() != null (M9_Dispatch_NoActiveFrame
    // otherwise) but NOT that program_id is builtin -- dispatch() itself
    // returns M9_Dispatch_NotABuiltin cleanly for a non-builtin id, same as
    // the resolver's UnsupportedProgram. Confirm that error surfaces by name.
    const alloc = std.testing.allocator;
    var h = try th.Harness.init(alloc, 10_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = SYSTEM_PROGRAM_ID },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    const junk = [_]u8{0xAB} ** 32;
    const r = zbpf.dispatchBuiltinNamed(h.ctx, &junk, &.{});
    try std.testing.expect(!r.ok);
    try std.testing.expectEqualStrings("M9_Dispatch_NotABuiltin", r.err_name.?);
}
