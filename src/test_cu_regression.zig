//! test_cu_regression.zig — the CU-regression snapshot suite.
//!
//! This is the single most valuable regression guard in the package: a
//! checked-in table of {fixture + exact inputs → expected consumed CU}. Every
//! fixture is run with byte-fixed inputs and its consumed CU asserted to the
//! exact anchor below. Because zbpf's metered pipeline is byte-identical to the
//! Vexor validator's `v2DispatchBpfProgramMetered`, ANY future change that
//! shifts a CU count — a metering fix, an opcode-cost change, a serializer
//! tweak — trips exactly one row here, making drift impossible to miss.
//!
//! ── How to read this table ───────────────────────────────────────────────────
//!   • A row that FAILS means the CU for that program moved. First decide
//!     whether the move is INTENDED (you deliberately changed metering — then
//!     update the anchor in the same commit, with a note) or a REGRESSION (an
//!     unrelated change perturbed CU — then it is a bug, do NOT update the
//!     anchor to make the test pass).
//!   • Exhaustion rows report the FULL budget (1_400_000): a program that
//!     genuinely runs the meter to zero (OutOfCompute) consumes the whole
//!     budget for real. Revert/fault rows that do NOT exhaust the meter
//!     (AccessViolation, a non-zero-r0 program revert, ...) report their real
//!     PARTIAL consumption up to the failure point (conformance M2 finding
//!     #2 fix, 2026-07-16 — session.zig's `dispatchBpf` used to hardcode the
//!     full budget on every failure path; it now settles the VM's actual
//!     due-instruction count into the compute meter the same way the success
//!     path always has, so only genuine exhaustion still yields the full
//!     budget). See that fix's commit for the before/after numbers.
//!
//! ── Anchors (feature_set = pre-activation default) ───────────────────────────
//!   hello_zig            105        (log + return; ignores input)
//!   counter_zig          153        (two accounts read+written, ix=[9])
//!   cpi_invoke_zig      1122        (one CPI via mock native resolver)
//!   arith_zig            163        (opcode-class arithmetic, seed u64=5)
//!   compute_loop_zig@100 734        (100-iter data-driven loop)
//!   compute_loop_zig@200 1434       (200-iter loop — scales linearly)
//!   multi_log_zig        414        (four sol_log_ lines)
//!   return_nonzero_zig   105        (r0=42 revert → real partial, not full budget)
//!   cu_exhaust_zig      1400000     (OutOfCompute → genuine exhaustion, full budget)
//!   oob_zig               20        (AccessViolation on first store → real partial)
//! See TESTING.md for the deliberate-update-vs-regression workflow.

const std = @import("std");
const zbpf = @import("root.zig");

const PROGRAM_ID = [_]u8{0x22} ** 32;
const OWNER = [_]u8{0x22} ** 32;
const MOCK_NATIVE_ID = [_]u8{0x99} ** 32;

// ── Mock native resolver for the CPI row (see test_cpi_resolver_kat.zig) ──────
var mock_dispatch_count: u32 = 0;
var mock_ctx: u8 = 0;
fn mockIsBuiltin(_: *anyopaque, program_id: *const [32]u8) bool {
    return std.mem.eql(u8, program_id, &MOCK_NATIVE_ID);
}
fn mockDispatch(_: *anyopaque, _: *zbpf.vm.invoke_ctx.InvokeContext, program_id: *const [32]u8, _: []const u8) zbpf.ResolverError!void {
    if (!std.mem.eql(u8, program_id, &MOCK_NATIVE_ID)) return error.UnsupportedProgram;
    mock_dispatch_count += 1;
    return;
}
const mock_vtable = zbpf.NativeProgramResolver.VTable{ .is_builtin = mockIsBuiltin, .dispatch = mockDispatch };
fn mockResolver() zbpf.NativeProgramResolver {
    return .{ .ctx = &mock_ctx, .vtable = &mock_vtable };
}

fn readFixture(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.fs.cwd().readFileAlloc(alloc, path, 4 * 1024 * 1024);
}

/// Run one fixture with the given inputs and assert its exact consumed CU.
fn assertCu(
    alloc: std.mem.Allocator,
    path: []const u8,
    ix: []const u8,
    accounts: []const zbpf.AccountSnapshot,
    resolver: ?zbpf.NativeProgramResolver,
    expected_cu: u64,
) !void {
    const elf_bytes = try readFixture(alloc, path);
    defer alloc.free(elf_bytes);
    var result = try zbpf.run(alloc, .{
        .program_id = PROGRAM_ID,
        .elf_bytes = elf_bytes,
        .ix_data = ix,
        .accounts = accounts,
        .native_resolver = resolver,
    });
    defer result.deinit();
    if (result.consumed_cu != expected_cu) {
        std.debug.print(
            "\n[CU-REGRESSION] {s}: expected {d} CU, got {d} CU (err={?s}) — see TESTING.md\n",
            .{ path, expected_cu, result.consumed_cu, result.dispatch_error },
        );
    }
    try std.testing.expectEqual(expected_cu, result.consumed_cu);
}

fn acct8(v: u64) [8]u8 {
    var d: [8]u8 = undefined;
    std.mem.writeInt(u64, &d, v, .little);
    return d;
}

test "CU snapshot: hello_zig == 105" {
    const alloc = std.testing.allocator;
    const accts = [_]zbpf.AccountSnapshot{.{
        .pubkey = [_]u8{0x11} ** 32,
        .lamports = 1_000_000,
        .owner = [_]u8{0} ** 32,
        .is_writable = true,
        .is_signer = true,
    }};
    try assertCu(alloc, "tests/bpf_fixtures/hello_zig.so", &.{}, &accts, null, 105);
}

test "CU snapshot: counter_zig == 153" {
    const alloc = std.testing.allocator;
    var d0 = acct8(41);
    var d1 = acct8(100);
    const accts = [_]zbpf.AccountSnapshot{
        .{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &d0, .is_writable = true, .is_signer = true },
        .{ .pubkey = [_]u8{0xB1} ** 32, .lamports = 2_000_000, .owner = OWNER, .data = &d1, .is_writable = true },
    };
    try assertCu(alloc, "tests/bpf_fixtures/counter_zig.so", &[_]u8{9}, &accts, null, 153);
}

test "CU snapshot: cpi_invoke_zig == 1122" {
    const alloc = std.testing.allocator;
    mock_dispatch_count = 0;
    const accts = [_]zbpf.AccountSnapshot{
        .{ .pubkey = [_]u8{0xC0} ** 32, .lamports = 5_000_000, .owner = OWNER, .data = &([_]u8{0} ** 16), .is_writable = true, .is_signer = true },
        .{ .pubkey = MOCK_NATIVE_ID, .lamports = 1, .owner = [_]u8{0} ** 32, .executable = true },
    };
    try assertCu(alloc, "tests/bpf_fixtures/cpi_invoke_zig.so", &.{}, &accts, mockResolver(), 1122);
}

test "CU snapshot: arith_zig == 163" {
    const alloc = std.testing.allocator;
    var d0 = acct8(5);
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &d0, .is_writable = true, .is_signer = true }};
    try assertCu(alloc, "tests/bpf_fixtures/arith_zig.so", &.{}, &accts, null, 163);
}

test "CU snapshot: compute_loop_zig scales (100->734, 200->1434)" {
    const alloc = std.testing.allocator;
    var d0 = acct8(5);
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &d0, .is_writable = true, .is_signer = true }};

    var n100: [4]u8 = undefined;
    std.mem.writeInt(u32, &n100, 100, .little);
    try assertCu(alloc, "tests/bpf_fixtures/compute_loop_zig.so", &n100, &accts, null, 734);

    d0 = acct8(5);
    var n200: [4]u8 = undefined;
    std.mem.writeInt(u32, &n200, 200, .little);
    try assertCu(alloc, "tests/bpf_fixtures/compute_loop_zig.so", &n200, &accts, null, 1434);
}

test "CU snapshot: multi_log_zig == 414" {
    const alloc = std.testing.allocator;
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .is_writable = true, .is_signer = true }};
    try assertCu(alloc, "tests/bpf_fixtures/multi_log_zig.so", &.{}, &accts, null, 414);
}

// ── CU-on-failure accounting fix (conformance M2 finding #2, 2026-07-16) ───
// Pre-fix, EVERY faulting/reverting program reported the full budget
// (1_400_000) regardless of how little it actually ran, per the file header
// comment above ("Exhaustion / revert rows report the FULL budget"). That
// comment was only really true for genuine CU exhaustion; real Agave charges
// the actual partial consumption for every other failure class. Verified
// empirically post-fix (all 3 rows below re-measured, not guessed):
//   - cu_exhaust_zig loops until OutOfCompute: due_insn_count overdraws the
//     meter at the moment of failure, so consumeCompute() zeroes it and the
//     settle still yields the full budget (1_400_000) -- genuine exhaustion,
//     correctly unchanged.
//   - return_nonzero_zig sets r0=42 and exits almost immediately: settles to
//     105 CU, identical to hello_zig's baseline shape (same size of program,
//     same minimal work) -- was wrongly reported as 1_400_000 before this fix.
//   - oob_zig traps (AccessViolation) on its very first out-of-bounds store,
//     before doing much else: settles to 20 CU -- was wrongly reported as
//     1_400_000 before this fix.
test "CU snapshot: return_nonzero_zig == 105 (real partial, was wrongly 1_400_000 pre-fix)" {
    const alloc = std.testing.allocator;
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &([_]u8{0} ** 8), .is_writable = true, .is_signer = true }};
    try assertCu(alloc, "tests/bpf_fixtures/return_nonzero_zig.so", &.{}, &accts, null, 105);
}

test "CU snapshot: cu_exhaust_zig == 1_400_000 (genuine exhaustion, correctly unchanged)" {
    const alloc = std.testing.allocator;
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &([_]u8{0} ** 8), .is_writable = true, .is_signer = true }};
    try assertCu(alloc, "tests/bpf_fixtures/cu_exhaust_zig.so", &.{}, &accts, null, zbpf.DEFAULT_COMPUTE_BUDGET);
}

test "CU snapshot: oob_zig == 20 (real partial, was wrongly 1_400_000 pre-fix)" {
    const alloc = std.testing.allocator;
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &([_]u8{0} ** 8), .is_writable = true, .is_signer = true }};
    try assertCu(alloc, "tests/bpf_fixtures/oob_zig.so", &.{}, &accts, null, 20);
}
