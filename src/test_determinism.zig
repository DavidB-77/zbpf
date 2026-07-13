//! test_determinism.zig — repeatability KATs.
//!
//! The whole value proposition of a byte/CU-exact VM is that identical inputs
//! yield an identical result EVERY time: same success/return code, same consumed
//! CU, same account mutations (byte for byte), same log lines, same error. This
//! suite runs each fixture several times over and asserts that a compact
//! fingerprint of the full RunResult is identical across every run — catching
//! any hidden nondeterminism (uninitialized memory, pointer-order dependence,
//! allocator-address leakage into observable output).

const std = @import("std");
const zbpf = @import("root.zig");

const PROGRAM_ID = [_]u8{0x22} ** 32;
const OWNER = [_]u8{0x22} ** 32;
const MOCK_NATIVE_ID = [_]u8{0x99} ** 32;

const REPEATS = 5;

// ── Mock native resolver so the CPI fixture is exercised deterministically ────
var mock_ctx: u8 = 0;
fn mockIsBuiltin(_: *anyopaque, program_id: *const [32]u8) bool {
    return std.mem.eql(u8, program_id, &MOCK_NATIVE_ID);
}
fn mockDispatch(_: *anyopaque, _: *zbpf.vm.invoke_ctx.InvokeContext, program_id: *const [32]u8, _: []const u8) zbpf.ResolverError!void {
    if (!std.mem.eql(u8, program_id, &MOCK_NATIVE_ID)) return error.UnsupportedProgram;
    return;
}
const mock_vtable = zbpf.NativeProgramResolver.VTable{ .is_builtin = mockIsBuiltin, .dispatch = mockDispatch };
fn mockResolver() zbpf.NativeProgramResolver {
    return .{ .ctx = &mock_ctx, .vtable = &mock_vtable };
}

fn readFixture(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.fs.cwd().readFileAlloc(alloc, path, 4 * 1024 * 1024);
}

fn acct8(v: u64) [8]u8 {
    var d: [8]u8 = undefined;
    std.mem.writeInt(u64, &d, v, .little);
    return d;
}

fn u64le(list: *std.ArrayListUnmanaged(u8), alloc: std.mem.Allocator, v: u64) !void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, .little);
    try list.appendSlice(alloc, &b);
}

/// Serialize every observable field of a RunResult into a byte string. Two runs
/// are behaviorally identical iff their fingerprints are byte-equal.
fn fingerprint(alloc: std.mem.Allocator, r: *const zbpf.RunResult) ![]u8 {
    var out = std.ArrayListUnmanaged(u8){};
    errdefer out.deinit(alloc);
    try out.append(alloc, if (r.success()) 1 else 0);
    try out.append(alloc, if (r.cu_is_full_budget) 1 else 0);
    try u64le(&out, alloc, r.return_code);
    try u64le(&out, alloc, r.consumed_cu);
    if (r.dispatch_error) |e| {
        try out.append(alloc, 1);
        try out.appendSlice(alloc, e);
    } else {
        try out.append(alloc, 0);
    }
    try u64le(&out, alloc, r.mutations.len);
    for (r.mutations) |m| {
        try u64le(&out, alloc, m.new_lamports);
        try out.appendSlice(alloc, &m.owner);
        try u64le(&out, alloc, m.data.len);
        try out.appendSlice(alloc, m.data);
    }
    try u64le(&out, alloc, r.logs.len);
    for (r.logs) |line| {
        try u64le(&out, alloc, line.len);
        try out.appendSlice(alloc, line);
    }
    return out.toOwnedSlice(alloc);
}

/// Run one config REPEATS times and assert every run fingerprints identically.
fn assertDeterministic(
    alloc: std.mem.Allocator,
    path: []const u8,
    ix: []const u8,
    accounts: []const zbpf.AccountSnapshot,
    resolver: ?zbpf.NativeProgramResolver,
) !void {
    const elf_bytes = try readFixture(alloc, path);
    defer alloc.free(elf_bytes);

    var first: ?[]u8 = null;
    defer if (first) |f| alloc.free(f);

    var run_i: usize = 0;
    while (run_i < REPEATS) : (run_i += 1) {
        var result = try zbpf.run(alloc, .{
            .program_id = PROGRAM_ID,
            .elf_bytes = elf_bytes,
            .ix_data = ix,
            .accounts = accounts,
            .native_resolver = resolver,
        });
        defer result.deinit();
        const fp = try fingerprint(alloc, &result);
        if (first) |f| {
            std.testing.expectEqualSlices(u8, f, fp) catch |e| {
                std.debug.print("\n[DETERMINISM] {s}: run {d} diverged from run 0\n", .{ path, run_i });
                alloc.free(fp);
                return e;
            };
            alloc.free(fp);
        } else {
            first = fp;
        }
    }
}

test "determinism: hello_zig is repeatable" {
    const alloc = std.testing.allocator;
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0x11} ** 32, .lamports = 1_000_000, .owner = [_]u8{0} ** 32, .is_writable = true, .is_signer = true }};
    try assertDeterministic(alloc, "tests/bpf_fixtures/hello_zig.so", &.{}, &accts, null);
}

test "determinism: counter_zig (two-account write) is repeatable" {
    const alloc = std.testing.allocator;
    var d0 = acct8(41);
    var d1 = acct8(100);
    const accts = [_]zbpf.AccountSnapshot{
        .{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &d0, .is_writable = true, .is_signer = true },
        .{ .pubkey = [_]u8{0xB1} ** 32, .lamports = 2_000_000, .owner = OWNER, .data = &d1, .is_writable = true },
    };
    try assertDeterministic(alloc, "tests/bpf_fixtures/counter_zig.so", &[_]u8{9}, &accts, null);
}

test "determinism: arith_zig (byte-exact result) is repeatable" {
    const alloc = std.testing.allocator;
    var d0 = acct8(5);
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &d0, .is_writable = true, .is_signer = true }};
    try assertDeterministic(alloc, "tests/bpf_fixtures/arith_zig.so", &.{}, &accts, null);
}

test "determinism: compute_loop_zig (data-driven CU) is repeatable" {
    const alloc = std.testing.allocator;
    var d0 = acct8(5);
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &d0, .is_writable = true, .is_signer = true }};
    var ix: [4]u8 = undefined;
    std.mem.writeInt(u32, &ix, 100, .little);
    try assertDeterministic(alloc, "tests/bpf_fixtures/compute_loop_zig.so", &ix, &accts, null);
}

test "determinism: multi_log_zig (log ordering) is repeatable" {
    const alloc = std.testing.allocator;
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .is_writable = true, .is_signer = true }};
    try assertDeterministic(alloc, "tests/bpf_fixtures/multi_log_zig.so", &.{}, &accts, null);
}

test "determinism: cu_exhaust_zig (fault path reports the same budget) is repeatable" {
    const alloc = std.testing.allocator;
    var d0 = acct8(0);
    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = &d0, .is_writable = true, .is_signer = true }};
    try assertDeterministic(alloc, "tests/bpf_fixtures/cu_exhaust_zig.so", &.{}, &accts, null);
}

test "determinism: cpi_invoke_zig (via mock resolver) is repeatable" {
    const alloc = std.testing.allocator;
    const accts = [_]zbpf.AccountSnapshot{
        .{ .pubkey = [_]u8{0xC0} ** 32, .lamports = 5_000_000, .owner = OWNER, .data = &([_]u8{0} ** 16), .is_writable = true, .is_signer = true },
        .{ .pubkey = MOCK_NATIVE_ID, .lamports = 1, .owner = [_]u8{0} ** 32, .executable = true },
    };
    try assertDeterministic(alloc, "tests/bpf_fixtures/cpi_invoke_zig.so", &.{}, &accts, mockResolver());
}
