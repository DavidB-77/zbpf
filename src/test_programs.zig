//! test_programs.zig — behavioral KATs for the adversarial program fixtures.
//!
//! Where test_cu_regression.zig pins the exact CU of every fixture, this file
//! asserts each new program's OBSERVABLE behavior: return codes propagate,
//! compute scales with work, budget exhaustion and out-of-bounds memory faults
//! are contained cleanly (no host crash), logs are captured in order, and a
//! multi-opcode-class arithmetic program produces its exact byte result.

const std = @import("std");
const zbpf = @import("root.zig");

const PROGRAM_ID = [_]u8{0x22} ** 32;
const OWNER = [_]u8{0x22} ** 32;

fn readFixture(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.fs.cwd().readFileAlloc(alloc, path, 4 * 1024 * 1024);
}

fn acct8(v: u64) [8]u8 {
    var d: [8]u8 = undefined;
    std.mem.writeInt(u64, &d, v, .little);
    return d;
}

fn oneWritable8(data: *[8]u8) [1]zbpf.AccountSnapshot {
    return .{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .data = data, .is_writable = true, .is_signer = true }};
}

// ── arith: arithmetic across sBPF opcode classes → exact byte result ─────────
test "programs: arith_zig computes the exact 64-bit result across opcode classes" {
    const alloc = std.testing.allocator;
    const elf_bytes = try readFixture(alloc, "tests/bpf_fixtures/arith_zig.so");
    defer alloc.free(elf_bytes);

    var d0 = acct8(5);
    const accts = oneWritable8(&d0);
    var result = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = elf_bytes, .accounts = &accts });
    defer result.deinit();

    try std.testing.expect(result.success());
    try std.testing.expectEqual(@as(usize, 1), result.mutations.len);
    // Deterministic output for seed u64=5 (see fixtures_src/arith_zig).
    try std.testing.expectEqual(
        @as(u64, 17797276369022909299),
        std.mem.readInt(u64, result.mutations[0].data[0..8], .little),
    );
    // Emitted exactly one log line.
    try std.testing.expectEqual(@as(usize, 1), result.logs.len);
    try std.testing.expect(std.mem.indexOf(u8, result.logs[0], "arith") != null);
}

// ── compute_loop: CU scales with the data-driven iteration count ─────────────
test "programs: compute_loop_zig CU scales monotonically with work" {
    const alloc = std.testing.allocator;
    const elf_bytes = try readFixture(alloc, "tests/bpf_fixtures/compute_loop_zig.so");
    defer alloc.free(elf_bytes);

    // Anchors: cu(n) = 34 + 7*n for n>=1 (a constant 7 CU per loop iteration).
    // n=0 skips the loop entirely and costs 30 CU — off the n>=1 line — so the
    // linearity (equal-delta) check uses three points that all run the loop.
    const Case = struct { n: u32, expect_cu: u64 };
    var cus: [3]u64 = undefined;
    inline for (.{ Case{ .n = 100, .expect_cu = 734 }, Case{ .n = 200, .expect_cu = 1434 }, Case{ .n = 300, .expect_cu = 2134 } }, 0..) |c, idx| {
        var d0 = acct8(5);
        const accts = oneWritable8(&d0);
        var ix: [4]u8 = undefined;
        std.mem.writeInt(u32, &ix, c.n, .little);
        var result = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = elf_bytes, .ix_data = &ix, .accounts = &accts });
        defer result.deinit();
        try std.testing.expect(result.success());
        try std.testing.expectEqual(c.expect_cu, result.consumed_cu);
        cus[idx] = result.consumed_cu;
    }
    // Strictly increasing with the iteration count, and exactly linear over the
    // loop-running range: the 100->200 and 200->300 deltas are equal (fixed
    // per-iteration cost of 700 CU per 100 iterations = 7 CU/iter).
    try std.testing.expect(cus[0] < cus[1] and cus[1] < cus[2]);
    try std.testing.expectEqual(cus[1] - cus[0], cus[2] - cus[1]);
    try std.testing.expectEqual(@as(u64, 700), cus[1] - cus[0]);

    // n=0 skips the loop body: cheapest of all, and below the n>=1 intercept.
    var d0z = acct8(5);
    const acctz = oneWritable8(&d0z);
    var ixz: [4]u8 = undefined;
    std.mem.writeInt(u32, &ixz, 0, .little);
    var rz = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = elf_bytes, .ix_data = &ixz, .accounts = &acctz });
    defer rz.deinit();
    try std.testing.expect(rz.success());
    try std.testing.expectEqual(@as(u64, 30), rz.consumed_cu);
    try std.testing.expect(rz.consumed_cu < cus[0]);
}

// ── cu_exhaust: OutOfCompute is contained; full budget reported ──────────────
test "programs: cu_exhaust_zig trips the meter cleanly (full budget, no host hang)" {
    const alloc = std.testing.allocator;
    const elf_bytes = try readFixture(alloc, "tests/bpf_fixtures/cu_exhaust_zig.so");
    defer alloc.free(elf_bytes);

    var d0 = acct8(0);
    const accts = oneWritable8(&d0);
    var result = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = elf_bytes, .accounts = &accts });
    defer result.deinit();

    try std.testing.expect(!result.success());
    try std.testing.expect(result.dispatch_error != null); // faulted, not EXIT
    try std.testing.expect(result.cu_is_full_budget);
    try std.testing.expectEqual(zbpf.DEFAULT_COMPUTE_BUDGET, result.consumed_cu);
    try std.testing.expectEqual(@as(usize, 0), result.mutations.len); // no writeback on fault
}

// ── cu_exhaust: a SMALLER budget still exhausts, reporting that smaller cap ───
test "programs: cu_exhaust_zig honors a custom (smaller) compute budget" {
    const alloc = std.testing.allocator;
    const elf_bytes = try readFixture(alloc, "tests/bpf_fixtures/cu_exhaust_zig.so");
    defer alloc.free(elf_bytes);

    var d0 = acct8(0);
    const accts = oneWritable8(&d0);
    var result = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = elf_bytes, .accounts = &accts, .compute_budget = 50_000 });
    defer result.deinit();

    try std.testing.expect(!result.success());
    try std.testing.expect(result.cu_is_full_budget);
    try std.testing.expectEqual(@as(u64, 50_000), result.consumed_cu);
}

// ── oob: out-of-bounds store faults inside the VM, not the OS ─────────────────
test "programs: oob_zig out-of-bounds store is a contained VM fault" {
    const alloc = std.testing.allocator;
    const elf_bytes = try readFixture(alloc, "tests/bpf_fixtures/oob_zig.so");
    defer alloc.free(elf_bytes);

    var d0 = acct8(0);
    const accts = oneWritable8(&d0);
    // Reaching this assertion at all proves the host process did NOT crash on
    // the wild store — the VM trapped it as an AccessViolation.
    var result = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = elf_bytes, .accounts = &accts });
    defer result.deinit();

    try std.testing.expect(!result.success());
    try std.testing.expect(result.dispatch_error != null);
    try std.testing.expect(result.cu_is_full_budget);
    // The store never landed: the account is unchanged (no mutation emitted).
    try std.testing.expectEqual(@as(usize, 0), result.mutations.len);
}

// ── multi_log: every sol_log_ line is captured, in order ─────────────────────
test "programs: multi_log_zig captures all four log lines in order" {
    const alloc = std.testing.allocator;
    const elf_bytes = try readFixture(alloc, "tests/bpf_fixtures/multi_log_zig.so");
    defer alloc.free(elf_bytes);

    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .is_writable = true, .is_signer = true }};
    var result = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = elf_bytes, .accounts = &accts });
    defer result.deinit();

    try std.testing.expect(result.success());
    try std.testing.expectEqual(@as(usize, 4), result.logs.len);
    try std.testing.expect(std.mem.indexOf(u8, result.logs[0], "line one") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.logs[1], "line two") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.logs[2], "line three") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.logs[3], "line four") != null);
}

// ── return_nonzero: r0 propagates into RunResult.return_code ──────────────────
test "programs: return_nonzero_zig propagates r0=42 into return_code" {
    const alloc = std.testing.allocator;
    const elf_bytes = try readFixture(alloc, "tests/bpf_fixtures/return_nonzero_zig.so");
    defer alloc.free(elf_bytes);

    const accts = [_]zbpf.AccountSnapshot{.{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = OWNER, .is_writable = true, .is_signer = true }};
    var result = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = elf_bytes, .accounts = &accts });
    defer result.deinit();

    try std.testing.expectEqual(@as(u64, 42), result.return_code); // r0 propagated
    try std.testing.expect(!result.success()); // non-zero r0 → unsuccessful
    try std.testing.expect(result.cu_is_full_budget); // revert reports full budget
}
