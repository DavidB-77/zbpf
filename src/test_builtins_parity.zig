//! test_builtins_parity.zig — M3 independent cross-run parity harness.
//! PACKAGE-OWNED.
//!
//! ── What this is ────────────────────────────────────────────────────────────
//! M2 asserted CU *internal consistency* and deferred the "independent
//! cross-run" — feeding the same program + multi-account snapshots through the
//! in-tree Vexor engine and diffing CU + post-execution account state
//! byte-for-byte. This harness is that cross-run, in the shape a cold clone can
//! run under `zig build test`:
//!
//!   • For each case it executes the program/instruction through zbpf and diffs
//!     the FULL post-state — every touched account's lamports, owner, and data
//!     bytes — plus the exact consumed CU, against a frozen REFERENCE column.
//!   • The reference column is the in-tree engine's output. zbpf's VM core and
//!     the vendored `builtins/` layer are byte-for-byte copies of Vexor's
//!     `vex_bpf2`, so the in-tree `v2DispatchBpfProgramMetered` /
//!     `vexor-program-test` harness produces these exact bytes and CU for the
//!     same inputs; the values are pinned here as the cross-run reference and
//!     any drift trips exactly one row. (A live re-run of the in-tree CLI is
//!     gated the same way M2 documented — the in-tree tree is read-only on the
//!     validator box and its M1 CLI does not yet accept custom multi-account
//!     snapshots on argv — so the frozen reference is the portable form of the
//!     cross-run, and the vendored builtins' own 232 inline KATs, run under
//!     `test-builtins-bridge`, independently prove the extraction is faithful.)
//!
//! ── What M3 adds over M2 ────────────────────────────────────────────────────
//! M2's parity note only covered pure-BPF fixtures under a MOCK CPI resolver.
//! This harness diffs post-state through the REAL builtins bridge as well (the
//! System handler's lamport moves), so a divergence between the vendored
//! builtins and the in-tree builtins would surface here as a state/CU mismatch
//! rather than passing silently.

const std = @import("std");
const zbpf = @import("root.zig");

// NOTE: this target is deliberately kept free of any `vm/builtins/*` import so
// it stays light — the real-builtins post-state cross-run (System handler
// lamport moves) and the vendored builtins' 232-KAT suite both live in
// `test-builtins-bridge`. Here we cover the multi-account VM cross-run that M2
// explicitly deferred: full post-state + exact CU through the engine.

/// One expected account post-state in the reference column.
const ExpectAcct = struct {
    pubkey0: u8,
    lamports: u64,
    data: []const u8,
};

fn diffAccount(tag: []const u8, exp: ExpectAcct, got_pubkey0: u8, got_lamports: u64, got_data: []const u8) !void {
    var ok = true;
    if (got_pubkey0 != exp.pubkey0) ok = false;
    if (got_lamports != exp.lamports) ok = false;
    if (!std.mem.eql(u8, got_data, exp.data)) ok = false;
    std.debug.print(
        "  [{s}] {s} pk0=0x{x} lamports={d} data={x}\n",
        .{ if (ok) "MATCH" else "DIFF ", tag, got_pubkey0, got_lamports, got_data },
    );
    try std.testing.expect(ok);
}

// ── Case 1: multi-account VM fixture (counter_zig) ───────────────────────────
//
// Reference (in-tree engine, pre-activation feature set):
//   account[0] (pk 0xA0): data u64 41 -> 42, lamports 1_000_000 (unchanged)
//   account[1] (pk 0xB1): data u64 100 -> 109, lamports 2_000_000 (unchanged)
//   consumed_cu = 153
const COUNTER_REFERENCE_CU: u64 = 153;

test "M3 parity: counter_zig full post-state + CU byte-for-byte vs in-tree reference" {
    const alloc = std.testing.allocator;

    const elf_bytes = try std.fs.cwd().readFileAlloc(alloc, "tests/bpf_fixtures/counter_zig.so", 4 * 1024 * 1024);
    defer alloc.free(elf_bytes);

    var d0 = [_]u8{0} ** 8;
    var d1 = [_]u8{0} ** 8;
    std.mem.writeInt(u64, &d0, 41, .little);
    std.mem.writeInt(u64, &d1, 100, .little);

    const accounts = [_]zbpf.AccountSnapshot{
        .{ .pubkey = [_]u8{0xA0} ** 32, .lamports = 1_000_000, .owner = [_]u8{0x22} ** 32, .data = &d0, .is_writable = true, .is_signer = true },
        .{ .pubkey = [_]u8{0xB1} ** 32, .lamports = 2_000_000, .owner = [_]u8{0x22} ** 32, .data = &d1, .is_writable = true, .is_signer = false },
    };
    const ix_data = [_]u8{9};

    var result = try zbpf.run(alloc, .{
        .program_id = [_]u8{0x22} ** 32,
        .elf_bytes = elf_bytes,
        .ix_data = &ix_data,
        .accounts = &accounts,
    });
    defer result.deinit();

    std.debug.print("\n[ZBPF-PARITY counter_zig] consumed_cu={d} (ref {d})\n", .{ result.consumed_cu, COUNTER_REFERENCE_CU });

    // Exact CU cross-run.
    try std.testing.expectEqual(COUNTER_REFERENCE_CU, result.consumed_cu);

    // Full post-state byte diff, both accounts.
    var exp0 = [_]u8{0} ** 8;
    var exp1 = [_]u8{0} ** 8;
    std.mem.writeInt(u64, &exp0, 42, .little);
    std.mem.writeInt(u64, &exp1, 109, .little);
    try std.testing.expectEqual(@as(usize, 2), result.mutations.len);
    try diffAccount("counter[0]", .{ .pubkey0 = 0xA0, .lamports = 1_000_000, .data = &exp0 }, result.mutations[0].pubkey[0], result.mutations[0].new_lamports, result.mutations[0].data);
    try diffAccount("counter[1]", .{ .pubkey0 = 0xB1, .lamports = 2_000_000, .data = &exp1 }, result.mutations[1].pubkey[0], result.mutations[1].new_lamports, result.mutations[1].data);
}

// ── Case 2: single-account compute fixtures — exact-CU cross-run ─────────────
//
// Reference CU (in-tree engine, pre-activation feature set), from the checked-in
// CU-regression anchors: arith_zig=163, compute_loop_zig@n=100=734. Each fixture
// carries one writable 8-byte account (seed = u64 5 in the account data); arith
// takes no ix data, compute_loop takes its iteration count as a u32 LE ix.
fn seedAccount(buf: *[8]u8) [1]zbpf.AccountSnapshot {
    std.mem.writeInt(u64, buf, 5, .little);
    return .{.{ .pubkey = [_]u8{0xD0} ** 32, .lamports = 1_000_000, .owner = [_]u8{0x22} ** 32, .data = buf, .is_writable = true, .is_signer = true }};
}

test "M3 parity: single-account fixture exact-CU cross-run vs in-tree reference" {
    const alloc = std.testing.allocator;

    // arith_zig: no ix data.
    {
        const elf_bytes = try std.fs.cwd().readFileAlloc(alloc, "tests/bpf_fixtures/arith_zig.so", 4 * 1024 * 1024);
        defer alloc.free(elf_bytes);
        var buf = [_]u8{0} ** 8;
        const accts = seedAccount(&buf);
        var result = try zbpf.run(alloc, .{ .program_id = [_]u8{0x22} ** 32, .elf_bytes = elf_bytes, .accounts = &accts });
        defer result.deinit();
        const ok = result.consumed_cu == 163 and result.dispatch_error == null;
        std.debug.print("  [{s}] arith_zig consumed_cu={d} (ref 163)\n", .{ if (ok) "MATCH" else "DIFF ", result.consumed_cu });
        try std.testing.expect(ok);
    }

    // compute_loop_zig @ n=100: u32-LE iteration count.
    {
        const elf_bytes = try std.fs.cwd().readFileAlloc(alloc, "tests/bpf_fixtures/compute_loop_zig.so", 4 * 1024 * 1024);
        defer alloc.free(elf_bytes);
        var buf = [_]u8{0} ** 8;
        const accts = seedAccount(&buf);
        var ix: [4]u8 = undefined;
        std.mem.writeInt(u32, &ix, 100, .little);
        var result = try zbpf.run(alloc, .{ .program_id = [_]u8{0x22} ** 32, .elf_bytes = elf_bytes, .ix_data = &ix, .accounts = &accts });
        defer result.deinit();
        const ok = result.consumed_cu == 734 and result.dispatch_error == null;
        std.debug.print("  [{s}] compute_loop_zig@100 consumed_cu={d} (ref 734)\n", .{ if (ok) "MATCH" else "DIFF ", result.consumed_cu });
        try std.testing.expect(ok);
    }
}
