//! test_hello_kat.zig — the M1 gate: load + verify + execute a real Zig-SDK
//! `.so` standalone through zbpf, asserting the exact reference numbers the
//! in-tree Vexor harness (`src/tools/program_test.zig`) reports for the same
//! inputs: r0 == 0, program log "Hello world from Zig!", consumed CU == 105.
//!
//! The fixture `tests/bpf_fixtures/hello_zig.so` is a solana-zig hello-world
//! (EM_SBF / sBPF v0): its entrypoint ignores the input region, calls
//! `sol_log_("Hello world from Zig!")`, and returns 0.

const std = @import("std");
const zbpf = @import("root.zig");

/// Reference values from the in-tree harness (feature_set = {}, heap 256 KiB
/// region / 32 KiB requested → 0 heap CU). If this number moves, investigate —
/// do not fudge.
const REFERENCE_CU: u64 = 105;

test "M1 hello KAT: hello_zig.so runs standalone (r0=0, log captured, CU==105)" {
    const alloc = std.testing.allocator;

    const elf_bytes = try std.fs.cwd().readFileAlloc(alloc, "tests/bpf_fixtures/hello_zig.so", 4 * 1024 * 1024);
    defer alloc.free(elf_bytes);

    const accounts = [_]zbpf.AccountSnapshot{.{
        .pubkey = [_]u8{0x11} ** 32,
        .lamports = 1_000_000,
        .owner = [_]u8{0} ** 32,
        .executable = false,
        .rent_epoch = std.math.maxInt(u64),
        .data = &.{},
        .is_writable = true,
        .is_signer = true,
    }};

    var result = try zbpf.run(alloc, .{
        .program_id = [_]u8{0x22} ** 32,
        .elf_bytes = elf_bytes,
        .ix_data = &.{},
        .accounts = &accounts,
        .compute_budget = zbpf.DEFAULT_COMPUTE_BUDGET,
        .slot = 0,
    });
    defer result.deinit();

    std.debug.print(
        "\n[ZBPF-HELLO-KAT] sbpf={s} err={?s} r0={d} consumed_cu={d} logs={d} muts={d}\n",
        .{ result.sbpf_version, result.dispatch_error, result.return_code, result.consumed_cu, result.logs.len, result.mutations.len },
    );
    for (result.logs) |l| std.debug.print("  program log: {s}\n", .{l});

    try std.testing.expect(result.dispatch_error == null); // clean EXIT
    try std.testing.expectEqual(@as(u64, 0), result.return_code); // r0 == 0
    try std.testing.expect(!result.cu_is_full_budget); // accurate CU (not failure fallback)

    // Program log MUST contain the hello line.
    var found = false;
    for (result.logs) |l| {
        if (std.mem.indexOf(u8, l, "Hello world from Zig!") != null) found = true;
    }
    try std.testing.expect(found);

    // hello touches no account → 0 mutations.
    try std.testing.expectEqual(@as(usize, 0), result.mutations.len);

    // CU parity with the in-tree harness reference.
    try std.testing.expectEqual(REFERENCE_CU, result.consumed_cu);
}
