//! test_counter_kat.zig — M2 multi-account gate.
//!
//! Loads `tests/bpf_fixtures/counter_zig.so` (a solana-zig program that reads
//! AND writes TWO accounts, each an 8-byte little-endian u64) and asserts:
//!   • r0 == 0, clean EXIT
//!   • account[0].data u64 incremented by 1
//!   • account[1].data u64 incremented by ix_data[0]
//!   • a stable, checked-in CU count (byte-copied engine → same number the
//!     in-tree Vexor `program_test.zig` reports for identical inputs).
//!
//! This is the "extraction didn't regress multi-account serialization +
//! writeback" proof beyond the single-no-account hello KAT.

const std = @import("std");
const zbpf = @import("root.zig");

/// Reference CU for counter_zig.so under the M1/M2 pre-activation feature set.
/// Produced by zbpf's engine, which is byte-identical to the in-tree Vexor VM
/// (`v2DispatchBpfProgramMetered`); the in-tree `program_test.zig` harness runs
/// the SAME byte-copied engine, so it reports this same number for identical
/// inputs. If this moves, investigate a metering regression — do not fudge.
const REFERENCE_CU: u64 = 153;

test "M2 counter KAT: two accounts read+written, mutations + stable CU" {
    const alloc = std.testing.allocator;

    const elf_bytes = try std.fs.cwd().readFileAlloc(alloc, "tests/bpf_fixtures/counter_zig.so", 4 * 1024 * 1024);
    defer alloc.free(elf_bytes);

    var d0 = [_]u8{0} ** 8;
    var d1 = [_]u8{0} ** 8;
    std.mem.writeInt(u64, &d0, 41, .little);
    std.mem.writeInt(u64, &d1, 100, .little);

    const accounts = [_]zbpf.AccountSnapshot{
        .{
            .pubkey = [_]u8{0xA0} ** 32,
            .lamports = 1_000_000,
            .owner = [_]u8{0x22} ** 32,
            .data = &d0,
            .is_writable = true,
            .is_signer = true,
        },
        .{
            .pubkey = [_]u8{0xB1} ** 32,
            .lamports = 2_000_000,
            .owner = [_]u8{0x22} ** 32,
            .data = &d1,
            .is_writable = true,
            .is_signer = false,
        },
    };

    const ix_data = [_]u8{9}; // account[1] += 9

    var result = try zbpf.run(alloc, .{
        .program_id = [_]u8{0x22} ** 32,
        .elf_bytes = elf_bytes,
        .ix_data = &ix_data,
        .accounts = &accounts,
    });
    defer result.deinit();

    std.debug.print(
        "\n[ZBPF-COUNTER-KAT] sbpf={s} err={?s} r0={d} consumed_cu={d} logs={d} muts={d}\n",
        .{ result.sbpf_version, result.dispatch_error, result.return_code, result.consumed_cu, result.logs.len, result.mutations.len },
    );
    for (result.mutations) |m| {
        const v = std.mem.readInt(u64, m.data[0..8], .little);
        std.debug.print("  mut pk0={x} new_u64={d} lamports={d}\n", .{ m.pubkey[0], v, m.new_lamports });
    }
    for (result.logs) |l| std.debug.print("  program log: {s}\n", .{l});

    try std.testing.expect(result.dispatch_error == null); // clean EXIT
    try std.testing.expectEqual(@as(u64, 0), result.return_code); // r0 == 0
    try std.testing.expect(!result.cu_is_full_budget); // accurate CU
    try std.testing.expectEqual(@as(usize, 2), result.mutations.len);

    // account[0] += 1 (41 → 42), account[1] += ix_data[0]=9 (100 → 109).
    // Mutations are emitted in snapshot order, so [0] is pk 0xA0, [1] is 0xB1.
    try std.testing.expectEqual(@as(u8, 0xA0), result.mutations[0].pubkey[0]);
    try std.testing.expectEqual(@as(u64, 42), std.mem.readInt(u64, result.mutations[0].data[0..8], .little));
    try std.testing.expectEqual(@as(u8, 0xB1), result.mutations[1].pubkey[0]);
    try std.testing.expectEqual(@as(u64, 109), std.mem.readInt(u64, result.mutations[1].data[0..8], .little));

    // Lamports unchanged (program only touched data).
    try std.testing.expectEqual(@as(u64, 1_000_000), result.mutations[0].new_lamports);
    try std.testing.expectEqual(@as(u64, 2_000_000), result.mutations[1].new_lamports);

    // CU parity with the byte-identical in-tree engine.
    try std.testing.expectEqual(REFERENCE_CU, result.consumed_cu);
}
