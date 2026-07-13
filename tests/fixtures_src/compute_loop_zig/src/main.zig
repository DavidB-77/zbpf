const std = @import("std");
const solana = @import("solana_program_sdk");

// compute_loop_zig — runs a data-driven loop whose iteration count is the first
// 4 bytes of instruction data (u32 LE). Consumed CU scales linearly with the
// count, so two runs with different counts must report different (monotonic) CU.
// The accumulator is written back to account[0].data[0..8] so the optimizer
// cannot elide the loop.
export fn entrypoint(input: [*]u8) callconv(.c) u64 {
    const ctx = solana.context.Context.load(input) catch return 1;
    if (ctx.num_accounts < 1) return 2;
    const a0 = ctx.accounts[0];
    var d0 = a0.data();
    if (d0.len < 8) return 3;

    var n: u32 = 0;
    if (ctx.data.len >= 4) n = std.mem.readInt(u32, ctx.data[0..4], .little);

    var acc: u64 = std.mem.readInt(u64, d0[0..8], .little);
    var i: u32 = 0;
    while (i < n) : (i += 1) {
        acc = (acc +% (@as(u64, i) *% 2654435761)) ^ (acc >> 13);
    }
    std.mem.writeInt(u64, d0[0..8], acc, .little);
    return 0;
}
