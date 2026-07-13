const std = @import("std");
const solana = @import("solana_program_sdk");

// arith_zig — exercises arithmetic across sBPF opcode classes (ALU64 add/mul,
// unsigned div/mod, bitwise and/or/xor/not, 32-bit truncating ALU ops, shifts,
// and a byteswap), then writes the final 64-bit accumulator to
// account[0].data[0..8]. Deterministic: identical inputs always yield the same
// result and the same CU, so it doubles as a byte-exact opcode-coverage KAT.
export fn entrypoint(input: [*]u8) callconv(.c) u64 {
    const ctx = solana.context.Context.load(input) catch return 1;
    if (ctx.num_accounts < 1) return 2;
    const a0 = ctx.accounts[0];
    var d0 = a0.data();
    if (d0.len < 8) return 3;

    const seed: u64 = std.mem.readInt(u64, d0[0..8], .little);

    // ALU64 add + mul.
    var acc: u64 = seed +% 0x0123456789abcdef;
    acc = acc *% 0x00000100000001b3; // FNV-64 prime

    // 32-bit truncating ALU ops + shifts.
    var lo: u32 = @truncate(acc);
    lo = lo -% 12345;
    lo = lo ^ 0xdeadbeef;
    lo = (lo << 7) | (lo >> 25); // rotate-left 7

    // Unsigned div / mod (nonzero divisors).
    const q: u64 = acc / 97;
    const r: u64 = acc % 97;

    // Bitwise and/or/not.
    acc = (acc & 0xff00ff00ff00ff00) | (~acc & 0x00ff00ff00ff00ff);
    acc ^= q +% r;
    acc +%= @as(u64, lo);

    // Byteswap + arithmetic (signed) shift-right.
    acc = @byteSwap(acc);
    const s: i64 = @bitCast(acc);
    acc = @bitCast(s >> 3);

    std.mem.writeInt(u64, d0[0..8], acc, .little);
    solana.log.log("arith: computed");
    return 0;
}
