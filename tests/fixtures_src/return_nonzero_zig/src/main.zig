const solana = @import("solana_program_sdk");

// return_nonzero_zig — returns a non-zero program code (42) from a clean EXIT.
// zbpf surfaces the exact code through RunResult.return_code and marks the run
// unsuccessful (success() == false), proving r0 propagation.
export fn entrypoint(_: [*]u8) callconv(.c) u64 {
    solana.log.log("return_nonzero: returning 42");
    return 42;
}
