const solana = @import("solana_program_sdk");

// cu_exhaust_zig — deliberately burns far more compute than any budget by
// looping 100 million times doing arithmetic. Under any realistic compute
// budget the interpreter's meter trips (OutOfCompute) long before the loop
// finishes, so zbpf reports a clean exhaustion fault with CU == full budget
// rather than the host looping forever or running to completion.
export fn entrypoint(_: [*]u8) callconv(.c) u64 {
    var acc: u64 = 0;
    var i: u64 = 0;
    while (i < 100_000_000) : (i += 1) {
        acc = (acc +% i) ^ (acc << 1);
    }
    if (acc == 0) return 7; // keep the loop result live
    solana.log.log("cu_exhaust: finished (should never print)");
    return 0;
}
