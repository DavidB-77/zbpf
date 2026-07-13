const solana = @import("solana_program_sdk");

// multi_log_zig — emits four distinct program-log lines in order, then returns
// 0. Proves zbpf captures every sol_log_ line (count + contents + ordering).
export fn entrypoint(_: [*]u8) callconv(.c) u64 {
    solana.log.log("multi_log: line one");
    solana.log.log("multi_log: line two");
    solana.log.log("multi_log: line three");
    solana.log.log("multi_log: line four");
    return 0;
}
