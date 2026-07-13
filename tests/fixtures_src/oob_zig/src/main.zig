const solana = @import("solana_program_sdk");

// oob_zig — performs a deliberate out-of-bounds store ~64 MiB past the mapped
// input region. No VM page is mapped there, so the interpreter must raise a
// clean AccessViolation fault (surfaced by zbpf as a RunFailed dispatch error)
// instead of the host process segfaulting. Proves memory-bounds faults are
// contained by the VM, not the OS.
export fn entrypoint(input: [*]u8) callconv(.c) u64 {
    const ctx = solana.context.Context.load(input) catch return 1;
    if (ctx.num_accounts < 1) return 2;
    const a0 = ctx.accounts[0];
    const d0 = a0.data();
    // ReleaseFast emits a raw store to (data_ptr + 64 MiB); the VM must trap it.
    const wild: [*]volatile u8 = @ptrCast(d0.ptr);
    wild[64 * 1024 * 1024] = 0xAB;
    solana.log.log("oob: wrote (should never print)");
    return 0;
}
