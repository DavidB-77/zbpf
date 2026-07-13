//! test_cpi_resolver_kat.zig — M2 NativeProgramResolver seam gate.
//!
//! Proves the CPI native-program resolver is threaded end-to-end through
//! `InvokeContext` and is swappable by the embedder — the M2 headline item.
//!
//! Test 1 (end-to-end, the core proof): runs `cpi_invoke_zig.so`, which issues
//!   a real `sol_invoke_signed_c` CPI into a synthetic "native" program id
//!   (all 0x99 bytes), under a MOCK resolver that claims 0x99.. as a builtin
//!   and dispatches it successfully. cpi.zig routes the CPI to the mock (proven
//!   by the mock's dispatch counter), the program's `invoke()` returns 0, and
//!   r0 = 0. If cpi.zig still consulted a hardwired module instead of the
//!   InvokeContext-threaded resolver, 0x99.. would not be a builtin and this
//!   CPI could not succeed — so a clean r0=0 here IS the wiring proof.
//!
//! Test 2 (default-resolver contract): asserts the shipped default resolver is
//!   the no-native-programs one — `isBuiltin` false for every id (mock AND a
//!   real native id), `dispatch` returns `error.UnsupportedProgram`. This is
//!   the behavior a fuzzer / non-Solana embedder gets when it supplies no
//!   resolver; pure-BPF programs (hello/counter KATs) run unaffected under it.
//!
//! (The default resolver's end-to-end path — a native CPI failing cleanly — is
//! observable in the trace/logs but is not asserted here: that failure path
//! emits an `.err` diagnostic from the vendored `syscalls.zig`, and the Zig
//! test runner counts any `.err` log as a failure. Keeping the vendored files
//! byte-identical to the validator matters more than an e2e negative assertion,
//! which Test 2 covers at the contract level instead.)

const std = @import("std");
const zbpf = @import("root.zig");

const MOCK_NATIVE_ID = [_]u8{0x99} ** 32;
const SYSTEM_PROGRAM_ID = [_]u8{0} ** 32; // "11111111111111111111111111111111"

// Mock resolver state + vtable (module-level so the fn pointers are stable).
var mock_dispatch_count: u32 = 0;
var mock_ctx: u8 = 0;

fn mockIsBuiltin(_: *anyopaque, program_id: *const [32]u8) bool {
    return std.mem.eql(u8, program_id, &MOCK_NATIVE_ID);
}

fn mockDispatch(
    _: *anyopaque,
    _: *zbpf.vm.invoke_ctx.InvokeContext,
    program_id: *const [32]u8,
    _: []const u8,
) zbpf.ResolverError!void {
    if (!std.mem.eql(u8, program_id, &MOCK_NATIVE_ID)) return error.UnsupportedProgram;
    mock_dispatch_count += 1; // observable proof the seam routed here
    return; // success — the mock "native program" does nothing else
}

const mock_vtable = zbpf.NativeProgramResolver.VTable{
    .is_builtin = mockIsBuiltin,
    .dispatch = mockDispatch,
};

fn mockResolver() zbpf.NativeProgramResolver {
    return .{ .ctx = &mock_ctx, .vtable = &mock_vtable };
}

test "M2 CPI resolver KAT: mock resolver → native CPI dispatched, r0=0" {
    const alloc = std.testing.allocator;
    mock_dispatch_count = 0;

    const elf_bytes = try std.fs.cwd().readFileAlloc(alloc, "tests/bpf_fixtures/cpi_invoke_zig.so", 4 * 1024 * 1024);
    defer alloc.free(elf_bytes);

    // A CPI's target program must itself be present in the transaction's account
    // list (Agave semantics: the callee program account is passed as an account
    // of the outer instruction). So we carry two accounts: the writable data
    // account the CPI references, and the (executable) mock program itself.
    const accounts = [_]zbpf.AccountSnapshot{
        .{
            .pubkey = [_]u8{0xC0} ** 32,
            .lamports = 5_000_000,
            .owner = [_]u8{0x22} ** 32,
            .data = &([_]u8{0} ** 16),
            .is_writable = true,
            .is_signer = true,
        },
        .{
            .pubkey = MOCK_NATIVE_ID,
            .lamports = 1,
            .owner = [_]u8{0} ** 32, // NativeLoader-shaped
            .executable = true,
            .is_writable = false,
            .is_signer = false,
        },
    };

    var result = try zbpf.run(alloc, .{
        .program_id = [_]u8{0x22} ** 32,
        .elf_bytes = elf_bytes,
        .accounts = &accounts,
        .native_resolver = mockResolver(),
    });
    defer result.deinit();

    std.debug.print(
        "\n[ZBPF-CPI-MOCK] err={?s} r0={d} cu={d} logs={d} dispatched={d}\n",
        .{ result.dispatch_error, result.return_code, result.consumed_cu, result.logs.len, mock_dispatch_count },
    );
    for (result.logs) |l| std.debug.print("  program log: {s}\n", .{l});

    // The mock claimed 0x99.. as a builtin and dispatched it successfully, so
    // cpi.zig routed the CPI through the InvokeContext-threaded resolver and the
    // program returned 0.
    try std.testing.expect(result.success());
    try std.testing.expectEqual(@as(u64, 0), result.return_code);
    try std.testing.expectEqual(@as(u32, 1), mock_dispatch_count); // seam ran exactly once
}

test "M2 CPI resolver KAT: default resolver is the no-native-programs contract" {
    const def = zbpf.defaultResolver();

    // The default resolver claims NO program as a builtin — not the mock id,
    // not a real native id — and every dispatch is a clean UnsupportedProgram.
    try std.testing.expect(!def.isBuiltin(&MOCK_NATIVE_ID));
    try std.testing.expect(!def.isBuiltin(&SYSTEM_PROGRAM_ID));

    // The default dispatch ignores its InvokeContext arg, so `undefined` is
    // safe here — it is never dereferenced.
    try std.testing.expectError(error.UnsupportedProgram, def.dispatch(
        undefined,
        &MOCK_NATIVE_ID,
        &.{},
    ));
}
