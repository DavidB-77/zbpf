# zbpf

**A standalone, byte/CU-exact sBPF virtual machine in Zig.**

`zbpf` loads, verifies, and executes Solana sBPF (`.so`) programs entirely in
Zig — no validator, no Bank, no AccountsDb, no consensus. Value in, value out:
give it a program, an instruction, and a set of account snapshots, and it
reports the return code `r0`, the program logs, the consumed compute units, and
the per-account mutations.

It is extracted from the live [Vexor](#) validator's production VM — the same
engine that votes on Solana testnet — whose execution and compute-unit
accounting are gated byte-for-byte against Agave 4.2.0-beta.0.

## Why

There is no standalone sBPF VM package in the Zig ecosystem: anza-xyz/sbpf and
solana-sbpf are Rust; Firedancer's is C. A clean, byte/CU-exact Zig sBPF VM
decoupled from validator internals is useful for:

- **fuzzers** targeting sBPF opcode / serializer / verifier behavior,
- **education** and experimentation with the Solana VM,
- **conformance CI** for Zig Solana SDKs (a second, independent oracle),
- **other chains** experimenting with sBPF-compatible execution.

## What it is not

Not a validator. No Bank, no AccountsDb, no ledger, no consensus, no fee/rent
collection, no transaction scheduling. It executes **one instruction** against
caller-supplied account snapshots. Native-program CPI (System/Vote/Stake/…) is
a pluggable layer — the default resolver does **not** implement them (a CPI into
a native program returns `error.UnsupportedProgram`); pure-BPF programs run.

## Status

**M1** — load + verify + execute a real `.so` standalone, reporting r0 / logs /
consumed CU. Gate: `zig build test` runs the `hello_zig.so` known-answer test
asserting `r0 == 0`, the program log `"Hello world from Zig!"`, and
`consumed_cu == 105` (matching the in-tree Vexor harness for identical inputs).

Feature posture is **pre-activation** (M1): every Agave SIMD feature gate
evaluates false (no VASA, no direct-mapping, nesting limit 5, …). This is what
makes the CU count reproducible; live-testnet feature currency is a later
milestone.

## Quickstart

```zig
const std = @import("std");
const zbpf = @import("zbpf");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    const elf_bytes = try std.fs.cwd().readFileAlloc(alloc, "program.so", 4 << 20);
    defer alloc.free(elf_bytes);

    var result = try zbpf.run(alloc, .{
        .program_id = [_]u8{0x22} ** 32,
        .elf_bytes = elf_bytes,
        .ix_data = &.{},
        .accounts = &.{},
    });
    defer result.deinit();

    std.debug.print("r0={d} cu={d} logs={d}\n", .{
        result.return_code, result.consumed_cu, result.logs.len,
    });
    for (result.logs) |line| std.debug.print("  {s}\n", .{line});
}
```

Wire the dependency in your `build.zig`:

```zig
const zbpf_dep = b.dependency("zbpf", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("zbpf", zbpf_dep.module("zbpf"));
```

### Public API

- `zbpf.Session` — `init(alloc)` / `run(opts)` / `deinit()`; owns a program cache
  across runs.
- `zbpf.run(alloc, opts)` — one-shot convenience (builds a `Session`, runs, tears
  down).
- `zbpf.RunOptions` — `program_id`, `elf_bytes`, `ix_data`, `accounts`,
  `compute_budget`, `slot`, heap sizing.
- `zbpf.RunResult` — `return_code` (r0), `consumed_cu`, `dispatch_error`,
  `sbpf_version`, `mutations`, `logs`; `.success()`, `.deinit()`.
- `zbpf.AccountSnapshot` / `zbpf.AccountMutation` — value types.
- `zbpf.NativeProgramResolver` / `zbpf.defaultResolver` — pluggable CPI-into-
  native-program hook.
- `zbpf.vm.*` — the lower-level VM modules (elf, memory, verifier, interpreter,
  serialize, invoke_ctx, sysvar_cache, syscalls, cpi, …) for advanced embedders.

## Build & test

Zig 0.15.2:

```sh
zig build test     # runs the M1 hello_zig.so KAT (+ vendored module tests)
zig build          # builds the static library
```

On a shared / live-validator box, core-pin the runs:

```sh
nice -n 19 ionice -c3 taskset -c 28-31 zig build test
```

## Dependencies

One external dependency: **[zolcrypt](#)** — the standalone, FFI-free pure-Zig
crypto package (bn254 / poseidon / secp256k1 / ed25519 / hashes) extracted from
the same validator. BLS12-381 syscalls are stubbed in M1 (their production path
links the `blst` C library, which zbpf does not carry); they are gated off under
the M1 feature set.

## Roadmap

- **M2 — full syscall registry + CU parity.** Land the `NativeProgramResolver`
  refactor threading a caller-supplied resolver through `InvokeContext`, wire the
  optional `builtins/` layer as its default, and diff CU + post-account-state
  against the in-tree engine across a multi-account / PDA fixture set (target:
  CU delta == 0, byte-equal state). Fold pure-Zig BLS12-381 into zolcrypt.
- **M3 — polish + docs + CI.** API docs, feature-set currency as build options,
  a scheduled parity-diff harness against the validator's VM HEAD (so the two
  copies don't silently drift), opt-in ZK-ElGamal layer.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
