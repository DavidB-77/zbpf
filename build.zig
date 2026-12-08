const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // ── Dependency: zolcrypt (standalone pure-Zig crypto) ────────────────────
    const zolcrypt_dep = b.dependency("zolcrypt", .{
        .target = target,
        .optimize = optimize,
    });
    const zolcrypt_mod = zolcrypt_dep.module("zolcrypt");

    // ── `vex_crypto` compat shim: the crypto surface syscalls.zig imports,
    //    backed by zolcrypt (+ a vendored BLS12-381 syscall zolcrypt lacks). ──
    const crypto_shim = b.createModule(.{
        .root_source_file = b.path("src/crypto/compat.zig"),
        .target = target,
        .optimize = optimize,
    });
    crypto_shim.addImport("zolcrypt", zolcrypt_mod);

    // BLS12-381 (SIMD-0388) is real here now (M5, 2026-07-17), not the old
    // M1 stub -- src/crypto/bls12_381_syscall.zig calls the vendored blst C
    // (blst 0.3.16 plus upstream supranational/blst a3c15d6a6c, the
    // zero-length salt guard for CVE-2026-2681; same recipe as the live
    // tree's `bls_pop` module: include path + server.c + assembly.S +
    // linkLibC, attached ONCE to crypto_shim so it propagates to every
    // consumer transitively -- do NOT re-attach to zbpf/lib/tests below,
    // that double-links duplicate blst symbols (see live tree's build.zig
    // comment near its `test_replay_siblings` target for the same warning).
    crypto_shim.link_libc = true;
    crypto_shim.addIncludePath(b.path("vendor/blst/bindings"));
    crypto_shim.addCSourceFile(.{
        .file = b.path("vendor/blst/src/server.c"),
        .flags = &.{ "-D__BLST_PORTABLE__", "-fno-builtin", "-Wno-unused-command-line-argument" },
    });
    crypto_shim.addCSourceFile(.{
        .file = b.path("vendor/blst/build/assembly.S"),
        .flags = &.{"-D__BLST_PORTABLE__"},
    });

    // ── Public `zbpf` library module ─────────────────────────────────────────
    const zbpf = b.addModule("zbpf", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    zbpf.addImport("vex_crypto", crypto_shim);

    // ── Tests ────────────────────────────────────────────────────────────────
    // Each test artifact prints its own pass count. Core-pin the runs with
    // `nice -n 19 ionice -c3 taskset -c 28-31 zig build test` on shared boxes.
    const test_step = b.step("test", "Run zbpf KATs (M1: hello_zig.so gate)");

    const TestTarget = struct { name: []const u8, root: []const u8, desc: []const u8, filters: []const []const u8 = &.{} };
    const targets = [_]TestTarget{
        .{ .name = "test-hello", .root = "src/test_hello_kat.zig", .desc = "M1 gate: hello_zig.so → r0=0, log, CU==105" },
        .{ .name = "test-counter", .root = "src/test_counter_kat.zig", .desc = "M2 gate: counter_zig.so → two-account read/write + stable CU" },
        .{ .name = "test-cpi-resolver", .root = "src/test_cpi_resolver_kat.zig", .desc = "M2 gate: NativeProgramResolver threaded + swappable (mock vs default)" },
        .{ .name = "test-programs", .root = "src/test_programs.zig", .desc = "M2 gate: behavioral KATs for adversarial fixtures (compute/oob/logs/return)" },
        .{ .name = "test-cu-regression", .root = "src/test_cu_regression.zig", .desc = "M2 gate: CU-regression snapshot table (exact CU per fixture — drift guard)" },
        .{ .name = "test-malformed-elf", .root = "src/test_malformed_elf.zig", .desc = "M2 gate: malformed ELF (truncated/bad-magic/-machine/-entry/oob-reloc) → clean reject" },
        .{ .name = "test-determinism", .root = "src/test_determinism.zig", .desc = "M2 gate: same inputs → identical result + CU across repeated runs" },
        .{ .name = "test-builtins-bridge", .root = "src/test_builtins_bridge_kat.zig", .desc = "M3 gate: real builtins bridge — ComputeBudget CPI + System Transfer + vendored builtin KATs" },
        .{ .name = "test-builtins-parity", .root = "src/test_builtins_parity.zig", .desc = "M3 gate: cross-run parity — exact CU + byte-for-byte post-state vs the in-tree engine reference" },
        .{ .name = "test-edwards-decode", .root = "src/crypto/edwards_decode_kat.zig", .desc = "Edwards25519 point decoder: real curve25519-dalek / Agave vectors (5,261 decode, 274 precompile)" },
        .{ .name = "test-curve25519", .root = "src/vm/curve25519_kat_test.zig", .desc = "sol_curve_group_op / multiscalar_mul / validate decode KATs through the dalek-exact Edwards decoder" },
        .{ .name = "test-precompiles", .root = "src/vm/precompiles.zig", .desc = "M2.3 gate (vexor-conformance): Ed25519/secp256k1/secp256r1 precompile dispatch, calling the real vex_crypto-identical verify functions" },
        .{ .name = "test-memory", .root = "src/vm/memory.zig", .desc = "Lane F gate (2026-07-17): gapped Region.translate multi-frame-crossing access matches agave/FD canonical bounds, not an extra non-canonical frame-boundary check" },
        .{ .name = "test-syscalls", .root = "src/vm/syscalls.zig", .desc = "conformance-grind gate (2026-07-18): G1 sol_try_find_program_address output-overlap check, G2 MAX_SEEDS off-by-one, G3 sol_log_ UTF-8 validation" },
        // Root is `builtins_resolver.zig` (not `builtins/vote_program.zig` itself)
        // because Zig 0.15's module-path sandboxing rejects `vote_program.zig`'s
        // own `../invoke_ctx.zig`/`../sysvar_cache.zig` imports when the root file
        // lives one directory deeper (`src/vm/builtins/`) than the file it needs
        // to reach (`src/vm/`) -- `builtins_resolver.zig` sits at `src/vm/` and
        // transitively imports `builtins/mod.zig` -> `vote_program.zig`, so its
        // directory tree covers both. `filters` scopes execution to just this
        // file's KATs (name prefix "M9 vote") even though the whole builtins
        // graph is compiled to reach them.
        .{ .name = "test-vote", .root = "src/vm/builtins_resolver.zig", .desc = "conformance-grind gate (2026-07-18): V1 InitializeAccount positional Rent/Clock check, V2 Withdraw upfront account-count guard, V3 AuthorizeWithSeed upfront account-count guard" },
        // Same "root one level up from builtins/" workaround as test-vote
        // above (Zig 0.15's module-path sandboxing); filters scope execution
        // to zk_elgamal_proof_program.zig's own KATs.
        .{ .name = "test-zk-elgamal", .root = "src/vm/builtins_resolver.zig", .filters = &.{"M9 zk_elgamal"}, .desc = "conformance-grind gate (2026-07-18): disable_zk_elgamal_proof_program / reenable_zk_elgamal_proof_program feature-gate short-circuit, zero CU, before parsing" },
        .{ .name = "test-blst-keygen", .root = "src/test_blst_keygen_cve_2026_2681.zig", .desc = "vendored blst keygen guard (CVE-2026-2681, upstream a3c15d6a6c): zero-length salt does not crash; normal keygen vectors pinned" },
        .{ .name = "test-bls", .root = "src/crypto/bls12_381_syscall.zig", .desc = "conformance-grind gate (2026-07-18): pairingMap G2=infinity KAT (bls/*_575397.fix hypothesis) + mixed real/infinity pair + all-real 2-pair bilinearity regression" },
    };

    inline for (targets) |t| {
        const mod = b.createModule(.{
            .root_source_file = b.path(t.root),
            .target = target,
            .optimize = optimize,
        });
        mod.addImport("vex_crypto", crypto_shim);
        const art = b.addTest(.{ .name = t.name, .root_module = mod, .filters = t.filters });
        const run = b.addRunArtifact(art);
        // Fixture paths are cwd-relative; run from the repo root.
        run.setCwd(b.path("."));
        const step = b.step(t.name, t.desc);
        step.dependOn(&run.step);
        test_step.dependOn(&run.step);
    }

    // ── Static library artifact (compile-check of the whole VM graph) ────────
    const lib = b.addLibrary(.{
        .name = "zbpf",
        .root_module = zbpf,
        .linkage = .static,
    });
    b.installArtifact(lib);
}
