//! session.zig — zbpf's package-owned load → verify → execute pipeline.
//!
//! Provenance: this is a clean, from-scratch re-derivation of the Vexor
//! validator's `v2DispatchBpfProgramMetered` orchestrator
//! (`src/vex_svm/v2_dispatch.zig`). That function lives inside the validator's
//! `vex_svm` module and imports `vex_store` (Bank/AccountsDb) and `vex_bpf`
//! (legacy) — coupling zbpf must never gain. This file reproduces only the
//! Bank-free value-in/value-out core (ELF load → verify → serialize →
//! memory-map → interpret → deserialize → mutation/CU report), using
//! package-local `AccountSnapshot`/`AccountMutation` types and zbpf's own
//! vendored VM modules.
//!
//! M1 posture (documented, deliberate):
//!   • feature_set = pre-activation: EVERY SIMD feature gate evaluates false
//!     (no VASA, no direct-mapping, no direct-account-pointers, nesting-limit 5,
//!     etc.). This matches the in-tree harness `program_test.zig`'s
//!     `feature_set = .{}` choice and is what makes the CU count reproducible.
//!   • heap REGION = 256 KiB (production caller size); heap CU charge uses the
//!     32 KiB default request → 0 extra CU (no RequestHeapFrame). Identical to
//!     `program_test.zig`.
//!   • native-program CPI is served by the default no-native resolver
//!     (`native_resolver.defaultResolver`): a CPI into System/Vote/Stake/... is
//!     a clean `error.UnsupportedProgram`, not a silent mis-execution.

const std = @import("std");

const elf = @import("vm/elf.zig");
const memory = @import("vm/memory.zig");
const verifier = @import("vm/verifier.zig");
const interpreter = @import("vm/interpreter.zig");
const serialize = @import("vm/serialize.zig");
const syscalls = @import("vm/syscalls.zig");
const invoke_ctx = @import("vm/invoke_ctx.zig");
const sysvar_cache = @import("vm/sysvar_cache.zig");
const v2_program_cache = @import("vm/v2_program_cache.zig");
const dispatch_mode = @import("vm/dispatch_mode.zig");
const trace = @import("vm/trace.zig");
const native_resolver = @import("vm/native_resolver.zig");

pub const NativeProgramResolver = native_resolver.NativeProgramResolver;
pub const defaultResolver = native_resolver.defaultResolver;

pub const Executable = elf.Executable;
pub const SysvarCache = sysvar_cache.SysvarCache;
pub const V2ProgramCache = v2_program_cache.V2ProgramCache;
pub const InvokeContext = invoke_ctx.InvokeContext;
pub const TransactionContext = invoke_ctx.TransactionContext;
pub const AccountView = invoke_ctx.AccountView;
pub const Pubkey32 = invoke_ctx.Pubkey32;

/// Solana compute-budget defaults (Agave execution_budget.rs).
pub const DEFAULT_COMPUTE_BUDGET: u64 = 1_400_000;
/// Free heap baseline (no RequestHeapFrame) — used only for the CU charge.
pub const MIN_HEAP_FRAME_BYTES: u32 = 32 * 1024;
/// VM heap REGION size (production caller value).
pub const MAX_HEAP_FRAME_BYTES: u32 = 256 * 1024;

/// Prefix `sol_log_`-family syscalls emit through `trace.emitRaw`.
pub const LOG_PREFIX = "[VBPF2-PROGRAM-LOG] ";

// ── Public value types (package-owned; no validator coupling) ────────────────

/// Caller-supplied per-account input.
pub const AccountSnapshot = struct {
    pubkey: [32]u8,
    lamports: u64,
    owner: [32]u8,
    executable: bool = false,
    rent_epoch: u64 = std.math.maxInt(u64),
    /// Pre-state data; duped into a fresh writable buffer by the engine.
    data: []const u8 = &.{},
    is_writable: bool = false,
    is_signer: bool = false,
};

/// One changed account, emitted by the engine for each writable account whose
/// lamports / data / owner differ from the input snapshot.
pub const AccountMutation = struct {
    pubkey: [32]u8,
    new_lamports: u64,
    owner: [32]u8,
    data: []u8,
    new_owner: ?[32]u8,
};

pub const RunError = error{
    ProgramNotLoadable,
    LoadFailed,
    VerifyFailed,
    SerializeFailed,
    DeserializeFailed,
    MapInitFailed,
    RegistryInitFailed,
    PushFailed,
    VmInitFailed,
    RunFailed,
    OutOfMemory,
};

// ── TxContext adapter (package-local re-derivation of TxCtxOwned) ────────────

const TxCtxOwned = struct {
    allocator: std.mem.Allocator,
    accounts: []AccountView,
    program_indices: []u16,
    pre_lamports: []u64,
    pre_owners: [][32]u8,
    pre_data_lens: []usize,
    pre_data_hashes: [][32]u8,
    tx: TransactionContext,

    fn init(alloc: std.mem.Allocator, snapshots: []const AccountSnapshot) RunError!TxCtxOwned {
        const n = snapshots.len;
        const accounts = alloc.alloc(AccountView, n) catch return error.OutOfMemory;
        errdefer alloc.free(accounts);
        const pre_lamports = alloc.alloc(u64, n) catch return error.OutOfMemory;
        errdefer alloc.free(pre_lamports);
        const pre_owners = alloc.alloc([32]u8, n) catch return error.OutOfMemory;
        errdefer alloc.free(pre_owners);
        const pre_data_lens = alloc.alloc(usize, n) catch return error.OutOfMemory;
        errdefer alloc.free(pre_data_lens);
        const pre_data_hashes = alloc.alloc([32]u8, n) catch return error.OutOfMemory;
        errdefer alloc.free(pre_data_hashes);
        const program_indices = alloc.alloc(u16, 0) catch return error.OutOfMemory;

        for (snapshots, 0..) |s, i| {
            const data_copy = alloc.alloc(u8, s.data.len) catch return error.OutOfMemory;
            if (s.data.len > 0) @memcpy(data_copy, s.data);
            accounts[i] = .{
                .pubkey = s.pubkey,
                .lamports = s.lamports,
                .owner = s.owner,
                .executable = s.executable,
                .rent_epoch = s.rent_epoch,
                .data = data_copy,
                .is_writable = s.is_writable,
                .is_signer = s.is_signer,
            };
            pre_lamports[i] = s.lamports;
            pre_owners[i] = s.owner;
            pre_data_lens[i] = s.data.len;
            std.crypto.hash.sha2.Sha256.hash(s.data, &pre_data_hashes[i], .{});
        }

        return .{
            .allocator = alloc,
            .accounts = accounts,
            .program_indices = program_indices,
            .pre_lamports = pre_lamports,
            .pre_owners = pre_owners,
            .pre_data_lens = pre_data_lens,
            .pre_data_hashes = pre_data_hashes,
            .tx = TransactionContext.init(alloc, accounts, program_indices),
        };
    }

    fn deinit(self: *TxCtxOwned) void {
        for (self.accounts) |*a| self.allocator.free(a.data);
        self.allocator.free(self.accounts);
        self.allocator.free(self.program_indices);
        self.allocator.free(self.pre_lamports);
        self.allocator.free(self.pre_owners);
        self.allocator.free(self.pre_data_lens);
        self.allocator.free(self.pre_data_hashes);
        self.tx.deinit();
    }

    fn extractMutations(self: *const TxCtxOwned, mut_alloc: std.mem.Allocator) RunError![]AccountMutation {
        var list = std.ArrayListUnmanaged(AccountMutation){};
        errdefer {
            for (list.items) |*m| mut_alloc.free(m.data);
            list.deinit(mut_alloc);
        }
        for (self.accounts, 0..) |a, i| {
            if (!a.is_writable) continue;
            const lamports_changed = a.lamports != self.pre_lamports[i];
            const data_changed_len = a.data.len != self.pre_data_lens[i];
            var data_changed_bytes: bool = false;
            if (!data_changed_len and a.data.len > 0) {
                var post_hash: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(a.data, &post_hash, .{});
                data_changed_bytes = !std.mem.eql(u8, &post_hash, &self.pre_data_hashes[i]);
            }
            const owner_changed = !std.mem.eql(u8, &a.owner, &self.pre_owners[i]);
            if (!(lamports_changed or data_changed_len or data_changed_bytes or owner_changed)) continue;

            const data_copy = mut_alloc.alloc(u8, a.data.len) catch return error.OutOfMemory;
            if (a.data.len > 0) @memcpy(data_copy, a.data);
            list.append(mut_alloc, .{
                .pubkey = a.pubkey,
                .new_lamports = a.lamports,
                .owner = a.owner,
                .data = data_copy,
                .new_owner = if (owner_changed) a.owner else null,
            }) catch return error.OutOfMemory;
        }
        return list.toOwnedSlice(mut_alloc) catch error.OutOfMemory;
    }
};

fn accountViewToAccountInput(a: AccountView) serialize.AccountInput {
    return .{
        .pubkey = a.pubkey,
        .owner = a.owner,
        .lamports = a.lamports,
        .data = a.data,
        .executable = a.executable,
        .rent_epoch = a.rent_epoch,
        .is_signer = a.is_signer,
        .is_writable = a.is_writable,
    };
}

// ── Options + result ─────────────────────────────────────────────────────────

/// Embedder-facing feature-activation surface (M2).
///
/// M1 baked every Agave SIMD gate to its pre-activation value as compile-time
/// `SIMD_PORT_FORCE_OFF_*` constants (`invoke_ctx.zig`), so an embedder could
/// not choose an activation posture. `FeatureSet` replaces that with a runtime
/// config: the DEFAULT (`.{}`) is exactly the M1 pre-activation snapshot (every
/// gate false, CPI nesting 5), so `zbpf.run(alloc, .{ ... })` with no
/// `feature_set` behaves identically to M1 — the checked-in CU constants stay
/// reproducible. An embedder wanting a posture closer to live testnet/mainnet
/// flips the relevant fields.
///
/// Field names mirror the `InvokeContext` gate booleans 1:1; see that struct's
/// doc comments for the SIMD number and semantics of each.
pub const FeatureSet = struct {
    /// SIMD-0257 syscall_param_addr_restrict.
    syscall_param_addr_restrict: bool = false,
    /// SIMD-0459 virtual_address_space_adjustments (VASA).
    vasa: bool = false,
    /// SIMD-0460 account_data_direct_mapping.
    direct_mapping: bool = false,
    /// SIMD-0449 direct_account_pointers_in_program_input.
    direct_account_pointers: bool = false,
    /// SIMD-0512 enable_sha512_syscall.
    sha512_syscall: bool = false,
    /// SIMD-0284 alt_bn128 little-endian group/compress ops.
    alt_bn128_little_endian: bool = false,
    /// SIMD-0302 enable_alt_bn128_g2_syscalls.
    alt_bn128_g2: bool = false,
    /// SIMD-0359 poseidon_enforce_padding.
    poseidon_enforce_padding: bool = false,
    /// SIMD-0388 enable_bls12_381_syscall (M1 stub — see NOTICE; leave false).
    enable_bls12_381_syscall: bool = false,
    /// SIMD-0196 migrate_stake_program_to_core_bpf routing gate.
    stake_bpf: bool = false,
    /// SIMD-0128 migrate_address_lookup_table_program_to_core_bpf routing gate.
    alt_bpf: bool = false,
    /// SIMD-0268 raise_cpi_nesting_limit_to_8: when true the max instruction
    /// stack depth is 9, else the pre-activation default of 5.
    raise_cpi_nesting_limit_to_8: bool = false,

    /// Conformance grind (2026-07-18, FIX 1) — syscall REGISTRATION gates.
    /// Mirrors `agave-4.2.0-beta.1-src/syscalls/src/lib.rs:327-572`
    /// (`create_program_runtime_environment`)'s `register_feature_gated_
    /// function!` calls 1:1; consumed by `vm/syscalls.zig`'s
    /// `SyscallRegistry.init` to decide which of the ~43 syscalls to
    /// include in the registry at all (NOT an invoke-time soft-fail —
    /// absence from the registry makes the CALL_IMM itself unresolved,
    /// producing `InterpreterError.UnsupportedInstruction`, matching
    /// Agave's real behavior when a syscall was never registered). Every
    /// field below defaults false (pre-activation / no live FeatureSet),
    /// matching every other SIMD gate on this struct.
    /// blake3_syscall_enabled — gates `sol_blake3`'s registration (lib.rs:414-419).
    blake3_syscall_enabled: bool = false,
    /// curve25519_syscall_enabled — gates `sol_curve_validate_point` /
    /// `sol_curve_group_op` / `sol_curve_multiscalar_mul`'s registration
    /// (lib.rs:430-447). NOTE: `sol_curve_decompress` / `sol_curve_pairing_map`
    /// are gated by `enable_bls12_381_syscall` instead (lib.rs:448-459) — those
    /// two ops are BLS12-381-only (no Curve25519 arm exists for them), reusing
    /// the existing `enable_bls12_381_syscall` field above, not this one.
    curve25519_syscall_enabled: bool = false,
    /// disable_fees_sysvar — INVERTED gate: `sol_get_fees_sysvar` registers
    /// when this is FALSE (lib.rs:464-469, `register_feature_gated_function!
    /// (result, !disable_fees_sysvar, "sol_get_fees_sysvar", ...)`). Default
    /// false here means the syscall IS registered by default, matching every
    /// other unconditional-by-default entry (this feature has historically
    /// been inactive on both mainnet/testnet).
    disable_fees_sysvar: bool = false,
    /// last_restart_slot_syscall_enabled — Agave's `feature_set.
    /// last_restart_slot_sysvar` (lib.rs:341,472-477); gates
    /// `sol_get_last_restart_slot`'s registration.
    last_restart_slot_syscall_enabled: bool = false,
    /// enable_alt_bn128_syscall — gates `sol_alt_bn128_group_op`'s
    /// registration (lib.rs:513-518).
    enable_alt_bn128_syscall: bool = false,
    /// enable_big_mod_exp_syscall — gates `sol_big_mod_exp`'s registration
    /// (lib.rs:521-526).
    enable_big_mod_exp_syscall: bool = false,
    /// enable_poseidon_syscall — gates `sol_poseidon`'s registration
    /// (lib.rs:529-534).
    enable_poseidon_syscall: bool = false,
    /// remaining_compute_units_syscall_enabled — gates
    /// `sol_remaining_compute_units`'s registration (lib.rs:537-542).
    remaining_compute_units_syscall_enabled: bool = false,
    /// enable_alt_bn128_compression_syscall — gates `sol_alt_bn128_compression`'s
    /// registration (lib.rs:545-550).
    enable_alt_bn128_compression_syscall: bool = false,
    /// get_sysvar_syscall_enabled — gates `sol_get_sysvar`'s registration
    /// (lib.rs:553-558).
    get_sysvar_syscall_enabled: bool = false,
    /// enable_get_epoch_stake_syscall — gates `sol_get_epoch_stake`'s
    /// registration (lib.rs:561-566).
    enable_get_epoch_stake_syscall: bool = false,
};

pub const RunOptions = struct {
    program_id: [32]u8,
    elf_bytes: []const u8,
    ix_data: []const u8 = &.{},
    accounts: []const AccountSnapshot = &.{},
    compute_budget: u64 = DEFAULT_COMPUTE_BUDGET,
    slot: u64 = 0,
    /// Heap REGION size (production default 256 KiB).
    heap_region_bytes: u32 = MAX_HEAP_FRAME_BYTES,
    /// Requested heap for the CU charge (32 KiB default → 0 extra CU).
    requested_heap_bytes: u32 = MIN_HEAP_FRAME_BYTES,
    /// Feature-activation posture (default = M1 pre-activation snapshot).
    feature_set: FeatureSet = .{},
    /// Caller-supplied native-program resolver for CPI into System/Vote/Stake/…
    /// programs. Default (`null`) = the no-native-programs resolver: a CPI into
    /// a native program is not routed to any builtin. Supply one to make native
    /// CPIs dispatchable (e.g. a mock, or a real builtins bridge in M3).
    native_resolver: ?NativeProgramResolver = null,
};

pub const RunResult = struct {
    /// Program return code (r0). `0` = success; non-zero = program-level revert.
    return_code: u64,
    /// CUs consumed. Exact on success. On an EXECUTION-time failure/revert
    /// (heap-cost charge, `vm.run()` fault, or a non-zero-r0 program revert)
    /// this is now also the genuine partial consumption up to the failure
    /// point (conformance M2 finding #2 fix, 2026-07-16): real Agave only
    /// burns the full budget for actual CU exhaustion; every other
    /// `InstructionError` (memory fault, unsupported instruction, an
    /// explicit program abort, a CPI privilege violation, a non-zero-r0
    /// revert, ...) charges only what ran before the failure. `dispatchBpf`
    /// settles the VM's `due_insn_count` into the same compute meter the
    /// success path already uses (`ctx.consumeCompute` +
    /// `ctx.computeRemaining()`) on each of those paths instead of
    /// hardcoding the full `compute_budget` — a real CU exhaustion still
    /// naturally yields the full budget here, because `consumeCompute`
    /// zeroes the meter when the settle amount overdraws it. Unchanged (0):
    /// PRE-execution load/verify failures (`ProgramNotLoadable`/
    /// `LoadFailed`/`VerifyFailed`/etc.) never construct `ctx` at all, so
    /// they still report 0 -- out of this fix's scope, matches long-standing
    /// behavior `test_malformed_elf.zig` already covers.
    consumed_cu: u64,
    /// Plain "did dispatch fail" flag (pre-existing meaning, unchanged by the
    /// `consumed_cu` fix above) -- NOT literally `consumed_cu ==
    /// compute_budget`; a failed run's `consumed_cu` may now be a genuine
    /// partial value while this stays `true`. Kept this way because the
    /// pre-execution load/verify paths never touch `ctx`/`consumed_cu` and
    /// are out of this fix's scope (see `consumed_cu`'s doc above) -- redefining
    /// this field to track `consumed_cu` exactly would silently flip it to
    /// `false` for those paths too.
    cu_is_full_budget: bool,
    /// `null` = ran to EXIT; else the named `RunError`.
    dispatch_error: ?[]const u8,
    /// Detected sBPF version, for reporting.
    sbpf_version: []const u8,
    /// Post-state, one per changed writable account.
    mutations: []AccountMutation,
    /// Captured `sol_log_` program output lines.
    logs: [][]u8,
    /// Bytes set by the program via `sol_set_return_data` (empty if the
    /// program never called it, or if the run failed before a value could be
    /// captured). Sourced from `TransactionContext.return_data.data`
    /// (`vm/invoke_ctx.zig:190-210`), which `sol_set_return_data`
    /// (`vm/syscalls.zig:1710-1721`) already populates during a normal run —
    /// this field only adds the copy-out at session teardown.
    return_data: []u8 = &.{},

    alloc: std.mem.Allocator,

    pub fn success(self: *const RunResult) bool {
        return self.dispatch_error == null and self.return_code == 0;
    }

    pub fn deinit(self: *RunResult) void {
        for (self.mutations) |*m| self.alloc.free(m.data);
        self.alloc.free(self.mutations);
        for (self.logs) |l| self.alloc.free(l);
        self.alloc.free(self.logs);
        self.alloc.free(self.return_data);
    }
};

// ── Program-log capture (single-threaded; matches program_test.zig) ──────────

var g_log_alloc: ?std.mem.Allocator = null;
var g_log_lines: std.ArrayListUnmanaged([]u8) = .{};
var g_log_oom: bool = false;

fn captureSink(line: []const u8) void {
    const alloc = g_log_alloc orelse return;
    if (!std.mem.startsWith(u8, line, LOG_PREFIX)) return;
    const msg = line[LOG_PREFIX.len..];
    const dup = alloc.dupe(u8, msg) catch {
        g_log_oom = true;
        return;
    };
    g_log_lines.append(alloc, dup) catch {
        alloc.free(dup);
        g_log_oom = true;
    };
}

// ── The high-level Session API ───────────────────────────────────────────────

/// A single-use session wrapping load → verify → run against caller-supplied
/// account snapshots. Owns a program cache for the life of the session.
pub const Session = struct {
    alloc: std.mem.Allocator,
    cache: V2ProgramCache,

    pub fn init(alloc: std.mem.Allocator) Session {
        return .{ .alloc = alloc, .cache = V2ProgramCache.init(alloc) };
    }

    pub fn deinit(self: *Session) void {
        self.cache.deinit();
    }

    /// Load + verify + execute one instruction. Returns a `RunResult` the
    /// caller must `deinit`.
    pub fn run(self: *Session, opts: RunOptions) RunError!RunResult {
        return runMetered(self.alloc, &self.cache, opts);
    }
};

/// One-shot convenience: build a Session, run, tear down the cache.
pub fn run(alloc: std.mem.Allocator, opts: RunOptions) RunError!RunResult {
    var session = Session.init(alloc);
    defer session.deinit();
    return session.run(opts);
}

/// The re-derived metered pipeline. All SIMD feature gates are pre-activation
/// (false) per M1. Probes and validator-side logging removed.
fn runMetered(alloc: std.mem.Allocator, cache: *V2ProgramCache, opts: RunOptions) RunError!RunResult {
    const program_id = opts.program_id;

    // Install the program-log capture sink for the duration of the run.
    g_log_alloc = alloc;
    g_log_lines = .{};
    g_log_oom = false;
    const prev_level = trace.level();
    const prev_sink = trace.defaultSinkFn();
    trace.setSink(captureSink);
    trace.setLevel(.verbose);
    const prev_mode = dispatch_mode.current();
    defer {
        trace.setSink(prev_sink);
        trace.setLevel(prev_level);
        dispatch_mode.setMode(prev_mode);
        g_log_alloc = null;
    }
    dispatch_mode.setMode(.v2);

    // Sysvars — sane testnet defaults (Rent/Clock/EpochSchedule/...).
    var sysvars = SysvarCache.init(alloc);
    defer sysvars.deinit();
    sysvars.populateTestnetDefaults() catch {};

    var consumed_cu: u64 = 0;
    var dispatch_error: ?[]const u8 = null;
    var sbpf_version: []const u8 = "unknown";
    var return_code: u64 = 0;
    var return_data: []u8 = &.{};

    const muts: []AccountMutation = dispatchBpf(
        alloc,
        cache,
        &program_id,
        opts,
        &sysvars,
        &consumed_cu,
        &sbpf_version,
        &return_code,
        &return_data,
    ) catch |e| blk: {
        dispatch_error = @errorName(e);
        break :blk &.{};
    };

    // On a clean dispatch the engine returns []mutations and r0==0 (a non-zero
    // r0 surfaces as RunFailed, but its exact value is still propagated into
    // `return_code` below so embedders can read the program's return code).
    // `cu_is_full_budget` stays a plain "did dispatch fail" flag (its
    // pre-existing meaning, still relied on by the pre-execution load/verify
    // failure paths above, which never touch `ctx`/`consumed_cu` and are out
    // of this fix's scope) -- it is NOT literally `consumed_cu ==
    // compute_budget` post-fix; see `consumed_cu`'s own doc comment for the
    // now-accurate partial-consumption-on-failure semantics.
    const failed = dispatch_error != null;
    const logs = try g_log_lines.toOwnedSlice(alloc);

    return RunResult{
        .return_code = return_code,
        .consumed_cu = consumed_cu,
        .cu_is_full_budget = failed,
        .dispatch_error = dispatch_error,
        .sbpf_version = sbpf_version,
        .mutations = muts,
        .logs = logs,
        .return_data = return_data,
        .alloc = alloc,
    };
}

fn dispatchBpf(
    alloc: std.mem.Allocator,
    program_cache: *V2ProgramCache,
    program_id: *const [32]u8,
    opts: RunOptions,
    sysvars: *const SysvarCache,
    consumed_out: *u64,
    sbpf_version_out: *[]const u8,
    return_code_out: *u64,
    return_data_out: *[]u8,
) RunError![]AccountMutation {
    consumed_out.* = 0;
    return_code_out.* = 0;
    return_data_out.* = &.{};
    const elf_bytes = opts.elf_bytes;
    const ix_data = opts.ix_data;
    const snapshots = opts.accounts;
    const compute_budget = opts.compute_budget;
    const current_slot = opts.slot;

    // Feature-activation posture. Default (opts.feature_set = .{}) is the M1
    // pre-activation snapshot: every gate false, so behavior/CU are unchanged.
    const fs = opts.feature_set;
    const vasa_active = fs.vasa;
    const direct_mapping_active = fs.direct_mapping;
    const direct_account_pointers_active = fs.direct_account_pointers;

    // ── 1. Resolve + cache the executable (upgrade path unused; slot=0) ──────
    var executable_ptr: *Executable = undefined;
    if (program_cache.getFresh(program_id.*, 0)) |entry| {
        executable_ptr = entry.executable;
    } else {
        if (elf_bytes.len < 16) return error.ProgramNotLoadable;
        const cache_alloc = program_cache.allocator;
        const exe_heap = cache_alloc.create(Executable) catch return error.OutOfMemory;
        exe_heap.* = Executable.load(cache_alloc, elf_bytes, elf.Config.DEFAULT) catch {
            cache_alloc.destroy(exe_heap);
            return error.LoadFailed;
        };
        verifier.verify(
            exe_heap.textBytes(),
            exe_heap.version(),
            verifier.VerifyConfig.DEFAULT,
            &exe_heap.function_registry,
        ) catch {
            exe_heap.deinit();
            cache_alloc.destroy(exe_heap);
            return error.VerifyFailed;
        };
        program_cache.put(program_id.*, exe_heap, current_slot, 0) catch {
            exe_heap.deinit();
            cache_alloc.destroy(exe_heap);
            return error.OutOfMemory;
        };
        executable_ptr = exe_heap;
    }
    sbpf_version_out.* = @tagName(executable_ptr.version());

    // ── 2. Build TxCtx + serialize the M5 input region ──────────────────────
    var owned = try TxCtxOwned.init(alloc, snapshots);
    defer owned.deinit();

    const inputs = alloc.alloc(serialize.AccountInput, snapshots.len) catch return error.OutOfMemory;
    defer alloc.free(inputs);
    for (owned.tx.accounts[0..snapshots.len], 0..) |a, i| inputs[i] = accountViewToAccountInput(a);

    const serialized = serialize.serializeParametersAligned(
        alloc,
        program_id.*,
        ix_data,
        inputs,
        .{
            .virtual_address_space_adjustments = vasa_active,
            .account_data_direct_mapping = direct_mapping_active,
            .direct_account_pointers = direct_account_pointers_active,
        },
    ) catch return error.SerializeFailed;
    defer alloc.free(serialized.bytes);
    defer alloc.free(serialized.account_layouts);
    defer if (serialized.input_regions.len > 0) alloc.free(serialized.input_regions);
    defer if (serialized.acc_region_metas.len > 0) alloc.free(serialized.acc_region_metas);

    // ── 3. Build the 5-region memory map ────────────────────────────────────
    const STACK_FRAME_SIZE: u64 = 4096;
    const SCRATCH_STACK_BYTES: usize = 4096 * 64;
    const stack_buf = alloc.alloc(u8, SCRATCH_STACK_BYTES) catch return error.OutOfMemory;
    defer alloc.free(stack_buf);
    @memset(stack_buf, 0);
    const heap_buf = alloc.alloc(u8, @intCast(opts.heap_region_bytes)) catch return error.OutOfMemory;
    defer alloc.free(heap_buf);
    @memset(heap_buf, 0);

    const v = executable_ptr.version();
    const stack_region = if (v == .v0)
        memory.Region.initGapped(memory.MM_STACK_START, stack_buf, STACK_FRAME_SIZE)
    else
        memory.Region.fromSlice(memory.MM_STACK_START, stack_buf);

    const empty_region: []const u8 = &.{};
    const regions = if (v == .v3) [_]memory.Region{
        memory.Region.fromConst(executable_ptr.rodataVaddr(), executable_ptr.rodata()),
        memory.Region.fromConst(executable_ptr.programRegionVaddr(), empty_region),
        stack_region,
        memory.Region.fromSlice(memory.MM_HEAP_START, heap_buf),
        memory.Region.fromSlice(memory.MM_INPUT_START, serialized.bytes),
    } else [_]memory.Region{
        memory.Region.fromConst(0, executable_ptr.textBytes()),
        memory.Region.fromConst(executable_ptr.rodataVaddr(), executable_ptr.rodata()),
        stack_region,
        memory.Region.fromSlice(memory.MM_HEAP_START, heap_buf),
        memory.Region.fromSlice(memory.MM_INPUT_START, serialized.bytes),
    };

    var mm = memory.AlignedMemoryMap.initWithConfig(alloc, regions[0..], .{
        .direct_mapping = direct_mapping_active,
        .virtual_address_space_adjustments = vasa_active,
    }) catch return error.MapInitFailed;
    defer mm.deinit();

    // ── 4. Build the M6 syscall registry ────────────────────────────────────
    // `fs` (opts.feature_set, already in scope from line ~484) threaded in —
    // conformance grind FIX 1 (2026-07-18): registration must see the real
    // per-run FeatureSet, not an always-empty placeholder (see
    // SyscallRegistry.init's doc comment).
    var registry = syscalls.SyscallRegistry.init(alloc, executable_ptr.version(), fs) catch
        return error.RegistryInitFailed;
    defer registry.deinit();

    // ── 5. Build the M8 InvokeContext ───────────────────────────────────────
    var ctx = InvokeContext.init(alloc, &owned.tx, sysvars, compute_budget);
    defer ctx.deinit();
    ctx.mm = @ptrCast(&mm);
    ctx.cpi_syscalls = @ptrCast(&registry);
    // SIMD feature gates from opts.feature_set (default = M1 pre-activation).
    ctx.syscall_param_addr_restrict_active = fs.syscall_param_addr_restrict;
    ctx.vasa_active = fs.vasa;
    ctx.direct_mapping_active = fs.direct_mapping;
    ctx.sha512_syscall_active = fs.sha512_syscall;
    ctx.alt_bn128_little_endian_active = fs.alt_bn128_little_endian;
    ctx.alt_bn128_g2_active = fs.alt_bn128_g2;
    ctx.poseidon_enforce_padding_active = fs.poseidon_enforce_padding;
    ctx.enable_bls12_381_syscall = fs.enable_bls12_381_syscall;
    ctx.stake_bpf_active = fs.stake_bpf;
    ctx.alt_bpf_active = fs.alt_bpf;
    ctx.max_stack_depth = if (fs.raise_cpi_nesting_limit_to_8)
        invoke_ctx.MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268
    else
        invoke_ctx.MAX_INSTRUCTION_STACK_DEPTH;
    ctx.direct_account_pointers_active = fs.direct_account_pointers;
    ctx.heap_size = opts.requested_heap_bytes;
    {
        const resolver = program_cache.asResolver();
        ctx.cpi_resolver_ctx = resolver.ctx;
        ctx.cpi_resolver_resolve = @ptrCast(resolver.vtable.resolve);
    }
    // (M2) Thread the caller-supplied native-program resolver (or the default
    // no-native-programs resolver) so cpi.zig routes native CPIs through it.
    {
        const nr = opts.native_resolver orelse native_resolver.defaultResolver();
        ctx.native_resolver_ctx = nr.ctx;
        ctx.native_resolver_vtable = @ptrCast(nr.vtable);
    }

    const account_indices = alloc.alloc(u16, snapshots.len) catch return error.OutOfMemory;
    defer alloc.free(account_indices);
    for (account_indices, 0..) |*aidx, i| aidx.* = @intCast(i);

    var program_idx: u16 = 0;
    for (owned.tx.accounts, 0..) |a, i| {
        if (std.mem.eql(u8, &a.pubkey, program_id)) {
            program_idx = @intCast(i);
            break;
        }
    }

    ctx.push(program_idx, account_indices) catch return error.PushFailed;
    defer ctx.pop();

    ctx.chargeHeapCost() catch {
        // consumeCompute() already zeroed ctx's compute_remaining on this
        // overdraw (invoke_ctx.zig:490-496), so this naturally reports the
        // full budget here — genuine exhaustion, not a hardcoded fallback.
        consumed_out.* = compute_budget -| ctx.computeRemaining();
        return error.RunFailed;
    };

    // ── 6. Build + run the Vm ────────────────────────────────────────────────
    const vm_cfg: interpreter.Config = .{ .require_verified = true };
    var vm = interpreter.Vm.init(
        alloc,
        executable_ptr,
        &mm,
        registry.asTrait(),
        @ptrCast(&ctx),
        vm_cfg,
        compute_budget,
    ) catch return error.VmInitFailed;
    defer vm.deinit();

    vm.reg[1] = memory.MM_INPUT_START;
    vm.reg[2] = @intCast(serialized.instruction_data_offset);

    // CU-on-failure accounting (conformance M2 finding #2 fix, 2026-07-16):
    // fold the VM's still-due instruction count into the shared meter and
    // report whatever's ACTUALLY left, on every failure path below, using
    // the exact same settle sequence the success path already performs
    // (`ctx.consumeCompute(vm.due_insn_count)` then
    // `compute_budget -| ctx.computeRemaining()`). Real Agave only burns the
    // full budget for genuine CU exhaustion; every other InstructionError
    // (memory fault, unsupported instruction, an explicit program abort, a
    // CPI privilege violation, a non-zero-r0 revert, ...) interrupts the
    // instruction mid-flight and charges only what was consumed up to that
    // point. This needs no special-casing for real exhaustion: when
    // `vm.due_insn_count` overdraws the meter, `consumeCompute` zeroes
    // `compute_remaining` itself (invoke_ctx.zig:490-496), so the settle
    // still yields the full budget in that case.
    const r0_value = vm.run() catch {
        ctx.consumeCompute(vm.due_insn_count) catch {};
        consumed_out.* = compute_budget -| ctx.computeRemaining();
        return error.RunFailed;
    };
    if (r0_value != 0) {
        // Program-level revert (non-zero r0); tx dies here, matching the
        // validator's `v2DispatchBpfProgramMetered`. The exact r0 is
        // surfaced through `return_code` so an embedder can read the
        // program's return code even on a revert. Same settle-then-report CU
        // logic as the `vm.run()` failure branch above -- exact partial
        // consumption, not a blanket full-budget charge.
        return_code_out.* = r0_value;
        ctx.consumeCompute(vm.due_insn_count) catch {};
        consumed_out.* = compute_budget -| ctx.computeRemaining();
        return error.RunFailed;
    }

    // CU settle (success): fold residual VM insns into the meter, report exact.
    ctx.consumeCompute(vm.due_insn_count) catch {};
    consumed_out.* = compute_budget -| ctx.computeRemaining();

    // Copy out any `sol_set_return_data` payload (owned.tx.return_data is
    // torn down by `owned.deinit()` on function exit, so this must happen
    // before that defer runs). Only reachable on a clean run (r0==0); a
    // failed/reverted run reports no return data, matching `mutations` above.
    if (owned.tx.return_data.data.items.len > 0) {
        return_data_out.* = alloc.dupe(u8, owned.tx.return_data.data.items) catch return error.OutOfMemory;
    }

    // ── 7. Deserialize post-state → mutations ────────────────────────────────
    const outputs = alloc.alloc(serialize.AccountOutput, snapshots.len) catch return error.OutOfMemory;
    defer alloc.free(outputs);
    @memset(outputs, .{ .lamports = 0, .owner = .{0} ** 32, .data_len = 0, .data = &[_]u8{} });

    serialize.deserializeReturn(serialized.bytes, outputs, serialized.account_layouts, direct_mapping_active) catch
        return error.DeserializeFailed;

    var list = std.ArrayListUnmanaged(AccountMutation){};
    errdefer {
        for (list.items) |*m| alloc.free(m.data);
        list.deinit(alloc);
    }

    for (snapshots, 0..) |s, i| {
        if (!s.is_writable) continue;
        if (serialized.account_layouts[i].is_duplicate) continue;
        const out = outputs[i];
        const canon = &owned.tx.accounts[i];
        // Non-DM (M1): lamports/owner from the region; data from the canonical
        // slot (direct writes land there). Pick whichever differs from pre-state.
        const post_lamports: u64 = if (out.lamports != s.lamports) out.lamports else canon.lamports;
        const post_owner: [32]u8 = if (!std.mem.eql(u8, &out.owner, &s.owner)) out.owner else canon.owner;
        // OOB-crash fix (conformance M2 finding, 98 fixtures, 2026-07-16):
        // under direct_mapping (SIMD-0460 MODE 3), `deserializeReturn` always
        // returns an empty placeholder `out.data` (serialize.zig:764-789 —
        // the real payload was written straight into `canon.data` via the
        // mapped region, never round-tripped through the shared buffer) while
        // `out.data_len` still holds the account's real, non-zero length read
        // from the buffer's length prefix. Slicing `out.data[0..out.data_len]`
        // in that combination panics (`out.data.len == 0 < out.data_len`).
        // Mirror the same direct_mapping gate cpi.zig's own writeback already
        // uses (cpi.zig:1908-1928, "Replacing a.data with out.data here would
        // CORRUPT the canonical post-state with zeros"): under DM, `canon`
        // already holds the correct post-state, so never consult `out.data`.
        const post_data: []const u8 = if (direct_mapping_active)
            canon.data
        else if (out.data_len != s.data.len or
            (out.data_len > 0 and !std.mem.eql(u8, out.data[0..out.data_len], s.data)))
            out.data[0..out.data_len]
        else
            canon.data;

        const lamports_changed = post_lamports != s.lamports;
        const owner_changed = !std.mem.eql(u8, &post_owner, &s.owner);
        const data_changed = post_data.len != s.data.len or
            (post_data.len > 0 and !std.mem.eql(u8, post_data, s.data));
        if (!(lamports_changed or owner_changed or data_changed)) continue;

        const data_out = alloc.alloc(u8, post_data.len) catch return error.OutOfMemory;
        if (post_data.len > 0) @memcpy(data_out, post_data);
        list.append(alloc, .{
            .pubkey = s.pubkey,
            .new_lamports = post_lamports,
            .owner = post_owner,
            .data = data_out,
            .new_owner = if (owner_changed) post_owner else null,
        }) catch return error.OutOfMemory;
    }

    return list.toOwnedSlice(alloc) catch error.OutOfMemory;
}

/// Whether the log-capture sink hit OOM during the last run (test aid).
pub fn lastRunLogOom() bool {
    return g_log_oom;
}
