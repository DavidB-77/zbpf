//! zbpf — a standalone, byte/CU-exact sBPF virtual machine for Zig.
//!
//! zbpf loads, verifies, and executes Solana sBPF (`.so`) programs entirely in
//! Zig, with no dependency on a validator, Bank, AccountsDb, or consensus
//! machinery — value in, value out. It is extracted from the live Vexor
//! validator's production VM (byte/CU parity audited against Agave 4.2.0-beta.0)
//! and re-homed as a redistributable, embedder-facing package.
//!
//! Public API (M1):
//!   • `zbpf.Session` / `zbpf.run` — load → verify → run one instruction,
//!     reporting r0, program logs, consumed CU, and per-account mutations.
//!   • `zbpf.AccountSnapshot` / `zbpf.AccountMutation` — the value types.
//!   • `zbpf.NativeProgramResolver` — pluggable CPI-into-native-program hook
//!     (default: no native programs).
//!
//! The lower-level VM modules (ELF loader, verifier, interpreter, serializer,
//! memory map, syscall registry, CPI, invoke context, sysvar cache) are exposed
//! under `zbpf.vm` for advanced embedders (fuzzers, conformance harnesses).
//!
//! Tests: each vendored module carries its own KAT suite loaded by dedicated
//! build steps (see `build.zig`). Do NOT add a blanket `test {}` block here.

const session = @import("session.zig");

// ── High-level API ───────────────────────────────────────────────────────────
pub const Session = session.Session;
pub const run = session.run;
pub const RunOptions = session.RunOptions;
pub const RunResult = session.RunResult;
pub const RunError = session.RunError;
pub const AccountSnapshot = session.AccountSnapshot;
pub const AccountMutation = session.AccountMutation;
pub const FeatureSet = session.FeatureSet;
pub const DEFAULT_COMPUTE_BUDGET = session.DEFAULT_COMPUTE_BUDGET;
pub const MIN_HEAP_FRAME_BYTES = session.MIN_HEAP_FRAME_BYTES;
pub const MAX_HEAP_FRAME_BYTES = session.MAX_HEAP_FRAME_BYTES;

// ── Pluggable native-program resolver (CPI) ──────────────────────────────────
const native_resolver = @import("vm/native_resolver.zig");
pub const NativeProgramResolver = native_resolver.NativeProgramResolver;
pub const defaultResolver = native_resolver.defaultResolver;
pub const ResolverError = native_resolver.ResolverError;

// ── The real native-program bridge (M3) ──────────────────────────────────────
// `builtinsResolver()` wraps Vexor's vendored `builtins/` layer behind the
// resolver interface. Pass it to `RunOptions.native_resolver` to give CPIs into
// System / Vote / Stake / Config / ComputeBudget / AddressLookupTable /
// ZkElGamalProof / FeatureGate their real implementations. The no-native
// `defaultResolver()` above stays the null-default (fuzzer / non-Solana posture).
const builtins_resolver = @import("vm/builtins_resolver.zig");
pub const builtinsResolver = builtins_resolver.builtinsResolver;
pub const builtinsSelfTest = builtins_resolver.selfTest;

// M2 (vexor-conformance) addition: named-error native-builtin dispatch, for
// embedders that need the specific `builtins.BuiltinError` variant name
// rather than the coarse `ResolverError` the CPI-facing vtable exposes. See
// `builtins_resolver.zig`'s doc comment for the full rationale.
pub const dispatchBuiltinNamed = builtins_resolver.dispatchBuiltinNamed;
pub const NamedDispatchResult = builtins_resolver.NamedDispatchResult;

// ── Lower-level VM surface (advanced embedders) ──────────────────────────────
pub const vm = struct {
    pub const elf = @import("vm/elf.zig");
    pub const memory = @import("vm/memory.zig");
    pub const verifier = @import("vm/verifier.zig");
    pub const interpreter = @import("vm/interpreter.zig");
    pub const serialize = @import("vm/serialize.zig");
    pub const invoke_ctx = @import("vm/invoke_ctx.zig");
    pub const sysvar_cache = @import("vm/sysvar_cache.zig");
    pub const syscalls = @import("vm/syscalls.zig");
    pub const cpi = @import("vm/cpi.zig");
    pub const v2_program_cache = @import("vm/v2_program_cache.zig");
    pub const dispatch_mode = @import("vm/dispatch_mode.zig");
    pub const trace = @import("vm/trace.zig");
    pub const precompiles = @import("vm/precompiles.zig");
};

pub const Executable = vm.elf.Executable;
pub const SysvarCache = vm.sysvar_cache.SysvarCache;
pub const V2ProgramCache = vm.v2_program_cache.V2ProgramCache;

// M2.3 (vexor-conformance) addition: Ed25519/secp256k1/secp256r1 precompile
// verification, calling Vexor's real `vex_crypto` verify functions (via the
// already-wired `zolcrypt` re-exports in `src/crypto/compat.zig` -- see
// `vm/precompiles.zig`'s module doc for the byte-identity confirmation
// against the live validator's `vex_crypto` tree). Top-level convenience
// re-export, matching the `dispatchBuiltinNamed`/`builtinsResolver` pattern
// above.
pub const isPrecompileProgram = vm.precompiles.isPrecompile;
pub const verifyPrecompile = vm.precompiles.verify;
