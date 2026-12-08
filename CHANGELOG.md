# Changelog

All notable changes to `zbpf` are recorded here. `zbpf` is a standalone,
cluster-exact sBPF virtual machine extracted from the Vexor validator's
`vex_bpf2` module; its compute-unit accounting is the audited product of the
Agave-4.2 CU-parity work carried by that validator (pinned reference:
`anza-xyz/agave @ 4.2.0-beta.0`). Each release records that provenance
explicitly.

## Unreleased

### Fixed

- **Edwards25519 point decoding now matches Agave.** The curve25519 syscalls
  (`sol_curve_validate_point`, `sol_curve_group_op`,
  `sol_curve_multiscalar_mul`), the program-derived-address on-curve checks in
  `syscalls.zig` and `cpi.zig`, and the zk-SDK multiscalar path decode every
  compressed Edwards point with `src/crypto/edwards_decode.zig`, a
  statement-level port of curve25519-dalek 4.1.3 `CompressedEdwardsY::decompress`.
  It accepts what Agave accepts: a y that is not canonical, and x = 0 with the
  sign bit set; it adds no small-order or identity check. The standard library
  decoder is no longer used for Edwards points because its accept set changes
  between Zig releases (0.17 rejects x = 0 with the sign bit set). Ristretto
  decoding is unchanged. Two new test steps, `test-edwards-decode` and
  `test-curve25519`, run vectors printed by the real Agave crates.
- **NOTICE** now declares the dalek port and carries the full
  curve25519-dalek 4.1.3 BSD-3-Clause license text.
- The ed25519 precompile still runs through the `zolcrypt` dependency; it
  picks up the same decoder when the dependency pin moves to a `zolcrypt`
  release that carries it.

## [0.4.1] — SlotHistory/stake-warmup decode fix, CPI account-cap correction, epoch-stake hook scaffold, public zolcrypt dependency

**Headline:** three targeted ports from the Vexor validator, plus a build fix.
`decodeSlotHistory` now reads the real on-chain SlotHistory layout instead of
a stale one that rejected every genuine account. The CPI account-cap constant
was off by one against Agave. `sol_get_epoch_stake` gained the hook structure
a future embedder can wire to a real stake source. `zolcrypt` now resolves
from the public repository instead of a local path, which unblocks CI.

### Fixed

- **SlotHistory decode (`a0304c1`).** `decodeSlotHistory` used a stale layout
  (2048 bitvec blocks, no bincode Option tag) that rejected every real
  on-chain SlotHistory account; the real layout is 16384 blocks plus an
  Option tag, 131,097 bytes total. The failure was silently swallowed,
  leaving StakeHistory callers with an empty view whenever a real account was
  fed through. `sysvar_cache.zig` now decodes the full layout (Option tag,
  16384 blocks, `num_bits`, `next_slot`, exact-size check); `SlotHistory.bits`
  is renamed to `.blocks` (a zero-copy sub-slice) with word-wise
  `block()`/`blockCount()` readers, since offset 9 is not `u64`-aligned and
  the previous `@ptrCast(@alignCast)` view was misaligned undefined behavior.
  Paired in the same commit: `builtins/stake_program.zig`'s warmup arm
  changes `@intFromFloat` to `@max(1, lossyCast)`, a saturating conversion in
  place of unchecked illegal behavior on an out-of-range `f64` in
  ReleaseFast. That line was only safe by accident, because the decode
  always failed before reaching it; the decode fix arms it for the first
  time. Ported from `vexor-next` `b9c68f4`.
- **CPI account-count cap, 256 to 255 (`f3f4087`, F623).** Agave's
  `transaction-context` defines `MAX_ACCOUNTS_PER_INSTRUCTION = 255` (one
  index is reserved as `NON_DUP_MARKER`), distinct from
  `MAX_ACCOUNTS_PER_TRANSACTION = 256`. `zbpf` had copied the transaction-wide
  value onto the instruction-wide constant. Added a comptime assert tying the
  constant to `serialize.zig`'s `NON_DUP_MARKER`, mirroring Agave's own
  `static_assertions::const_assert_eq!`. Ported from `vexor-next` `c8b3b40`.

### Added

- **`sol_get_epoch_stake` hook structure (`38c0f9c`, SIMD-0133, F763).** Both
  `solGetEpochStake` branches previously hardcoded a `0` return. This adds the
  same opaque `(ctx, fn)` hook pair the validator uses on `InvokeContext`: a
  lazy, cached `epoch_total_stake_fn` for the addr-zero total-stake query, and
  an `epoch_vote_stake_fn` for the per-vote-account query, matching Agave's
  `Bank::get_current_epoch_total_stake` / `get_current_epoch_vote_accounts`.
  `zbpf` has no `bank`/`AccountsDb`/epoch-stakes source of its own (it is a
  standalone BPF VM, not a full validator), so this ports the *structure*
  only. Until a caller wires the four new `InvokeContext` fields to a real
  stake source, both branches still return `0`, byte-identical to the
  pre-change stub. This is documented and unwired, not implemented: an
  embedder gets a `0` result unless they supply their own stake source.
  Ported from `vexor-next` `1631baa`.

### Changed

- **`zolcrypt` dependency now public (`9bf5ba3`).** `build.zig.zon` resolves
  `zolcrypt` from `https://github.com/DavidB-77/zolcrypt` instead of the
  local relative path (`../zolcrypt`), resolving the CI failure recorded as a
  Known Issue in 0.4.0.

### Test counts

- Current: **1065/1065 tests across 31 build steps, 15 test targets**
  (verified directly against this release).

## [0.4.0] — Syscall-vs-interpreter memory-semantics fix, conformance grind, zksdk nativization, BLS12-381

**Headline:** two Agave-source-verified fixes to the per-account input-region
model close a syscall-vs-interpreter memory-growth gap the conformance
harness's boundary-fuzz cases depend on. Alongside that, this release rolls
up the conformance-grind work since M3: native-program coverage (Vote
program V3/V4 + legacy codec + administrative instructions, System-program
nonce instructions, precompile wiring), a real BLS12-381 syscall
implementation, and replacing the package's own vendored zk-ElGamal proof
layer with the native, non-Sig-derived rewrite.

### Fixed

- **Syscall-vs-interpreter OOB growth split.** The VM's memory map funneled
  both the interpreter's scalar loads/stores (which Agave grows lazily) and
  syscalls' pointer/slice translation (which Agave does NOT grow) through
  the same growth-permissive path. A syscall writing past an account's live
  data length — even within its reserved slack — could wrongly grow the
  region and succeed where Agave hard-rejects. Syscalls' translation now
  goes through a dedicated non-growing map path; the interpreter's scalar
  path and CPI's account-writeback path (which legitimately relies on
  growth) are unchanged.
- **Ownership-gated writability.** A per-account data region's writability
  was computed from the instruction-level writable flag alone. Agave's
  equivalent check also requires the account to be owned by the currently
  executing program — a writable-but-not-owned account's data is not
  writable. Fixed to match.
- Both fixes are source-verified against Agave and scoped to a specific
  conformance fixture that exercises exactly this gap (an in-bounds write
  to an unowned writable account, expecting a rejection). The interpreter
  and CPI account-writeback paths are unaffected.

### Added

- **BLS12-381 syscall**: replaced the earlier signature-matching stub with
  a real `blst`-backed implementation, KAT-verified against the official
  reference vectors plus in-repo regression tests. The `blst` vendored
  source now carries its own LICENSE file.
- **Vote program**: V3/V4 vote-account codec, the legacy V1_14_11 codec,
  eight administrative instruction variants, and a realloc-before-write fix
  in the state-storage path.
- **System program**: `Advance`/`Withdraw`/`InitializeNonceAccount`, plus
  check-order and error-mapping fixes across the `WithSeed` family and
  `Assign`/`AssignWithSeed` to match Agave's exact mutation order.
- **Precompiles**: Ed25519/secp256k1/secp256r1 signature verification wired
  to the same implementations the validator uses.
- **Sysvar cache**: per-sysvar populate/decode failures are now isolated
  from each other, plus a fix to `EpochSchedule`'s warmup byte position.

### Changed

- **zksdk purge-to-native.** The package's own vendored copy of the
  zk-ElGamal proof subsystem — 12 files plus the range-proof table, all of
  verbatim Sig-derived lineage — was replaced with the native, from-scratch
  Zig rewrite already proven at 3,124/3,124 vectors elsewhere in the
  ecosystem. This was the last verbatim-Sig proof code in the package; the
  public API is unchanged. NOTICE and README were corrected to describe
  `zksdk/` as a native re-implementation rather than "vendored," and to
  state plainly that the BLS12-381 implementation underneath is real (only
  its feature gate defaults off).
- Docs reconciliation: removed a documented `-Dzk_elgamal` build flag that
  build.zig does not actually define, dropped an orphaned dead-code file,
  removed internal milestone codes/dates from the README, and refreshed
  stale test-count claims throughout README/TESTING.md.
- CI: fixed the Zig 0.15.2 install step (the previous download URL 404'd);
  now installed via the `mlugg/setup-zig` action.

### Known Issues

- CI is currently failing on `master`. `build.zig.zon` declares its
  `zolcrypt` dependency as a local relative path (`../zolcrypt`), which
  does not resolve in the CI checkout environment. This is a pending
  operator decision, not addressed in this release.

### Test counts

- Current: **988/988 tests across 15 targets** (verified directly against
  this release).

## [M3] — Real builtins bridge, independent cross-run parity, anti-drift CI

**Headline:** M2 shipped the `NativeProgramResolver` *interface* and proved the
CPI seam with a mock. M3 ships Vexor's real `builtins/` layer behind that
interface and adds the independent cross-run parity harness M2 deferred.

### Added

- **Real native-program bridge.** Vexor's `builtins/` layer (System, Vote,
  Stake, Config, ComputeBudget, AddressLookupTable, ZkElGamalProof, and the
  FeatureGate handler) is vendored under `src/vm/builtins/` and wrapped as a
  concrete `NativeProgramResolver` by the new package-owned
  `src/vm/builtins_resolver.zig`. Exposed at the package root as
  `zbpf.builtinsResolver()`. A CPI into a real Solana native program now
  dispatches to the real handler instead of a mock.
  - Provenance: byte-for-byte copy of `vex_bpf2/builtins/` and `vex_bpf2/zksdk/`
    at the extraction point; the vendored layer's own ~232 inline KATs are run
    under `test-builtins-bridge` against zbpf's core, proving the extraction is
    behaviourally faithful, not merely compiling.
- **`zbpf.builtinsSelfTest()`** — re-exported builtins self-test (all eight
  native programs internally consistent, CU table cross-checked).
- **Independent cross-run parity harness** (`test-builtins-parity`). Feeds
  multi-account snapshots through the engine and diffs the FULL post-state —
  every touched account's lamports/owner/data bytes — plus exact consumed CU,
  against a frozen in-tree-engine reference column (byte-copy construction; see
  the harness header for the provenance and why a live in-tree re-run stays
  gated). Covers `counter_zig` (multi-account read/write), `arith_zig`, and
  `compute_loop_zig`.
- **Builtins-bridge gate** (`test-builtins-bridge`). Exercises System (Transfer
  moves lamports 100/0 → 70/30) and ComputeBudget (declared 150-CU charge)
  through the real bridge, plus a real ComputeBudget handler reached through the
  full `cpi.zig` `sol_invoke_signed` path (`consumed_cu = 1272`).
- **CI / anti-drift** (`.github/workflows/ci.yml`): `zig build test` on every
  push/PR, plus a scheduled parity run (the drift tripwire for the copy-out
  vendoring model).
- `CHANGELOG.md` (this file).

### Changed

- `ResolverError` widened from `error{UnsupportedProgram}` to
  `error{ UnsupportedProgram, BuiltinExecutionFailed }`. The real bridge logs
  the specific `builtins.BuiltinError` and maps it to `BuiltinExecutionFailed`,
  so `cpi.zig` can tell an unresolvable program id from a genuine builtin
  revert while the vtable stays small. The mock/no-native resolvers are
  unchanged (they still return `UnsupportedProgram`).
- Default-resolver posture is unchanged: a run that supplies no
  `native_resolver` still gets the no-native `defaultResolver()` (the
  fuzzer / non-Solana-embedder posture the README documents). Solana
  native-program semantics are opt-in via `zbpf.builtinsResolver()`.

### Scope splits (deliberate, not gaps)

- **BLS12-381 is OUT of M3** (operator-ratified). A pure-Zig BLS12-381 tower is
  a major standalone crypto initiative queued separately in `zolcrypt`;
  `src/crypto/bls12_381_syscall.zig` remains a clearly-documented gated stub
  (`enable_bls12_381_syscall` defaults `false`; flipping it reaches a clean
  "unsupported" result, never a wrong answer). It does not gate M3.
- **ZkElGamal is shipped, not gated.** The full `zksdk/` proof layer is vendored
  and the ZkElGamalProof builtin is live in the default build (its ~60 range/
  sigma-proof KATs run under `test-builtins-bridge`). A future `-Dzk_elgamal`
  opt-out to trim build size for embedders that never touch confidential
  transfers remains a possible later optimization.

### Test counts

- Before M3: 221/221 across 7 targets.
- After M3: **488/488 across 9 targets** (221 pre-existing intact + 238 in
  `test-builtins-bridge` incl. the vendored builtins/zksdk inline KATs + 29 in
  `test-builtins-parity`).

## [M2] — CPI resolver seam, feature-set surfacing, multi-account CU parity

- Threaded a caller-supplied `NativeProgramResolver` through `InvokeContext`;
  `cpi.zig` routes native-vs-BPF via the vtable, proven with a mock resolver
  driving a real `sol_invoke_signed` CPI.
- Replaced compile-time `SIMD_PORT_FORCE_OFF_*` constants with a runtime
  `FeatureSet` on `RunOptions` (default = pre-activation snapshot).
- Added the multi-account `counter_zig` fixture (byte-exact mutations, stable
  `CU == 153`). 221/221 tests across 7 targets.

## [M1] — Load, verify, run a real `.so` standalone

- Vendored the sBPF VM core (ELF loader, verifier, interpreter, serializer,
  memory map, syscall registry, CPI, invoke context, sysvar cache) from
  `vex_bpf2`; package-owned `Session`/`run` API; `hello_zig.so` KAT
  (`CU == 105`). Depends on exactly one package: `zolcrypt`.
