# Changelog

All notable changes to `zbpf` are recorded here. `zbpf` is a standalone,
cluster-exact sBPF virtual machine extracted from the Vexor validator's
`vex_bpf2` module; its compute-unit accounting is the audited product of the
Agave-4.2 CU-parity work carried by that validator (pinned reference:
`anza-xyz/agave @ 4.2.0-beta.0`). Each release records that provenance
explicitly.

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
