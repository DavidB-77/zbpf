# Testing zbpf

The canonical entry point is:

```sh
zig build test
```

(core-pinned on a shared box — see [BUILDING.md](BUILDING.md#core-pinning-on-a-shared-box-required)).

It builds and runs **17 test targets**. Most compile a package-owned test
file as a module root; a few (`test-precompiles`, `test-memory`,
`test-syscalls`, `test-vote`, `test-zk-elgamal`, `test-bls`) instead use a
`src/vm/` or `src/crypto/` module directly as the root, pulling in that
module's own inline conformance-grind KATs. Because every target's root
imports (or is) part of the VM's import graph, Zig's test collector also
pulls in the inline `test { … }` blocks carried by the shared VM modules
(`elf.zig`, `verifier.zig`, `trace.zig`, …). So each target's count is *its
own assertions plus whatever shared-module tests its import graph reaches*.

| Target | File | What it gates |
|---|---|---|
| `test-hello` | `src/test_hello_kat.zig` | M1: `hello_zig.so` → `r0=0`, one log, `CU==105`. |
| `test-counter` | `src/test_counter_kat.zig` | M2: `counter_zig.so` two-account read/write, byte-exact mutations, `CU==153`. |
| `test-cpi-resolver` | `src/test_cpi_resolver_kat.zig` | M2: `NativeProgramResolver` seam — mock-dispatched CPI vs default resolver. |
| `test-programs` | `src/test_programs.zig` | Behavioral KATs for the adversarial fixtures (compute scaling, exhaustion, OOB fault, multi-log, non-zero return). |
| `test-cu-regression` | `src/test_cu_regression.zig` | The exact-CU snapshot table — one row per fixture/input (drift guard). |
| `test-malformed-elf` | `src/test_malformed_elf.zig` | Corrupted-ELF rejection: every malformed image is rejected cleanly, no host crash. |
| `test-determinism` | `src/test_determinism.zig` | Same inputs → byte-identical result + CU across repeated runs. |
| `test-builtins-bridge` | `src/test_builtins_bridge_kat.zig` | M3: real builtins bridge — ComputeBudget CPI + System Transfer + the builtins/zksdk layer's own inline KATs. |
| `test-builtins-parity` | `src/test_builtins_parity.zig` | M3: cross-run parity — exact CU + byte-for-byte post-state vs the in-tree engine reference. |
| `test-precompiles` | `src/vm/precompiles.zig` | Ed25519/secp256k1/secp256r1 precompile dispatch, against the real `vex_crypto`-identical verify functions. |
| `test-edwards-decode` | `src/crypto/edwards_decode_kat.zig` | Edwards25519 point decoder against vectors printed by the real curve25519-dalek / Agave crates (5,261 decode, 274 precompile). |
| `test-curve25519` | `src/vm/curve25519_kat_test.zig` | `sol_curve_group_op`, `sol_curve_multiscalar_mul` and point validation through the dalek-exact decoder, plus the Agave vectors. |
| `test-memory` | `src/vm/memory.zig` | Gapped `Region.translate` multi-frame-crossing access matches Agave/FD canonical bounds. |
| `test-syscalls` | `src/vm/syscalls.zig` | `sol_try_find_program_address` output-overlap check, `MAX_SEEDS` off-by-one, `sol_log_` UTF-8 validation. |
| `test-vote` | `src/vm/builtins_resolver.zig` | Vote-program `InitializeAccount`/`Withdraw`/`AuthorizeWithSeed` account-count and ordering edge cases. |
| `test-zk-elgamal` | `src/vm/builtins_resolver.zig` (filtered) | `disable_zk_elgamal_proof_program` / `reenable_zk_elgamal_proof_program` feature-gate short-circuit, zero CU, before parsing. |
| `test-bls` | `src/crypto/bls12_381_syscall.zig` | BLS12-381 pairing-map KATs (G2-at-infinity, mixed real/infinity, all-real bilinearity regression). |

As of this writing: **`Build Summary: 37/37 steps succeeded; 1100/1100 tests
passed`** (up from the initial M2 baseline of 85 tests across 3 targets, the
builtins-bridge and conformance-grind phases added the builtins/zksdk bridge,
the parity cross-run, and the per-module precompiles/memory/syscalls/vote/
zk-elgamal/BLS gates on top of the original seven).

Run a single target while iterating, e.g.:

```sh
zig build test-cu-regression
zig build test-malformed-elf
```

---

## The fixtures

The program fixtures under `tests/bpf_fixtures/` are compiled sBPF `.so`
files; their source is in `tests/fixtures_src/` (see
[BUILDING.md](BUILDING.md#2-rebuilding-the-sbpf-test-fixtures)). Behaviors:

| Fixture | Behavior under test |
|---|---|
| `hello_zig.so` | Logs one line, returns 0. Baseline. |
| `counter_zig.so` | Reads + writes two 8-byte accounts (`acct0 += 1`, `acct1 += ix[0]`). |
| `cpi_invoke_zig.so` | One `sol_invoke_signed` CPI into a synthetic native id (mock resolver). |
| `arith_zig.so` | Arithmetic across sBPF opcode classes (ALU64/32, div/mod, bitwise, shifts, byteswap) → writes an exact 64-bit result. |
| `compute_loop_zig.so` | Data-driven loop; iteration count is `ix[0..4]` (u32 LE). CU scales linearly with the count. |
| `cu_exhaust_zig.so` | 100M-iteration loop — trips the compute meter (`OutOfCompute`) under any budget. |
| `oob_zig.so` | Deliberate store ~64 MiB out of bounds → contained `AccessViolation`, not a host segfault. |
| `multi_log_zig.so` | Emits four ordered `sol_log_` lines. |
| `return_nonzero_zig.so` | Returns `r0 = 42` from a clean EXIT → surfaced via `RunResult.return_code`. |

---

## The CU-regression table

`src/test_cu_regression.zig` is the single most valuable guard in the package:
a checked-in table of **{fixture + exact inputs → expected consumed CU}**.
Every row runs a fixture with byte-fixed inputs and asserts `consumed_cu`
equals its anchor exactly. Because zbpf's metered pipeline is byte-identical to
the Vexor validator's `v2DispatchBpfProgramMetered`, any change that shifts a
CU count — a metering fix, an opcode-cost change, a serializer tweak, a fixture
recompile — trips exactly one row, making drift impossible to miss.

### Current anchors

| Program (inputs) | Expected CU | Notes |
|---|---:|---|
| `hello_zig` | 105 | log + return; ignores input. |
| `counter_zig` (`ix=[9]`) | 153 | two accounts read+written. |
| `cpi_invoke_zig` (mock resolver) | 1122 | one CPI. |
| `arith_zig` (seed `u64=5`) | 163 | opcode-class arithmetic. |
| `compute_loop_zig` @ n=100 | 734 | `cu(n) = 34 + 7·n` for n≥1. |
| `compute_loop_zig` @ n=200 | 1434 | +700 (100 iterations × 7). |
| `compute_loop_zig` @ n=300 | 2134 | +700 (exactly linear). |
| `multi_log_zig` | 414 | four `sol_log_` lines. |
| `return_nonzero_zig` | 1 400 000 | `r0=42` revert → full budget. |
| `cu_exhaust_zig` | 1 400 000 | `OutOfCompute` → full budget. |
| `oob_zig` | 1 400 000 | `AccessViolation` → full budget. |

Revert / fault rows report the **full budget** (`DEFAULT_COMPUTE_BUDGET =
1_400_000`) by validator convention: a program that faults (`OutOfCompute`,
`AccessViolation`) or returns non-zero `r0` "dies here" and is charged the whole
budget.

### When a CU row fails — the deliberate-update-vs-regression workflow

A failing row means the CU for that program moved. **Decide which case you are
in before touching the anchor:**

1. **Intended metering change** — you deliberately changed the meter (ported a
   validator CU fix, changed an opcode cost, recompiled a fixture with new
   bytecode). Update the anchor in the *same commit*, with a note in the commit
   message explaining why the number moved. The table's job is to force that
   note to exist.
2. **Regression** — an unrelated change perturbed CU. This is a **bug**. Do
   **NOT** update the anchor to make the test pass; fix the cause. Silently
   re-baselining a regression is the one failure mode this table exists to
   prevent.

> Note on the `compute_loop` shape: `cu(0) = 30` (the loop body is skipped
> entirely), while for `n ≥ 1` the cost is exactly `34 + 7·n`. The n=0 point
> therefore sits *off* the n≥1 line — that is correct branch behavior, not a
> metering bug. The linearity check in `test_programs.zig` uses three
> loop-running points (n=100/200/300) so it is not confused by the n=0 special
> case.

---

## Malformed-ELF coverage

`src/test_malformed_elf.zig` proves the loader rejects corrupted images
**cleanly** — `zbpf.run` returns a normal `RunResult` with `dispatch_error`
set, never a host-process crash, panic, wild read, or wild write. Reaching each
assertion at all is the proof the malformed input did not take down the host.

Corruption classes (each perturbs exactly one field of a copy of
`hello_zig.so`):

| Class | Corruption | Loader verdict |
|---|---|---|
| Truncated below header | first 8 bytes only | rejected before load (`< 16` bytes). |
| Truncated mid-image | first half of the file | clean load reject. |
| Bad identity header | `e_ident.ei_class = 1` (ELFCLASS32) | `WrongClass`. |
| Bad machine | `e_machine = 62` (EM_X86_64) | `WrongMachine`. |
| Bad entrypoint | `e_entry = 0xffff_ffff` (past `.text`) | `EntrypointOutOfBounds`. |
| OOB relocation | first `.rel.dyn` `r_offset = 0xffff_ffff_0000` | `ValueOutOfBounds` — the bounds check in `elf.zig:relocate` fires *before* the write, so there is no wild store. |

A control test also confirms the pristine base image still loads and runs
(`CU==105`), so a corruption test cannot "pass" against an already-broken base.

> **Faithful-to-validator note on magic.** The fixtures are sBPF **v0**, which
> routes to the loader's *lenient* parser (`elf.zig:loadLenient → validate`).
> That path is byte-faithful to Agave's legacy `elf.rs` loader: it validates the
> identity via `ei_class` / `ei_data` / `ei_osabi` plus `e_machine` / `e_type`,
> and does **not** re-check the 4-byte `"\x7fELF"` signature (only the V3+
> *strict* parser does). So the identity-header case corrupts `ei_class` — a
> field the v0 path genuinely rejects — rather than the signature, which it
> deliberately ignores. This asymmetry is a property of the vendored VM, which
> is intentionally left byte-identical to the validator; it is **not** a bug.

---

## Determinism

`src/test_determinism.zig` runs each fixture `REPEATS = 5` times with identical
inputs and asserts a compact fingerprint of the *entire* `RunResult`
(`success`, `return_code`, `consumed_cu`, `cu_is_full_budget`,
`dispatch_error`, every mutation's lamports/owner/data bytes, every log line) is
byte-identical across all runs. This catches hidden nondeterminism —
uninitialized memory, pointer-order dependence, allocator addresses leaking
into observable output. Both the success path and the fault path
(`cu_exhaust_zig`) are covered.

---

## Adding tests

- **New behavioral assertion** → add a `test { … }` block to
  `src/test_programs.zig`.
- **New fixture** → add its exact-CU anchor to `src/test_cu_regression.zig`
  (and the table above / the README table), plus behavior in
  `test_programs.zig`.
- **New top-level test file** → add a row to the `targets` array in
  `build.zig` (name, root path, description). Fixtures do **not** get a
  `build.zig` entry; only test files do.
