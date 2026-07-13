# Building zbpf

This guide covers two distinct build tasks:

1. **Building the `zbpf` library and running its tests** — the normal
   day-to-day loop, driven by the host Zig toolchain.
2. **Rebuilding the sBPF test fixtures** (`tests/bpf_fixtures/*.so`) — only
   needed when you add or change a fixture program, and driven by a *separate*
   `solana-zig` cross-compiler that emits sBPF `.so` files.

---

## 1. Building the library and running tests

### Toolchain

`zbpf` builds with **Zig 0.15.2** (pinned via `minimum_zig_version` in
`build.zig.zon`). On the development box that toolchain is:

```
/home/davidb/zig-0.15.2/zig
```

### Commands

```sh
zig build            # compile the static zbpf library (compile-checks the whole VM graph)
zig build test       # build + run every test target (see TESTING.md)
zig fmt --check .     # formatting gate (must be clean)
```

### Core-pinning on a shared box (REQUIRED here)

This repository shares a machine with a live Solana validator. Every build and
test invocation MUST be core-pinned and de-prioritized so it cannot contend
with the validator, **even when the validator is down** — the pin is a standing
rule, not a load-dependent one:

```sh
nice -n 19 ionice -c3 taskset -c 28-31 /home/davidb/zig-0.15.2/zig build test
```

- `nice -n 19` — lowest CPU priority.
- `ionice -c3` — idle I/O class.
- `taskset -c 28-31` — restrict to cores 28–31 (outside the validator's set).

Run **one build at a time**; do not launch parallel `zig build` invocations.

### Dependencies

The library itself depends on exactly one package, **`zolcrypt`** (pure-Zig
crypto), resolved transitively by the Zig package manager from
`build.zig.zon`. No C libraries, no `blst`, no FFI. See the README's
[`zolcrypt` dependency](README.md#the-zolcrypt-dependency) section.

---

## 2. Rebuilding the sBPF test fixtures

The `.so` programs under `tests/bpf_fixtures/` are compiled sBPF binaries.
Their **source lives under `tests/fixtures_src/<name>/`** — a small,
self-contained Zig package per fixture (`build.zig`, `build.zig.zon`,
`src/main.zig`). You only need this section if you are changing fixture
behavior; the prebuilt `.so` files are checked in, so a plain `zig build test`
never recompiles them.

### The solana-zig 0.16 toolchain

Fixtures are cross-compiled to the sBPF target with the **solana-zig 0.16**
toolchain (a Solana-patched Zig that knows the `sbf-solana-solana` target and
ships the `solana-program-sdk` build helper). On the development box:

```
/home/davidb/zig-solana-sdk-spike/solana-zig/zig
```

and the program SDK it links against:

```
/home/davidb/zig-solana-sdk-spike/solana-program-sdk-zig
```

Each fixture's `build.zig.zon` references that SDK by relative path
(`../../../../zig-solana-sdk-spike/solana-program-sdk-zig`), so the fixture
tree must sit at its committed location relative to the SDK spike checkout for
a rebuild to resolve.

### Rebuilding one fixture

```sh
cd tests/fixtures_src/arith_zig
/home/davidb/zig-solana-sdk-spike/solana-zig/zig build
# → zig-out/lib/arith_zig.so
cp zig-out/lib/arith_zig.so ../../bpf_fixtures/arith_zig.so
```

Substitute the fixture name for `arith_zig` in the three places above. Then run
`zig build test` (host toolchain) to re-assert the CU-regression table — a
fixture rebuild that changes compiled bytecode WILL move that program's CU and
trip its row (this is the intended guard; see
[TESTING.md](TESTING.md#the-cu-regression-table)).

### Adding a NEW fixture

1. Create `tests/fixtures_src/<name>/` with `build.zig`, `build.zig.zon`, and
   `src/main.zig` (copy an existing fixture as a template — they differ only in
   the program name and `src/main.zig` body).
2. Build it with the solana-zig toolchain and copy the `.so` into
   `tests/bpf_fixtures/`.
3. Add its behavioral assertions to `src/test_programs.zig` and its exact-CU
   anchor to the table in `src/test_cu_regression.zig` (and to the README CU
   table). Wire nothing in `build.zig` for a new *fixture* — only new *test
   files* get a target there.

### What is and isn't committed under `tests/fixtures_src/`

Committed (the reproducible source): `build.zig`, `build.zig.zon`,
`src/main.zig`.

Ignored (regenerated on build; see `.gitignore`): `.zig-cache/`, `zig-out/`,
and `zig-pkg/` (the fetched dependency cache).
