//! compat.zig — the `vex_crypto` module surface, backed by the standalone
//! `zolcrypt` package.
//!
//! Provenance: the in-tree Vexor VM's `syscalls.zig` imports a module named
//! `vex_crypto` and reaches into `.bn254`, `.bls12_381_syscall`, and
//! `.secp256k1`. zbpf keeps `syscalls.zig` byte-identical and satisfies that
//! `@import("vex_crypto")` here, re-pointing the crypto to `zolcrypt` (the
//! standalone, pure-Zig crypto package extracted alongside zbpf).
//!
//! `zolcrypt`'s `bn254` and `secp256k1` modules are byte-identical to the
//! in-tree `vex_crypto` originals, so they are re-exported directly. `zolcrypt`
//! does not (yet) ship the BLS12-381 syscall surface, so `bls12_381_syscall`
//! (and its `bls12_381` backend) are vendored locally from `vex_crypto` — both
//! are self-contained (std-only). This is the single crypto delta between the
//! two packages and is tracked as an M2 item (fold BLS12-381 into zolcrypt).
//!
//! Future: swap `.path` dependency for the published `zolcrypt` GitHub package
//! (https://github.com/DavidB-77/zolcrypt).

const zolcrypt = @import("zolcrypt");

pub const bn254 = zolcrypt.bn254;
pub const secp256k1 = zolcrypt.secp256k1;
pub const secp256r1 = zolcrypt.secp256r1;
pub const ed25519 = zolcrypt.ed25519;
pub const ed25519_precompile = zolcrypt.ed25519_precompile;

/// Edwards25519 point decoding with curve25519-dalek (Agave) semantics, a
/// statement-level port kept in this package (see NOTICE). The VM's curve25519
/// syscalls and PDA on-curve checks decode through this, never through
/// `std.crypto.ecc.Edwards25519.fromBytes`.
pub const edwards_decode = @import("edwards_decode.zig");
/// Ground-truth vectors printed by the real dalek / Agave crates; referenced by
/// tests only.
pub const edwards_decode_dalek_vectors = @embedFile("edwards_decode_dalek_vectors.txt");
pub const blake3 = zolcrypt.blake3;
pub const hash_mod = zolcrypt.hash_mod;
pub const lthash_mod = zolcrypt.lthash_mod;

/// Vendored: zolcrypt lacks the BLS12-381 syscall surface. Self-contained
/// (std-only), copied from `src/vex_crypto/bls12_381_syscall.zig`.
pub const bls12_381_syscall = @import("bls12_381_syscall.zig");
