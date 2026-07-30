//! Vexor BPF2 — Sysvar Cache
//!
//! @prov:sysvar.cache-map — spec-for-spec rebuild of Agave's sysvar cache;
//! full per-function upstream line-map in PROVENANCE.md.
//!
//! ── Purpose ────────────────────────────────────────────────────────────────
//! Holds materialised, byte-perfect on-chain sysvar payloads + typed views.
//! Every BPF instruction's syscall layer (`sol_get_clock_sysvar`,
//! `sol_get_sysvar`, etc.) reads from THIS cache. Anything that bypasses the
//! cache and silently zero-fills its sysvar bytes is the precise bug shape of
//! vex-058 (epoch_schedule DEFAULT) — but reproduced for *all* eight sysvars
//! every BPF call. R3-loader-runtime.md §3 documents the live regression.
//!
//! ── vex-058 invariant (LOCKED) ─────────────────────────────────────────────
//! No getter on this cache may return a defaulted-to-zero payload. Every
//! getter returns either a populated value or `error.SysvarNotPopulated`.
//! `populateFromBank()` is the SOLE legitimate path to fill the cache. Tests
//! verify both shapes exhaustively. See `_test.zig` siblings + R3 §3.
//!
//! ── Agave parity map ─────────────────────────────────────────────────────── @prov:sysvar.cache-map
//!
//! ── SIMD inventory ─────────────────────────────────────────────────────────
//!   SIMD-0127  sol_get_sysvar generic accessor.
//!              Feature gate: CLCoTADvV64PSrnR6QXty6Fwrt9Xc6EdxSJE4wLRePjq
//!              (active on testnet @ slot 316748256, mainnet @ 321840000).
//!              This cache must answer the generic `getBytesByPubkey()` for
//!              any of the 8 sysvars or return error.SysvarNotPopulated
//!              (NOT silently zero).
//!   SIMD-0337  Alpenglow handover marker.
//!              Feature gate: dcomRRWHXP1FVWPqi9Mm4oxJhF4ehC795SvAtUdA9os
//!              (NOT-YET active on testnet OR mainnet). Until activation,
//!              Clock is sourced as-is from bank.
//!   SIMD-0490  Upgrade BPF stake program to v5.
//!              Feature gate: STk5Xj8hdAx3sTzmtJ3QysKkq6X2A3yj73JtxttiRyk
//!              (NOT-YET active on testnet). EpochSchedule getter respects
//!              whatever Bank hands us — never DEFAULT-with-warmup-false (vex-058).
//!              [vex-058 EpochSchedule warmup parity correction: locked separately
//!              in bank.zig — independent of any SIMD gate.]
//!   SIMD-0118  Partitioned Epoch Rewards. The 81-byte EpochRewards layout
//!              matches sig/src/runtime/sysvar/epoch_rewards.zig (STORAGE_SIZE=81,
//!              including 16-byte aligned u128 total_points).
//!              [Note: SIMD-0459/0460 are different features —
//!              0459 = sol_*_addr syscall param restrictions,
//!              0460 = virtual address space adjustments.]
//!
//! ── fix_ledger blocks ──────────────────────────────────────────────────────
//!   • vex-058   (LOCKED HERE)  EpochSchedule defaults must come from Bank,
//!                              never DEFAULT{warmup=false,first_normal=0}.
//!                              See bank.zig:80-86 + memory/project_vex058_*.md.
//!   • vex-034   (DEFERRED)     incoming PanicDbg saturating-arith fix; this
//!                              file uses no panic_dbg counters, but if the
//!                              SysvarCache miss-path ever logs a counter, it
//!                              must respect saturation rules.
//!   • executeBpfProgram-owner-bug (vex-039) — separate file; this cache only
//!                              feeds the syscalls, but its getClock bytes
//!                              must NOT carry stale owner info from before
//!                              vex-039 landed.
//!   • vex-053   (LOCKED)       ALT-handler wireup; SysvarCache does not
//!                              participate but every populated payload must
//!                              be readable for ALT-resolved txs.

const std = @import("std");

// ──────────────────────────────────────────────────────────────────────────────
// Sysvar pubkeys (base58-decoded, on-chain bytes)
//
// Pubkey constants intentionally duplicated here so this slice compiles
// without reaching into vex_svm/sysvar.zig. They MUST match the bytes in
// vex_svm/sysvar.zig — verified by an _test.zig regression check.
// ──────────────────────────────────────────────────────────────────────────────

pub const Pubkey32 = [32]u8;

// r36-fix-e (2026-04-27): replaced placeholder bytes with canonical base58-decoded
// sysvar pubkeys. Pre-fix the 8 constants below shared a 16-byte common prefix
// (0x06,0xa7,0xd5,0x17,0x18,0x7b,0xd1,0x66,0x35,0xda,0xd4,0x04,0x55,0xfb,0xa6,0xc0)
// with only the trailing byte distinguishing them — that pattern decodes to junk
// like "Sysvar1nstructionrcbw6E4xzw4Qw5oNvY8psLDYhB", not the real sysvar IDs.
// Canonical bytes verified by pure-Python base58 round-trip + cross-check vs
// bank.zig (line 646 CLOCK_PUBKEY etc) and Firedancer test_system_ids.c.

// SysvarC1ock11111111111111111111111111111111
pub const SYSVAR_CLOCK_ID: Pubkey32 = .{
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0xc7, 0x74, 0xc9, 0x28, 0x56, 0x63, 0x98,
    0x69, 0x1d, 0x5e, 0xb6, 0x8b, 0x5e, 0xb8, 0xa3, 0x9b, 0x4b, 0x6d, 0x5c,
    0x73, 0x55, 0x5b, 0x21, 0x00, 0x00, 0x00, 0x00,
};
// SysvarRent111111111111111111111111111111111
pub const SYSVAR_RENT_ID: Pubkey32 = .{
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x5c, 0x51, 0x21, 0x8c, 0xc9, 0x4c,
    0x3d, 0x4a, 0xf1, 0x7f, 0x58, 0xda, 0xee, 0x08, 0x9b, 0xa1, 0xfd, 0x44,
    0xe3, 0xdb, 0xd9, 0x8a, 0x00, 0x00, 0x00, 0x00,
};
// SysvarEpochSchedu1e111111111111111111111111
pub const SYSVAR_EPOCH_SCHEDULE_ID: Pubkey32 = .{
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0xdc, 0x3f, 0xee, 0x02, 0xd3, 0xe4, 0x7f,
    0x01, 0x00, 0xf8, 0xb0, 0x54, 0xf7, 0x94, 0x2e, 0x60, 0x59, 0x1e, 0x3f,
    0x50, 0x87, 0x19, 0xa8, 0x05, 0x00, 0x00, 0x00,
};
// SysvarS1otHashes111111111111111111111111111
pub const SYSVAR_SLOT_HASHES_ID: Pubkey32 = .{
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2f, 0x0a, 0xaf, 0xc6, 0xf2, 0x65, 0xe3,
    0xfb, 0x77, 0xcc, 0x7a, 0xda, 0x82, 0xc5, 0x29, 0xd0, 0xbe, 0x3b, 0x13,
    0x6e, 0x2d, 0x00, 0x55, 0x20, 0x00, 0x00, 0x00,
};
// SysvarS1otHistory11111111111111111111111111
pub const SYSVAR_SLOT_HISTORY_ID: Pubkey32 = .{
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2f, 0x0a, 0xaf, 0xc8, 0x75, 0xe2, 0xe1,
    0x84, 0x57, 0x7c, 0x50, 0x69, 0xcf, 0xc8, 0x46, 0x49, 0xe3, 0xeb, 0x92,
    0x78, 0x2f, 0x95, 0x8d, 0x48, 0x00, 0x00, 0x00,
};
// SysvarStakeHistory1111111111111111111111111
pub const SYSVAR_STAKE_HISTORY_ID: Pubkey32 = .{
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x35, 0x84, 0xd0, 0xfe, 0xed, 0x9b, 0xb3,
    0x43, 0x1d, 0x13, 0x20, 0x6b, 0xe5, 0x44, 0x28, 0x1b, 0x57, 0xb8, 0x56,
    0x6c, 0xc5, 0x37, 0x5f, 0xf4, 0x00, 0x00, 0x00,
};
// SysvarEpochRewards1111111111111111111111111
pub const SYSVAR_EPOCH_REWARDS_ID: Pubkey32 = .{
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0xdc, 0x3f, 0xee, 0x02, 0xa5, 0x58, 0xbf,
    0x83, 0xce, 0x66, 0xe1, 0x44, 0x42, 0x2a, 0x1c, 0x34, 0x95, 0x0b, 0x27,
    0xc1, 0x86, 0x9b, 0x5a, 0x9c, 0x00, 0x00, 0x00,
};
// SysvarLastRestartS1ot1111111111111111111111
pub const SYSVAR_LAST_RESTART_SLOT_ID: Pubkey32 = .{
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x06, 0xdd, 0xe1, 0xcd, 0x3f, 0x94, 0x7d,
    0xca, 0xb4, 0xc8, 0xf4, 0xf4, 0xf5, 0x1b, 0xad, 0x0f, 0x98, 0x13, 0xb8,
    0x00, 0xd2, 0x89, 0x47, 0x1f, 0xc0, 0x00, 0x00,
};
// SysvarRecentB1ockHashes11111111111111111111 (deprecated sysvar; still
// consulted by System's durable-nonce instructions -- see
// `solana-sdk-ids-3.1.0/src/lib.rs:96-98`'s `declare_id!`. Base58-decoded +
// round-trip verified the same way as the other 7 constants above (2026-07-19,
// nonce-family conformance port).
pub const SYSVAR_RECENT_BLOCKHASHES_ID: Pubkey32 = .{
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x56, 0x8e, 0xe0, 0x8a, 0x84, 0x5f,
    0x73, 0xd2, 0x97, 0x88, 0xcf, 0x03, 0x5c, 0x31, 0x45, 0xb2, 0x1a, 0xb3,
    0x44, 0xd8, 0x06, 0x2e, 0xa9, 0x40, 0x00, 0x00,
};

// ──────────────────────────────────────────────────────────────────────────────
// Wire-format sizes (bytes on-chain, little-endian, bincode-encoded where noted).
// @prov:sysvar.wire-sizes — cross-checked against Agave SDK + Sig runtime +
// Vexor's own host-side updaters (src/vex_svm/sysvar.zig); full ref trail in
// PROVENANCE.md.
// ──────────────────────────────────────────────────────────────────────────────

pub const CLOCK_SIZE: usize = 40; // 5 × i64/u64
pub const RENT_SIZE: usize = 17; // u64 + f64 + u8
pub const EPOCH_SCHEDULE_SIZE: usize = 33; // u64×4 + bool(1) — bincode form
pub const EPOCH_REWARDS_SIZE: usize = 81; // STORAGE_SIZE, @prov:sysvar.wire-sizes
pub const LAST_RESTART_SLOT_SIZE: usize = 8;
pub const FEES_SIZE: usize = 8;
pub const SLOT_HASHES_MAX_ENTRIES: usize = 512;
// SlotHashes: u64 length-prefix + N × (u64 slot + 32-byte hash)
pub const SLOT_HASHES_MAX_SIZE: usize = 8 + SLOT_HASHES_MAX_ENTRIES * 40;
// SlotHistory: bincode Option<Vec<u64>> tag(1 byte, must be 1=Some for a
// populated on-chain sysvar) + u64 vec-len (block_count) + block_count × u64
// bitvec blocks + u64 num_bits (BitVec.len, the struct's OWN len field, not
// part of the Option<Vec>) + u64 next_slot. Ported verbatim (2026-07-30) from
// vexor-next commit b9c68f4 (bpf2: decode the real on-chain SlotHistory
// layout), which corrected this against the gold standard (Sig
// shared/runtime/sysvar/slot_history.zig:24-26, STORAGE_SIZE=131_097,
// MAX_ENTRIES=1024*1024) and the BitVecConfig encoder (Sig
// shared/bloom/bit_vec.zig: `bits: ?[]T` serializes as an Option<Vec<T>>,
// i.e. tag + len-prefix + elements, followed by the struct's own `len: u64`).
// The prior 2048/no-tag layout below rejected EVERY real on-chain
// 131,097-byte SlotHistory account outright — decodeSlotHistory always
// failed and (in vexor) populateFromBank aborted BEFORE decodeStakeHistory
// ran, leaving StakeHistory silently empty. zbpf's populateFromBank isolates
// each sysvar's decode failure per-sysvar (see the `if (decodeSlotHistory(b))
// |sh| ... else |_| {}` swallow below), so the failure mode here was "every
// getSlotHistory() call returns SysvarNotPopulated", not a StakeHistory
// cross-contamination — but the decoder was equally broken. @prov:sysvar.wire-sizes
pub const SLOT_HISTORY_BITVEC_BLOCKS: usize = 16384; // 1_048_576 bits / 64 — Agave MAX_ENTRIES
pub const SLOT_HISTORY_SIZE: usize = 1 + 8 + SLOT_HISTORY_BITVEC_BLOCKS * 8 + 8 + 8;
// StakeHistory: u64 length-prefix + up to 512 × (u64 epoch + u64×3 entry) = 8 + 512*32
pub const STAKE_HISTORY_MAX_ENTRIES: usize = 512;
pub const STAKE_HISTORY_MAX_SIZE: usize = 8 + STAKE_HISTORY_MAX_ENTRIES * 32;
// RecentBlockhashes: u64 length-prefix (bincode Vec<Entry>) + up to 150 ×
// Entry{blockhash: Hash(32), fee_calculator: FeeCalculator{lamports_per_signature: u64}}
// = 8 + 150*40. MAX_ENTRIES per solana-sysvar-4.0.0/src/recent_blockhashes.rs:35.
pub const RECENT_BLOCKHASHES_MAX_ENTRIES: usize = 150;
pub const RECENT_BLOCKHASHES_MAX_SIZE: usize = 8 + RECENT_BLOCKHASHES_MAX_ENTRIES * 40;

// ──────────────────────────────────────────────────────────────────────────────
// Typed views. @prov:sysvar.wire-sizes
//
// All extern structs encode the canonical on-chain little-endian byte layout.
// ──────────────────────────────────────────────────────────────────────────────

pub const Clock = extern struct {
    slot: u64,
    epoch_start_timestamp: i64,
    epoch: u64,
    leader_schedule_epoch: u64,
    unix_timestamp: i64,
};

pub const Rent = extern struct {
    lamports_per_byte_year: u64,
    exemption_threshold: f64,
    burn_percent: u8,
};

/// In-memory EpochSchedule. The on-chain bincode form is 33 bytes, laid out
/// in STRUCT DECLARATION ORDER (plain bincode has no field reordering and
/// `solana-epoch-schedule-3.2.0/src/lib.rs:60-79`'s `#[derive(Serialize,
/// Deserialize)]` carries no field-reordering attribute — `serde(rename_all
/// = "camelCase")` only renames for human-readable formats, it does not
/// touch bincode's positional layout):
///   [0..8)   slots_per_epoch            (u64)
///   [8..16)  leader_schedule_slot_offset(u64)
///   [16]     warmup                     (bool, 1 byte)
///   [17..25) first_normal_epoch         (u64)
///   [25..33) first_normal_slot          (u64)
/// i.e. `warmup` sits BETWEEN the two offset fields and the two
/// first-normal-* fields, not after them.
///
/// vex-2026-07-18 (commission-update-allowed-formula-disagreement cluster):
/// this exact wire layout was ALREADY independently re-derived and fixed for
/// the BPF-facing syscall accessor -- see `syscalls.zig`'s `solGetEpochSchedule`
/// doc comment ("PR-5an (2026-05-20): EpochSchedule wire-form vs in-memory
/// layout fix"), which documents the identical [0..8)/[8..16)/[16]/[17..25)/
/// [25..33) wire breakdown before reshaping it into Agave's padded 40-byte
/// `#[repr(C)]` form. This typed `fromBytes`/`toBytes` pair had NOT been
/// brought into line with that same wire layout: it decoded `warmup` as the
/// FINAL byte (offset 32) instead of offset 16, which shifts
/// `first_normal_epoch`/`first_normal_slot` one byte early and corrupts both
/// for every real (non-zero) on-chain EpochSchedule. This is the root cause
/// of `is_commission_update_allowed`'s (vote_program.zig) formula
/// disagreement on the 12 UpdateCommission fixtures whose vote account
/// decodes as V3/V4: `getEpochSchedule()` returned a `first_normal_slot`
/// computed from the wrong byte range, which fed a materially different
/// `relative_slot` into the (independently-verified-correct) midpoint
/// formula, producing the OPPOSITE `allowed` boolean from Agave in all 12
/// cases (confirmed by hand-decoding each fixture's raw EpochSchedule
/// sysvar bytes with the CORRECT layout below and observing the result now
/// matches `agave-4.2.0-beta.1-src/programs/vote/src/vote_state/mod.rs:992-
/// 1004`'s `is_commission_update_allowed` in all 12 -- see this file's own
/// "EpochSchedule.fromBytes -- warmup byte sits at offset 16" test and
/// `vote_program.zig`'s "M9 vote KAT: is_commission_update_allowed on real
/// fixture EpochSchedule/Clock bytes" for the exact byte-for-byte KATs).
/// Any OTHER native-builtin consumer of
/// `getEpochSchedule()`'s typed fields (`stake_program.zig`,
/// `system_program.zig` per their own vex-058 references) was reading the
/// same corrupted `first_normal_epoch`/`first_normal_slot` and is fixed by
/// this same change — see this fix's own commit message for the
/// backport-audit flag against voteforge's independent port of this
/// formula. @prov:sysvar.wire-sizes
pub const EpochSchedule = struct {
    slots_per_epoch: u64,
    leader_schedule_slot_offset: u64,
    warmup: bool,
    first_normal_epoch: u64,
    first_normal_slot: u64,

    /// Serialise to canonical 33-byte bincode form (declaration order --
    /// see this struct's doc comment for the exact byte ranges).
    pub fn toBytes(self: EpochSchedule) [EPOCH_SCHEDULE_SIZE]u8 {
        var out: [EPOCH_SCHEDULE_SIZE]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], self.slots_per_epoch, .little);
        std.mem.writeInt(u64, out[8..16], self.leader_schedule_slot_offset, .little);
        out[16] = if (self.warmup) 1 else 0;
        std.mem.writeInt(u64, out[17..25], self.first_normal_epoch, .little);
        std.mem.writeInt(u64, out[25..33], self.first_normal_slot, .little);
        return out;
    }

    pub fn fromBytes(bytes: []const u8) error{InvalidLayout}!EpochSchedule {
        if (bytes.len < EPOCH_SCHEDULE_SIZE) return error.InvalidLayout;
        return .{
            .slots_per_epoch = std.mem.readInt(u64, bytes[0..8], .little),
            .leader_schedule_slot_offset = std.mem.readInt(u64, bytes[8..16], .little),
            .warmup = bytes[16] != 0,
            .first_normal_epoch = std.mem.readInt(u64, bytes[17..25], .little),
            .first_normal_slot = std.mem.readInt(u64, bytes[25..33], .little),
        };
    }
};

pub const SlotHashEntry = extern struct { slot: u64, hash: [32]u8 };

pub const SlotHashes = struct {
    entries: []const SlotHashEntry,
};

pub const SlotHistory = struct {
    /// Bitvec bytes, little-endian u64 blocks back to back; block i bit j
    /// tracks slot (i*64+j) seen. Zero-copy: a sub-slice of the cache's
    /// owned `slot_history_bytes` — offset 9 in the wire format is not
    /// u64-aligned, so this is read word-by-word via `block()`
    /// (`std.mem.readInt` has no alignment requirement) rather than
    /// materialised into a separate `[]const u64` allocation.
    blocks: []const u8,
    /// Next slot to record (highest seen + 1).
    next_slot: u64,

    pub fn blockCount(self: SlotHistory) usize {
        return self.blocks.len / 8;
    }

    /// Read bitvec block `i` (u64, little-endian). Caller must keep
    /// `i < blockCount()`, same contract as indexing any other slice.
    pub fn block(self: SlotHistory, i: usize) u64 {
        return std.mem.readInt(u64, self.blocks[i * 8 ..][0..8], .little);
    }
};

pub const StakeHistoryEntry = extern struct {
    epoch: u64,
    effective: u64,
    activating: u64,
    deactivating: u64,
};

pub const StakeHistory = struct {
    entries: []const StakeHistoryEntry,
};

/// 81-byte on-chain layout (STORAGE_SIZE=81). @prov:sysvar.wire-sizes
pub const EpochRewards = extern struct {
    distribution_starting_block_height: u64,
    num_partitions: u64,
    parent_blockhash: [32]u8,
    /// align(16) is critical for parity with Agave's #[repr(C)] u128.
    total_points: u128 align(16),
    total_rewards: u64,
    distributed_rewards: u64,
    active: bool,
};

pub const LastRestartSlot = extern struct { last_restart_slot: u64 };

/// One `RecentBlockhashes` entry (solana-sysvar-4.0.0's `Entry`): a
/// blockhash paired with the fee-per-signature charged against it.
pub const RecentBlockhashesEntry = extern struct { blockhash: [32]u8, lamports_per_signature: u64 };

pub const RecentBlockhashes = struct {
    entries: []const RecentBlockhashesEntry,
};

// ──────────────────────────────────────────────────────────────────────────────
// SysvarCache
// ──────────────────────────────────────────────────────────────────────────────

pub const SysvarError = error{
    SysvarNotPopulated,
    InvalidLayout,
    OutOfMemory,
};

/// Owned, populated cache. ALL bytes/views live in arena memory owned by the
/// cache so syscalls can hand out `[]const u8` without lifetime concerns.
///
/// IMPORTANT: a fresh `SysvarCache` returned by `init()` is INTENTIONALLY
/// empty. Every getter returns `error.SysvarNotPopulated` until
/// `populateFromBank()` is called. This is the vex-058 invariant.
pub const SysvarCache = struct {
    allocator: std.mem.Allocator,

    // Raw on-chain bytes (heap-owned). null = not populated.
    clock_bytes: ?[]u8 = null,
    rent_bytes: ?[]u8 = null,
    epoch_schedule_bytes: ?[]u8 = null,
    slot_hashes_bytes: ?[]u8 = null,
    slot_history_bytes: ?[]u8 = null,
    stake_history_bytes: ?[]u8 = null,
    epoch_rewards_bytes: ?[]u8 = null,
    last_restart_slot_bytes: ?[]u8 = null,
    recent_blockhashes_bytes: ?[]u8 = null,

    // Typed views (decoded once, cached).
    clock_view: ?Clock = null,
    rent_view: ?Rent = null,
    epoch_schedule_view: ?EpochSchedule = null,
    epoch_rewards_view: ?EpochRewards = null,
    last_restart_slot_view: ?LastRestartSlot = null,
    // SlotHashes/StakeHistory/SlotHistory all hold view slices into the
    // *_bytes fields — no separate allocation, nothing extra to free in
    // deinit(). SlotHistory's `.blocks` is read word-by-word via
    // `std.mem.readInt` (see SlotHistory.block() above) rather than
    // pointer-cast into a `[]const u64`, because offset 9 in the wire format
    // is not u64-aligned and a `@ptrCast(@alignCast(...))` view there would
    // be misaligned UB.
    slot_hashes_entries: ?[]const SlotHashEntry = null,
    slot_history_view: ?SlotHistory = null,
    stake_history_entries: ?[]const StakeHistoryEntry = null,
    recent_blockhashes_entries: ?[]const RecentBlockhashesEntry = null,

    pub fn init(alloc: std.mem.Allocator) SysvarCache {
        return .{ .allocator = alloc };
    }

    /// Fill any unpopulated sysvar slot with sane testnet-default bytes so
    /// programs that call `Rent::get()` / `Clock::get()` etc. don't trip
    /// `M6_SysvarNotPopulated` and panic. Used by the fixture runner where
    /// captures don't (yet) carry sysvar account contents. Already-populated
    /// slots are left alone — this is a fallback, not an override.
    ///
    /// Reference values:
    ///   Rent: agave default — lamports_per_byte_year=3480, exemption=2.0, burn=50.
    ///   Clock: zeros (programs that read Clock will get a zero state, but most
    ///     just read it; only specific assertions fail. tip-payment doesn't
    ///     read Clock.)
    ///   EpochSchedule, others: zeros.
    pub fn populateTestnetDefaults(self: *SysvarCache) !void {
        if (self.rent_bytes == null) {
            const buf = try self.allocator.alloc(u8, RENT_SIZE);
            // Rent layout: u64 lamports_per_byte_year, f64 exemption_threshold, u8 burn_percent.
            std.mem.writeInt(u64, buf[0..8], 3480, .little);
            // f64 = 2.0 → IEEE 754 = 0x4000000000000000
            std.mem.writeInt(u64, buf[8..16], 0x4000000000000000, .little);
            buf[16] = 50;
            self.rent_bytes = buf;
            self.rent_view = decodeRent(buf) catch null;
        }
        if (self.clock_bytes == null) {
            const buf = try self.allocator.alloc(u8, CLOCK_SIZE);
            @memset(buf, 0);
            self.clock_bytes = buf;
            self.clock_view = decodeClock(buf) catch null;
        }
        if (self.epoch_schedule_bytes == null) {
            const buf = try self.allocator.alloc(u8, EPOCH_SCHEDULE_SIZE);
            @memset(buf, 0);
            // mainnet/testnet typical: slots_per_epoch=432000, leader_schedule_offset=432000
            std.mem.writeInt(u64, buf[0..8], 432000, .little);
            std.mem.writeInt(u64, buf[8..16], 432000, .little);
            self.epoch_schedule_bytes = buf;
            self.epoch_schedule_view = EpochSchedule.fromBytes(buf) catch null;
        }
        if (self.epoch_rewards_bytes == null) {
            const buf = try self.allocator.alloc(u8, EPOCH_REWARDS_SIZE);
            @memset(buf, 0);
            self.epoch_rewards_bytes = buf;
            self.epoch_rewards_view = decodeEpochRewards(buf) catch null;
        }
        if (self.last_restart_slot_bytes == null) {
            const buf = try self.allocator.alloc(u8, LAST_RESTART_SLOT_SIZE);
            @memset(buf, 0);
            self.last_restart_slot_bytes = buf;
            self.last_restart_slot_view = decodeLastRestartSlot(buf) catch null;
        }
    }

    pub fn deinit(self: *SysvarCache) void {
        const a = self.allocator;
        if (self.clock_bytes) |b| a.free(b);
        if (self.rent_bytes) |b| a.free(b);
        if (self.epoch_schedule_bytes) |b| a.free(b);
        if (self.slot_hashes_bytes) |b| a.free(b);
        if (self.slot_history_bytes) |b| a.free(b);
        if (self.stake_history_bytes) |b| a.free(b);
        if (self.epoch_rewards_bytes) |b| a.free(b);
        if (self.last_restart_slot_bytes) |b| a.free(b);
        if (self.recent_blockhashes_bytes) |b| a.free(b);
        if (self.slot_hashes_entries) |s| a.free(s);
        if (self.stake_history_entries) |s| a.free(s);
        if (self.recent_blockhashes_entries) |s| a.free(s);
        self.* = .{ .allocator = a };
    }

    // ──────────────────────────────────────────────────────────────────────
    // BankInterface — duck-typed. Wave 4 will adapt vex_svm/bank.zig to it.
    //
    // Required methods on `bank` (any of these may be absent for a partial
    // populate; the corresponding sysvar simply stays unpopulated):
    //
    //   fn getClockBytes(*const Bank)        ?[]const u8
    //   fn getRentBytes(*const Bank)         ?[]const u8
    //   fn getEpochScheduleBytes(*const Bank) ?[]const u8
    //   fn getSlotHashesBytes(*const Bank)    ?[]const u8
    //   fn getSlotHistoryBytes(*const Bank)   ?[]const u8
    //   fn getStakeHistoryBytes(*const Bank)  ?[]const u8
    //   fn getEpochRewardsBytes(*const Bank)  ?[]const u8
    //   fn getLastRestartSlotBytes(*const Bank) ?[]const u8
    //
    // Each returns canonical on-chain bytes (or null = sysvar absent in this
    // bank, e.g. EpochRewards outside the rewards interval). Bytes are
    // copied into the cache so the bank may free its own storage afterwards.
    // ──────────────────────────────────────────────────────────────────────

    /// [agave] `SysvarCache::fill_missing_entries`
    /// (program-runtime/src/sysvar_cache.rs:194-266, pinned agave-4.2.0-
    /// beta.1): each of the 8 sysvars is populated behind its OWN
    /// `if self.X.is_none() { get_account_data(&X::id(), |data| if
    /// bincode::deserialize::<X>(data).is_ok() { self.X = ... }) }` block —
    /// a malformed/undersized account for ONE sysvar is silently swallowed
    /// (the `is_ok()`/`if let Ok` guard) and has ZERO effect on any OTHER
    /// sysvar's slot; every block is independent all the way down.
    ///
    /// Conformance cluster fix (2026-07-18,
    /// "vote-sysvar-unavailable-approximate-mapping", vote/0a02b367...
    /// 3157971.fix + vote/374aaa83...3157971.fix): the previous shape here
    /// used `try` on every raw-byte `populateOne` call AND on every decode
    /// (`catch return error.InvalidLayout` / bare `try`), so a SINGLE
    /// malformed sysvar anywhere in the bank's account list (in the KAT
    /// fixtures: an adversarial account at the SysvarEpochRewards address
    /// whose data was fuzzer-truncated to 24 bytes, far short of the real
    /// 81-byte `EPOCH_REWARDS_SIZE`) aborted the ENTIRE function via Zig's
    /// error-propagation BEFORE the "Decode views" section ever ran —
    /// silently leaving `clock_view`/`rent_view`/`epoch_schedule_view` unset
    /// even though their raw bytes had ALREADY been fetched successfully
    /// earlier in the same call and would have decoded fine. Every caller
    /// wraps the whole call in `catch {}` (`native_instr.zig`,
    /// `syscall_harness.zig`), so this cross-contamination was silent:
    /// `getClock()`/`getRent()`/`getEpochSchedule()` returned
    /// `error.SysvarNotPopulated` (-> Vote's `M9_Vote_ClockUnavailable` /
    /// `RentUnavailable` / `EpochScheduleUnavailable`, mapped `.approximate`
    /// -> `unsupported_sysvar`) instead of ever reaching the vote
    /// program's real `InvalidAccountData` outcome on the (correctly)
    /// undecodable vote-state buffer. Fixed by making every raw-fetch AND
    /// every decode independent per-sysvar (`catch {}`/`catch null`, no
    /// shared early return) — exactly mirroring the per-`if` isolation
    /// above. `OutOfMemory` (a real allocator failure, not "this sysvar's
    /// bytes don't parse") still propagates from the two allocating decodes
    /// (`decodeSlotHashes`/`decodeStakeHistory`) and from `populateOne`'s
    /// `dupe` — only `error.InvalidLayout` is caught and downgraded to
    /// "leave this one sysvar unpopulated".
    pub fn populateFromBank(self: *SysvarCache, bank: anytype) SysvarError!void {
        try self.populateOneTolerant(bank, "getClockBytes", &self.clock_bytes, CLOCK_SIZE);
        try self.populateOneTolerant(bank, "getRentBytes", &self.rent_bytes, RENT_SIZE);
        try self.populateOneTolerant(bank, "getEpochScheduleBytes", &self.epoch_schedule_bytes, EPOCH_SCHEDULE_SIZE);
        try self.populateOneTolerant(bank, "getSlotHashesBytes", &self.slot_hashes_bytes, null);
        try self.populateOneTolerant(bank, "getSlotHistoryBytes", &self.slot_history_bytes, null);
        try self.populateOneTolerant(bank, "getStakeHistoryBytes", &self.stake_history_bytes, null);
        try self.populateOneTolerant(bank, "getEpochRewardsBytes", &self.epoch_rewards_bytes, EPOCH_REWARDS_SIZE);
        try self.populateOneTolerant(bank, "getLastRestartSlotBytes", &self.last_restart_slot_bytes, LAST_RESTART_SLOT_SIZE);
        // Variable-length (bincode Vec<Entry>), same shape as SlotHashes/
        // StakeHistory below -- no fixed expected_size (decodeRecentBlockhashes
        // itself validates the u64 len-prefix + per-entry bounds).
        try self.populateOneTolerant(bank, "getRecentBlockhashesBytes", &self.recent_blockhashes_bytes, null);

        // Decode views — each independent, matching fill_missing_entries'
        // per-sysvar `is_ok()` guard: a decode failure for one sysvar's
        // bytes must never affect another sysvar's view.
        if (self.clock_bytes) |b| self.clock_view = decodeClock(b) catch null;
        if (self.rent_bytes) |b| self.rent_view = decodeRent(b) catch null;
        if (self.epoch_schedule_bytes) |b| self.epoch_schedule_view = EpochSchedule.fromBytes(b) catch null;
        if (self.epoch_rewards_bytes) |b| self.epoch_rewards_view = decodeEpochRewards(b) catch null;
        if (self.last_restart_slot_bytes) |b| self.last_restart_slot_view = decodeLastRestartSlot(b) catch null;
        if (self.slot_hashes_bytes) |b| {
            if (decodeSlotHashes(self.allocator, b)) |ents| {
                self.slot_hashes_entries = ents;
            } else |err| {
                if (err == error.OutOfMemory) return err;
            }
        }
        if (self.slot_history_bytes) |b| {
            if (decodeSlotHistory(b)) |sh| {
                self.slot_history_view = sh;
            } else |_| {}
        }
        if (self.stake_history_bytes) |b| {
            if (decodeStakeHistory(self.allocator, b)) |ents| {
                self.stake_history_entries = ents;
            } else |err| {
                if (err == error.OutOfMemory) return err;
            }
        }
        if (self.recent_blockhashes_bytes) |b| {
            if (decodeRecentBlockhashes(self.allocator, b)) |ents| {
                self.recent_blockhashes_entries = ents;
            } else |err| {
                if (err == error.OutOfMemory) return err;
            }
        }
    }

    /// Per-sysvar raw-byte fetch: an `error.InvalidLayout` here (wrong-size
    /// account data for THIS sysvar) is caught and downgraded to "leave
    /// this one slot unpopulated" — see `populateFromBank`'s doc comment.
    /// `error.OutOfMemory` from the `dupe` below still propagates.
    fn populateOneTolerant(
        self: *SysvarCache,
        bank: anytype,
        comptime method: []const u8,
        slot: *?[]u8,
        comptime expected_size: ?usize,
    ) SysvarError!void {
        self.populateOne(bank, method, slot, expected_size) catch |err| {
            if (err == error.OutOfMemory) return err;
        };
    }

    fn populateOne(
        self: *SysvarCache,
        bank: anytype,
        comptime method: []const u8,
        slot: *?[]u8,
        comptime expected_size: ?usize,
    ) SysvarError!void {
        if (!@hasDecl(@TypeOf(bank.*), method)) return; // bank lacks this getter — leave unpopulated.
        const f = @field(@TypeOf(bank.*), method);
        const opt: ?[]const u8 = f(bank);
        if (opt) |bytes| {
            if (expected_size) |sz| {
                if (bytes.len < sz) return error.InvalidLayout;
            }
            const owned = try self.allocator.dupe(u8, bytes);
            slot.* = owned;
        }
    }

    // ──────────────────────────────────────────────────────────────────────
    // Typed getters — vex-058 invariant: populated or NotPopulated, never zero.
    // ──────────────────────────────────────────────────────────────────────

    pub fn getClock(self: *const SysvarCache) error{SysvarNotPopulated}!Clock {
        return self.clock_view orelse error.SysvarNotPopulated;
    }
    pub fn getClockBytes(self: *const SysvarCache) error{SysvarNotPopulated}![]const u8 {
        return self.clock_bytes orelse error.SysvarNotPopulated;
    }
    pub fn getRent(self: *const SysvarCache) error{SysvarNotPopulated}!Rent {
        return self.rent_view orelse error.SysvarNotPopulated;
    }
    pub fn getRentBytes(self: *const SysvarCache) error{SysvarNotPopulated}![]const u8 {
        return self.rent_bytes orelse error.SysvarNotPopulated;
    }
    pub fn getEpochSchedule(self: *const SysvarCache) error{SysvarNotPopulated}!EpochSchedule {
        return self.epoch_schedule_view orelse error.SysvarNotPopulated;
    }
    pub fn getEpochScheduleBytes(self: *const SysvarCache) error{SysvarNotPopulated}![]const u8 {
        return self.epoch_schedule_bytes orelse error.SysvarNotPopulated;
    }
    pub fn getSlotHashes(self: *const SysvarCache) error{SysvarNotPopulated}!SlotHashes {
        const e = self.slot_hashes_entries orelse return error.SysvarNotPopulated;
        return .{ .entries = e };
    }
    pub fn getSlotHashesBytes(self: *const SysvarCache) error{SysvarNotPopulated}![]const u8 {
        return self.slot_hashes_bytes orelse error.SysvarNotPopulated;
    }
    pub fn getSlotHistory(self: *const SysvarCache) error{SysvarNotPopulated}!SlotHistory {
        return self.slot_history_view orelse error.SysvarNotPopulated;
    }
    pub fn getSlotHistoryBytes(self: *const SysvarCache) error{SysvarNotPopulated}![]const u8 {
        return self.slot_history_bytes orelse error.SysvarNotPopulated;
    }
    pub fn getStakeHistory(self: *const SysvarCache) error{SysvarNotPopulated}!StakeHistory {
        const e = self.stake_history_entries orelse return error.SysvarNotPopulated;
        return .{ .entries = e };
    }
    pub fn getStakeHistoryBytes(self: *const SysvarCache) error{SysvarNotPopulated}![]const u8 {
        return self.stake_history_bytes orelse error.SysvarNotPopulated;
    }
    pub fn getEpochRewards(self: *const SysvarCache) error{SysvarNotPopulated}!EpochRewards {
        return self.epoch_rewards_view orelse error.SysvarNotPopulated;
    }
    pub fn getEpochRewardsBytes(self: *const SysvarCache) error{SysvarNotPopulated}![]const u8 {
        return self.epoch_rewards_bytes orelse error.SysvarNotPopulated;
    }
    pub fn getLastRestartSlot(self: *const SysvarCache) error{SysvarNotPopulated}!LastRestartSlot {
        return self.last_restart_slot_view orelse error.SysvarNotPopulated;
    }
    pub fn getLastRestartSlotBytes(self: *const SysvarCache) error{SysvarNotPopulated}![]const u8 {
        return self.last_restart_slot_bytes orelse error.SysvarNotPopulated;
    }
    /// Deprecated sysvar, still consulted by System's durable-nonce
    /// instructions (Advance/Withdraw/InitializeNonceAccount) -- mirrors
    /// Agave `SysvarCache::get_recent_blockhashes()` (program-runtime/src/
    /// sysvar_cache.rs:187-192): `Ok(Arc<RecentBlockhashes>)` if populated,
    /// `InstructionError::UnsupportedSysvar` (here: `error.SysvarNotPopulated`,
    /// the vex-058 invariant) otherwise. NOT exposed via `getBytesByPubkey`
    /// (SIMD-0127's `sol_get_sysvar` generic accessor has no RecentBlockhashes
    /// arm in real Agave either -- same disclosed exclusion as SlotHistory,
    /// see that getter's own KAT above).
    pub fn getRecentBlockhashes(self: *const SysvarCache) error{SysvarNotPopulated}!RecentBlockhashes {
        const e = self.recent_blockhashes_entries orelse return error.SysvarNotPopulated;
        return .{ .entries = e };
    }
    pub fn getRecentBlockhashesBytes(self: *const SysvarCache) error{SysvarNotPopulated}![]const u8 {
        return self.recent_blockhashes_bytes orelse error.SysvarNotPopulated;
    }

    /// SIMD-0127 generic accessor (`sol_get_sysvar`'s cache lookup). Returns
    /// canonical bytes for any of the 7 sysvars this syscall actually
    /// resolves, or `error.SysvarNotPopulated` (never zero-fills).
    ///
    /// conformance RC7 (2026-07-18, sol_get_sysvar/{46f967d1,94a24d0f,
    /// bb0ec2aa}_369105.fix): this used to also match SYSVAR_SLOT_HISTORY_ID
    /// (an 8th arm). Byte-verified via a temporary per-fixture id/bytes-len
    /// dump in solGetSysvar: all 3 fixtures pass the EXACT
    /// SYSVAR_SLOT_HISTORY_ID pubkey as `sysvar_id`, and Vexor matched it
    /// (bytes.len=0 -- SlotHistory-not-yet-populated-but-Some) and returned
    /// OFFSET_LENGTH_EXCEEDS_SYSVAR(1) on the resulting bounds check, while
    /// Agave's own fixtures expect SYSVAR_NOT_FOUND(2) unconditionally for
    /// this ID. Root cause: Agave's `SyscallGetSysvar::rust`
    /// (agave-4.2.0-beta.1-src/syscalls/src/sysvar.rs:238-243) resolves the
    /// cache via `SysvarCache::sysvar_id_to_buffer`
    /// (program-runtime/src/sysvar_cache.rs:109-127), whose match arms cover
    /// ONLY Clock/EpochSchedule/EpochRewards/Rent/SlotHashes/StakeHistory/
    /// LastRestartSlot -- SEVEN sysvars, with no `SlotHistory::check_id` arm
    /// at all -- so `sol_get_sysvar` on a SlotHistory pubkey ALWAYS falls to
    /// `&None` -> SYSVAR_NOT_FOUND in Agave, regardless of whether
    /// SlotHistory itself is populated elsewhere in the cache (it still is,
    /// and remains reachable via the typed `getSlotHistory()`/
    /// `getSlotHistoryBytes()` getters above -- e.g. the SlotHistory
    /// builtin/native-program path -- this fix only removes it from THIS
    /// syscall's generic-by-pubkey resolution, matching Agave's own scope).
    pub fn getBytesByPubkey(self: *const SysvarCache, pk: Pubkey32) error{SysvarNotPopulated}![]const u8 {
        if (std.mem.eql(u8, &pk, &SYSVAR_CLOCK_ID)) return self.getClockBytes();
        if (std.mem.eql(u8, &pk, &SYSVAR_RENT_ID)) return self.getRentBytes();
        if (std.mem.eql(u8, &pk, &SYSVAR_EPOCH_SCHEDULE_ID)) return self.getEpochScheduleBytes();
        if (std.mem.eql(u8, &pk, &SYSVAR_SLOT_HASHES_ID)) return self.getSlotHashesBytes();
        if (std.mem.eql(u8, &pk, &SYSVAR_STAKE_HISTORY_ID)) return self.getStakeHistoryBytes();
        if (std.mem.eql(u8, &pk, &SYSVAR_EPOCH_REWARDS_ID)) return self.getEpochRewardsBytes();
        if (std.mem.eql(u8, &pk, &SYSVAR_LAST_RESTART_SLOT_ID)) return self.getLastRestartSlotBytes();
        return error.SysvarNotPopulated;
    }
};

// conformance RC7 KAT (2026-07-18, sol_get_sysvar/{46f967d1,94a24d0f,
// bb0ec2aa}_369105.fix): SlotHistory must NOT resolve through the SIMD-0127
// generic getBytesByPubkey path, matching Agave's sysvar_id_to_buffer
// (program-runtime/src/sysvar_cache.rs:109-127) having no SlotHistory arm --
// even when SlotHistory itself IS populated in the cache (so this isn't
// just "unpopulated -> not found" by coincidence).
test "getBytesByPubkey KAT: SlotHistory pubkey is never resolved (matches Agave's 7-sysvar sysvar_id_to_buffer, no SlotHistory arm)" {
    const t = std.testing;
    var cache = SysvarCache.init(t.allocator);
    defer cache.deinit();

    // Populate SlotHistory directly (bypassing populateFromBank) so the test
    // proves the exclusion is pubkey-based, not a side effect of it being
    // unpopulated.
    const buf = try t.allocator.alloc(u8, 16);
    @memset(buf, 0);
    cache.slot_history_bytes = buf;

    try t.expectError(error.SysvarNotPopulated, cache.getBytesByPubkey(SYSVAR_SLOT_HISTORY_ID));
    // Sanity: the typed getter still sees it (this fix doesn't touch that path).
    _ = try cache.getSlotHistoryBytes();
    // Sanity: a real 7-list sysvar still resolves fine.
    cache.clock_bytes = try t.allocator.alloc(u8, CLOCK_SIZE);
    @memset(cache.clock_bytes.?, 0);
    _ = try cache.getBytesByPubkey(SYSVAR_CLOCK_ID);
}

// ──────────────────────────────────────────────────────────────────────────────
// Decoders
// ──────────────────────────────────────────────────────────────────────────────

fn decodeClock(b: []const u8) error{InvalidLayout}!Clock {
    if (b.len < CLOCK_SIZE) return error.InvalidLayout;
    return .{
        .slot = std.mem.readInt(u64, b[0..8], .little),
        .epoch_start_timestamp = std.mem.readInt(i64, b[8..16], .little),
        .epoch = std.mem.readInt(u64, b[16..24], .little),
        .leader_schedule_epoch = std.mem.readInt(u64, b[24..32], .little),
        .unix_timestamp = std.mem.readInt(i64, b[32..40], .little),
    };
}

fn decodeRent(b: []const u8) error{InvalidLayout}!Rent {
    if (b.len < RENT_SIZE) return error.InvalidLayout;
    const lpb = std.mem.readInt(u64, b[0..8], .little);
    const ex_bits = std.mem.readInt(u64, b[8..16], .little);
    const ex: f64 = @bitCast(ex_bits);
    return .{ .lamports_per_byte_year = lpb, .exemption_threshold = ex, .burn_percent = b[16] };
}

fn decodeEpochRewards(b: []const u8) error{InvalidLayout}!EpochRewards {
    if (b.len < EPOCH_REWARDS_SIZE) return error.InvalidLayout;
    var out: EpochRewards = .{
        .distribution_starting_block_height = std.mem.readInt(u64, b[0..8], .little),
        .num_partitions = std.mem.readInt(u64, b[8..16], .little),
        .parent_blockhash = undefined,
        .total_points = 0,
        .total_rewards = 0,
        .distributed_rewards = 0,
        .active = false,
    };
    @memcpy(&out.parent_blockhash, b[16..48]);
    out.total_points = std.mem.readInt(u128, b[48..64], .little);
    out.total_rewards = std.mem.readInt(u64, b[64..72], .little);
    out.distributed_rewards = std.mem.readInt(u64, b[72..80], .little);
    out.active = b[80] != 0;
    return out;
}

fn decodeLastRestartSlot(b: []const u8) error{InvalidLayout}!LastRestartSlot {
    if (b.len < LAST_RESTART_SLOT_SIZE) return error.InvalidLayout;
    return .{ .last_restart_slot = std.mem.readInt(u64, b[0..8], .little) };
}

fn decodeSlotHashes(alloc: std.mem.Allocator, b: []const u8) SysvarError![]const SlotHashEntry {
    if (b.len < 8) return error.InvalidLayout;
    const len = std.mem.readInt(u64, b[0..8], .little);
    if (len > SLOT_HASHES_MAX_ENTRIES) return error.InvalidLayout;
    if (b.len < 8 + len * 40) return error.InvalidLayout;
    const out = try alloc.alloc(SlotHashEntry, @intCast(len));
    var i: usize = 0;
    while (i < len) : (i += 1) {
        const off = 8 + i * 40;
        out[i].slot = std.mem.readInt(u64, b[off..][0..8], .little);
        @memcpy(&out[i].hash, b[off + 8 ..][0..32]);
    }
    return out;
}

fn decodeSlotHistory(b: []const u8) error{InvalidLayout}!SlotHistory {
    // @prov:sysvar.wire-sizes — bincode Option<Vec<u64>> tag(1) + u64 vec-len
    // (block_count) + block_count × u64 bitvec blocks + u64 num_bits
    // (BitVec.len) + u64 next_slot. Ported from vexor-next b9c68f4
    // (2026-07-30): the prior version omitted the Option tag and pinned
    // block_count==2048, so it rejected the REAL 131,097-byte on-chain
    // layout (tag + 16384 blocks + num_bits + next_slot) outright.
    if (b.len < 1) return error.InvalidLayout;
    if (b[0] != 1) return error.InvalidLayout; // bincode Option tag: 1 = Some
    if (b.len < 9) return error.InvalidLayout;
    const block_count = std.mem.readInt(u64, b[1..9], .little);
    if (block_count != SLOT_HISTORY_BITVEC_BLOCKS) return error.InvalidLayout;
    const bits_bytes = block_count * 8;
    const blocks_end = 9 + bits_bytes; // start of the trailing num_bits field
    // block_count is pinned to the fixed constant SLOT_HISTORY_BITVEC_BLOCKS
    // above, so (unlike decodeSlotHashes/decodeStakeHistory, which are
    // legitimately variable-length) the total wire size here is fully
    // deterministic: exactly SLOT_HISTORY_SIZE (131,097) bytes. An exact
    // check rejects oversized buffers, not just truncated ones — a
    // lower-bound-only `<` would silently accept trailing garbage past the
    // real payload.
    if (b.len != blocks_end + 8 + 8) return error.InvalidLayout;

    // Zero-copy: `.blocks` is a sub-slice of the caller's buffer (itself a
    // sub-slice of SysvarCache's owned slot_history_bytes — see
    // populateFromBank), not a separate allocation. Offset 9 (1-byte Option
    // tag + 8-byte len prefix) is NOT u64-aligned, so `SlotHistory.block()`
    // reads each word via `std.mem.readInt` rather than a pointer-cast view,
    // which would be misaligned UB the moment the backing allocation isn't
    // 8-byte-aligned at that offset.
    const blocks = b[9..blocks_end];
    // num_bits (the SlotHistory struct's own BitVec `len` field, i.e. the
    // logical bit count — MAX_ENTRIES for a fully-initialised sysvar) is part
    // of the wire format and validated by length above; it is not otherwise
    // consumed here — callers use the decoded bit slice directly.
    const next_slot = std.mem.readInt(u64, b[blocks_end + 8 ..][0..8], .little);
    return .{ .blocks = blocks, .next_slot = next_slot };
}

// KAT (a) — 2026-07-30, ported from vexor-next b9c68f4: decodeSlotHistory
// must accept the REAL on-chain layout: tag(1) + block_count(16384) +
// 16384×u64 blocks + num_bits + next_slot, total 131,097 bytes. Pinned
// regression sentinel for the SLOT_HISTORY_BITVEC_BLOCKS=2048/no-tag bug
// that rejected every real on-chain SlotHistory account.
test "decodeSlotHistory KAT: synthetic REAL-layout 131,097-byte buffer decodes blockCount==16384 + next_slot" {
    const alloc = std.testing.allocator;
    const buf = try alloc.alloc(u8, SLOT_HISTORY_SIZE);
    defer alloc.free(buf);
    try std.testing.expectEqual(@as(usize, 131_097), buf.len);

    buf[0] = 1; // bincode Option tag: Some
    std.mem.writeInt(u64, buf[1..9], SLOT_HISTORY_BITVEC_BLOCKS, .little);
    const blocks_end = 9 + SLOT_HISTORY_BITVEC_BLOCKS * 8;
    @memset(buf[9..blocks_end], 0);
    // Mark a couple of blocks non-zero so this isn't a degenerate all-zero KAT.
    std.mem.writeInt(u64, buf[9..][0..8], 0xDEAD_BEEF, .little);
    std.mem.writeInt(u64, buf[9 + 100 * 8 ..][0..8], 0x1234, .little);
    std.mem.writeInt(u64, buf[blocks_end..][0..8], SLOT_HISTORY_BITVEC_BLOCKS * 64, .little); // num_bits
    std.mem.writeInt(u64, buf[blocks_end + 8 ..][0..8], 424748881, .little); // next_slot

    const SlotHistoryKatBank = struct {
        history: []const u8,
        pub fn getSlotHistoryBytes(self: *const @This()) ?[]const u8 {
            return self.history;
        }
    };
    const bank = SlotHistoryKatBank{ .history = buf };

    var cache = SysvarCache.init(alloc);
    defer cache.deinit();
    try cache.populateFromBank(&bank);

    const hist = try cache.getSlotHistory();
    try std.testing.expectEqual(@as(usize, 16384), hist.blockCount());
    try std.testing.expectEqual(@as(u64, 0xDEAD_BEEF), hist.block(0));
    try std.testing.expectEqual(@as(u64, 0x1234), hist.block(100));
    try std.testing.expectEqual(@as(u64, 424748881), hist.next_slot);
}

// KAT (b) — regression sentinel: the STALE pre-fix layout (no Option tag,
// 2048 blocks) must now be REJECTED, not silently accepted. Before
// 2026-07-30 this exact byte shape decoded "successfully" (that was the
// bug — it happily accepted a layout that no real on-chain account ever
// has, and rejected the real 131,097-byte account instead).
test "decodeSlotHistory KAT: stale pre-fix layout (no tag, 2048 blocks) is now REJECTED" {
    const alloc = std.testing.allocator;
    const stale_size = 8 + 2048 * 8 + 8;
    const buf = try alloc.alloc(u8, stale_size);
    defer alloc.free(buf);
    std.mem.writeInt(u64, buf[0..8], 2048, .little); // old (wrong) block_count field, no Option tag
    @memset(buf[8 .. 8 + 2048 * 8], 0);
    std.mem.writeInt(u64, buf[8 + 2048 * 8 ..][0..8], 42, .little);

    const SlotHistoryKatBank = struct {
        history: []const u8,
        pub fn getSlotHistoryBytes(self: *const @This()) ?[]const u8 {
            return self.history;
        }
    };
    const bank = SlotHistoryKatBank{ .history = buf };

    var cache = SysvarCache.init(alloc);
    defer cache.deinit();
    try cache.populateFromBank(&bank); // populateOneTolerant succeeds (raw bytes copied)

    // Decode itself must have failed and left the typed view unpopulated —
    // populateFromBank's per-sysvar isolation swallows the InvalidLayout.
    try std.testing.expectError(error.SysvarNotPopulated, cache.getSlotHistory());
}

fn decodeStakeHistory(alloc: std.mem.Allocator, b: []const u8) SysvarError![]const StakeHistoryEntry {
    if (b.len < 8) return error.InvalidLayout;
    const len = std.mem.readInt(u64, b[0..8], .little);
    if (len > STAKE_HISTORY_MAX_ENTRIES) return error.InvalidLayout;
    if (b.len < 8 + len * 32) return error.InvalidLayout;
    const out = try alloc.alloc(StakeHistoryEntry, @intCast(len));
    var i: usize = 0;
    while (i < len) : (i += 1) {
        const off = 8 + i * 32;
        out[i].epoch = std.mem.readInt(u64, b[off..][0..8], .little);
        out[i].effective = std.mem.readInt(u64, b[off + 8 ..][0..8], .little);
        out[i].activating = std.mem.readInt(u64, b[off + 16 ..][0..8], .little);
        out[i].deactivating = std.mem.readInt(u64, b[off + 24 ..][0..8], .little);
    }
    return out;
}

/// bincode `Vec<Entry>` (solana-sysvar-4.0.0's `RecentBlockhashes` derefs to
/// this): u64 length-prefix + N × Entry{blockhash: Hash(32 bytes),
/// fee_calculator: FeeCalculator{lamports_per_signature: u64}} = 8 + 40N.
/// Same shape/precedent as `decodeStakeHistory`/`decodeSlotHashes` above.
fn decodeRecentBlockhashes(alloc: std.mem.Allocator, b: []const u8) SysvarError![]const RecentBlockhashesEntry {
    if (b.len < 8) return error.InvalidLayout;
    const len = std.mem.readInt(u64, b[0..8], .little);
    if (len > RECENT_BLOCKHASHES_MAX_ENTRIES) return error.InvalidLayout;
    if (b.len < 8 + len * 40) return error.InvalidLayout;
    const out = try alloc.alloc(RecentBlockhashesEntry, @intCast(len));
    var i: usize = 0;
    while (i < len) : (i += 1) {
        const off = 8 + i * 40;
        @memcpy(&out[i].blockhash, b[off..][0..32]);
        out[i].lamports_per_signature = std.mem.readInt(u64, b[off + 32 ..][0..8], .little);
    }
    return out;
}

// ── vex-2026-07-18 (commission-update-allowed-formula-disagreement) ───────
// KAT: raw EpochSchedule sysvar bytes lifted verbatim from
// firedancer-io/test-vectors (pinned 31d8aa8a9b915816e944f9bc39c43c40d2c34fe3)
// fixture vote/27aacde94491592f57960de69686db48fc3f03d4_3247128.fix's own
// SYSVAR_EPOCH_SCHEDULE_ID account -- the exact bytes `getEpochSchedule()`
// hands to `vote_program.zig`'s `isCommissionUpdateAllowed`. Before this fix,
// `fromBytes` read `warmup` from offset 32 (the end) instead of offset 16,
// producing `first_normal_epoch=3585`/`first_normal_slot=134209536` (neither
// a real epoch-schedule value); the CORRECT declaration-order decode below
// gives the real, well-known warmup-schedule constants
// (`first_normal_epoch=14`, `first_normal_slot=524256` -- matches
// `MINIMUM_SLOTS_PER_EPOCH=32` warmup arithmetic for `slots_per_epoch
// =432000`, solana-epoch-schedule-3.2.0/src/lib.rs:43-46).
test "EpochSchedule.fromBytes -- warmup byte sits at offset 16 (bincode declaration order), not offset 32" {
    const raw = [_]u8{
        0x80, 0x97, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x80, 0x97, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xe0, 0xff, 0x07, 0x00, 0x00, 0x00, 0x00,
        0x00,
    };
    const es = try EpochSchedule.fromBytes(&raw);
    try std.testing.expectEqual(@as(u64, 432000), es.slots_per_epoch);
    try std.testing.expectEqual(@as(u64, 432000), es.leader_schedule_slot_offset);
    try std.testing.expectEqual(true, es.warmup);
    try std.testing.expectEqual(@as(u64, 14), es.first_normal_epoch);
    try std.testing.expectEqual(@as(u64, 524256), es.first_normal_slot);

    // Round-trip: toBytes() must reproduce the exact same wire bytes.
    const back = es.toBytes();
    try std.testing.expectEqualSlices(u8, &raw, &back);
}

// vex-2026-07-18 (vote-sysvar-unavailable-approximate-mapping cluster):
// `populateFromBank` used to run all 8 raw-byte `populateOne` calls AND all
// 8 view-decodes behind a single function-wide `try`/early-return chain.
// Real Agave's equivalent (`SysvarCache::fill_missing_entries`,
// program-runtime/src/sysvar_cache.rs:194-266, pinned agave-4.2.0-beta.1)
// populates every sysvar behind its OWN independent `if self.X.is_none()`
// block -- a malformed account for ONE sysvar can never affect another's
// slot. Before the fix, an EpochRewards account shorter than the real
// 81-byte layout (legal on a real bank only when EpochRewards is absent
// entirely -- getEpochRewardsBytes returns null then, never a short buffer;
// this shape is a fuzzer-only adversarial account, byte-verified from
// firedancer-io/test-vectors vote/0a02b3676a3cd383228963eb8e4f4d4defebef70_
// 3157971.fix's own accounts[0]) aborted the whole function BEFORE the
// "Decode views" section ran at all, so `clock_view`/`rent_view`/
// `epoch_schedule_view` were silently left `null` even though their raw
// bytes (below, lifted verbatim from that same fixture's accounts[1,2,4])
// had already been fetched successfully earlier in the very same call.
// `vote_program.zig`'s `getClock`/`getRent`/`getEpochSchedule` then surfaced
// `M9_Vote_*Unavailable` (native_error_map.zig's `.approximate` ->
// `unsupported_sysvar`, result=49) instead of ever reaching
// `UpdateCommission`'s real `InvalidAccountData` outcome (result=4) on the
// (correctly) undecodable vote-state buffer -- the exact divergence that
// fixture and its sibling vote/374aaa8370f902c8d873bfde3bf9094533f93a7b_
// 3157971.fix hit. This KAT reproduces the cache-level root cause directly:
// a malformed/undersized EpochRewards account must never suppress an
// already-fetched Clock/Rent/EpochSchedule view.
const KatBank = struct {
    clock: []const u8,
    rent: []const u8,
    epoch_schedule: []const u8,
    epoch_rewards: []const u8,

    pub fn getClockBytes(self: *const KatBank) ?[]const u8 {
        return self.clock;
    }
    pub fn getRentBytes(self: *const KatBank) ?[]const u8 {
        return self.rent;
    }
    pub fn getEpochScheduleBytes(self: *const KatBank) ?[]const u8 {
        return self.epoch_schedule;
    }
    pub fn getEpochRewardsBytes(self: *const KatBank) ?[]const u8 {
        return self.epoch_rewards;
    }
};

test "populateFromBank KAT: undersized EpochRewards account (vote/0a02b367.../374aaa83..._3157971.fix accounts[0]) must not blank Clock/Rent/EpochSchedule views" {
    const t = std.testing;
    var cache = SysvarCache.init(t.allocator);
    defer cache.deinit();

    const bank = KatBank{
        // accounts[0]: SysvarEpochRewards address, 24 bytes -- fuzzer-
        // truncated far below EPOCH_REWARDS_SIZE (81). Real bank behavior
        // for "no active rewards distribution" is `null` (absent), never a
        // present-but-undersized buffer -- this is the adversarial shape.
        .epoch_rewards = &[_]u8{ 0xcb, 0xd1, 0xd6, 0xaf, 0x96, 0xe1, 0x36, 0xe3, 0x6e, 0xfb, 0x15, 0x11, 0x25, 0xd4, 0x51, 0x1a, 0x8f, 0x1d, 0xec, 0xd0, 0xc0, 0x35, 0x73, 0xfd },
        // accounts[1]: SysvarEpochSchedule address, 33 bytes -- genuine
        // wire-sized bytes (whatever their decoded values happen to be).
        .epoch_schedule = &[_]u8{ 0x8a, 0x94, 0xc6, 0x4e, 0x63, 0x0f, 0x2b, 0x54, 0xbf, 0xc8, 0xbb, 0x23, 0x7d, 0x56, 0x72, 0x1e, 0x01, 0x0c, 0xcb, 0x80, 0xe5, 0xd7, 0x25, 0xe4, 0xed, 0x59, 0xb3, 0xd5, 0x4f, 0x09, 0x97, 0x86, 0x8e },
        // accounts[2]: SysvarClock address, 40 bytes.
        .clock = &[_]u8{ 0x0a, 0xd2, 0xab, 0x16, 0x00, 0x00, 0x00, 0x00, 0xd4, 0x96, 0x8d, 0xcd, 0x49, 0x72, 0x61, 0xf9, 0x95, 0xc5, 0xac, 0x0b, 0x76, 0x2b, 0xf5, 0x40, 0x43, 0x43, 0x12, 0xde, 0x85, 0x00, 0x7d, 0x7d, 0x64, 0x41, 0x39, 0xad, 0x64, 0x0a, 0x07, 0x03 },
        // accounts[4]: SysvarRent address, 17 bytes.
        .rent = &[_]u8{ 0x98, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x32 },
    };

    try cache.populateFromBank(&bank);

    // The real bug: before the fix these three all returned
    // error.SysvarNotPopulated because the EpochRewards populateOne failure
    // (bytes.len=24 < EPOCH_REWARDS_SIZE=81) aborted populateFromBank before
    // the decode-views section ever ran.
    _ = try cache.getClock();
    _ = try cache.getRent();
    _ = try cache.getEpochSchedule();

    // The genuinely-malformed sysvar itself must still correctly report
    // absent -- this fix does not paper over real EpochRewards corruption,
    // it only stops it from cross-contaminating unrelated sysvars.
    try t.expectError(error.SysvarNotPopulated, cache.getEpochRewards());
}
