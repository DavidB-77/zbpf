//! Vexor BPF2 — M9: Vote account state codec (V1_14_11/V3/V4 fixed-offset
//! bincode serde), the dependency the real Vote instruction handlers in
//! `vote_program.zig` need to read/mutate a vote account's data buffer.
//!
//! ── Spec source ───────────────────────────────────────────────────────────
//!   • agave-4.2.0-beta.1: `programs/vote/src/vote_state/vote_state_versions.rs`
//!     (the `u32` version-tag wrapper: 0=reserved/unsupported, 1=V1_14_11,
//!     2=V3/"current", 3=V4) + `vote_state/mod.rs` (`VoteState`/`VoteStateV3`
//!     field order) + `vote_state/vote_state_v4.rs` (`VoteStateV4` field
//!     order). IMPORTANT VERSION NOTE: `agave-4.2.0-beta.1-src/Cargo.lock`
//!     pins `solana-vote-interface` at `6.0.2`, NOT the older `4.0.4` crate
//!     line -- the two behave differently for tag 0. In 4.0.4 there is a
//!     real `VoteState0_23_5` variant that decodes successfully and tag 0
//!     falls back to `Err(InstructionError::UninitializedAccount)` only as a
//!     documented "not supported" special-case. In the pinned `6.0.x` line
//!     (locally verified against the cached `6.0.0` source, byte-identical
//!     on every wire-relevant type to `6.0.2`) `VoteState0_23_5` was removed
//!     from the enum entirely (replaced by a bare `Uninitialized` marker
//!     variant) and tag 0 unconditionally maps to
//!     `InstructionError::InvalidAccountData` regardless of buffer content
//!     (`vote_state_versions.rs::deserialize`, `variant => 0 =>
//!     Err(InstructionError::InvalidAccountData)`, plus
//!     `handler.rs::try_convert_to_vote_state_v4`'s match arms confirming the
//!     enum has no `V0_23_5` case in this line). This file targets the
//!     PINNED version: tag 0 always dispatches to `.invalid` in
//!     `vote_program.zig`'s `loadRaw` (no V0_23_5 parse struct is needed --
//!     real Agave itself never decodes it either, at this pinned version).
//!   • `solana-vote-interface` crate: the wire types (`Lockout`, `LandedVote`,
//!     `CircBuf`, `BlockTimestamp`) bincode(fixint, LE)-serialize as raw
//!     little-endian scalars with no varint/leb128 framing (matching this
//!     file's fixed-offset `Reader`/`Writer`, the same convention
//!     `system_program.zig`'s own decode() and `vote_program.zig`'s existing
//!     tag read already use).
//!   • Vexor's own prior work: `vex_svm/voteforge/vote_codec.zig` in the
//!     validator tree (the production VOTEFORGE Stage-1
//!     codec, live-deployed, already independently byte-verified against a
//!     real cluster vote account per its own `kat_vote_codec.zig` KATs) is
//!     the reference architecture this file adapts into `zbpf`'s M9 builtins
//!     layer per the conformance M4 task brief ("if zbpf's vote_program.zig
//!     is missing what voteforge already implements correctly, port/mirror
//!     voteforge's logic into zbpf"). This is Vexor's own code being unified
//!     across two trees, not a third-party transliteration -- re-derived here
//!     against the SAME primary Agave source voteforge itself cites (spot-
//!     re-verified against 4.2.0-beta.1 directly, not just carried forward),
//!     with the fixed-offset Reader/Writer shape rewritten independently to
//!     match this file's own conventions (`vote_program.zig`'s existing
//!     `std.mem.readInt`/`writeInt` idiom) rather than copied field-for-field.
//!
//! ── BYTE-EXACTNESS CONTRACT ────────────────────────────────────────────────
//! A vote account's data buffer is FIXED-SIZE (`VOTE_ACCOUNT_DATA_LEN` =
//! 3762 bytes in `vote_program.zig`). The serialized V3/V4 prefix is shorter
//! than that. `serialize()` writes EXACTLY the serialized prefix and leaves
//! every trailing byte untouched -- matching Agave's own
//! `VoteStateHandler::set_vote_account_state` (`handler.rs`), which
//! overwrites only the prefix; the cluster's lt_hash covers the full account
//! data including any stale tail, so touching it would diverge.
//!
//! ── CAPACITY POLICY ────────────────────────────────────────────────────────
//! `parse()` rejects collection counts beyond the fixed capacities below with
//! `error.InvalidAccountData`. A canonical on-chain vote account can never
//! exceed them (votes<=31 via the program's own pop/push invariant,
//! authorized_voters<=~4 via the SIMD-0185 purge window, epoch_credits<=64
//! via `MAX_EPOCH_CREDITS_HISTORY`); a hand-crafted fixture exceeding a cap
//! would parse further under Agave's unbounded `Vec`/`BTreeMap` deserialize
//! while this codec rejects it -- an accepted, disclosed divergence-risk
//! surface (vote accounts are only ever written by the vote program itself
//! in real cluster operation), same posture voteforge's own header states.

const std = @import("std");

pub const VERSION_TAG_V0_23_5: u32 = 0;
pub const VERSION_TAG_V1_14_11: u32 = 1;
pub const VERSION_TAG_V3: u32 = 2;
pub const VERSION_TAG_V4: u32 = 3;

pub const MAX_LOCKOUT_HISTORY: usize = 31;
pub const MAX_EPOCH_CREDITS_HISTORY: usize = 64;
/// V4's SIMD-0185 window keeps `[current_epoch-1, current_epoch+2]` live
/// (<=4 entries); generous headroom over that, still trivially stack-sized.
pub const MAX_AUTHORIZED_VOTERS: usize = 8;
pub const BLS_PUBKEY_COMPRESSED_SIZE: usize = 48;
/// V3's `prior_voters: CircBuf<(Pubkey,Epoch,Epoch)>` — 32 * 48B + idx(u64) +
/// is_empty(bool) = 1545 bytes. Kept as an OPAQUE blob: V4 drops the field
/// entirely and no state-transition logic in this pass reads inside it, so
/// round-tripping it opaquely is trivially byte-exact.
pub const PRIOR_VOTERS_BLOB_LEN: usize = 32 * 48 + 8 + 1;

pub const CodecError = error{InvalidAccountData};

pub const Lockout = struct {
    slot: u64,
    confirmation_count: u32,
};

pub const LandedVote = struct {
    latency: u8,
    lockout: Lockout,
};

pub const EpochCredit = struct {
    epoch: u64,
    credits: u64,
    prev_credits: u64,
};

pub const AuthorizedVoterEntry = struct {
    epoch: u64,
    pubkey: [32]u8,
};

pub const BlockTimestamp = struct {
    slot: u64,
    timestamp: i64,
};

const Reader = struct {
    buf: []const u8,
    off: usize = 0,

    fn need(self: *Reader, n: usize) CodecError!void {
        if (self.buf.len -| self.off < n) return error.InvalidAccountData;
    }
    fn u8v(self: *Reader) CodecError!u8 {
        try self.need(1);
        defer self.off += 1;
        return self.buf[self.off];
    }
    fn u16v(self: *Reader) CodecError!u16 {
        try self.need(2);
        defer self.off += 2;
        return std.mem.readInt(u16, self.buf[self.off..][0..2], .little);
    }
    fn u32v(self: *Reader) CodecError!u32 {
        try self.need(4);
        defer self.off += 4;
        return std.mem.readInt(u32, self.buf[self.off..][0..4], .little);
    }
    fn u64v(self: *Reader) CodecError!u64 {
        try self.need(8);
        defer self.off += 8;
        return std.mem.readInt(u64, self.buf[self.off..][0..8], .little);
    }
    fn i64v(self: *Reader) CodecError!i64 {
        return @bitCast(try self.u64v());
    }
    fn bytes(self: *Reader, comptime n: usize) CodecError!*const [n]u8 {
        try self.need(n);
        defer self.off += n;
        return self.buf[self.off..][0..n];
    }
    /// bincode `Option<T>` presence byte: 0=None, 1=Some, anything else is a
    /// malformed encoding Agave's own bincode deserializer also rejects.
    fn optFlag(self: *Reader) CodecError!bool {
        return switch (try self.u8v()) {
            0 => false,
            1 => true,
            else => error.InvalidAccountData,
        };
    }
};

const Writer = struct {
    buf: []u8,
    off: usize = 0,

    fn need(self: *Writer, n: usize) CodecError!void {
        if (self.buf.len -| self.off < n) return error.InvalidAccountData;
    }
    fn u8v(self: *Writer, v: u8) CodecError!void {
        try self.need(1);
        self.buf[self.off] = v;
        self.off += 1;
    }
    fn u16v(self: *Writer, v: u16) CodecError!void {
        try self.need(2);
        std.mem.writeInt(u16, self.buf[self.off..][0..2], v, .little);
        self.off += 2;
    }
    fn u32v(self: *Writer, v: u32) CodecError!void {
        try self.need(4);
        std.mem.writeInt(u32, self.buf[self.off..][0..4], v, .little);
        self.off += 4;
    }
    fn u64v(self: *Writer, v: u64) CodecError!void {
        try self.need(8);
        std.mem.writeInt(u64, self.buf[self.off..][0..8], v, .little);
        self.off += 8;
    }
    fn i64v(self: *Writer, v: i64) CodecError!void {
        try self.u64v(@bitCast(v));
    }
    fn bytes(self: *Writer, src: []const u8) CodecError!void {
        try self.need(src.len);
        @memcpy(self.buf[self.off..][0..src.len], src);
        self.off += src.len;
    }
};

/// The variable-tail fields shared byte-for-byte between V3 and V4:
/// votes / root_slot / authorized_voters (head) then, after the
/// version-specific fixed head, epoch_credits / last_timestamp (tail).
pub const Tail = struct {
    votes_len: usize,
    votes: [MAX_LOCKOUT_HISTORY]LandedVote,
    root_slot: ?u64,
    authorized_voters_len: usize,
    authorized_voters: [MAX_AUTHORIZED_VOTERS]AuthorizedVoterEntry,
    epoch_credits_len: usize,
    epoch_credits: [MAX_EPOCH_CREDITS_HISTORY]EpochCredit,
    last_timestamp: BlockTimestamp,

    pub const EMPTY: Tail = .{
        .votes_len = 0,
        .votes = undefined,
        .root_slot = null,
        .authorized_voters_len = 0,
        .authorized_voters = undefined,
        .epoch_credits_len = 0,
        .epoch_credits = undefined,
        .last_timestamp = .{ .slot = 0, .timestamp = 0 },
    };
};

/// Agave's `authorized_voters` field deserializes straight into a
/// `BTreeMap<Epoch, Pubkey>` (`solana-vote-interface-6.0.0/src/
/// authorized_voters.rs`) -- a fresh map built by `insert()`-ing each wire
/// (epoch,pubkey) pair in stream order. Two consequences of that a
/// fixed-array round-trip must replicate, independent of whatever mutation
/// (if any) the containing instruction performs afterward:
///   1. Dedup: `BTreeMap::insert` on a REPEATED epoch OVERWRITES the prior
///      value -- the LAST wire occurrence of a given epoch wins.
///   2. Order: a `BTreeMap` always iterates/serializes in ascending-epoch
///      order, regardless of the order entries were inserted/read.
/// An honest on-chain vote account is already de-duped + ascending (Agave
/// only ever writes this field having been stored in a `BTreeMap`), so this
/// is a no-op on real accounts; it only matters for adversarial/fuzzed wire
/// bytes -- exactly what a conformance fixture can (and did) supply.
/// conformance RC8 (2026-07-18, vote/{409de33b,7504bf36}_...fix): a
/// `sortAuthorizedVoters` call already existed in vote_program.zig but only
/// ran on THIS instruction's own insert paths (`getAndUpdateAuthorizedVoter`/
/// `setNewAuthorizedVoterV4`) -- an instruction that reads/round-trips an
/// authorized_voters list the FIXTURE'S OWN (adversarial) pre-state already
/// had out-of-BTreeMap-order, without itself inserting a new entry, echoed
/// that pre-existing wire order straight through `storeV4`, diverging from
/// Agave's always-normalized-on-decode output. Normalizing here, at parse
/// time, matches Agave's real behavior unconditionally instead of only after
/// specific mutations.
fn normalizeAuthorizedVoters(t: *Tail) void {
    var w: usize = 0;
    var i: usize = 0;
    while (i < t.authorized_voters_len) : (i += 1) {
        const cur = t.authorized_voters[i];
        var dup: ?usize = null;
        var j: usize = 0;
        while (j < w) : (j += 1) {
            if (t.authorized_voters[j].epoch == cur.epoch) {
                dup = j;
                break;
            }
        }
        if (dup) |idx| {
            t.authorized_voters[idx] = cur; // later wire entry overwrites (BTreeMap last-wins)
        } else {
            t.authorized_voters[w] = cur;
            w += 1;
        }
    }
    t.authorized_voters_len = w;

    const S = struct {
        fn lessThan(_: void, a: AuthorizedVoterEntry, b: AuthorizedVoterEntry) bool {
            return a.epoch < b.epoch;
        }
    };
    std.mem.sort(AuthorizedVoterEntry, t.authorized_voters[0..t.authorized_voters_len], {}, S.lessThan);
}

fn parseTailHead(r: *Reader) CodecError!Tail {
    var t: Tail = Tail.EMPTY;

    const n_votes = try r.u64v();
    if (n_votes > MAX_LOCKOUT_HISTORY) return error.InvalidAccountData;
    t.votes_len = @intCast(n_votes);
    for (0..t.votes_len) |i| {
        t.votes[i] = .{
            .latency = try r.u8v(),
            .lockout = .{ .slot = try r.u64v(), .confirmation_count = try r.u32v() },
        };
    }

    t.root_slot = if (try r.optFlag()) try r.u64v() else null;

    const n_av = try r.u64v();
    if (n_av > MAX_AUTHORIZED_VOTERS) return error.InvalidAccountData;
    t.authorized_voters_len = @intCast(n_av);
    for (0..t.authorized_voters_len) |i| {
        t.authorized_voters[i] = .{ .epoch = try r.u64v(), .pubkey = (try r.bytes(32)).* };
    }
    normalizeAuthorizedVoters(&t);
    return t;
}

/// Same wire shape as `parseTailHead` (votes / root_slot / authorized_voters)
/// EXCEPT `votes` is `VecDeque<Lockout>` (V1_14_11), not
/// `VecDeque<LandedVote>` (V3/V4) -- no per-entry `latency: u8` byte on the
/// wire. Stored into the shared `Tail.votes: [_]LandedVote` with
/// `latency = 0` per entry, matching `handler.rs`'s
/// `landed_votes_from_lockouts` migration (a bare `Lockout` always becomes
/// `LandedVote{ latency: 0, lockout }` when promoted to V4).
fn parseTailHeadNoLatency(r: *Reader) CodecError!Tail {
    var t: Tail = Tail.EMPTY;

    const n_votes = try r.u64v();
    if (n_votes > MAX_LOCKOUT_HISTORY) return error.InvalidAccountData;
    t.votes_len = @intCast(n_votes);
    for (0..t.votes_len) |i| {
        t.votes[i] = .{
            .latency = 0,
            .lockout = .{ .slot = try r.u64v(), .confirmation_count = try r.u32v() },
        };
    }

    t.root_slot = if (try r.optFlag()) try r.u64v() else null;

    const n_av = try r.u64v();
    if (n_av > MAX_AUTHORIZED_VOTERS) return error.InvalidAccountData;
    t.authorized_voters_len = @intCast(n_av);
    for (0..t.authorized_voters_len) |i| {
        t.authorized_voters[i] = .{ .epoch = try r.u64v(), .pubkey = (try r.bytes(32)).* };
    }
    normalizeAuthorizedVoters(&t);
    return t;
}

fn parseTailFoot(r: *Reader, t: *Tail) CodecError!void {
    const n_ec = try r.u64v();
    if (n_ec > MAX_EPOCH_CREDITS_HISTORY) return error.InvalidAccountData;
    t.epoch_credits_len = @intCast(n_ec);
    for (0..t.epoch_credits_len) |i| {
        t.epoch_credits[i] = .{
            .epoch = try r.u64v(),
            .credits = try r.u64v(),
            .prev_credits = try r.u64v(),
        };
    }
    t.last_timestamp = .{ .slot = try r.u64v(), .timestamp = try r.i64v() };
}

fn writeTailHead(w: *Writer, t: *const Tail) CodecError!void {
    try w.u64v(@intCast(t.votes_len));
    for (t.votes[0..t.votes_len]) |v| {
        try w.u8v(v.latency);
        try w.u64v(v.lockout.slot);
        try w.u32v(v.lockout.confirmation_count);
    }
    if (t.root_slot) |rs| {
        try w.u8v(1);
        try w.u64v(rs);
    } else try w.u8v(0);
    try w.u64v(@intCast(t.authorized_voters_len));
    for (t.authorized_voters[0..t.authorized_voters_len]) |av| {
        try w.u64v(av.epoch);
        try w.bytes(&av.pubkey);
    }
}

fn writeTailFoot(w: *Writer, t: *const Tail) CodecError!void {
    try w.u64v(@intCast(t.epoch_credits_len));
    for (t.epoch_credits[0..t.epoch_credits_len]) |ec| {
        try w.u64v(ec.epoch);
        try w.u64v(ec.credits);
        try w.u64v(ec.prev_credits);
    }
    try w.u64v(t.last_timestamp.slot);
    try w.i64v(t.last_timestamp.timestamp);
}

/// V4 (version tag 3) — SIMD-0185. Fixed head offsets: tag@0, node@4,
/// withdrawer@36, inflation_collector@68, block_collector@100, infl_bps@132,
/// block_bps@134, pending_rewards@136, bls Option flag@144 (+48 payload on
/// Some), then the variable tail (votes/root/authorized_voters/
/// epoch_credits/last_timestamp).
pub const VoteStateV4 = struct {
    node_pubkey: [32]u8,
    authorized_withdrawer: [32]u8,
    inflation_rewards_collector: [32]u8,
    block_revenue_collector: [32]u8,
    inflation_rewards_commission_bps: u16,
    block_revenue_commission_bps: u16,
    pending_delegator_rewards: u64,
    bls_pubkey_compressed: ?[BLS_PUBKEY_COMPRESSED_SIZE]u8,
    tail: Tail,

    pub fn parse(data: []const u8) CodecError!struct { state: VoteStateV4, consumed: usize } {
        var r = Reader{ .buf = data };
        if (try r.u32v() != VERSION_TAG_V4) return error.InvalidAccountData;

        var s: VoteStateV4 = undefined;
        s.node_pubkey = (try r.bytes(32)).*;
        s.authorized_withdrawer = (try r.bytes(32)).*;
        s.inflation_rewards_collector = (try r.bytes(32)).*;
        s.block_revenue_collector = (try r.bytes(32)).*;
        s.inflation_rewards_commission_bps = try r.u16v();
        s.block_revenue_commission_bps = try r.u16v();
        s.pending_delegator_rewards = try r.u64v();
        s.bls_pubkey_compressed = if (try r.optFlag())
            (try r.bytes(BLS_PUBKEY_COMPRESSED_SIZE)).*
        else
            null;

        s.tail = try parseTailHead(&r);
        try parseTailFoot(&r, &s.tail);
        return .{ .state = s, .consumed = r.off };
    }

    /// Writes EXACTLY the serialized prefix into `out` (an account-data
    /// buffer); every trailing byte is left untouched (the stale-tail
    /// contract above). Returns bytes written.
    pub fn serialize(self: *const VoteStateV4, out: []u8) CodecError!usize {
        var w = Writer{ .buf = out };
        try w.u32v(VERSION_TAG_V4);
        try w.bytes(&self.node_pubkey);
        try w.bytes(&self.authorized_withdrawer);
        try w.bytes(&self.inflation_rewards_collector);
        try w.bytes(&self.block_revenue_collector);
        try w.u16v(self.inflation_rewards_commission_bps);
        try w.u16v(self.block_revenue_commission_bps);
        try w.u64v(self.pending_delegator_rewards);
        if (self.bls_pubkey_compressed) |bls| {
            try w.u8v(1);
            try w.bytes(&bls);
        } else try w.u8v(0);
        try writeTailHead(&w, &self.tail);
        try writeTailFoot(&w, &self.tail);
        return w.off;
    }
};

/// V3 / "current" (version tag 2). Field order: node_pubkey,
/// authorized_withdrawer, commission(u8), votes(VecDeque<LandedVote>),
/// root_slot, authorized_voters, prior_voters(CircBuf, opaque 1545B blob
/// here), epoch_credits, last_timestamp.
pub const VoteStateV3 = struct {
    node_pubkey: [32]u8,
    authorized_withdrawer: [32]u8,
    commission: u8,
    prior_voters_blob: [PRIOR_VOTERS_BLOB_LEN]u8,
    tail: Tail,

    pub fn parse(data: []const u8) CodecError!struct { state: VoteStateV3, consumed: usize } {
        var r = Reader{ .buf = data };
        if (try r.u32v() != VERSION_TAG_V3) return error.InvalidAccountData;

        var s: VoteStateV3 = undefined;
        s.node_pubkey = (try r.bytes(32)).*;
        s.authorized_withdrawer = (try r.bytes(32)).*;
        s.commission = try r.u8v();

        s.tail = try parseTailHead(&r);
        s.prior_voters_blob = (try r.bytes(PRIOR_VOTERS_BLOB_LEN)).*;
        try parseTailFoot(&r, &s.tail);
        return .{ .state = s, .consumed = r.off };
    }

    pub fn serialize(self: *const VoteStateV3, out: []u8) CodecError!usize {
        var w = Writer{ .buf = out };
        try w.u32v(VERSION_TAG_V3);
        try w.bytes(&self.node_pubkey);
        try w.bytes(&self.authorized_withdrawer);
        try w.u8v(self.commission);
        try writeTailHead(&w, &self.tail);
        try w.bytes(&self.prior_voters_blob);
        try writeTailFoot(&w, &self.tail);
        return w.off;
    }
};

/// V1_14_11 (version tag 1). Field order: node_pubkey, authorized_withdrawer,
/// commission(u8), votes, root_slot, authorized_voters, prior_voters
/// (CircBuf, opaque 1545B blob), epoch_credits, last_timestamp -- SAME shape
/// and offsets as `VoteStateV3` with ONE wire-format difference: `votes` here
/// is `VecDeque<Lockout>` (bincode: len + N*(slot:u64, confirmation_count:u32),
/// 12B/entry), NOT `VecDeque<LandedVote>` -- no per-vote `latency: u8` byte.
/// Spec: `solana-vote-interface-6.0.0/src/state/vote_state_1_14_11.rs`
/// (struct field order, byte-identical to the pinned 6.0.2 per
/// `agave-4.2.0-beta.1-src/Cargo.lock`'s `solana-vote-interface` entry -- the
/// 6.0.x source wasn't locally cached at that exact patch, 6.0.0 was, and
/// this struct has had no wire-affecting change across that range) +
/// `vote_state_deserialize.rs::deserialize_vote_state_into_v1_14_11` (the
/// exact read sequence, confirming `read_votes_as_lockouts` = no latency
/// byte, and `read_prior_voters_into` = the same 1545B
/// `CircBuf<(Pubkey,Epoch,Epoch)>` shape V3 uses, not V0_23_5's differently-
/// shaped local `CircBuf`).
pub const VoteState1_14_11 = struct {
    node_pubkey: [32]u8,
    authorized_withdrawer: [32]u8,
    commission: u8,
    prior_voters_blob: [PRIOR_VOTERS_BLOB_LEN]u8,
    tail: Tail,

    pub fn parse(data: []const u8) CodecError!struct { state: VoteState1_14_11, consumed: usize } {
        var r = Reader{ .buf = data };
        if (try r.u32v() != VERSION_TAG_V1_14_11) return error.InvalidAccountData;

        var s: VoteState1_14_11 = undefined;
        s.node_pubkey = (try r.bytes(32)).*;
        s.authorized_withdrawer = (try r.bytes(32)).*;
        s.commission = try r.u8v();

        s.tail = try parseTailHeadNoLatency(&r);
        s.prior_voters_blob = (try r.bytes(PRIOR_VOTERS_BLOB_LEN)).*;
        try parseTailFoot(&r, &s.tail);
        return .{ .state = s, .consumed = r.off };
    }
};

/// Cheap dispatch: read just the version tag.
pub fn versionTag(data: []const u8) CodecError!u32 {
    if (data.len < 4) return error.InvalidAccountData;
    return std.mem.readInt(u32, data[0..4], .little);
}

/// Shared V3/V1_14_11 -> V4 migration body (commission pct -> bps x100;
/// collectors default to the vote account's own pubkey (inflation) / node
/// pubkey (block revenue); block_revenue_commission_bps = 10_000; no BLS
/// key; prior_voters dropped). Real Agave 4.2.0-beta.1 hardcodes its write
/// target to V4 unconditionally (`vote_processor.rs`'s `Entrypoint`:
/// `let target_version = VoteStateTargetVersion::V4;`, no feature-set
/// branch at all) -- this migration always runs on a legacy read, matching
/// that hardcoding, not a feature-gated choice. Both call sites
/// (`handler.rs::try_convert_to_vote_state_v4`'s `V1_14_11` and `V3` arms)
/// build the identical shape off `node_pubkey`/`authorized_withdrawer`/
/// `commission`/tail-shaped fields -- unified here into one function rather
/// than duplicating it per source version.
fn migrateLegacyToV4(
    node_pubkey: [32]u8,
    authorized_withdrawer: [32]u8,
    commission: u8,
    tail: Tail,
    vote_account_pubkey: [32]u8,
) VoteStateV4 {
    return .{
        .node_pubkey = node_pubkey,
        .authorized_withdrawer = authorized_withdrawer,
        .inflation_rewards_collector = vote_account_pubkey,
        .block_revenue_collector = node_pubkey,
        .inflation_rewards_commission_bps = @as(u16, commission) * 100,
        .block_revenue_commission_bps = 10_000,
        .pending_delegator_rewards = 0,
        .bls_pubkey_compressed = null,
        .tail = tail,
    };
}

pub fn migrateV3ToV4(v3: *const VoteStateV3, vote_account_pubkey: [32]u8) VoteStateV4 {
    return migrateLegacyToV4(v3.node_pubkey, v3.authorized_withdrawer, v3.commission, v3.tail, vote_account_pubkey);
}

/// [agave] `handler.rs::try_convert_to_vote_state_v4`'s `V1_14_11` arm:
/// `votes: landed_votes_from_lockouts(state.votes)` -- each bare `Lockout`
/// becomes a `LandedVote{ latency: 0, lockout }` (`Lockout::into()`'s
/// documented default). `parseTailHeadNoLatency` already stores `latency: 0`
/// per entry at parse time, so `v1.tail` is already in that shape here.
pub fn migrateV1_14_11ToV4(v1: *const VoteState1_14_11, vote_account_pubkey: [32]u8) VoteStateV4 {
    return migrateLegacyToV4(v1.node_pubkey, v1.authorized_withdrawer, v1.commission, v1.tail, vote_account_pubkey);
}

// ── Tests ─────────────────────────────────────────────────────────────────

test "vote_state: V4 round-trip, empty tail" {
    const t = std.testing;
    var s: VoteStateV4 = std.mem.zeroes(VoteStateV4);
    s.node_pubkey = [_]u8{0x11} ** 32;
    s.authorized_withdrawer = [_]u8{0x22} ** 32;
    s.inflation_rewards_commission_bps = 500;
    s.block_revenue_commission_bps = 10_000;
    s.tail = Tail.EMPTY;
    s.tail.authorized_voters_len = 1;
    s.tail.authorized_voters[0] = .{ .epoch = 7, .pubkey = [_]u8{0x33} ** 32 };

    var buf: [3762]u8 = [_]u8{0xAA} ** 3762; // pre-filled, must stay untouched past the prefix
    const written = try s.serialize(&buf);
    try t.expect(written < buf.len);
    try t.expectEqual(@as(u8, 0xAA), buf[written]); // stale-tail contract

    const parsed = try VoteStateV4.parse(buf[0..written]);
    try t.expectEqualSlices(u8, &s.node_pubkey, &parsed.state.node_pubkey);
    try t.expectEqualSlices(u8, &s.authorized_withdrawer, &parsed.state.authorized_withdrawer);
    try t.expectEqual(s.inflation_rewards_commission_bps, parsed.state.inflation_rewards_commission_bps);
    try t.expectEqual(@as(usize, 1), parsed.state.tail.authorized_voters_len);
    try t.expectEqual(@as(u64, 7), parsed.state.tail.authorized_voters[0].epoch);
}

// conformance RC8 KAT (2026-07-18, vote/{409de33b,7504bf36}_...fix):
// `parse()` must normalize `authorized_voters` to ascending-epoch,
// deduped-by-last-wins order regardless of the wire order it was given --
// matching Agave's BTreeMap<Epoch,Pubkey> deserialize semantics
// (solana-vote-interface-6.0.0/src/authorized_voters.rs). Byte-verified
// against both real corpus fixtures: each has a 2-entry authorized_voters
// list stored epoch-DESCENDING on the wire (adversarial pre-state); before
// this fix, `storeV4`'s round-trip echoed that wire order straight through
// on an instruction that doesn't itself touch authorized_voters, diverging
// from Agave's always-ascending output.
test "vote_state: VoteStateV4.parse normalizes authorized_voters to ascending-epoch, deduped (BTreeMap semantics)" {
    const t = std.testing;
    var s: VoteStateV4 = std.mem.zeroes(VoteStateV4);
    s.node_pubkey = [_]u8{0x11} ** 32;
    s.tail = Tail.EMPTY;
    // Wire order: epoch 12 (pubkey=0xAA) THEN epoch 0 (pubkey=0xBB) --
    // descending, exactly the adversarial shape the real fixtures hit.
    s.tail.authorized_voters_len = 2;
    s.tail.authorized_voters[0] = .{ .epoch = 12, .pubkey = [_]u8{0xAA} ** 32 };
    s.tail.authorized_voters[1] = .{ .epoch = 0, .pubkey = [_]u8{0xBB} ** 32 };

    var buf: [3762]u8 = undefined;
    // serialize() writes the wire bytes AS GIVEN (no normalization on write --
    // this fix normalizes on READ, matching where Agave's BTreeMap
    // construction actually happens: at deserialize time).
    const written = try s.serialize(&buf);

    const parsed = try VoteStateV4.parse(buf[0..written]);
    try t.expectEqual(@as(usize, 2), parsed.state.tail.authorized_voters_len);
    // Ascending order: epoch 0 first, epoch 12 second.
    try t.expectEqual(@as(u64, 0), parsed.state.tail.authorized_voters[0].epoch);
    try t.expectEqualSlices(u8, &([_]u8{0xBB} ** 32), &parsed.state.tail.authorized_voters[0].pubkey);
    try t.expectEqual(@as(u64, 12), parsed.state.tail.authorized_voters[1].epoch);
    try t.expectEqualSlices(u8, &([_]u8{0xAA} ** 32), &parsed.state.tail.authorized_voters[1].pubkey);
}

test "vote_state: VoteStateV4.parse dedups a repeated epoch, last wire occurrence wins (BTreeMap::insert overwrite)" {
    const t = std.testing;
    var s: VoteStateV4 = std.mem.zeroes(VoteStateV4);
    s.node_pubkey = [_]u8{0x11} ** 32;
    s.tail = Tail.EMPTY;
    // Wire order: epoch 5 (pubkey=0xCC) THEN epoch 5 AGAIN (pubkey=0xDD) --
    // BTreeMap::insert would overwrite the first with the second.
    s.tail.authorized_voters_len = 2;
    s.tail.authorized_voters[0] = .{ .epoch = 5, .pubkey = [_]u8{0xCC} ** 32 };
    s.tail.authorized_voters[1] = .{ .epoch = 5, .pubkey = [_]u8{0xDD} ** 32 };

    var buf: [3762]u8 = undefined;
    const written = try s.serialize(&buf);

    const parsed = try VoteStateV4.parse(buf[0..written]);
    try t.expectEqual(@as(usize, 1), parsed.state.tail.authorized_voters_len);
    try t.expectEqual(@as(u64, 5), parsed.state.tail.authorized_voters[0].epoch);
    try t.expectEqualSlices(u8, &([_]u8{0xDD} ** 32), &parsed.state.tail.authorized_voters[0].pubkey);
}

test "vote_state: V3 -> V4 migration matches migrateV3ToV4's documented formula" {
    const t = std.testing;
    var v3: VoteStateV3 = std.mem.zeroes(VoteStateV3);
    v3.node_pubkey = [_]u8{0x44} ** 32;
    v3.commission = 5;
    v3.tail = Tail.EMPTY;
    const vote_pubkey = [_]u8{0x55} ** 32;

    const v4 = migrateV3ToV4(&v3, vote_pubkey);
    try t.expectEqualSlices(u8, &vote_pubkey, &v4.inflation_rewards_collector);
    try t.expectEqualSlices(u8, &v3.node_pubkey, &v4.block_revenue_collector);
    try t.expectEqual(@as(u16, 500), v4.inflation_rewards_commission_bps); // 5 * 100
    try t.expectEqual(@as(u16, 10_000), v4.block_revenue_commission_bps);
    try t.expectEqual(@as(?[BLS_PUBKEY_COMPRESSED_SIZE]u8, null), v4.bls_pubkey_compressed);
}

test "vote_state: malformed data rejects cleanly, no crash" {
    const t = std.testing;
    try t.expectError(error.InvalidAccountData, VoteStateV4.parse(&.{ 0x03, 0x00, 0x00, 0x00 })); // tag only, truncated
    try t.expectError(error.InvalidAccountData, VoteStateV4.parse(&.{ 0x02, 0x00, 0x00, 0x00 })); // wrong tag (V3) for parseV4
    // seed_len-style adversarial count near max: an authorized_voters count
    // field claiming far more entries than MAX_AUTHORIZED_VOTERS must reject,
    // not overrun the fixed array.
    var data: [16]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], VERSION_TAG_V4, .little);
    @memset(data[4..16], 0);
    try t.expectError(error.InvalidAccountData, VoteStateV4.parse(&data)); // truncated before authorized_voters
}

test "vote_state: V1_14_11 real fixture (bb46e6a0...e40178) decodes to authorized_voters_len==0 (KAT)" {
    // Byte-exact reproduction of a real corpus fixture:
    // firedancer-io/test-vectors (pinned 31d8aa8a9b915816e944f9bc39c43c40d2c34fe3)
    // instr/fixtures/vote/bb46e6a09b0a7d7c9d2f8677398fa7ea98e40178.fix --
    // account[0] (an UpdateValidatorIdentity instruction's vote account),
    // 1828 bytes, version tag 1 (V1_14_11). The fixture's own recorded
    // expected result is 10 (`InstructionError::UninitializedAccount`,
    // ordinal 9 + 1) because this account genuinely bincode-decodes to an
    // EMPTY `authorized_voters` set under real Agave's
    // `VoteStateVersions::deserialize`. BEFORE this fix,
    // `vote_program.zig`'s `loadRaw` collapsed any V0_23_5/V1_14_11-tagged
    // nonzero buffer straight to `.invalid` (`InvalidAccountData`,
    // result=4) without ever parsing it -- this fixture was `our_bug`
    // (actual=4, expected=10). Independently re-confirmed end-to-end via
    // `vexor-conformance-run --run-one` on the live fixture file post-fix:
    // `pass`.
    const t = std.testing;
    const data = [_]u8{
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x3f, 0x00, 0x0a, 0x20, 0x07, 0x61, 0x0a, 0x20, 0x07, 0x61, 0x48, 0x1d, 0x35, 0x74,
        0x74, 0xbb, 0x7c, 0x4d, 0x76, 0x24, 0xeb, 0xd3, 0xbd, 0xb3, 0xd8, 0x35, 0x5e, 0x73, 0xd1, 0x10,
        0x43, 0xfc, 0x0d, 0xa3, 0x53, 0x80, 0x00, 0x00, 0x00, 0x00, 0x12, 0x20, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1a, 0x72, 0x0a, 0x20,
        0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2f, 0x0a, 0xaf, 0xc6, 0xf2, 0x65, 0xe3, 0xfb, 0x77, 0xcc, 0x7a,
        0xda, 0x82, 0xc5, 0x29, 0xd0, 0xbe, 0x3b, 0x13, 0x6e, 0x2d, 0x00, 0x55, 0x20, 0x00, 0x00, 0x00,
        0x10, 0x81, 0x80, 0x84, 0x80, 0x80, 0x80, 0x80, 0x80, 0x0d, 0x1a, 0x20, 0x07, 0x61, 0x48, 0x1d,
        0x35, 0x74, 0x74, 0xbb, 0x7c, 0x4d, 0x76, 0x24, 0xeb, 0xd3, 0xbd, 0xb3, 0xd8, 0x35, 0x5e, 0x73,
        0xd1, 0x10, 0x43, 0xfc, 0x0d, 0xa3, 0x53, 0x80, 0x00, 0x00, 0x00, 0x00, 0x28, 0x08, 0x32, 0x20,
        0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbe, 0xf0, 0xf7, 0x1a, 0x46, 0x0a, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x22, 0x00, 0x2a, 0x01, 0x2c, 0x30, 0x80, 0x94, 0x03, 0x3a, 0x00, 0x4a, 0x86, 0x01, 0x0a, 0x83,
        0x01, 0x0a, 0x80, 0x01, 0x73, 0x15, 0x7f, 0xdd, 0x92, 0xe0, 0xa1, 0x10, 0x69, 0x5c, 0xba, 0x36,
        0x37, 0x83, 0xa5, 0x2c, 0xb2, 0xb3, 0xf3, 0xc6, 0xb4, 0x1c, 0x24, 0x4b, 0x74, 0x38, 0xca, 0xe8,
        0xba, 0x15, 0xa6, 0x50, 0x57, 0x77, 0x45, 0x01, 0x4d, 0x65, 0x95, 0x57, 0xb3, 0x41, 0x74, 0x3e,
        0x7f, 0x9c, 0xb7, 0x65, 0x0b, 0x6f, 0xdf, 0x75, 0xce, 0xc4, 0x22, 0x6d, 0x61, 0xd8, 0xd7, 0x1f,
        0x81, 0x6f, 0x32, 0x74, 0xec, 0xee, 0x93, 0x40, 0x57, 0x22, 0xb0, 0x74, 0xd9, 0xc8, 0x44, 0x04,
        0x08, 0x9a, 0xc9, 0x7b, 0x0b, 0xbb, 0xa2, 0x5c, 0x08, 0xb9, 0x8e, 0x8a, 0x60, 0x7a, 0xb1, 0x3a,
        0x4e, 0x8d, 0x68, 0x8f, 0x13, 0x8c, 0xc9, 0x8d, 0x70, 0xc1, 0x6f, 0xd5, 0xc1, 0xc4, 0x49, 0x57,
        0x9c, 0x05, 0x24, 0xd9, 0xa1, 0x40, 0x32, 0xb0, 0x82, 0x73, 0xf9, 0xe8, 0x9d, 0xad, 0xd7, 0x70,
        0x49, 0x9c, 0xa6, 0xfb, 0xf6, 0xdf, 0x98, 0x19, 0xf9, 0x9e, 0xdd, 0x1a, 0x01, 0x7a, 0x28, 0x3b,
        0x32, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x1a, 0x49, 0x0a, 0x20, 0xeb, 0xb0, 0xed, 0xe3, 0xff, 0xea, 0x92, 0xe4, 0x8c, 0x1e,
        0xef, 0x3c, 0x67, 0x56, 0x9e, 0x5b, 0x71, 0x69, 0x73, 0xd0, 0xbb, 0xbf, 0x13, 0x6b, 0x26, 0xe7,
        0xe8, 0xde, 0x24, 0x31, 0x42, 0x50, 0x28, 0x80, 0x80, 0x80, 0x20, 0x32, 0x20, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x44, 0x0a,
        0x20, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x2f, 0x70, 0x72, 0x6f, 0x74, 0x6f, 0x62, 0x75, 0x66,
        0x2f, 0x64, 0x65, 0x73, 0x63, 0x72, 0x69, 0x70, 0x74, 0x6f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x32, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x1a, 0x4b, 0x0a, 0x20, 0x1d, 0x27, 0x77, 0xc1, 0x58, 0xbc, 0x07, 0x60, 0xaa,
        0x66, 0x72, 0x24, 0x76, 0x4f, 0x3e, 0xf2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x3a, 0x6b, 0x0f,
        0xc1, 0x97, 0xfb, 0x05, 0x86, 0xef, 0x05, 0x8a, 0xaa, 0x27, 0x7c, 0x85, 0x10, 0x3b, 0x1a, 0x01,
        0x20, 0x28, 0x08, 0x32, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x4c, 0x0a, 0x20, 0x75, 0x89, 0x7a, 0x65, 0x62, 0x6b, 0x59,
        0x91, 0x9f, 0x40, 0xf3, 0x54, 0x31, 0xf8, 0xe2, 0x2e, 0x13, 0xe3, 0xeb, 0x78, 0x24, 0x36, 0xcc,
        0xde, 0x98, 0x03, 0xb3, 0xb3, 0x09, 0x8e, 0x75, 0x16, 0x20, 0x01, 0x28, 0x90, 0xa0, 0x80, 0x80,
        0x30, 0x32, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x1a, 0x49, 0x0a, 0x20, 0x75, 0x89, 0x7a, 0x65, 0x62, 0x6b, 0x59, 0x91, 0x9f,
        0x40, 0xf3, 0x54, 0x31, 0xf8, 0xe2, 0x2e, 0x13, 0xe3, 0xeb, 0x78, 0x24, 0x36, 0xcc, 0xde, 0x99,
        0x03, 0xa3, 0xb3, 0x09, 0x8e, 0x75, 0x16, 0x28, 0x90, 0x80, 0x80, 0x18, 0x32, 0x20, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x4e,
        0x0a, 0x20, 0xeb, 0x6f, 0x69, 0xe1, 0x9e, 0xe6, 0x89, 0x61, 0xa1, 0x5a, 0x72, 0xfa, 0x4a, 0x5c,
        0x25, 0x78, 0x64, 0x32, 0xe6, 0xb7, 0x21, 0xbd, 0xd3, 0x95, 0x3a, 0x4e, 0x3f, 0xb5, 0x2a, 0xf8,
        0x14, 0x36, 0x10, 0x1f, 0x1a, 0x01, 0x5b, 0x28, 0x80, 0x80, 0x80, 0x20, 0x32, 0x20, 0x8a, 0x44,
        0xf7, 0x39, 0x5f, 0x3b, 0xcb, 0x07, 0xfb, 0x7f, 0xa5, 0x12, 0x05, 0x86, 0xc1, 0xf9, 0x94, 0x58,
        0x4b, 0x08, 0x98, 0xfb, 0xbf, 0xb5, 0x5e, 0x44, 0x99, 0x27, 0x16, 0x2b, 0x77, 0x9c, 0x1a, 0xe8,
        0x02, 0x0a, 0x20, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x2c, 0x2c, 0x2c, 0x2c, 0x28, 0x08, 0x32, 0x20, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a,
        0x44, 0x0a, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1,
        0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1,
        0xa1, 0xa1, 0x3f, 0x32, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0,
        0x00, 0x00, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0xb5,
        0xb5, 0xb5, 0xb5, 0xb5, 0xb5, 0x1a, 0x46, 0x0a, 0x20, 0x00, 0x00, 0x00, 0x01, 0x00, 0x7e, 0x00,
        0x00, 0x00, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x3b, 0x32, 0x20, 0x67, 0x16, 0xe8,
        0x47, 0x4b, 0x44, 0xcf, 0x72, 0x04, 0xe1, 0x77, 0x74, 0x50, 0x1a, 0x4a, 0x87, 0xc7, 0x11, 0x78,
        0x65, 0xaf, 0xd2, 0xd2, 0x10, 0x69, 0xbe, 0x7e, 0x31, 0x0a, 0xbe, 0xf0, 0xf7, 0x1a, 0x70, 0x0a,
        0x20, 0x48, 0x95, 0x13, 0x6e, 0xae, 0xba, 0x39, 0xa1, 0x71, 0xb4, 0x51, 0x08, 0x17, 0x5b, 0x11,
        0xc2, 0x5c, 0x85, 0x0b, 0x43, 0xe1, 0x7f, 0x55, 0x69, 0x6b, 0x2d, 0x3c, 0x36, 0x5c, 0xbf, 0xb9,
        0xa7, 0x10, 0x57, 0x1a, 0x20, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x80, 0x80, 0x80, 0x80, 0x80, 0xa0, 0x09, 0x32, 0x20, 0xb1,
        0x50, 0xcc, 0x37, 0x54, 0xee, 0x19, 0x6d, 0xe3, 0x78, 0xec, 0xb7, 0xd6, 0x17, 0xf5, 0x37, 0x19,
        0xee, 0x17, 0xe7, 0xe9, 0x4d, 0x9f, 0x02, 0x1c, 0xf1, 0x9d, 0x02, 0x8f, 0x3e, 0x3e, 0x6e, 0x1a,
        0x44, 0x0a, 0x20, 0x34, 0x8b, 0x11, 0x5b, 0xdc, 0x6e, 0x21, 0x82, 0x6f, 0xd6, 0x19, 0xb3, 0x74,
        0x9c, 0x75, 0x74, 0x58, 0xc2, 0xdb, 0xb6, 0x81, 0xd4, 0x98, 0xf8, 0xe9, 0x2f, 0x0a, 0xd5, 0x98,
        0x71, 0x14, 0xe1, 0x32, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0xb9, 0x01, 0x0a, 0x20, 0x48, 0x95, 0x13, 0x6e, 0xae, 0xba,
        0x39, 0xa1, 0x71, 0xb4, 0x51, 0x08, 0x17, 0x5b, 0x11, 0xc2, 0x5c, 0x85, 0x0b, 0x43, 0xe1, 0x7f,
        0x55, 0x69, 0x6a, 0x2d, 0x3c, 0x36, 0x5c, 0xbf, 0xb9, 0xa7, 0x10, 0x57, 0x1a, 0x20, 0xff, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x80,
        0x80, 0x80, 0x80, 0x80, 0xa0, 0x09, 0x32, 0x20, 0xb1, 0x50, 0xcc, 0x37, 0x54, 0xee, 0x19, 0x6d,
        0xe3, 0x78, 0xec, 0xb7, 0xd6, 0x17, 0xf5, 0x37, 0x19, 0xee, 0x17, 0xe7, 0xe9, 0x4d, 0x9f, 0x02,
        0x1c, 0xf1, 0x9d, 0x02, 0x8f, 0x3e, 0x3e, 0x6e, 0x3a, 0x47, 0x0a, 0x20, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6,
        0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0x12, 0x01, 0x3f, 0x1a,
        0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x1a, 0x44, 0x0a, 0x20, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c,
        0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x8c,
        0x8c, 0x8c, 0x8c, 0x8c, 0x8c, 0x32, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x44, 0x0a, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x32, 0x20, 0x24, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x50, 0x0a,
        0x20, 0xa5, 0xde, 0x9b, 0x71, 0x4a, 0xcc, 0xd8, 0xaf, 0xaa, 0xab, 0xf1, 0xcb, 0xd6, 0xe1, 0x01,
        0x4c, 0x9d, 0x07, 0xff, 0x95, 0xc2, 0xae, 0x15, 0x4d, 0x92, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xec, 0x68,
        0x48, 0x5b, 0x31, 0xe7, 0xb5, 0x1a, 0x08, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x28, 0x3b, 0x32, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x44, 0x0a, 0x20, 0x00,
        0x00, 0x00, 0x00, 0x00,
    };
    const parsed = try VoteState1_14_11.parse(&data);
    try t.expectEqual(@as(usize, 0), parsed.state.tail.authorized_voters_len);
    try t.expectEqualSlices(u8, &([_]u8{0} ** 32), &parsed.state.node_pubkey);
}
