//! Vexor BPF2 — M9: Vote native builtin program.
//!
//! ── Spec source ───────────────────────────────────────────────────────────
//!   • agave-4.2.0-beta.1 (cluster-majority anchor, re-verified directly for
//!     this pass — NOT carried forward from an older read): `programs/vote/
//!     src/vote_processor.rs` (dispatch match, ~lines 106-330) +
//!     `programs/vote/src/vote_state/mod.rs` (`authorize`:686-767,
//!     `update_validator_identity`:770-794, `update_commission`:797-825,
//!     `withdraw`:1063-1129, `initialize_account`:1191-1209) +
//!     `programs/vote/src/vote_state/handler.rs` (`VoteStateTargetVersion`,
//!     always `V4` — hardcoded unconditionally at the entrypoint, NOT
//!     feature-gated in 4.2).
//!   • sig: src/runtime/program/vote/{execute.zig,instruction.zig,
//!     state.zig,state_v4.zig}
//!   • Vexor's own prior work: `/home/davidb/vexor-deploy-fec-sp2m1/src/
//!     vex_svm/voteforge/vote_instructions.zig` (VOTEFORGE Stage 3+5, the
//!     production, live-deployed, KAT-verified vote executor) is the
//!     reference architecture for the 8 administrative instructions ported
//!     below, per the conformance M4 task brief's explicit "port/mirror
//!     voteforge's logic into zbpf" guidance (Vexor's own code unified
//!     across two trees, re-derived against the primary Agave source
//!     voteforge itself cites — spot-re-verified against 4.2.0-beta.1
//!     directly in this pass, not just carried forward — with account
//!     access rewritten against zbpf's own `AccountView`/`InvokeContext`
//!     instead of voteforge's `aio.AccountTable`/`Borrow` abstraction).
//!   • Vexor V1 reference (DO NOT MUTATE):
//!     src/vex_svm/native/{vote_program.zig,vote_state_serde.zig,
//!     vote_codec.zig,vote_v2.zig}
//!
//! ── Port status (conformance M4 pass) ─────────────────────────────────────
//! The bincode tag set (`VoteInstruction`, `solana-vote-interface`
//! `instruction.rs:35-239`):
//!     0  InitializeAccount(VoteInit)                             DONE (M4)
//!     1  Authorize(Pubkey, VoteAuthorize)                        DONE (M4)
//!     2  Vote(Vote)                                              pending
//!     3  Withdraw(u64)                                           DONE (M4)
//!     4  UpdateValidatorIdentity                                 DONE (M4)
//!     5  UpdateCommission(u8)                                    DONE (M4)
//!     6  VoteSwitch(Vote, Hash)                                  pending
//!     7  AuthorizeChecked(VoteAuthorize)                         DONE (M4)
//!     8  UpdateVoteState(VoteStateUpdate)                        pending
//!     9  UpdateVoteStateSwitch(VoteStateUpdate, Hash)            pending
//!    10  AuthorizeWithSeed                                       DONE (M4)
//!    11  AuthorizeCheckedWithSeed                                DONE (M4)
//!    12  CompactUpdateVoteState(VoteStateUpdate)                 pending
//!    13  CompactUpdateVoteStateSwitch(VoteStateUpdate, Hash)     pending
//!    14  TowerSync(TowerSync)                                    pending
//!    15  TowerSyncSwitch(TowerSync, Hash)                        pending
//!    16  InitializeAccountV2(VoteInitV2)                         pending (SIMD-0464, 0 fixtures in corpus)
//!    17  UpdateCommissionBps(u8)                                 pending (SIMD-0291, 0 fixtures)
//!    18  UpdateCommissionCollector                                pending (SIMD-0232, 0 fixtures)
//!    19  DepositDelegatorRewards                                 pending (SIMD-0123, 0 fixtures)
//!
//! The "administrative" cluster (0,1,3,4,5,7,10,11 — no SlotHashes/tower-BFT
//! lockout-credit machinery needed, only Clock/Rent/EpochSchedule) landed
//! this pass: `vexor-conformance` M4's fixture survey (decoded ALL 8,486
//! `vote/` corpus fixtures directly, not sampled) found these 8 tags account
//! for ~2,625 of the ~4,525 `VariantPending`-known-gap fixtures. The
//! remaining "voting state machine" cluster (Vote/VoteSwitch/UpdateVoteState
//! (+Switch)/CompactUpdateVoteState(+Switch)/TowerSync(+Switch), tags
//! 2,6,8,9,12,13,14,15, ~2,093 fixtures) needs SlotHashes sysvar threading
//! plus the lockout/credit state machine (`vote_state/mod.rs`'s
//! `process_vote`/`process_new_vote_state`/`check_and_filter_proposed_vote_
//! state`) and remains a follow-up (voteforge's own `processVote`/
//! `processTowerSync` family, lines ~1143-1491, is the reference for
//! whoever picks it up next — a substantially heavier lift, correctly
//! phased out of this pass per its own "one administrative instruction
//! end-to-end before scaling" de-risking guidance).
//!
//! ── SIMD inventory (feature gates this pass threads) ──────────────────────
//!   • SIMD-0185 (vote_state_v4) — the write target is HARDCODED V4 in
//!     4.2.0-beta.1 (`vote_processor.rs`'s `Entrypoint`: `let target_version
//!     = VoteStateTargetVersion::V4;`, no feature-set branch at all). This
//!     is NOT a runtime gate this file needs to check — a V3-tagged account
//!     is transparently migrated to V4 in memory on every read
//!     (`vote_state.migrateV3ToV4`) and every successful write persists V4
//!     unconditionally, matching real Agave exactly.
//!   • SIMD-0232 (custom_commission_collector) — gates
//!     `updateValidatorIdentity`'s automatic `block_revenue_collector` sync
//!     (active: independent; inactive: force-synced to the new node
//!     pubkey). Threaded via `InvokeContext.vote_custom_commission_
//!     collector_active` (see invoke_ctx.zig doc comment), set by the
//!     conformance harness from the fixture's own FeatureSet — mirrors the
//!     M2.2 `create_account_allow_prefund_active` precedent exactly.
//!   • SIMD-0249 (delay_commission_updates) — disables `updateCommission`'s
//!     epoch-midpoint throttle rule entirely when active. Threaded via
//!     `InvokeContext.vote_delay_commission_updates_active`.
//!   • SIMD-0387 (bls_pubkey_management_in_vote_account) — gates the
//!     `VoterWithBls` authorize arm (real BLS proof-of-possession
//!     verification is NOT implemented in this pass — 0 corpus fixtures
//!     observed exercising it; the gate-inactive early-reject path, which
//!     IS what every observed fixture exercises, is implemented and
//!     correct). Threaded via `InvokeContext.vote_bls_pubkey_management_
//!     active`.
//!   • SIMD-0337 (handover markers + DATA_COMPLETE_SHRED placement) —
//!     unchanged from the pre-M4 header note: does not touch the Vote
//!     program.
//!   • SIMD-0033 (Timely-Vote-Credit) — affects credit-earning math inside
//!     the voting-state-machine cluster this pass does not implement.
//!
//! ── fix_ledger anchors ────────────────────────────────────────────────────
//!   • vex-058 — vote handlers MUST read EpochSchedule + Clock via
//!     ctx.sysvar_cache; never hardcode 0. Followed here: every admin
//!     handler below reads Clock/Rent/EpochSchedule from
//!     `ctx.sysvar_cache.get*()`, never a hardcoded default.
//!   • vex-039 (executeBpfProgram-owner-bug) — vote account owner is read
//!     from AccountView.owner, never inferred. Unchanged (pre-existing).
//!
//! ── Known, disclosed approximation (this pass) ────────────────────────────
//! Real Agave's dispatch layer validates that the specific ACCOUNT supplied
//! at a sysvar-account-check position (e.g. Clock at index 1 for Authorize)
//! really is the canonical sysvar account (`get_sysvar_with_account_check`).
//! This file reads EpochSchedule directly from `ctx.sysvar_cache` without
//! that positional identity check — the SAME simplification
//! `stake_program.zig`'s existing `ctx.sysvar_cache.getRent()` call sites
//! already make (this is not a new shortcut invented for Vote), and
//! `updateCommission`/`withdraw`/`initializeAccountV2` are correct to do
//! this: real Agave's own `vote_processor.rs` reads their Clock/Rent (and,
//! for `updateCommission`, EpochSchedule) straight from `sysvar_cache` too
//! (no account-check variant used for those dispatch arms — verified
//! directly, not assumed). `InitializeAccount` (tag 0, non-V2) is the ONE
//! administrative arm that DOES use the account-check variant for both its
//! sysvars — see the "InitializeAccount positional Rent/Clock check" fix
//! note below for why this was a real gap, not covered by this paragraph.
//!
//! InitializeAccount positional Rent/Clock check (2026-07-18): real Agave's
//! `InitializeAccount` arm (`vote_processor.rs:131-139`) is `let rent =
//! get_sysvar_with_account_check::rent(..., 1)?;` THEN the rent-exemption
//! check, THEN `let clock = get_sysvar_with_account_check::clock(..., 2)?;`
//! — i.e. Rent at instruction-account position 1 and Clock at position 2
//! are BOTH identity-checked against the real sysvar id, and a mismatch at
//! either position raises `InstructionError::InvalidArgument` BEFORE the
//! vote account's own data is ever touched (the rent-exemption check and
//! the tag/`AccountAlreadyInitialized` decode both come after). This file
//! previously pulled Rent/Clock straight from `ctx.sysvar_cache` with no
//! positional check at all, so a fixture with the wrong account at position
//! 1 or 2 fell through to the data-length/decode checks and wrongly
//! surfaced `InvalidAccountData` instead of `InvalidArgument`. Fixed via
//! `checkSysvarAccountAt` (the same helper `checkClockSysvarAccount` below
//! is now built on), called at position 1 (Rent) before the rent-exemption
//! check and at position 2 (Clock) before the tag/decode checks, matching
//! Agave's exact ordering. Target fixtures (all previously `our_bug`,
//! `InvalidAccountData` vs. expected `InvalidArgument`): `vote/
//! 84576eb8a7d3dff4face276a382454cf9b89cd7e_3247128.fix`, `vote/
//! d731b8c1e9926ca1d533f3a89d47ccd3457082d5_3247128.fix`, `vote/
//! 5828775fcfa2164fe392921fd6dbe1a7473f4207_3247128.fix`, `vote/
//! 02e8c3afcf445e827df8da8d22f5cae1a0de4bbe.fix`.
//!
//! Withdraw/AuthorizeWithSeed upfront account-count guard (2026-07-18): real
//! Agave's `Withdraw` arm calls `instruction_context.check_number_of_
//! instruction_accounts(2)?` (`vote_processor.rs:293`) and the
//! `AuthorizeWithSeed` arm calls the same check with `3`
//! (`vote_processor.rs:155-156`) — BOTH before touching the vote account's
//! own state (Withdraw) or running the Clock-account check
//! (AuthorizeWithSeed). A too-short account list raises
//! `InstructionError::MissingAccount` immediately. This file's `withdraw`
//! previously decoded the vote account's state first (surfacing
//! `InvalidAccountData` on a too-short list whose lone account happens not
//! to parse as a valid V1/V3/V4 tag) and `authorizeWithSeed` previously ran
//! `checkClockSysvarAccount` first (surfacing `InvalidArgument` whenever
//! position 1 exists but isn't really Clock, even with fewer than 3
//! accounts total — Agave never reaches the Clock check in that case,
//! having already failed on the count). Fixed by adding an explicit
//! `frame.account_indices.len < N` guard (mapped by
//! `vexor-conformance/native_error_map.zig`'s existing `NotEnoughAccounts`
//! suffix entry to `InstructionError::MissingAccount`, ordinal 32 / wire
//! result 33) at the top of both functions, and defensively at the top of
//! `authorizeCheckedWithSeed` too (`vote_processor.rs:170`'s
//! `check_number_of_instruction_accounts(4)`, even though this file's
//! existing `accountAt(ctx, frame, 3)` bounds check already enforced the
//! same >=4 requirement as its very first operation — the explicit guard
//! makes that ordering guarantee visible at the call site instead of
//! implicit in a position-3 accessor). Target fixtures: `vote/
//! 6e8f25cb8fb8df2e385a8786537e5ef532e6a7ab_3157971.fix` (Withdraw, <2
//! accounts), `vote/b3c2ecb3674162469ba4aa8ab17c0d1d224ded86.fix`
//! (AuthorizeWithSeed, <3 accounts).
//!
//! Conformance cluster fix (garbage-tag-authorize-checkorder, 2026-07-18):
//! the four Authorize* variants are DIFFERENT — real Agave calls
//! `get_sysvar_with_account_check::clock` (`sysvar_cache.rs:287-306`) for
//! all four (`vote_processor.rs`: Authorize:142-143, AuthorizeChecked:
//! 321-322, AuthorizeWithSeed/AuthorizeCheckedWithSeed via
//! `process_authorize_with_seed_instruction`:36), and — critically — this
//! check runs BEFORE the vote account's own state is ever deserialized
//! (`vote_state::authorize`'s `get_vote_state_handler_checked` call is
//! reached only afterward). This file previously called the bare
//! `getClock`/`ctx.sysvar_cache.getClock()` for Authorize too, with no
//! positional check and AFTER `loadV4Checked` — so a fixture with both an
//! adversarial/garbage vote-account tag AND a wrong account at the Clock
//! position always surfaced `InvalidAccountData` (from the tag) and never
//! reached the `InvalidArgument` (from the mismatched Clock account) real
//! Agave returns. Fixed for all four Authorize* entrypoints below via
//! `checkClockSysvarAccount`, called before any vote-state load, matching
//! Agave's exact per-variant ordering (see each `pub fn authorize*`'s own
//! doc comment for the citation of ITS specific order).

const std = @import("std");
const ic = @import("../invoke_ctx.zig");
const svc = @import("../sysvar_cache.zig");
const InvokeContext = ic.InvokeContext;
const Pubkey32 = ic.Pubkey32;
const AccountView = ic.AccountView;
const trace = @import("mod.zig").trace;
const VOTE_PROGRAM_ID = @import("mod.zig").VOTE_PROGRAM_ID;
const vstate = @import("vote_state.zig");

pub const COMPUTE_UNITS: u64 = 2_100; // agave-4.2.0-beta.1 vote_processor.rs DEFAULT_COMPUTE_UNITS (re-verified this pass, unchanged)

/// [agave] `solana-vote-interface-6.0.0/src/error.rs` `VoteError` —
/// implicit declaration-order ordinals 0-20 (cross-checked against
/// voteforge's own `VoteError` enum, which cites the same crate). Only the
/// three variants the administrative cluster can actually raise are named
/// here as Zig errors (`Custom(n)` wrapping is done by
/// `vexor-conformance/native_error_map.zig`'s table, not this file — same
/// convention `system_program.zig`'s `M9_System_ResultWithNegativeLamports`
/// etc. already use).
pub const VoteError = enum(u8) {
    too_soon_to_reauthorize = 5,
    active_vote_account_close = 18,
    commission_update_too_late = 19,
};

pub const Error = error{
    M9_Vote_OutOfCompute,
    M9_Vote_NoActiveFrame,
    M9_Vote_NotEnoughAccounts,
    M9_Vote_AccountIndexOutOfBounds,
    /// vote_processor.rs:108-116 — `try_borrow_instruction_account(0)` then
    /// `if *me.get_owner() != id() { return Err(InvalidAccountOwner) }`,
    /// checked BEFORE the instruction data is ever deserialized. Conformance
    /// M2 finding #1 (913 fixtures): this file never read AccountView.owner
    /// at all, so every wrong-owner fixture fell through to
    /// InvalidInstructionData/UnknownInstructionTag instead.
    M9_Vote_InvalidAccountOwner,
    M9_Vote_InvalidInstructionData,
    M9_Vote_UnknownInstructionTag,
    // ── M4: real error conditions the 8 administrative handlers raise ──────
    M9_Vote_MissingRequiredSignature,
    M9_Vote_InvalidAccountData,
    M9_Vote_UninitializedAccount,
    M9_Vote_InsufficientFunds,
    M9_Vote_InvalidArgument,
    M9_Vote_AccountAlreadyInitialized,
    M9_Vote_ArithmeticOverflow,
    M9_Vote_ReadonlyLamportChange,
    M9_Vote_ReadonlyDataModified,
    M9_Vote_ExternalAccountLamportSpend,
    M9_Vote_ExternalAccountDataModified,
    M9_Vote_TooSoonToReauthorize,
    M9_Vote_ActiveVoteAccountClose,
    M9_Vote_CommissionUpdateTooLate,
    /// [agave] `vote_state/handler.rs:298-317` (`set_vote_account_state`) --
    /// SIMD-0185: writing a state that no longer fits the account's current
    /// data length requires a realloc to `VoteStateV4::size_of()` (3762
    /// bytes) FIRST, and that realloc is gated on rent-exemption AT THE NEW
    /// SIZE (`is_rent_exempt_at_data_length`, a read-only check against
    /// current lamports -- runs regardless of the account's writable flag).
    /// If the account isn't rent-exempt at 3762 bytes (or the resize itself
    /// fails, e.g. not writable), real Agave never attempts the write at
    /// all and returns `InstructionError::AccountNotRentExempt` directly.
    M9_Vote_AccountNotRentExempt,
    /// Sysvar not populated in this fixture/harness run — same disclosed
    /// approximation `stake_program.zig`'s `M9_Stake_ClockUnavailable`
    /// already uses (mapped `.approximate` -> `unsupported_sysvar`, not a
    /// precise Agave ordinal).
    M9_Vote_ClockUnavailable,
    M9_Vote_RentUnavailable,
    M9_Vote_EpochScheduleUnavailable,
    // ── Still-pending variants (voting state machine, not this pass) ───────
    M9_Vote_VariantPending_Vote,
    M9_Vote_VariantPending_VoteSwitch,
    M9_Vote_VariantPending_UpdateVoteState,
    M9_Vote_VariantPending_UpdateVoteStateSwitch,
    M9_Vote_VariantPending_CompactUpdateVoteState,
    M9_Vote_VariantPending_CompactUpdateVoteStateSwitch,
    M9_Vote_VariantPending_TowerSync,
    M9_Vote_VariantPending_TowerSyncSwitch,
    M9_Vote_VariantPending_InitializeAccountV2,
    M9_Vote_VariantPending_UpdateCommissionBps,
    M9_Vote_VariantPending_UpdateCommissionCollector,
    M9_Vote_VariantPending_DepositDelegatorRewards,
    /// [agave] `solana-address-2.6.1/src/lib.rs:288-289` —
    /// `Pubkey::create_with_seed`'s `seed.len() > MAX_SEED_LEN(32)` check,
    /// cast through `vote_processor.rs:47-48`'s documented-incorrect
    /// `AddressError as u64` -> `InstructionError::Custom` conversion.
    /// Mirrors `system_program.zig`'s `M9_System_AddressCreateMaxSeedLengthExceeded`
    /// (same underlying Agave quirk, re-derived independently here for Vote).
    M9_Vote_AddressCreateMaxSeedLengthExceeded,
    /// [agave] `solana-address-2.6.1/src/lib.rs:291-297` —
    /// `Pubkey::create_with_seed`'s owner-ends-with-"ProgramDerivedAddress"
    /// (`PDA_MARKER`) guard, same cast chain as above. Mirrors
    /// `system_program.zig`'s `M9_System_InvalidProgramId` (there kept
    /// under its historical misnomer; named accurately here since this is
    /// new code, not an existing call site being left unrenamed).
    M9_Vote_AddressCreateIllegalOwner,
};

// ── Account/signer helpers ──────────────────────────────────────────────────

fn accountAt(ctx: *InvokeContext, frame: *ic.InstructionFrame, pos: usize) Error!*AccountView {
    if (frame.account_indices.len <= pos) return error.M9_Vote_NotEnoughAccounts;
    const idx = frame.account_indices[pos];
    if (idx >= ctx.tx.accounts.len) return error.M9_Vote_AccountIndexOutOfBounds;
    return &ctx.tx.accounts[idx];
}

/// [agave] `verify_authorized_signer` (`vote_state/mod.rs:1006-1015`, cited
/// exactly in voteforge's own port): `signers` is the instruction's FULL
/// dedup signer set (every account touched by THIS instruction with
/// `is_signer=true`, any position) — `InstructionContext::get_signers()`.
const SignerSet = union(enum) {
    /// Every account in the current frame with `is_signer=true`.
    frame,
    /// Exactly one candidate key (or none) — used by `authorizeWithSeed`'s
    /// "derive the effective signer from the base key IF it signed, else
    /// pass an empty set so every downstream check fails
    /// MissingRequiredSignature" trick (`vote_processor.rs`'s
    /// `process_authorize_with_seed_instruction`, `expected_authority_keys`).
    single: ?Pubkey32,
};

fn signerSetContains(ctx: *InvokeContext, frame: *ic.InstructionFrame, set: SignerSet, key: Pubkey32) bool {
    switch (set) {
        .frame => {
            for (frame.account_indices) |idx| {
                if (idx >= ctx.tx.accounts.len) continue;
                const a = &ctx.tx.accounts[idx];
                if (a.is_signer and std.mem.eql(u8, &a.pubkey, &key)) return true;
            }
            return false;
        },
        .single => |maybe_k| return if (maybe_k) |k| std.mem.eql(u8, &k, &key) else false,
    }
}

fn verifyAuthorizedSigner(ctx: *InvokeContext, frame: *ic.InstructionFrame, set: SignerSet, authorized: Pubkey32) Error!void {
    if (!signerSetContains(ctx, frame, set, authorized)) return error.M9_Vote_MissingRequiredSignature;
}

/// [agave] `Pubkey::create_with_seed` (`solana-address-2.6.1/src/
/// lib.rs:283-301`) — `SHA256(base || seed || owner)`, NO domain-separator
/// suffix (unlike `find_program_address`'s PDA marker — see
/// `system_program.zig`'s own carrier #12 doc comment for the sibling
/// System-program bug this exact distinction caused there). Fallible: real
/// `create_with_seed` rejects `seed.len() > MAX_SEED_LEN(32)`
/// (`AddressError::MaxSeedLengthExceeded`, discriminant 0) and an `owner`
/// ending in the 21-byte `PDA_MARKER` b"ProgramDerivedAddress"
/// (`AddressError::IllegalOwner`, discriminant 2) — both then flow through
/// `vote_processor.rs:47-48`'s `.map_err(|e| e as u64)?` (the same
/// documented-incorrect cast `system_program.zig`'s `verifySeedAddress`
/// cites) into `InstructionError::From<T: ToPrimitive>`
/// (`solana-instruction-error-2.3.0/src/lib.rs:360-406`): neither
/// discriminant (0 or 2) matches any `n << 32` builtin sentinel, so both
/// fall to the `_` arm's `Custom(error as u32)` — Custom(0) and Custom(2)
/// respectively. Byte-verified against fixture
/// `c2ed95cf748e046d166acccfda6374be8da5bef8_3157971.fix` (AuthorizeWithSeed,
/// `current_authority_derived_key_owner`'s trailing 21 bytes literally spell
/// "ProgramDerivedAddress"; fixture expects result=Custom, custom_err=2).
fn createWithSeed(base: Pubkey32, seed: []const u8, owner: Pubkey32) Error!Pubkey32 {
    if (seed.len > 32) return error.M9_Vote_AddressCreateMaxSeedLengthExceeded;
    if (std.mem.eql(u8, owner[11..32], "ProgramDerivedAddress")) return error.M9_Vote_AddressCreateIllegalOwner;

    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(&base);
    h.update(seed);
    h.update(&owner);
    var out: Pubkey32 = undefined;
    h.final(&out);
    return out;
}

/// [agave] `sysvar_cache.rs:287-297` `check_sysvar_account::<S>` — generic
/// positional sysvar-identity check shared by every `get_sysvar_with_
/// account_check::*` call in `vote_processor.rs` (Clock at position 1 for
/// all four Authorize* arms; Rent at position 1 / Clock at position 2 for
/// `InitializeAccount` — see each call site's own doc comment for its exact
/// citation). Returns `InstructionError::InvalidArgument` (via the existing,
/// already-mapped `M9_Vote_InvalidArgument` name — suffix-matched by
/// `native_error_map.zig`'s generic table) on a pubkey mismatch, matching
/// `sysvar_cache.rs:294`'s bare `InvalidArgument` (no Custom wrapping).
fn checkSysvarAccountAt(ctx: *InvokeContext, frame: *ic.InstructionFrame, pos: usize, expected_id: Pubkey32) Error!void {
    const acct = try accountAt(ctx, frame, pos);
    if (!std.mem.eql(u8, &acct.pubkey, &expected_id)) return error.M9_Vote_InvalidArgument;
}

/// [agave] `sysvar_cache.rs:287-297` `check_sysvar_account::<Clock>`,
/// invoked (as `get_sysvar_with_account_check::clock`) by all four
/// Authorize* dispatch arms in `vote_processor.rs` BEFORE the vote
/// account's own state is deserialized — see this file's module-doc
/// "Conformance cluster fix" note for the full citation chain. All four
/// place Clock at instruction-account position 1.
fn checkClockSysvarAccount(ctx: *InvokeContext, frame: *ic.InstructionFrame) Error!void {
    return checkSysvarAccountAt(ctx, frame, 1, svc.SYSVAR_CLOCK_ID);
}

// ── V4 load/store ────────────────────────────────────────────────────────
// [agave] `get_vote_state_handler_checked` (`vote_state/mod.rs:33-50`):
// `VoteStateVersions::deserialize(data)?` -- a genuine DECODE FAILURE
// propagates via `?` as `InstructionError::InvalidAccountData` directly,
// it is NEVER treated as "uninitialized." Only a SUCCESSFULLY-decoded
// versioned struct reaches `versioned.is_uninitialized()`
// (`InstructionError::UninitializedAccount` if that returns true). This is
// a real 3-way outcome (decode failure / decoded-but-empty / decoded-and-
// populated), not the 2-way "uninitialized or not" this file's pre-M4
// helper collapsed it to (a genuine bug the conformance M4 pass's own
// fixture survey caught -- see `LoadResult`'s own doc comment for the
// fixture-cluster signature this fixed).

/// `.invalid` = genuine decode failure (Agave: `InvalidAccountData`).
/// `.uninitialized` = successfully decoded, `is_uninitialized()==true`
/// (Agave: `UninitializedAccount`).
/// `.initialized` = successfully decoded, populated (auto-migrated to V4
/// if the on-disk tag was legacy/V3, matching `try_convert_to_vote_state_v4`).
const LoadResult = union(enum) {
    invalid,
    uninitialized,
    initialized: vstate.VoteStateV4,
};

/// TWO structurally different deserializers both read a `VoteStateVersions`-
/// tagged buffer in real Agave, and they disagree SPECIFICALLY on tag 0:
///   • `.cursor_unsupported` -- the hand-rolled cursor parser
///     `VoteStateVersions::deserialize` (`vote_state_versions.rs`), reached
///     ONLY via `get_vote_state_handler_checked` (`authorize`,
///     `update_validator_identity`, `update_commission`, `withdraw`, ...).
///     Tag 0 is a deliberately-unsupported reserved value here: always
///     `Err(InstructionError::InvalidAccountData)`, regardless of content.
///   • `.generic_enum` -- plain `#[derive(Deserialize)]` bincode via
///     `BorrowedInstructionAccount::get_state::<VoteStateVersions>()`
///     (`transaction-context/src/instruction_accounts.rs:253`, `bincode::
///     deserialize(data)`), reached by `initialize_account`
///     (`vote_state/mod.rs:1191-1208`). `VoteStateVersions`'s tag-0 variant
///     is `Uninitialized` -- a unit variant with NO payload -- so bincode's
///     ordinary enum-discriminant decoding ALWAYS succeeds for tag 0 (no
///     further bytes are read or validated) and yields
///     `is_uninitialized() == true` unconditionally. Tags 1/2/3 decode
///     identically under both paths (the struct's own `#[derive(
///     Deserialize)]` is field-for-field the same layout the cursor parser
///     hand-implements), so only the tag-0 arm below actually branches on
///     this.
const Tag0Semantics = enum { cursor_unsupported, generic_enum };

fn loadRawWithTag0(data: []const u8, vote_pubkey: Pubkey32, tag0: Tag0Semantics) LoadResult {
    const tag = vstate.versionTag(data) catch return .invalid;
    switch (tag) {
        vstate.VERSION_TAG_V4 => {
            const p = vstate.VoteStateV4.parse(data) catch return .invalid;
            if (p.state.tail.authorized_voters_len == 0) return .uninitialized;
            return .{ .initialized = p.state };
        },
        vstate.VERSION_TAG_V3 => {
            const p = vstate.VoteStateV3.parse(data) catch return .invalid;
            if (p.state.tail.authorized_voters_len == 0) return .uninitialized;
            return .{ .initialized = vstate.migrateV3ToV4(&p.state, vote_pubkey) };
        },
        vstate.VERSION_TAG_V1_14_11 => {
            // [agave] `VoteStateVersions::deserialize`'s tag-1 arm actually
            // decodes the legacy struct (`deserialize_vote_state_into_v1_14_11`),
            // then follows the SAME 3-way outcome as V3/V4: decode failure ->
            // `InvalidAccountData`, decoded-but-empty (`authorized_voters`
            // empty) -> `UninitializedAccount`, decoded-and-populated ->
            // migrate to V4 (`handler.rs::try_convert_to_vote_state_v4`'s
            // `V1_14_11` arm). See `vote_state.zig`'s `VoteState1_14_11`.
            // Identical under both `Tag0Semantics` (this arm is tag 1, not
            // tag 0; the struct's plain-serde-derive and cursor-hand-rolled
            // decodes agree field-for-field on well-formed data).
            const p = vstate.VoteState1_14_11.parse(data) catch return .invalid;
            if (p.state.tail.authorized_voters_len == 0) return .uninitialized;
            return .{ .initialized = vstate.migrateV1_14_11ToV4(&p.state, vote_pubkey) };
        },
        vstate.VERSION_TAG_V0_23_5 => return switch (tag0) {
            // [agave] `solana-vote-interface` PINNED at `6.0.2`
            // (`agave-4.2.0-beta.1-src/Cargo.lock`) -- NOT the older `4.0.4`
            // crate line this file's V3/V4 work originally cited. In the
            // pinned line, `VoteState0_23_5` was removed from the
            // `VoteStateVersions` enum entirely (see `vote_state.zig`'s
            // module doc for the full citation) and replaced by a bare
            // `Uninitialized` unit variant at discriminant 0. See
            // `Tag0Semantics`'s own doc comment for why the two real-Agave
            // deserializers disagree here.
            .cursor_unsupported => LoadResult.invalid,
            .generic_enum => LoadResult.uninitialized,
        },
        else => return .invalid,
    }
}

/// The `get_vote_state_handler_checked`-equivalent load (authorize/withdraw/
/// update_commission/update_validator_identity's shared decode path) --
/// tag 0 is `.invalid`. See `Tag0Semantics`.
fn loadRaw(data: []const u8, vote_pubkey: Pubkey32) LoadResult {
    return loadRawWithTag0(data, vote_pubkey, .cursor_unsupported);
}

/// The `get_state::<VoteStateVersions>()`-equivalent load
/// (`initialize_account`'s already-initialized check) -- tag 0 is
/// `.uninitialized`, matching plain bincode's unit-variant decode. See
/// `Tag0Semantics`.
fn loadRawGenericEnum(data: []const u8, vote_pubkey: Pubkey32) LoadResult {
    return loadRawWithTag0(data, vote_pubkey, .generic_enum);
}

/// Convenience boolean wrapper (used by `initializeAccount`'s post-`storeV4`
/// KAT assertions and `withdraw`'s deinitialize-postcondition test) --
/// `vote_pubkey` doesn't affect the uninitialized/invalid distinction
/// itself (only the migrated V4 state's collector fields on a populated
/// V3 account), so the zero pubkey is fine here.
fn isUninitializedData(data: []const u8) bool {
    return switch (loadRaw(data, std.mem.zeroes(Pubkey32))) {
        .uninitialized => true,
        else => false,
    };
}

fn loadV4Checked(data: []const u8, vote_pubkey: Pubkey32) Error!vstate.VoteStateV4 {
    return switch (loadRaw(data, vote_pubkey)) {
        .invalid => error.M9_Vote_InvalidAccountData,
        .uninitialized => error.M9_Vote_UninitializedAccount,
        .initialized => |s| s,
    };
}

/// Mirrors `BorrowedInstructionAccount`'s writable/ownership preconditions
/// (`transaction-context/src/instruction_accounts.rs`, the SAME primitive
/// `system_program.zig`'s `allocateAccountData`/`setLamports` already
/// replicate for their own program). `dataMut` -> `ReadonlyDataModified`
/// (not writable) / `ExternalAccountDataModified` (not owned by Vote).
fn dataMut(a: *AccountView) Error![]u8 {
    if (!a.is_writable) return error.M9_Vote_ReadonlyDataModified;
    if (!std.mem.eql(u8, &a.owner, &VOTE_PROGRAM_ID)) return error.M9_Vote_ExternalAccountDataModified;
    return a.data;
}

fn setLamportsVote(a: *AccountView, new_lamports: u64) Error!void {
    if (!std.mem.eql(u8, &a.owner, &VOTE_PROGRAM_ID) and new_lamports < a.lamports) {
        return error.M9_Vote_ExternalAccountLamportSpend;
    }
    if (!a.is_writable) return error.M9_Vote_ReadonlyLamportChange;
    a.lamports = new_lamports;
}

/// [agave] `vote_state/handler.rs:298-317` `set_vote_account_state` --
/// SIMD-0185's realloc-before-write: if the account's CURRENT data length is
/// smaller than `VoteStateV4::size_of()` (3762 bytes, `VOTE_ACCOUNT_DATA_LEN`
/// below), grow it to exactly that size FIRST (existing bytes preserved,
/// new tail zero-filled -- `Vec::resize(new_len, 0)` semantics, handler.rs
/// delegates to `instruction_accounts.rs:197-207`'s `set_data_length`), and
/// that growth is gated on TWO conditions matching real Agave's
/// `!is_rent_exempt_at_data_length(...) || set_data_length(...).is_err()`
/// exactly: (1) `is_rent_exempt_at_data_length` -- a READ-ONLY rent check
/// against the account's CURRENT lamports at the NEW (3762-byte) size, which
/// runs regardless of writability; (2) `set_data_length`'s own
/// `can_data_be_resized` -> `can_data_be_changed` gate (writable + owned by
/// this program, `instruction_accounts.rs:338-348`). Either failing means
/// real Agave never attempts the write at all and returns
/// `InstructionError::AccountNotRentExempt` directly -- "instead of storing
/// a v1_14_11" (handler.rs's own comment), there is no graceful fallback.
/// Conformance cluster fix (2026-07-18, ~9-fixture "misc-modern-tag-admin"
/// bucket): Vexor never reallocated at all, just serialized into whatever
/// buffer size the fixture handed it -- silently SUCCEEDING (mismatched
/// `modified_accounts` shape, real Agave account grows to 3762 bytes ours
/// doesn't) when rent-exempt-at-3762, and silently SUCCEEDING outright
/// (should be `AccountNotRentExempt`) when not. Byte-verified against
/// fixture `08076d044879c0e6d3198fe3106a7e06b0bd1c5a_3247128.fix` (Authorize,
/// success both sides, expected account[0] grows 2561->3762 bytes, Vexor
/// left it at 2561) and `caa521a3f7de3dcc283eed5a0475da99db9e7793_3247128.fix`
/// (Authorize, account[0] lamports=2614 data_len=1967, nowhere near
/// rent-exempt at 3762 bytes -- expected result=46 raw (`protoResult`
/// ordinal 45 = `account_not_rent_exempt`, NOT ordinal 46's
/// `invalid_account_owner` -- the raw fixture value is `ordinal+1`), Vexor
/// returned 0/success).
fn storeV4(ctx: *InvokeContext, a: *AccountView, state: *const vstate.VoteStateV4) Error!void {
    if (a.data.len < VOTE_ACCOUNT_DATA_LEN) {
        const rent = try getRent(ctx);
        const rent_exempt_at_new_size = isRentExempt(rent, a.lamports, VOTE_ACCOUNT_DATA_LEN);
        const can_resize = a.is_writable and std.mem.eql(u8, &a.owner, &VOTE_PROGRAM_ID);
        if (!rent_exempt_at_new_size or !can_resize) {
            return error.M9_Vote_AccountNotRentExempt;
        }
        const new_data = ctx.allocator.alloc(u8, VOTE_ACCOUNT_DATA_LEN) catch
            return error.M9_Vote_AccountNotRentExempt;
        @memset(new_data, 0);
        @memcpy(new_data[0..a.data.len], a.data);
        a.data = new_data;
    }
    const d = try dataMut(a);
    _ = state.serialize(d) catch return error.M9_Vote_InvalidAccountData;
}

// ── Rent ──────────────────────────────────────────────────────────────────
// [agave] `Rent::minimum_balance`/`is_exempt` — real sysvar values (NOT a
// hardcoded default), matching `stake_program.zig`'s existing
// `ctx.sysvar_cache.getRent()` call-site formula exactly:
// (data_len + ACCOUNT_STORAGE_OVERHEAD) * lamports_per_byte_year *
// exemption_threshold.

const ACCOUNT_STORAGE_OVERHEAD: u64 = 128;

fn minimumBalance(rent: svc.Rent, data_len: usize) u64 {
    const bytes_component: f64 = @floatFromInt((@as(u64, @intCast(data_len)) + ACCOUNT_STORAGE_OVERHEAD) * rent.lamports_per_byte_year);
    return @intFromFloat(bytes_component * rent.exemption_threshold);
}

fn isRentExempt(rent: svc.Rent, lamports: u64, data_len: usize) bool {
    return lamports >= minimumBalance(rent, data_len);
}

/// [agave] `VoteStateV4::size_of() == VoteStateV3::size_of() == 3762` bytes
/// — the FIXED account-data-buffer length every vote account is allocated
/// at. Matches voteforge's own `VOTE_ACCOUNT_DATA_LEN` (independently
/// verified against a real cluster account per that file's KATs) and the
/// V1 `native/vote_program.zig`'s existing 3762-byte length check.
pub const VOTE_ACCOUNT_DATA_LEN: usize = 3762;

fn getClock(ctx: *InvokeContext) Error!svc.Clock {
    return ctx.sysvar_cache.getClock() catch return error.M9_Vote_ClockUnavailable;
}
fn getRent(ctx: *InvokeContext) Error!svc.Rent {
    return ctx.sysvar_cache.getRent() catch return error.M9_Vote_RentUnavailable;
}
fn getEpochSchedule(ctx: *InvokeContext) Error!svc.EpochSchedule {
    return ctx.sysvar_cache.getEpochSchedule() catch return error.M9_Vote_EpochScheduleUnavailable;
}

// ── AuthorizedVoters map ops ─────────────────────────────────────────────
// [agave] `handler.rs` `set_new_authorized_voter`/`get_and_update_
// authorized_voter`, backed by `AuthorizedVoters::get_and_cache_authorized_
// voter_for_epoch`/`purge_authorized_voters`. Fixed-array equivalent of the
// BTreeMap<Epoch, Pubkey>, kept epoch-ascending-sorted.

fn sortAuthorizedVoters(tail: *vstate.Tail) void {
    const S = struct {
        fn lessThan(_: void, a: vstate.AuthorizedVoterEntry, b: vstate.AuthorizedVoterEntry) bool {
            return a.epoch < b.epoch;
        }
    };
    std.mem.sort(vstate.AuthorizedVoterEntry, tail.authorized_voters[0..tail.authorized_voters_len], {}, S.lessThan);
}

fn purgeAuthorizedVoters(tail: *vstate.Tail, floor: u64) void {
    var w: usize = 0;
    var i: usize = 0;
    while (i < tail.authorized_voters_len) : (i += 1) {
        if (tail.authorized_voters[i].epoch >= floor) {
            tail.authorized_voters[w] = tail.authorized_voters[i];
            w += 1;
        }
    }
    tail.authorized_voters_len = w;
}

/// [agave] `get_and_update_authorized_voter` — finds the authorized voter
/// for `current_epoch` (exact match, or the most recent entry strictly
/// before it — "carry forward"), CACHES that carried-forward pubkey at
/// `current_epoch` if not already present, then purges every entry
/// `< current_epoch.saturating_sub(1)` (SIMD-0185's `[current_epoch-1,
/// current_epoch+2]` window).
fn getAndUpdateAuthorizedVoter(tail: *vstate.Tail, current_epoch: u64) Error!Pubkey32 {
    var have_exact = false;
    var have_carry = false;
    var carry_epoch: u64 = 0;
    var result: Pubkey32 = undefined;

    for (tail.authorized_voters[0..tail.authorized_voters_len]) |av| {
        if (av.epoch == current_epoch) {
            have_exact = true;
            result = av.pubkey;
        }
        if (av.epoch <= current_epoch and (!have_carry or av.epoch > carry_epoch)) {
            carry_epoch = av.epoch;
            have_carry = true;
            if (!have_exact) result = av.pubkey;
        }
    }

    if (!have_exact) {
        if (!have_carry) return error.M9_Vote_InvalidAccountData;
        if (tail.authorized_voters_len >= vstate.MAX_AUTHORIZED_VOTERS) return error.M9_Vote_InvalidAccountData;
        tail.authorized_voters[tail.authorized_voters_len] = .{ .epoch = current_epoch, .pubkey = result };
        tail.authorized_voters_len += 1;
        sortAuthorizedVoters(tail);
    }

    const floor = if (current_epoch == 0) 0 else current_epoch - 1;
    purgeAuthorizedVoters(tail, floor);
    return result;
}

/// [agave] `set_new_authorized_voter` (V4 arm). On a duplicate
/// `target_epoch`, returns `VoteError::TooSoonToReauthorize`.
fn setNewAuthorizedVoterV4(tail: *vstate.Tail, new_pubkey: Pubkey32, target_epoch: u64) Error!void {
    for (tail.authorized_voters[0..tail.authorized_voters_len]) |av| {
        if (av.epoch == target_epoch) return error.M9_Vote_TooSoonToReauthorize;
    }
    if (tail.authorized_voters_len >= vstate.MAX_AUTHORIZED_VOTERS) return error.M9_Vote_InvalidAccountData;
    tail.authorized_voters[tail.authorized_voters_len] = .{ .epoch = target_epoch, .pubkey = new_pubkey };
    tail.authorized_voters_len += 1;
    sortAuthorizedVoters(tail);
}

// ── Instruction decode (bincode fixint LE, tag = u32) ──────────────────────
// [agave] `solana-vote-interface-6.0.0/src/instruction.rs:35-239`
// `VoteInstruction`'s 20-variant discriminant table. Only the 8
// administrative variants this pass implements get full field decode; every
// other tag is recognized (so CU/owner-check behavior stays correct) but not
// argument-decoded, matching this file's pre-M4 "read tag, dispatch"
// posture for anything still `VariantPending`.

fn need(body: []const u8, off: usize, n: usize) Error!void {
    if (body.len -| off < n) return error.M9_Vote_InvalidInstructionData;
}

fn readU8(body: []const u8, off: *usize) Error!u8 {
    try need(body, off.*, 1);
    defer off.* += 1;
    return body[off.*];
}
fn readU16(body: []const u8, off: *usize) Error!u16 {
    try need(body, off.*, 2);
    defer off.* += 2;
    return std.mem.readInt(u16, body[off.*..][0..2], .little);
}
fn readU64(body: []const u8, off: *usize) Error!u64 {
    try need(body, off.*, 8);
    defer off.* += 8;
    return std.mem.readInt(u64, body[off.*..][0..8], .little);
}
fn readPubkey(body: []const u8, off: *usize) Error!Pubkey32 {
    try need(body, off.*, 32);
    defer off.* += 32;
    return body[off.*..][0..32].*;
}
/// bincode `String`: u64 LE length prefix + UTF-8 bytes (a real Rust
/// `String`, NOT a raw byte vec — see `system_program.zig`'s own
/// vex-2026-07-17-seed-utf8 fix doc comment for the sibling bug this exact
/// distinction caused there; applied correctly here from the start).
fn readSeedString(body: []const u8, off: *usize) Error![]const u8 {
    const len = try readU64(body, off);
    try need(body, off.*, @intCast(len));
    const s = body[off.*..][0..@intCast(len)];
    off.* += @intCast(len);
    if (!std.unicode.utf8ValidateSlice(s)) return error.M9_Vote_InvalidInstructionData;
    return s;
}

pub const VoteAuthorizeArg = union(enum) {
    voter,
    withdrawer,
    /// SIMD-0387 — real BLS proof-of-possession verification is not
    /// implemented this pass (0 corpus fixtures observed reaching it with
    /// the gate active); the gate-inactive early-reject IS implemented.
    voter_with_bls,
};

fn readVoteAuthorize(body: []const u8, off: *usize) Error!VoteAuthorizeArg {
    try need(body, off.*, 4);
    const tag = std.mem.readInt(u32, body[off.*..][0..4], .little);
    off.* += 4;
    return switch (tag) {
        0 => .voter,
        1 => .withdrawer,
        2 => blk: {
            // bls_pubkey(48) + proof_of_possession(96) — consumed for
            // decode-shape correctness even though the crypto isn't checked.
            try need(body, off.*, vstate.BLS_PUBKEY_COMPRESSED_SIZE + 96);
            off.* += vstate.BLS_PUBKEY_COMPRESSED_SIZE + 96;
            break :blk .voter_with_bls;
        },
        else => error.M9_Vote_InvalidInstructionData,
    };
}

pub const Instruction = union(enum) {
    initialize_account: struct { node_pubkey: Pubkey32, authorized_voter: Pubkey32, authorized_withdrawer: Pubkey32, commission: u8 },
    authorize: struct { new_authority: Pubkey32, vote_authorize: VoteAuthorizeArg },
    withdraw: struct { lamports: u64 },
    update_validator_identity,
    update_commission: struct { commission: u8 },
    authorize_checked: VoteAuthorizeArg,
    authorize_with_seed: struct { authorization_type: VoteAuthorizeArg, base_owner: Pubkey32, seed: []const u8, new_authority: Pubkey32 },
    authorize_checked_with_seed: struct { authorization_type: VoteAuthorizeArg, base_owner: Pubkey32, seed: []const u8 },
    /// Recognized but not yet argument-decoded (still `VariantPending`).
    not_yet_implemented: u32,
    unknown_tag,
};

pub fn decode(ix_data: []const u8) Error!Instruction {
    if (ix_data.len < 4) return error.M9_Vote_InvalidInstructionData;
    const tag = std.mem.readInt(u32, ix_data[0..4], .little);
    const body = ix_data[4..];
    var off: usize = 0;
    return switch (tag) {
        0 => .{ .initialize_account = .{
            .node_pubkey = try readPubkey(body, &off),
            .authorized_voter = try readPubkey(body, &off),
            .authorized_withdrawer = try readPubkey(body, &off),
            .commission = try readU8(body, &off),
        } },
        1 => .{ .authorize = .{ .new_authority = try readPubkey(body, &off), .vote_authorize = try readVoteAuthorize(body, &off) } },
        3 => .{ .withdraw = .{ .lamports = try readU64(body, &off) } },
        4 => .update_validator_identity,
        5 => .{ .update_commission = .{ .commission = try readU8(body, &off) } },
        7 => .{ .authorize_checked = try readVoteAuthorize(body, &off) },
        10 => blk: {
            const auth_type = try readVoteAuthorize(body, &off);
            const base_owner = try readPubkey(body, &off);
            const seed = try readSeedString(body, &off);
            const new_authority = try readPubkey(body, &off);
            break :blk .{ .authorize_with_seed = .{ .authorization_type = auth_type, .base_owner = base_owner, .seed = seed, .new_authority = new_authority } };
        },
        11 => blk: {
            const auth_type = try readVoteAuthorize(body, &off);
            const base_owner = try readPubkey(body, &off);
            const seed = try readSeedString(body, &off);
            break :blk .{ .authorize_checked_with_seed = .{ .authorization_type = auth_type, .base_owner = base_owner, .seed = seed } };
        },
        2, 6, 8, 9, 12, 13, 14, 15, 16, 17, 18, 19 => .{ .not_yet_implemented = tag },
        else => .unknown_tag,
    };
}

// ── 1. Authorize family ─────────────────────────────────────────────────
// [agave] `vote_state/mod.rs:686-767` `authorize()` — the shared core all
// four Authorize* instructions funnel through.

fn authorizeCore(
    ctx: *InvokeContext,
    frame: *ic.InstructionFrame,
    vote: *AccountView,
    signer_set: SignerSet,
    new_authority: Pubkey32,
    vote_authorize: VoteAuthorizeArg,
) Error!void {
    const vote_pubkey = vote.pubkey;
    var state = try loadV4Checked(vote.data, vote_pubkey);
    const clock = try getClock(ctx);

    switch (vote_authorize) {
        .voter => {
            if (ctx.vote_bls_pubkey_management_active and state.bls_pubkey_compressed != null)
                return error.M9_Vote_InvalidInstructionData;
            const target_epoch = std.math.add(u64, clock.leader_schedule_epoch, 1) catch return error.M9_Vote_InvalidAccountData;
            const withdrawer_signed = signerSetContains(ctx, frame, signer_set, state.authorized_withdrawer);
            const epoch_authorized_voter = try getAndUpdateAuthorizedVoter(&state.tail, clock.epoch);
            if (!withdrawer_signed) try verifyAuthorizedSigner(ctx, frame, signer_set, epoch_authorized_voter);
            try setNewAuthorizedVoterV4(&state.tail, new_authority, target_epoch);
        },
        .withdrawer => {
            try verifyAuthorizedSigner(ctx, frame, signer_set, state.authorized_withdrawer);
            state.authorized_withdrawer = new_authority;
        },
        .voter_with_bls => {
            // SIMD-0387 gate-inactive early reject — the only arm this pass
            // implements (see this file's module doc + VoteAuthorizeArg doc).
            if (!ctx.vote_bls_pubkey_management_active) return error.M9_Vote_InvalidInstructionData;
            return error.M9_Vote_InvalidArgument; // gate active, real PoP verify not implemented this pass
        },
    }
    try storeV4(ctx, vote, &state);
}

/// [agave] `vote_processor.rs:141-144` — `Authorize`'s ONLY precondition is
/// the Clock account-check, run directly (no signer/account-count
/// precondition ahead of it for this variant).
pub fn authorize(ctx: *InvokeContext, frame: *ic.InstructionFrame, new_authority: Pubkey32, vote_authorize: VoteAuthorizeArg) Error!void {
    try checkClockSysvarAccount(ctx, frame);
    const vote = try accountAt(ctx, frame, 0);
    try authorizeCore(ctx, frame, vote, .frame, new_authority, vote_authorize);
}

/// [agave] `vote_processor.rs:155-156` — `instruction_context.check_number_
/// of_instruction_accounts(3)?`, checked BEFORE
/// `process_authorize_with_seed_instruction` is even entered (i.e. before
/// the Clock account-check below). Then, inside
/// `process_authorize_with_seed_instruction` (:21-61): Clock account-check
/// (:36), THEN the base-authority signer/derivation step (:38-50), THEN the
/// nested `authorize()` core (state load). If the base-authority account
/// (index 2) is a signer, derive the effective signer key via
/// `create_with_seed` and treat it as the SOLE signer for the nested
/// `authorize()` core; otherwise pass an empty signer set (every downstream
/// check then fails `MissingRequiredSignature`).
pub fn authorizeWithSeed(ctx: *InvokeContext, frame: *ic.InstructionFrame, authorization_type: VoteAuthorizeArg, base_owner: Pubkey32, seed: []const u8, new_authority: Pubkey32) Error!void {
    if (frame.account_indices.len < 3) return error.M9_Vote_NotEnoughAccounts;
    try checkClockSysvarAccount(ctx, frame);
    const vote = try accountAt(ctx, frame, 0);
    const base = try accountAt(ctx, frame, 2);
    const derived: ?Pubkey32 = if (base.is_signer) try createWithSeed(base.pubkey, seed, base_owner) else null;
    try authorizeCore(ctx, frame, vote, .{ .single = derived }, new_authority, authorization_type);
}

/// [agave] `vote_processor.rs:170-188` — `check_number_of_instruction_
/// accounts(4)?` FIRST, THEN account index 3 (new authority) must be a
/// signer, THEN `process_authorize_with_seed_instruction` (which does its
/// own >=3/Clock-check-first ordering, above — trivially satisfied here
/// since this arm already required >=4). The explicit guard below is
/// defensive/documentation: `accountAt(ctx, frame, 3)` already enforces the
/// same >=4 requirement as its first operation (bounds-checks position 3),
/// so this never actually changes behavior, but makes the ordering
/// guarantee visible at the call site instead of implicit in a
/// position-3 accessor.
pub fn authorizeCheckedWithSeed(ctx: *InvokeContext, frame: *ic.InstructionFrame, authorization_type: VoteAuthorizeArg, base_owner: Pubkey32, seed: []const u8) Error!void {
    if (frame.account_indices.len < 4) return error.M9_Vote_NotEnoughAccounts;
    const new_authority_acct = try accountAt(ctx, frame, 3);
    if (!new_authority_acct.is_signer) return error.M9_Vote_MissingRequiredSignature;
    try authorizeWithSeed(ctx, frame, authorization_type, base_owner, seed, new_authority_acct.pubkey);
}

/// [agave] `vote_processor.rs:315-333` — account index 3 (new
/// voter/withdrawer) must be a signer, checked first (position-level),
/// THEN the Clock account-check (:321-322), THEN the full dedup frame
/// signer set is passed into `authorize()`'s core (state load last).
pub fn authorizeChecked(ctx: *InvokeContext, frame: *ic.InstructionFrame, vote_authorize: VoteAuthorizeArg) Error!void {
    const new_authority_acct = try accountAt(ctx, frame, 3);
    if (!new_authority_acct.is_signer) return error.M9_Vote_MissingRequiredSignature;
    try checkClockSysvarAccount(ctx, frame);
    const vote = try accountAt(ctx, frame, 0);
    try authorizeCore(ctx, frame, vote, .frame, new_authority_acct.pubkey, vote_authorize);
}

// ── 2. UpdateValidatorIdentity ──────────────────────────────────────────
// [agave] `vote_state/mod.rs:770-794`.

pub fn updateValidatorIdentity(ctx: *InvokeContext, frame: *ic.InstructionFrame) Error!void {
    const vote = try accountAt(ctx, frame, 0);
    const new_identity = try accountAt(ctx, frame, 1);
    const node_pubkey = new_identity.pubkey;

    var state = try loadV4Checked(vote.data, vote.pubkey);
    try verifyAuthorizedSigner(ctx, frame, .frame, state.authorized_withdrawer);
    try verifyAuthorizedSigner(ctx, frame, .frame, node_pubkey);
    state.node_pubkey = node_pubkey;
    // SIMD-0232 inactive: block_revenue_collector is force-synced to the
    // new identity as a side effect (real Agave: "Before SIMD-0232,
    // block_revenue_collector is always synced with node_pubkey").
    if (!ctx.vote_custom_commission_collector_active) {
        state.block_revenue_collector = node_pubkey;
    }
    try storeV4(ctx, vote, &state);
}

// ── 3. UpdateCommission ─────────────────────────────────────────────────
// [agave] `vote_state/mod.rs:797-825`.

fn commissionPct(bps: u16) u8 {
    const pct = bps / 100;
    return if (pct > 255) 255 else @intCast(pct);
}

/// [agave] `is_commission_update_allowed` — allowed only in the first half
/// of a normal epoch (always allowed during warmup / when
/// `slots_per_epoch == 0`).
fn isCommissionUpdateAllowed(slot: u64, es: svc.EpochSchedule) bool {
    if (es.slots_per_epoch == 0) return true;
    const relative = (slot -| es.first_normal_slot) % es.slots_per_epoch;
    return (relative *| 2) <= es.slots_per_epoch;
}

/// The "is this an increase" throttle check runs speculatively even if the
/// account fails to decode (defaults to enforced/`true` in that case), and
/// only THEN does the original decode error get propagated (real Agave:
/// `vote_state_result.as_ref()` is peeked before `?` on the same variable).
pub fn updateCommission(ctx: *InvokeContext, frame: *ic.InstructionFrame, commission: u8) Error!void {
    const vote = try accountAt(ctx, frame, 0);
    const disable_rule = ctx.vote_delay_commission_updates_active;
    const maybe_state = loadV4Checked(vote.data, vote.pubkey);

    const enforce = blk: {
        if (disable_rule) break :blk false;
        if (maybe_state) |s| break :blk commission > commissionPct(s.inflation_rewards_commission_bps) else |_| break :blk true;
    };
    if (enforce) {
        const epoch_schedule = try getEpochSchedule(ctx);
        const clock = try getClock(ctx);
        if (!isCommissionUpdateAllowed(clock.slot, epoch_schedule)) return error.M9_Vote_CommissionUpdateTooLate;
    }

    var state = try maybe_state;
    try verifyAuthorizedSigner(ctx, frame, .frame, state.authorized_withdrawer);
    state.inflation_rewards_commission_bps = @as(u16, commission) * 100;
    try storeV4(ctx, vote, &state);
}

// ── 4. Withdraw ──────────────────────────────────────────────────────────
// [agave] `vote_state/mod.rs:1063-1129`.

/// [agave] `vote_processor.rs:293` — `instruction_context.check_number_of_
/// instruction_accounts(2)?`, checked BEFORE the vote account's own state
/// is ever borrowed/decoded (the dispatch arm even `drop(me)`s the
/// already-borrowed vote account before calling `vote_state::withdraw`,
/// underscoring that nothing about the vote account is read yet at this
/// point). A too-short account list raises `InstructionError::
/// MissingAccount` immediately, regardless of what the lone (or zero)
/// supplied account(s) contain.
pub fn withdraw(ctx: *InvokeContext, frame: *ic.InstructionFrame, lamports: u64) Error!void {
    if (frame.account_indices.len < 2) return error.M9_Vote_NotEnoughAccounts;
    const vote = try accountAt(ctx, frame, 0);
    const state = try loadV4Checked(vote.data, vote.pubkey);
    try verifyAuthorizedSigner(ctx, frame, .frame, state.authorized_withdrawer);

    const remaining = std.math.sub(u64, vote.lamports, lamports) catch return error.M9_Vote_InsufficientFunds;
    // Always zero until SIMD-0123 (block_revenue_sharing) is activated —
    // this pass doesn't thread that gate's on-chain accrual logic, so this
    // mirrors the real Agave DEFAULT (pre-activation) value exactly.
    const pending = state.pending_delegator_rewards;

    if (remaining == 0) {
        if (pending > 0) return error.M9_Vote_InsufficientFunds;
        const reject_close = blk: {
            if (state.tail.epoch_credits_len == 0) break :blk false;
            const last_ec = state.tail.epoch_credits[state.tail.epoch_credits_len - 1];
            const clock = try getClock(ctx);
            break :blk (clock.epoch -| last_ec.epoch) < 2;
        };
        if (reject_close) return error.M9_Vote_ActiveVoteAccountClose;
        // [agave] `VoteStateHandler::deinitialize_vote_account_state` —
        // zeroes the ENTIRE data buffer, not just the vote-state fields.
        const d = try dataMut(vote);
        @memset(d, 0);
    } else {
        const rent = try getRent(ctx);
        const min_rent_exempt = minimumBalance(rent, vote.data.len);
        const min_balance = std.math.add(u64, min_rent_exempt, pending) catch return error.M9_Vote_ArithmeticOverflow;
        if (remaining < min_balance) return error.M9_Vote_InsufficientFunds;
    }

    try setLamportsVote(vote, vote.lamports - lamports);
    const recipient = try accountAt(ctx, frame, 1);
    const new_recipient_lamports = std.math.add(u64, recipient.lamports, lamports) catch return error.M9_Vote_ArithmeticOverflow;
    try setLamportsVote(recipient, new_recipient_lamports);
}

// ── 5. InitializeAccount ────────────────────────────────────────────────
// [agave] `vote_processor.rs:131-139` (Rent account-check @ position 1 ->
// rent-exempt check -> Clock account-check @ position 2, dispatch layer,
// BEFORE `initialize_account` is even called) + `vote_state/mod.rs:1191-
// 1209`. See this file's module-doc "InitializeAccount positional
// Rent/Clock check" fix note for the full citation + fixture list.

pub fn initializeAccount(ctx: *InvokeContext, frame: *ic.InstructionFrame, node_pubkey: Pubkey32, authorized_voter: Pubkey32, authorized_withdrawer: Pubkey32, commission: u8) Error!void {
    const vote = try accountAt(ctx, frame, 0);
    try checkSysvarAccountAt(ctx, frame, 1, svc.SYSVAR_RENT_ID);
    const rent = try getRent(ctx);
    if (!isRentExempt(rent, vote.lamports, vote.data.len)) return error.M9_Vote_InsufficientFunds;
    try checkSysvarAccountAt(ctx, frame, 2, svc.SYSVAR_CLOCK_ID);
    const clock = try getClock(ctx);

    if (vote.data.len != VOTE_ACCOUNT_DATA_LEN) return error.M9_Vote_InvalidAccountData;
    // [agave] `check_vote_account_length` then `get_state::<VoteStateVersions>()?`
    // -- a decode failure propagates as InvalidAccountData directly; only a
    // SUCCESSFULLY-decoded, non-empty state reaches AccountAlreadyInitialized.
    // `get_state` is PLAIN bincode (`Tag0Semantics.generic_enum`), NOT the
    // hand-rolled cursor parser `loadRaw`/`loadV4Checked` use elsewhere in
    // this file -- a genuinely fresh, all-zero (tag 0) System-created
    // account decodes successfully to the `Uninitialized` unit variant here,
    // it is NOT `InvalidAccountData` (that divergence is real Agave's own,
    // not an approximation -- see `Tag0Semantics`'s doc comment).
    switch (loadRawGenericEnum(vote.data, vote.pubkey)) {
        .invalid => return error.M9_Vote_InvalidAccountData,
        .uninitialized => {},
        .initialized => return error.M9_Vote_AccountAlreadyInitialized,
    }
    try verifyAuthorizedSigner(ctx, frame, .frame, node_pubkey);

    var state: vstate.VoteStateV4 = std.mem.zeroes(vstate.VoteStateV4);
    state.node_pubkey = node_pubkey;
    state.authorized_withdrawer = authorized_withdrawer;
    state.inflation_rewards_collector = vote.pubkey;
    state.block_revenue_collector = node_pubkey;
    state.inflation_rewards_commission_bps = @as(u16, commission) * 100;
    state.block_revenue_commission_bps = 10_000;
    state.pending_delegator_rewards = 0;
    state.bls_pubkey_compressed = null;
    state.tail = vstate.Tail.EMPTY;
    state.tail.authorized_voters_len = 1;
    state.tail.authorized_voters[0] = .{ .epoch = clock.epoch, .pubkey = authorized_voter };

    try storeV4(ctx, vote, &state);
}

// ── Top-level dispatch ──────────────────────────────────────────────────

pub fn execute(ctx: *InvokeContext, ix_data: []const u8) Error!void {
    ctx.consumeCompute(COMPUTE_UNITS) catch return error.M9_Vote_OutOfCompute;
    const frame = ctx.currentFrame() orelse return error.M9_Vote_NoActiveFrame;

    // vote_processor.rs:108-116 — real Agave borrows instruction account 0
    // (the vote account) and rejects a wrong owner BEFORE it ever looks at
    // the instruction data's shape or tag. Mirror that ordering exactly.
    if (frame.account_indices.len < 1) return error.M9_Vote_NotEnoughAccounts;
    const vote_acct_idx = frame.account_indices[0];
    if (vote_acct_idx >= ctx.tx.accounts.len) return error.M9_Vote_AccountIndexOutOfBounds;
    const vote_account = &ctx.tx.accounts[vote_acct_idx];
    if (!std.mem.eql(u8, &vote_account.owner, &VOTE_PROGRAM_ID)) {
        return error.M9_Vote_InvalidAccountOwner;
    }

    const ix = try decode(ix_data);
    trace("M9.vote.execute (variant={s})", .{@tagName(ix)});

    return switch (ix) {
        .initialize_account => |a| initializeAccount(ctx, frame, a.node_pubkey, a.authorized_voter, a.authorized_withdrawer, a.commission),
        .authorize => |a| authorize(ctx, frame, a.new_authority, a.vote_authorize),
        .withdraw => |a| withdraw(ctx, frame, a.lamports),
        .update_validator_identity => updateValidatorIdentity(ctx, frame),
        .update_commission => |a| updateCommission(ctx, frame, a.commission),
        .authorize_checked => |va| authorizeChecked(ctx, frame, va),
        .authorize_with_seed => |a| authorizeWithSeed(ctx, frame, a.authorization_type, a.base_owner, a.seed, a.new_authority),
        .authorize_checked_with_seed => |a| authorizeCheckedWithSeed(ctx, frame, a.authorization_type, a.base_owner, a.seed),
        .not_yet_implemented => |tag| switch (tag) {
            2 => error.M9_Vote_VariantPending_Vote,
            6 => error.M9_Vote_VariantPending_VoteSwitch,
            8 => error.M9_Vote_VariantPending_UpdateVoteState,
            9 => error.M9_Vote_VariantPending_UpdateVoteStateSwitch,
            12 => error.M9_Vote_VariantPending_CompactUpdateVoteState,
            13 => error.M9_Vote_VariantPending_CompactUpdateVoteStateSwitch,
            14 => error.M9_Vote_VariantPending_TowerSync,
            15 => error.M9_Vote_VariantPending_TowerSyncSwitch,
            16 => error.M9_Vote_VariantPending_InitializeAccountV2,
            17 => error.M9_Vote_VariantPending_UpdateCommissionBps,
            18 => error.M9_Vote_VariantPending_UpdateCommissionCollector,
            19 => error.M9_Vote_VariantPending_DepositDelegatorRewards,
            else => unreachable,
        },
        .unknown_tag => error.M9_Vote_UnknownInstructionTag,
    };
}

pub fn selfTest() bool {
    return COMPUTE_UNITS == 2_100;
}

// ── Tests ─────────────────────────────────────────────────────────────────

const Harness = @import("test_harness.zig").Harness;
const AccountSpec = @import("test_harness.zig").AccountSpec;

// A correctly-owned vote account, for tests that exercise behavior AFTER the
// owner-precondition check (data-shape/tag validation).
fn voteOwnedSpec() AccountSpec {
    return .{
        .pubkey = [_]u8{0x44} ** 32,
        .lamports = 1_000_000,
        .data_len = 0,
        .owner = VOTE_PROGRAM_ID,
        .is_writable = true,
        .is_signer = false,
    };
}

test "M9 vote: empty data rejected" {
    const t = std.testing;
    var specs = [_]AccountSpec{voteOwnedSpec()};
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();
    try t.expectError(error.M9_Vote_InvalidInstructionData, execute(h.ctx, &.{}));
}

test "M9 vote: unknown tag rejected" {
    const t = std.testing;
    var specs = [_]AccountSpec{voteOwnedSpec()};
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();
    var data: [4]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 99, .little);
    try t.expectError(error.M9_Vote_UnknownInstructionTag, execute(h.ctx, &data));
}

test "M9 vote: still-pending tag dispatches to VariantPending error" {
    const t = std.testing;
    var specs = [_]AccountSpec{voteOwnedSpec()};
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();
    var data: [4]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 2, .little); // Vote (not yet implemented)
    try t.expectError(error.M9_Vote_VariantPending_Vote, execute(h.ctx, &data));
}

// ── Conformance M2 finding #1 regression: owner-precondition ordering ──────

test "M9 vote: wrong owner -> InvalidAccountOwner, fires before data-shape check" {
    const t = std.testing;
    const WRONG_OWNER = [_]u8{0xAB} ** 32;
    var specs = [_]AccountSpec{.{
        .pubkey = [_]u8{0x44} ** 32,
        .lamports = 1_000_000,
        .data_len = 0,
        .owner = WRONG_OWNER,
        .is_writable = true,
        .is_signer = false,
    }};
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();
    try t.expectError(error.M9_Vote_InvalidAccountOwner, execute(h.ctx, &.{}));
}

test "M9 vote: no accounts in frame -> NotEnoughAccounts, not a panic" {
    const t = std.testing;
    var specs = [_]AccountSpec{voteOwnedSpec()};
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    try h.pushFrame(0, &.{}); // empty account_indices -- adversarial/fuzz shape
    defer h.popFrame();
    var data: [4]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 2, .little);
    try t.expectError(error.M9_Vote_NotEnoughAccounts, execute(h.ctx, &data));
}

test "M9 vote: OutOfCompute when meter short" {
    const t = std.testing;
    var h = try Harness.init(t.allocator, 100, &.{});
    defer h.deinit();
    try t.expectError(error.M9_Vote_OutOfCompute, execute(h.ctx, &.{}));
}

// ── M4: administrative-cluster KATs ─────────────────────────────────────

fn initializedVoteData(node: Pubkey32, withdrawer: Pubkey32, voter: Pubkey32, epoch: u64, commission_bps: u16) [VOTE_ACCOUNT_DATA_LEN]u8 {
    var state: vstate.VoteStateV4 = std.mem.zeroes(vstate.VoteStateV4);
    state.node_pubkey = node;
    state.authorized_withdrawer = withdrawer;
    state.inflation_rewards_collector = [_]u8{0x99} ** 32;
    state.block_revenue_collector = node;
    state.inflation_rewards_commission_bps = commission_bps;
    state.block_revenue_commission_bps = 10_000;
    state.tail = vstate.Tail.EMPTY;
    state.tail.authorized_voters_len = 1;
    state.tail.authorized_voters[0] = .{ .epoch = epoch, .pubkey = voter };

    var buf: [VOTE_ACCOUNT_DATA_LEN]u8 = [_]u8{0} ** VOTE_ACCOUNT_DATA_LEN;
    _ = state.serialize(&buf) catch unreachable;
    return buf;
}

fn defaultSysvars(h: *Harness) void {
    h.cache.clock_view = .{ .slot = 0, .epoch_start_timestamp = 0, .epoch = 0, .leader_schedule_epoch = 0, .unix_timestamp = 0 };
    h.cache.rent_view = .{ .lamports_per_byte_year = 3480, .exemption_threshold = 2.0, .burn_percent = 50 };
    h.cache.epoch_schedule_view = .{ .slots_per_epoch = 0, .leader_schedule_slot_offset = 0, .warmup = false, .first_normal_epoch = 0, .first_normal_slot = 0 };
}

test "M9 vote: InitializeAccount success + already-initialized reject" {
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;

    // Real client account order (solana-vote-interface-6.0.0
    // instruction.rs:320-326): [0] vote, [1] Rent sysvar, [2] Clock sysvar,
    // [3] node_pubkey (signer) -- see this file's module-doc
    // "InitializeAccount positional Rent/Clock check" fix note.
    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 100_000_000, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_RENT_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
        .{ .pubkey = node, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true }, // node signs (client always includes it -- see this file's `authorizeCore` doc on frame-wide signer sets)
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2, 3 });
    defer h.popFrame();

    var data: [4 + 32 + 32 + 32 + 1]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 0, .little);
    @memcpy(data[4..36], &node);
    @memcpy(data[36..68], &voter);
    @memcpy(data[68..100], &withdrawer);
    data[100] = 5; // commission

    try execute(h.ctx, &data);

    const parsed = try vstate.VoteStateV4.parse(h.ctx.tx.accounts[0].data);
    try t.expectEqualSlices(u8, &node, &parsed.state.node_pubkey);
    try t.expectEqualSlices(u8, &withdrawer, &parsed.state.authorized_withdrawer);
    try t.expectEqual(@as(u16, 500), parsed.state.inflation_rewards_commission_bps);

    // Already-initialized: a second InitializeAccount on the same account
    // must reject, not silently overwrite.
    try t.expectError(error.M9_Vote_AccountAlreadyInitialized, execute(h.ctx, &data));
}

test "M9 vote: InitializeAccount not rent-exempt -> InsufficientFunds" {
    const t = std.testing;
    var specs = [_]AccountSpec{
        .{
            .pubkey = [_]u8{0x44} ** 32,
            .lamports = 1, // nowhere near rent-exempt
            .data_len = VOTE_ACCOUNT_DATA_LEN,
            .owner = VOTE_PROGRAM_ID,
            .is_writable = true,
            .is_signer = false,
        },
        .{ .pubkey = svc.SYSVAR_RENT_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var data: [4 + 32 + 32 + 32 + 1]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 0, .little);
    @memset(data[4..], 0);
    try t.expectError(error.M9_Vote_InsufficientFunds, execute(h.ctx, &data));
}

test "M9 vote: UpdateValidatorIdentity requires BOTH withdrawer and new-node signatures" {
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    const new_node = [_]u8{0x55} ** 32;
    var data_buf = initializedVoteData(node, withdrawer, voter, 3, 500);

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 1, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = new_node, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = false },
        .{ .pubkey = withdrawer, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = false },
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data_buf);
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var data: [4]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 4, .little);

    // Neither signed yet -- withdrawer must say "yay" first.
    try t.expectError(error.M9_Vote_MissingRequiredSignature, execute(h.ctx, &data));

    h.ctx.tx.accounts[2].is_signer = true; // withdrawer signs
    // Withdrawer signed but new node hasn't -- new node must ALSO say "yay".
    try t.expectError(error.M9_Vote_MissingRequiredSignature, execute(h.ctx, &data));

    h.ctx.tx.accounts[1].is_signer = true; // new node signs
    try execute(h.ctx, &data);
    const parsed = try vstate.VoteStateV4.parse(h.ctx.tx.accounts[0].data);
    try t.expectEqualSlices(u8, &new_node, &parsed.state.node_pubkey);
    try t.expectEqualSlices(u8, &new_node, &parsed.state.block_revenue_collector); // SIMD-0232 inactive: force-synced
}

test "M9 vote: UpdateCommission wrong signer rejected" {
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    var data_buf = initializedVoteData(node, withdrawer, voter, 1, 500);

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 1, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = node, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true }, // wrong signer -- must be the withdrawer
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data_buf);
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    var data: [5]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 5, .little);
    data[4] = 8; // new commission pct

    try t.expectError(error.M9_Vote_MissingRequiredSignature, execute(h.ctx, &data));
}

// vex-2026-07-18 (commission-update-allowed-formula-disagreement cluster):
// `isCommissionUpdateAllowed` itself (mod.rs:992-1004) was already correct
// character-for-character -- the bug was upstream, in
// `sysvar_cache.zig`'s `EpochSchedule.fromBytes` decoding `warmup` from the
// wrong byte offset (see that fix's own doc comment) and so handing this
// function a corrupted `first_normal_slot`. Both raw EpochSchedule/Clock
// byte pairs below are lifted verbatim from firedancer-io/test-vectors
// (pinned 31d8aa8a9b915816e944f9bc39c43c40d2c34fe3) UpdateCommission
// fixtures whose vote account decodes as V3 (tag 2) -- i.e. genuinely
// reaches this formula, not a codec-gap fallout. Before the sysvar_cache.zig
// fix, both of these evaluated to the OPPOSITE boolean.
test "M9 vote KAT: is_commission_update_allowed on real fixture EpochSchedule/Clock bytes -- too-late case (vote/27aacde9...3247128.fix, expected Custom(19)/CommissionUpdateTooLate)" {
    const es_bytes = [_]u8{
        0x80, 0x97, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x80, 0x97, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xe0, 0xff, 0x07, 0x00, 0x00, 0x00, 0x00,
        0x00,
    };
    const es = try svc.EpochSchedule.fromBytes(&es_bytes);
    const slot: u64 = 3577270097; // this fixture's Clock.slot
    try std.testing.expectEqual(false, isCommissionUpdateAllowed(slot, es));
}

test "M9 vote KAT: is_commission_update_allowed on real fixture EpochSchedule/Clock bytes -- allowed case (vote/ba211ee4...3247128.fix, expected AccountDataTooSmall, NOT CommissionUpdateTooLate)" {
    const es_bytes = [_]u8{
        0x80, 0x97, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x80, 0x97, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xe0, 0xff, 0x07, 0x00, 0x00, 0x00, 0x00,
        0x00,
    };
    const es = try svc.EpochSchedule.fromBytes(&es_bytes);
    const slot: u64 = 3741272422; // this fixture's Clock.slot
    try std.testing.expectEqual(true, isCommissionUpdateAllowed(slot, es));
}

test "M9 vote: UpdateCommission success updates bps" {
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    var data_buf = initializedVoteData(node, withdrawer, voter, 1, 500);

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 1, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = withdrawer, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true },
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data_buf);
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    var data: [5]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 5, .little);
    data[4] = 8; // new commission pct (increase, so the "enforce" throttle runs -- slots_per_epoch=0 => always allowed)

    try execute(h.ctx, &data);
    const parsed = try vstate.VoteStateV4.parse(h.ctx.tx.accounts[0].data);
    try t.expectEqual(@as(u16, 800), parsed.state.inflation_rewards_commission_bps);
}

test "M9 vote: Withdraw partial + full close (zero-balance, deinitialize)" {
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    var data_buf = initializedVoteData(node, withdrawer, voter, 0, 500);

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 100_000_000, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = [_]u8{0x66} ** 32, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = withdrawer, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true },
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data_buf);
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var data: [12]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 3, .little);
    std.mem.writeInt(u64, data[4..12], 1_000_000, .little); // partial withdraw

    const before_recipient = h.ctx.tx.accounts[1].lamports;
    try execute(h.ctx, &data);
    try t.expectEqual(@as(u64, 99_000_000), h.ctx.tx.accounts[0].lamports);
    try t.expectEqual(before_recipient + 1_000_000, h.ctx.tx.accounts[1].lamports);
    // Partial withdraw leaves the account initialized (not deinitialized).
    try t.expect(!isUninitializedData(h.ctx.tx.accounts[0].data));

    // Full close: withdraw everything remaining.
    var data2: [12]u8 = undefined;
    std.mem.writeInt(u32, data2[0..4], 3, .little);
    std.mem.writeInt(u64, data2[4..12], 99_000_000, .little);
    try execute(h.ctx, &data2);
    try t.expectEqual(@as(u64, 0), h.ctx.tx.accounts[0].lamports);
    // Deinitialize zeroes the whole buffer.
    for (h.ctx.tx.accounts[0].data) |b| try t.expectEqual(@as(u8, 0), b);
}

test "M9 vote: Authorize(voter) rotates authorized voter, purges stale entries" {
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    const new_voter = [_]u8{0x77} ** 32;
    // Authorized-voter entry epoch (0) must be <= clock.epoch (0, from
    // defaultSysvars) -- `getAndUpdateAuthorizedVoter`'s carry-forward
    // requires an entry at-or-before the current epoch, matching real
    // Agave's `AuthorizedVoters` invariant (an authorized voter can't be
    // effective only in the future).
    var data_buf = initializedVoteData(node, withdrawer, voter, 0, 500);

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 1, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false }, // [1] Clock sysvar -- checkClockSysvarAccount requires the real pubkey here
        .{ .pubkey = withdrawer, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true },
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data_buf);
    defaultSysvars(&h); // clock.epoch=0, leader_schedule_epoch=0
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var data: [4 + 32 + 4]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little);
    @memcpy(data[4..36], &new_voter);
    std.mem.writeInt(u32, data[36..40], 0, .little); // VoteAuthorize::Voter

    try execute(h.ctx, &data);
    const parsed = try vstate.VoteStateV4.parse(h.ctx.tx.accounts[0].data);
    // New authority cached at leader_schedule_epoch+1 = 1.
    var found = false;
    for (parsed.state.tail.authorized_voters[0..parsed.state.tail.authorized_voters_len]) |av| {
        if (av.epoch == 1 and std.mem.eql(u8, &av.pubkey, &new_voter)) found = true;
    }
    try t.expect(found);
}

test "M9 vote: AuthorizeWithSeed -- base must sign, else MissingRequiredSignature" {
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    var data_buf = initializedVoteData(node, withdrawer, voter, 0, 500);
    const base = [_]u8{0x88} ** 32;
    const derived_owner = [_]u8{0} ** 32;
    const seed = "seed";
    const new_authority = [_]u8{0x99} ** 32;

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 1, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false }, // [1] Clock sysvar -- checkClockSysvarAccount requires the real pubkey here
        .{ .pubkey = base, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = false }, // base NOT signed yet
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data_buf);
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var data: [4 + 4 + 32 + 8 + seed.len + 32]u8 = undefined;
    var off: usize = 0;
    std.mem.writeInt(u32, data[off..][0..4], 10, .little);
    off += 4;
    std.mem.writeInt(u32, data[off..][0..4], 1, .little); // VoteAuthorize::Withdrawer
    off += 4;
    @memcpy(data[off..][0..32], &derived_owner);
    off += 32;
    std.mem.writeInt(u64, data[off..][0..8], seed.len, .little);
    off += 8;
    @memcpy(data[off..][0..seed.len], seed);
    off += seed.len;
    @memcpy(data[off..][0..32], &new_authority);
    off += 32;

    // Base not a signer -> empty signer set -> MissingRequiredSignature.
    try t.expectError(error.M9_Vote_MissingRequiredSignature, execute(h.ctx, &data));

    // Base signs -> derived key becomes the signer set -> but withdrawer
    // authority check needs the DERIVED key to equal the current
    // authorized_withdrawer, which it won't (random base/seed/owner) -- so
    // this still correctly fails MissingRequiredSignature, proving the
    // derivation path is exercised (not just short-circuited).
    h.ctx.tx.accounts[2].is_signer = true;
    try t.expectError(error.M9_Vote_MissingRequiredSignature, execute(h.ctx, &data));
}

test "M9 vote: AuthorizeChecked -- new-authority account must sign at its own position" {
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    const new_voter = [_]u8{0x77} ** 32;
    var data_buf = initializedVoteData(node, withdrawer, voter, 0, 500);

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 1, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false }, // [1] Clock sysvar -- checkClockSysvarAccount requires the real pubkey here
        .{ .pubkey = withdrawer, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true }, // [2] withdrawer signs
        .{ .pubkey = new_voter, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = false }, // [3] new authority -- NOT signed yet
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data_buf);
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2, 3 });
    defer h.popFrame();

    var data: [8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 7, .little); // AuthorizeChecked
    std.mem.writeInt(u32, data[4..8], 1, .little); // VoteAuthorize::Withdrawer

    try t.expectError(error.M9_Vote_MissingRequiredSignature, execute(h.ctx, &data));

    h.ctx.tx.accounts[3].is_signer = true; // new authority signs
    try execute(h.ctx, &data);
    const parsed = try vstate.VoteStateV4.parse(h.ctx.tx.accounts[0].data);
    try t.expectEqualSlices(u8, &new_voter, &parsed.state.authorized_withdrawer);
}

// ── Conformance KATs: garbage-tag-authorize-checkorder cluster ──────────
// (2026-07-18). Both reproduce the exact failure shape of real corpus
// fixtures (bytes/conditions verified against the .fix files named below,
// not invented) that were previously misclassified as `InvalidAccountData`
// because this file loaded+tag-checked the vote account's state before
// ever validating the Authorize family's own preconditions -- see this
// file's module-doc "Conformance cluster fix" note + `checkClockSysvarAccount`/
// `createWithSeed`'s doc comments for the full Agave citation chain.

test "M9 vote KAT: AuthorizeChecked with a garbage vote-account tag AND a non-Clock account at position 1 -> InvalidArgument (Clock check fires BEFORE the tag ever gets decoded), not InvalidAccountData" {
    // Reproduces vote/3328f6f70a564e20c4247af3c7c028b5a260b97b_3247128.fix:
    // AuthorizeChecked, 33-byte vote-account data (far too small for any
    // real V1/V3/V4 layout -- an adversarial/fuzzed tag), account position 1
    // holds an unrelated pubkey instead of the real Clock sysvar. Expected
    // result=InvalidArgument(2); pre-fix this file returned
    // InvalidAccountData(4) because `authorizeCore` decoded the vote tag
    // before any Clock-account check existed at all.
    const t = std.testing;
    var garbage_data = [_]u8{0xAB} ** 33; // 33 bytes: not a real tag, too short for any version

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 1, .data_len = garbage_data.len, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = [_]u8{0xEE} ** 32, .lamports = 0, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = true }, // [1] NOT the Clock sysvar
        .{ .pubkey = [_]u8{0x00} ** 32, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = false },
        .{ .pubkey = [_]u8{0x99} ** 32, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true }, // [3] new authority signs
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &garbage_data);
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2, 3 });
    defer h.popFrame();

    var data: [8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 7, .little); // AuthorizeChecked
    std.mem.writeInt(u32, data[4..8], 0, .little); // VoteAuthorize::Voter

    try t.expectError(error.M9_Vote_InvalidArgument, execute(h.ctx, &data));
}

test "M9 vote KAT: AuthorizeWithSeed whose owner arg ends in the PDA marker -> Custom(2)/IllegalOwner (create_with_seed's own precondition), not InvalidAccountData" {
    // Reproduces vote/c2ed95cf748e046d166acccfda6374be8da5bef8_3157971.fix:
    // AuthorizeWithSeed, `current_authority_derived_key_owner`'s trailing 21
    // bytes literally spell "ProgramDerivedAddress" -- real Agave's
    // `Pubkey::create_with_seed` rejects this (IllegalOwner) before the vote
    // account's own (also-garbage, in the real fixture) state is ever
    // touched. Expected result=Custom, custom_err=2.
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    var data_buf = initializedVoteData(node, withdrawer, voter, 0, 500);
    const base = [_]u8{0x88} ** 32;
    var pda_marker_owner = [_]u8{0xCC} ** 32;
    @memcpy(pda_marker_owner[11..32], "ProgramDerivedAddress");
    const seed = "seed";
    const new_authority = [_]u8{0x99} ** 32;

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 1, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
        .{ .pubkey = base, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true }, // base signs
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data_buf);
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var data: [4 + 4 + 32 + 8 + seed.len + 32]u8 = undefined;
    var off: usize = 0;
    std.mem.writeInt(u32, data[off..][0..4], 10, .little); // AuthorizeWithSeed
    off += 4;
    std.mem.writeInt(u32, data[off..][0..4], 1, .little); // VoteAuthorize::Withdrawer
    off += 4;
    @memcpy(data[off..][0..32], &pda_marker_owner);
    off += 32;
    std.mem.writeInt(u64, data[off..][0..8], seed.len, .little);
    off += 8;
    @memcpy(data[off..][0..seed.len], seed);
    off += seed.len;
    @memcpy(data[off..][0..32], &new_authority);
    off += 32;

    try t.expectError(error.M9_Vote_AddressCreateIllegalOwner, execute(h.ctx, &data));
}

// vex-2026-07-18 ("misc-modern-tag-admin-divergences" cluster, ~9 corpus
// fixtures): `storeV4`'s SIMD-0185 realloc-before-write. Both KATs below use
// an ArenaAllocator (not `std.testing.allocator` directly) so the harness's
// own fixed data_bufs bookkeeping doesn't double-free/leak-detect against
// `storeV4`'s account-growth realloc -- exactly the "leak is fine, an arena
// reclaims it in bulk" convention `main.zig`'s corpus runner already uses
// for the identical reason (per-fixture arena, reset every iteration; see
// that file's own module-doc comment).
test "M9 vote KAT: Authorize on an under-sized-but-rent-exempt account grows it to VOTE_ACCOUNT_DATA_LEN (SIMD-0185), reproduces vote/08076d044879c0e6d3198fe3106a7e06b0bd1c5a_3247128.fix's accounts_mismatch shape" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    const full_buf = initializedVoteData(node, withdrawer, voter, 0, 500);
    const undersized_len = 400; // < VOTE_ACCOUNT_DATA_LEN, comfortably holds the serialized prefix (well under 300 bytes for this minimal state)

    // Enough lamports to be rent-exempt at the GROWN (3762-byte) size under
    // this harness's `defaultSysvars` rent params: (3762+128)*3480*2.0 ==
    // 27,074,400 minimum; use 10x headroom.
    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 300_000_000, .data_len = undersized_len, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
        .{ .pubkey = withdrawer, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true }, // current authorized_withdrawer signs
    };
    var h = try Harness.init(aa, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data[0..undersized_len], full_buf[0..undersized_len]);
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    const new_authority = [_]u8{0x77} ** 32;
    var data: [4 + 32 + 4]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little); // Authorize
    @memcpy(data[4..36], &new_authority);
    std.mem.writeInt(u32, data[36..40], 1, .little); // VoteAuthorize::Withdrawer (no Clock-epoch bookkeeping to fight through)

    try execute(h.ctx, &data);
    try t.expectEqual(@as(usize, VOTE_ACCOUNT_DATA_LEN), h.ctx.tx.accounts[0].data.len);
    const parsed = try vstate.VoteStateV4.parse(h.ctx.tx.accounts[0].data);
    try t.expectEqualSlices(u8, &new_authority, &parsed.state.authorized_withdrawer);
}

test "M9 vote KAT: Authorize on an under-sized, NOT-rent-exempt-at-3762 account -> AccountNotRentExempt, not silent success (reproduces vote/caa521a3f7de3dcc283eed5a0475da99db9e7793_3247128.fix)" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;
    const full_buf = initializedVoteData(node, withdrawer, voter, 0, 500);
    const undersized_len = 400;

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 2_614, .data_len = undersized_len, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false }, // matches the byte-verified fixture's account[0] lamports exactly
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
        .{ .pubkey = withdrawer, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true }, // current authorized_withdrawer signs
    };
    var h = try Harness.init(aa, 10_000, &specs);
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data[0..undersized_len], full_buf[0..undersized_len]);
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    const new_authority = [_]u8{0x77} ** 32;
    var data: [4 + 32 + 4]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little); // Authorize
    @memcpy(data[4..36], &new_authority);
    std.mem.writeInt(u32, data[36..40], 1, .little); // VoteAuthorize::Withdrawer

    try t.expectError(error.M9_Vote_AccountNotRentExempt, execute(h.ctx, &data));
    // Real Agave never even reaches the write when the rent-exemption gate
    // fails -- account must be untouched at its original (undersized) length.
    try t.expectEqual(@as(usize, undersized_len), h.ctx.tx.accounts[0].data.len);
}

// ── Conformance KATs: 3 precondition-ordering fixes (2026-07-18) ───────────
// InitializeAccount positional Rent/Clock check + Withdraw/AuthorizeWithSeed
// upfront account-count guard -- see this file's module-doc fix notes for
// the full Agave citation chain + target fixture list.

test "M9 vote KAT: InitializeAccount with correctly-ordered Rent+Clock sysvar accounts (real client layout: [0] vote [1] Rent [2] Clock [3] node) succeeds -- the positional identity check must not reject the legitimate path" {
    const t = std.testing;
    const node = [_]u8{0x11} ** 32;
    const withdrawer = [_]u8{0x22} ** 32;
    const voter = [_]u8{0x33} ** 32;

    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 100_000_000, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_RENT_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
        .{ .pubkey = node, .lamports = 0, .data_len = 0, .owner = VOTE_PROGRAM_ID, .is_writable = false, .is_signer = true },
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2, 3 });
    defer h.popFrame();

    var data: [4 + 32 + 32 + 32 + 1]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 0, .little);
    @memcpy(data[4..36], &node);
    @memcpy(data[36..68], &voter);
    @memcpy(data[68..100], &withdrawer);
    data[100] = 5;

    try execute(h.ctx, &data);
    const parsed = try vstate.VoteStateV4.parse(h.ctx.tx.accounts[0].data);
    try t.expectEqualSlices(u8, &node, &parsed.state.node_pubkey);
}

test "M9 vote KAT: InitializeAccount with a non-Rent account at position 1 -> InvalidArgument, not InvalidAccountData (reproduces vote/84576eb8a7d3dff4face276a382454cf9b89cd7e_3247128.fix / d731b8c1e9926ca1d533f3a89d47ccd3457082d5_3247128.fix / 5828775fcfa2164fe392921fd6dbe1a7473f4207_3247128.fix / 02e8c3afcf445e827df8da8d22f5cae1a0de4bbe.fix shape)" {
    const t = std.testing;
    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 100_000_000, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = [_]u8{0xEE} ** 32, .lamports = 0, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false }, // [1] NOT the Rent sysvar
        .{ .pubkey = svc.SYSVAR_CLOCK_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    // Lamports comfortably rent-exempt -- isolates the positional identity
    // check from the (unrelated) rent-exemption check that runs after it.
    var data: [4 + 32 + 32 + 32 + 1]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 0, .little);
    @memset(data[4..], 0);

    try t.expectError(error.M9_Vote_InvalidArgument, execute(h.ctx, &data));
}

test "M9 vote KAT: InitializeAccount with a non-Clock account at position 2 (Rent at position 1 correct) -> InvalidArgument" {
    const t = std.testing;
    var specs = [_]AccountSpec{
        .{ .pubkey = [_]u8{0x44} ** 32, .lamports = 100_000_000, .data_len = VOTE_ACCOUNT_DATA_LEN, .owner = VOTE_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = svc.SYSVAR_RENT_ID, .lamports = 1, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false },
        .{ .pubkey = [_]u8{0xEE} ** 32, .lamports = 0, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false }, // [2] NOT the Clock sysvar
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var data: [4 + 32 + 32 + 32 + 1]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 0, .little);
    @memset(data[4..], 0);

    try t.expectError(error.M9_Vote_InvalidArgument, execute(h.ctx, &data));
}

test "M9 vote KAT: Withdraw with <2 accounts -> NotEnoughAccounts (missing_account, result=33), not InvalidAccountData (reproduces vote/6e8f25cb8fb8df2e385a8786537e5ef532e6a7ab_3157971.fix shape)" {
    const t = std.testing;
    var specs = [_]AccountSpec{voteOwnedSpec()};
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    defaultSysvars(&h);
    try h.pushFrame(0, &.{0}); // only the vote account -- Withdraw needs >=2 (recipient missing)
    defer h.popFrame();

    var data: [12]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 3, .little); // Withdraw
    std.mem.writeInt(u64, data[4..12], 1_000_000, .little);

    try t.expectError(error.M9_Vote_NotEnoughAccounts, execute(h.ctx, &data));
}

test "M9 vote KAT: AuthorizeWithSeed with <3 accounts -> NotEnoughAccounts (missing_account, result=33), not InvalidArgument (reproduces vote/b3c2ecb3674162469ba4aa8ab17c0d1d224ded86.fix shape: the account-count guard must fire BEFORE the Clock-account check even when the too-short list's account 1 isn't Clock)" {
    const t = std.testing;
    var specs = [_]AccountSpec{
        voteOwnedSpec(),
        .{ .pubkey = [_]u8{0xEE} ** 32, .lamports = 0, .data_len = 0, .owner = [_]u8{0} ** 32, .is_writable = false, .is_signer = false }, // NOT Clock -- but the count guard must fire first regardless
    };
    var h = try Harness.init(t.allocator, 10_000, &specs);
    defer h.deinit();
    defaultSysvars(&h);
    try h.pushFrame(0, &.{ 0, 1 }); // only 2 accounts -- AuthorizeWithSeed needs >=3
    defer h.popFrame();

    var data: [4 + 4 + 32 + 8 + 32]u8 = undefined; // seed len 0
    var off: usize = 0;
    std.mem.writeInt(u32, data[off..][0..4], 10, .little); // AuthorizeWithSeed
    off += 4;
    std.mem.writeInt(u32, data[off..][0..4], 1, .little); // VoteAuthorize::Withdrawer
    off += 4;
    @memset(data[off..][0..32], 0); // current_authority_derived_key_owner
    off += 32;
    std.mem.writeInt(u64, data[off..][0..8], 0, .little); // seed len 0
    off += 8;
    @memset(data[off..][0..32], 0); // new_authority
    off += 32;

    try t.expectError(error.M9_Vote_NotEnoughAccounts, execute(h.ctx, &data));
}
