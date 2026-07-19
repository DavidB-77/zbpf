//! Vexor BPF2 — M9: System native builtin program.
//!
//! ── Spec source ───────────────────────────────────────────────────────────
//!   • agave-v4.0.0-beta.7: programs/system/src/system_processor.rs:325-540
//!     (process_instruction match) + system_instruction.rs (enum)
//!   • sig: src/runtime/program/system/{execute.zig,instruction.zig,error.zig}
//!
//! ── Instruction enum (tag = u32 LE) ───────────────────────────────────────
//!     0  CreateAccount { lamports: u64, space: u64, owner: Pubkey }
//!     1  Assign { owner: Pubkey }
//!     2  Transfer { lamports: u64 }
//!     3  CreateAccountWithSeed { base, seed, lamports, space, owner }
//!     4  AdvanceNonceAccount
//!     5  WithdrawNonceAccount(lamports)
//!     6  InitializeNonceAccount(authorized: Pubkey)
//!     7  AuthorizeNonceAccount(authority: Pubkey)
//!     8  Allocate { space: u64 }
//!     9  AllocateWithSeed { base, seed, space, owner }
//!    10  AssignWithSeed { base, seed, owner }
//!    11  TransferWithSeed { lamports, from_seed, from_owner }
//!    12  UpgradeNonceAccount
//!    13  CreateAccountAllowPrefund (SIMD-0083 — gate dormant on testnet)
//!
//! ── Port status ────────────────────────────────────────────────────────────
//!   • Full: 0/1/2/3/4/5/6/7/8/9/10/11/12/13 — every variant is now handled.
//!   • Parser: full — every variant decodes its bincode payload.
//!   • Nonce family (2026-07-19, conformance-harness nonce port): 4/5/6
//!     (Advance/Withdraw/InitializeNonceAccount) now carry the NonceEnv they
//!     were missing (Tier-2 follow-up from task#105, closed) — derived
//!     PURELY from `ctx.sysvar_cache` (RecentBlockhashes + Rent), the same
//!     cache every other sysvar-consuming handler in this file already
//!     reads (see CreateAccount's vex-058 Rent citation). No bank/replay_
//!     stage plumbing was needed: the CPI InvokeContext already carries a
//!     `*const SysvarCache`, and the conformance harness populates it
//!     straight from the fixture's own accounts — see
//!     `checkSysvarAccount`/`environmentRecentBlockhash`'s doc comments for
//!     the exact Agave citations. Authorize(7)+Upgrade(12) were already
//!     handled (task#105 Tier-1: env-free ports of native/nonce.zig, locked
//!     by KAT e5/e6). 3/9/10/11/13 are also fully ported (WithSeed family +
//!     SIMD-0312).
//!
//! ── SIMD inventory ────────────────────────────────────────────────────────
//!   • SIMD-0083 (CreateAccountAllowPrefund) — variant 13. Gate dormant on
//!     testnet AND mainnet; rejecting parse for now is correct.
//!   • SIMD-0082 (Disable account loader special case) — affects loader,
//!     not system program.
//!
//! ── fix_ledger anchors ────────────────────────────────────────────────────
//!   • vex-058 — Rent / EpochSchedule reads in CreateAccount go via
//!     ctx.sysvar_cache.getRent() and propagate SysvarNotPopulated up.

const std = @import("std");
const ic = @import("../invoke_ctx.zig");
const InvokeContext = ic.InvokeContext;
const Pubkey32 = ic.Pubkey32;
const AccountView = ic.AccountView;
const trace = @import("mod.zig").trace;
const sysvar_cache_mod = @import("../sysvar_cache.zig");

pub const COMPUTE_UNITS: u64 = 150;

pub const Error = error{
    M9_System_OutOfCompute,
    M9_System_NoActiveFrame,
    M9_System_NotEnoughAccounts,
    M9_System_AccountIndexOutOfBounds,
    M9_System_InvalidInstructionData,
    M9_System_UnknownInstructionTag,
    M9_System_AccountAlreadyInUse,
    M9_System_ResultWithNegativeLamports,
    M9_System_InvalidProgramId,
    M9_System_InvalidAccountData,
    M9_System_InvalidAccountDataLength,
    // Conformance Lane C (2026-07-17): renamed from the removed
    // `M9_System_MaxSeedLengthExceeded` -- see `verifySeedAddress`'s doc
    // comment for the full citation. This is `solana_address::AddressError::
    // MaxSeedLengthExceeded` (discriminant 0) reinterpreted as
    // `InstructionError::Custom(0)` via `Address::create`'s own "incorrect
    // but existing behavior" `e as u64` cast (system_processor.rs:52,
    // comment at :49-50) -- a COMPLETELY DIFFERENT real-Agave code path
    // than `solana_system_interface::error::SystemError::
    // MaxSeedLengthExceeded` (that variant is declared in the interface
    // crate but never actually raised anywhere in
    // system_processor.rs/system_instruction.rs -- confirmed by grep
    // against agave-4.3.0-alpha.1-src -- so the old name/mapping here was
    // aliasing this real, live condition onto a dead enum variant's Custom
    // code).
    M9_System_AddressCreateMaxSeedLengthExceeded,
    M9_System_AddressWithSeedMismatch,
    M9_System_NonceNoRecentBlockhashes,
    M9_System_NonceBlockhashNotExpired,
    M9_System_NonceUnauthorized,
    M9_System_MissingRequiredSignature,
    M9_System_InsufficientFunds,
    // Nonce family (2026-07-19): `get_sysvar_with_account_check`'s OWN
    // sysvar-cache lookup (`SysvarCache::get_recent_blockhashes()`/
    // `get_rent()`) failing because the fixture's account list carries no
    // (positive-lamports) account at the sysvar's well-known pubkey --
    // Agave's `InstructionError::UnsupportedSysvar` (program-runtime/src/
    // sysvar_cache.rs:187-192/156-158). DISTINCT from
    // `M9_System_NonceNoRecentBlockhashes` (Custom(6)): that one fires when
    // the sysvar IS populated but its own entry list is empty; this one
    // fires when the sysvar isn't in the cache at all. See
    // `checkSysvarAccount`'s doc comment for the positional-identity check
    // that runs BEFORE this (mismatch there is `M9_System_InvalidArgument`,
    // not this).
    M9_System_NonceSysvarUnavailable,
    // Nonce family (2026-07-19): the plain builtin `InstructionError::
    // InsufficientFunds` (ordinal 5) that Withdraw/InitializeNonceAccount's
    // OWN balance checks raise directly (system_instruction.rs:21-23's
    // `checked_add` overflow guard, :114-121's uninitialized-balance check,
    // :139-148's partial-withdrawal rent-floor check, :181-188's
    // initialize rent-exempt check) -- a COMPLETELY DIFFERENT real Agave
    // condition from `M9_System_InsufficientFunds` above (which is
    // `transfer_verified`'s `SystemError::ResultWithNegativeLamports`,
    // Custom(1)). Do not conflate the two; see this file's own
    // `native_error_map.zig` mapping for the exact ordinal split (mirrors
    // the same distinction `M9_Vote_InsufficientFunds` already draws for
    // Vote's analogous plain-ordinal case).
    M9_System_NonceInsufficientFunds,
    // Nonce family (2026-07-19): `BorrowedInstructionAccount::set_state`
    // (transaction-context/src/instruction_accounts.rs:259-268) does NOT
    // resize the account -- if the new state's bincode-serialized size
    // exceeds the account's CURRENT data length, it returns
    // `InstructionError::AccountDataTooSmall` (ordinal 4) directly, without
    // ever attempting the write. This is DISTINCT from a genuine decode
    // failure (`InvalidAccountData`, ordinal 3) -- `encodeNonceState`'s own
    // `out.len < NONCE_STATE_SERIALIZED_SIZE` guard used to return the
    // latter for this exact condition. Reachable in practice: a nonce
    // account can be validly `Uninitialized` with as few as 8 bytes of data
    // (see `decodeNonceState`'s own doc comment on bincode's variable-length
    // enum encoding) -- `InitializeNonceAccount` on such an account
    // successfully passes every precondition, then tries to write the full
    // 80-byte `Current(Initialized(..))` record into that 8-byte buffer.
    // Byte-verified against system/0a3ee5bd0bcbba3b837cba6d46836509be7e2d54_
    // 533761.fix (accounts[0].data = 8 bytes, `\x01\x00\x00\x00\x00\x00\x00
    // \x00` = Current+Uninitialized; expected result=5 AccountDataTooSmall,
    // Vexor previously returned result=4 InvalidAccountData).
    M9_System_AccountDataTooSmall,
    M9_System_VariantPending_CreateAccount,
    M9_System_VariantPending_CreateAccountWithSeed,
    M9_System_VariantPending_AdvanceNonceAccount,
    M9_System_VariantPending_WithdrawNonceAccount,
    M9_System_VariantPending_InitializeNonceAccount,
    M9_System_VariantPending_AuthorizeNonceAccount,
    M9_System_VariantPending_AllocateWithSeed,
    M9_System_VariantPending_AssignWithSeed,
    M9_System_VariantPending_TransferWithSeed,
    M9_System_VariantPending_UpgradeNonceAccount,
    M9_System_VariantPending_CreateAccountAllowPrefund,
    // task#105 Tier-1: nonce Authorize(7)+Upgrade(12) on the CPI path.
    // Maps to Agave InstructionError::InvalidArgument (writable-fail / Upgrade
    // None branch) and InvalidAccountOwner (Upgrade non-System owner). These
    // do not affect bank_hash (tx-error/CU excluded) — only commit-or-not + the
    // resulting account bytes are consensus-critical — but distinct names keep
    // the failure surfaces auditable.
    M9_System_InvalidArgument,
    M9_System_InvalidAccountOwner,
    // Conformance M2.2: the three `set_owner()` preconditions (Agave
    // transaction-context/src/instruction_accounts.rs:91-111 -- "only the
    // owner can assign a new owner" / "only if writable" / "only if the
    // data is zero-initialized or empty"), all three of which return this
    // SAME ordinal. See executeAssign's doc comment for the fixture this
    // was found from.
    M9_System_ModifiedProgramId,
    // Conformance M2.2: `BorrowedInstructionAccount::set_lamports`
    // (transaction-context/src/instruction_accounts.rs:120-141), the shared
    // primitive real Agave's `transfer_verified` calls on BOTH `from` and
    // `to` for every lamport-moving System instruction (Transfer,
    // CreateAccount, CreateAccountWithSeed, CreateAccountAllowPrefund,
    // TransferWithSeed all funnel through it). Two preconditions, checked in
    // this order, before the lamport delta commits:
    //   1. `!is_owned_by_current_program() && new_lamports < old_lamports`
    //      (i.e. DEBITING an account this program doesn't own) ->
    //      ExternalAccountLamportSpend. Never fires on a credit (`to`),
    //      only a debit (`from`).
    //   2. `!is_writable()` -> ReadonlyLamportChange.
    // See `transferVerified`'s doc comment for the fixture this was found
    // from and why the previous `AccountNotWritable`/`InvalidAccountData`
    // checks were the wrong ordinals for this specific call path.
    M9_System_ExternalAccountLamportSpend,
    M9_System_ReadonlyLamportChange,
    // `BorrowedInstructionAccount::can_data_be_changed` (same file :338-348)
    // -- the DATA-resize/write counterpart of `set_lamports`'s writable
    // check above, a DIFFERENT ordinal. See `allocateAccountData`'s doc
    // comment.
    M9_System_ReadonlyDataModified,
    // `can_data_be_changed`'s OTHER precondition (same citation): not owned
    // by the currently-executing program. See executeAuthorizeNonce's doc
    // comment for the fixture this was found from.
    M9_System_ExternalAccountDataModified,
    // `checked_add_lamports`/`checked_sub_lamports`'s own `.ok_or(
    // InstructionError::ArithmeticOverflow)` -- the credit-side u64 overflow
    // case `transferVerified` guards explicitly (the debit side can't
    // overflow: it's already bounded by the "insufficient funds" check that
    // runs first). Previously miscategorized as ResultWithNegativeLamports
    // (a different, explicit early check, not this one).
    M9_System_ArithmeticOverflow,
};

pub const MAX_PERMITTED_DATA_LENGTH: u64 = 10 * 1024 * 1024;

const SYSTEM_PROGRAM_ID = @import("mod.zig").SYSTEM_PROGRAM_ID;

// ── Instruction parser (bincode tag = u32 LE) ─────────────────────────────

pub const Instruction = union(enum) {
    create_account: struct { lamports: u64, space: u64, owner: Pubkey32 },
    assign: struct { owner: Pubkey32 },
    transfer: struct { lamports: u64 },
    // task#15 FIX 2 (2026-06-11): WithSeed family ported into the CPI path.
    // `seed` borrows from ix_data (valid for the dispatch call). Carrier #12
    // (@414674115) class: address = SHA256(base|seed|owner), NO PDA marker.
    create_account_with_seed: struct { base: Pubkey32, seed: []const u8, lamports: u64, space: u64, owner: Pubkey32 },
    advance_nonce_account: void, // pending (needs NonceEnv/bank state — see execute())
    withdraw_nonce_account: u64, // pending
    initialize_nonce_account: Pubkey32, // pending
    authorize_nonce_account: Pubkey32, // pending
    allocate: struct { space: u64 },
    allocate_with_seed: struct { base: Pubkey32, seed: []const u8, space: u64, owner: Pubkey32 },
    assign_with_seed: struct { base: Pubkey32, seed: []const u8, owner: Pubkey32 },
    transfer_with_seed: struct { lamports: u64, from_seed: []const u8, from_owner: Pubkey32 },
    upgrade_nonce_account: void, // pending
    // PR-5m (2026-05-18): SIMD-0312 activated on testnet at slot 406,604,256
    // (ep 954). Wire-form payload matches CreateAccount (lamports, space, owner).
    create_account_allow_prefund: struct { lamports: u64, space: u64, owner: Pubkey32 },
};

pub fn decode(ix_data: []const u8) Error!Instruction {
    if (ix_data.len < 4) return error.M9_System_InvalidInstructionData;
    const tag = std.mem.readInt(u32, ix_data[0..4], .little);
    const body = ix_data[4..];
    switch (tag) {
        0 => {
            if (body.len < 8 + 8 + 32) return error.M9_System_InvalidInstructionData;
            return .{ .create_account = .{
                .lamports = std.mem.readInt(u64, body[0..8], .little),
                .space = std.mem.readInt(u64, body[8..16], .little),
                .owner = body[16..48].*,
            } };
        },
        1 => {
            if (body.len < 32) return error.M9_System_InvalidInstructionData;
            return .{ .assign = .{ .owner = body[0..32].* } };
        },
        2 => {
            if (body.len < 8) return error.M9_System_InvalidInstructionData;
            return .{ .transfer = .{ .lamports = std.mem.readInt(u64, body[0..8], .little) } };
        },
        3 => {
            // CreateAccountWithSeed { base(32), seed(String: u64 len + bytes),
            //   lamports(u64), space(u64), owner(32) }.
            // Mirrors system_v2.zig execute() .CreateAccountWithSeed parser +
            // Agave system_instruction.rs CreateAccountWithSeed bincode layout.
            if (body.len < 32 + 8) return error.M9_System_InvalidInstructionData;
            const base: Pubkey32 = body[0..32].*;
            const seed_len = std.mem.readInt(u64, body[32..40], .little);
            // vex-2026-07-16-seedlen-ovf: seed_len is attacker-controlled
            // (read straight from ix_data) -- a crafted fixture/instruction
            // with a huge seed_len (e.g. near u64::MAX) made this bound check
            // itself overflow u64 with plain `+`, which panics in Debug/
            // ReleaseSafe builds (integer-overflow trap), not just returns
            // the intended InvalidInstructionData. Saturating add fixes it:
            // an overflowing sum saturates to maxInt(u64), which is always
            // >= any real body.len, so the check still correctly rejects the
            // fixture -- same outcome as a non-overflowing "too short" case,
            // just reached without crashing the process. Found via
            // vexor-conformance M2's full-corpus native-dispatch run (in-
            // process, so this crash would otherwise take the whole run down
            // the same way session.zig:678 did for the BPF path in M1).
            if (body.len < 40 +| seed_len +| 8 +| 8 +| 32) return error.M9_System_InvalidInstructionData;
            const seed = body[40 .. 40 + seed_len];
            // vex-2026-07-17-seed-utf8: bincode deserializes `seed` as a real
            // Rust `String` (SystemInstruction::CreateAccountWithSeed's field
            // type, solana-system-interface), which requires valid UTF-8 --
            // a non-UTF8 byte sequence fails deserialization with
            // InstructionError::InvalidInstructionData BEFORE address
            // derivation ever runs. zbpf's decode took the seed as a raw
            // byte slice with no such validation, so an adversarial non-UTF8
            // seed instead reached verifySeedAddress and (legitimately)
            // failed there with AddressWithSeedMismatch -- the wrong error,
            // reached the wrong way. Conformance M2.2 finding (byte-level
            // verified, not guessed): 30 test-vectors fixtures, e.g.
            // system/9c2b8822...3246859.fix (AssignWithSeed, seed bytes
            // efbea1c2...ff -- 0xff is not a valid UTF-8 lead byte).
            if (!std.unicode.utf8ValidateSlice(seed)) return error.M9_System_InvalidInstructionData;
            const rest = body[40 + seed_len ..];
            return .{ .create_account_with_seed = .{
                .base = base,
                .seed = seed,
                .lamports = std.mem.readInt(u64, rest[0..8], .little),
                .space = std.mem.readInt(u64, rest[8..16], .little),
                .owner = rest[16..48].*,
            } };
        },
        4 => return .advance_nonce_account,
        5 => {
            if (body.len < 8) return error.M9_System_InvalidInstructionData;
            return .{ .withdraw_nonce_account = std.mem.readInt(u64, body[0..8], .little) };
        },
        6 => {
            if (body.len < 32) return error.M9_System_InvalidInstructionData;
            return .{ .initialize_nonce_account = body[0..32].* };
        },
        7 => {
            if (body.len < 32) return error.M9_System_InvalidInstructionData;
            return .{ .authorize_nonce_account = body[0..32].* };
        },
        8 => {
            if (body.len < 8) return error.M9_System_InvalidInstructionData;
            return .{ .allocate = .{ .space = std.mem.readInt(u64, body[0..8], .little) } };
        },
        9 => {
            // AllocateWithSeed { base(32), seed(String), space(u64), owner(32) }.
            if (body.len < 32 + 8) return error.M9_System_InvalidInstructionData;
            const base: Pubkey32 = body[0..32].*;
            const seed_len = std.mem.readInt(u64, body[32..40], .little);
            // vex-2026-07-16-seedlen-ovf (see CreateAccountWithSeed above).
            if (body.len < 40 +| seed_len +| 8 +| 32) return error.M9_System_InvalidInstructionData;
            const seed = body[40 .. 40 + seed_len];
            // vex-2026-07-17-seed-utf8 (see CreateAccountWithSeed above).
            if (!std.unicode.utf8ValidateSlice(seed)) return error.M9_System_InvalidInstructionData;
            const rest = body[40 + seed_len ..];
            return .{ .allocate_with_seed = .{
                .base = base,
                .seed = seed,
                .space = std.mem.readInt(u64, rest[0..8], .little),
                .owner = rest[8..40].*,
            } };
        },
        10 => {
            // AssignWithSeed { base(32), seed(String), owner(32) }.
            if (body.len < 32 + 8) return error.M9_System_InvalidInstructionData;
            const base: Pubkey32 = body[0..32].*;
            const seed_len = std.mem.readInt(u64, body[32..40], .little);
            // vex-2026-07-16-seedlen-ovf (see CreateAccountWithSeed above).
            if (body.len < 40 +| seed_len +| 32) return error.M9_System_InvalidInstructionData;
            const seed = body[40 .. 40 + seed_len];
            // vex-2026-07-17-seed-utf8 (see CreateAccountWithSeed above).
            if (!std.unicode.utf8ValidateSlice(seed)) return error.M9_System_InvalidInstructionData;
            const owner = body[40 + seed_len ..][0..32].*;
            return .{ .assign_with_seed = .{ .base = base, .seed = seed, .owner = owner } };
        },
        11 => {
            // TransferWithSeed { lamports(u64), from_seed(String), from_owner(32) }.
            if (body.len < 8 + 8) return error.M9_System_InvalidInstructionData;
            const lamports = std.mem.readInt(u64, body[0..8], .little);
            const seed_len = std.mem.readInt(u64, body[8..16], .little);
            // vex-2026-07-16-seedlen-ovf (see CreateAccountWithSeed above).
            if (body.len < 16 +| seed_len +| 32) return error.M9_System_InvalidInstructionData;
            const seed = body[16 .. 16 + seed_len];
            // vex-2026-07-17-seed-utf8 (see CreateAccountWithSeed above).
            if (!std.unicode.utf8ValidateSlice(seed)) return error.M9_System_InvalidInstructionData;
            const from_owner = body[16 + seed_len ..][0..32].*;
            return .{ .transfer_with_seed = .{
                .lamports = lamports,
                .from_seed = seed,
                .from_owner = from_owner,
            } };
        },
        12 => return .upgrade_nonce_account,
        13 => {
            // SIMD-0312 — same wire shape as CreateAccount (variant 0).
            if (body.len < 8 + 8 + 32) return error.M9_System_InvalidInstructionData;
            return .{ .create_account_allow_prefund = .{
                .lamports = std.mem.readInt(u64, body[0..8], .little),
                .space = std.mem.readInt(u64, body[8..16], .little),
                .owner = body[16..48].*,
            } };
        },
        else => return error.M9_System_UnknownInstructionTag,
    }
}

// ── Dispatch ──────────────────────────────────────────────────────────────

pub fn execute(ctx: *InvokeContext, ix_data: []const u8) Error!void {
    ctx.consumeCompute(COMPUTE_UNITS) catch return error.M9_System_OutOfCompute;
    const ix = try decode(ix_data);
    trace("M9.system.execute (variant={s})", .{@tagName(ix)});

    return switch (ix) {
        .transfer => |t| executeTransfer(ctx, t.lamports),
        .assign => |a| executeAssign(ctx, a.owner),
        .allocate => |al| executeAllocate(ctx, al.space),
        .create_account => |c| executeCreateAccount(ctx, c.lamports, c.space, c.owner),
        // task#15 FIX 2 (2026-06-11): WithSeed family — canonical logic ported
        // into the CPI path (no module-cycle bridge to native/system_v2.zig is
        // possible: production vex_bpf2 imports only vex_crypto, and vex_svm
        // imports vex_bpf2 — see build.zig:225-234). These mirror system_v2.zig
        // execCreateAccountWithSeed/execAllocateWithSeed/execAssignWithSeed/
        // execTransferWithSeed byte-for-byte; the differential KAT proves it.
        .create_account_with_seed => |c| executeCreateAccountWithSeed(ctx, &c.base, c.seed, c.lamports, c.space, c.owner),
        .allocate_with_seed => |a| executeAllocateWithSeed(ctx, &a.base, a.seed, a.space, a.owner),
        .assign_with_seed => |a| executeAssignWithSeed(ctx, &a.base, a.seed, a.owner),
        .transfer_with_seed => |t| executeTransferWithSeed(ctx, t.from_seed, &t.from_owner, t.lamports),
        // Nonce ops (task#105 Tier-1, 2026-06-21 + Tier-2, 2026-07-19 — ALL
        // SIX now handled on the CPI path):
        //   • Authorize(7) + Upgrade(12): env-free (Versions::authorize/
        //     upgrade touch only the account's own bytes + the signer set).
        //     Byte-faithful ports of native/nonce.zig execAuthorizeNonce/
        //     execUpgradeNonce (differential KAT e5/e6), Upgrade's
        //     owner==System check mirrored from the PROCESSOR (Agave
        //     system_processor.rs:476-478) since the inner handler omits it.
        //   • Advance(4)/Withdraw(5)/Initialize(6): the previously-missing
        //     NonceEnv (recent_blockhash + lamports_per_signature + a
        //     rent-minimum fn) is now derived straight from
        //     `ctx.sysvar_cache` (RecentBlockhashes + Rent) -- the SAME cache
        //     every other sysvar consumer in this file already reads (vex-058
        //     precedent), populated by whichever embedder wires
        //     `ctx.sysvar_cache` (the conformance harness's
        //     `FixtureSysvarBank`, or replay_stage's real bank-backed
        //     populate). No separate NonceEnv plumbing needed after all — see
        //     `checkSysvarAccount`/`environmentRecentBlockhash`'s doc
        //     comments for the exact Agave citations these three mirror.
        .advance_nonce_account => executeAdvanceNonce(ctx),
        .withdraw_nonce_account => |lamports| executeWithdrawNonce(ctx, lamports),
        .initialize_nonce_account => |authorized| executeInitializeNonce(ctx, authorized),
        .authorize_nonce_account => |new_authority| executeAuthorizeNonce(ctx, new_authority),
        .upgrade_nonce_account => executeUpgradeNonce(ctx),
        // PR-5m (2026-05-18): SIMD-0312 wire into BPF CPI dispatch.
        // (The header comment SIMD-0083/"dormant" is stale; SIMD-0312
        //  activated on testnet at slot 406,604,256, ep 954, per
        //  /home/davidb/vex-fd-dev/src/vex_svm/native/system_v2.zig:712.)
        // The native handler at system_v2.zig:415 has been correct since
        // SIMD-0312 landed; this CPI dispatch path returning
        // VariantPending was the gap. Empirically suspected as the
        // Hyperlane carrier (tx[563] @ slot 409321603) where deep BPF
        // CPIs invoke System with variant 13 to fund newly-created PDAs.
        .create_account_allow_prefund => |c| executeCreateAccountAllowPrefund(ctx, c.lamports, c.space, c.owner),
    };
}

// ── Handler: Transfer ─────────────────────────────────────────────────────
// Mirrors agave system_processor.rs transfer() at:325-376.
// Pre:
//   - 2 accounts in borrow set: from(0), to(1).
//   - from is writable + signer.
//   - from.owner == SystemProgram (checked implicitly: only SystemProgram
//     can debit from a System-owned account).
/// Mirrors `BorrowedInstructionAccount::set_lamports` (Agave transaction-
/// context/src/instruction_accounts.rs:120-141) -- the shared primitive
/// EVERY lamport mutation in this file funnels through in real Agave
/// (`transfer_verified`, called by `transfer`/`transfer_with_seed`/
/// `create_account`/`create_account_allow_prefund`). Two preconditions,
/// checked in this exact order, before the new balance commits:
///   1. debiting (`new_lamports < a.lamports`) an account NOT owned by the
///      currently-executing program (System) -> ExternalAccountLamportSpend.
///      Structurally can't fire on a credit (new_lamports > old).
///   2. not writable -> ReadonlyLamportChange.
/// Conformance M2.2: found via `system/instr-1111...2407.fix`-adjacent
/// fixtures where a Transfer's `to` account was the fixture's own
/// `program_id` (demoted to non-writable by the harness's "demote program
/// write locks" fix -- see native_instr.zig) -- real Agave debits `from`
/// FIRST, then fails crediting `to`, so the correct partial-mutation state
/// on that failure is "from debited, to unchanged," which requires this
/// exact per-side check-then-mutate shape (not an upfront check on both
/// sides before either mutates, which is what every caller had before).
fn setLamports(a: *AccountView, new_lamports: u64) Error!void {
    if (!std.mem.eql(u8, &a.owner, &SYSTEM_PROGRAM_ID) and new_lamports < a.lamports) {
        return error.M9_System_ExternalAccountLamportSpend;
    }
    if (!a.is_writable) return error.M9_System_ReadonlyLamportChange;
    a.lamports = new_lamports;
}

/// Mirrors Agave `transfer_verified` (system_processor.rs:214-240) exactly:
/// `from` must carry no data (InvalidArgument, NOT InvalidAccountData --
/// the previous mapping here was an unverified guess), must have sufficient
/// funds (Custom(1) ResultWithNegativeLamports), then `from` is debited and
/// `to` is credited via `setLamports` (see its own doc comment) -- NOT
/// upfront writable/owner checks before any mutation, since real Agave
/// mutates `from` before ever touching `to`.
fn transferVerified(from: *AccountView, to: *AccountView, lamports: u64) Error!void {
    if (from.data.len != 0) return error.M9_System_InvalidArgument;
    if (lamports > from.lamports) return error.M9_System_ResultWithNegativeLamports;
    try setLamports(from, from.lamports - lamports); // safe: bounded by the check above
    const new_to = std.math.add(u64, to.lamports, lamports) catch return error.M9_System_ArithmeticOverflow;
    try setLamports(to, new_to);
}

fn executeTransfer(ctx: *InvokeContext, lamports: u64) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 2) return error.M9_System_NotEnoughAccounts;
    const from_idx = frame.account_indices[0];
    const to_idx = frame.account_indices[1];
    if (from_idx >= ctx.tx.accounts.len or to_idx >= ctx.tx.accounts.len)
        return error.M9_System_AccountIndexOutOfBounds;
    const from = &ctx.tx.accounts[from_idx];
    const to = &ctx.tx.accounts[to_idx];

    // Agave system_processor.rs transfer(): signer check FIRST, then
    // transfer_verified (see its doc comment -- no upfront writable checks).
    if (!from.is_signer) return error.M9_System_MissingRequiredSignature;
    try transferVerified(from, to, lamports);
}

// ── Handler: Assign ───────────────────────────────────────────────────────
// Mirrors agave system_processor.rs assign() at:194-228.
// Pre: 1 account in borrow set, account is signer and writable.
/// True if every byte in `data` is zero (Agave's `is_zeroed`, transaction-
/// context/src/instruction_accounts.rs, consulted by `set_owner` -- see
/// `executeAssign`'s doc comment). Empty data counts as zeroed.
fn isZeroed(data: []const u8) bool {
    for (data) |b| {
        if (b != 0) return false;
    }
    return true;
}

fn executeAssign(ctx: *InvokeContext, new_owner: Pubkey32) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 1) return error.M9_System_NotEnoughAccounts;
    const idx = frame.account_indices[0];
    if (idx >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;
    const a = &ctx.tx.accounts[idx];
    // task#15 FIX 3 (2026-06-11): canonical Agave assign() ORDER — the
    // already-owned NO-OP check runs BEFORE the signer check (Agave
    // system_processor.rs assign():194-210; FD fd_system_program.c:227-228;
    // native/system_v2.assign():418). The pre-fix CPI order checked the signer
    // FIRST, so Assign(owner) on an account already owned by `owner` but NOT
    // signed returned MissingRequiredSignature where the cluster returns Ok —
    // a failed-tx-vs-success divergence. The differential KAT ("diff c") caught
    // it.
    if (std.mem.eql(u8, &a.owner, &new_owner)) return; // no work to do
    if (!a.is_signer) return error.M9_System_MissingRequiredSignature;
    // Conformance M2.2 (2026-07-16): `assign()` calls `account.set_owner()`
    // (Agave transaction-context/src/instruction_accounts.rs:91-111), which
    // re-checks THREE preconditions before mutating -- all missing here
    // pre-fix (the stale comment above claimed "Agave's assign() does NOT
    // check writability," which was true of `assign()` ITSELF but false of
    // `set_owner()`, the function `assign()` actually calls to do the
    // mutation): (1) the account must currently be owned by THIS program
    // (System) -- "only the owner can assign a new owner"; (2) the account
    // must be writable; (3) the account's data must be all-zero (or empty)
    // -- "you can only reassign ownership of an empty account," preventing
    // an attacker from grabbing ownership of a populated account. Found via
    // 59 `test-vectors` fixtures expecting ModifiedProgramId where Vexor
    // instead blindly reassigned ownership on a non-empty-data account
    // (e.g. system/4e1f6f66...fix: `to`-account data_len=14600, non-zero).
    if (!std.mem.eql(u8, &a.owner, &SYSTEM_PROGRAM_ID)) return error.M9_System_ModifiedProgramId;
    if (!a.is_writable) return error.M9_System_ModifiedProgramId;
    if (!isZeroed(a.data)) return error.M9_System_ModifiedProgramId;
    a.owner = new_owner;
}

// ── Handler: CreateAccount ────────────────────────────────────────────────
// r75-bug-class-b-create-account (2026-05-06): mirrors agave system_processor.rs
// create_account() — System variant 0, the InitializePriorityFeeDistributionAccount
// CPI carrier. Until now this returned VariantPending → mapped to
// M6_CpiHandlerNotReady at the syscall boundary → tx revert → Vexor missed
// the per-slot PriorityFeeDistribution PDA init → bank_hash diverged from
// slot ~345 onwards (when the cluster's first non-skipped InitPFDA tx fires).
//
// CreateAccount = Transfer (from→to) + Allocate (to.data sized to `space`) +
// Assign (to.owner ← `owner`). Pre-checks: from is writable+signer, to is
// writable+signer (PDA signed via cpi.zig signers_seeds for Anchor `init`),
// to is currently System-owned with zero lamports + zero data length.
// ── Handler: CreateAccountAllowPrefund (SIMD-0312, variant 13) ───────────
// PR-5m (2026-05-18): port of the native handler at system_v2.zig:378-429
// to the BPF CPI dispatch path. Differences from CreateAccount:
//   1. `to` is at frame.account_indices[0] (NOT [1]). The transfer source
//      `from` is at account_indices[1] only when lamports > 0; otherwise
//      no source account is present (caller provides only `to`).
//   2. NO `account_already_in_use` check on `to` — the whole point of
//      prefund is allowing `to` to already hold lamports (paid by an
//      external party before this ix runs).
//   3. The transfer / signer-check on `from` only fires when lamports > 0.
//
// SIMD-0312 active on testnet at slot 406,604,256 (ep 954). Prior to this
// PR, BPF programs CPI'ing into System with variant 13 hard-rejected with
// `M9_System_VariantPending_CreateAccountAllowPrefund`, causing the entire
// outer tx (incl. caller mutations) to revert silently on Vexor while
// succeeding on cluster — a bank_hash divergence carrier.
fn executeCreateAccountAllowPrefund(
    ctx: *InvokeContext,
    lamports: u64,
    space: u64,
    new_owner: Pubkey32,
) Error!void {
    // Agave system_processor.rs:528-531 -- the feature-gate check is the
    // FIRST thing in this match arm, before even the account-count check.
    // See InvokeContext.create_account_allow_prefund_active's doc comment.
    if (!ctx.create_account_allow_prefund_active) return error.M9_System_InvalidInstructionData;

    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    // At minimum need the `to` account at index 0.
    if (frame.account_indices.len < 1) return error.M9_System_NotEnoughAccounts;
    const to_idx = frame.account_indices[0];
    if (to_idx >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;
    const to = &ctx.tx.accounts[to_idx];

    // Conformance M2.2: reordered + gained the missing already-in-use gate
    // to match Agave's real create_account_allow_prefund() exactly:
    // allocate_and_assign(to, ...) = allocate()?; assign()?. allocate()'s
    // own is_signer check comes first (NOT an upfront writable check --
    // there is none here in real Agave; "No account_already_in_use check"
    // in the old comment conflated the LAMPORTS relaxation (real, SIMD-0312
    // -specific) with allocate()'s own data/owner already-in-use gate
    // (NOT relaxed -- still required) which `allocateAccountData` supplies.
    if (!to.is_signer) return error.M9_System_MissingRequiredSignature;
    // allocateAccountData: data-non-empty||owner!=System -> AccountAlreadyInUse;
    // space>MAX -> InvalidAccountDataLength; NOW ALSO checks writability
    // itself (ReadonlyDataModified, matching set_data_length's real
    // position -- see its own doc comment) before resizing+zeroing.
    // set_owner()'s OWN separate writable check (ModifiedProgramId) is
    // structurally unreachable after this succeeds: allocate() always runs
    // before assign() in real Agave, and both require writable, so
    // allocateAccountData's check is strictly the first one that CAN fire.
    try allocateAccountData(ctx, to, space);
    assignAccountOwner(to, &new_owner);

    // Transfer iff lamports > 0; requires a second `from` account at idx 1.
    if (lamports > 0) {
        if (frame.account_indices.len < 2) return error.M9_System_NotEnoughAccounts;
        const from_idx = frame.account_indices[1];
        if (from_idx >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;
        const from = &ctx.tx.accounts[from_idx];
        if (!from.is_signer) return error.M9_System_MissingRequiredSignature;
        try transferVerified(from, to, lamports);
    }
}

fn executeCreateAccount(ctx: *InvokeContext, lamports: u64, space: u64, new_owner: Pubkey32) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 2) return error.M9_System_NotEnoughAccounts;
    const from_idx = frame.account_indices[0];
    const to_idx = frame.account_indices[1];
    if (from_idx >= ctx.tx.accounts.len or to_idx >= ctx.tx.accounts.len)
        return error.M9_System_AccountIndexOutOfBounds;
    const from = &ctx.tx.accounts[from_idx];
    const to = &ctx.tx.accounts[to_idx];

    // Conformance M2.2: reordered to match Agave's real create_account()
    // exactly (system_processor.rs:150-179): the lamports-in-use check runs
    // FIRST, then allocate_and_assign (which itself gates on to.is_signer,
    // THEN the data/owner already-in-use check `allocateAccountData`
    // supplies -- previously MISSING here entirely, only the lamports check
    // existed), THEN transfer(from -> to) LAST (previously ran first, before
    // allocate/assign -- wrong order, and skipped the already-in-use gate).
    if (to.lamports != 0) return error.M9_System_AccountAlreadyInUse;
    if (!to.is_signer) return error.M9_System_MissingRequiredSignature;
    // allocateAccountData now checks writability itself (ReadonlyDataModified,
    // matching set_data_length's real position) -- set_owner()'s own later
    // writable check is structurally unreachable after this succeeds; see
    // allocateAccountData's doc comment.
    try allocateAccountData(ctx, to, space);
    assignAccountOwner(to, &new_owner);

    if (!from.is_signer) return error.M9_System_MissingRequiredSignature;
    try transferVerified(from, to, lamports);
}

// ── Handler: Allocate ─────────────────────────────────────────────────────
// Mirrors agave system_processor.rs allocate() at:230-277.
// Pre: 1 account, signer + writable, currently System-owned, currently
//      data.len == 0. Sets data.len to `space` (zeroes implicit).
fn executeAllocate(ctx: *InvokeContext, space: u64) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 1) return error.M9_System_NotEnoughAccounts;
    const idx = frame.account_indices[0];
    if (idx >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;
    const a = &ctx.tx.accounts[idx];
    // Agave system_processor.rs allocate():75-101 — exact order:
    //   (1) authority must sign, (2) AccountAlreadyInUse if !data.is_empty()
    //   OR owner != system, (3) space > MAX → InvalidAccountDataLength,
    //   (4) set_data_length(space) -- which is where the writability check
    //   ACTUALLY lives (can_data_be_resized -> can_data_be_changed,
    //   ReadonlyDataModified), last, not upfront.
    //
    // Conformance Lane C (2026-07-17): this handler used to duplicate
    // allocateAccountData's body inline with an extra, wrongly-positioned
    // `!a.is_writable -> M9_System_AccountNotWritable` check run BEFORE
    // steps (2)/(3) -- a fictional ordinal (no Agave InstructionError named
    // "AccountNotWritable") that also pre-empted the real
    // AccountAlreadyInUse/InvalidAccountDataLength checks whenever a
    // fixture's account happened to be non-writable AND already-in-use (or
    // over MAX_PERMITTED_DATA_LENGTH). 45 test-vectors fixtures caught
    // this: expected Custom(0)/Custom(3)/ReadonlyDataModified depending on
    // which OTHER precondition the fixture's account state actually hit
    // first, all conflated under one wrong ordinal. Now delegates to
    // allocateAccountData, the shared primitive that already has the
    // correct order (used by CreateAccountWithSeed/AllocateWithSeed/
    // CreateAccountAllowPrefund) instead of a second, buggy copy of the
    // same logic.
    if (!a.is_signer) return error.M9_System_MissingRequiredSignature;
    try allocateAccountData(ctx, a, space);
}

// ── WithSeed family (task#15 FIX 2, 2026-06-11) ────────────────────────────
// Canonical logic ported into the CPI path. Byte-for-byte mirror of
// native/system_v2.zig (which mirrors FD fd_system_program.c + Agave
// programs/system/src/system_processor.rs). A module-cycle bridge to
// system_v2.zig is impossible (production vex_bpf2 imports only vex_crypto;
// vex_svm imports vex_bpf2 — build.zig:225-234), so the canonical
// derivation/checks are reproduced here and locked to system_v2 via the
// differential KAT (kat_system_cpi_native_diff.zig).

const PDA_MARKER = "ProgramDerivedAddress"; // 21 bytes

/// Re-derive an account address from (base, seed, owner) and compare with
/// `expected`. Mirrors system_v2.verifySeedAddress + Agave
/// solana_pubkey::Pubkey::create_with_seed + FD fd_pubkey_create_with_seed.
///
/// carrier #12 (2026-06-11 @414674115): the address is SHA256(base|seed|owner)
/// with NO "ProgramDerivedAddress" marker — that 21-byte suffix belongs ONLY
/// to create_program_address / find_program_address (real PDAs), never to
/// create_with_seed. Appending it derives the wrong address → every
/// createAccountWithSeed (stake/nonce/derived accounts) hits
/// AddressWithSeedMismatch → Vexor rolls back a tx the cluster executed.
///
/// Conformance Lane C (2026-07-17): VERIFIED against
/// agave-4.3.0-alpha.1-src's real call chain, both preconditions below.
/// `Address::create` (system_processor.rs:43-72) calls
/// `Pubkey::create_with_seed(base, seed, owner).map_err(|e| e as u64)?`
/// (:52) — its own doc comment (:49-50) flags this exact cast as
/// "incorrect, but it's the existing behavior" (must be preserved
/// byte-for-byte for consensus). `solana_address::AddressError` (aka
/// `PubkeyError`, solana-address-2.6.1/src/error.rs:5-10) declares
/// `MaxSeedLengthExceeded=0, InvalidSeeds=1, IllegalOwner=2` in enum
/// order; `Pubkey::create_with_seed` itself (solana-address-2.6.1/src/
/// lib.rs:283-301) raises `MaxSeedLengthExceeded` for `seed.len() >
/// MAX_SEED_LEN(32)` and `IllegalOwner` for an owner ending in the PDA
/// marker. The `e as u64` cast yields the bare discriminant (0 or 2),
/// which then flows through `InstructionError::from<T: ToPrimitive>`
/// (solana-instruction-error-2.3.0/src/lib.rs:360-406): none of that
/// impl's named builtin constants match (they are all `n << 32` for
/// n>=1, per solana-program-error-3.0.1/src/lib.rs:15-39), so it falls to
/// the `_` arm — `error >> 32 == 0` is true for both 0 and 2, giving
/// `InstructionError::Custom(error as u32)` in BOTH cases: Custom(0) for
/// too-long-seed, Custom(2) for IllegalOwner. This is a real, confirmed
/// Agave quirk, not a guess.
fn verifySeedAddress(
    expected: *const Pubkey32,
    base: *const Pubkey32,
    seed: []const u8,
    owner: *const Pubkey32,
) Error!void {
    // MAX_SEED_LEN = 32 (Agave). See doc comment above: real Agave's
    // AddressError::MaxSeedLengthExceeded (discriminant 0) reinterprets as
    // InstructionError::Custom(0) via Address::create's legacy `e as u64`
    // cast -- NOT SystemError::MaxSeedLengthExceeded (Custom(4), a
    // different enum, never actually raised by the real processor).
    if (seed.len > 32) return error.M9_System_AddressCreateMaxSeedLengthExceeded;

    // IllegalOwner guard (FD fd_pubkey_utils.c memcmp(owner+11, marker, 21)):
    // owner must NOT end with the PDA marker, else create_with_seed could
    // collide into PDA space. owner[11..32] is the trailing 21 bytes.
    // Custom(2) via the SAME legacy cast as the seed-length check above
    // (IllegalOwner discriminant=2) -- already correctly mapped here
    // (`M9_System_InvalidProgramId` -> custom(2)) before this pass; the
    // name is a historical misnomer (this is IllegalOwner, not a real
    // InvalidProgramId condition) but the numeric mapping was already
    // right, left unrenamed to keep this fix's diff minimal/scoped.
    if (std.mem.eql(u8, owner[11..32], PDA_MARKER)) {
        return error.M9_System_InvalidProgramId; // IllegalOwner -> Custom(2)
    }

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(base);
    hasher.update(seed);
    hasher.update(owner);
    var derived: Pubkey32 = undefined;
    hasher.final(&derived);

    if (!std.mem.eql(u8, &derived, expected)) {
        return error.M9_System_AddressWithSeedMismatch;
    }
}

/// Shared allocate primitive over an AccountView (mirrors system_v2.allocate +
/// the inline executeAllocate self-resize). Account must be empty + system
/// owned; resizes data to `space` zero-filled. The authority signer check is
/// the caller's responsibility (WithSeed authority = `base`, enforced before
/// this is reached via the seed-address derivation + an explicit base signer
/// check in the caller).
fn allocateAccountData(ctx: *InvokeContext, a: *AccountView, space: u64) Error!void {
    // Agave allocate(): account must be unallocated + system-owned.
    if (a.data.len != 0 or !std.mem.eql(u8, &a.owner, &SYSTEM_PROGRAM_ID)) {
        return error.M9_System_AccountAlreadyInUse;
    }
    if (space > MAX_PERMITTED_DATA_LENGTH) return error.M9_System_InvalidAccountDataLength;
    // Conformance M2.2: `allocate()`'s final step, `account.set_data_length(
    // space)`, is `can_data_be_resized` -> `can_data_be_changed`
    // (transaction-context/src/instruction_accounts.rs:350-357, 338-348),
    // which UNCONDITIONALLY checks writability before resizing (even a
    // same-length "resize") -- ReadonlyDataModified, not the caller-side
    // set_owner() writable check (ModifiedProgramId) this call is always
    // followed by. Byte-level verified: 11 test-vectors fixtures expected
    // ReadonlyDataModified(16) where Vexor returned ModifiedProgramId(12)
    // -- the writable check was reached, at the wrong call site, with the
    // wrong ordinal.
    if (!a.is_writable) return error.M9_System_ReadonlyDataModified;
    if (space > 0) {
        const new_data = ctx.allocator.alloc(u8, @intCast(space)) catch
            return error.M9_System_InvalidAccountDataLength;
        @memset(new_data, 0);
        a.data = new_data;
    }
}

/// Shared assign primitive (mirrors system_v2.assign + executeAssign):
/// no-op if already owned by `new_owner`, else set owner.
fn assignAccountOwner(a: *AccountView, new_owner: *const Pubkey32) void {
    if (std.mem.eql(u8, &a.owner, new_owner)) return;
    a.owner = new_owner.*;
}

/// True if `pubkey` appears in the current frame's borrow set as a signer.
/// Mirrors system_v2's authority-scan (fd_system_program.c:168-176): the
/// WithSeed authority signs anywhere in the instruction account list.
fn frameSignerPresent(ctx: *InvokeContext, frame: anytype, authority: *const Pubkey32) bool {
    for (frame.account_indices) |aidx| {
        if (aidx >= ctx.tx.accounts.len) continue;
        const a = &ctx.tx.accounts[aidx];
        if (a.is_signer and std.mem.eql(u8, &a.pubkey, authority)) return true;
    }
    return false;
}

// ── Handler: CreateAccountWithSeed (variant 3) ─────────────────────────────
// Mirrors system_v2.execCreateAccountWithSeed (fd_system_program.c:470-508).
// Accounts: from(0), to(1). The derived `to` address must equal
// SHA256(base|seed|owner). Authority for the allocate/assign on `to` is `base`.
fn executeCreateAccountWithSeed(
    ctx: *InvokeContext,
    base: *const Pubkey32,
    seed: []const u8,
    lamports: u64,
    space: u64,
    new_owner: Pubkey32,
) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 2) return error.M9_System_NotEnoughAccounts;
    const from_idx = frame.account_indices[0];
    const to_idx = frame.account_indices[1];
    if (from_idx >= ctx.tx.accounts.len or to_idx >= ctx.tx.accounts.len)
        return error.M9_System_AccountIndexOutOfBounds;
    const from = &ctx.tx.accounts[from_idx];
    const to = &ctx.tx.accounts[to_idx];

    // Conformance M2.2: reordered to match Agave's real
    // CreateAccountWithSeed match arm + create_account() exactly (Address::
    // create -> create_account(): lamports-in-use check FIRST, THEN
    // allocate_and_assign (base-signer, then the data/owner already-in-use
    // gate `allocateAccountData` supplies), THEN transfer(from -> to) LAST.
    // Previously: base-signer check ran BEFORE the already-in-use check
    // (wrong order -- 47 test-vectors fixtures expecting AccountAlreadyInUse
    // got MissingRequiredSignature instead), and `to.is_writable` was
    // checked upfront with the wrong ordinal (AccountNotWritable instead of
    // set_owner()'s real ModifiedProgramId).
    try verifySeedAddress(&to.pubkey, base, seed, &new_owner);
    if (to.lamports != 0) return error.M9_System_AccountAlreadyInUse;
    if (!frameSignerPresent(ctx, frame, base)) return error.M9_System_MissingRequiredSignature;
    // allocateAccountData now checks writability itself (ReadonlyDataModified,
    // matching set_data_length's real position) -- set_owner()'s own later
    // writable check is structurally unreachable after this succeeds; see
    // allocateAccountData's doc comment.
    try allocateAccountData(ctx, to, space);
    assignAccountOwner(to, &new_owner);

    if (!from.is_signer) return error.M9_System_MissingRequiredSignature;
    try transferVerified(from, to, lamports);
}

// ── Handler: AllocateWithSeed (variant 9) ──────────────────────────────────
// Mirrors system_v2.execAllocateWithSeed (fd_system_program.c:547-587).
// Accounts: account(0). Derived address = SHA256(base|seed|owner). Authority
// = base. allocate_and_assign(account, space, owner).
fn executeAllocateWithSeed(
    ctx: *InvokeContext,
    base: *const Pubkey32,
    seed: []const u8,
    space: u64,
    new_owner: Pubkey32,
) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 1) return error.M9_System_NotEnoughAccounts;
    const idx = frame.account_indices[0];
    if (idx >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;
    const a = &ctx.tx.accounts[idx];

    // Conformance Lane C (2026-07-17): matches system_processor.rs's real
    // AllocateWithSeed arm (:498-519) exactly -- Address::create (the seed
    // derivation) FIRST, then allocate_and_assign() = allocate() [signer
    // check FIRST via `address.is_signer(signers)`, THEN
    // AccountAlreadyInUse/InvalidAccountDataLength/writable via
    // set_data_length -- see allocate()'s own doc comment,
    // system_processor.rs:75-101]. The removed upfront
    // `!a.is_writable -> M9_System_AccountNotWritable` check (a fictional
    // ordinal, same bug class as executeAllocate's) ran BEFORE the signer
    // check, giving MissingRequiredSignature-expected fixtures the wrong
    // ordinal too, on top of pre-empting AccountAlreadyInUse/
    // InvalidAccountDataLength the same way executeAllocate's did. 12
    // test-vectors fixtures caught this (all AllocateWithSeed, tag=9).
    try verifySeedAddress(&a.pubkey, base, seed, &new_owner);
    if (!frameSignerPresent(ctx, frame, base)) return error.M9_System_MissingRequiredSignature;

    try allocateAccountData(ctx, a, space);
    assignAccountOwner(a, &new_owner);
}

// ── Handler: AssignWithSeed (variant 10) ───────────────────────────────────
// Mirrors system_v2.execAssignWithSeed (fd_system_program.c:594-628).
// Accounts: account(0). Derived address = SHA256(base|seed|owner). Authority
// = base. assign(account, owner).
fn executeAssignWithSeed(
    ctx: *InvokeContext,
    base: *const Pubkey32,
    seed: []const u8,
    new_owner: Pubkey32,
) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 1) return error.M9_System_NotEnoughAccounts;
    const idx = frame.account_indices[0];
    if (idx >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;
    const a = &ctx.tx.accounts[idx];

    try verifySeedAddress(&a.pubkey, base, seed, &new_owner);
    // assign() is a no-op (no signer needed) if already owned by new_owner --
    // this check runs BEFORE the signer check AND before set_owner()'s own
    // preconditions in real Agave (system_processor.rs assign():124-127).
    if (std.mem.eql(u8, &a.owner, &new_owner)) return;
    if (!frameSignerPresent(ctx, frame, base)) return error.M9_System_MissingRequiredSignature;
    // Conformance M2.2: same set_owner() preconditions as executeAssign
    // (transaction-context/src/instruction_accounts.rs:91-111) -- this call
    // site was missing the owned-by-System and zeroed-data checks entirely
    // (only had an early, mis-ordered writable check). 4 test-vectors
    // fixtures expected ModifiedProgramId here; Vexor silently reassigned.
    if (!std.mem.eql(u8, &a.owner, &SYSTEM_PROGRAM_ID)) return error.M9_System_ModifiedProgramId;
    if (!a.is_writable) return error.M9_System_ModifiedProgramId;
    if (!isZeroed(a.data)) return error.M9_System_ModifiedProgramId;
    a.owner = new_owner;
}

// ── Handler: TransferWithSeed (variant 11) ─────────────────────────────────
// Mirrors system_v2.execTransferWithSeed (fd_system_program.c:634-701).
// Accounts: from(0), from_base(1), to(2). from must equal
// SHA256(from_base|from_seed|from_owner) via Pubkey::create_with_seed — the
// SAME no-PDA-marker formula as the other 3 with-seed variants (see
// verifySeedAddress's own carrier #12 doc comment above). Verified directly
// against agave-4.3.0-alpha.1-src/programs/system/src/system_processor.rs:
// 270-293 (`transfer_with_seed` calls `Pubkey::create_with_seed(base,
// from_seed, from_owner)`, unconditionally, no marker) and solana-address
// 2.6.1's own `Address::create_with_seed` (SHA256(base|seed|owner) — the
// 21-byte "ProgramDerivedAddress" suffix belongs only to
// create_program_address/find_program_address, real PDAs, never
// create_with_seed). Conformance M2 finding #3 (up to 396 fixtures): this
// handler previously had its own inline SHA256 derivation that appended
// PDA_MARKER — an incomplete application of carrier #12's fix, which the
// other 3 with-seed variants already got right via verifySeedAddress.
// from_base must sign.
fn executeTransferWithSeed(
    ctx: *InvokeContext,
    from_seed: []const u8,
    from_owner: *const Pubkey32,
    lamports: u64,
) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 3) return error.M9_System_NotEnoughAccounts;
    const from_idx = frame.account_indices[0];
    const base_idx = frame.account_indices[1];
    const to_idx = frame.account_indices[2];
    if (from_idx >= ctx.tx.accounts.len or base_idx >= ctx.tx.accounts.len or to_idx >= ctx.tx.accounts.len)
        return error.M9_System_AccountIndexOutOfBounds;
    const from = &ctx.tx.accounts[from_idx];
    const base = &ctx.tx.accounts[base_idx];
    const to = &ctx.tx.accounts[to_idx];

    // base must sign.
    if (!base.is_signer) return error.M9_System_MissingRequiredSignature;

    // verify derived address (carrier #12 — no PDA marker; same shared helper
    // the other 3 with-seed variants use, not an independent derivation).
    try verifySeedAddress(&from.pubkey, &base.pubkey, from_seed, from_owner);

    // Conformance M2.2: replaced the upfront writable checks + wrong
    // InvalidAccountData mapping with `transferVerified` (see its doc
    // comment) -- matches Agave's real transfer_with_seed() -> transfer_verified()
    // tail exactly (base-signer + address-derivation already matched before
    // this fix; only the lamport-movement tail was wrong).
    try transferVerified(from, to, lamports);
}

// ── Nonce state (de)serialization — mirror of native/nonce.zig ─────────────
// task#105 Tier-1 (2026-06-21). A module-cycle bridge to native/nonce.zig is
// impossible (production vex_bpf2 imports only vex_crypto; vex_svm imports
// vex_bpf2 — build.zig:225-234), so the minimal 80-byte Versions (de)serializer
// is mirrored here exactly as the WithSeed family was. Byte layout is locked by
// the differential KAT (kat_system_cpi_native_diff.zig e5/e6) against the
// canonical native/nonce.zig encode/decode.
//
// Wire format (80 bytes, all little-endian):
//   [0..4]   version_tag : u32   (0 = Legacy, 1 = Current)
//   [4..8]   state_tag   : u32   (0 = Uninitialized, 1 = Initialized)
//   if Initialized:
//     [8..40]   authority             : [32]u8
//     [40..72]  durable_nonce         : [32]u8
//     [72..80]  lamports_per_signature: u64
const NONCE_STATE_SERIALIZED_SIZE: usize = 80;
const NONCE_DURABLE_HASH_PREFIX = "DURABLE_NONCE";

const NonceVersion = enum(u32) { legacy = 0, current = 1, _ };
const NonceStateKind = enum(u32) { uninitialized = 0, initialized = 1, _ };

const NonceData = struct {
    authority: Pubkey32,
    durable_nonce: [32]u8,
    lamports_per_signature: u64,
};

const NonceInner = union(NonceStateKind) {
    uninitialized: void,
    initialized: NonceData,
};

const NonceVersions = struct {
    version: NonceVersion,
    inner: NonceInner,
};

/// Decode nonce account data. Mirrors native/nonce.zig decodeNonceState.
///
/// Conformance Lane C (2026-07-17): the previous version of this function
/// rejected any account with data.len < 80 as InvalidAccountData
/// unconditionally. Real Agave's `get_state::<Versions>()` (transaction-
/// context/src/instruction_accounts.rs:253-255) is `bincode::deserialize`,
/// which is VARIABLE-length, not fixed-80-byte: `Versions` is a 2-variant
/// enum (Legacy/Current, each `Box<State>`) and `State` is itself a
/// 2-variant enum (Uninitialized/Initialized(Data)) -- bincode enums encode
/// as a u32 discriminant + payload, so decoding `Legacy(Uninitialized)` or
/// `Current(Uninitialized)` consumes only 4+4=8 bytes total (no `Data`
/// payload to read), while `Initialized(Data)` needs the full 4+4+32+32+8=80.
/// `bincode::deserialize` also does not error on unconsumed trailing bytes,
/// so a >8-but-<80-byte Uninitialized account decodes fine too. 10
/// test-vectors fixtures (all UpgradeNonceAccount against a short,
/// System-owned, writable account) caught this: the fixed-80-byte gate
/// rejected them as InvalidAccountData before ever reaching
/// executeUpgradeNonce's `Versions::upgrade()` semantics, where real Agave
/// successfully decodes `Legacy(Uninitialized)` and `upgrade()` returns
/// `None` for that case (versions.rs:65-70) -> `InstructionError::
/// InvalidArgument` (system_processor.rs:483-484), not InvalidAccountData.
fn decodeNonceState(data: []const u8) Error!NonceVersions {
    // Outer Versions tag (4 bytes) + inner State tag (4 bytes) = 8-byte
    // minimum for ANY valid decode, matching bincode's own u32-discriminant
    // encoding for both nested enums.
    if (data.len < 8) return error.M9_System_InvalidAccountData;
    const ver_tag = std.mem.readInt(u32, data[0..4], .little);
    const state_tag = std.mem.readInt(u32, data[4..8], .little);

    const inner: NonceInner = switch (@as(NonceStateKind, @enumFromInt(state_tag))) {
        .uninitialized => .uninitialized,
        .initialized => blk: {
            // Only the Initialized variant carries the 72-byte Data payload
            // (authority + durable_nonce + lamports_per_signature) -- this
            // is the ONE case that genuinely needs all 80 bytes.
            if (data.len < NONCE_STATE_SERIALIZED_SIZE) return error.M9_System_InvalidAccountData;
            var nd = NonceData{
                .authority = undefined,
                .durable_nonce = undefined,
                .lamports_per_signature = std.mem.readInt(u64, data[72..80], .little),
            };
            @memcpy(&nd.authority, data[8..40]);
            @memcpy(&nd.durable_nonce, data[40..72]);
            break :blk .{ .initialized = nd };
        },
        _ => return error.M9_System_InvalidAccountData,
    };

    return switch (@as(NonceVersion, @enumFromInt(ver_tag))) {
        .legacy => .{ .version = .legacy, .inner = inner },
        .current => .{ .version = .current, .inner = inner },
        _ => error.M9_System_InvalidAccountData,
    };
}

/// Encode `vsv` in place, writing ONLY as many bytes as bincode's own
/// variable-length encoding actually produces for THIS variant (8 bytes for
/// `.uninitialized` -- just the two u32 tags, no `Data` payload; 80 for
/// `.initialized`) -- mirroring `BorrowedInstructionAccount::set_state`
/// (transaction-context/src/instruction_accounts.rs:259-268) EXACTLY:
/// `bincode::serialize_into(&mut *data, state)` writes only the serialized
/// bytes into the FRONT of the existing data slice and leaves any remaining
/// trailing bytes of that slice completely UNTOUCHED (stale) -- it does NOT
/// zero the whole buffer first.
///
/// Conformance nonce-family port (2026-07-19): this function used to
/// `@memset` the full 80-byte destination to zero before writing (the
/// reference `native/nonce.zig`'s own doc comment claims "Agave bincode
/// writes a fixed 80-byte record", which is wrong for the `.uninitialized`
/// case -- that variant's bincode size genuinely is 8 bytes, not 80,
/// mirroring `decodeNonceState`'s own "variable-length, not fixed-80-byte"
/// finding for the DECODE side). Dormant for AuthorizeNonceAccount/
/// UpgradeNonceAccount/AdvanceNonceAccount/InitializeNonceAccount (all four
/// only ever WRITE `.initialized`, so all 80 bytes get real content anyway
/// -- zeroing first is harmless there). Only `WithdrawNonceAccount`'s
/// close-the-account branch writes `.uninitialized` into what is almost
/// always an 80-byte-or-larger buffer, which exposed it: byte-verified
/// against system/42b955fa3e1b7a555784581ed29936e9d9adf6de_533761.fix
/// (closing Withdraw on an 80-byte Initialized nonce account) -- expected
/// `modified_accounts[0].data` keeps bytes[8..80] as the OLD
/// authority/durable_nonce/lamports_per_signature verbatim (only
/// bytes[0..8] change, to ver=Current/state=Uninitialized), while the
/// pre-fix zeroing wiped those 72 bytes to zero, a real, byte-level
/// divergence despite `result=0` matching on both sides.
fn encodeNonceState(vsv: NonceVersions, out: []u8) Error!void {
    // `set_state`'s own "does the account have room" gate -- see this fn's
    // module-level doc comment / the `M9_System_AccountDataTooSmall` error
    // doc comment for the exact Agave citation and the fixture this was
    // found from. NOT a decode-failure ordinal. Sized per-variant, same as
    // the write below (`bincode::serialized_size(state)` is variant-aware).
    const serialized_size: usize = switch (vsv.inner) {
        .uninitialized => 8,
        .initialized => NONCE_STATE_SERIALIZED_SIZE,
    };
    if (out.len < serialized_size) return error.M9_System_AccountDataTooSmall;
    std.mem.writeInt(u32, out[0..4], @intFromEnum(vsv.version), .little);
    std.mem.writeInt(u32, out[4..8], @intFromEnum(std.meta.activeTag(vsv.inner)), .little);
    switch (vsv.inner) {
        .uninitialized => {},
        .initialized => |nd| {
            @memcpy(out[8..40], &nd.authority);
            @memcpy(out[40..72], &nd.durable_nonce);
            std.mem.writeInt(u64, out[72..80], nd.lamports_per_signature, .little);
        },
    }
}

/// SHA256("DURABLE_NONCE" || blockhash). Mirrors native/nonce.zig
/// durableNonceFromHash. Used by Upgrade to re-derive the durable nonce out of
/// the legacy chain-blockhash domain (Agave Versions::upgrade).
fn durableNonceFromHash(blockhash: *const [32]u8) [32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(NONCE_DURABLE_HASH_PREFIX);
    hasher.update(blockhash);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return out;
}

// ── Nonce environment (recent blockhash + rent) ────────────────────────────
// task#105 Tier-2 (2026-07-19). Mirrors Agave's `get_sysvar_with_account_
// check` (program-runtime/src/sysvar_cache.rs:284-297) + the harness-level
// `environment_config.blockhash` derivation (svm/src/conformance/setup.rs:
// 143-151, `recent_blockhash()`) — see this port's own investigation notes
// for the full chain. Both read `ctx.sysvar_cache`, never a separate
// bank/replay_stage-only side channel.

/// Mirrors `get_sysvar_with_account_check::check_sysvar_account::<T>`
/// (program-runtime/src/sysvar_cache.rs:287-297): the account at this
/// instruction's account-index `idx` must carry `expected_id` as its OWN
/// pubkey — a POSITIONAL identity check, independent of whether the sysvar
/// cache itself has this sysvar populated (that is a separate failure,
/// `M9_System_NonceSysvarUnavailable`, raised by the caller after this
/// succeeds). An out-of-range `idx` mirrors the same
/// `get_key_of_instruction_account` -> `InstructionError::MissingAccount`
/// chain every other account-index access in this file already goes
/// through (`M9_System_NotEnoughAccounts`/`AccountIndexOutOfBounds`, both
/// map to the same ordinal — see native_error_map.zig's suffix table).
fn checkSysvarAccount(ctx: *InvokeContext, frame: anytype, idx: usize, expected_id: *const Pubkey32) Error!void {
    if (idx >= frame.account_indices.len) return error.M9_System_NotEnoughAccounts;
    const aidx = frame.account_indices[idx];
    if (aidx >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;
    if (!std.mem.eql(u8, &ctx.tx.accounts[aidx].pubkey, expected_id)) {
        return error.M9_System_InvalidArgument;
    }
}

/// Mirrors Agave's `environment_config.blockhash` /
/// `.blockhash_lamports_per_signature` as the conformance harness derives
/// them (svm/src/conformance/setup.rs `recent_blockhash()`): the LAST entry
/// of the RecentBlockhashes sysvar's own entry list, or an all-zero
/// hash + 0 lamports-per-signature if the sysvar is unpopulated OR its
/// entry list is empty (`.unwrap_or_default()`). This is the value
/// `DurableNonce::from_blockhash` is always derived from in
/// Advance/Withdraw/InitializeNonceAccount — NOT the transaction's own
/// `recent_blockhash` field, and NOT necessarily the same call that raised
/// `NonceNoRecentBlockhashes` above (that check already guarantees
/// non-empty by the time this runs for Advance/Initialize; Withdraw never
/// makes that guarantee, so this function's own empty-list fallback still
/// matters there).
fn environmentRecentBlockhash(ctx: *InvokeContext) struct { blockhash: [32]u8, lamports_per_signature: u64 } {
    const rb = ctx.sysvar_cache.getRecentBlockhashes() catch return .{
        .blockhash = std.mem.zeroes([32]u8),
        .lamports_per_signature = 0,
    };
    if (rb.entries.len == 0) return .{
        .blockhash = std.mem.zeroes([32]u8),
        .lamports_per_signature = 0,
    };
    const last = rb.entries[rb.entries.len - 1];
    return .{ .blockhash = last.blockhash, .lamports_per_signature = last.lamports_per_signature };
}

// ── Handler: AdvanceNonceAccount (variant 4) ───────────────────────────────
// Mirrors Agave system_processor.rs:410-427 (AdvanceNonceAccount arm) +
// system_instruction.rs:25-78 (advance_nonce_account).
//
// Accounts: [0] nonce account (writable), [1] RecentBlockhashes sysvar
// (checked by pubkey, NOT touched otherwise besides the emptiness gate).
//
// Check order (consensus-critical):
//   count(1) → RecentBlockhashes account-check(idx 1) → cache-populated? →
//   is_empty?Custom(6) → writable → decode → uninitialized?fail →
//   authority signed? → next_durable==stored?Custom(7) → write (ALWAYS
//   `Current`, per `Versions::new` — see its own doc comment; unlike
//   Authorize/Upgrade, Advance never preserves a Legacy tag).
fn executeAdvanceNonce(ctx: *InvokeContext) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 1) return error.M9_System_NotEnoughAccounts;
    const idx0 = frame.account_indices[0];
    if (idx0 >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;

    try checkSysvarAccount(ctx, frame, 1, &sysvar_cache_mod.SYSVAR_RECENT_BLOCKHASHES_ID);
    const rb = ctx.sysvar_cache.getRecentBlockhashes() catch return error.M9_System_NonceSysvarUnavailable;
    if (rb.entries.len == 0) return error.M9_System_NonceNoRecentBlockhashes;

    const acct = &ctx.tx.accounts[idx0];
    if (!acct.is_writable) return error.M9_System_InvalidArgument;

    const vsv = try decodeNonceState(acct.data);
    switch (vsv.inner) {
        .uninitialized => return error.M9_System_InvalidAccountData,
        .initialized => |nd| {
            if (!frameSignerPresent(ctx, frame, &nd.authority))
                return error.M9_System_MissingRequiredSignature;

            const env = environmentRecentBlockhash(ctx);
            const next_durable = durableNonceFromHash(&env.blockhash);
            if (std.mem.eql(u8, &nd.durable_nonce, &next_durable))
                return error.M9_System_NonceBlockhashNotExpired;

            const new_data = NonceData{
                .authority = nd.authority,
                .durable_nonce = next_durable,
                .lamports_per_signature = env.lamports_per_signature,
            };
            // Versions::new(state) is ALWAYS Current — see its own doc comment.
            const new_vsv = NonceVersions{ .version = .current, .inner = .{ .initialized = new_data } };
            // `set_state` -> `get_data_mut` -> `can_data_be_changed` -- the
            // SAME ownership gate `executeAuthorizeNonce` already applies at
            // its own write site (see that fn's doc comment for the full
            // citation). Positioned here, immediately before the write, NOT
            // upfront alongside the `is_writable` check (that one is a
            // DIFFERENT precondition of the SAME processor-level check that
            // fires earlier in real Agave; this one belongs to `set_state`
            // itself). Byte-verified: system/7894a1bcc10b16cda3442e90f43ba64
            // 7ccf48c94_3157987.fix (AdvanceNonceAccount on a foreign-owned,
            // writable, correctly Initialized+signed nonce account) expected
            // `ExternalAccountDataModified`; Vexor previously wrote the new
            // state unconditionally.
            if (!std.mem.eql(u8, &acct.owner, &SYSTEM_PROGRAM_ID))
                return error.M9_System_ExternalAccountDataModified;
            try encodeNonceState(new_vsv, acct.data);
        },
    }
}

// ── Handler: WithdrawNonceAccount (variant 5) ──────────────────────────────
// Mirrors Agave system_processor.rs:428-447 (WithdrawNonceAccount arm) +
// system_instruction.rs:80-161 (withdraw_nonce_account).
//
// Accounts: [0] nonce account (writable), [1] destination (writable),
// [2] RecentBlockhashes sysvar (checked; UNLIKE Advance/Initialize, Withdraw
// never inspects emptiness — only the positional identity + cache-populated
// checks apply), [3] Rent sysvar (checked; ALWAYS fetched, even when the
// eventual branch taken doesn't need it — matches Agave's own unconditional
// fetch order in the match arm, before `withdraw_nonce_account` even runs).
fn executeWithdrawNonce(ctx: *InvokeContext, requested_lamports: u64) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 2) return error.M9_System_NotEnoughAccounts;
    const from_idx = frame.account_indices[0];
    const to_idx = frame.account_indices[1];
    if (from_idx >= ctx.tx.accounts.len or to_idx >= ctx.tx.accounts.len)
        return error.M9_System_AccountIndexOutOfBounds;

    try checkSysvarAccount(ctx, frame, 2, &sysvar_cache_mod.SYSVAR_RECENT_BLOCKHASHES_ID);
    _ = ctx.sysvar_cache.getRecentBlockhashes() catch return error.M9_System_NonceSysvarUnavailable;

    try checkSysvarAccount(ctx, frame, 3, &sysvar_cache_mod.SYSVAR_RENT_ID);
    const rent = ctx.sysvar_cache.getRent() catch return error.M9_System_NonceSysvarUnavailable;

    const from = &ctx.tx.accounts[from_idx];
    if (!from.is_writable) return error.M9_System_InvalidArgument;

    const vsv = try decodeNonceState(from.data);
    switch (vsv.inner) {
        .uninitialized => {
            // system_instruction.rs:113-124 — no stored authority; the nonce
            // account's OWN key must have signed.
            if (requested_lamports > from.lamports) return error.M9_System_NonceInsufficientFunds;
            if (!frameSignerPresent(ctx, frame, &from.pubkey))
                return error.M9_System_MissingRequiredSignature;
        },
        .initialized => |nd| {
            if (requested_lamports == from.lamports) {
                // Closing the account (rs:126-136): durable nonce must not
                // match the current environment blockhash's derived nonce,
                // authority must sign, THEN reset to Uninitialized (still
                // `Current` — Versions::new, same as Advance).
                const env = environmentRecentBlockhash(ctx);
                const durable_nonce = durableNonceFromHash(&env.blockhash);
                if (std.mem.eql(u8, &nd.durable_nonce, &durable_nonce))
                    return error.M9_System_NonceBlockhashNotExpired;
                if (!frameSignerPresent(ctx, frame, &nd.authority))
                    return error.M9_System_MissingRequiredSignature;
                const new_vsv = NonceVersions{ .version = .current, .inner = .uninitialized };
                // Same `set_state` -> `can_data_be_changed` ownership gate
                // as Advance/Initialize's own write sites (see
                // `executeAdvanceNonce`'s doc comment on this check for the
                // full citation). Reached from `M9_System_ExternalAccount
                // LamportSpend` being the WRONG failure surface pre-fix:
                // without this check, the close-write succeeded
                // unconditionally and the foreign-owner condition was only
                // (mis-)caught later, at the lamport-debit step below, via
                // `setLamports`'s OWN unrelated ownership check -- the
                // right ballpark, wrong precise ordinal, reached the wrong
                // way. Byte-verified: system/3125b8e9ce8f1dadfc507489687b55
                // 1a49c91879_3246859.fix.
                if (!std.mem.eql(u8, &from.owner, &SYSTEM_PROGRAM_ID))
                    return error.M9_System_ExternalAccountDataModified;
                try encodeNonceState(new_vsv, from.data);
            } else {
                // Partial withdrawal (rs:138-151): must leave enough for
                // rent-exemption at the CURRENT data length.
                const min_balance = ic.rentExemptMinimum(rent, from.data.len);
                const required = std.math.add(u64, requested_lamports, min_balance) catch
                    return error.M9_System_NonceInsufficientFunds;
                if (required > from.lamports) return error.M9_System_NonceInsufficientFunds;
                if (!frameSignerPresent(ctx, frame, &nd.authority))
                    return error.M9_System_MissingRequiredSignature;
            }
        },
    }

    // rs:155-159 — `from.checked_sub_lamports` then `to.checked_add_lamports`,
    // both of which internally funnel through the SAME `set_lamports` every
    // other lamport mutation in this file uses (see `setLamports`'s own doc
    // comment) — sequential, `from` fully committed before `to` is even
    // borrowed. When `from` and `to` alias the same transaction account (a
    // nonce account closing to itself), `ctx.tx.accounts[from_idx]` and
    // `[to_idx]` are the SAME slice element, so the debit-then-credit
    // sequence nets back to the original balance exactly as Agave's own
    // aliased-account borrow does — no separate self-transfer guard needed.
    const new_from = std.math.sub(u64, from.lamports, requested_lamports) catch
        return error.M9_System_ArithmeticOverflow;
    try setLamports(from, new_from);
    const to = &ctx.tx.accounts[to_idx];
    const new_to = std.math.add(u64, to.lamports, requested_lamports) catch
        return error.M9_System_ArithmeticOverflow;
    try setLamports(to, new_to);
}

// ── Handler: InitializeNonceAccount (variant 6) ────────────────────────────
// Mirrors Agave system_processor.rs:448-467 (InitializeNonceAccount arm) +
// system_instruction.rs:163-211 (initialize_nonce_account).
//
// Accounts: [0] nonce account (writable), [1] RecentBlockhashes sysvar
// (checked + emptiness gate, same as Advance), [2] Rent sysvar (checked).
fn executeInitializeNonce(ctx: *InvokeContext, authorized: Pubkey32) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 1) return error.M9_System_NotEnoughAccounts;
    const idx0 = frame.account_indices[0];
    if (idx0 >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;

    try checkSysvarAccount(ctx, frame, 1, &sysvar_cache_mod.SYSVAR_RECENT_BLOCKHASHES_ID);
    const rb = ctx.sysvar_cache.getRecentBlockhashes() catch return error.M9_System_NonceSysvarUnavailable;
    if (rb.entries.len == 0) return error.M9_System_NonceNoRecentBlockhashes;

    try checkSysvarAccount(ctx, frame, 2, &sysvar_cache_mod.SYSVAR_RENT_ID);
    const rent = ctx.sysvar_cache.getRent() catch return error.M9_System_NonceSysvarUnavailable;

    const acct = &ctx.tx.accounts[idx0];
    // initialize_nonce_account's OWN writable check (system_instruction.rs:
    // 169-176) runs AFTER both sysvar fetches above — matches the real
    // processor's call order (both get_sysvar_with_account_check calls
    // happen in the match arm BEFORE initialize_nonce_account is invoked).
    if (!acct.is_writable) return error.M9_System_InvalidArgument;

    const vsv = try decodeNonceState(acct.data);
    switch (vsv.inner) {
        // "already initialized" -- system_instruction.rs:202-209 — reuses
        // the plain decode-failure ordinal, NOT a Custom code.
        .initialized => return error.M9_System_InvalidAccountData,
        .uninitialized => {
            const min_balance = ic.rentExemptMinimum(rent, acct.data.len);
            if (acct.lamports < min_balance) return error.M9_System_NonceInsufficientFunds;

            const env = environmentRecentBlockhash(ctx);
            const durable_nonce = durableNonceFromHash(&env.blockhash);
            const new_data = NonceData{
                .authority = authorized,
                .durable_nonce = durable_nonce,
                .lamports_per_signature = env.lamports_per_signature,
            };
            // Versions::new(state) is ALWAYS Current (fresh nonce accounts
            // are never initialized as Legacy).
            const new_vsv = NonceVersions{ .version = .current, .inner = .{ .initialized = new_data } };
            // Same `set_state` -> `can_data_be_changed` ownership gate as
            // Advance/Withdraw's own write sites (see
            // `executeAdvanceNonce`'s doc comment on this check).
            if (!std.mem.eql(u8, &acct.owner, &SYSTEM_PROGRAM_ID))
                return error.M9_System_ExternalAccountDataModified;
            try encodeNonceState(new_vsv, acct.data);
        },
    }
}

test "M9 system: AdvanceNonceAccount happy path derives the next durable nonce from ctx.sysvar_cache" {
    const t = std.testing;
    const authority: Pubkey32 = [_]u8{0x11} ** 32;
    const old_durable: Pubkey32 = [_]u8{0xAA} ** 32; // must differ from the derived next nonce.
    var data: [80]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little); // version = current
    std.mem.writeInt(u32, data[4..8], 1, .little); // state = initialized
    @memcpy(data[8..40], &authority);
    @memcpy(data[40..72], &old_durable);
    std.mem.writeInt(u64, data[72..80], 5000, .little);

    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = [_]u8{0x01} ** 32, .lamports = 1, .data_len = 80, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = sysvar_cache_mod.SYSVAR_RECENT_BLOCKHASHES_ID, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false },
        .{ .pubkey = authority, .lamports = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true },
    });
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data);

    const new_blockhash: [32]u8 = [_]u8{0x77} ** 32;
    const entries = try t.allocator.dupe(sysvar_cache_mod.RecentBlockhashesEntry, &[_]sysvar_cache_mod.RecentBlockhashesEntry{.{ .blockhash = new_blockhash, .lamports_per_signature = 9000 }});
    h.cache.recent_blockhashes_entries = entries;

    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var ix_data: [4]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 4, .little); // AdvanceNonceAccount
    try execute(h.ctx, &ix_data);

    const post = h.ctx.tx.accounts[0].data;
    try t.expectEqual(@as(u32, 1), std.mem.readInt(u32, post[0..4], .little)); // still Current
    try t.expectEqual(@as(u32, 1), std.mem.readInt(u32, post[4..8], .little)); // still Initialized
    try t.expectEqualSlices(u8, &authority, post[8..40]); // authority unchanged
    const expected_next = durableNonceFromHash(&new_blockhash);
    try t.expectEqualSlices(u8, &expected_next, post[40..72]);
    try t.expectEqual(@as(u64, 9000), std.mem.readInt(u64, post[72..80], .little));
}

test "M9 system: AdvanceNonceAccount REJECTS a foreign-owned account with ExternalAccountDataModified (set_state's own ownership gate)" {
    // Byte-verified against system/7894a1bcc10b16cda3442e90f43ba647ccf48c94_
    // 3157987.fix: a writable, correctly Initialized+signed nonce account
    // owned by some OTHER program must still be rejected at the WRITE step,
    // not silently advanced.
    const t = std.testing;
    const authority: Pubkey32 = [_]u8{0x22} ** 32;
    const old_durable: Pubkey32 = [_]u8{0xBB} ** 32;
    var not_system: Pubkey32 = std.mem.zeroes(Pubkey32);
    not_system[0] = 0x77;
    var data: [80]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little);
    std.mem.writeInt(u32, data[4..8], 1, .little);
    @memcpy(data[8..40], &authority);
    @memcpy(data[40..72], &old_durable);
    std.mem.writeInt(u64, data[72..80], 5000, .little);

    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = [_]u8{0x01} ** 32, .lamports = 1, .data_len = 80, .owner = not_system, .is_writable = true, .is_signer = false },
        .{ .pubkey = sysvar_cache_mod.SYSVAR_RECENT_BLOCKHASHES_ID, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false },
        .{ .pubkey = authority, .lamports = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true },
    });
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data);

    const entries = try t.allocator.dupe(sysvar_cache_mod.RecentBlockhashesEntry, &[_]sysvar_cache_mod.RecentBlockhashesEntry{.{ .blockhash = [_]u8{0x77} ** 32, .lamports_per_signature = 9000 }});
    h.cache.recent_blockhashes_entries = entries;

    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var ix_data: [4]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 4, .little);
    try t.expectError(error.M9_System_ExternalAccountDataModified, execute(h.ctx, &ix_data));
    try t.expectEqualSlices(u8, &old_durable, h.ctx.tx.accounts[0].data[40..72]); // unchanged
}

test "M9 system: AdvanceNonceAccount with no RecentBlockhashes entries in ctx.sysvar_cache returns Custom(6) NonceNoRecentBlockhashes" {
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = [_]u8{0x01} ** 32, .lamports = 1, .data_len = 80, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = sysvar_cache_mod.SYSVAR_RECENT_BLOCKHASHES_ID, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false },
    });
    defer h.deinit();
    const entries = try t.allocator.dupe(sysvar_cache_mod.RecentBlockhashesEntry, &[_]sysvar_cache_mod.RecentBlockhashesEntry{});
    h.cache.recent_blockhashes_entries = entries; // populated, but EMPTY.

    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    var ix_data: [4]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 4, .little);
    try t.expectError(error.M9_System_NonceNoRecentBlockhashes, execute(h.ctx, &ix_data));
}

test "M9 system: AdvanceNonceAccount with the WRONG account at the RecentBlockhashes position returns InvalidArgument (positional-identity check)" {
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = [_]u8{0x01} ** 32, .lamports = 1, .data_len = 80, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = [_]u8{0x99} ** 32, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false }, // NOT the sysvar.
    });
    defer h.deinit();

    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    var ix_data: [4]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 4, .little);
    try t.expectError(error.M9_System_InvalidArgument, execute(h.ctx, &ix_data));
}

test "M9 system: WithdrawNonceAccount close branch leaves bytes[8..80] UNTOUCHED (set_state does not zero the whole buffer, only writes what bincode actually serializes)" {
    // Regression lock for the zeroing bug found via system/42b955fa3e1b7a55
    // 5784581ed29936e9d9adf6de_533761.fix -- see encodeNonceState's own doc
    // comment for the full citation.
    const t = std.testing;
    const authority: Pubkey32 = [_]u8{0x33} ** 32;
    const old_durable: Pubkey32 = [_]u8{0xCC} ** 32;
    var data: [80]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little);
    std.mem.writeInt(u32, data[4..8], 1, .little);
    @memcpy(data[8..40], &authority);
    @memcpy(data[40..72], &old_durable);
    std.mem.writeInt(u64, data[72..80], 5000, .little);

    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = [_]u8{0x01} ** 32, .lamports = 1_000, .data_len = 80, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false }, // [0] nonce
        .{ .pubkey = [_]u8{0x02} ** 32, .lamports = 500, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false }, // [1] dest
        .{ .pubkey = sysvar_cache_mod.SYSVAR_RECENT_BLOCKHASHES_ID, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false }, // [2]
        .{ .pubkey = sysvar_cache_mod.SYSVAR_RENT_ID, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false }, // [3]
        .{ .pubkey = authority, .lamports = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true }, // [4]
    });
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data);

    const entries = try t.allocator.dupe(sysvar_cache_mod.RecentBlockhashesEntry, &[_]sysvar_cache_mod.RecentBlockhashesEntry{.{ .blockhash = [_]u8{0x77} ** 32, .lamports_per_signature = 9000 }});
    h.cache.recent_blockhashes_entries = entries;
    h.cache.rent_view = sysvar_cache_mod.Rent{ .lamports_per_byte_year = 3480, .exemption_threshold = 2.0, .burn_percent = 50 };

    try h.pushFrame(0, &.{ 0, 1, 2, 3, 4 });
    defer h.popFrame();

    var ix_data: [4 + 8]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 5, .little); // WithdrawNonceAccount
    std.mem.writeInt(u64, ix_data[4..12], 1_000, .little); // == from.lamports -> close branch

    try execute(h.ctx, &ix_data);

    const post = h.ctx.tx.accounts[0].data;
    try t.expectEqual(@as(u32, 1), std.mem.readInt(u32, post[0..4], .little)); // Current
    try t.expectEqual(@as(u32, 0), std.mem.readInt(u32, post[4..8], .little)); // Uninitialized
    // The key regression assertion: the OLD authority/durable_nonce/
    // lamports_per_signature bytes must survive verbatim, NOT be zeroed.
    try t.expectEqualSlices(u8, &authority, post[8..40]);
    try t.expectEqualSlices(u8, &old_durable, post[40..72]);
    try t.expectEqual(@as(u64, 5000), std.mem.readInt(u64, post[72..80], .little));
    try t.expectEqual(@as(u64, 0), h.ctx.tx.accounts[0].lamports);
    try t.expectEqual(@as(u64, 1_500), h.ctx.tx.accounts[1].lamports);
}

test "M9 system: InitializeNonceAccount on a valid-but-SHORT (8-byte) Uninitialized account returns AccountDataTooSmall, not InvalidAccountData" {
    // Byte-verified against system/0a3ee5bd0bcbba3b837cba6d46836509be7e2d54_
    // 533761.fix -- see M9_System_AccountDataTooSmall's own doc comment.
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = [_]u8{0x01} ** 32, .lamports = 1_000_000_000, .data_len = 8, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = sysvar_cache_mod.SYSVAR_RECENT_BLOCKHASHES_ID, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false },
        .{ .pubkey = sysvar_cache_mod.SYSVAR_RENT_ID, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false },
    });
    defer h.deinit();
    // data is already zero-filled -> ver_tag=0 (legacy), state_tag=0 (uninitialized) -- decodes fine (8-byte minimum).

    const entries = try t.allocator.dupe(sysvar_cache_mod.RecentBlockhashesEntry, &[_]sysvar_cache_mod.RecentBlockhashesEntry{.{ .blockhash = [_]u8{0x77} ** 32, .lamports_per_signature = 9000 }});
    h.cache.recent_blockhashes_entries = entries;
    h.cache.rent_view = sysvar_cache_mod.Rent{ .lamports_per_byte_year = 3480, .exemption_threshold = 2.0, .burn_percent = 50 };

    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var authorized: Pubkey32 = std.mem.zeroes(Pubkey32);
    authorized[0] = 0x44;
    var ix_data: [4 + 32]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 6, .little); // InitializeNonceAccount
    @memcpy(ix_data[4..36], &authorized);

    try t.expectError(error.M9_System_AccountDataTooSmall, execute(h.ctx, &ix_data));
    // Untouched on rejection.
    try t.expectEqualSlices(u8, &([_]u8{0} ** 8), h.ctx.tx.accounts[0].data);
}

test "M9 system: InitializeNonceAccount happy path writes Current+Initialized using ctx.sysvar_cache's RecentBlockhashes + Rent" {
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = [_]u8{0x01} ** 32, .lamports = 1_000_000_000, .data_len = 80, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = sysvar_cache_mod.SYSVAR_RECENT_BLOCKHASHES_ID, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false },
        .{ .pubkey = sysvar_cache_mod.SYSVAR_RENT_ID, .lamports = 1, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false },
    });
    defer h.deinit();

    const blockhash: [32]u8 = [_]u8{0x88} ** 32;
    const entries = try t.allocator.dupe(sysvar_cache_mod.RecentBlockhashesEntry, &[_]sysvar_cache_mod.RecentBlockhashesEntry{.{ .blockhash = blockhash, .lamports_per_signature = 7777 }});
    h.cache.recent_blockhashes_entries = entries;
    h.cache.rent_view = sysvar_cache_mod.Rent{ .lamports_per_byte_year = 3480, .exemption_threshold = 2.0, .burn_percent = 50 };

    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    var authorized: Pubkey32 = std.mem.zeroes(Pubkey32);
    authorized[0] = 0x55;
    var ix_data: [4 + 32]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 6, .little); // InitializeNonceAccount
    @memcpy(ix_data[4..36], &authorized);

    try execute(h.ctx, &ix_data);

    const post = h.ctx.tx.accounts[0].data;
    try t.expectEqual(@as(u32, 1), std.mem.readInt(u32, post[0..4], .little)); // Current
    try t.expectEqual(@as(u32, 1), std.mem.readInt(u32, post[4..8], .little)); // Initialized
    try t.expectEqualSlices(u8, &authorized, post[8..40]);
    const expected_nonce = durableNonceFromHash(&blockhash);
    try t.expectEqualSlices(u8, &expected_nonce, post[40..72]);
    try t.expectEqual(@as(u64, 7777), std.mem.readInt(u64, post[72..80], .little));
}

// ── Handler: AuthorizeNonceAccount (variant 7) ─────────────────────────────
// Mirrors native/nonce.execAuthorizeNonce + Agave system_processor.rs:468-472
// (authorize_nonce_account) + solana-nonce Versions::authorize. Touches NO
// environment state — only the account's own 80 bytes + the signer set.
//
// Account layout: [0] nonce account (writable). The CURRENT authority must be
// a signer (anywhere in the instruction's account list); the NEW authority has
// NO signer requirement.
//
// Check order (consensus-critical — determines which inputs flip success→fail):
//   count(1) → writable → decode → uninitialized?fail → current-authority
//   signed? → write (PRESERVING the Legacy/Current version variant).
fn executeAuthorizeNonce(ctx: *InvokeContext, new_authority: Pubkey32) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 1) return error.M9_System_NotEnoughAccounts;
    const idx = frame.account_indices[0];
    if (idx >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;
    const acct = &ctx.tx.accounts[idx];

    // Agave authorize_nonce_account: !is_writable → InvalidArgument.
    if (!acct.is_writable) return error.M9_System_InvalidArgument;

    const vsv = try decodeNonceState(acct.data);
    switch (vsv.inner) {
        // Versions::authorize on Uninitialized → AuthorizeNonceError::Uninitialized
        // → InvalidAccountData (system_processor.rs:230-237).
        .uninitialized => return error.M9_System_InvalidAccountData,
        .initialized => |nd| {
            // signers.contains(&data.authority) — the current authority must
            // have signed somewhere in this instruction's account list.
            if (!frameSignerPresent(ctx, frame, &nd.authority))
                return error.M9_System_MissingRequiredSignature;

            // Versions::authorize replaces ONLY the authority and PRESERVES the
            // version variant (solana-nonce versions.rs:100-108 — "Preserve
            // Version variant since cannot change durable_nonce field here").
            // durable_nonce + lamports_per_signature are carried unchanged.
            const new_data = NonceData{
                .authority = new_authority,
                .durable_nonce = nd.durable_nonce,
                .lamports_per_signature = nd.lamports_per_signature,
            };
            const new_vsv = NonceVersions{
                .version = vsv.version, // legacy stays legacy, current stays current
                .inner = .{ .initialized = new_data },
            };
            // Conformance M2.2: real Agave's `authorize_nonce_account`
            // (system_instruction.rs:213-226) writes via `account.
            // set_state(&versions)`, which -- unlike UpgradeNonceAccount's
            // explicit top-of-function owner check -- has NO explicit
            // owner check of its own; the check is IMPLICIT, deferred to
            // `set_state` -> `set_data_from_slice` ->
            // `can_data_be_resized` -> `can_data_be_changed`
            // (transaction-context/src/instruction_accounts.rs:338-348),
            // which requires `is_owned_by_current_program()` ->
            // ExternalAccountDataModified if not. zbpf's decode+rewrite had
            // no equivalent check at all, so an adversarial fixture with a
            // non-System-owned (but still-writable, still-Initialized)
            // nonce account silently succeeded instead. Positioned here
            // (immediately before the write, matching set_state's real
            // position -- NOT alongside the top-of-function is_writable
            // check, which fires unconditionally regardless of owner).
            if (!std.mem.eql(u8, &acct.owner, &SYSTEM_PROGRAM_ID))
                return error.M9_System_ExternalAccountDataModified;
            try encodeNonceState(new_vsv, acct.data);
        },
    }
}

test "M9 system: AuthorizeNonceAccount REJECTS a non-System-owned account with ExternalAccountDataModified" {
    // Conformance M2.2, byte-level verified against system/b209e180...fix:
    // real Agave's authorize_nonce_account has no explicit owner check of
    // its own -- the check is implicit, deferred to set_state's internal
    // can_data_be_changed (see executeAuthorizeNonce's doc comment). A
    // writable, correctly-Initialized-and-signed nonce account owned by
    // some OTHER program must still be rejected.
    const t = std.testing;
    const authority: Pubkey32 = [_]u8{0x44} ** 32;
    var not_system: Pubkey32 = std.mem.zeroes(Pubkey32);
    not_system[0] = 0x99;

    var data: [80]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little); // version = current
    std.mem.writeInt(u32, data[4..8], 1, .little); // state = initialized
    @memcpy(data[8..40], &authority);
    @memset(data[40..72], 0xEE); // durable_nonce (opaque, preserved verbatim)
    std.mem.writeInt(u64, data[72..80], 5000, .little); // lamports_per_signature

    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = [_]u8{0x01} ** 32, .lamports = 1, .data_len = 80, .owner = not_system, .is_writable = true, .is_signer = false },
        .{ .pubkey = authority, .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true },
    });
    defer h.deinit();
    @memcpy(h.ctx.tx.accounts[0].data, &data);
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    var new_authority: Pubkey32 = std.mem.zeroes(Pubkey32);
    new_authority[0] = 0x55;
    var ix_data: [4 + 32]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 7, .little); // AuthorizeNonceAccount
    @memcpy(ix_data[4..36], &new_authority);

    try t.expectError(error.M9_System_ExternalAccountDataModified, execute(h.ctx, &ix_data));
    // Data must be UNCHANGED (authority field still the OLD one).
    try t.expectEqualSlices(u8, &authority, h.ctx.tx.accounts[0].data[8..40]);
}

// ── Handler: UpgradeNonceAccount (variant 12) ──────────────────────────────
// Mirrors native/nonce.execUpgradeNonce + Agave system_processor.rs:473-493
// (the UpgradeNonceAccount arm) + solana-nonce Versions::upgrade. Touches NO
// environment state — re-derives the durable nonce from the account's OWN
// stored legacy value. NO signer is required.
//
// Account layout: [0] nonce account (writable, System-owned).
//
// Check order (consensus-critical):
//   count(1) → owner==System (PROCESSOR check, BEFORE writable) → writable →
//   decode → Current?fail / Legacy+Uninitialized?fail → Legacy+Initialized:
//   durable_nonce = SHA256("DURABLE_NONCE" || old_durable_nonce), flip to
//   Current → write.
fn executeUpgradeNonce(ctx: *InvokeContext) Error!void {
    const frame = ctx.currentFrame() orelse return error.M9_System_NoActiveFrame;
    if (frame.account_indices.len < 1) return error.M9_System_NotEnoughAccounts;
    const idx = frame.account_indices[0];
    if (idx >= ctx.tx.accounts.len) return error.M9_System_AccountIndexOutOfBounds;
    const acct = &ctx.tx.accounts[idx];

    // Agave system_processor.rs:476-478 — owner must be the System program.
    // This is checked in the PROCESSOR, BEFORE the writable check (and is NOT
    // present in the inner Versions::upgrade), so it must run first here.
    if (!std.mem.eql(u8, &acct.owner, &SYSTEM_PROGRAM_ID))
        return error.M9_System_InvalidAccountOwner;

    // Agave system_processor.rs:479-481 — !is_writable → InvalidArgument.
    if (!acct.is_writable) return error.M9_System_InvalidArgument;

    const vsv = try decodeNonceState(acct.data);
    // Versions::upgrade() returns None for Current (already upgraded) AND for
    // Legacy+Uninitialized; the processor maps None → InvalidArgument.
    switch (vsv.version) {
        .current => return error.M9_System_InvalidArgument,
        .legacy => switch (vsv.inner) {
            .uninitialized => return error.M9_System_InvalidArgument,
            .initialized => |nd| {
                // versions.rs upgrade: data.durable_nonce =
                //   DurableNonce::from_blockhash(&data.blockhash()); flip Legacy→Current.
                var new_nd = nd;
                new_nd.durable_nonce = durableNonceFromHash(&nd.durable_nonce);
                const new_vsv = NonceVersions{
                    .version = .current,
                    .inner = .{ .initialized = new_nd },
                };
                try encodeNonceState(new_vsv, acct.data);
            },
        },
        _ => return error.M9_System_InvalidAccountData,
    }
}

test "M9 system: UpgradeNonceAccount on a SHORT (8-byte) System-owned writable account decodes as Legacy(Uninitialized) and returns InvalidArgument, not InvalidAccountData" {
    // Conformance Lane C (2026-07-17): real Agave's `get_state::<Versions>()`
    // (bincode::deserialize) is variable-length -- `Legacy(Uninitialized)`
    // needs only the outer Versions tag (4 bytes) + inner State tag (4
    // bytes) = 8 bytes total, no further payload. decodeNonceState used to
    // reject ANY account with data.len < 80 as InvalidAccountData
    // unconditionally, so this exact on-chain-representable state (a
    // fresh, never-initialized, System-owned nonce account smaller than
    // the eventual 80-byte layout) never reached
    // `Versions::upgrade()`'s real semantics: `Legacy(Uninitialized).
    // upgrade()` returns `None` (versions.rs upgrade(): "An Uninitialized
    // legacy nonce cannot verify a durable transaction... no need to
    // upgrade") -> processor maps `None` -> `InstructionError::
    // InvalidArgument` (system_processor.rs:483-484). 10 test-vectors
    // fixtures (all UpgradeNonceAccount, all data_len<80,
    // owner=SYSTEM_PROGRAM_ID, writable) caught this (real vector family:
    // system/4a19c19c...fix and 9 siblings).
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1_000_000, .data_len = 8, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
    });
    defer h.deinit();
    // data is already zero-filled by Harness.init -> ver_tag=0 (legacy),
    // state_tag=0 (uninitialized).
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var ix_data: [4]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 12, .little); // UpgradeNonceAccount
    try t.expectError(error.M9_System_InvalidArgument, execute(h.ctx, &ix_data));
    // Data must be UNCHANGED (no state transition on a rejected upgrade).
    try t.expectEqualSlices(u8, &([_]u8{0} ** 8), h.ctx.tx.accounts[0].data);
}

test "M9 system: UpgradeNonceAccount on a 4-byte (too short even for the 8-byte minimum) account still returns InvalidAccountData (genuine decode failure, unaffected by the variable-length fix)" {
    // Regression lock: the variable-length decode fix must NOT loosen the
    // real 8-byte floor (outer Versions tag + inner State tag) -- a buffer
    // that can't even hold both u32 discriminants is a genuine bincode
    // decode failure in real Agave too.
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1_000_000, .data_len = 4, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var ix_data: [4]u8 = undefined;
    std.mem.writeInt(u32, ix_data[0..4], 12, .little); // UpgradeNonceAccount
    try t.expectError(error.M9_System_InvalidAccountData, execute(h.ctx, &ix_data));
}

pub fn selfTest() bool {
    return COMPUTE_UNITS == 150;
}

// ── Tests ─────────────────────────────────────────────────────────────────

const Harness = @import("test_harness.zig").Harness;
const mod = @import("mod.zig");

test "M9 system: decode Transfer" {
    const t = std.testing;
    var data: [12]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 2, .little);
    std.mem.writeInt(u64, data[4..12], 1234, .little);
    const ix = try decode(&data);
    try t.expectEqual(@as(u64, 1234), ix.transfer.lamports);
}

test "M9 system: decode Assign" {
    const t = std.testing;
    var data: [4 + 32]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little);
    @memset(data[4..36], 0xab);
    const ix = try decode(&data);
    try t.expectEqual(@as(u8, 0xab), ix.assign.owner[0]);
}

test "M9 system: decode rejects truncated tag" {
    const t = std.testing;
    try t.expectError(error.M9_System_InvalidInstructionData, decode(&[_]u8{ 1, 2, 3 }));
}

test "M9 system: decode rejects unknown tag" {
    const t = std.testing;
    var data: [12]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 99, .little);
    @memset(data[4..], 0);
    try t.expectError(error.M9_System_UnknownInstructionTag, decode(&data));
}

test "M9 system: Transfer happy path debits + credits" {
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 100, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
        .{ .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    var data: [12]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 2, .little);
    std.mem.writeInt(u64, data[4..12], 30, .little);
    try execute(h.ctx, &data);
    try t.expectEqual(@as(u64, 70), h.accounts[0].lamports);
    try t.expectEqual(@as(u64, 30), h.accounts[1].lamports);
}

test "M9 system: Transfer rejects unsigned source" {
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 100, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    var data: [12]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 2, .little);
    std.mem.writeInt(u64, data[4..12], 30, .little);
    try t.expectError(error.M9_System_MissingRequiredSignature, execute(h.ctx, &data));
}

test "M9 system: Transfer rejects insufficient funds" {
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 5, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
        .{ .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    var data: [12]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 2, .little);
    std.mem.writeInt(u64, data[4..12], 30, .little);
    // Conformance M2.2: `transferVerified` now raises the SAME error name
    // real Agave's transfer_verified() literally does at this exact check
    // (system_processor.rs's explicit `SystemError::ResultWithNegativeLamports`
    // pre-check, NOT InsufficientFunds -- both decode to the same Custom(1)
    // via native_error_map.zig, so this rename is not a behavior change, it
    // corrects the error NAME to match the real call site).
    try t.expectError(error.M9_System_ResultWithNegativeLamports, execute(h.ctx, &data));
}

test "M9 system: Assign happy path" {
    const t = std.testing;
    var new_owner: Pubkey32 = std.mem.zeroes(Pubkey32);
    new_owner[0] = 0xab;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var data: [4 + 32]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little);
    @memcpy(data[4..36], &new_owner);
    try execute(h.ctx, &data);
    try t.expectEqual(@as(u8, 0xab), h.accounts[0].owner[0]);
}

test "M9 system: Assign REJECTS non-empty-data account with ModifiedProgramId (real vector: system/4e1f6f66...fix)" {
    const t = std.testing;
    var new_owner: Pubkey32 = std.mem.zeroes(Pubkey32);
    new_owner[0] = 0xab;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 8, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
    });
    defer h.deinit();
    // Non-zero data: real Agave's set_owner requires the data be all-zero
    // (or empty) before an owner reassignment is allowed.
    h.ctx.tx.accounts[0].data[0] = 0x42;
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var data: [4 + 32]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little);
    @memcpy(data[4..36], &new_owner);
    try t.expectError(error.M9_System_ModifiedProgramId, execute(h.ctx, &data));
    // Owner must NOT have changed.
    try t.expectEqual(SYSTEM_PROGRAM_ID, h.accounts[0].owner);
}

test "M9 system: Assign REJECTS an account not currently owned by System (ModifiedProgramId)" {
    const t = std.testing;
    var new_owner: Pubkey32 = std.mem.zeroes(Pubkey32);
    new_owner[0] = 0xab;
    var not_system: Pubkey32 = std.mem.zeroes(Pubkey32);
    not_system[0] = 0x77;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = not_system, .is_writable = true, .is_signer = true },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var data: [4 + 32]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 1, .little);
    @memcpy(data[4..36], &new_owner);
    try t.expectError(error.M9_System_ModifiedProgramId, execute(h.ctx, &data));
    try t.expectEqual(not_system, h.accounts[0].owner);
}

test "M9 system: AssignWithSeed REJECTS non-empty-data account with ModifiedProgramId" {
    // executeAssignWithSeed had the same missing set_owner() preconditions
    // as plain Assign (owned-by-System + zeroed-data) -- this call site
    // additionally had a mis-ordered writable check (ran before the no-op/
    // signer checks instead of after, per set_owner()'s real position).
    const t = std.testing;
    const base_pk = [_]u8{0x61} ** 32;
    const new_owner = [_]u8{0x62} ** 32;
    const seed = "vex-assign-with-seed-test";
    const derived_pk = deriveWithSeedNoMarker(&base_pk, seed, &new_owner);

    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = derived_pk, .lamports = 1, .data_len = 8, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = base_pk, .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true },
    });
    defer h.deinit();
    h.ctx.tx.accounts[0].data[0] = 0x99; // non-zero: set_owner must reject
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    const data = try std.testing.allocator.alloc(u8, 4 + 32 + 8 + seed.len + 32);
    defer std.testing.allocator.free(data);
    std.mem.writeInt(u32, data[0..4], 10, .little); // AssignWithSeed
    @memcpy(data[4..36], &base_pk);
    std.mem.writeInt(u64, data[36..44], seed.len, .little);
    @memcpy(data[44 .. 44 + seed.len], seed);
    @memcpy(data[44 + seed.len ..][0..32], &new_owner);

    try t.expectError(error.M9_System_ModifiedProgramId, execute(h.ctx, data));
    try t.expectEqual(SYSTEM_PROGRAM_ID, h.ctx.tx.accounts[0].owner);
}

test "M9 system: AssignWithSeed with a 358-byte seed returns AddressCreateMaxSeedLengthExceeded (Custom(0)), not the unrelated SystemError::MaxSeedLengthExceeded (Custom(4))" {
    // Conformance Lane C (2026-07-17), previously flagged open/unconfirmed
    // in RESULTS-M2.md, root-caused this pass via direct trace of
    // agave-4.3.0-alpha.1-src: `Address::create` (system_processor.rs:
    // 43-72) derives via `Pubkey::create_with_seed(base, seed, owner).
    // map_err(|e| e as u64)?` -- its own comment (:49-50) discloses this
    // cast as "incorrect, but it's the existing behavior" (must be
    // replicated for consensus). `solana_address::AddressError::
    // MaxSeedLengthExceeded` is discriminant 0 (solana-address-2.6.1/src/
    // error.rs:5-10); cast to u64 it is 0, which does not match any of
    // `InstructionError::From<T: ToPrimitive>`'s named builtin constants
    // (all `n << 32`, n>=1 -- solana-program-error-3.0.1/src/lib.rs:15-39)
    // so it falls to the generic-Custom-error fallback arm
    // (solana-instruction-error-2.3.0/src/lib.rs:397-404): Custom(0). This
    // is a COMPLETELY DIFFERENT enum/path than `solana_system_interface::
    // error::SystemError::MaxSeedLengthExceeded` (Custom(4)), which is
    // never actually raised anywhere in the real system program (confirmed
    // via grep) -- the old mapping aliased this live condition onto that
    // dead variant's Custom code. Real vector: system/79249c6d...fix (358-
    // byte seed).
    const t = std.testing;
    const base_pk = [_]u8{0x81} ** 32;
    const new_owner = [_]u8{0x82} ** 32;
    var seed_buf: [358]u8 = undefined;
    @memset(&seed_buf, 'x');
    const seed: []const u8 = &seed_buf;

    // Account state is irrelevant here -- verifySeedAddress's seed-length
    // guard is the very FIRST check in executeAssignWithSeed, fires before
    // any account is even inspected.
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
        .{ .pubkey = base_pk, .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    const data = try t.allocator.alloc(u8, 4 + 32 + 8 + seed.len + 32);
    defer t.allocator.free(data);
    std.mem.writeInt(u32, data[0..4], 10, .little); // AssignWithSeed
    @memcpy(data[4..36], &base_pk);
    std.mem.writeInt(u64, data[36..44], seed.len, .little);
    @memcpy(data[44 .. 44 + seed.len], seed);
    @memcpy(data[44 + seed.len ..][0..32], &new_owner);

    try t.expectError(error.M9_System_AddressCreateMaxSeedLengthExceeded, execute(h.ctx, data));
}

test "M9 system: Allocate happy path GROWS a fresh (data_len=0) account" {
    const t = std.testing;
    // Canonical Agave allocate(): a FRESH (data.len==0), system-owned, signed
    // account is grown to `space`, zero-filled. (A non-empty account would
    // canonically reject with AccountAlreadyInUse — see the next test.)
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var data: [4 + 8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 8, .little);
    std.mem.writeInt(u64, data[4..12], 64, .little);
    try execute(h.ctx, &data);
    try t.expectEqual(@as(usize, 64), h.ctx.tx.accounts[0].data.len);
    for (h.ctx.tx.accounts[0].data) |b| try t.expectEqual(@as(u8, 0), b);
    // Test harness uses gpa; free the arena-style resize buffer.
    h.ctx.allocator.free(h.ctx.tx.accounts[0].data);
}

test "M9 system: Allocate REJECTS a non-empty account (AccountAlreadyInUse)" {
    const t = std.testing;
    // Canonical guard restored by task#15 FIX 2: an account that already holds
    // data must reject (Agave system_processor.rs allocate():93).
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 100, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var data: [4 + 8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 8, .little);
    std.mem.writeInt(u64, data[4..12], 200, .little);
    try t.expectError(error.M9_System_AccountAlreadyInUse, execute(h.ctx, &data));
}

test "M9 system: Allocate on an already-in-use, NON-WRITABLE account still returns AccountAlreadyInUse (Custom(0)), not the removed fictional AccountNotWritable ordinal" {
    // Conformance Lane C (2026-07-17): real Agave's allocate() (system_
    // processor.rs:75-101) checks signer -> AccountAlreadyInUse ->
    // InvalidAccountDataLength -> (LAST) writability, inside
    // set_data_length. executeAllocate used to short-circuit on an upfront
    // `!is_writable -> M9_System_AccountNotWritable` BEFORE the
    // AccountAlreadyInUse check -- so a fixture that was BOTH non-writable
    // AND already-in-use (this test's shape) got the wrong ordinal even
    // though AccountAlreadyInUse should have fired first. 40 of the 45
    // Allocate test-vectors fixtures in this bug class were exactly this
    // combination (real vector family: system/d97805fa...fix and 39
    // siblings). Regression lock: is_writable=false here MUST NOT change
    // the result from the writable case.
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 100, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var data: [4 + 8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 8, .little);
    std.mem.writeInt(u64, data[4..12], 200, .little);
    try t.expectError(error.M9_System_AccountAlreadyInUse, execute(h.ctx, &data));
}

test "M9 system: Allocate on a non-writable, NOT-already-in-use account within MAX space returns ReadonlyDataModified (the real Agave ordinal for 'not writable', not a fictional AccountNotWritable)" {
    // Conformance Lane C (2026-07-17): the ONE case where "not writable" is
    // genuinely the first-failing precondition (fresh, System-owned,
    // space<=MAX) -- must land on set_data_length's real ordinal
    // (ReadonlyDataModified, ordinal 15), not the removed
    // M9_System_AccountNotWritable name (which had no real Agave ordinal
    // at all). 9 of the 45 Allocate/AllocateWithSeed fixtures in this bug
    // class were this exact shape.
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var data: [4 + 8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 8, .little);
    std.mem.writeInt(u64, data[4..12], 64, .little);
    try t.expectError(error.M9_System_ReadonlyDataModified, execute(h.ctx, &data));
}

test "M9 system: AllocateWithSeed with a non-signer base returns MissingRequiredSignature even when the account is non-writable (signer check now runs BEFORE the writable/already-in-use checks)" {
    // Conformance Lane C (2026-07-17): mirrors Address::create -> allocate()
    // exactly -- allocate()'s own `address.is_signer(signers)` check
    // (system_processor.rs:82-89) runs FIRST, before AccountAlreadyInUse/
    // InvalidAccountDataLength/writability. executeAllocateWithSeed used to
    // check `!a.is_writable` BEFORE the base-signer check, so a
    // non-writable + non-signer-base fixture got AccountNotWritable
    // (approximated to ReadonlyLamportChange by the harness) instead of
    // MissingRequiredSignature. 6 of the 12 AllocateWithSeed fixtures in
    // this bug class were exactly this shape (real vector family:
    // system/e52a3cee...fix and 5 siblings).
    const t = std.testing;
    const base_pk = [_]u8{0x71} ** 32;
    const new_owner = [_]u8{0x72} ** 32;
    const seed = "vex-alloc-with-seed-nosig-test"; // <=32 bytes: must pass verifySeedAddress so the signer check is what fires
    const derived_pk = deriveWithSeedNoMarker(&base_pk, seed, &new_owner);

    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = derived_pk, .lamports = 1, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false },
        .{ .pubkey = base_pk, .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = false }, // base NOT a signer
    });
    defer h.deinit();
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    const data = try t.allocator.alloc(u8, 4 + 32 + 8 + seed.len + 8 + 32);
    defer t.allocator.free(data);
    std.mem.writeInt(u32, data[0..4], 9, .little); // AllocateWithSeed
    @memcpy(data[4..36], &base_pk);
    std.mem.writeInt(u64, data[36..44], seed.len, .little);
    @memcpy(data[44 .. 44 + seed.len], seed);
    std.mem.writeInt(u64, data[44 + seed.len ..][0..8], 64, .little); // space
    @memcpy(data[44 + seed.len + 8 ..][0..32], &new_owner);

    try t.expectError(error.M9_System_MissingRequiredSignature, execute(h.ctx, data));
    try t.expectEqual(@as(usize, 0), h.ctx.tx.accounts[0].data.len); // unchanged
}

test "carrier #14: Allocate GROWS a fresh (data_len=0) prefunded PDA — was rejected (real vector @414706899)" {
    // Real shape: Metaplex CreateMetadataV3 CPIs System Allocate(space=679)
    // on a fresh metadata PDA (DRrD…ASz) that is data_len=0 but PREFUNDED
    // (lamports>0, signed via invoke_signed seeds → is_signer=true).
    // Pre-fix executeAllocate did `if (data.len != space) return error`
    // → 0 != 679 → InvalidAccountDataLength → M7_BuiltinFailed → the
    // Metaplex program M4_RunFailed → Vexor failed a tx the cluster ran.
    // This KAT FAILS on pre-fix code and PASSES after the self-resize.
    const t = std.testing;
    var h = try Harness.init(t.allocator, 1_000, &.{
        // prefunded (lamports=15_616_720), fresh (data_len=0), system-owned, signed PDA
        .{ .lamports = 15_616_720, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    const space: u64 = 679;
    var data: [4 + 8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 8, .little); // Allocate discriminant
    std.mem.writeInt(u64, data[4..12], space, .little);
    try execute(h.ctx, &data); // pre-fix: error.M9_System_InvalidAccountDataLength
    // After fix: account grown to `space`, zero-filled.
    try t.expectEqual(@as(usize, space), h.ctx.tx.accounts[0].data.len);
    for (h.ctx.tx.accounts[0].data) |b| try t.expectEqual(@as(u8, 0), b);
    // Production frees this via the per-dispatch arena; the test harness uses
    // gpa, so free the resize buffer here to keep the leak-detector clean.
    h.ctx.allocator.free(h.ctx.tx.accounts[0].data);
}

test "M9 system: CreateAccount (tag=0) transfers, allocates, assigns" {
    // CreateAccount is HANDLED on the CPI path (executeCreateAccount) — the old
    // stale test asserting tag=0 → VariantPending was removed (the variant has
    // been implemented since r75-bug-class-b). from(0) funds + signs, to(1) is
    // a fresh signed PDA; result: transfer N + data grown to space + owner set.
    const t = std.testing;
    var new_owner: Pubkey32 = std.mem.zeroes(Pubkey32);
    new_owner[0] = 0x7e;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1_000_000, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
        .{ .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{ 0, 1 });
    defer h.popFrame();

    const lamports: u64 = 500_000;
    const space: u64 = 64;
    var data: [4 + 8 + 8 + 32]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 0, .little);
    std.mem.writeInt(u64, data[4..12], lamports, .little);
    std.mem.writeInt(u64, data[12..20], space, .little);
    @memcpy(data[20..52], &new_owner);
    try execute(h.ctx, &data);
    try t.expectEqual(@as(u64, 500_000), h.ctx.tx.accounts[0].lamports);
    try t.expectEqual(@as(u64, 500_000), h.ctx.tx.accounts[1].lamports);
    try t.expectEqual(@as(usize, space), h.ctx.tx.accounts[1].data.len);
    try t.expectEqual(@as(u8, 0x7e), h.ctx.tx.accounts[1].owner[0]);
    // Free the arena-style resize buffer (test harness uses gpa).
    h.ctx.allocator.free(h.ctx.tx.accounts[1].data);
}

test "M9 system: CreateAccountAllowPrefund (tag=13) REJECTS with InvalidInstructionData when the SIMD-0312 gate is inactive" {
    // Conformance M2.2: real Agave checks `feature_set.create_account_allow_prefund`
    // as the FIRST thing in this match arm (system_processor.rs:528-531) --
    // 61 `test-vectors` fixtures expected this and Vexor instead executed
    // the instruction unconditionally (no gate check existed at all).
    const t = std.testing;
    var new_owner: Pubkey32 = std.mem.zeroes(Pubkey32);
    new_owner[0] = 0x7e;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
    });
    defer h.deinit();
    // Default: h.ctx.create_account_allow_prefund_active == false (pre-activation).
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    var data: [4 + 8 + 8 + 32]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 13, .little);
    std.mem.writeInt(u64, data[4..12], 0, .little); // lamports=0, no `from` account needed
    std.mem.writeInt(u64, data[12..20], 0, .little); // space=0
    @memcpy(data[20..52], &new_owner);
    try t.expectError(error.M9_System_InvalidInstructionData, execute(h.ctx, &data));
    // Account must be UNTOUCHED (the gate check runs before any account access).
    try t.expectEqual(SYSTEM_PROGRAM_ID, h.accounts[0].owner);
    try t.expectEqual(@as(u64, 1), h.accounts[0].lamports);
}

test "M9 system: CreateAccountAllowPrefund (tag=13) succeeds when the SIMD-0312 gate is active" {
    const t = std.testing;
    var new_owner: Pubkey32 = std.mem.zeroes(Pubkey32);
    new_owner[0] = 0x7e;
    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .lamports = 1, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = true },
    });
    defer h.deinit();
    h.ctx.create_account_allow_prefund_active = true;
    try h.pushFrame(0, &.{0});
    defer h.popFrame();

    const space: u64 = 16;
    var data: [4 + 8 + 8 + 32]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 13, .little);
    std.mem.writeInt(u64, data[4..12], 0, .little); // lamports=0
    std.mem.writeInt(u64, data[12..20], space, .little);
    @memcpy(data[20..52], &new_owner);
    try execute(h.ctx, &data);
    try t.expectEqual(@as(u64, 1), h.accounts[0].lamports); // prefund untouched (no `from`, lamports=0)
    try t.expectEqual(@as(usize, space), h.ctx.tx.accounts[0].data.len);
    try t.expectEqual(@as(u8, 0x7e), h.ctx.tx.accounts[0].owner[0]);
    h.ctx.allocator.free(h.ctx.tx.accounts[0].data);
}

// ── vex-2026-07-16-seedlen-ovf regression KATs ───────────────────────────────
//
// Found via vexor-conformance M2's full-corpus native-dispatch run: a fixture
// (or any adversarial CreateAccountWithSeed/AllocateWithSeed/AssignWithSeed/
// TransferWithSeed instruction) with a huge attacker-controlled seed_len made
// decode()'s own bounds check overflow u64 with plain `+`, which panics
// (integer-overflow trap) in Debug/ReleaseSafe builds instead of cleanly
// returning M9_System_InvalidInstructionData. Fixed with saturating add (`+|`)
// at all four with-seed call sites. These KATs assert the fix: a seed_len of
// `maxInt(u64)` must decode-reject cleanly, not crash the process.

test "vex-2026-07-16-seedlen-ovf: CreateAccountWithSeed with seed_len=maxInt(u64) rejects cleanly, no overflow panic" {
    const t = std.testing;
    var data: [4 + 32 + 8]u8 = undefined; // tag(4) + base(32) + seed_len(8), no seed/lamports/space/owner bytes at all
    std.mem.writeInt(u32, data[0..4], 3, .little); // CreateAccountWithSeed
    @memset(data[4..36], 0xAB); // base
    std.mem.writeInt(u64, data[36..44], std.math.maxInt(u64), .little); // adversarial seed_len
    try t.expectError(error.M9_System_InvalidInstructionData, decode(&data));
}

test "vex-2026-07-16-seedlen-ovf: AllocateWithSeed with seed_len=maxInt(u64) rejects cleanly" {
    const t = std.testing;
    var data: [4 + 32 + 8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 9, .little); // AllocateWithSeed
    @memset(data[4..36], 0xAB);
    std.mem.writeInt(u64, data[36..44], std.math.maxInt(u64), .little);
    try t.expectError(error.M9_System_InvalidInstructionData, decode(&data));
}

test "vex-2026-07-16-seedlen-ovf: AssignWithSeed with seed_len=maxInt(u64) rejects cleanly" {
    const t = std.testing;
    var data: [4 + 32 + 8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 10, .little); // AssignWithSeed
    @memset(data[4..36], 0xAB);
    std.mem.writeInt(u64, data[36..44], std.math.maxInt(u64), .little);
    try t.expectError(error.M9_System_InvalidInstructionData, decode(&data));
}

test "vex-2026-07-17-seed-utf8: AssignWithSeed with a non-UTF8 seed rejects with InvalidInstructionData" {
    // Conformance M2.2, byte-level verified against system/9c2b8822...
    // 3246859.fix: real Agave's bincode `String` seed deserialization
    // requires valid UTF-8 and fails BEFORE address derivation; zbpf's raw-
    // byte-slice seed decode previously had no such check, so it proceeded
    // to (legitimately) fail address derivation instead -- the wrong error.
    const t = std.testing;
    const seed = [_]u8{ 0xef, 0xbe, 0xa1, 0xc2, 0xff, 0xff }; // 0xff: not a valid UTF-8 lead byte
    var data: [4 + 32 + 8 + seed.len + 32]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 10, .little); // AssignWithSeed
    @memset(data[4..36], 0xAB); // base
    std.mem.writeInt(u64, data[36..44], seed.len, .little);
    @memcpy(data[44 .. 44 + seed.len], &seed);
    @memset(data[44 + seed.len ..][0..32], 0xCD); // owner
    try t.expectError(error.M9_System_InvalidInstructionData, decode(&data));
}

test "vex-2026-07-17-seed-utf8: AssignWithSeed with a valid-UTF8 seed still decodes (no false rejection)" {
    const t = std.testing;
    const seed = "a perfectly ordinary seed";
    var data: [4 + 32 + 8 + seed.len + 32]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 10, .little);
    @memset(data[4..36], 0xAB);
    std.mem.writeInt(u64, data[36..44], seed.len, .little);
    @memcpy(data[44 .. 44 + seed.len], seed);
    @memset(data[44 + seed.len ..][0..32], 0xCD);
    const ix = try decode(&data);
    try t.expectEqualStrings(seed, ix.assign_with_seed.seed);
}

test "vex-2026-07-16-seedlen-ovf: TransferWithSeed with seed_len=maxInt(u64) rejects cleanly" {
    const t = std.testing;
    // TransferWithSeed body = data[4..]; seed_len lives at body[8..16] i.e.
    // data[12..20] (tag(4) + lamports(8) + seed_len(8)).
    var data: [4 + 8 + 8]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 11, .little); // TransferWithSeed
    std.mem.writeInt(u64, data[4..12], 100, .little); // lamports
    std.mem.writeInt(u64, data[12..20], std.math.maxInt(u64), .little); // adversarial seed_len
    try t.expectError(error.M9_System_InvalidInstructionData, decode(&data));
}

// ── Conformance M2 finding #3 regression: TransferWithSeed spurious marker ──
//
// Root cause: executeTransferWithSeed had its own inline SHA256 derivation
// that appended PDA_MARKER, while the other 3 with-seed variants correctly
// use verifySeedAddress (no marker) — an incomplete application of carrier
// #12's own already-landed fix. Verified against
// agave-4.3.0-alpha.1-src/programs/system/src/system_processor.rs:270-293
// (`Pubkey::create_with_seed`, no marker) and solana-address 2.6.1's
// `Address::create_with_seed`. Fixture example (byte-level verified in
// RESULTS-M2.md): system/47f0b1b75b42319587ade26c3177bcb924c899b5_533932.fix
// — expected result=0 (success), pre-fix actual result=26 custom_err=5
// (Custom(SystemError::AddressWithSeedMismatch)).

/// Test-local re-derivation of the CORRECT (no-marker) address, independent
/// of verifySeedAddress itself, so this test doesn't just tautologically call
/// the same helper the fix uses.
fn deriveWithSeedNoMarker(base: *const Pubkey32, seed: []const u8, owner: *const Pubkey32) Pubkey32 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(base);
    hasher.update(seed);
    hasher.update(owner);
    var out: Pubkey32 = undefined;
    hasher.final(&out);
    return out;
}

fn deriveWithSeedWithMarker(base: *const Pubkey32, seed: []const u8, owner: *const Pubkey32) Pubkey32 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(base);
    hasher.update(seed);
    hasher.update(owner);
    hasher.update(PDA_MARKER);
    var out: Pubkey32 = undefined;
    hasher.final(&out);
    return out;
}

test "M9 system: TransferWithSeed succeeds when `from` = SHA256(base|seed|owner), NO marker (carrier #12 parity)" {
    const t = std.testing;
    const base_pk = [_]u8{0x51} ** 32;
    // Conformance M2.2: `from_owner` is the address-DERIVATION parameter
    // (part of the SHA256 formula), a logically separate concept from the
    // account's actual STORED owner -- but real Agave's own happy-path test
    // (system_processor.rs test_transfer_with_seed) sets BOTH to
    // system_program::id(), because `setLamports`'s
    // is_owned_by_current_program() check (see its doc comment) requires
    // the account's REAL stored owner to be System for a debit to succeed.
    // The pre-fix version of this test used an unrelated random owner for
    // both, which happened to pass only because the old code never checked
    // ownership on the debit side at all -- not a realistic scenario.
    const from_owner = SYSTEM_PROGRAM_ID;
    const seed = "vex-transfer-with-seed-test";
    const from_pk = deriveWithSeedNoMarker(&base_pk, seed, &from_owner);

    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = from_pk, .lamports = 1_000_000, .data_len = 0, .owner = from_owner, .is_writable = true, .is_signer = false },
        .{ .pubkey = base_pk, .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true },
        .{ .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    const lamports: u64 = 250_000;
    const data = try std.testing.allocator.alloc(u8, 4 + 8 + 8 + seed.len + 32);
    defer std.testing.allocator.free(data);
    std.mem.writeInt(u32, data[0..4], 11, .little); // TransferWithSeed
    std.mem.writeInt(u64, data[4..12], lamports, .little);
    std.mem.writeInt(u64, data[12..20], seed.len, .little);
    @memcpy(data[20 .. 20 + seed.len], seed);
    @memcpy(data[20 + seed.len ..][0..32], &from_owner);

    try execute(h.ctx, data);
    try t.expectEqual(@as(u64, 1_000_000 - lamports), h.ctx.tx.accounts[0].lamports);
    try t.expectEqual(@as(u64, lamports), h.ctx.tx.accounts[2].lamports);
}

test "M9 system: TransferWithSeed rejects the OLD marker-derived address (proves the marker bug is gone)" {
    const t = std.testing;
    const base_pk = [_]u8{0x61} ** 32;
    const from_owner = [_]u8{0x62} ** 32;
    const seed = "another-seed";
    // Pre-fix, THIS was the address executeTransferWithSeed's buggy inline
    // derivation accepted. Post-fix it must be rejected: only the no-marker
    // address (Pubkey::create_with_seed) is valid.
    const old_buggy_from_pk = deriveWithSeedWithMarker(&base_pk, seed, &from_owner);

    var h = try Harness.init(t.allocator, 1_000, &.{
        .{ .pubkey = old_buggy_from_pk, .lamports = 1_000_000, .data_len = 0, .owner = from_owner, .is_writable = true, .is_signer = false },
        .{ .pubkey = base_pk, .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = false, .is_signer = true },
        .{ .lamports = 0, .data_len = 0, .owner = SYSTEM_PROGRAM_ID, .is_writable = true, .is_signer = false },
    });
    defer h.deinit();
    try h.pushFrame(0, &.{ 0, 1, 2 });
    defer h.popFrame();

    const data = try std.testing.allocator.alloc(u8, 4 + 8 + 8 + seed.len + 32);
    defer std.testing.allocator.free(data);
    std.mem.writeInt(u32, data[0..4], 11, .little);
    std.mem.writeInt(u64, data[4..12], 1000, .little);
    std.mem.writeInt(u64, data[12..20], seed.len, .little);
    @memcpy(data[20 .. 20 + seed.len], seed);
    @memcpy(data[20 + seed.len ..][0..32], &from_owner);

    try t.expectError(error.M9_System_AddressWithSeedMismatch, execute(h.ctx, data));
}
