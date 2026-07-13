//! test_malformed_elf.zig — adversarial ELF-rejection KATs.
//!
//! Feeds the loader a battery of deliberately corrupted `.so` images and proves
//! that every one is rejected CLEANLY: `zbpf.run` returns a normal RunResult
//! with `dispatch_error` set — never a host-process crash, panic, wild read, or
//! wild write. Reaching each assertion at all is itself the proof that the
//! malformed input did not take down the interpreter host.
//!
//! Corruption classes (mirrors the loader's own guard sites in vm/elf.zig):
//!   • truncated below the ELF header          → ProgramNotLoadable / load reject
//!   • truncated mid-image                      → clean load reject
//!   • bad e_ident class (identity header)      → WrongClass load reject
//!   • bad e_machine (not EM_BPF/EM_SBPF)       → WrongMachine load reject
//!   • out-of-range e_entry                     → EntrypointOutOfBounds reject
//!   • out-of-bounds relocation r_offset        → ValueOutOfBounds load reject
//!
//! NOTE ON MAGIC: the fixtures are sBPF v0, which routes to the loader's
//! *lenient* parser (vm/elf.zig:loadLenient → validate). That path is
//! byte-faithful to Agave's legacy elf.rs loader: it validates the identity via
//! e_ident.ei_class / ei_data / ei_osabi plus e_machine / e_type, and does NOT
//! re-check the 4-byte "\x7fELF" signature (only the V3+ strict parser does).
//! So the identity-header case here corrupts ei_class — a field the v0 path
//! genuinely rejects — rather than the signature, which it deliberately ignores.
//!
//! The base image is the known-good hello_zig.so; each test copies it and
//! perturbs exactly one field, so the corruption under test is isolated.

const std = @import("std");
const zbpf = @import("root.zig");

const PROGRAM_ID = [_]u8{0x33} ** 32;

// ELF64 header field offsets (little-endian on the sBPF target).
const OFF_CLASS = 4; // e_ident.ei_class : u8 (ELFCLASS64 == 2)
const OFF_MACHINE = 18; // e_machine : u16
const OFF_ENTRY = 24; // e_entry   : u64
// hello_zig.so's .rel.dyn lives at file offset 0x2a8; the first entry's
// r_offset is its leading u64 (see `readelf -r`). Corrupting it drives the
// R_BPF_64_RELATIVE path in vm/elf.zig:relocate out of bounds.
const OFF_FIRST_RELOC_R_OFFSET = 0x2a8;

fn loadBase(alloc: std.mem.Allocator) ![]u8 {
    return std.fs.cwd().readFileAlloc(alloc, "tests/bpf_fixtures/hello_zig.so", 4 * 1024 * 1024);
}

fn oneAccount() [1]zbpf.AccountSnapshot {
    return .{.{
        .pubkey = [_]u8{0x11} ** 32,
        .lamports = 1_000_000,
        .owner = [_]u8{0} ** 32,
        .is_writable = true,
        .is_signer = true,
    }};
}

/// Run a (corrupted) image and assert it was rejected cleanly: no crash, an
/// error surfaced, program unsuccessful, and the full budget reported.
fn expectCleanReject(alloc: std.mem.Allocator, elf_bytes: []const u8) !void {
    const accts = oneAccount();
    var result = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = elf_bytes, .accounts = &accts });
    defer result.deinit();
    try std.testing.expect(!result.success());
    try std.testing.expect(result.dispatch_error != null);
    try std.testing.expect(result.cu_is_full_budget);
    try std.testing.expectEqual(@as(usize, 0), result.mutations.len);
}

test "malformed: the pristine base image loads and runs (control)" {
    const alloc = std.testing.allocator;
    const base = try loadBase(alloc);
    defer alloc.free(base);
    const accts = oneAccount();
    var result = try zbpf.run(alloc, .{ .program_id = PROGRAM_ID, .elf_bytes = base, .accounts = &accts });
    defer result.deinit();
    // Sanity: without this, a corruption test could "pass" against an already
    // broken base and prove nothing.
    try std.testing.expect(result.success());
    try std.testing.expectEqual(@as(u64, 105), result.consumed_cu);
}

test "malformed: truncated below the ELF header is rejected" {
    const alloc = std.testing.allocator;
    const base = try loadBase(alloc);
    defer alloc.free(base);
    // 8 bytes: below the 16-byte minimum the session enforces before load.
    try expectCleanReject(alloc, base[0..8]);
}

test "malformed: truncated mid-image is rejected" {
    const alloc = std.testing.allocator;
    const base = try loadBase(alloc);
    defer alloc.free(base);
    // Enough for the header to parse, but the section/reloc tables are cut off.
    try expectCleanReject(alloc, base[0 .. base.len / 2]);
}

test "malformed: bad e_ident class is rejected" {
    const alloc = std.testing.allocator;
    const base = try loadBase(alloc);
    defer alloc.free(base);
    const bad = try alloc.dupe(u8, base);
    defer alloc.free(bad);
    bad[OFF_CLASS] = 1; // ELFCLASS32 — not the required ELFCLASS64 (2)
    try expectCleanReject(alloc, bad);
}

test "malformed: bad e_machine (not EM_BPF/EM_SBPF) is rejected" {
    const alloc = std.testing.allocator;
    const base = try loadBase(alloc);
    defer alloc.free(base);
    const bad = try alloc.dupe(u8, base);
    defer alloc.free(bad);
    std.mem.writeInt(u16, bad[OFF_MACHINE..][0..2], 62, .little); // EM_X86_64
    try expectCleanReject(alloc, bad);
}

test "malformed: out-of-range e_entry is rejected" {
    const alloc = std.testing.allocator;
    const base = try loadBase(alloc);
    defer alloc.free(base);
    const bad = try alloc.dupe(u8, base);
    defer alloc.free(bad);
    // Entry far past the end of .text → outside the executable range.
    std.mem.writeInt(u64, bad[OFF_ENTRY..][0..8], 0xffff_ffff, .little);
    try expectCleanReject(alloc, bad);
}

test "malformed: out-of-bounds relocation r_offset is rejected (no wild write)" {
    const alloc = std.testing.allocator;
    const base = try loadBase(alloc);
    defer alloc.free(base);
    const bad = try alloc.dupe(u8, base);
    defer alloc.free(bad);
    // Point the first dynamic relocation far beyond the image. If the loader
    // did NOT bounds-check r_offset it would write through this address and
    // corrupt memory / crash; a clean reject proves the guard holds.
    std.mem.writeInt(u64, bad[OFF_FIRST_RELOC_R_OFFSET..][0..8], 0xffff_ffff_0000, .little);
    try expectCleanReject(alloc, bad);
}
