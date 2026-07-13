const std = @import("std");
const solana = @import("solana_program_sdk");

// Build with the solana-zig 0.16 toolchain (see BUILDING.md), e.g.:
//   /home/davidb/zig-solana-sdk-spike/solana-program-sdk-zig/solana-zig/zig \
//     build --build-file build.zig
// The resulting zig-out/lib/return_nonzero_zig.so is copied into tests/bpf_fixtures/.
pub fn build(b: *std.Build) !void {
    const target = b.resolveTargetQuery(solana.sbf_target);
    const optimize = .ReleaseFast;
    const mod = b.addModule("return_nonzero_zig", .{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    const program = b.addLibrary(.{
        .name = "return_nonzero_zig",
        .linkage = .dynamic,
        .root_module = mod,
    });
    _ = solana.buildProgram(b, program, target, optimize);
    b.installArtifact(program);
}
