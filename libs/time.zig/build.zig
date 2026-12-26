const std = @import("std");

/// Builds the `time_zig` library: timestamp conversions, time zones and
/// RFC 3339 formatting/parsing shared by every LovelyCarve Zig plugin.
/// This package is library-only: it exposes one module (`time_zig`) plus a
/// test step.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // The module consumers import as `@import("time_zig")`.
    const mod = b.addModule("time_zig", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // `zig build test` runs the module's unit tests.
    const mod_tests = b.addTest(.{ .root_module = mod });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    const test_step = b.step("test", "Run the test suite");
    test_step.dependOn(&run_mod_tests.step);
}
