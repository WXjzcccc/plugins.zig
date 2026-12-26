const std = @import("std");

/// Builds the `plist_zig` library: XML/binary property lists and
/// `NSKeyedArchiver` resolution for LovelyCarve plugins. It returns
/// `lovelycarve` values, so the plugin SDK is a dependency.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sdk = b.dependency("lovelycarve", .{
        .target = target,
        .optimize = optimize,
    });
    const time = b.dependency("time_zig", .{
        .target = target,
        .optimize = optimize,
    });

    const mod = b.addModule("plist_zig", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod.addImport("lovelycarve", sdk.module("lovelycarve"));
    mod.addImport("time_zig", time.module("time_zig"));

    const mod_tests = b.addTest(.{ .root_module = mod });
    const run_mod_tests = b.addRunArtifact(mod_tests);
    const test_step = b.step("test", "Run the test suite");
    test_step.dependOn(&run_mod_tests.step);
}
