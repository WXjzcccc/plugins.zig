//! Builds the plugin, its `plugin.json` and an installable package.
//!
//!   zig build                          # ReleaseSafe library into zig-out/lib/
//!   zig build test                     # unit tests (always Debug)
//!   zig build descriptor                   # zig-out/plugin.json, from the library
//!   zig build package                  # zig-out/<id>-<version>-<platform>.lcpkg
//!
//! The library name is passed to the descriptor generator
//! (winreganalyzer -> winreganalyzer.dll / libwinreganalyzer.so).

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // Ship ReleaseSafe by default: the plugin and the host share a process, so
    // keeping overflow and bounds checks turns a memory bug into a readable
    // panic instead of silent corruption. `-Doptimize=Debug` when debugging.
    const optimize = b.option(
        std.builtin.Optimize,
        "optimize",
        "Optimization mode (default ReleaseSafe)",
    ) orelse .safe;

    // The SDK package from build.zig.zon, built for the plugin's target; a
    // second instance is built for the host so describe/pack run natively.
    const sdk = b.dependency("lovelycarve", .{
        .target = target,
        .optimize = optimize,
    });
    const host_sdk = b.dependency("lovelycarve", .{
        .target = b.graph.host,
        .optimize = .debug,
    });
    const regf = b.dependency("regf_zig", .{
        .target = target,
        .optimize = optimize,
    });
    const host_regf = b.dependency("regf_zig", .{
        .target = b.graph.host,
        .optimize = .debug,
    });
    const cryptobin = b.dependency("zig_cryptobin", .{
        .target = target,
        .optimize = optimize,
    });
    const host_cryptobin = b.dependency("zig_cryptobin", .{
        .target = b.graph.host,
        .optimize = .debug,
    });
    const time = b.dependency("time_zig", .{
        .target = target,
        .optimize = optimize,
    });
    const host_time = b.dependency("time_zig", .{
        .target = b.graph.host,
        .optimize = .debug,
    });

    // ------------------------------------------------------------- library

    const module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        // std.heap.c_allocator is libc malloc/free, so a buffer allocated on
        // one side of the ABI can be freed on the other.
        .link_libc = true,
    });
    module.addImport("lovelycarve", sdk.module("lovelycarve"));
    module.addImport("regf_zig", regf.module("regf_zig"));
    module.addImport("zig_cryptobin", cryptobin.module("zig_cryptobin"));
    module.addImport("time_zig", time.module("time_zig"));

    const library = b.addLibrary(.{
        .name = "winsysteminfo",
        .root_module = module,
        .linkage = .dynamic,
        // Pin the LLVM backend. On Windows 0.17 emits the import library
        // (.lib) and a .pdb next to the DLL either way; this only decides
        // which code generator produces them.
        .use_llvm = true,
    });
    // Zig routes Windows DLLs to bin/ by default; plugin.json expects the
    // library next to the descriptor, so pin the install directory.
    b.getInstallStep().dependOn(&b.addInstallArtifact(library, .{
        .dest_dir = .{ .override = .lib },
    }).step);

    // ---------------------------------------------------------------- tests

    // The same host build of the plugin, tested in Debug.
    const host_root = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = b.graph.host,
        .optimize = .debug,
        .link_libc = true,
    });
    host_root.addImport("lovelycarve", host_sdk.module("lovelycarve"));
    host_root.addImport("regf_zig", host_regf.module("regf_zig"));
    host_root.addImport("zig_cryptobin", host_cryptobin.module("zig_cryptobin"));
    host_root.addImport("time_zig", host_time.module("time_zig"));
    const tests = b.addTest(.{
        .name = "winsysteminfo-test",
        .root_module = host_root,
    });
    b.step("test", "Run unit tests").dependOn(&b.addRunArtifact(tests).step);

    // --------------------------------------------------------------- probe

    // Dev tool: run the analysis core over real hive files from disk.
    const probe_module = b.createModule(.{
        .root_source_file = b.path("src/probe.zig"),
        .target = b.graph.host,
        .optimize = .debug,
        .link_libc = true,
    });
    probe_module.addImport("lovelycarve", host_sdk.module("lovelycarve"));
    probe_module.addImport("regf_zig", host_regf.module("regf_zig"));
    probe_module.addImport("zig_cryptobin", host_cryptobin.module("zig_cryptobin"));
    probe_module.addImport("time_zig", host_time.module("time_zig"));
    const probe_exe = b.addExecutable(.{ .name = "probe", .root_module = probe_module });
    const probe_install = b.addInstallArtifact(probe_exe, .{});
    const probe_step = b.step("probe", "Build the registry analysis probe (zig-out/bin/probe)");
    probe_step.dependOn(&probe_install.step);

    // ---------------------------------------------------------- descriptor

    // `src/describe.zig` writes the library's complete `plugin.json`.
    // Running it with addOutputFileArg gives the build system a tracked file
    // to hand to the packager and to install as zig-out/plugin.json.
    const describe_module = b.createModule(.{
        .root_source_file = b.path("src/describe.zig"),
        .target = b.graph.host,
        .optimize = .debug,
        .link_libc = true,
    });
    describe_module.addImport("lovelycarve", host_sdk.module("lovelycarve"));
    describe_module.addImport("plugin", host_root);
    const describe_exe = b.addExecutable(.{
        .name = "describe",
        .root_module = describe_module,
    });
    const describe_run = b.addRunArtifact(describe_exe);
    describe_run.addArg("winsysteminfo");
    const descriptor_path = describe_run.addOutputFileArg("plugin.json");

    const descriptor_step = b.step("descriptor", "Write zig-out/plugin.json from the library");
    descriptor_step.dependOn(&b.addInstallFileWithDir(descriptor_path, .prefix, "plugin.json").step);

    // -------------------------------------------------------------- package

    const pack_module = b.createModule(.{
        .root_source_file = b.path("../../../../scripts/pack.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    });
    const pack_exe = b.addExecutable(.{ .name = "pack", .root_module = pack_module });
    const pack_run = b.addRunArtifact(pack_exe);
    // The staged directory and the archive are written under the install
    // prefix (zig-out unless `--prefix` says otherwise).
    pack_run.addArg("--out");
    pack_run.addArg("../../../../dist");
    // Empty dist/ first, so it holds exactly the packages of this run.
    pack_run.addArg("--clean");
    pack_run.addArgs(&.{ "--platform", platformName(target.result) });
    pack_run.addArg("--plugin");
    pack_run.addFileArg(descriptor_path);
    pack_run.addArg("--library");
    pack_run.addArtifactArg(library);
    // Optional: pack.zig skips a locales/ directory that does not exist. It is
    // passed as a plain argument (not addDirectoryArg) so a plugin without
    // translations does not fail the step, and the step always runs anyway.
    pack_run.addArgs(&.{ "--locales", "locales" });
    pack_run.has_side_effects = true;
    const package_step = b.step("package", "Build an installable .lcpkg package");
    package_step.dependOn(&pack_run.step);
}

/// The platform tag of a package archive name.
fn platformName(target: std.Target) []const u8 {
    return switch (target.os.tag) {
        .windows => switch (target.cpu.arch) {
            .x86_64 => "windows-x64",
            else => @panic("the template packages windows-x64 only"),
        },
        .linux => switch (target.cpu.arch) {
            .x86_64 => "linux-x64",
            .aarch64 => "linux-arm64",
            else => @panic("the template packages linux-x64 and linux-arm64 only"),
        },
        .macos => switch (target.cpu.arch) {
            .x86_64 => "macos-x64",
            .aarch64 => "macos-arm64",
            else => @panic("the template packages macos-x64 and macos-arm64 only"),
        },
        else => @panic("the template packages windows, linux and macos only"),
    };
}
