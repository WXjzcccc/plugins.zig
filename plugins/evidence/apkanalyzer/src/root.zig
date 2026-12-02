//! LovelyCarve APK analyzer plugin (LPP v3, SDK 0.4.0).
//!
//! Two analyzers over one parser core:
//!
//! - `apkevidence` (evidence scope, automatic) finds every `*.apk` in an
//!   evidence item and analyzes each of them;
//! - `apkfile` (files scope, manual) analyzes the packages the user selected.
//!
//! The parser core under `src/core` and `src/utils` is the standalone
//! apk_analyzer project, unchanged apart from its file IO: the plugin reads
//! evidence through the run's read-only file handles, so the core only ever
//! parses an in-memory buffer.

const std = @import("std");
const lc = @import("lovelycarve");

const analyzers = @import("plugin/run.zig");
const records = @import("plugin/records.zig");

/// Declared as `id` in plugin.json.
pub const PLUGIN_ID = "com.wxjzc.apkanalyzer";

/// Declared as analyzer ids in plugin.json.
pub const EVIDENCE_ANALYZER = "apkevidence";
pub const FILE_ANALYZER = "apkfile";

const DESCRIPTOR_NAME = "APK 分析";
const DESCRIPTOR_VERSION = "2.0.0";
const DESCRIPTOR_DESCRIPTION = "APK 静态分析：应用信息、组件、权限、签名、加固检测与应用图标";
const DESCRIPTOR_PUBLISHER = "WXjzcccc";
const DESCRIPTOR_LICENSE = "MIT";
const OPTIONS_APKEVIDENCE = [_]lc.AnalyzerOption{
    .{ .id = "items", .label = "子项", .kind = .multi, .choices = &.{ .{ .id = "info", .label = "应用信息" }, .{ .id = "components", .label = "组件" }, .{ .id = "permissions", .label = "权限" }, .{ .id = "features", .label = "特性" }, .{ .id = "metadata", .label = "元数据" }, .{ .id = "signing", .label = "签名" }, .{ .id = "detections", .label = "加固与框架" }, .{ .id = "diagnostics", .label = "诊断" }, .{ .id = "icon", .label = "应用图标" } } },
    .{ .id = "entries", .label = "列出归档条目（单个 APK 可能上万条）", .kind = .flag },
    .{ .id = "locale", .label = "资源语言（如 zh-CN，留空使用默认资源）", .kind = .text },
    .{ .id = "density", .label = "资源密度（dpi，如 480）", .kind = .text },
    .{ .id = "max_size", .label = "最大 APK 大小（MiB，留空用 1024）", .kind = .text },
};
const OPTIONS_APKFILE = [_]lc.AnalyzerOption{
    .{ .id = "items", .label = "子项", .kind = .multi, .choices = &.{ .{ .id = "info", .label = "应用信息" }, .{ .id = "components", .label = "组件" }, .{ .id = "permissions", .label = "权限" }, .{ .id = "features", .label = "特性" }, .{ .id = "metadata", .label = "元数据" }, .{ .id = "signing", .label = "签名" }, .{ .id = "detections", .label = "加固与框架" }, .{ .id = "diagnostics", .label = "诊断" }, .{ .id = "icon", .label = "应用图标" } } },
    .{ .id = "entries", .label = "列出归档条目（单个 APK 可能上万条）", .kind = .flag },
    .{ .id = "locale", .label = "资源语言（如 zh-CN，留空使用默认资源）", .kind = .text },
    .{ .id = "density", .label = "资源密度（dpi，如 480）", .kind = .text },
    .{ .id = "max_size", .label = "最大 APK 大小（MiB，留空用 1024）", .kind = .text },
};

pub const plugin = lc.Plugin{
    .id = PLUGIN_ID,
    .name = DESCRIPTOR_NAME,
    .version = DESCRIPTOR_VERSION,
    .description = DESCRIPTOR_DESCRIPTION,
    .publisher = DESCRIPTOR_PUBLISHER,
    .license = DESCRIPTOR_LICENSE,
    .icon = @embedFile("icons/app.svg"),
    .records = &records.all,
    .analyzers = &.{ lc.analyzer(EVIDENCE_ANALYZER, analyzers.evidence)
        .withLabel("APK 分析")
        .withTarget("evidence")
        .withCategory("fileanalyzer")
        .withInputs(&.{"**/*.apk"})
        .withOptions(&OPTIONS_APKEVIDENCE), lc.analyzer(FILE_ANALYZER, analyzers.files)
        .withLabel("APK 分析")
        .withTarget("file")
        .withCategory("fileanalyzer")
        .withExtensions(&.{"apk"})
        .withMimeTypes(&.{"application/vnd.android.package-archive"})
        .withOptions(&OPTIONS_APKFILE) },
};

comptime {
    lc.exportPlugin(@This());
}

// The parser core's own tests run with `zig build test`, like this file's.
test {
    _ = @import("core/analysis/catalog.zig");
    _ = @import("core/analysis/engine.zig");
    _ = @import("core/analysis/icon.zig");
    _ = @import("core/analysis/signing_info.zig");
    _ = @import("core/android/manifest/parser.zig");
    _ = @import("core/android/resources/config.zig");
    _ = @import("core/android/resources/resolver.zig");
    _ = @import("core/android/resources/table.zig");
    // The shared AXML library carries its own tests.
    _ = @import("axml_zig");
    _ = @import("core/limits.zig");
    _ = @import("core/model.zig");
    _ = @import("core/signing/algorithms.zig");
    _ = @import("core/signing/apk_block.zig");
    _ = @import("core/signing/cms.zig");
    _ = @import("core/signing/der.zig");
    _ = @import("core/signing/parser.zig");
    _ = @import("core/signing/x509.zig");
    _ = @import("plugin/analyze.zig");
    _ = @import("plugin/conversion.zig");
    _ = @import("plugin/run.zig");
    _ = @import("plugin/records.zig");
    _ = @import("utils/logging.zig");
    _ = @import("utils/zip/archive.zig");
}

const testing = std.testing;

test "the handshake advertises both analyzers and every record type" {
    var stub = lc.testing.Stub.init(testing.allocator, null, missing);
    defer stub.deinit();
    var api = stub.api();
    var table = try lc.testing.entry(&api, &plugin);
    defer table.destroy(table.instance);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const hello = try lc.testing.describe(alloc, &table);
    try testing.expectEqual(@as(u64, 3), hello.getUint("protocol").?);
    const descriptor = hello.get("descriptor").?;
    try testing.expectEqual(@as(u64, 3), descriptor.getUint("format").?);
    try testing.expectEqualStrings(PLUGIN_ID, descriptor.getString("id").?);

    const advertised = descriptor.get("analyzers").?.array;
    try testing.expectEqual(@as(usize, 2), advertised.len);
    try testing.expectEqualStrings(EVIDENCE_ANALYZER, advertised[0].getString("id").?);
    try testing.expectEqualStrings(FILE_ANALYZER, advertised[1].getString("id").?);

    // profile.fact is registered for every plugin; ours follow it.
    const schemas = descriptor.get("records").?.array;
    try testing.expectEqual(records.all.len + 1, schemas.len);
    try testing.expectEqualStrings("profile.fact", schemas[0].getString("type").?);
    try testing.expect(descriptor.get("hash") == null);
}

test "an unknown analyzer is rejected, not guessed" {
    var stub = lc.testing.Stub.init(testing.allocator, null, missing);
    defer stub.deinit();
    var api = stub.api();
    var table = try lc.testing.entry(&api, &plugin);
    defer table.destroy(table.instance);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const reply = try lc.testing.call(alloc, &table, 3, "run.start", try lc.wire.mapOf(alloc, &.{
        lc.wire.entry("run_id", lc.wire.str("run-3")),
        lc.wire.entry("analyzer", lc.wire.str("otherapk")),
        lc.wire.entry("target", try lc.wire.mapOf(alloc, &.{
            lc.wire.entry("kind", lc.wire.str("files")),
        })),
    }));
    try testing.expectEqual(lc.abi.STATUS_ERROR, reply.status);
    try testing.expectEqualStrings("INVALID_ANALYZER", reply.fault.?.code);
}

fn missing(
    _: ?*anyopaque,
    _: std.mem.Allocator,
    method: []const u8,
    _: lc.wire.Value,
) lc.testing.Reply {
    return .{ .fault = .{ .code = "METHOD_NOT_FOUND", .message = method } };
}
