//! LovelyCarve UU远程 analyzer plugin (LPP v3, SDK 0.4.0).
//!
//! Collects the evidence NetEase UU远程 (GameViewer) leaves on a machine:
//! the account identity with its JWT claims, the internal device
//! identifiers and their last-use traces, the controller/controlled session
//! files (whose content is an encrypted format this plugin does not
//! attempt to decrypt), cached remote file listings, the upgrade history,
//! telemetry sessions, and the registry keys with install facts and the
//! login phone numbers. INI parsing is the shared `ini` library of this
//! repository, hive parsing is `regf`.

const std = @import("std");
const lc = @import("lovelycarve");

const analyzers = @import("plugin/run.zig");
const records = @import("plugin/records.zig");

/// Declared as `id` in plugin.json.
pub const PLUGIN_ID = "com.wxjzc.uuremote";

/// Declared as analyzer ids in plugin.json.
pub const EVIDENCE_ANALYZER = "uuremoteevidence";
pub const FILE_ANALYZER = "uuremotefile";

const DESCRIPTOR_NAME = "UU远程分析";
const DESCRIPTOR_VERSION = "2.0.0";
const DESCRIPTOR_DESCRIPTION = "UU远程分析：网易UU远程的配置、账号凭据、日志与注册表痕迹";
const DESCRIPTOR_PUBLISHER = "WXjzcccc";
const DESCRIPTOR_LICENSE = "MIT";

pub const plugin = lc.Plugin{
    .id = PLUGIN_ID,
    .name = DESCRIPTOR_NAME,
    .version = DESCRIPTOR_VERSION,
    .description = DESCRIPTOR_DESCRIPTION,
    .publisher = DESCRIPTOR_PUBLISHER,
    .license = DESCRIPTOR_LICENSE,
    .icon = @embedFile("icons/network.svg"),
    .records = &records.all,
    .analyzers = &.{ lc.analyzer(EVIDENCE_ANALYZER, analyzers.evidence)
        .withLabel("UU远程分析")
        .withTarget("evidence")
        .withCategory("appinfo")
        .withInputs(&.{ "**/Netease/GameViewer/**/*", "**/AppData/Local/GameViewer/**/*", "**/GameViewer/log/**/*", "**/GameViewer/config/**/*", "**/NTUSER.DAT" }), lc.analyzer(FILE_ANALYZER, analyzers.files)
        .withLabel("UU远程分析")
        .withTarget("file")
        .withCategory("baseinfo")
        .withExtensions(&.{ "ini", "json", "slog", "conf", "dat" }) },
};

comptime {
    lc.exportPlugin(@This());
}

test {
    _ = @import("core/slogname.zig");
    _ = @import("core/jwt.zig");
    _ = @import("core/uuremote.zig");
    _ = @import("core/registry.zig");
    _ = @import("plugin/analyze.zig");
    _ = @import("plugin/run.zig");
    _ = @import("plugin/records.zig");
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

// An end-to-end run over the real sample files of `testfiles/`: the stub
// host serves the files from memory, the analyzer runs unchanged, and the
// emitted records are checked against the live installation they came from.
test "an evidence run emits every record family from the sample files" {
    const e2e = @import("plugin/e2e.zig");
    try e2e.runEvidenceTest();
}

fn missing(
    _: ?*anyopaque,
    _: std.mem.Allocator,
    method: []const u8,
    _: lc.wire.Value,
) lc.testing.Reply {
    return .{ .fault = .{ .code = "METHOD_NOT_FOUND", .message = method } };
}
