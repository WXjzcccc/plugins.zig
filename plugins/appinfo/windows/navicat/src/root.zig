//! LovelyCarve Navicat connection analyzer plugin (LPP v3, SDK 0.4.0).
//!
//! Port of the registry part of ForensicsTool's Navicat extraction: the
//! connection profiles (hosts, ports, users and saved passwords) that
//! Navicat keeps under `Software\PremiumSoft` of every user's NTUSER.DAT,
//! with the password decryption for both the Navicat 12+ (hex + AES-128-CBC)
//! and Navicat 11 (hex + Blowfish) schemes. Hive parsing itself
//! is `regf`, the standalone library in this repository.

const std = @import("std");
const lc = @import("lovelycarve");

const analyzers = @import("plugin/run.zig");
const records = @import("plugin/records.zig");

/// Declared as `id` in plugin.json.
pub const PLUGIN_ID = "com.wxjzc.navicat";

/// Declared as analyzer ids in plugin.json.
pub const EVIDENCE_ANALYZER = "navicatevidence";
pub const FILE_ANALYZER = "navicatfile";

const DESCRIPTOR_NAME = "Navicat 连接分析";
const DESCRIPTOR_VERSION = "2.0.0";
const DESCRIPTOR_DESCRIPTION = "Navicat 连接分析：从 NTUSER.DAT 提取已保存的数据库连接与密码";
const DESCRIPTOR_PUBLISHER = "WXjzcccc";
const DESCRIPTOR_LICENSE = "MIT";

pub const plugin = lc.Plugin{
    .id = PLUGIN_ID,
    .name = DESCRIPTOR_NAME,
    .version = DESCRIPTOR_VERSION,
    .description = DESCRIPTOR_DESCRIPTION,
    .publisher = DESCRIPTOR_PUBLISHER,
    .license = DESCRIPTOR_LICENSE,
    .icon = @embedFile("icons/database.svg"),
    .records = &records.all,
    .analyzers = &.{ lc.analyzer(EVIDENCE_ANALYZER, analyzers.evidence)
        .withLabel("Navicat 连接分析")
        .withTarget("evidence")
        .withCategory("appinfo")
        .withInputs(&.{"**/NTUSER.DAT"}), lc.analyzer(FILE_ANALYZER, analyzers.files)
        .withLabel("Navicat 连接分析")
        .withTarget("file")
        .withCategory("baseinfo")
        .withExtensions(&.{"dat"}) },
};

comptime {
    lc.exportPlugin(@This());
}

test {
    _ = @import("core/hive.zig");
    _ = @import("core/navicat.zig");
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

fn missing(
    _: ?*anyopaque,
    _: std.mem.Allocator,
    method: []const u8,
    _: lc.wire.Value,
) lc.testing.Reply {
    return .{ .fault = .{ .code = "METHOD_NOT_FOUND", .message = method } };
}
