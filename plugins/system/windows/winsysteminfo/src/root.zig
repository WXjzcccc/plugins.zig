//! LovelyCarve Windows registry analyzer plugin (LPP v3, SDK 0.4.0).
//!
//! Port of ForensicsTool's registry analysis (`analyzers/winreg`): from the
//! SYSTEM, SOFTWARE, SAM and NTUSER-class hives of an evidence item it
//! collects system information, network adapters, user accounts (with NT
//! hash decryption) and the default browser. Hive parsing itself is `regf`,
//! the standalone library in this repository; the plugin only adds the
//! forensic questions on top of it.

const std = @import("std");
const lc = @import("lovelycarve");

const analyzers = @import("plugin/run.zig");
const records = @import("plugin/records.zig");

/// Declared as `id` in plugin.json.
pub const PLUGIN_ID = "com.wxjzc.winsysteminfo";

/// Declared as an analyzer id in plugin.json.
pub const EVIDENCE_ANALYZER = "winsysteminfoevidence";

const DESCRIPTOR_NAME = "Windows 系统信息";
const DESCRIPTOR_VERSION = "2.0.1";
const DESCRIPTOR_DESCRIPTION = "Windows 系统信息：系统版本、网卡、用户与默认浏览器";
const DESCRIPTOR_PUBLISHER = "WXjzcccc";
const DESCRIPTOR_LICENSE = "MIT";
const OPTIONS_WINSYSTEMINFOEVIDENCE = [_]lc.AnalyzerOption{
    .{ .id = "items", .label = "子项", .kind = .multi, .choices = &.{ .{ .id = "sysinfo", .label = "系统信息" }, .{ .id = "netinfo", .label = "网卡信息" }, .{ .id = "userinfo", .label = "用户信息" }, .{ .id = "browser", .label = "默认浏览器" } } },
};

pub const plugin = lc.Plugin{
    .id = PLUGIN_ID,
    .name = DESCRIPTOR_NAME,
    .version = DESCRIPTOR_VERSION,
    .description = DESCRIPTOR_DESCRIPTION,
    .publisher = DESCRIPTOR_PUBLISHER,
    .license = DESCRIPTOR_LICENSE,
    .icon = @embedFile("icons/system.svg"),
    .records = &records.all,
    .analyzers = &.{lc.analyzer(EVIDENCE_ANALYZER, analyzers.evidence)
        .withLabel("Windows 系统信息")
        .withTarget("evidence")
        .withCategory("baseinfo")
        .withInputs(&.{ "**/Windows/System32/config/SYSTEM", "**/Windows/System32/config/SOFTWARE", "**/Windows/System32/config/SAM", "**/NTUSER.DAT" })
        .withOptions(&OPTIONS_WINSYSTEMINFOEVIDENCE)},
};

comptime {
    lc.exportPlugin(@This());
}

test {
    _ = @import("core/bootkey.zig");
    _ = @import("core/crypto.zig");
    _ = @import("core/hive.zig");
    _ = @import("core/profile.zig");
    _ = @import("core/sam.zig");
    _ = @import("core/security.zig");
    _ = @import("plugin/analyze.zig");
    _ = @import("plugin/run.zig");
    _ = @import("plugin/records.zig");
}

const testing = std.testing;

test "the handshake advertises the analyzer and every record type" {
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
    try testing.expectEqual(@as(usize, 1), advertised.len);
    try testing.expectEqualStrings(EVIDENCE_ANALYZER, advertised[0].getString("id").?);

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
