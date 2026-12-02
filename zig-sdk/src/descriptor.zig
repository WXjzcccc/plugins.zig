//! Descriptor format 3 (`plugin.json`) and the `plugin.hello` payload.
//!
//! The JSON file is generated from the library: the plugin declares its
//! identity and capabilities in code, the build writes the descriptor, and
//! both sides compute the same FNV-1a hash over the MessagePack encoding of
//! the descriptor without `library` and `hash`.

const std = @import("std");

const wire = @import("wire.zig");
const json = @import("json.zig");
const sdk = @import("error.zig");
const schema = @import("schema.zig");
const protocol = @import("protocol.zig");

pub const FORMAT: u16 = 3;
pub const SDK_VERSION = "0.4.0";

pub const PluginRequirement = struct {
    id: []const u8,
    version: []const u8,
};

pub const Requires = struct {
    host: ?[]const u8 = null,
    plugins: []const PluginRequirement = &.{},
    services: []const []const u8 = &.{},

    pub fn empty(self: Requires) bool {
        return self.host == null and self.plugins.len == 0 and self.services.len == 0;
    }
};

pub const OptionKind = enum {
    multi,
    choice,
    flag,
    text,

    pub fn as_str(self: OptionKind) []const u8 {
        return switch (self) {
            .multi => "multi",
            .choice => "choice",
            .flag => "flag",
            .text => "text",
        };
    }
};

pub const OptionChoice = struct {
    id: []const u8,
    label: []const u8,
};

pub const AnalyzerOption = struct {
    id: []const u8,
    label: []const u8,
    kind: OptionKind,
    choices: []const OptionChoice = &.{},
    default_value: ?wire.Value = null,
};

pub const Analyzer = struct {
    id: []const u8,
    label: []const u8,
    target: []const u8,
    category: []const u8 = "analysis",
    trigger: []const u8 = "manual",
    emits: []const []const u8 = &.{},
    provides: []const []const u8 = &.{},
    requires: []const []const u8 = &.{},
    inputs: []const []const u8 = &.{},
    extensions: []const []const u8 = &.{},
    mime_types: []const []const u8 = &.{},
    internal: bool = false,
    single_instance: bool = true,
    options: []const AnalyzerOption = &.{},
};

pub const Detector = struct {
    kind: []const u8,
    on: []const u8,
    roots: []const []const u8,
    markers: []const []const u8 = &.{},
    label: []const u8,
};

pub const Descriptor = struct {
    id: []const u8,
    name: []const u8,
    version: []const u8,
    description: ?[]const u8 = null,
    publisher: ?[]const u8 = null,
    license: ?[]const u8 = null,
    requires: Requires = .{},
    memory: []const u8 = "2GiB",
    permissions: []const []const u8 = &.{},
    icon: []const u8,
    analyzers: []const Analyzer,
    detectors: []const Detector = &.{},
    records: []const schema.RecordSchema,
};

/// The descriptor value without `library` and `hash`: this is both the
/// `descriptor` member of `plugin.hello` and the input of the hash.
pub fn toValue(alloc: std.mem.Allocator, descriptor: Descriptor) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    try entries.append(alloc, wire.entry("format", wire.uint(FORMAT)));
    try entries.append(alloc, wire.entry("id", wire.str(descriptor.id)));
    try entries.append(alloc, wire.entry("name", wire.str(descriptor.name)));
    try entries.append(alloc, wire.entry("version", wire.str(descriptor.version)));
    if (descriptor.description) |text| try entries.append(alloc, wire.entry("description", wire.str(text)));
    if (descriptor.publisher) |text| try entries.append(alloc, wire.entry("publisher", wire.str(text)));
    if (descriptor.license) |text| try entries.append(alloc, wire.entry("license", wire.str(text)));
    try entries.append(alloc, wire.entry("sdk", wire.str(SDK_VERSION)));
    if (!descriptor.requires.empty()) try entries.append(alloc, wire.entry("requires", try requiresValue(alloc, descriptor.requires)));
    try entries.append(alloc, wire.entry("memory", wire.str(descriptor.memory)));
    if (descriptor.permissions.len != 0) {
        const permissions = try alloc.alloc(wire.Value, descriptor.permissions.len);
        for (descriptor.permissions, permissions) |permission, *slot| slot.* = wire.str(permission);
        try entries.append(alloc, wire.entry("permissions", try arrayOf(alloc, permissions)));
    }
    try entries.append(alloc, wire.entry("icon", wire.str(descriptor.icon)));

    const analyzers = try alloc.alloc(wire.Value, descriptor.analyzers.len);
    for (descriptor.analyzers, analyzers) |analyzer, *slot| slot.* = try analyzerValue(alloc, analyzer);
    try entries.append(alloc, wire.entry("analyzers", try arrayOf(alloc, analyzers)));

    if (descriptor.detectors.len != 0) {
        const detectors = try alloc.alloc(wire.Value, descriptor.detectors.len);
        for (descriptor.detectors, detectors) |detector, *slot| slot.* = try detectorValue(alloc, detector);
        try entries.append(alloc, wire.entry("detectors", try arrayOf(alloc, detectors)));
    }

    const records = try alloc.alloc(wire.Value, descriptor.records.len);
    for (descriptor.records, records) |entry, *slot| slot.* = try entry.toValue(alloc);
    try entries.append(alloc, wire.entry("records", try arrayOf(alloc, records)));

    return mapOf(alloc, entries.items);
}

/// `{protocol: 3, descriptor: …}` — the reply of `describe` / first loader
/// request. The descriptor carries no `library` and no `hash`.
pub fn helloValue(alloc: std.mem.Allocator, descriptor: Descriptor) sdk.Error!wire.Value {
    return mapOf(alloc, &.{
        wire.entry("protocol", wire.uint(protocol.VERSION)),
        wire.entry("descriptor", try toValue(alloc, descriptor)),
    });
}

/// FNV-1a 64 over the MessagePack encoding of the descriptor, as
/// `fnv1a64:<16 hex digits>`.
pub fn hash(alloc: std.mem.Allocator, descriptor: Descriptor) sdk.Error![]const u8 {
    const encoded = wire.encode(alloc, try toValue(alloc, descriptor)) catch |err| return codecFault(err);
    var value: u64 = 0xcbf2_9ce4_8422_2325;
    for (encoded) |byte| {
        value ^= @as(u64, byte);
        value = hash_prime *% value;
    }
    return std.fmt.allocPrint(alloc, "fnv1a64:{x:0>16}", .{value}) catch error.OutOfMemory;
}

const hash_prime: u64 = 0x0000_0100_0000_01b3;

/// The complete `plugin.json` the build writes next to the library.
pub fn pluginJson(
    alloc: std.mem.Allocator,
    descriptor: Descriptor,
    library: []const u8,
) sdk.Error![]const u8 {
    const base = try toValue(alloc, descriptor);
    const entries = switch (base) {
        .map => |items| items,
        else => return sdk.fail("PROTOCOL_ERROR", "a descriptor must be a map"),
    };
    var with_library: std.ArrayList(wire.Entry) = .empty;
    // `library` sits after `requires`, before `memory`, in format 3.
    for (entries, 0..) |item, index| {
        if (index == indexOf(entries, "memory")) {
            try with_library.append(alloc, wire.entry("library", wire.str(library)));
        }
        try with_library.append(alloc, item);
    }
    if (indexOf(entries, "memory") >= entries.len) {
        try with_library.append(alloc, wire.entry("library", wire.str(library)));
    }
    try with_library.append(alloc, wire.entry("hash", wire.str(try hash(alloc, descriptor))));
    const document = try mapOf(alloc, with_library.items);
    return json.writePretty(alloc, document) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => sdk.fail("PROTOCOL_ERROR", "could not encode plugin.json"),
    };
}

fn indexOf(entries: []const wire.Entry, key: []const u8) usize {
    for (entries, 0..) |item, index| {
        if (std.mem.eql(u8, item.key, key)) return index;
    }
    return entries.len;
}

fn requiresValue(alloc: std.mem.Allocator, requires: Requires) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    if (requires.host) |host| try entries.append(alloc, wire.entry("host", wire.str(host)));
    if (requires.plugins.len != 0) {
        const values = try alloc.alloc(wire.Value, requires.plugins.len);
        for (requires.plugins, values) |entry, *slot| slot.* = try mapOf(alloc, &.{
            wire.entry("id", wire.str(entry.id)),
            wire.entry("version", wire.str(entry.version)),
        });
        try entries.append(alloc, wire.entry("plugins", try arrayOf(alloc, values)));
    }
    if (requires.services.len != 0) {
        const values = try alloc.alloc(wire.Value, requires.services.len);
        for (requires.services, values) |service, *slot| slot.* = wire.str(service);
        try entries.append(alloc, wire.entry("services", try arrayOf(alloc, values)));
    }
    return mapOf(alloc, entries.items);
}

fn analyzerValue(alloc: std.mem.Allocator, analyzer: Analyzer) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    try entries.append(alloc, wire.entry("id", wire.str(analyzer.id)));
    try entries.append(alloc, wire.entry("label", wire.str(analyzer.label)));
    try entries.append(alloc, wire.entry("target", wire.str(analyzer.target)));
    if (!std.mem.eql(u8, analyzer.category, "analysis")) {
        try entries.append(alloc, wire.entry("category", wire.str(analyzer.category)));
    }
    if (!std.mem.eql(u8, analyzer.trigger, "manual")) {
        try entries.append(alloc, wire.entry("trigger", wire.str(analyzer.trigger)));
    }
    try entries.append(alloc, wire.entry("emits", try strings(alloc, analyzer.emits)));
    if (analyzer.provides.len != 0) try entries.append(alloc, wire.entry("provides", try strings(alloc, analyzer.provides)));
    if (analyzer.requires.len != 0) try entries.append(alloc, wire.entry("requires", try strings(alloc, analyzer.requires)));
    if (analyzer.inputs.len != 0) try entries.append(alloc, wire.entry("inputs", try strings(alloc, analyzer.inputs)));
    if (analyzer.extensions.len != 0) try entries.append(alloc, wire.entry("extensions", try strings(alloc, analyzer.extensions)));
    if (analyzer.mime_types.len != 0) try entries.append(alloc, wire.entry("mime_types", try strings(alloc, analyzer.mime_types)));
    if (analyzer.internal) try entries.append(alloc, wire.entry("internal", .{ .boolean = true }));
    if (!analyzer.single_instance) try entries.append(alloc, wire.entry("single_instance", .{ .boolean = false }));
    if (analyzer.options.len != 0) {
        const values = try alloc.alloc(wire.Value, analyzer.options.len);
        for (analyzer.options, values) |option, *slot| slot.* = try optionValue(alloc, option);
        try entries.append(alloc, wire.entry("options", try arrayOf(alloc, values)));
    }
    return mapOf(alloc, entries.items);
}

fn optionValue(alloc: std.mem.Allocator, option: AnalyzerOption) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    try entries.append(alloc, wire.entry("id", wire.str(option.id)));
    try entries.append(alloc, wire.entry("type", wire.str(option.kind.as_str())));
    try entries.append(alloc, wire.entry("label", wire.str(option.label)));
    if (option.choices.len != 0) {
        const values = try alloc.alloc(wire.Value, option.choices.len);
        for (option.choices, values) |choice, *slot| slot.* = try mapOf(alloc, &.{
            wire.entry("id", wire.str(choice.id)),
            wire.entry("label", wire.str(choice.label)),
        });
        try entries.append(alloc, wire.entry("choices", try arrayOf(alloc, values)));
    }
    if (option.default_value) |default| try entries.append(alloc, wire.entry("default", default));
    return mapOf(alloc, entries.items);
}

fn detectorValue(alloc: std.mem.Allocator, detector: Detector) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    try entries.append(alloc, wire.entry("kind", wire.str(detector.kind)));
    try entries.append(alloc, wire.entry("on", wire.str(detector.on)));
    try entries.append(alloc, wire.entry("roots", try strings(alloc, detector.roots)));
    if (detector.markers.len != 0) try entries.append(alloc, wire.entry("markers", try strings(alloc, detector.markers)));
    try entries.append(alloc, wire.entry("label", wire.str(detector.label)));
    return mapOf(alloc, entries.items);
}

fn strings(alloc: std.mem.Allocator, values: []const []const u8) sdk.Error!wire.Value {
    const encoded = try alloc.alloc(wire.Value, values.len);
    for (values, encoded) |text, *slot| slot.* = wire.str(text);
    return arrayOf(alloc, encoded);
}

fn mapOf(alloc: std.mem.Allocator, entries: []const wire.Entry) sdk.Error!wire.Value {
    return wire.mapOf(alloc, entries) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => sdk.fail("PROTOCOL_ERROR", "descriptor is not encodable as MessagePack"),
    };
}

fn arrayOf(alloc: std.mem.Allocator, values: []const wire.Value) sdk.Error!wire.Value {
    return wire.arrayOf(alloc, values) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => sdk.fail("PROTOCOL_ERROR", "descriptor is not encodable as MessagePack"),
    };
}

fn codecFault(err: wire.Error) sdk.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => sdk.fail("PROTOCOL_ERROR", "descriptor is not encodable as MessagePack"),
    };
}

const testing = std.testing;

test "descriptor hash is stable and excludes library and hash" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const record = schema.RecordSchema.new("demo.user", "用户", &.{
        schema.Field.new("name", "用户", .text).asKey(),
    }).withIcon(@import("icons.zig").user);
    const descriptor = Descriptor{
        .id = "org.example.demo",
        .name = "示例",
        .version = "1.0.0",
        .icon = @import("icons.zig").plugin,
        .analyzers = &.{.{
            .id = "users",
            .label = "用户",
            .target = "os.linux",
            .emits = &.{"demo.user"},
        }},
        .records = &.{record},
    };
    const first = try hash(alloc, descriptor);
    try testing.expectEqualStrings("fnv1a64:", first[0..8]);
    try testing.expectEqual(first.len, 8 + 16);
    try testing.expectEqualStrings(first, try hash(alloc, descriptor));

    const document = try pluginJson(alloc, descriptor, "demo");
    try testing.expect(std.mem.indexOf(u8, document, "\"library\": \"demo\"") != null);
    try testing.expect(std.mem.indexOf(u8, document, first) != null);
}

test "hello carries only the protocol and descriptor" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const descriptor = Descriptor{
        .id = "org.example.demo",
        .name = "示例",
        .version = "1.0.0",
        .icon = @import("icons.zig").plugin,
        .analyzers = &.{},
        .records = &.{},
    };
    const hello = try helloValue(alloc, descriptor);
    try testing.expectEqual(@as(u64, 3), hello.get("protocol").?.uint);
    try testing.expect(hello.get("descriptor").? == .map);
    try testing.expect(hello.get("library") == null);
}
