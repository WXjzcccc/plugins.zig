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
const icon = @import("icon.zig");
const time_mod = @import("time.zig");

pub const FORMAT: u16 = 3;
pub const SDK_VERSION = "0.4.0";
pub const TimeConversion = time_mod.TimeConversion;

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

/// A field a read uses: its id (or trait role) and the kind the producer
/// must store.
pub const ReadField = struct {
    id: []const u8,
    kind: schema.FieldKind,
};

/// Where a read looks: the run's target and the targets it was found on, or
/// every target of the evidence.
pub const ReadScope = enum {
    target,
    evidence,
};

/// One record type (or trait) an analyzer reads.
pub const ReadDescriptor = struct {
    /// The record type (`wechat.key`) or `@` and a trait (`@account`).
    source: []const u8,
    fields: []const ReadField = &.{},
    optional: bool = false,
    scope: ReadScope = .target,
    provided_by: ?PluginRequirement = null,
};

/// How one field of a declarative engine takes its value.
pub const FieldRule = struct {
    /// The query column, the group or the key; the field's id when empty.
    from: []const u8 = "",
    /// Reads a number as a time (timestamp fields only).
    convert: ?time_mod.TimeConversion = null,
    /// Collapses runs of whitespace into one space and trims the ends.
    collapse: bool = false,
    /// Keeps at most this many characters, the last one an ellipsis.
    max: ?u32 = null,
    /// The text that stands for a missing or blank value.
    default: ?[]const u8 = null,
};

/// One field id and the rule that fills it.
pub const Rule = struct { id: []const u8, rule: FieldRule };

/// `sqlite`: one query per input database.
pub const SqliteRule = struct {
    query: []const u8,
    fields: []const Rule = &.{},
};

/// Where a `lines` record says it was read.
pub const LineSource = enum {
    line,
    file,
};

/// `lines`: one record per matching line.
pub const LinesRule = struct {
    pattern: []const u8,
    skip: ?[]const u8 = null,
    encoding: ?[]const u8 = null,
    source: LineSource = .line,
    fields: []const Rule = &.{},
};

/// The layout a `keyvalue` rule reads.
pub const KeyValueFormat = enum {
    keyvalue,
    ini,
};

/// `keyvalue`: keys of `key=value` or ini text.
pub const KeyValueRule = struct {
    format: KeyValueFormat = .keyvalue,
    separator: ?[]const u8 = null,
    encoding: ?[]const u8 = null,
    fields: []const Rule = &.{},
};

/// An analyzer's declarative engine.
pub const Engine = union(enum) {
    sqlite: *const SqliteRule,
    lines: *const LinesRule,
    keyvalue: *const KeyValueRule,

    pub fn name(self: Engine) []const u8 {
        return switch (self) {
            .sqlite => "sqlite",
            .lines => "lines",
            .keyvalue => "keyvalue",
        };
    }

    pub fn service(self: Engine) []const u8 {
        return switch (self) {
            .sqlite => "sqlite@1",
            .lines, .keyvalue => "text@1",
        };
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
    reads: []const ReadDescriptor = &.{},
    inputs: []const []const u8 = &.{},
    extensions: []const []const u8 = &.{},
    mime_types: []const []const u8 = &.{},
    internal: bool = false,
    single_instance: bool = true,
    options: []const AnalyzerOption = &.{},
    /// Declarative packages: the engine rule the shared executor applies to
    /// the inputs; at most one of the three.
    sqlite: ?SqliteRule = null,
    lines: ?LinesRule = null,
    keyvalue: ?KeyValueRule = null,

    /// The analyzer's engine; null for an analyzer of a library.
    pub fn engine(self: *const Analyzer) ?Engine {
        if (self.sqlite) |*rule| return .{ .sqlite = rule };
        if (self.lines) |*rule| return .{ .lines = rule };
        if (self.keyvalue) |*rule| return .{ .keyvalue = rule };
        return null;
    }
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
    try entries.append(alloc, wire.entry("icon", wire.str(try icon.canonical(alloc, descriptor.icon))));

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
    // `category` is always serialized, even for the default "analysis".
    try entries.append(alloc, wire.entry("category", wire.str(analyzer.category)));
    if (!std.mem.eql(u8, analyzer.trigger, "manual")) {
        try entries.append(alloc, wire.entry("trigger", wire.str(analyzer.trigger)));
    }
    if (analyzer.emits.len != 0) {
        try entries.append(alloc, wire.entry("emits", try strings(alloc, analyzer.emits)));
    }
    if (analyzer.provides.len != 0) try entries.append(alloc, wire.entry("provides", try strings(alloc, analyzer.provides)));
    if (analyzer.requires.len != 0) try entries.append(alloc, wire.entry("requires", try strings(alloc, analyzer.requires)));
    if (analyzer.reads.len != 0) {
        const values = try alloc.alloc(wire.Value, analyzer.reads.len);
        for (analyzer.reads, values) |read, *slot| slot.* = try readValue(alloc, read);
        try entries.append(alloc, wire.entry("reads", try arrayOf(alloc, values)));
    }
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
    if (analyzer.sqlite) |rule| {
        try entries.append(alloc, wire.entry("sqlite", try sqliteRuleValue(alloc, rule)));
    }
    if (analyzer.lines) |rule| {
        try entries.append(alloc, wire.entry("lines", try linesRuleValue(alloc, rule)));
    }
    if (analyzer.keyvalue) |rule| {
        try entries.append(alloc, wire.entry("keyvalue", try keyValueRuleValue(alloc, rule)));
    }
    return mapOf(alloc, entries.items);
}

fn sqliteRuleValue(alloc: std.mem.Allocator, rule: SqliteRule) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    try entries.append(alloc, wire.entry("query", wire.str(rule.query)));
    if (rule.fields.len != 0) try entries.append(alloc, wire.entry("fields", try fieldRulesValue(alloc, rule.fields)));
    return mapOf(alloc, entries.items);
}

fn fieldRulesValue(alloc: std.mem.Allocator, rules: []const Rule) sdk.Error!wire.Value {
    // The Rust descriptor stores fields in a BTreeMap: sort by id.
    const sorted = try alloc.dupe(Rule, rules);
    std.mem.sort(Rule, sorted, {}, struct {
        fn lessThan(_: void, left: Rule, right: Rule) bool {
            return std.mem.order(u8, left.id, right.id) == .lt;
        }
    }.lessThan);
    var entries: std.ArrayList(wire.Entry) = .empty;
    for (sorted) |rule| {
        try entries.append(alloc, wire.entry(rule.id, try fieldRuleValue(alloc, rule.rule)));
    }
    return mapOf(alloc, entries.items);
}

fn fieldRuleValue(alloc: std.mem.Allocator, rule: FieldRule) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    if (rule.from.len != 0) try entries.append(alloc, wire.entry("from", wire.str(rule.from)));
    if (rule.convert) |conversion| {
        try entries.append(alloc, wire.entry("convert", wire.str(@tagName(conversion))));
    }
    if (rule.collapse) try entries.append(alloc, wire.entry("collapse", .{ .boolean = true }));
    if (rule.max) |max| try entries.append(alloc, wire.entry("max", wire.uint(max)));
    if (rule.default) |default| try entries.append(alloc, wire.entry("default", wire.str(default)));
    return mapOf(alloc, entries.items);
}

fn linesRuleValue(alloc: std.mem.Allocator, rule: LinesRule) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    try entries.append(alloc, wire.entry("pattern", wire.str(rule.pattern)));
    if (rule.skip) |skip| try entries.append(alloc, wire.entry("skip", wire.str(skip)));
    if (rule.encoding) |encoding| try entries.append(alloc, wire.entry("encoding", wire.str(encoding)));
    if (rule.source == .file) try entries.append(alloc, wire.entry("source", wire.str("file")));
    if (rule.fields.len != 0) try entries.append(alloc, wire.entry("fields", try fieldRulesValue(alloc, rule.fields)));
    return mapOf(alloc, entries.items);
}

fn keyValueRuleValue(alloc: std.mem.Allocator, rule: KeyValueRule) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    if (rule.format == .ini) try entries.append(alloc, wire.entry("format", wire.str("ini")));
    if (rule.separator) |separator| try entries.append(alloc, wire.entry("separator", wire.str(separator)));
    if (rule.encoding) |encoding| try entries.append(alloc, wire.entry("encoding", wire.str(encoding)));
    if (rule.fields.len != 0) try entries.append(alloc, wire.entry("fields", try fieldRulesValue(alloc, rule.fields)));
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

fn readValue(alloc: std.mem.Allocator, read: ReadDescriptor) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    try entries.append(alloc, wire.entry("type", wire.str(read.source)));
    const fields = try alloc.alloc(wire.Value, read.fields.len);
    for (read.fields, fields) |field, *slot| {
        slot.* = try mapOf(alloc, &.{
            wire.entry("id", wire.str(field.id)),
            wire.entry("kind", wire.str(field.kind.as_str())),
        });
    }
    try entries.append(alloc, wire.entry("fields", try arrayOf(alloc, fields)));
    if (read.optional) try entries.append(alloc, wire.entry("optional", .{ .boolean = true }));
    if (read.scope == .evidence) try entries.append(alloc, wire.entry("scope", wire.str("evidence")));
    if (read.provided_by) |provider| {
        try entries.append(alloc, wire.entry("provided_by", try mapOf(alloc, &.{
            wire.entry("id", wire.str(provider.id)),
            wire.entry("version", wire.str(provider.version)),
        })));
    }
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

test "descriptor hash matches the Rust SDK with reads" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const fields = [_]schema.Field{
        schema.Field.new("wxid", "账号", .text).asKey(),
        schema.Field.new("nickname", "昵称", .text),
        schema.Field.new("site", "网址", .url),
        schema.Field.new("where", "位置", .geo),
        schema.Field.new("target", "关联", .reference).withReferences("chat.account"),
        schema.Field.new("seen", "时间", .timestamp),
        schema.Field.new("photo", "照片", .file),
        schema.Field.new("raw", "原始", .json).asHidden(),
    };
    const record = schema.RecordSchema.new("chat.account", "账号", &fields)
        .withTitle("{wxid}")
        .withMedia(schema.MediaLayout.new("photo"))
        .withTraits(&.{.{ .name = "account", .roles = &.{
        .{ .role = "id", .field = "wxid" },
        .{ .role = "name", .field = "nickname" },
    } }});
    const descriptor = Descriptor{
        .id = "org.example.demo",
        .name = "演示",
        .version = "1.0.0",
        .icon = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\"><rect width=\"24\" height=\"24\"/></svg>",
        .analyzers = &.{.{
            .id = "read",
            .label = "读取",
            .target = "app.chat",
            .emits = &.{"chat.account"},
            .reads = &.{.{
                .source = "chat.key",
                .fields = &.{
                    .{ .id = "wxid", .kind = .text },
                    .{ .id = "uin", .kind = .int },
                },
                .optional = true,
                .scope = .evidence,
                .provided_by = .{ .id = "org.example.keys", .version = ">=1.2" },
            }},
        }},
        .records = &.{record},
    };
    // Descriptor::compute_hash for the same descriptor at 819bb4b, memory
    // Some("2GiB").
    try testing.expectEqualStrings("fnv1a64:452bf5e6a8541292", try hash(alloc, descriptor));
}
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
