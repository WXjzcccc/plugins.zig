//! What a plugin declares about itself: its identity, record types,
//! analyzers, detectors and the descriptor the host validates at the
//! handshake.

const std = @import("std");

const wire = @import("wire.zig");
const value = @import("value.zig");
const json = @import("json.zig");
const icon = @import("icon.zig");
const sdk = @import("error.zig");
const schema = @import("schema.zig");
const record = @import("record.zig");
const filesystem = @import("filesystem.zig");
const descriptor_mod = @import("descriptor.zig");
const protocol = @import("protocol.zig");
const run_mod = @import("run.zig");

/// The LPP version this SDK speaks; reported in `plugin.hello`.
pub const PROTOCOL_VERSION: u16 = protocol.VERSION;
/// SDK version reported in the descriptor. Only 0.4 packages are loaded.
pub const SDK_VERSION = descriptor_mod.SDK_VERSION;

pub const Requires = descriptor_mod.Requires;
pub const PluginRequirement = descriptor_mod.PluginRequirement;
pub const AnalyzerOption = descriptor_mod.AnalyzerOption;
pub const OptionChoice = descriptor_mod.OptionChoice;
pub const Detector = descriptor_mod.Detector;

/// One analyzer: the descriptor entry and the function that runs it.
///
/// The function runs on a host worker thread and may block. It emits records
/// through the [`run_mod.Run`] it receives and returns once the analysis is
/// complete; an error discards everything the run emitted.
pub const Analyzer = struct {
    id: []const u8,
    run: *const fn (*const run_mod.Run) sdk.Error!void,
    label: []const u8 = "",
    target: []const u8 = "",
    category: []const u8 = "analysis",
    trigger: []const u8 = "manual",
    emits: []const []const u8 = &.{},
    provides: []const []const u8 = &.{},
    requires: []const []const u8 = &.{},
    reads: []const descriptor_mod.ReadDescriptor = &.{},
    inputs: []const []const u8 = &.{},
    extensions: []const []const u8 = &.{},
    mime_types: []const []const u8 = &.{},
    internal: bool = false,
    single_instance: bool = true,
    options: []const AnalyzerOption = &.{},

    pub fn call(self: Analyzer, run: *const run_mod.Run) sdk.Error!void {
        return self.run(run);
    }

    pub fn withLabel(self: Analyzer, label: []const u8) Analyzer {
        var copy = self;
        copy.label = label;
        return copy;
    }

    pub fn withTarget(self: Analyzer, target: []const u8) Analyzer {
        var copy = self;
        copy.target = target;
        return copy;
    }

    pub fn withCategory(self: Analyzer, category: []const u8) Analyzer {
        var copy = self;
        copy.category = category;
        return copy;
    }

    pub fn withTrigger(self: Analyzer, trigger: []const u8) Analyzer {
        var copy = self;
        copy.trigger = trigger;
        return copy;
    }

    pub fn withEmits(self: Analyzer, types: []const []const u8) Analyzer {
        var copy = self;
        copy.emits = types;
        return copy;
    }

    pub fn withProvides(self: Analyzer, keys: []const []const u8) Analyzer {
        var copy = self;
        copy.provides = keys;
        return copy;
    }

    pub fn withRequires(self: Analyzer, keys: []const []const u8) Analyzer {
        var copy = self;
        copy.requires = keys;
        return copy;
    }

    /// Declares the records of other analyzers this one reads.
    pub fn withReads(self: Analyzer, reads: []const descriptor_mod.ReadDescriptor) Analyzer {
        var copy = self;
        copy.reads = reads;
        return copy;
    }

    pub fn withInputs(self: Analyzer, patterns: []const []const u8) Analyzer {
        var copy = self;
        copy.inputs = patterns;
        return copy;
    }

    pub fn withExtensions(self: Analyzer, extensions: []const []const u8) Analyzer {
        var copy = self;
        copy.extensions = extensions;
        return copy;
    }

    pub fn withMimeTypes(self: Analyzer, types: []const []const u8) Analyzer {
        var copy = self;
        copy.mime_types = types;
        return copy;
    }

    pub fn withOptions(self: Analyzer, options: []const AnalyzerOption) Analyzer {
        var copy = self;
        copy.options = options;
        return copy;
    }

    pub fn asInternal(self: Analyzer) Analyzer {
        var copy = self;
        copy.internal = true;
        return copy;
    }

    pub fn multipleInstances(self: Analyzer) Analyzer {
        var copy = self;
        copy.single_instance = false;
        return copy;
    }

    fn descriptorValue(self: Analyzer) descriptor_mod.Analyzer {
        return .{
            .id = self.id,
            .label = self.label,
            .target = self.target,
            .category = self.category,
            .trigger = self.trigger,
            .emits = self.emits,
            .provides = self.provides,
            .requires = self.requires,
            .reads = self.reads,
            .inputs = self.inputs,
            .extensions = self.extensions,
            .mime_types = self.mime_types,
            .internal = self.internal,
            .single_instance = self.single_instance,
            .options = self.options,
        };
    }
};

/// Builds the analyzer table entry for `id` and the function `analyze`.
pub fn analyzer(id: []const u8, analyze: *const fn (*const run_mod.Run) sdk.Error!void) Analyzer {
    return .{ .id = id, .run = analyze, .label = id };
}

/// One plugin library: an identity plus every record type and capability it
/// registers. A plugin declares exactly one of these as `pub const plugin`,
/// then exports the C ABI with `lc.exportPlugin(@This())`.
pub const Plugin = struct {
    id: []const u8,
    name: []const u8 = "",
    version: []const u8 = "",
    description: ?[]const u8 = null,
    publisher: ?[]const u8 = null,
    license: ?[]const u8 = null,
    requires: Requires = .{},
    memory: []const u8 = "2GiB",
    permissions: []const []const u8 = &.{},
    /// The plugin's own icon, an SVG document embedded in the library. Both
    /// it and every record type's icon are required by the host.
    icon: []const u8 = "",
    /// Record types this plugin emits. `profile.fact` is added automatically.
    records: []const schema.RecordSchema = &.{},
    analyzers: []const Analyzer = &.{},
    detectors: []const Detector = &.{},
    /// Legacy filesystem parsers; no longer part of the descriptor.
    parsers: []const filesystem.FileSystemParser = &.{},

    /// Every record type, `profile.fact` first, in registration order.
    pub fn allRecords(self: *const Plugin, alloc: std.mem.Allocator) sdk.Error![]schema.RecordSchema {
        const records = try alloc.alloc(schema.RecordSchema, self.records.len + 1);
        records[0] = record.profileFactSchema();
        @memcpy(records[1..], self.records);
        return records;
    }

    /// The registered analyzer with this id, if any.
    pub fn findAnalyzer(self: *const Plugin, id: []const u8) ?Analyzer {
        for (self.analyzers) |entry| {
            if (std.mem.eql(u8, entry.id, id)) return entry;
        }
        return null;
    }

    /// Checks ids, metadata and schemas; a plugin that fails is refused at
    /// the handshake and during `--describe`.
    pub fn validate(self: *const Plugin, alloc: std.mem.Allocator) sdk.Error!void {
        if (!validPluginId(self.id)) {
            return sdk.failfmt(
                "PLUGIN_INVALID",
                "plugin id {s} must be 1..=128 ASCII letters, digits, '.', '-' or '_'",
                .{self.id},
            );
        }
        if (!validText(self.name, 256)) return sdk.fail("PLUGIN_INVALID", "plugin name is missing or too long");
        if (!validText(self.version, 128)) return sdk.fail("PLUGIN_INVALID", "plugin version is missing or too long");
        if (self.description) |text| {
            if (!validText(text, 1024)) return sdk.fail("PLUGIN_INVALID", "plugin description is too long");
        }
        if (self.publisher) |text| {
            if (!validText(text, 128)) return sdk.fail("PLUGIN_INVALID", "publisher is too long");
        }
        if (self.license) |text| {
            if (!validText(text, 128)) return sdk.fail("PLUGIN_INVALID", "license is too long");
        }

        const records = try self.allRecords(alloc);
        defer alloc.free(records);
        if (records.len > schema.MAX_RECORD_TYPES) {
            return sdk.fail("PLUGIN_INVALID", "a plugin registers at most 256 record types");
        }
        for (records, 0..) |entry, index| {
            entry.validate() catch return sdk.failfmt(
                "PLUGIN_INVALID",
                "record type {s} is invalid",
                .{entry.record_type},
            );
            for (records[0..index]) |earlier| {
                if (std.mem.eql(u8, earlier.record_type, entry.record_type)) {
                    return sdk.failfmt(
                        "PLUGIN_INVALID",
                        "record type {s} is registered twice",
                        .{entry.record_type},
                    );
                }
            }
        }
        for (self.analyzers, 0..) |entry, index| {
            if (!schema.validIdentifier(entry.id)) {
                return sdk.failfmt(
                    "PLUGIN_INVALID",
                    "analyzer id {s} must be a lowercase identifier",
                    .{entry.id},
                );
            }
            if (!validText(entry.label, 256)) {
                return sdk.failfmt("PLUGIN_INVALID", "analyzer {s} has no label", .{entry.id});
            }
            if (!validTarget(entry.target)) {
                return sdk.failfmt("PLUGIN_INVALID", "analyzer {s} has no valid target", .{entry.id});
            }
            for (entry.emits) |record_type| {
                if (findRecord(records, record_type) == null) {
                    return sdk.failfmt(
                        "PLUGIN_INVALID",
                        "analyzer {s} emits unregistered record type {s}",
                        .{ entry.id, record_type },
                    );
                }
            }
            for (self.analyzers[0..index]) |earlier| {
                if (std.mem.eql(u8, earlier.id, entry.id)) {
                    return sdk.failfmt(
                        "PLUGIN_INVALID",
                        "analyzer {s} is registered twice",
                        .{entry.id},
                    );
                }
            }
        }
        for (self.parsers, 0..) |parser, index| {
            for (self.parsers[0..index]) |earlier| {
                if (std.mem.eql(u8, earlier.filesystem(), parser.filesystem())) {
                    return sdk.failfmt(
                        "PLUGIN_INVALID",
                        "filesystem {s} is registered twice",
                        .{parser.filesystem()},
                    );
                }
            }
        }
        if (std.mem.trim(u8, self.icon, " \t\r\n").len == 0) {
            return sdk.fail("PLUGIN_INVALID", "the plugin declares no icon; give it one with Plugin.icon");
        }
        icon.validate(self.icon) catch return sdk.fail(
            "PLUGIN_INVALID",
            "the plugin icon is not an SVG document the host renders as an image",
        );
        for (self.records) |entry| {
            if (entry.icon == null) {
                return sdk.failfmt(
                    "PLUGIN_INVALID",
                    "record type {s} declares no icon; every record type carries one (RecordSchema.withIcon)",
                    .{entry.record_type},
                );
            }
        }
    }

    /// The `plugin.hello` payload: `{protocol: 3, descriptor: …}`.
    pub fn hello(self: *const Plugin, alloc: std.mem.Allocator) sdk.Error!wire.Value {
        const records = try self.allRecords(alloc);
        defer alloc.free(records);
        return descriptor_mod.helloValue(alloc, try self.descriptorFrom(alloc, records));
    }

    /// `plugin.hello` as a JSON document, for tools that inspect a library.
    pub fn helloJson(self: *const Plugin, alloc: std.mem.Allocator) sdk.Error![]u8 {
        const document = try self.hello(alloc);
        return json.writePretty(alloc, document) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => sdk.fail("PROTOCOL_ERROR", "could not encode the plugin description"),
        };
    }

    /// The complete `plugin.json`, with the library and the descriptor hash.
    pub fn pluginJson(self: *const Plugin, alloc: std.mem.Allocator, library: []const u8) sdk.Error![]const u8 {
        const records = try self.allRecords(alloc);
        defer alloc.free(records);
        return descriptor_mod.pluginJson(alloc, try self.descriptorFrom(alloc, records), library);
    }

    fn descriptorFrom(
        self: *const Plugin,
        alloc: std.mem.Allocator,
        records: []const schema.RecordSchema,
    ) sdk.Error!descriptor_mod.Descriptor {
        const analyzers = try alloc.alloc(descriptor_mod.Analyzer, self.analyzers.len);
        for (self.analyzers, analyzers) |entry, *slot| {
            slot.* = entry.descriptorValue();
            if (entry.emits.len == 0) {
                const emitted = try alloc.alloc([]const u8, self.records.len);
                for (self.records, emitted) |schema_entry, *target| target.* = schema_entry.record_type;
                slot.emits = emitted;
            }
        }
        return .{
            .id = self.id,
            .name = self.name,
            .version = self.version,
            .description = self.description,
            .publisher = self.publisher,
            .license = self.license,
            .requires = try mergedRequires(self, alloc),
            .memory = self.memory,
            .permissions = self.permissions,
            .icon = self.icon,
            .analyzers = analyzers,
            .detectors = self.detectors,
            .records = records,
        };
    }
};

/// The declared requirements plus the packages the analyzers' reads name as
/// providers, each once; requirements of one package from several reads are
/// joined (`>=1.2, <2`).
fn mergedRequires(self: *const Plugin, alloc: std.mem.Allocator) sdk.Error!descriptor_mod.Requires {
    var plugins: std.ArrayList(descriptor_mod.PluginRequirement) = .empty;
    for (self.requires.plugins) |requirement| {
        try plugins.append(alloc, .{ .id = requirement.id, .version = requirement.version });
    }
    for (self.analyzers) |entry| {
        for (entry.reads) |read| {
            const provider = read.provided_by orelse continue;
            if (std.mem.eql(u8, provider.id, self.id)) continue;
            var found = false;
            for (plugins.items) |*known| {
                if (!std.mem.eql(u8, known.id, provider.id)) continue;
                found = true;
                if (!std.mem.eql(u8, known.version, provider.version)) {
                    known.version = std.fmt.allocPrint(alloc, "{s}, {s}", .{
                        known.version,
                        provider.version,
                    }) catch return error.OutOfMemory;
                }
                break;
            }
            if (!found) {
                try plugins.append(alloc, .{ .id = provider.id, .version = provider.version });
            }
        }
    }
    return .{
        .host = self.requires.host,
        .plugins = try plugins.toOwnedSlice(alloc),
        .services = self.requires.services,
    };
}

fn findRecord(records: []const schema.RecordSchema, record_type: []const u8) ?schema.RecordSchema {
    for (records) |entry| {
        if (std.mem.eql(u8, entry.record_type, record_type)) return entry;
    }
    return null;
}

fn validText(text: []const u8, max: usize) bool {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    return trimmed.len != 0 and text.len <= max;
}

fn validTarget(target: []const u8) bool {
    if (std.mem.eql(u8, target, "evidence") or std.mem.eql(u8, target, "file")) return true;
    if (std.mem.indexOfScalar(u8, target, '.') == null) return false;
    const namespace = target[0..std.mem.indexOfScalar(u8, target, '.').?];
    const kind = target[std.mem.indexOfScalar(u8, target, '.').? + 1 ..];
    if (namespace.len == 0 or kind.len == 0) return false;
    for (target) |byte| {
        const ok = (byte >= 'a' and byte <= 'z') or byte == '.' or byte == '-' or byte == '_';
        if (!ok) return false;
    }
    return true;
}

/// The manifest's own rule: 1..=128 ASCII letters, digits, '.', '-' or '_'.
fn validPluginId(id: []const u8) bool {
    if (id.len == 0 or id.len > 128) return false;
    for (id) |byte| {
        const ok = std.ascii.isAlphanumeric(byte) or byte == '.' or byte == '-' or byte == '_';
        if (!ok) return false;
    }
    return true;
}

const testing = std.testing;
const icons = @import("icons.zig");

fn testAnalyzer(_: *const run_mod.Run) sdk.Error!void {}

const USER_SCHEMA = schema.RecordSchema.new("test.user", "用户", &.{
    schema.Field.new("name", "用户名", .text).asKey(),
}).withIcon(icons.user);

const described_plugin = Plugin{
    .id = "com.example.icons",
    .name = "图标测试",
    .version = "1.0.0",
    .icon = icons.plugin,
    .records = &.{USER_SCHEMA},
    .analyzers = &.{analyzer("user", testAnalyzer)
        .withLabel("用户")
        .withTarget("os.linux")
        .withEmits(&.{"test.user"})},
};

test "icons are part of the plugin identity" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const described = described_plugin;
    try described.validate(alloc);

    const no_plugin_icon = Plugin{ .id = described.id, .name = described.name, .version = described.version, .records = described.records, .analyzers = described.analyzers };
    try testing.expectEqual(@as(sdk.Error, error.Fault), no_plugin_icon.validate(alloc));
    try testing.expectEqualStrings("PLUGIN_INVALID", sdk.codeOf(error.Fault));
    try testing.expect(std.mem.indexOf(u8, sdk.messageOf(error.Fault), "no icon") != null);
    sdk.clear();

    const no_record_icon = Plugin{ .id = described.id, .name = described.name, .version = described.version, .icon = icons.plugin, .records = &.{schema.RecordSchema.new("test.user", "用户", &.{
        schema.Field.new("name", "用户名", .text).asKey(),
    })}, .analyzers = described.analyzers };
    try testing.expectEqual(@as(sdk.Error, error.Fault), no_record_icon.validate(alloc));
    try testing.expect(std.mem.indexOf(u8, sdk.messageOf(error.Fault), "test.user") != null);
    sdk.clear();

    const bad_icon = Plugin{ .id = described.id, .name = described.name, .version = described.version, .icon = "<svg/>", .records = described.records, .analyzers = described.analyzers };
    try testing.expectEqual(@as(sdk.Error, error.Fault), bad_icon.validate(alloc));
    try testing.expectEqualStrings("PLUGIN_INVALID", sdk.codeOf(error.Fault));
    sdk.clear();
}

test "hello and plugin.json use descriptor format 3" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const described = described_plugin;
    try described.validate(alloc);
    const hello = try described.hello(alloc);
    try testing.expectEqual(@as(u64, 3), hello.get("protocol").?.uint);
    const descriptor = hello.get("descriptor").?;
    try testing.expectEqual(@as(u64, 3), descriptor.get("format").?.uint);
    try testing.expectEqualStrings("com.example.icons", descriptor.getString("id").?);
    try testing.expect(descriptor.get("library") == null);
    try testing.expect(descriptor.get("hash") == null);

    const document = try described.pluginJson(alloc, "icons");
    try testing.expect(std.mem.indexOf(u8, document, "\"format\": 3") != null);
    try testing.expect(std.mem.indexOf(u8, document, "\"library\": \"icons\"") != null);
    try testing.expect(std.mem.indexOf(u8, document, "\"hash\": \"fnv1a64:") != null);
}
