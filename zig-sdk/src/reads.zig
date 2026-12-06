//! Reading the records of other analyzers.
//!
//! An analyzer declares each record type (or trait) it reads and the fields it
//! uses; the host runs the producers first, checks the fields against their
//! schemas and pins the published runs. [read] then serves their records page
//! by page.
//!
//!     const Key = struct {
//!         wxid: []const u8,
//!         uin: ?u64,
//!     };
//!
//!     const key_read = lc.reads.Reads.of(Key, "chat.key")
//!         .optional()
//!         .providedBy("org.example.keys", ">=1.2");
//!
//!     var records = try lc.reads.read(run, Key, key_read);
//!     while (try records.next()) |record| {
//!         const key = record.value;
//!     }

const std = @import("std");

const descriptor = @import("descriptor.zig");
const protocol = @import("protocol.zig");
const record = @import("record.zig");
const run_mod = @import("run.zig");
const sdk = @import("error.zig");
const value = @import("value.zig");
const wire = @import("wire.zig");

/// How an analyzer reads one record type or trait.
pub const Reads = struct {
    /// The record type (`wechat.key`) or `@` and a trait (`@account`).
    source: []const u8,
    fields: []const descriptor.ReadField,
    is_optional: bool = false,
    scope: descriptor.ReadScope = .target,
    provided_by: ?descriptor.PluginRequirement = null,

    /// A read of `T`'s record type (or trait). Field names of `T` are the
    /// record field ids (for a trait: its role names).
    pub fn of(comptime T: type, source: []const u8) Reads {
        return .{ .source = source, .fields = comptimeFields(T) };
    }

    /// Runs without the records when no producer is installed or one fails.
    pub fn optional(self: Reads) Reads {
        var copy = self;
        copy.is_optional = true;
        return copy;
    }

    /// Reads the records of every target of the evidence.
    pub fn acrossEvidence(self: Reads) Reads {
        var copy = self;
        copy.scope = .evidence;
        return copy;
    }

    /// The package expected to produce the records and the versions that
    /// will do (`>=1.2`).
    pub fn providedBy(self: Reads, plugin: []const u8, version: []const u8) Reads {
        var copy = self;
        copy.provided_by = .{ .id = plugin, .version = version };
        return copy;
    }

    /// The descriptor entry of this read.
    pub fn toDescriptor(self: Reads) descriptor.ReadDescriptor {
        return .{
            .source = self.source,
            .fields = self.fields,
            .optional = self.is_optional,
            .scope = self.scope,
            .provided_by = self.provided_by,
        };
    }
};

/// Metadata of a `blob` field read from an upstream record.
pub const BlobInfo = struct {
    mime: []const u8 = "",
    size: u64 = 0,
    sha256: []const u8 = "",
};

/// A record read from an upstream run.
pub fn Upstream(comptime T: type) type {
    return struct {
        value: T,
        /// The record's id in its run.
        id: []const u8,
        run_id: []const u8,
        /// The record type (one of several for a trait read).
        record_type: []const u8,
        sources: []const record.SourceRef,
    };
}

/// The records of one read, fetched page by page.
pub fn Iter(comptime T: type) type {
    return struct {
        run: *const run_mod.Run,
        source: []const u8,
        filters: []const Filter = &.{},
        cursor: ?[]const u8 = null,
        page: []const wire.Value = &.{},
        index: usize = 0,
        started: bool = false,
        alloc: std.mem.Allocator,

        pub const Filter = struct { field: []const u8, value: wire.Value };

        /// Keeps only the records whose field (role) `field` equals `value`.
        pub fn matching(self: @This(), field: []const u8, item: wire.Value) @This() {
            var copy = self;
            const filters = self.alloc.alloc(Filter, self.filters.len + 1) catch return self;
            @memcpy(filters[0..self.filters.len], self.filters);
            filters[self.filters.len] = .{ .field = field, .value = item };
            copy.filters = filters;
            return copy;
        }

        /// The next upstream record, or null at the end.
        pub fn next(self: *@This()) sdk.Error!?Upstream(T) {
            while (self.index >= self.page.len) {
                if (self.started and self.cursor == null) return null;
                try self.fetch();
                if (self.page.len == 0 and self.cursor == null) return null;
            }
            const item = self.page[self.index];
            self.index += 1;
            const decoded = try self.decode(item);
            return decoded;
        }

        fn fetch(self: *@This()) sdk.Error!void {
            const alloc = self.alloc;
            const filters = try alloc.alloc(wire.Value, self.filters.len);
            for (self.filters, filters) |filter, *slot| {
                slot.* = try value.array(alloc, &.{ value.str(filter.field), filter.value });
            }
            const reply = try self.run.context().callHost(protocol.method.records_read, try value.map(alloc, &.{
                value.entry("run_id", value.str(self.run.id())),
                value.entry("source", value.str(self.source)),
                value.entry("filters", try value.array(alloc, filters)),
                value.entry("cursor", value.optionalString(self.cursor)),
                value.entry("limit", value.uint(protocol.MAX_READ_PAGE)),
            }));
            switch (reply) {
                .nil => {
                    self.started = true;
                    self.cursor = null;
                    self.page = &.{};
                    return;
                },
                else => {},
            }
            const items = switch (reply.get("items") orelse .nil) {
                .array => |items| items,
                else => return sdk.fail("PROTOCOL_ERROR", "records.read items must be an array"),
            };
            self.page = items;
            self.index = 0;
            self.cursor = reply.getString("cursor");
            self.started = true;
        }

        fn decode(self: @This(), item: wire.Value) sdk.Error!Upstream(T) {
            const values = item.get("values") orelse
                return sdk.fail("PROTOCOL_ERROR", "records.read item has no values");
            const record_type = item.getString("type") orelse "";
            const sources = switch (item.get("sources") orelse .nil) {
                .array => |items| items,
                else => &.{},
            };
            const decoded_sources = try self.alloc.alloc(record.SourceRef, sources.len);
            for (sources, decoded_sources) |source, *slot| {
                slot.* = try record.SourceRef.fromValueWith(self.alloc, source);
            }
            return .{
                .value = try fromValues(T, self.alloc, values),
                .id = item.getString("id") orelse "",
                .run_id = item.getString("run_id") orelse "",
                .record_type = record_type,
                .sources = decoded_sources,
            };
        }
    };
}

/// Reads a declared read of `T` ([run_mod.Run.read]).
pub fn read(run: *const run_mod.Run, comptime T: type, reads: Reads) sdk.Error!Iter(T) {
    if (!run.declaresRead(reads.source)) {
        return sdk.failf(
            run.context().arena,
            "UNDECLARED_READ",
            "analyzer {s} does not declare that it reads {s}",
            .{ run.analyzerId(), reads.source },
        );
    }
    return .{
        .run = run,
        .source = reads.source,
        .alloc = run.context().arena,
    };
}

/// The read fields of `T`: its field names are the record field ids (or trait
/// roles), its types the kinds the producers must store.
fn comptimeFields(comptime T: type) []const descriptor.ReadField {
    const info = switch (@typeInfo(T)) {
        .@"struct" => |structure| structure,
        else => @compileError("reads.Reads.of expects a struct"),
    };
    const fields = comptime blk: {
        var list: [info.field_names.len]descriptor.ReadField = undefined;
        for (info.field_names, info.field_types, 0..) |name, FieldType, index| {
            list[index] = .{ .id = name, .kind = kindOf(FieldType) };
        }
        break :blk list;
    };
    return &fields;
}

fn kindOf(comptime T: type) schema_kind {
    if (T == []const u8) return .text;
    if (T == []const []const u8 or T == [][]const u8) return .list;
    if (T == record.Timestamp) return .timestamp;
    if (T == record.FileLocation) return .file;
    if (T == record.RecordRef) return .reference;
    if (T == record.Geo) return .geo;
    if (T == record.Url) return .url;
    if (T == BlobInfo) return .blob;
    if (T == wire.Value) return .json;
    return switch (@typeInfo(T)) {
        .optional => |optional| kindOf(optional.child),
        .int => .int,
        .float => .float,
        .bool => .boolean,
        else => @compileError("unsupported read field type " ++ @typeName(T)),
    };
}

const schema_kind = @import("schema.zig").FieldKind;

fn fromValues(comptime T: type, alloc: std.mem.Allocator, values: wire.Value) sdk.Error!T {
    const info = switch (@typeInfo(T)) {
        .@"struct" => |structure| structure,
        else => @compileError("reads.read expects a struct"),
    };
    var result: T = undefined;
    inline for (info.field_names, info.field_types) |name, FieldType| {
        @field(result, name) = try readField(FieldType, alloc, name, values.get(name));
    }
    return result;
}

fn readField(
    comptime T: type,
    alloc: std.mem.Allocator,
    name: []const u8,
    found: ?wire.Value,
) sdk.Error!T {
    switch (@typeInfo(T)) {
        .optional => |info| {
            const item = found orelse return null;
            switch (item) {
                .nil => return null,
                else => return try readField(info.child, alloc, name, item),
            }
        },
        else => {},
    }
    const item = found orelse return missingField(alloc, name);
    switch (item) {
        .nil => return missingField(alloc, name),
        else => {},
    }
    if (T == []const u8) {
        return switch (item) {
            .string => |text| text,
            else => invalidField(alloc, name, "text"),
        };
    }
    if (T == []const []const u8 or T == [][]const u8) {
        const items = switch (item) {
            .array => |items| items,
            else => return invalidField(alloc, name, "a list"),
        };
        const out = try alloc.alloc([]const u8, items.len);
        for (items, out) |entry, *slot| {
            slot.* = switch (entry) {
                .string => |text| text,
                else => return invalidField(alloc, name, "a list of text"),
            };
        }
        return out;
    }
    if (T == record.Timestamp) {
        const text = switch (item) {
            .string => |text| text,
            else => return invalidField(alloc, name, "a timestamp"),
        };
        return record.Timestamp.parse(text) orelse invalidField(alloc, name, "a timestamp");
    }
    if (T == record.FileLocation) return record.FileLocation.fromValueWith(alloc, item);
    if (T == record.RecordRef) return record.RecordRef.fromValueWith(alloc, item);
    if (T == record.Geo) return record.Geo.fromValueWith(item);
    if (T == record.Url) return record.Url.fromValueWith(item);
    if (T == BlobInfo) return blobInfo(item);
    if (T == wire.Value) return item;
    return switch (@typeInfo(T)) {
        .int => |info| blk: {
            const number = if (info.signedness == .signed)
                try readSigned(alloc, name, item)
            else
                try readUnsigned(alloc, name, item);
            break :blk std.math.cast(T, number) orelse
                return invalidField(alloc, name, "an integer in range");
        },
        .float => switch (item) {
            .float => |number| number,
            .int => |number| @floatFromInt(number),
            .uint => |number| @floatFromInt(number),
            else => invalidField(alloc, name, "a number"),
        },
        .bool => switch (item) {
            .boolean => |flag| flag,
            else => invalidField(alloc, name, "a boolean"),
        },
        else => @compileError("unsupported read field type " ++ @typeName(T)),
    };
}

fn readSigned(alloc: std.mem.Allocator, name: []const u8, item: wire.Value) sdk.Error!i64 {
    return switch (item) {
        .int => |number| number,
        .uint => |number| std.math.cast(i64, number) orelse
            return invalidField(alloc, name, "an integer in range"),
        else => invalidField(alloc, name, "an integer"),
    };
}

fn readUnsigned(alloc: std.mem.Allocator, name: []const u8, item: wire.Value) sdk.Error!u64 {
    return switch (item) {
        .uint => |number| number,
        .int => |number| if (number >= 0) @intCast(number) else invalidField(alloc, name, "a non-negative integer"),
        else => invalidField(alloc, name, "a non-negative integer"),
    };
}

fn blobInfo(item: wire.Value) sdk.Error!BlobInfo {
    return .{
        .mime = item.getString("mime") orelse "",
        .size = item.getUint("size") orelse 0,
        .sha256 = item.getString("sha256") orelse "",
    };
}

fn missingField(alloc: std.mem.Allocator, name: []const u8) sdk.Error {
    return sdk.failf(alloc, "INVALID_RECORD", "field {s} is empty; read it as an optional", .{name});
}

fn invalidField(alloc: std.mem.Allocator, name: []const u8, expected: []const u8) sdk.Error {
    return sdk.failf(alloc, "INVALID_RECORD", "field {s} must be {s}", .{ name, expected });
}

const testing = std.testing;

test "read fields follow the struct's types" {
    const Key = struct {
        wxid: []const u8,
        uin: ?u64,
        seen: record.Timestamp,
        where: ?record.Geo,
        tags: []const []const u8,
    };
    const fields = comptimeFields(Key);
    try testing.expectEqual(@as(usize, 5), fields.len);
    try testing.expectEqualStrings("wxid", fields[0].id);
    try testing.expectEqual(schema_kind.text, fields[0].kind);
    try testing.expectEqual(schema_kind.int, fields[1].kind);
    try testing.expectEqual(schema_kind.timestamp, fields[2].kind);
    try testing.expectEqual(schema_kind.geo, fields[3].kind);
    try testing.expectEqual(schema_kind.list, fields[4].kind);

    const reads = Reads.of(Key, "chat.key").optional().providedBy("org.example.keys", ">=1.2");
    const described = reads.toDescriptor();
    try testing.expectEqualStrings("chat.key", described.source);
    try testing.expect(described.optional);
    try testing.expectEqualStrings("org.example.keys", described.provided_by.?.id);
}

test "read values convert and report empty fields" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const Key = struct {
        wxid: []const u8,
        uin: ?u64,
    };
    const values = try value.map(alloc, &.{
        value.entry("wxid", value.str("wxid_a")),
        value.entry("uin", .nil),
    });
    const key = try fromValues(Key, alloc, values);
    try testing.expectEqualStrings("wxid_a", key.wxid);
    try testing.expectEqual(@as(?u64, null), key.uin);

    try testing.expectError(error.Fault, fromValues(Key, alloc, try value.map(alloc, &.{
        value.entry("uin", value.uint(1)),
    })));
    _ = sdk.take();
}
