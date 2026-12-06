//! Host services: `sqlite@1`, `text@1`, `plist@1` and `registry@1`.
//!
//! A service opens a file of the run, by a view path or a file handle; what it
//! opens joins the run's inputs. Handles belong to the run and end with it;
//! [Sqlite.deinit], [TextReader.deinit] and [Registry.deinit] close early.
//!
//!     const db = (try view.sqlite("data/contacts.db")) orelse return;
//!     defer db.deinit();
//!     var rows = try db.query("SELECT name FROM people", &.{});
//!     while (try rows.next()) |row| {
//!         const name = row.read([]const u8, "name") orelse continue;
//!     }

const std = @import("std");

const abi = @import("abi.zig");
const host = @import("host.zig");
const plist_mod = @import("plist.zig");
const protocol = @import("protocol.zig");
const record = @import("record.zig");
const sdk = @import("error.zig");
const text_mod = @import("text.zig");
const time_mod = @import("time.zig");
const value = @import("value.zig");
const wire = @import("wire.zig");

/// Statement parameters, in order.
pub const Params = []const wire.Value;
/// A statement without parameters.
pub const no_params: Params = &.{};

/// Rows one `sqlite.query` page returns at most.
pub const MAX_QUERY_ROWS: u64 = 1000;
/// Lines one `text.lines` page returns at most.
pub const MAX_TEXT_LINES: u64 = 1000;

/// The file a service opens: `path` in view `view_id`, or `file_id`.
pub const ServiceFile = struct {
    view_id: ?[]const u8 = null,
    path: ?[]const u8 = null,
    file_id: ?[]const u8 = null,

    pub fn inView(view_id: []const u8, path: []const u8) ServiceFile {
        return .{ .view_id = view_id, .path = path };
    }

    pub fn ofFile(file_id: []const u8) ServiceFile {
        return .{ .file_id = file_id };
    }

    fn toValue(self: ServiceFile, alloc: std.mem.Allocator) sdk.Error!wire.Value {
        return value.map(alloc, &.{
            value.entry("view_id", value.optionalString(self.view_id)),
            value.entry("path", value.optionalString(self.path)),
            value.entry("file_id", value.optionalString(self.file_id)),
        });
    }
};

/// SQLCipher key material for `sqlite.open` (a key an upstream analyzer
/// recovered, passed on as a record).
pub const SqliteKey = struct {
    passphrase: ?[]const u8 = null,
    /// A raw key (and salt) in hex.
    raw_key: ?[]const u8 = null,
    /// SQLCipher major version (1-4) whose defaults apply.
    compatibility: ?u8 = null,
    page_size: ?u32 = null,
    kdf_iter: ?u32 = null,

    fn toValue(self: SqliteKey, alloc: std.mem.Allocator) sdk.Error!wire.Value {
        var entries: std.ArrayList(wire.Entry) = .empty;
        if (self.passphrase) |passphrase| try entries.append(alloc, value.entry("passphrase", value.str(passphrase)));
        if (self.raw_key) |raw_key| try entries.append(alloc, value.entry("raw_key", value.str(raw_key)));
        if (self.compatibility) |compatibility| try entries.append(alloc, value.entry("compatibility", value.uint(compatibility)));
        if (self.page_size) |page_size| try entries.append(alloc, value.entry("page_size", value.uint(page_size)));
        if (self.kdf_iter) |kdf_iter| try entries.append(alloc, value.entry("kdf_iter", value.uint(kdf_iter)));
        return value.map(alloc, entries.items);
    }
};

// ------------------------------------------------------------------ sqlite

/// A database the host opened read-only.
pub const Sqlite = struct {
    ctx: host.Context,
    handle: []const u8,
    encrypted: bool,
    wal: bool,
    size: u64,
    source: record.SourceRef,
    closed: bool = false,

    pub fn deinit(self: *Sqlite) void {
        if (self.closed) return;
        self.closed = true;
        close(self.ctx, protocol.method.sqlite_close, self.handle);
    }

    pub fn query(self: *const Sqlite, sql: []const u8, params: Params) Sqlite.RowIter {
        return .{
            .ctx = self.ctx,
            .handle = self.handle,
            .sql = sql,
            .params = params,
            .alloc = self.ctx.arena,
        };
    }

    /// The columns of table or view `table`; none when there is no such
    /// table.
    pub fn columns(self: *const Sqlite, table: []const u8) sdk.Error![][]const u8 {
        var rows = self.query("SELECT name FROM pragma_table_info(?)", &.{value.str(table)});
        var names: std.ArrayList([]const u8) = .empty;
        while (try rows.next()) |row| {
            const name = try row.get([]const u8, 0);
            try names.append(self.ctx.arena, name);
        }
        return names.toOwnedSlice(self.ctx.arena);
    }

    /// Rows recovered from free space, the WAL or the rollback journal;
    /// only those tied to `table` when given.
    pub fn deleted(self: *const Sqlite, table: ?[]const u8) sdk.Error![]DeletedRow {
        const alloc = self.ctx.arena;
        const reply = try self.ctx.callHost(protocol.method.sqlite_deleted, try value.map(alloc, &.{
            value.entry("handle", value.str(self.handle)),
            value.entry("table", value.optionalString(table)),
        }));
        switch (reply) {
            .nil => return &.{},
            else => {},
        }
        const rows = reply.get("rows") orelse return &.{};
        const items = switch (rows) {
            .array => |items| items,
            else => return sdk.fail("PROTOCOL_ERROR", "sqlite.deleted rows must be an array"),
        };
        const decoded = try alloc.alloc(DeletedRow, items.len);
        for (items, decoded) |item, *slot| slot.* = try DeletedRow.fromValueWith(alloc, item);
        return decoded;
    }

    pub const RowIter = struct {
        ctx: host.Context,
        handle: []const u8,
        sql: []const u8,
        params: Params,
        alloc: std.mem.Allocator,
        offset: u64 = 0,
        columns: []const []const u8 = &.{},
        rows: []const wire.Value = &.{},
        index: usize = 0,
        more: bool = true,
        started: bool = false,

        /// The next row, or null at the end.
        pub fn next(self: *RowIter) sdk.Error!?SqliteRow {
            while (self.index >= self.rows.len) {
                if (self.started and !self.more) return null;
                try self.fetch();
                if (self.rows.len == 0) {
                    self.more = false;
                    if (self.started) return null;
                }
            }
            const item = self.rows[self.index];
            self.index += 1;
            const values = switch (item) {
                .array => |items| items,
                else => return sdk.fail("PROTOCOL_ERROR", "a sqlite row must be an array"),
            };
            return .{ .alloc = self.alloc, .column_names = self.columns, .row_values = values };
        }

        fn fetch(self: *RowIter) sdk.Error!void {
            self.started = true;
            const reply = try self.ctx.callHost(protocol.method.sqlite_query, try value.map(self.alloc, &.{
                value.entry("handle", value.str(self.handle)),
                value.entry("sql", value.str(self.sql)),
                value.entry("params", try value.array(self.alloc, self.params)),
                value.entry("offset", value.uint(self.offset)),
                value.entry("limit", value.uint(MAX_QUERY_ROWS)),
            }));
            switch (reply) {
                .nil => return sdk.fail("PROTOCOL_ERROR", "sqlite.query returned no page"),
                else => {},
            }
            const column_values = switch (reply.get("columns") orelse .nil) {
                .array => |items| items,
                else => return sdk.fail("PROTOCOL_ERROR", "sqlite.query columns must be an array"),
            };
            const names = try self.alloc.alloc([]const u8, column_values.len);
            for (column_values, names) |column, *slot| {
                slot.* = switch (column) {
                    .string => |text| text,
                    else => return sdk.fail("PROTOCOL_ERROR", "sqlite column names must be text"),
                };
            }
            const rows = switch (reply.get("rows") orelse .nil) {
                .array => |items| items,
                else => return sdk.fail("PROTOCOL_ERROR", "sqlite.query rows must be an array"),
            };
            self.columns = names;
            self.rows = rows;
            self.index = 0;
            self.offset += rows.len;
            self.more = blk: {
                const more = reply.get("more") orelse break :blk false;
                break :blk switch (more) {
                    .boolean => |flag| flag,
                    else => false,
                };
            } and rows.len != 0;
        }
    };
};

/// One row of a query.
pub const SqliteRow = struct {
    alloc: std.mem.Allocator,
    column_names: []const []const u8,
    row_values: []const wire.Value,

    pub fn columnIndex(self: SqliteRow, name: []const u8) ?usize {
        for (self.column_names, 0..) |column, index| {
            if (std.mem.eql(u8, column, name)) return index;
        }
        return null;
    }

    /// Column `index`, converted; an error when the row has no such column
    /// or the value is not of `T`.
    pub fn get(self: SqliteRow, comptime T: type, index: usize) sdk.Error!T {
        if (index >= self.row_values.len) {
            return sdk.failf(self.alloc, "INVALID_PARAMS", "the row has no column {d}", .{index});
        }
        return convert(T, self.alloc, self.row_values[index]) orelse
            return sdk.failf(self.alloc, "INVALID_PARAMS", "column {d} is not {s}", .{ index, @typeName(T) });
    }

    /// The column named `name`, converted.
    pub fn getNamed(self: SqliteRow, comptime T: type, name: []const u8) sdk.Error!T {
        const index = self.columnIndex(name) orelse
            return sdk.failf(self.alloc, "INVALID_PARAMS", "the row has no column {s}", .{name});
        return self.get(T, index);
    }

    /// The column named `name`, as far as it can be read as `T`: null when
    /// the statement has no such column, for NULL and for values of other
    /// types.
    pub fn read(self: SqliteRow, comptime T: type, name: []const u8) ?T {
        const index = self.columnIndex(name) orelse return null;
        const item = self.row_values[index];
        switch (item) {
            .nil => return null,
            else => {},
        }
        return convert(T, self.alloc, item);
    }

    /// The time the number in column `name` counts to.
    pub fn time(self: SqliteRow, name: []const u8, conversion: time_mod.TimeConversion) ?record.Timestamp {
        if (self.read(i64, name)) |number| return conversion.read(.{ .integer = number });
        if (self.read(f64, name)) |number| return conversion.read(.{ .float = number });
        return null;
    }

    pub fn values(self: SqliteRow) []const wire.Value {
        return self.row_values;
    }

    pub fn columns(self: SqliteRow) []const []const u8 {
        return self.column_names;
    }
};

fn convert(comptime T: type, alloc: std.mem.Allocator, item: wire.Value) ?T {
    if (T == i64) return asI64(item);
    if (T == u64) return asU64(item);
    if (T == f64) return asF64(item);
    if (T == bool) return asBool(item);
    if (T == []const u8) return asText(alloc, item);
    if (T == wire.Value) return item;
    @compileError("SqliteRow reads i64, u64, f64, bool, []const u8 or wire.Value");
}

fn asI64(item: wire.Value) ?i64 {
    return switch (item) {
        .int => |number| number,
        .uint => |number| std.math.cast(i64, number),
        .string => |text| std.fmt.parseInt(i64, std.mem.trim(u8, text, " \t\r\n"), 10) catch null,
        else => null,
    };
}

fn asU64(item: wire.Value) ?u64 {
    return switch (item) {
        .uint => |number| number,
        .int => |number| if (number >= 0) @intCast(number) else null,
        else => null,
    };
}

fn asF64(item: wire.Value) ?f64 {
    return switch (item) {
        .float => |number| number,
        .uint => |number| @floatFromInt(number),
        .int => |number| @floatFromInt(number),
        .string => |text| std.fmt.parseFloat(f64, std.mem.trim(u8, text, " \t\r\n")) catch null,
        else => null,
    };
}

fn asBool(item: wire.Value) ?bool {
    return switch (item) {
        .int => |number| number != 0,
        .uint => |number| number != 0,
        .boolean => |flag| flag,
        else => null,
    };
}

fn asText(alloc: std.mem.Allocator, item: wire.Value) ?[]const u8 {
    return switch (item) {
        .string => |text| text,
        .bytes => |bytes| text_mod.decodeLossy(alloc, bytes) catch null,
        .int => |number| std.fmt.allocPrint(alloc, "{d}", .{number}) catch null,
        .uint => |number| std.fmt.allocPrint(alloc, "{d}", .{number}) catch null,
        .float => |number| std.fmt.allocPrint(alloc, "{d}", .{number}) catch null,
        else => null,
    };
}

pub const DeletedRow = struct {
    table: ?[]const u8 = null,
    origin: []const u8 = "",
    page: ?u32 = null,
    offset: ?u64 = null,
    values: []const wire.Value = &.{},

    fn fromValueWith(alloc: std.mem.Allocator, payload: wire.Value) sdk.Error!DeletedRow {
        const origin = payload.getString("origin") orelse "";
        const table = payload.getString("table");
        const page = payload.getUint("page");
        const offset = payload.getUint("offset");
        const values = switch (payload.get("values") orelse .nil) {
            .array => |items| items,
            else => &.{},
        };
        _ = alloc;
        return .{
            .table = table,
            .origin = origin,
            .page = if (page) |number| std.math.cast(u32, number) else null,
            .offset = offset,
            .values = values,
        };
    }
};

fn openSqlite(
    ctx: host.Context,
    file: ServiceFile,
    key: ?SqliteKey,
) sdk.Error!?Sqlite {
    const alloc = ctx.arena;
    const key_value = if (key) |material| try material.toValue(alloc) else wire.Value.nil;
    const reply = try ctx.callHost(protocol.method.sqlite_open, try value.map(alloc, &.{
        value.entry("file", try file.toValue(alloc)),
        value.entry("key", key_value),
    }));
    switch (reply) {
        .nil => return null,
        else => {},
    }
    return .{
        .ctx = ctx,
        .handle = try requiredString(reply, "handle"),
        .encrypted = boolOr(reply, "encrypted", false),
        .wal = boolOr(reply, "wal", false),
        .size = reply.getUint("size") orelse 0,
        .source = try record.SourceRef.fromValueWith(alloc, reply.get("source") orelse .nil),
    };
}

// -------------------------------------------------------------------- text

/// A text file decoded by the host.
pub const TextReader = struct {
    ctx: host.Context,
    handle: []const u8,
    encoding: []const u8,
    from_bom: bool,
    size: u64,
    source: record.SourceRef,
    done: bool = false,
    had_errors: bool = false,
    closed: bool = false,

    pub fn deinit(self: *TextReader) void {
        if (self.closed) return;
        self.closed = true;
        close(self.ctx, protocol.method.text_close, self.handle);
    }

    pub fn hadErrors(self: *const TextReader) bool {
        return self.had_errors;
    }

    pub fn lines(self: *TextReader) LineIter {
        return .{ .reader = self };
    }

    pub const LineIter = struct {
        reader: *TextReader,
        page: []const TextLine = &.{},
        index: usize = 0,

        pub fn next(self: *LineIter) sdk.Error!?TextLine {
            while (self.index >= self.page.len) {
                if (self.reader.done) return null;
                try self.fetch();
                if (self.page.len == 0) return null;
            }
            const line = self.page[self.index];
            self.index += 1;
            return line;
        }

        fn fetch(self: *LineIter) sdk.Error!void {
            const alloc = self.reader.ctx.arena;
            const reply = try self.reader.ctx.callHost(protocol.method.text_lines, try value.map(alloc, &.{
                value.entry("handle", value.str(self.reader.handle)),
                value.entry("limit", value.uint(MAX_TEXT_LINES)),
            }));
            switch (reply) {
                .nil => {
                    self.reader.done = true;
                    return;
                },
                else => {},
            }
            const items = switch (reply.get("lines") orelse .nil) {
                .array => |items| items,
                else => return sdk.fail("PROTOCOL_ERROR", "text.lines lines must be an array"),
            };
            const buffer = try alloc.alloc(TextLine, items.len);
            for (items, buffer) |item, *slot| slot.* = try TextLine.fromValueWith(alloc, item);
            self.page = buffer;
            self.index = 0;
            self.reader.had_errors = self.reader.had_errors or boolOr(reply, "had_errors", false);
            self.reader.done = boolOr(reply, "done", false) or buffer.len == 0;
        }
    };
};

pub const TextLine = struct {
    number: u64,
    offset: u64,
    text: []const u8,

    fn fromValueWith(alloc: std.mem.Allocator, payload: wire.Value) sdk.Error!TextLine {
        _ = alloc;
        return .{
            .number = payload.getUint("number") orelse 0,
            .offset = payload.getUint("offset") orelse 0,
            .text = payload.getString("text") orelse "",
        };
    }
};

fn openText(
    ctx: host.Context,
    file: ServiceFile,
    encoding: ?[]const u8,
) sdk.Error!?TextReader {
    const alloc = ctx.arena;
    const reply = try ctx.callHost(protocol.method.text_open, try value.map(alloc, &.{
        value.entry("file", try file.toValue(alloc)),
        value.entry("encoding", value.optionalString(encoding)),
    }));
    switch (reply) {
        .nil => return null,
        else => {},
    }
    return .{
        .ctx = ctx,
        .handle = try requiredString(reply, "handle"),
        .encoding = reply.getString("encoding") orelse "",
        .from_bom = boolOr(reply, "from_bom", false),
        .size = reply.getUint("size") orelse 0,
        .source = try record.SourceRef.fromValueWith(alloc, reply.get("source") orelse .nil),
    };
}

// ------------------------------------------------------------------- plist

/// A parsed property list.
pub const Plist = struct {
    value: wire.Value,
    format: []const u8,
    source: record.SourceRef,
    alloc: std.mem.Allocator,

    pub fn get(self: Plist, keys: []const []const u8) ?wire.Value {
        var current = self.value;
        for (keys) |key| {
            switch (current) {
                .nil => return null,
                else => {},
            }
            current = current.get(key) orelse return null;
        }
        return current;
    }

    pub fn text(self: Plist, keys: []const []const u8) ?[]const u8 {
        const found = self.get(keys) orelse return null;
        return switch (found) {
            .string => |content| content,
            else => null,
        };
    }

    /// The values of an `NSKeyedArchiver` archive, or null for another
    /// property list.
    pub fn unarchive(self: Plist) sdk.Error!?wire.Value {
        return plist_mod.unarchive(self.alloc, self.value);
    }
};

fn readPlist(ctx: host.Context, file: ServiceFile) sdk.Error!?Plist {
    const alloc = ctx.arena;
    const reply = try ctx.callHost(protocol.method.plist_read, try value.map(alloc, &.{
        value.entry("file", try file.toValue(alloc)),
    }));
    switch (reply) {
        .nil => return null,
        else => {},
    }
    return .{
        .value = reply.get("value") orelse .nil,
        .format = reply.getString("format") orelse "",
        .source = try record.SourceRef.fromValueWith(alloc, reply.get("source") orelse .nil),
        .alloc = alloc,
    };
}

// ---------------------------------------------------------------- registry

/// An opened registry hive.
pub const Registry = struct {
    ctx: host.Context,
    handle: []const u8,
    root: []const u8,
    source: record.SourceRef,
    closed: bool = false,

    pub fn deinit(self: *Registry) void {
        if (self.closed) return;
        self.closed = true;
        close(self.ctx, protocol.method.registry_close, self.handle);
    }

    /// The key at `path` below the root (`Software\\Microsoft`, matched
    /// case-insensitively; `""` is the root); null when there is none.
    pub fn key(self: *const Registry, path: []const u8) sdk.Error!?RegistryKey {
        const alloc = self.ctx.arena;
        const reply = try self.ctx.callHost(protocol.method.registry_key, try value.map(alloc, &.{
            value.entry("handle", value.str(self.handle)),
            value.entry("path", value.str(path)),
        }));
        switch (reply) {
            .nil => return null,
            else => {},
        }
        const found_key = try RegistryKey.fromValueWith(alloc, reply);
        return found_key;
    }
};

pub const RegistryKey = struct {
    name: []const u8,
    last_written: ?[]const u8 = null,
    subkeys: []const []const u8 = &.{},
    values: []const RegistryValue = &.{},

    fn fromValueWith(alloc: std.mem.Allocator, payload: wire.Value) sdk.Error!RegistryKey {
        const subkeys_value = switch (payload.get("subkeys") orelse .nil) {
            .array => |items| items,
            else => &.{},
        };
        const subkeys = try alloc.alloc([]const u8, subkeys_value.len);
        for (subkeys_value, subkeys) |item, *slot| {
            slot.* = switch (item) {
                .string => |text| text,
                else => return sdk.fail("PROTOCOL_ERROR", "registry subkeys must be text"),
            };
        }
        const values_value = switch (payload.get("values") orelse .nil) {
            .array => |items| items,
            else => &.{},
        };
        const values = try alloc.alloc(RegistryValue, values_value.len);
        for (values_value, values) |item, *slot| slot.* = try RegistryValue.fromValueWith(alloc, item);
        return .{
            .name = payload.getString("name") orelse "",
            .last_written = payload.getString("last_written"),
            .subkeys = subkeys,
            .values = values,
        };
    }
};

pub const RegistryValue = struct {
    name: []const u8,
    kind: []const u8,
    deleted: bool = false,
    data: wire.Value = .nil,

    fn fromValueWith(alloc: std.mem.Allocator, payload: wire.Value) sdk.Error!RegistryValue {
        _ = alloc;
        return .{
            .name = payload.getString("name") orelse "",
            .kind = payload.getString("kind") orelse "",
            .deleted = boolOr(payload, "deleted", false),
            .data = payload.get("data") orelse .nil,
        };
    }
};

fn openRegistry(ctx: host.Context, file: ServiceFile) sdk.Error!?Registry {
    const alloc = ctx.arena;
    const reply = try ctx.callHost(protocol.method.registry_open, try value.map(alloc, &.{
        value.entry("file", try file.toValue(alloc)),
    }));
    switch (reply) {
        .nil => return null,
        else => {},
    }
    return .{
        .ctx = ctx,
        .handle = try requiredString(reply, "handle"),
        .root = reply.getString("root") orelse "",
        .source = try record.SourceRef.fromValueWith(alloc, reply.get("source") orelse .nil),
    };
}

// ----------------------------------------------------------------- wrappers

/// Opens the database at `path` of `view`; null when there is no such file.
pub fn viewSqlite(ctx: host.Context, view_id: []const u8, path: []const u8) sdk.Error!?Sqlite {
    return openSqlite(ctx, ServiceFile.inView(view_id, path), null);
}

pub fn viewSqliteWithKey(
    ctx: host.Context,
    view_id: []const u8,
    path: []const u8,
    key: ?SqliteKey,
) sdk.Error!?Sqlite {
    return openSqlite(ctx, ServiceFile.inView(view_id, path), key);
}

pub fn viewText(ctx: host.Context, view_id: []const u8, path: []const u8) sdk.Error!?TextReader {
    return openText(ctx, ServiceFile.inView(view_id, path), null);
}

pub fn viewPlist(ctx: host.Context, view_id: []const u8, path: []const u8) sdk.Error!?Plist {
    return readPlist(ctx, ServiceFile.inView(view_id, path));
}

pub fn viewRegistry(ctx: host.Context, view_id: []const u8, path: []const u8) sdk.Error!?Registry {
    return openRegistry(ctx, ServiceFile.inView(view_id, path));
}

pub fn fileSqlite(ctx: host.Context, file_id: []const u8) sdk.Error!?Sqlite {
    return openSqlite(ctx, ServiceFile.ofFile(file_id), null);
}

pub fn fileSqliteWithKey(ctx: host.Context, file_id: []const u8, key: ?SqliteKey) sdk.Error!?Sqlite {
    return openSqlite(ctx, ServiceFile.ofFile(file_id), key);
}

pub fn fileText(ctx: host.Context, file_id: []const u8, encoding: ?[]const u8) sdk.Error!?TextReader {
    return openText(ctx, ServiceFile.ofFile(file_id), encoding);
}

pub fn filePlist(ctx: host.Context, file_id: []const u8) sdk.Error!?Plist {
    return readPlist(ctx, ServiceFile.ofFile(file_id));
}

pub fn fileRegistry(ctx: host.Context, file_id: []const u8) sdk.Error!?Registry {
    return openRegistry(ctx, ServiceFile.ofFile(file_id));
}

// --------------------------------------------------------------- utilities

fn requiredString(payload: wire.Value, key: []const u8) sdk.Error![]const u8 {
    return value.requiredStr(payload, key);
}

fn boolOr(payload: wire.Value, key: []const u8, default: bool) bool {
    return switch (payload.get(key) orelse return default) {
        .boolean => |flag| flag,
        else => default,
    };
}

fn close(ctx: host.Context, method: []const u8, handle: []const u8) void {
    const reply = ctx.callHost(method, value.map(ctx.arena, &.{
        value.entry("handle", value.str(handle)),
    }) catch return) catch |err| {
        ctx.log(.debug, sdk.messageOf(err));
        return;
    };
    _ = reply;
}

const testing = std.testing;

const TestHost = struct {
    alloc: std.mem.Allocator,
    calls: std.ArrayList([]const u8) = .empty,

    fn call(
        context: ?*anyopaque,
        method_bytes: abi.Bytes,
        _: abi.Bytes,
        out: ?*abi.Buffer,
    ) callconv(.c) i32 {
        const self: *TestHost = @ptrCast(@alignCast(context.?));
        const method = method_bytes.slice();
        self.calls.append(self.alloc, self.alloc.dupe(u8, method) catch return abi.STATUS_ERROR) catch
            return abi.STATUS_ERROR;
        const payload = self.reply(method) catch return abi.STATUS_ERROR;
        const encoded = wire.encode(std.heap.c_allocator, payload) catch return abi.STATUS_ERROR;
        out.?.* = abi.Buffer.fromOwned(encoded);
        return abi.STATUS_OK;
    }

    fn freeBuffer(_: ?*anyopaque, buffer: *abi.Buffer) callconv(.c) void {
        buffer.freeOwned(std.heap.c_allocator);
    }

    fn log(_: ?*anyopaque, _: u32, _: abi.Bytes) callconv(.c) void {}

    fn reply(self: *TestHost, method: []const u8) !wire.Value {
        const alloc = self.alloc;
        const source = try value.map(alloc, &.{
            value.entry("root", value.str("part:1")),
            value.entry("path", value.str("data/file")),
        });
        if (std.mem.eql(u8, method, "sqlite.open")) {
            return value.map(alloc, &.{
                value.entry("handle", value.str("db-1")),
                value.entry("encrypted", value.boolean(true)),
                value.entry("wal", value.boolean(true)),
                value.entry("size", value.uint(4096)),
                value.entry("source", source),
            });
        }
        if (std.mem.eql(u8, method, "sqlite.query")) {
            return value.map(alloc, &.{
                value.entry("columns", try value.array(alloc, &.{value.str("name")})),
                value.entry("rows", try value.array(alloc, &.{try value.array(alloc, &.{value.str("alice")})})),
                value.entry("more", value.boolean(false)),
            });
        }
        if (std.mem.eql(u8, method, "sqlite.deleted")) {
            return value.map(alloc, &.{
                value.entry("rows", try value.array(alloc, &.{try value.map(alloc, &.{
                    value.entry("origin", value.str("in_page")),
                    value.entry("values", try value.array(alloc, &.{value.str("gone")})),
                })})),
            });
        }
        if (std.mem.eql(u8, method, "text.open")) {
            return value.map(alloc, &.{
                value.entry("handle", value.str("text-1")),
                value.entry("encoding", value.str("UTF-8")),
                value.entry("from_bom", value.boolean(false)),
                value.entry("size", value.uint(3)),
                value.entry("source", source),
            });
        }
        if (std.mem.eql(u8, method, "text.lines")) {
            return value.map(alloc, &.{
                value.entry("lines", try value.array(alloc, &.{try value.map(alloc, &.{
                    value.entry("number", value.uint(1)),
                    value.entry("offset", value.uint(0)),
                    value.entry("text", value.str("hi")),
                })})),
                value.entry("done", value.boolean(true)),
                value.entry("had_errors", value.boolean(false)),
            });
        }
        if (std.mem.eql(u8, method, "plist.read")) {
            return value.map(alloc, &.{
                value.entry("value", try value.map(alloc, &.{value.entry("name", value.str("demo"))})),
                value.entry("format", value.str("xml")),
                value.entry("source", source),
            });
        }
        if (std.mem.eql(u8, method, "registry.open")) {
            return value.map(alloc, &.{
                value.entry("handle", value.str("reg-1")),
                value.entry("root", value.str("ROOT")),
                value.entry("source", source),
            });
        }
        if (std.mem.eql(u8, method, "registry.key")) {
            return value.map(alloc, &.{
                value.entry("name", value.str("Software")),
                value.entry("subkeys", try value.array(alloc, &.{value.str("Microsoft")})),
                value.entry("values", try value.array(alloc, &.{try value.map(alloc, &.{
                    value.entry("name", value.str("Version")),
                    value.entry("kind", value.str("REG_SZ")),
                    value.entry("data", value.str("1.0")),
                })})),
            });
        }
        return .nil;
    }
};

fn testContext(alloc: std.mem.Allocator, stub: *TestHost) host.Context {
    return .{
        .host = host.HostConnection.init(.{
            .abi_version = abi.ABI_VERSION,
            .struct_size = abi.HOST_API_SIZE,
            .context = stub,
            .call = TestHost.call,
            .free_buffer = TestHost.freeBuffer,
            .log = TestHost.log,
        }),
        .cancelled = &test_cancelled,
        .arena = alloc,
        .alloc = alloc,
    };
}

var test_cancelled = std.atomic.Value(bool).init(false);

test "the four host services open, read and close" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    var stub = TestHost{ .alloc = alloc };
    const ctx = testContext(alloc, &stub);

    var db = (try openSqlite(ctx, ServiceFile.inView("view-1", "data/app.db"), null)).?;
    try testing.expectEqualStrings("db-1", db.handle);
    try testing.expect(db.encrypted and db.wal);
    try testing.expectEqual(@as(u64, 4096), db.size);
    var rows = db.query("SELECT name FROM people", no_params);
    const row = (try rows.next()).?;
    try testing.expectEqualStrings("alice", try row.get([]const u8, 0));
    try testing.expectEqual(null, try rows.next());
    const deleted = try db.deleted(null);
    try testing.expectEqual(@as(usize, 1), deleted.len);
    try testing.expectEqualStrings("in_page", deleted[0].origin);
    db.deinit();

    var text = (try openText(ctx, ServiceFile.ofFile("file-1"), null)).?;
    try testing.expectEqualStrings("UTF-8", text.encoding);
    var lines = text.lines();
    const line = (try lines.next()).?;
    try testing.expectEqual(@as(u64, 1), line.number);
    try testing.expectEqualStrings("hi", line.text);
    try testing.expectEqual(null, try lines.next());
    text.deinit();

    const plist = (try readPlist(ctx, ServiceFile.ofFile("file-2"))).?;
    try testing.expectEqualStrings("demo", plist.text(&.{"name"}).?);
    try testing.expectEqualStrings("xml", plist.format);

    var registry = (try openRegistry(ctx, ServiceFile.ofFile("hive"))).?;
    const key = (try registry.key("Software")).?;
    try testing.expectEqualStrings("Microsoft", key.subkeys[0]);
    try testing.expectEqualStrings("1.0", key.values[0].data.string);
    registry.deinit();

    // Every close went out.
    var closes: usize = 0;
    for (stub.calls.items) |method| {
        if (std.mem.endsWith(u8, method, ".close")) closes += 1;
    }
    try testing.expectEqual(@as(usize, 3), closes);
}
test "a service row converts values like the Rust SDK" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const row = SqliteRow{
        .alloc = alloc,
        .column_names = &.{ "count", "name", "seen" },
        .row_values = &.{
            .{ .string = " 42 " },
            .{ .uint = 7 },
            .{ .float = 721_692_800.5 },
        },
    };
    try testing.expectEqual(@as(?i64, 42), row.read(i64, "count"));
    try testing.expectEqualStrings("7", row.read([]const u8, "name").?);
    try testing.expectEqual(@as(?u64, 7), row.read(u64, "name"));
    try testing.expectEqual(null, row.read(u64, "count"));
    try testing.expectEqualStrings(
        "2023-11-14T22:13:20.5Z",
        row.time("seen", .mac_absolute).?.asStr(),
    );
    try testing.expectEqual(null, row.read(i64, "missing"));
    try testing.expectError(error.Fault, row.get(u64, 0));
    _ = sdk.take();
}

test "absent service files reply with nil" {
    // The wire payloads are built here; the host side is covered by the
    // testing harness.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const file = try (ServiceFile.inView("view-1", "etc/passwd")).toValue(alloc);
    try testing.expectEqualStrings("view-1", file.getString("view_id").?);
    try testing.expectEqualStrings("etc/passwd", file.getString("path").?);
    try testing.expect(switch (file.get("file_id").?) {
        .nil => true,
        else => false,
    });
}
