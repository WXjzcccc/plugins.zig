//! Property lists as plugin values.
//!
//! `plist@1` reads a property list file of the evidence; [parse] reads one an
//! analyzer took out of other data, such as a database column. Both give the
//! same tree: dictionaries are maps, dates RFC 3339 text, data binaries and
//! UIDs `{"CF$UID": n}`, as XML property lists write them. [unarchive] turns an
//! `NSKeyedArchiver` archive in such a tree into the values it holds.

const std = @import("std");

const lc = @import("lovelycarve");
const sdk = lc.errorcodes;
const time = @import("time_zig");
const wire = lc.wire;

/// The key of the one-entry map a UID is.
pub const UID = "CF$UID";
/// Deepest object [unarchive] resolves.
const MAX_DEPTH: usize = 64;
/// Most objects it resolves; an object can be shared many times over.
const MAX_OBJECTS: usize = 1_000_000;

const ParseError = error{ OutOfMemory, Corrupt };

/// Parses an XML or binary property list.
pub fn parse(alloc: std.mem.Allocator, bytes: []const u8) sdk.Error!wire.Value {
    const text = stripBom(bytes);
    const parsed = if (std.mem.startsWith(u8, text, "bplist"))
        Binary.parse(alloc, text)
    else
        Xml.parse(alloc, text);
    return parsed catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Corrupt => sdk.fail("CORRUPT", "the property list is malformed"),
    };
}

fn stripBom(bytes: []const u8) []const u8 {
    if (std.mem.startsWith(u8, bytes, "\xEF\xBB\xBF")) return bytes[3..];
    return bytes;
}

// ---------------------------------------------------------------- XML plists

const Xml = struct {
    bytes: []const u8,
    pos: usize = 0,

    fn parse(alloc: std.mem.Allocator, bytes: []const u8) ParseError!wire.Value {
        var xml = Xml{ .bytes = bytes };
        try xml.skipMisc();
        const root = try xml.openTag();
        if (!std.mem.eql(u8, root.name, "plist") or root.self_closing) return error.Corrupt;
        const value = try xml.parseValue(alloc, 0);
        try xml.skipMisc();
        try xml.closeTag("plist");
        try xml.skipMisc();
        if (xml.pos != xml.bytes.len) return error.Corrupt;
        return value;
    }

    const Tag = struct { name: []const u8, self_closing: bool };

    /// Reads `<name ...>` or `<name .../>`; rejects a closing tag.
    fn openTag(self: *Xml) ParseError!Tag {
        if (self.pos >= self.bytes.len or self.bytes[self.pos] != '<') return error.Corrupt;
        if (std.mem.startsWith(u8, self.bytes[self.pos..], "</")) return error.Corrupt;
        self.pos += 1;
        const start = self.pos;
        while (self.pos < self.bytes.len and !isNameEnd(self.bytes[self.pos])) self.pos += 1;
        if (self.pos == start) return error.Corrupt;
        const name = self.bytes[start..self.pos];
        var quote: u8 = 0;
        while (self.pos < self.bytes.len) : (self.pos += 1) {
            const byte = self.bytes[self.pos];
            if (quote != 0) {
                if (byte == quote) quote = 0;
                continue;
            }
            if (byte == '"' or byte == '\'') {
                quote = byte;
            } else if (byte == '>') {
                var check = self.pos;
                while (check > start and isSpace(self.bytes[check - 1])) check -= 1;
                const self_closing = check > start and self.bytes[check - 1] == '/';
                self.pos += 1;
                return .{ .name = name, .self_closing = self_closing };
            }
        }
        return error.Corrupt;
    }

    fn closeTag(self: *Xml, name: []const u8) ParseError!void {
        if (!std.mem.startsWith(u8, self.bytes[self.pos..], "</")) return error.Corrupt;
        self.pos += 2;
        if (!std.mem.startsWith(u8, self.bytes[self.pos..], name)) return error.Corrupt;
        self.pos += name.len;
        while (self.pos < self.bytes.len and isSpace(self.bytes[self.pos])) self.pos += 1;
        if (self.pos >= self.bytes.len or self.bytes[self.pos] != '>') return error.Corrupt;
        self.pos += 1;
    }

    fn peekClose(self: *const Xml, name: []const u8) bool {
        if (!std.mem.startsWith(u8, self.bytes[self.pos..], "</")) return false;
        const after = self.bytes[self.pos + 2 ..];
        if (!std.mem.startsWith(u8, after, name)) return false;
        const tail = after[name.len..];
        return tail.len > 0 and (tail[0] == '>' or isSpace(tail[0]));
    }

    fn parseValue(self: *Xml, alloc: std.mem.Allocator, depth: usize) ParseError!wire.Value {
        if (depth > MAX_DEPTH) return error.Corrupt;
        try self.skipMisc();
        const tag = try self.openTag();
        if (tag.self_closing) {
            if (std.mem.eql(u8, tag.name, "true")) return .{ .boolean = true };
            if (std.mem.eql(u8, tag.name, "false")) return .{ .boolean = false };
            if (std.mem.eql(u8, tag.name, "string") or
                std.mem.eql(u8, tag.name, "key")) return .{ .string = "" };
            if (std.mem.eql(u8, tag.name, "data")) return .{ .bytes = "" };
            if (std.mem.eql(u8, tag.name, "array")) {
                return wire.arrayOf(alloc, &.{}) catch |err| return parseWireError(err);
            }
            if (std.mem.eql(u8, tag.name, "dict")) {
                return wire.mapOf(alloc, &.{}) catch |err| return parseWireError(err);
            }
            return error.Corrupt;
        }
        if (std.mem.eql(u8, tag.name, "dict")) return self.parseDict(alloc, depth);
        if (std.mem.eql(u8, tag.name, "array")) return self.parseArray(alloc, depth);
        if (std.mem.eql(u8, tag.name, "string")) {
            return .{ .string = try self.textTag(alloc, "string") };
        }
        if (std.mem.eql(u8, tag.name, "key")) {
            return .{ .string = try self.textTag(alloc, "key") };
        }
        if (std.mem.eql(u8, tag.name, "integer")) {
            const text = try self.textTag(alloc, "integer");
            const trimmed = std.mem.trim(u8, text, " \t\r\n");
            const number = std.fmt.parseInt(i128, trimmed, 10) catch return error.Corrupt;
            return integerValue(number);
        }
        if (std.mem.eql(u8, tag.name, "real")) {
            const text = try self.textTag(alloc, "real");
            const number = std.fmt.parseFloat(f64, std.mem.trim(u8, text, " \t\r\n")) catch
                return error.Corrupt;
            if (!std.math.isFinite(number)) return error.Corrupt;
            return .{ .float = number };
        }
        if (std.mem.eql(u8, tag.name, "date")) {
            const text = try self.textTag(alloc, "date");
            const parsed = time.parseTimestamp(std.mem.trim(u8, text, " \t\r\n")) orelse
                return error.Corrupt;
            const formatted = time.formatParsedRfc3339(parsed, .{}) orelse return error.Corrupt;
            return .{ .string = try alloc.dupe(u8, formatted.asStr()) };
        }
        if (std.mem.eql(u8, tag.name, "data")) {
            const text = try self.textTag(alloc, "data");
            return .{ .bytes = try decodeBase64(alloc, text) };
        }
        if (std.mem.eql(u8, tag.name, "true") or std.mem.eql(u8, tag.name, "false")) {
            const flag = std.mem.eql(u8, tag.name, "true");
            try self.skipMisc();
            try self.closeTag(tag.name);
            return .{ .boolean = flag };
        }
        if (std.mem.eql(u8, tag.name, "uid")) {
            const text = try self.textTag(alloc, "uid");
            const number = std.fmt.parseInt(u64, std.mem.trim(u8, text, " \t\r\n"), 10) catch
                return error.Corrupt;
            return uidValue(alloc, number);
        }
        return error.Corrupt;
    }

    fn parseDict(self: *Xml, alloc: std.mem.Allocator, depth: usize) ParseError!wire.Value {
        var entries: std.ArrayList(wire.Entry) = .empty;
        while (true) {
            try self.skipMisc();
            if (self.peekClose("dict")) {
                try self.closeTag("dict");
                break;
            }
            const key_tag = try self.openTag();
            if (!std.mem.eql(u8, key_tag.name, "key") or key_tag.self_closing) return error.Corrupt;
            const key = try self.textTag(alloc, "key");
            const value = try self.parseValue(alloc, depth + 1);
            try entries.append(alloc, wire.entry(key, value));
        }
        return wire.mapOf(alloc, entries.items) catch |err| return parseWireError(err);
    }

    fn parseArray(self: *Xml, alloc: std.mem.Allocator, depth: usize) ParseError!wire.Value {
        var items: std.ArrayList(wire.Value) = .empty;
        while (true) {
            try self.skipMisc();
            if (self.peekClose("array")) {
                try self.closeTag("array");
                break;
            }
            try items.append(alloc, try self.parseValue(alloc, depth + 1));
        }
        return wire.arrayOf(alloc, items.items) catch |err| return parseWireError(err);
    }

    /// The decoded text of a leaf element, from after its start tag to its
    /// closing tag.
    fn textTag(self: *Xml, alloc: std.mem.Allocator, name: []const u8) ParseError![]const u8 {
        const start = self.pos;
        const end = findClosing(self.bytes, self.pos, name) orelse return error.Corrupt;
        self.pos = end;
        try self.closeTag(name);
        return decodeEntities(alloc, self.bytes[start..end]);
    }

    /// Skips whitespace, the XML declaration, comments, processing
    /// instructions and the document type declaration.
    fn skipMisc(self: *Xml) ParseError!void {
        while (self.pos < self.bytes.len) {
            while (self.pos < self.bytes.len and isSpace(self.bytes[self.pos])) self.pos += 1;
            if (std.mem.startsWith(u8, self.bytes[self.pos..], "<!--")) {
                const end = std.mem.indexOfPos(u8, self.bytes, self.pos + 4, "-->") orelse
                    return error.Corrupt;
                self.pos = end + 3;
            } else if (std.mem.startsWith(u8, self.bytes[self.pos..], "<?")) {
                const end = std.mem.indexOfPos(u8, self.bytes, self.pos + 2, "?>") orelse
                    return error.Corrupt;
                self.pos = end + 2;
            } else if (std.mem.startsWith(u8, self.bytes[self.pos..], "<!DOCTYPE")) {
                var cursor = self.pos + 2;
                var brackets: usize = 0;
                var quote: u8 = 0;
                while (cursor < self.bytes.len) : (cursor += 1) {
                    const byte = self.bytes[cursor];
                    if (quote != 0) {
                        if (byte == quote) quote = 0;
                    } else if (byte == '"' or byte == '\'') {
                        quote = byte;
                    } else if (byte == '[') {
                        brackets += 1;
                    } else if (byte == ']') {
                        brackets -|= 1;
                    } else if (byte == '>' and brackets == 0) {
                        self.pos = cursor + 1;
                        break;
                    }
                } else return error.Corrupt;
            } else break;
        }
    }
};

fn findClosing(bytes: []const u8, from: usize, name: []const u8) ?usize {
    var cursor = from;
    while (std.mem.indexOfPos(u8, bytes, cursor, "</")) |open| {
        const after = bytes[open + 2 ..];
        if (std.mem.startsWith(u8, after, name)) {
            const tail = after[name.len..];
            if (tail.len > 0 and (tail[0] == '>' or isSpace(tail[0]))) return open;
        }
        cursor = open + 2;
    }
    return null;
}

fn decodeEntities(alloc: std.mem.Allocator, text: []const u8) ParseError![]const u8 {
    if (std.mem.indexOfScalar(u8, text, '&') == null) return alloc.dupe(u8, text);
    var out: std.ArrayList(u8) = .empty;
    var cursor: usize = 0;
    while (cursor < text.len) {
        const amp = std.mem.indexOfScalarPos(u8, text, cursor, '&') orelse {
            try out.appendSlice(alloc, text[cursor..]);
            break;
        };
        try out.appendSlice(alloc, text[cursor..amp]);
        const semi = std.mem.indexOfScalarPos(u8, text, amp + 1, ';') orelse return error.Corrupt;
        const entity = text[amp + 1 .. semi];
        if (std.mem.eql(u8, entity, "amp")) {
            try out.append(alloc, '&');
        } else if (std.mem.eql(u8, entity, "lt")) {
            try out.append(alloc, '<');
        } else if (std.mem.eql(u8, entity, "gt")) {
            try out.append(alloc, '>');
        } else if (std.mem.eql(u8, entity, "quot")) {
            try out.append(alloc, '"');
        } else if (std.mem.eql(u8, entity, "apos")) {
            try out.append(alloc, '\'');
        } else if (entity.len > 1 and entity[0] == '#') {
            const radix: u8 = if (entity.len > 2 and (entity[1] == 'x' or entity[1] == 'X')) 16 else 10;
            const digits = if (radix == 16) entity[2..] else entity[1..];
            const codepoint = std.fmt.parseInt(u21, digits, radix) catch return error.Corrupt;
            var buffer: [4]u8 = undefined;
            const length = std.unicode.utf8Encode(codepoint, &buffer) catch return error.Corrupt;
            try out.appendSlice(alloc, buffer[0..length]);
        } else return error.Corrupt;
        cursor = semi + 1;
    }
    return out.toOwnedSlice(alloc);
}

fn decodeBase64(alloc: std.mem.Allocator, text: []const u8) ParseError![]const u8 {
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    const upper = decoder.calcSizeUpperBound(text.len);
    const out = try alloc.alloc(u8, upper);
    const length = decoder.decode(out, text) catch return error.Corrupt;
    return out[0..length];
}

fn integerValue(number: i128) ParseError!wire.Value {
    if (number < 0) {
        const signed = std.math.cast(i64, number) orelse return .nil;
        return .{ .int = signed };
    }
    const unsigned = std.math.cast(u64, number) orelse return .nil;
    return .{ .uint = unsigned };
}

fn uidValue(alloc: std.mem.Allocator, number: u64) ParseError!wire.Value {
    return wire.mapOf(alloc, &.{wire.entry(UID, .{ .uint = number })}) catch |err|
        return parseWireError(err);
}

fn parseWireError(err: wire.Error) ParseError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Corrupt,
    };
}

fn isSpace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n';
}

fn isNameEnd(byte: u8) bool {
    return isSpace(byte) or byte == '/' or byte == '>';
}

// ------------------------------------------------------------- binary plists

const Binary = struct {
    bytes: []const u8,
    offset_size: usize,
    ref_size: usize,
    objects: u64,
    table: usize,
    open: std.AutoHashMapUnmanaged(u64, void) = .empty,
    resolved: usize = 0,

    fn parse(alloc: std.mem.Allocator, bytes: []const u8) ParseError!wire.Value {
        if (bytes.len < 8 + 32 or !std.mem.startsWith(u8, bytes, "bplist")) return error.Corrupt;
        const trailer = bytes.len - 32;
        const offset_size = bytes[trailer + 6];
        const ref_size = bytes[trailer + 7];
        if (offset_size == 0 or offset_size > 8 or ref_size == 0 or ref_size > 8) return error.Corrupt;
        const objects = readU64(bytes[trailer + 8 ..][0..8]);
        const top = readU64(bytes[trailer + 16 ..][0..8]);
        const table = std.math.cast(usize, readU64(bytes[trailer + 24 ..][0..8])) orelse
            return error.Corrupt;
        if (objects == 0 or top >= objects) return error.Corrupt;
        if (table > trailer or objects > (trailer - table) / offset_size) return error.Corrupt;
        var binary = Binary{
            .bytes = bytes,
            .offset_size = offset_size,
            .ref_size = ref_size,
            .objects = objects,
            .table = table,
        };
        return binary.object(alloc, top, 0);
    }

    fn objectOffset(self: *const Binary, index: u64) ParseError!usize {
        if (index >= self.objects) return error.Corrupt;
        const width = self.offset_size;
        const at = self.table + std.math.cast(usize, index).? * width;
        if (at + width > self.bytes.len - 32) return error.Corrupt;
        return std.math.cast(usize, readUnsigned(self.bytes[at..][0..width])) orelse error.Corrupt;
    }

    fn object(self: *Binary, alloc: std.mem.Allocator, index: u64, depth: usize) ParseError!wire.Value {
        if (depth > MAX_DEPTH or self.resolved >= MAX_OBJECTS) return error.Corrupt;
        const offset = try self.objectOffset(index);
        if (offset >= self.bytes.len - 32) return error.Corrupt;
        if (self.open.contains(index)) return .nil;
        try self.open.put(alloc, index, {});
        defer _ = self.open.remove(index);
        self.resolved += 1;

        const marker = self.bytes[offset];
        const kind = marker >> 4;
        const info = marker & 0x0f;
        var cursor = offset + 1;
        switch (kind) {
            0x0 => return switch (info) {
                0x0, 0xf => .nil,
                0x8 => .{ .boolean = false },
                0x9 => .{ .boolean = true },
                else => error.Corrupt,
            },
            0x1 => {
                const length = @as(usize, 1) << @intCast(info);
                if (length > 16 or cursor + length > self.bytes.len) return error.Corrupt;
                return integerValue(readSigned(self.bytes[cursor..][0..length]));
            },
            0x2 => {
                const length = @as(usize, 1) << @intCast(info);
                if (length != 4 and length != 8) return error.Corrupt;
                if (cursor + length > self.bytes.len) return error.Corrupt;
                if (length == 4) {
                    const number: f32 = @bitCast(readU32(self.bytes[cursor..][0..4]));
                    return .{ .float = number };
                }
                const number: f64 = @bitCast(readU64(self.bytes[cursor..][0..8]));
                if (!std.math.isFinite(number)) return error.Corrupt;
                return .{ .float = number };
            },
            0x3 => {
                if (cursor + 8 > self.bytes.len) return error.Corrupt;
                const seconds: f64 = @bitCast(readU64(self.bytes[cursor..][0..8]));
                const stamp = time.Conversion.mac_absolute.read(.{ .float = seconds }) orelse
                    return .nil;
                const formatted = time.Zone.utc.formatRfc3339(stamp, .{}) orelse return .nil;
                return .{ .string = try alloc.dupe(u8, formatted.asStr()) };
            },
            0x4 => {
                const length = try self.count(&cursor, info);
                if (length > self.bytes.len - cursor) return error.Corrupt;
                return .{ .bytes = try alloc.dupe(u8, self.bytes[cursor..][0..length]) };
            },
            0x5 => {
                const length = try self.count(&cursor, info);
                if (length > self.bytes.len - cursor) return error.Corrupt;
                return .{ .string = try alloc.dupe(u8, self.bytes[cursor..][0..length]) };
            },
            0x6 => {
                const length = try self.count(&cursor, info);
                if (length > (self.bytes.len - cursor) / 2) return error.Corrupt;
                return .{ .string = try decodeUtf16(alloc, self.bytes[cursor..][0 .. length * 2]) };
            },
            0x8 => {
                const width = @as(usize, info) + 1;
                if (width > 8 or cursor + width > self.bytes.len) return error.Corrupt;
                const number = readUnsigned(self.bytes[cursor..][0..width]);
                return uidValue(alloc, number);
            },
            0xa, 0xc => {
                const length = try self.count(&cursor, info);
                if (length > (self.bytes.len - cursor) / self.ref_size) return error.Corrupt;
                const items = try alloc.alloc(wire.Value, length);
                for (items, 0..) |*slot, position| {
                    const at = cursor + position * self.ref_size;
                    const reference = readUnsigned(self.bytes[at..][0..self.ref_size]);
                    slot.* = try self.object(alloc, reference, depth + 1);
                }
                return wire.arrayOf(alloc, items) catch |err| return parseWireError(err);
            },
            0xd => {
                const length = try self.count(&cursor, info);
                if (length > (self.bytes.len - cursor) / (self.ref_size * 2)) return error.Corrupt;
                const entries = try alloc.alloc(wire.Entry, length);
                for (entries, 0..) |*slot, position| {
                    const key_at = cursor + position * self.ref_size;
                    const key_ref = readUnsigned(self.bytes[key_at..][0..self.ref_size]);
                    const value_at = cursor + (length + position) * self.ref_size;
                    const value_ref = readUnsigned(self.bytes[value_at..][0..self.ref_size]);
                    const key = try self.object(alloc, key_ref, depth + 1);
                    const key_text = switch (key) {
                        .string => |text| text,
                        else => return error.Corrupt,
                    };
                    slot.* = wire.entry(key_text, try self.object(alloc, value_ref, depth + 1));
                }
                return wire.mapOf(alloc, entries) catch |err| return parseWireError(err);
            },
            else => return error.Corrupt,
        }
    }

    /// The object count of a container: the low nibble, or an inline integer
    /// object that follows the marker.
    fn count(self: *const Binary, cursor: *usize, info: u8) ParseError!usize {
        if (info != 0x0f) return info;
        if (cursor.* >= self.bytes.len) return error.Corrupt;
        const marker = self.bytes[cursor.*];
        if (marker >> 4 != 0x1) return error.Corrupt;
        const length = @as(usize, 1) << @intCast(marker & 0x0f);
        if (length > 8 or cursor.* + 1 + length > self.bytes.len) return error.Corrupt;
        cursor.* += 1;
        const value = readUnsigned(self.bytes[cursor.*..][0..length]);
        cursor.* += length;
        return std.math.cast(usize, value) orelse error.Corrupt;
    }
};

fn readUnsigned(bytes: []const u8) u64 {
    var value: u64 = 0;
    for (bytes) |byte| value = (value << 8) | byte;
    return value;
}

fn readSigned(bytes: []const u8) i128 {
    if (bytes.len == 16) {
        var value: u128 = 0;
        for (bytes) |byte| value = (value << 8) | byte;
        return @bitCast(value);
    }
    const value = readUnsigned(bytes);
    const bits: u7 = @intCast(bytes.len * 8);
    if (bits == 64) return @as(i64, @bitCast(value));
    const shift: u6 = @intCast(64 - bits);
    return @as(i64, @bitCast(value << shift)) >> shift;
}

fn readU32(bytes: *const [4]u8) u32 {
    return std.mem.readInt(u32, bytes, .big);
}

fn readU64(bytes: *const [8]u8) u64 {
    return std.mem.readInt(u64, bytes, .big);
}

fn decodeUtf16(alloc: std.mem.Allocator, bytes: []const u8) ParseError![]const u8 {
    if (bytes.len % 2 != 0) return error.Corrupt;
    const units = try alloc.alloc(u16, bytes.len / 2);
    for (units, 0..) |*unit, index| {
        unit.* = (@as(u16, bytes[index * 2]) << 8) | bytes[index * 2 + 1];
    }
    return std.unicode.utf16LeToUtf8Alloc(alloc, units) catch return error.Corrupt;
}

// --------------------------------------------------------------- unarchive

/// The values an `NSKeyedArchiver` archive holds: its root object, or the
/// named ones when it has no single root. Foundation's collections, strings,
/// data, dates, UUIDs and URLs become plain values; an object of another class
/// is a map of its fields with the class name under `$class`. `null` when
/// `archive` is no such archive.
pub fn unarchive(alloc: std.mem.Allocator, archive: wire.Value) sdk.Error!?wire.Value {
    _ = archive.getString("$archiver") orelse return null;
    const objects = switch (archive.get("$objects") orelse return null) {
        .array => |items| items,
        else => return null,
    };
    const top = switch (archive.get("$top") orelse return null) {
        .map => |entries| entries,
        else => return null,
    };
    var graph = Graph{ .alloc = alloc, .objects = objects };
    if (top.len == 1) return try graph.resolve(top[0].value);
    const entries = try alloc.alloc(wire.Entry, top.len);
    for (top, entries) |pair, *slot| {
        slot.* = wire.entry(pair.key, try graph.resolve(pair.value));
    }
    return wire.mapOf(alloc, entries) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => sdk.fail("PROTOCOL_ERROR", "an archive value is not encodable"),
    };
}

const Graph = struct {
    alloc: std.mem.Allocator,
    objects: []const wire.Value,
    open: std.AutoHashMapUnmanaged(u64, void) = .empty,
    resolved: usize = 0,

    fn resolve(self: *Graph, value: wire.Value) sdk.Error!wire.Value {
        const id = uid(value) orelse return switch (value) {
            .array => |items| blk: {
                const resolved = try self.alloc.alloc(wire.Value, items.len);
                for (items, resolved) |item, *slot| slot.* = try self.resolve(item);
                break :blk wire.arrayOf(self.alloc, resolved) catch |err| return encodeError(err);
            },
            else => value,
        };
        const object = self.objectAt(id) orelse return .nil;
        if (self.open.contains(id) or self.open.count() == MAX_DEPTH or self.resolved == MAX_OBJECTS) {
            return .nil;
        }
        try self.open.put(self.alloc, id, {});
        defer _ = self.open.remove(id);
        self.resolved += 1;
        return switch (object) {
            .string => |text| if (std.mem.eql(u8, text, "$null")) .nil else object,
            .map => try self.instance(object),
            else => object,
        };
    }

    fn objectAt(self: *const Graph, id: u64) ?wire.Value {
        const index = std.math.cast(usize, id) orelse return null;
        if (index >= self.objects.len) return null;
        return self.objects[index];
    }

    fn instance(self: *Graph, object: wire.Value) sdk.Error!wire.Value {
        const class_name = blk: {
            const reference = object.get("$class") orelse break :blk "";
            const id = uid(reference) orelse break :blk "";
            const class_object = self.objectAt(id) orelse break :blk "";
            break :blk class_object.getString("$classname") orelse "";
        };
        if (object.get("NS.keys")) |keys_value| {
            if (object.get("NS.objects")) |items_value| {
                const keys = switch (keys_value) {
                    .array => |items| items,
                    else => &.{},
                };
                const items = switch (items_value) {
                    .array => |values| values,
                    else => &.{},
                };
                if (keys.len == items.len) {
                    const entries = try self.alloc.alloc(wire.Entry, keys.len);
                    for (keys, items, entries) |key, item, *slot| {
                        const key_value = try self.resolve(key);
                        const key_text = switch (key_value) {
                            .string => |text| text,
                            else => "",
                        };
                        slot.* = wire.entry(key_text, try self.resolve(item));
                    }
                    return wire.mapOf(self.alloc, entries) catch |err| return encodeError(err);
                }
            }
        }
        if (object.get("NS.objects")) |items| return self.resolve(items);
        for ([_][]const u8{ "NS.string", "NS.bytes", "NS.data" }) |name| {
            if (object.get(name)) |content| return self.resolve(content);
        }
        if (object.getFloat("NS.time")) |seconds| {
            const stamp = time.Conversion.mac_absolute.read(.{ .float = seconds }) orelse
                return .nil;
            const formatted = time.Zone.utc.formatRfc3339(stamp, .{}) orelse return .nil;
            return .{ .string = try self.alloc.dupe(u8, formatted.asStr()) };
        }
        if (object.get("NS.uuidbytes")) |bytes_value| {
            const bytes = switch (bytes_value) {
                .bytes => |data| data,
                else => &.{},
            };
            const text = try uuidText(self.alloc, bytes) orelse return .nil;
            return .{ .string = text };
        }
        if (object.get("NS.relative")) |relative_value| {
            const base = if (object.get("NS.base")) |base_value| try self.resolve(base_value) else .nil;
            const relative = try self.resolve(relative_value);
            const base_text = switch (base) {
                .string => |text| text,
                else => "",
            };
            const relative_text = switch (relative) {
                .string => |text| text,
                else => "",
            };
            if (base_text.len != 0 and relative_text.len != 0) {
                return .{ .string = try std.fmt.allocPrint(self.alloc, "{s}{s}", .{
                    base_text,
                    relative_text,
                }) };
            }
            return relative;
        }
        var entries: std.ArrayList(wire.Entry) = .empty;
        for (switch (object) {
            .map => |fields| fields,
            else => &.{},
        }) |field| {
            if (std.mem.eql(u8, field.key, "$class")) continue;
            try entries.append(self.alloc, wire.entry(field.key, try self.resolve(field.value)));
        }
        if (class_name.len != 0) {
            try entries.append(self.alloc, wire.entry("$class", .{ .string = class_name }));
        }
        return wire.mapOf(self.alloc, entries.items) catch |err| return encodeError(err);
    }
};

fn uid(value: wire.Value) ?u64 {
    const entries = switch (value) {
        .map => |items| items,
        else => return null,
    };
    if (entries.len != 1 or !std.mem.eql(u8, entries[0].key, UID)) return null;
    return switch (entries[0].value) {
        .uint => |number| number,
        .int => |number| if (number >= 0) @intCast(number) else null,
        else => null,
    };
}

/// The text form of a 16-byte UUID.
pub fn uuidText(alloc: std.mem.Allocator, bytes: []const u8) sdk.Error!?[]const u8 {
    if (bytes.len != 16) return null;
    var out: std.ArrayList(u8) = .empty;
    for (bytes, 0..) |byte, index| {
        if (index == 4 or index == 6 or index == 8 or index == 10) {
            try out.append(alloc, '-');
        }
        try out.appendSlice(alloc, std.fmt.allocPrint(alloc, "{X:0>2}", .{byte}) catch
            return error.OutOfMemory);
    }
    const text: []const u8 = try out.toOwnedSlice(alloc);
    return text;
}

fn encodeError(err: wire.Error) sdk.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => sdk.fail("PROTOCOL_ERROR", "an archive value is not encodable"),
    };
}

const testing = std.testing;

test "XML property lists become maps, dates, data and numbers" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ++
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" " ++
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">" ++
        "<plist version=\"1.0\"><dict>" ++
        "<key>when</key><date>2023-11-14T22:13:20Z</date>" ++
        "<key>n</key><integer>42</integer>" ++
        "<key>data</key><data>aGk=</data>" ++
        "<key>list</key><array><string>x &amp; y</string><true/></array>" ++
        "</dict></plist>";
    const parsed = try parse(alloc, xml);
    try testing.expectEqualStrings("2023-11-14T22:13:20Z", parsed.getString("when").?);
    try testing.expectEqual(@as(u64, 42), parsed.getUint("n").?);
    try testing.expectEqualSlices(u8, "hi", parsed.get("data").?.bytes);
    const list = parsed.get("list").?.array;
    try testing.expectEqual(@as(usize, 2), list.len);
    try testing.expectEqualStrings("x & y", list[0].string);
    try testing.expect(list[1].boolean);
}

test "binary property lists read arrays, integers and strings" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const bytes =
        "bplist00" ++
        "\xA3\x01\x02\x03" ++
        "\x09" ++
        "\x10\x2A" ++
        "\x52hi" ++
        "\x08\x0C\x0D\x0F" ++
        "\x00\x00\x00\x00\x00\x00" ++
        "\x01\x01" ++
        "\x00\x00\x00\x00\x00\x00\x00\x04" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x12";
    const parsed = try parse(alloc, bytes);
    try testing.expectEqual(@as(usize, 3), parsed.array.len);
    try testing.expect(parsed.array[0].boolean);
    try testing.expectEqual(@as(u64, 42), parsed.array[1].uint);
    try testing.expectEqualStrings("hi", parsed.array[2].string);
}

test "archives resolve to the values they hold" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const reference = struct {
        fn make(allocator: std.mem.Allocator, id: u64) !wire.Value {
            return wire.mapOf(allocator, &.{wire.entry(UID, .{ .uint = id })});
        }
    }.make;
    const class = struct {
        fn make(allocator: std.mem.Allocator, name: []const u8) !wire.Value {
            return wire.mapOf(allocator, &.{wire.entry("$classname", .{ .string = name })});
        }
    }.make;
    const list = struct {
        fn make(allocator: std.mem.Allocator, ids: []const u64) !wire.Value {
            const items = try allocator.alloc(wire.Value, ids.len);
            for (ids, items) |id, *slot| slot.* = try reference(allocator, id);
            return wire.arrayOf(allocator, items);
        }
    }.make;
    const object = struct {
        fn make(allocator: std.mem.Allocator, entries: []const wire.Entry) !wire.Value {
            return wire.mapOf(allocator, entries);
        }
    }.make;

    var objects: [13]wire.Value = undefined;
    objects[0] = .{ .string = "$null" };
    objects[1] = try object(alloc, &.{
        wire.entry("NS.keys", try list(alloc, &.{ 2, 3, 4, 5 })),
        wire.entry("NS.objects", try list(alloc, &.{ 6, 7, 8, 0 })),
        wire.entry("$class", try reference(alloc, 9)),
    });
    objects[2] = .{ .string = "names" };
    objects[3] = .{ .string = "when" };
    objects[4] = .{ .string = "owner" };
    objects[5] = .{ .string = "nothing" };
    objects[6] = try object(alloc, &.{
        wire.entry("NS.objects", try list(alloc, &.{ 2, 2 })),
        wire.entry("$class", try reference(alloc, 10)),
    });
    objects[7] = try object(alloc, &.{
        wire.entry("NS.time", .{ .float = 721_692_800.0 }),
        wire.entry("$class", try reference(alloc, 11)),
    });
    objects[8] = try object(alloc, &.{
        wire.entry("age", .{ .uint = 7 }),
        wire.entry("parent", try reference(alloc, 1)),
        wire.entry("$class", try reference(alloc, 12)),
    });
    objects[9] = try class(alloc, "NSMutableDictionary");
    objects[10] = try class(alloc, "NSArray");
    objects[11] = try class(alloc, "NSDate");
    objects[12] = try class(alloc, "Person");

    const archive = try object(alloc, &.{
        wire.entry("$version", .{ .uint = 100_000 }),
        wire.entry("$archiver", .{ .string = "NSKeyedArchiver" }),
        wire.entry("$top", try object(alloc, &.{wire.entry("root", try reference(alloc, 1))})),
        wire.entry("$objects", try wire.arrayOf(alloc, &objects)),
    });
    const value = (try unarchive(alloc, archive)).?;
    const names = value.get("names").?.array;
    try testing.expectEqual(@as(usize, 2), names.len);
    try testing.expectEqualStrings("names", names[1].string);
    try testing.expectEqualStrings("2023-11-14T22:13:20Z", value.getString("when").?);
    const owner = value.get("owner").?;
    try testing.expectEqual(@as(u64, 7), owner.getUint("age").?);
    try testing.expect(switch (owner.get("parent").?) {
        .nil => true,
        else => false,
    });
    try testing.expectEqualStrings("Person", owner.getString("$class").?);
    try testing.expect(switch (value.get("nothing").?) {
        .nil => true,
        else => false,
    });
    const uuid_bytes: [16]u8 = @splat(0xab);
    try testing.expectEqualStrings(
        "ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB",
        (try uuidText(alloc, &uuid_bytes)).?,
    );
}
