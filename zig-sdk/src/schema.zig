//! Record schemas: the typed shape of the records an analyzer emits.
//!
//! A plugin registers one `RecordSchema` per record type. The host stores
//! records in typed tables built from the schema, renders columns by
//! `FieldKind`, projects timestamp fields with a timeline role into the case
//! timeline and keeps the schema next to the stored rows, so results stay
//! readable without the plugin. Both sides validate with the functions of this
//! module, and `schemaHash` must match the host's own hash of the same
//! schemas byte for byte.
//!
//! Everything here is plain data: build schemas with the `RecordSchema`
//! builders and hand the result to `Plugin.recordSchema`.

const std = @import("std");

const icon = @import("icon.zig");
const sdk = @import("error.zig");
const wire = @import("wire.zig");

/// Errors of the schema codec ([toValue], [schemaHash]): the protocol boundary
/// reports wire failures as faults instead of leaking the MessagePack error
/// set into every caller.
pub const Error = sdk.Error;

/// Errors of [RecordSchema.validate] and [validateValue]: the schema or a
/// value is malformed.
pub const ValidateError = error{ InvalidSchema, OutOfMemory };

/// Most fields one record type may declare.
pub const MAX_FIELDS: usize = 128;
/// Longest text-like value (text, path, hash, ip, enum, title, ...).
pub const MAX_TEXT_BYTES: usize = 256 * 1024;
/// Most items of a `list` value.
pub const MAX_LIST_ITEMS: usize = 4096;
/// Deepest nesting of a `json` value.
pub const MAX_JSON_DEPTH: usize = 8;
/// Most scalar and container entries of one `json` value.
pub const MAX_JSON_ENTRIES: usize = 4096;
/// Most record types one plugin may register.
pub const MAX_RECORD_TYPES: usize = 256;
/// Most key fields one `ref` value names.
pub const MAX_REF_KEYS: usize = 16;
/// Longest rendered title.
pub const MAX_TITLE_BYTES: usize = 1024;

/// How a field value is stored, rendered, sorted and searched.
pub const FieldKind = enum {
    /// UTF-8 text.
    text,
    /// Signed or unsigned 64-bit integer.
    int,
    /// Finite floating-point number.
    float,
    boolean,
    /// RFC 3339 with an offset (2024-01-02T03:04:05Z), or a local time
    /// without offset (2024-01-02T03:04:05) when the time zone is unknown.
    timestamp,
    /// A byte count (non-negative integer).
    size,
    /// Seconds (non-negative number).
    duration,
    /// A file system path as recorded by the evidence.
    path,
    /// A digest or other hexadecimal identifier.
    hash,
    /// An IPv4 / IPv6 address (or host name where the source mixes both).
    ip,
    /// One of the declared choices.
    enumeration,
    /// A list of text values.
    list,
    /// Structured data without a fixed shape.
    json,
    /// Another record, named by its key fields: `{ <field id>: value, ... }`.
    reference,
    /// A file (or a byte range of one) in the evidence: `{ root, path, ... }`.
    file,
    /// Bytes this run uploaded through `run.blob`: `{ blob, mime }`.
    blob,
    /// A position in degrees: `{ lat, lon, accuracy? }`.
    geo,
    /// An address with a scheme (`https:`, `file:`, ...).
    url,

    /// The protocol name of this kind (size, enum, ...).
    pub fn as_str(self: FieldKind) []const u8 {
        return switch (self) {
            .text => "text",
            .int => "int",
            .float => "float",
            .boolean => "bool",
            .timestamp => "timestamp",
            .size => "size",
            .duration => "duration",
            .path => "path",
            .hash => "hash",
            .ip => "ip",
            .enumeration => "enum",
            .list => "list",
            .json => "json",
            .reference => "ref",
            .file => "file",
            .blob => "blob",
            .geo => "geo",
            .url => "url",
        };
    }

    /// Whether keyword search looks into values of this kind.
    pub fn searchable(self: FieldKind) bool {
        return switch (self) {
            .text, .path, .hash, .ip, .enumeration, .list, .url => true,
            .int, .float, .boolean, .timestamp, .size, .duration, .json, .reference, .file, .blob, .geo => false,
        };
    }

    /// Whether values of this kind are maps stored as JSON text (`ref`,
    /// `file`, `geo`).
    pub fn isStructured(self: FieldKind) bool {
        return switch (self) {
            .reference, .file, .geo => true,
            else => false,
        };
    }
};

/// One choice of an `enum` field.
pub const Choice = struct {
    id: []const u8,
    label: []const u8,
};

/// One field of a record type.
pub const Field = struct {
    id: []const u8,
    /// Default (Chinese) label; translations live in the package locales.
    label: []const u8,
    kind: FieldKind,
    /// Identifies the record together with the other key fields; key fields
    /// form the default title and get an index.
    key: bool = false,
    /// Kept in the record but not shown as a table column by default; the
    /// user can show it in the table's column chooser.
    hidden: bool = false,
    /// Timeline role (login, modified, ...) of a timestamp field; such
    /// fields are projected into the case timeline.
    timeline: ?[]const u8 = null,
    choices: []const Choice = &.{},
    /// The record type a `ref` field points to.
    references: ?[]const u8 = null,

    pub fn new(id: []const u8, label: []const u8, kind: FieldKind) Field {
        return .{ .id = id, .label = label, .kind = kind };
    }

    /// Marks this field as part of the record identity.
    pub fn asKey(self: Field) Field {
        var field = self;
        field.key = true;
        return field;
    }

    /// Hides this field from result tables.
    pub fn asHidden(self: Field) Field {
        var field = self;
        field.hidden = true;
        return field;
    }

    /// Gives a timestamp field a timeline role.
    pub fn withTimeline(self: Field, role: []const u8) Field {
        var field = self;
        field.timeline = role;
        return field;
    }

    /// Declares the choices of an `enum` field.
    pub fn withChoices(self: Field, choices: []const Choice) Field {
        var field = self;
        field.choices = choices;
        return field;
    }

    /// Names the record type a `ref` field points to.
    pub fn withReferences(self: Field, record_type: []const u8) Field {
        var field = self;
        field.references = record_type;
        return field;
    }
};

/// A conversation: each record is one message bubble. `body` is the message
/// text; the time, the sender and the direction head the bubble when declared.
/// Visible fields without a role are shown under the bubble, so the view loses
/// no data.
pub const MessageLayout = struct {
    /// The message text (a `text` field).
    body: []const u8,
    /// When the message was sent or received (a `timestamp` field).
    time: ?[]const u8 = null,
    /// Who sent it: a number, an account or a name (a `text` or `enum` field).
    sender: ?[]const u8 = null,
    /// True for messages the evidence's owner sent (a `boolean` field); they
    /// sit on the other side of the conversation.
    outgoing: ?[]const u8 = null,

    pub fn new(body: []const u8) MessageLayout {
        return .{ .body = body };
    }

    pub fn withTime(self: MessageLayout, time: []const u8) MessageLayout {
        var layout = self;
        layout.time = time;
        return layout;
    }

    pub fn withSender(self: MessageLayout, sender: []const u8) MessageLayout {
        var layout = self;
        layout.sender = sender;
        return layout;
    }

    pub fn withOutgoing(self: MessageLayout, outgoing: []const u8) MessageLayout {
        var layout = self;
        layout.outgoing = outgoing;
        return layout;
    }

    /// Names a visible field of the right kind once; the direction may be a
    /// hidden flag.
    fn valid(self: MessageLayout, fields: []const Field) bool {
        const roles = [_]struct { id: ?[]const u8, kinds: []const FieldKind, hidden: bool }{
            .{ .id = self.body, .kinds = &.{.text}, .hidden = false },
            .{ .id = self.time, .kinds = &.{.timestamp}, .hidden = false },
            .{ .id = self.sender, .kinds = &.{ .text, .enumeration }, .hidden = false },
            .{ .id = self.outgoing, .kinds = &.{.boolean}, .hidden = true },
        };
        var used: [MAX_FIELDS]bool = @splat(false);
        for (roles) |role| {
            const id = role.id orelse continue;
            const index = for (fields, 0..) |field, position| {
                if (std.mem.eql(u8, field.id, id)) break position;
            } else return false;
            const field = fields[index];
            if (!role.hidden and field.hidden) return false;
            var kind_ok = false;
            for (role.kinds) |kind| {
                if (field.kind == kind) kind_ok = true;
            }
            if (!kind_ok) return false;
            if (used[index]) return false;
            used[index] = true;
        }
        return true;
    }
};

/// A media view: the table shows thumbnails of `field`, and the detail view
/// shows or plays the bytes. `field` must be a `file` or `blob` field;
/// `caption` names the visible text field shown under the thumbnail.
pub const MediaLayout = struct {
    field: []const u8,
    caption: ?[]const u8 = null,

    pub fn new(field: []const u8) MediaLayout {
        return .{ .field = field };
    }

    pub fn withCaption(self: MediaLayout, caption: []const u8) MediaLayout {
        var layout = self;
        layout.caption = caption;
        return layout;
    }

    fn valid(self: MediaLayout, fields: []const Field) bool {
        const index = for (fields, 0..) |field, position| {
            if (std.mem.eql(u8, field.id, self.field)) break position;
        } else return false;
        if (fields[index].hidden) return false;
        if (fields[index].kind != .file and fields[index].kind != .blob) return false;
        if (self.caption) |caption| {
            const caption_index = for (fields, 0..) |field, position| {
                if (std.mem.eql(u8, field.id, caption)) break position;
            } else return false;
            if (fields[caption_index].kind != .text) return false;
            if (fields[caption_index].hidden) return false;
            if (caption_index == index) return false;
        }
        return true;
    }
};

/// A vertical property list instead of the default record table. Each record
/// contributes one named value; optional secondary text (for example an
/// original key) sits below its label. Every visible field must have exactly
/// one role so the view loses no data.
pub const PropertyLayout = struct {
    value: []const u8,
    label: ?[]const u8 = null,
    secondary: ?[]const u8 = null,

    pub fn new(value: []const u8) PropertyLayout {
        return .{ .value = value };
    }

    pub fn withLabel(self: PropertyLayout, label: []const u8) PropertyLayout {
        var layout = self;
        layout.label = label;
        return layout;
    }

    pub fn withSecondary(self: PropertyLayout, secondary: []const u8) PropertyLayout {
        var layout = self;
        layout.secondary = secondary;
        return layout;
    }
};

/// One role of a semantic trait.
pub const TraitRole = struct {
    name: []const u8,
    required: bool,
    kinds: []const FieldKind,
};

/// A semantic trait the SDK defines.
pub const TraitDefinition = struct {
    name: []const u8,
    roles: []const TraitRole,
};

const IDENTIFIER_KINDS = [_]FieldKind{ .text, .hash, .enumeration, .int, .path, .ip };
const TEXT_KINDS = [_]FieldKind{.text};
const TIME_KINDS = [_]FieldKind{.timestamp};

/// Every trait, in the order views list them. `message` is declared through
/// the record's messages layout, not through a trait entry.
pub const TRAITS = [_]TraitDefinition{
    .{ .name = "message", .roles = &.{
        .{ .name = "body", .required = true, .kinds = &TEXT_KINDS },
        .{ .name = "time", .required = false, .kinds = &TIME_KINDS },
        .{ .name = "sender", .required = false, .kinds = &.{ .text, .enumeration } },
        .{ .name = "outgoing", .required = false, .kinds = &.{.boolean} },
    } },
    .{ .name = "account", .roles = &.{
        .{ .name = "id", .required = true, .kinds = &IDENTIFIER_KINDS },
        .{ .name = "name", .required = false, .kinds = &TEXT_KINDS },
    } },
    .{ .name = "contact", .roles = &.{
        .{ .name = "id", .required = true, .kinds = &IDENTIFIER_KINDS },
        .{ .name = "name", .required = false, .kinds = &TEXT_KINDS },
        .{ .name = "account", .required = false, .kinds = &IDENTIFIER_KINDS },
    } },
    .{ .name = "location", .roles = &.{
        .{ .name = "position", .required = true, .kinds = &.{.geo} },
        .{ .name = "time", .required = false, .kinds = &TIME_KINDS },
    } },
    .{ .name = "web_visit", .roles = &.{
        .{ .name = "url", .required = true, .kinds = &.{.url} },
        .{ .name = "title", .required = false, .kinds = &TEXT_KINDS },
        .{ .name = "time", .required = false, .kinds = &TIME_KINDS },
    } },
    .{ .name = "call", .roles = &.{
        .{ .name = "party", .required = true, .kinds = &IDENTIFIER_KINDS },
        .{ .name = "time", .required = false, .kinds = &TIME_KINDS },
        .{ .name = "duration", .required = false, .kinds = &.{.duration} },
        .{ .name = "direction", .required = false, .kinds = &.{ .enumeration, .text, .boolean } },
    } },
};

/// The trait with `name`, if the SDK defines it.
pub fn traitDefinition(name: []const u8) ?*const TraitDefinition {
    for (&TRAITS) |*definition| {
        if (std.mem.eql(u8, definition.name, name)) return definition;
    }
    return null;
}

/// One role -> field mapping of a trait a record implements.
pub const TraitRoleRef = struct {
    role: []const u8,
    field: []const u8,
};

/// A semantic trait a record type takes on: trait name and its role map.
pub const Trait = struct {
    name: []const u8,
    roles: []const TraitRoleRef,
};

/// Checks declared traits against the definitions and the fields.
fn validateTraits(traits: []const Trait, fields: []const Field) ValidateError!void {
    for (traits, 0..) |trait, index| {
        if (std.mem.eql(u8, trait.name, "message")) return error.InvalidSchema;
        const definition = traitDefinition(trait.name) orelse return error.InvalidSchema;
        for (traits[0..index]) |earlier| {
            if (std.mem.eql(u8, earlier.name, trait.name)) return error.InvalidSchema;
        }
        for (trait.roles, 0..) |mapping, role_index| {
            const role = for (definition.roles) |candidate| {
                if (std.mem.eql(u8, candidate.name, mapping.role)) break candidate;
            } else return error.InvalidSchema;
            const field = for (fields) |candidate| {
                if (std.mem.eql(u8, candidate.id, mapping.field)) break candidate;
            } else return error.InvalidSchema;
            var kind_ok = false;
            for (role.kinds) |kind| {
                if (field.kind == kind) kind_ok = true;
            }
            if (!kind_ok) return error.InvalidSchema;
            for (trait.roles[0..role_index]) |earlier| {
                if (std.mem.eql(u8, earlier.role, mapping.role)) return error.InvalidSchema;
            }
        }
        for (definition.roles) |role| {
            if (!role.required) continue;
            var found = false;
            for (trait.roles) |mapping| {
                if (std.mem.eql(u8, mapping.role, role.name)) found = true;
            }
            if (!found) return error.InvalidSchema;
        }
    }
}

/// The shape of one record type.
pub const RecordSchema = struct {
    /// Namespaced lowercase type (linux.login).
    record_type: []const u8,
    /// Default (Chinese) label of the result item.
    label: []const u8,
    /// Title template over field ids ({user} @ {terminal}); the key fields
    /// joined with " · " when absent.
    title: ?[]const u8 = null,
    /// Display group of the result item; the analyzer category when absent.
    category: ?[]const u8 = null,
    /// The result item's icon: an SVG document embedded in the library (see
    /// [icon]). Every record type a plugin registers carries one; the field is
    /// optional so a schema without one still validates on its own.
    icon: ?[]const u8 = null,
    /// A vertical list of properties instead of the default record table.
    properties: ?PropertyLayout = null,
    /// A conversation of message bubbles instead of the default record table.
    messages: ?MessageLayout = null,
    /// A thumbnail/player field instead of the plain cell.
    media: ?MediaLayout = null,
    /// Semantic traits besides `message`: trait name and its role map.
    traits: []const Trait = &.{},
    /// A field whose values split the result item into sub-items of the result
    /// tree (a mail folder, a calendar, an account).
    group: ?[]const u8 = null,
    /// A `boolean` field that is true for records recovered as deleted; the
    /// result tree counts them and the table marks them.
    deleted: ?[]const u8 = null,
    fields: []const Field,

    pub fn new(record_type: []const u8, label: []const u8, fields: []const Field) RecordSchema {
        return .{ .record_type = record_type, .label = label, .fields = fields };
    }

    pub fn withTitle(self: RecordSchema, template: []const u8) RecordSchema {
        var schema = self;
        schema.title = template;
        return schema;
    }

    pub fn withCategory(self: RecordSchema, category: []const u8) RecordSchema {
        var schema = self;
        schema.category = category;
        return schema;
    }

    pub fn withProperties(self: RecordSchema, layout: PropertyLayout) RecordSchema {
        var schema = self;
        schema.properties = layout;
        return schema;
    }

    /// Sets the result item's icon, an SVG document compiled into the library
    /// (`@embedFile("icons/<name>.svg")`); see [icon] for what the document
    /// may contain.
    pub fn withIcon(self: RecordSchema, svg: []const u8) RecordSchema {
        var schema = self;
        schema.icon = svg;
        return schema;
    }

    /// Shows the records as a conversation ([MessageLayout]).
    pub fn withMessages(self: RecordSchema, layout: MessageLayout) RecordSchema {
        var schema = self;
        schema.messages = layout;
        return schema;
    }

    /// Shows `layout.field` as a thumbnail and in the detail view.
    pub fn withMedia(self: RecordSchema, layout: MediaLayout) RecordSchema {
        var schema = self;
        schema.media = layout;
        return schema;
    }

    /// Splits the result item into sub-items by the values of `id`.
    pub fn withGroup(self: RecordSchema, id: []const u8) RecordSchema {
        var schema = self;
        schema.group = id;
        return schema;
    }

    /// Marks the records whose boolean field `id` is true as deleted.
    pub fn withDeleted(self: RecordSchema, id: []const u8) RecordSchema {
        var schema = self;
        schema.deleted = id;
        return schema;
    }

    /// Declares the semantic traits (`account`, `contact`, `location`,
    /// `web_visit`, `call`) the type implements and their role maps:
    ///
    ///     .withTraits(&.{.{ .name = "account", .roles = &.{
    ///         .{ .role = "id", .field = "wxid" },
    ///         .{ .role = "name", .field = "nickname" },
    ///     }}})
    pub fn withTraits(self: RecordSchema, traits: []const Trait) RecordSchema {
        var schema = self;
        schema.traits = traits;
        return schema;
    }

    /// Alias of [withTraits], matching the Rust builder's name.
    pub fn implements(self: RecordSchema, traits: []const Trait) RecordSchema {
        return self.withTraits(traits);
    }

    /// The traits this type implements, `message` included when it has a
    /// messages layout.
    pub fn implementedTraits(self: RecordSchema, alloc: std.mem.Allocator) ![]const []const u8 {
        var names: std.ArrayList([]const u8) = .empty;
        if (self.messages != null) try names.append(alloc, "message");
        for (self.traits) |trait| try names.append(alloc, trait.name);
        return names.toOwnedSlice(alloc);
    }

    /// The field id that plays `role` of `trait`, when the type implements it.
    pub fn traitRole(self: RecordSchema, trait: []const u8, role: []const u8) ?[]const u8 {
        if (std.mem.eql(u8, trait, "message")) {
            const layout = self.messages orelse return null;
            if (std.mem.eql(u8, role, "body")) return layout.body;
            if (std.mem.eql(u8, role, "time")) return layout.time;
            if (std.mem.eql(u8, role, "sender")) return layout.sender;
            if (std.mem.eql(u8, role, "outgoing")) return layout.outgoing;
            return null;
        }
        for (self.traits) |entry| {
            if (!std.mem.eql(u8, entry.name, trait)) continue;
            for (entry.roles) |mapping| {
                if (std.mem.eql(u8, mapping.role, role)) return mapping.field;
            }
        }
        return null;
    }

    /// Position of field `id`, or null when the type has no such field.
    pub fn fieldIndex(self: RecordSchema, id: []const u8) ?usize {
        for (self.fields, 0..) |field, index| {
            if (std.mem.eql(u8, field.id, id)) return index;
        }
        return null;
    }

    /// Checks identifiers, limits and the title template.
    pub fn validate(self: RecordSchema) ValidateError!void {
        if (!validRecordType(self.record_type)) return error.InvalidSchema;
        if (!validLabel(self.label)) return error.InvalidSchema;
        if (self.category) |category| {
            if (!validIdentifier(category)) return error.InvalidSchema;
        }
        if (self.fields.len == 0 or self.fields.len > MAX_FIELDS) return error.InvalidSchema;
        for (self.fields, 0..) |field, index| {
            if (!validIdentifier(field.id)) return error.InvalidSchema;
            if (!validLabel(field.label)) return error.InvalidSchema;
            for (self.fields[0..index]) |earlier| {
                if (std.mem.eql(u8, earlier.id, field.id)) return error.InvalidSchema;
            }
            if (field.timeline) |role| {
                if (!validIdentifier(role)) return error.InvalidSchema;
                if (field.kind != .timestamp) return error.InvalidSchema;
            }
            if (field.choices.len != 0) {
                if (field.kind != .enumeration) return error.InvalidSchema;
                for (field.choices, 0..) |choice, choice_index| {
                    if (!validIdentifier(choice.id)) return error.InvalidSchema;
                    if (!validLabel(choice.label)) return error.InvalidSchema;
                    for (field.choices[0..choice_index]) |earlier| {
                        if (std.mem.eql(u8, earlier.id, choice.id)) return error.InvalidSchema;
                    }
                }
            }
            if (field.references) |target| {
                if (field.kind != .reference) return error.InvalidSchema;
                if (!validRecordType(target)) return error.InvalidSchema;
            } else if (field.kind == .reference) {
                return error.InvalidSchema;
            }
        }
        if (self.properties) |layout| {
            if (!self.validLayout(layout)) return error.InvalidSchema;
        }
        if (self.icon) |svg| {
            icon.validate(svg) catch return error.InvalidSchema;
        }
        if (self.messages) |layout| {
            if (!layout.valid(self.fields)) return error.InvalidSchema;
        }
        if (self.media) |layout| {
            if (!layout.valid(self.fields)) return error.InvalidSchema;
        }
        if (self.group) |id| {
            if (!self.validGroup(id)) return error.InvalidSchema;
        }
        if (self.deleted) |id| {
            const index = self.fieldIndex(id) orelse return error.InvalidSchema;
            if (self.fields[index].kind != .boolean) return error.InvalidSchema;
        }
        try validateTraits(self.traits, self.fields);
        if (self.title) |template| {
            if (!self.validTitle(template)) return error.InvalidSchema;
        }
    }

    /// Grouped values are categories, not measurements: no times, sizes,
    /// fractions, lists or JSON, whose cells are not single values.
    fn validGroup(self: RecordSchema, id: []const u8) bool {
        const index = self.fieldIndex(id) orelse return false;
        return switch (self.fields[index].kind) {
            .text, .enumeration, .boolean, .int, .path, .ip, .hash, .url => true,
            .float, .timestamp, .size, .duration, .list, .json, .reference, .file, .blob, .geo => false,
        };
    }

    /// Each role names a visible field, once, and every visible field has a
    /// role.
    fn validLayout(self: RecordSchema, layout: PropertyLayout) bool {
        const roles = [_]?[]const u8{ layout.value, layout.label, layout.secondary };
        var used: [MAX_FIELDS]bool = @splat(false);
        for (roles, 0..) |role, role_index| {
            const id = role orelse continue;
            const index = self.fieldIndex(id) orelse return false;
            if (self.fields[index].hidden) return false;
            for (roles[0..role_index]) |earlier| {
                if (earlier) |other| {
                    if (std.mem.eql(u8, other, id)) return false;
                }
            }
            used[index] = true;
        }
        for (self.fields, 0..) |field, index| {
            if (!field.hidden and !used[index]) return false;
        }
        return true;
    }

    fn validTitle(self: RecordSchema, template: []const u8) bool {
        var rest = template;
        while (std.mem.indexOfScalar(u8, rest, '{')) |start| {
            const after = rest[start + 1 ..];
            if (after.len > 0 and after[0] == '{') {
                rest = after[1..];
                continue;
            }
            const end = std.mem.indexOfScalar(u8, after, '}') orelse return false;
            if (self.fieldIndex(after[0..end]) == null) return false;
            rest = after[end + 1 ..];
        }
        return true;
    }

    /// Checks one record values against this schema.
    pub fn validateValues(self: RecordSchema, values: []const wire.Value) error{ InvalidRecord, OutOfMemory }!void {
        if (values.len != self.fields.len) return error.InvalidRecord;
        for (self.fields, values) |field, value| {
            try validateValue(field, value);
        }
    }

    /// The default title: the title template, else the key fields joined
    /// with " · ", else the first non-empty text field, else the label.
    pub fn renderTitle(self: RecordSchema, alloc: std.mem.Allocator, values: []const wire.Value) ![]const u8 {
        const text = struct {
            fn display(allocator: std.mem.Allocator, schema: RecordSchema, all: []const wire.Value, index: usize) []const u8 {
                if (index >= all.len) return "";
                if (index < schema.fields.len) {
                    const field = schema.fields[index];
                    switch (all[index]) {
                        .string => |found| for (field.choices) |choice| {
                            if (std.mem.eql(u8, choice.id, found)) return choice.label;
                        },
                        else => {},
                    }
                }
                return displayValue(allocator, all[index]) catch "";
            }
        }.display;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(alloc);
        if (self.title) |template| {
            var rest = template;
            while (std.mem.indexOfScalar(u8, rest, '{')) |start| {
                try out.appendSlice(alloc, rest[0..start]);
                const after = rest[start + 1 ..];
                if (after.len > 0 and after[0] == '{') {
                    try out.append(alloc, '{');
                    rest = after[1..];
                    continue;
                }
                if (std.mem.indexOfScalar(u8, after, '}')) |end| {
                    if (self.fieldIndex(after[0..end])) |index| {
                        const value = text(alloc, self, values, index);
                        // A missing value takes the space before it along.
                        if (value.len == 0 and out.items.len > 0 and out.items[out.items.len - 1] == ' ') {
                            _ = out.pop();
                        }
                        try out.appendSlice(alloc, value);
                    }
                    rest = after[end + 1 ..];
                } else {
                    try out.appendSlice(alloc, rest[start..]);
                    rest = "";
                    break;
                }
            }
            const tail = try std.mem.replaceOwned(u8, alloc, rest, "}}", "}");
            try out.appendSlice(alloc, tail);
        } else {
            var first = true;
            for (self.fields, 0..) |field, index| {
                if (!field.key) continue;
                const value = text(alloc, self, values, index);
                if (value.len == 0) continue;
                if (!first) try out.appendSlice(alloc, " · ");
                first = false;
                try out.appendSlice(alloc, value);
            }
            if (first) {
                for (self.fields, 0..) |field, index| {
                    if (field.kind != .text) continue;
                    const value = text(alloc, self, values, index);
                    if (value.len == 0) continue;
                    try out.appendSlice(alloc, value);
                    break;
                }
            }
        }
        const trimmed = std.mem.trim(u8, out.items, " \t\r\n");
        if (trimmed.len == 0) return self.label;
        return truncate(alloc, trimmed, MAX_TITLE_BYTES);
    }

    /// The protocol encoding of this schema as a MessagePack map.
    pub fn toValue(self: RecordSchema, alloc: std.mem.Allocator) sdk.Error!wire.Value {
        var entries: std.ArrayList(wire.Entry) = .empty;
        try entries.append(alloc, wire.entry("type", .{ .string = self.record_type }));
        try entries.append(alloc, wire.entry("label", .{ .string = self.label }));
        if (self.title) |title| try entries.append(alloc, wire.entry("title", .{ .string = title }));
        if (self.category) |category| try entries.append(alloc, wire.entry("category", .{ .string = category }));
        if (self.icon) |svg| try entries.append(alloc, wire.entry("icon", .{ .string = try icon.canonical(alloc, svg) }));
        if (self.properties) |layout| {
            var layout_entries: std.ArrayList(wire.Entry) = .empty;
            try layout_entries.append(alloc, wire.entry("value", .{ .string = layout.value }));
            if (layout.label) |label| try layout_entries.append(alloc, wire.entry("label", .{ .string = label }));
            if (layout.secondary) |secondary| try layout_entries.append(alloc, wire.entry("secondary", .{ .string = secondary }));
            try entries.append(alloc, wire.entry("properties", try mapOf(alloc, layout_entries.items)));
        }
        if (self.messages) |layout| {
            var layout_entries: std.ArrayList(wire.Entry) = .empty;
            try layout_entries.append(alloc, wire.entry("body", .{ .string = layout.body }));
            if (layout.time) |time| try layout_entries.append(alloc, wire.entry("time", .{ .string = time }));
            if (layout.sender) |sender| try layout_entries.append(alloc, wire.entry("sender", .{ .string = sender }));
            if (layout.outgoing) |outgoing| try layout_entries.append(alloc, wire.entry("outgoing", .{ .string = outgoing }));
            try entries.append(alloc, wire.entry("messages", try mapOf(alloc, layout_entries.items)));
        }
        if (self.group) |group| try entries.append(alloc, wire.entry("group", .{ .string = group }));
        if (self.deleted) |deleted| try entries.append(alloc, wire.entry("deleted", .{ .string = deleted }));
        if (self.media) |layout| {
            var layout_entries: std.ArrayList(wire.Entry) = .empty;
            try layout_entries.append(alloc, wire.entry("field", .{ .string = layout.field }));
            if (layout.caption) |caption| try layout_entries.append(alloc, wire.entry("caption", .{ .string = caption }));
            try entries.append(alloc, wire.entry("media", try mapOf(alloc, layout_entries.items)));
        }
        if (self.traits.len != 0) {
            try entries.append(alloc, wire.entry("traits", try traitsValue(alloc, self.traits)));
        }
        const fields = try alloc.alloc(wire.Value, self.fields.len);
        for (self.fields, 0..) |field, index| fields[index] = try fieldToValue(alloc, field);
        try entries.append(alloc, wire.entry("fields", try arrayOf(alloc, fields)));
        return mapOf(alloc, entries.items);
    }
};

/// The trait map of a schema: trait name -> (role -> field id), both sorted
/// like the Rust SDK's `BTreeMap`.
fn traitsValue(alloc: std.mem.Allocator, traits: []const Trait) sdk.Error!wire.Value {
    const sorted = try alloc.dupe(Trait, traits);
    std.mem.sort(Trait, sorted, {}, struct {
        fn lessThan(_: void, left: Trait, right: Trait) bool {
            return std.mem.order(u8, left.name, right.name) == .lt;
        }
    }.lessThan);
    var entries: std.ArrayList(wire.Entry) = .empty;
    for (sorted) |trait| {
        const roles = try alloc.dupe(TraitRoleRef, trait.roles);
        std.mem.sort(TraitRoleRef, roles, {}, struct {
            fn lessThan(_: void, left: TraitRoleRef, right: TraitRoleRef) bool {
                return std.mem.order(u8, left.role, right.role) == .lt;
            }
        }.lessThan);
        const role_entries = try alloc.alloc(wire.Entry, roles.len);
        for (roles, role_entries) |mapping, *slot| {
            slot.* = wire.entry(mapping.role, wire.str(mapping.field));
        }
        try entries.append(alloc, wire.entry(trait.name, try mapOf(alloc, role_entries)));
    }
    return mapOf(alloc, entries.items);
}

/// `wire.mapOf` with the wire error set mapped to the SDK's: a schema map only
/// fails to build when memory runs out.
fn mapOf(alloc: std.mem.Allocator, entries: []const wire.Entry) sdk.Error!wire.Value {
    return wire.mapOf(alloc, entries) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => sdk.fail("PROTOCOL_ERROR", "schema is not encodable as MessagePack"),
    };
}

/// `wire.arrayOf`, with the same error mapping as [`mapOf`].
fn arrayOf(alloc: std.mem.Allocator, items: []const wire.Value) sdk.Error!wire.Value {
    return wire.arrayOf(alloc, items) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => sdk.fail("PROTOCOL_ERROR", "schema is not encodable as MessagePack"),
    };
}

fn fieldToValue(alloc: std.mem.Allocator, field: Field) sdk.Error!wire.Value {
    var entries: std.ArrayList(wire.Entry) = .empty;
    try entries.append(alloc, wire.entry("id", .{ .string = field.id }));
    try entries.append(alloc, wire.entry("label", .{ .string = field.label }));
    try entries.append(alloc, wire.entry("kind", .{ .string = field.kind.as_str() }));
    if (field.key) try entries.append(alloc, wire.entry("key", .{ .boolean = true }));
    if (field.hidden) try entries.append(alloc, wire.entry("hidden", .{ .boolean = true }));
    if (field.timeline) |role| try entries.append(alloc, wire.entry("timeline", .{ .string = role }));
    if (field.choices.len != 0) {
        const choices = try alloc.alloc(wire.Value, field.choices.len);
        for (field.choices, 0..) |choice, index| {
            choices[index] = try mapOf(alloc, &.{
                wire.entry("id", .{ .string = choice.id }),
                wire.entry("label", .{ .string = choice.label }),
            });
        }
        try entries.append(alloc, wire.entry("choices", try arrayOf(alloc, choices)));
    }
    if (field.references) |target| {
        try entries.append(alloc, wire.entry("references", wire.str(target)));
    }
    return mapOf(alloc, entries.items);
}

/// "fnv1a64:" plus 16 hex digits over the schemas sorted by record type and
/// encoded as a MessagePack array of maps. The host recomputes it from
/// `plugin.hello`; a mismatch means the library and its manifest disagree.
pub fn schemaHash(alloc: std.mem.Allocator, schemas: []const RecordSchema) Error![]const u8 {
    const sorted = try alloc.dupe(RecordSchema, schemas);
    std.mem.sort(RecordSchema, sorted, {}, struct {
        fn lessThan(_: void, left: RecordSchema, right: RecordSchema) bool {
            return std.mem.order(u8, left.record_type, right.record_type) == .lt;
        }
    }.lessThan);
    const values = try alloc.alloc(wire.Value, sorted.len);
    for (sorted, 0..) |schema, index| values[index] = try schema.toValue(alloc);
    const encoded = wire.encode(alloc, .{ .array = values }) catch |err| return codecFault(err);
    var hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (encoded) |byte| {
        hash ^= @as(u64, byte);
        hash = hash *% 0x0000_0100_0000_01b3;
    }
    return std.fmt.allocPrint(alloc, "fnv1a64:{x:0>16}", .{hash}) catch error.OutOfMemory;
}

/// The MessagePack codec never fails for a schema map (it holds only strings,
/// booleans and lists), so a failure here is reported as a protocol fault.
fn codecFault(err: wire.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => sdk.fail("PROTOCOL_ERROR", "the record schema is not encodable as MessagePack"),
    };
}

/// One identifier: 1..=64 bytes, starting with a lowercase letter, then
/// a-z, 0-9 or underscore.
pub fn validIdentifier(value: []const u8) bool {
    if (value.len == 0 or value.len > 64) return false;
    if (value[0] < 'a' or value[0] > 'z') return false;
    for (value) |byte| {
        const ok = (byte >= 'a' and byte <= 'z') or (byte >= '0' and byte <= '9') or byte == '_';
        if (!ok) return false;
    }
    return true;
}

/// A namespaced record type: dot-separated lowercase identifiers.
pub fn validRecordType(value: []const u8) bool {
    if (value.len == 0 or value.len > 128) return false;
    if (std.mem.indexOfScalar(u8, value, '.') == null) return false;
    var parts = std.mem.splitScalar(u8, value, '.');
    while (parts.next()) |part| {
        if (part.len == 0 or part.len > 64) return false;
        for (part) |byte| {
            const ok = (byte >= 'a' and byte <= 'z') or (byte >= '0' and byte <= '9') or byte == '_';
            if (!ok) return false;
        }
    }
    return true;
}

fn validLabel(value: []const u8) bool {
    if (std.mem.trim(u8, value, " \t\r\n").len == 0) return false;
    return value.len <= 256;
}

/// One value checked against its field kind.
pub fn validateValue(field: Field, value: wire.Value) error{ InvalidRecord, OutOfMemory }!void {
    switch (value) {
        .nil => return,
        .string => |text_value| if (text_value.len > MAX_TEXT_BYTES) return error.InvalidRecord,
        else => {},
    }
    switch (field.kind) {
        .text, .path, .hash, .ip => switch (value) {
            .string => {},
            else => return error.InvalidRecord,
        },
        .enumeration => {
            const text_value = switch (value) {
                .string => |text_value| text_value,
                else => return error.InvalidRecord,
            };
            if (field.choices.len != 0) {
                for (field.choices) |choice| {
                    if (std.mem.eql(u8, choice.id, text_value)) return;
                }
                return error.InvalidRecord;
            }
        },
        .int => switch (value) {
            .uint, .int => {},
            else => return error.InvalidRecord,
        },
        .size => switch (value) {
            .uint => {},
            .int => |integer| if (integer < 0) return error.InvalidRecord,
            else => return error.InvalidRecord,
        },
        .float, .duration => {
            const number: f64 = switch (value) {
                .uint => |integer| @floatFromInt(integer),
                .int => |integer| @floatFromInt(integer),
                .float => |float_value| float_value,
                else => return error.InvalidRecord,
            };
            if (!std.math.isFinite(number)) return error.InvalidRecord;
            if (field.kind == .duration and number < 0) return error.InvalidRecord;
        },
        .boolean => switch (value) {
            .boolean => {},
            else => return error.InvalidRecord,
        },
        .timestamp => {
            const text_value = switch (value) {
                .string => |text_value| text_value,
                else => return error.InvalidRecord,
            };
            if (parseTimestamp(text_value) == null) return error.InvalidRecord;
        },
        .list => {
            const items = switch (value) {
                .array => |items| items,
                else => return error.InvalidRecord,
            };
            if (items.len > MAX_LIST_ITEMS) return error.InvalidRecord;
            var total: usize = 0;
            for (items) |item| {
                const text_value = switch (item) {
                    .string => |text_value| text_value,
                    else => return error.InvalidRecord,
                };
                if (text_value.len > MAX_TEXT_BYTES) return error.InvalidRecord;
                total += text_value.len;
            }
            if (total > MAX_TEXT_BYTES) return error.InvalidRecord;
        },
        .json => {
            var entries: usize = 0;
            try validateJson(value, 0, &entries);
        },
        .reference => try validateRef(value),
        .blob => try validateBlob(value),
        .file => try validateFile(value),
        .geo => try validateGeo(value),
        .url => try validateUrl(value),
    }
}

/// A `ref` value: the key field values of the referenced record, as a map of
/// field id to text, integer or boolean.
fn validateRef(value: wire.Value) error{InvalidRecord}!void {
    const entries = switch (value) {
        .map => |items| items,
        else => return error.InvalidRecord,
    };
    if (entries.len == 0 or entries.len > MAX_REF_KEYS) return error.InvalidRecord;
    for (entries, 0..) |item, index| {
        if (!validIdentifier(item.key)) return error.InvalidRecord;
        for (entries[0..index]) |earlier| {
            if (std.mem.eql(u8, earlier.key, item.key)) return error.InvalidRecord;
        }
        switch (item.value) {
            .nil, .boolean, .int, .uint => {},
            .string => |text_value| if (text_value.len > MAX_TEXT_BYTES) return error.InvalidRecord,
            else => return error.InvalidRecord,
        }
    }
}

/// A `geo` value: `lat` / `lon` in degrees, optional `accuracy` in meters.
fn validateGeo(value: wire.Value) error{InvalidRecord}!void {
    const entries = switch (value) {
        .map => |items| items,
        else => return error.InvalidRecord,
    };
    var lat: ?f64 = null;
    var lon: ?f64 = null;
    for (entries, 0..) |item, index| {
        for (entries[0..index]) |earlier| {
            if (std.mem.eql(u8, earlier.key, item.key)) return error.InvalidRecord;
        }
        if (std.mem.eql(u8, item.key, "lat")) {
            lat = valueFloat(item.value) orelse return error.InvalidRecord;
            if (!std.math.isFinite(lat.?) or @abs(lat.?) > 90.0) return error.InvalidRecord;
        } else if (std.mem.eql(u8, item.key, "lon")) {
            lon = valueFloat(item.value) orelse return error.InvalidRecord;
            if (!std.math.isFinite(lon.?) or @abs(lon.?) > 180.0) return error.InvalidRecord;
        } else if (std.mem.eql(u8, item.key, "accuracy")) {
            switch (item.value) {
                .nil => {},
                else => {
                    const accuracy = valueFloat(item.value) orelse return error.InvalidRecord;
                    if (!std.math.isFinite(accuracy) or accuracy < 0.0) return error.InvalidRecord;
                },
            }
        } else {
            return error.InvalidRecord;
        }
    }
    if (lat == null or lon == null) return error.InvalidRecord;
}

/// A `url` value: text that starts with a scheme (`https:`, `file:`, ...).
fn validateUrl(value: wire.Value) error{InvalidRecord}!void {
    const text_value = switch (value) {
        .string => |text_value| text_value,
        else => return error.InvalidRecord,
    };
    if (text_value.len > MAX_TEXT_BYTES) return error.InvalidRecord;
    if (!hasUrlScheme(text_value)) return error.InvalidRecord;
}

fn hasUrlScheme(text_value: []const u8) bool {
    const colon = std.mem.indexOfScalar(u8, text_value, ':') orelse return false;
    if (colon == 0) return false;
    for (text_value[0..colon], 0..) |byte, index| {
        const ok = if (index == 0)
            std.ascii.isAlphabetic(byte)
        else
            std.ascii.isAlphanumeric(byte) or byte == '+' or byte == '-' or byte == '.';
        if (!ok) return false;
    }
    return true;
}

fn valueFloat(value: wire.Value) ?f64 {
    return switch (value) {
        .float => |number| number,
        .uint => |number| @floatFromInt(number),
        .int => |number| @floatFromInt(number),
        else => null,
    };
}

fn validateBlob(value: wire.Value) error{InvalidRecord}!void {
    const entries = switch (value) {
        .map => |items| items,
        else => return error.InvalidRecord,
    };
    var id: ?[]const u8 = null;
    var mime: ?[]const u8 = null;
    for (entries, 0..) |item, index| {
        if (std.mem.eql(u8, item.key, "blob")) {
            id = switch (item.value) {
                .string => |text_value| text_value,
                else => return error.InvalidRecord,
            };
        } else if (std.mem.eql(u8, item.key, "mime")) {
            mime = switch (item.value) {
                .string => |text_value| text_value,
                else => return error.InvalidRecord,
            };
        } else {
            return error.InvalidRecord;
        }
        for (entries[0..index]) |earlier| {
            if (std.mem.eql(u8, earlier.key, item.key)) return error.InvalidRecord;
        }
    }
    if (id == null or id.?.len == 0 or mime == null or mime.?.len == 0) return error.InvalidRecord;
}

fn validateFile(value: wire.Value) error{InvalidRecord}!void {
    const entries = switch (value) {
        .map => |items| items,
        else => return error.InvalidRecord,
    };
    var root: ?[]const u8 = null;
    var path: ?[]const u8 = null;
    for (entries, 0..) |item, index| {
        if (std.mem.eql(u8, item.key, "root")) {
            root = switch (item.value) {
                .string => |text_value| text_value,
                else => return error.InvalidRecord,
            };
        } else if (std.mem.eql(u8, item.key, "path")) {
            path = switch (item.value) {
                .string => |text_value| text_value,
                else => return error.InvalidRecord,
            };
        } else if (std.mem.eql(u8, item.key, "offset") or std.mem.eql(u8, item.key, "length")) {
            switch (item.value) {
                .nil => {},
                .uint => {},
                else => return error.InvalidRecord,
            }
        } else if (std.mem.eql(u8, item.key, "mime") or std.mem.eql(u8, item.key, "node")) {
            switch (item.value) {
                .nil => {},
                .string => {},
                else => return error.InvalidRecord,
            }
        } else {
            return error.InvalidRecord;
        }
        for (entries[0..index]) |earlier| {
            if (std.mem.eql(u8, earlier.key, item.key)) return error.InvalidRecord;
        }
    }
    if (root == null or root.?.len == 0 or path == null or path.?.len == 0) return error.InvalidRecord;
}

fn validateJson(value: wire.Value, depth: usize, entries: *usize) error{ InvalidRecord, OutOfMemory }!void {
    if (depth > MAX_JSON_DEPTH) return error.InvalidRecord;
    entries.* += 1;
    if (entries.* > MAX_JSON_ENTRIES) return error.InvalidRecord;
    switch (value) {
        .nil, .boolean, .int, .uint => {},
        .float => |number| if (!std.math.isFinite(number)) return error.InvalidRecord,
        .string => |text_value| if (text_value.len > MAX_TEXT_BYTES) return error.InvalidRecord,
        .array => |items| for (items) |item| try validateJson(item, depth + 1, entries),
        .map => |pairs| {
            for (pairs, 0..) |pair, index| {
                for (pairs[0..index]) |earlier| {
                    if (std.mem.eql(u8, earlier.key, pair.key)) return error.InvalidRecord;
                }
                try validateJson(pair.value, depth + 1, entries);
            }
        },
        .bytes => return error.InvalidRecord,
    }
}

/// Makes `value` valid for `field`: long texts and lists are cut, anything
/// else the field cannot hold is dropped. Returns what was wrong with the
/// original, `null` for a valid value. A value of another type is a mistake
/// of the analyzer and an error.
pub fn fitValue(
    alloc: std.mem.Allocator,
    field: Field,
    value: *wire.Value,
) error{ InvalidRecord, OutOfMemory }!?[]const u8 {
    validateValue(field, value.*) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidRecord => {
            if (!hasType(field.kind, value.*)) return error.InvalidRecord;
            const problem = unfitProblem(field.kind);
            switch (value.*) {
                .string => |text_value| {
                    const cut = try shortenText(alloc, text_value);
                    const candidate: wire.Value = .{ .string = cut };
                    if (validateValue(field, candidate)) |_| {
                        value.* = candidate;
                    } else |candidate_err| switch (candidate_err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.InvalidRecord => value.* = .nil,
                    }
                },
                .array => |items| {
                    if (field.kind != .list) {
                        value.* = .nil;
                    } else {
                        const cut = try shortenList(alloc, items);
                        const candidate: wire.Value = .{ .array = cut };
                        if (validateValue(field, candidate)) |_| {
                            value.* = candidate;
                        } else |candidate_err| switch (candidate_err) {
                            error.OutOfMemory => return error.OutOfMemory,
                            error.InvalidRecord => value.* = .nil,
                        }
                    }
                },
                else => value.* = .nil,
            }
            return problem;
        },
    };
    return null;
}

/// Whether `value` is of the type values of `kind` have.
fn hasType(kind: FieldKind, value: wire.Value) bool {
    return switch (kind) {
        .text, .path, .hash, .ip, .enumeration, .timestamp => switch (value) {
            .string => true,
            else => false,
        },
        .int, .size => switch (value) {
            .uint, .int => true,
            else => false,
        },
        .float, .duration => switch (value) {
            .uint, .int, .float => true,
            else => false,
        },
        .boolean => switch (value) {
            .boolean => true,
            else => false,
        },
        .list => switch (value) {
            .array => |items| blk: {
                for (items) |item| {
                    switch (item) {
                        .string => {},
                        else => break :blk false,
                    }
                }
                break :blk true;
            },
            else => false,
        },
        .json => true,
        .reference, .file, .blob, .geo => switch (value) {
            .map => true,
            else => false,
        },
        .url => switch (value) {
            .string => true,
            else => false,
        },
    };
}

/// Why a value of this kind did not fit, for the run's `VALUE_UNFIT` warning.
fn unfitProblem(kind: FieldKind) []const u8 {
    return switch (kind) {
        .text, .path, .hash, .ip => "文本超过字段上限",
        .enumeration => "取值不在声明的选项内",
        .timestamp => "不是有效的时间",
        .int => "不是整数",
        .size => "必须是非负整数",
        .float => "不是有限的数值",
        .duration => "必须是非负的秒数",
        .boolean => "不是布尔值",
        .list => "列表超过字段上限",
        .json => "JSON 超过层数、条目或文本上限",
        .reference => "引用的键不完整",
        .file => "文件位置不完整",
        .blob => "blob 引用不完整",
        .geo => "坐标不在有效范围内",
        .url => "不是带 scheme 的地址",
    };
}

/// The start of `text` that fits a field, marked as cut.
fn shortenText(alloc: std.mem.Allocator, text_value: []const u8) error{OutOfMemory}![]const u8 {
    if (text_value.len <= MAX_TEXT_BYTES) return text_value;
    const mark = "…";
    var end = MAX_TEXT_BYTES - mark.len;
    while (end > 0 and (text_value[end] & 0xc0) == 0x80) end -= 1;
    return std.fmt.allocPrint(alloc, "{s}{s}", .{ text_value[0..end], mark });
}

/// The leading items of `items` that fit a field, in order.
fn shortenList(
    alloc: std.mem.Allocator,
    items: []const wire.Value,
) error{OutOfMemory}![]const wire.Value {
    var kept: std.ArrayList(wire.Value) = .empty;
    var total: usize = 0;
    for (items[0..@min(items.len, MAX_LIST_ITEMS)]) |item| {
        const text_value = switch (item) {
            .string => |text_value| text_value,
            else => break,
        };
        if (text_value.len > MAX_TEXT_BYTES - total) break;
        total += text_value.len;
        try kept.append(alloc, item);
    }
    return kept.toOwnedSlice(alloc);
}

/// How a value reads as text (list items joined with ", "); numbers and
/// booleans use their plain decimal form.
pub fn displayValue(alloc: std.mem.Allocator, value: wire.Value) ![]const u8 {
    return switch (value) {
        .nil => "",
        .boolean => |flag| if (flag) "true" else "false",
        .uint => |number| std.fmt.allocPrint(alloc, "{d}", .{number}),
        .int => |number| std.fmt.allocPrint(alloc, "{d}", .{number}),
        .float => |number| std.fmt.allocPrint(alloc, "{d}", .{number}),
        .string => |text_value| text_value,
        .bytes => |data| std.fmt.allocPrint(alloc, "<{d} bytes>", .{data.len}),
        .array => |items| blk: {
            var out: std.ArrayList(u8) = .empty;
            for (items) |item| {
                const text_value = try displayValue(alloc, item);
                if (text_value.len == 0) continue;
                if (out.items.len != 0) try out.appendSlice(alloc, ", ");
                try out.appendSlice(alloc, text_value);
            }
            break :blk out.items;
        },
        .map => |pairs| blk: {
            // A position reads as its coordinates, a file as its path.
            if (value.get("lat")) |latitude| {
                if (value.get("lon")) |longitude| {
                    break :blk try std.fmt.allocPrint(alloc, "{s}, {s}", .{
                        try displayValue(alloc, latitude),
                        try displayValue(alloc, longitude),
                    });
                }
            }
            if (value.get("path")) |path| break :blk try displayValue(alloc, path);
            var out: std.ArrayList(u8) = .empty;
            try out.append(alloc, '{');
            for (pairs, 0..) |pair, index| {
                if (index != 0) try out.appendSlice(alloc, ", ");
                try out.appendSlice(alloc, pair.key);
                try out.appendSlice(alloc, ": ");
                try out.appendSlice(alloc, try displayValue(alloc, pair.value));
            }
            try out.append(alloc, '}');
            break :blk out.items;
        },
    };
}

fn truncate(alloc: std.mem.Allocator, text_value: []const u8, max_bytes: usize) ![]const u8 {
    if (text_value.len <= max_bytes) return text_value;
    var end = max_bytes;
    while (end > 0 and (text_value[end] & 0xc0) == 0x80) end -= 1;
    return std.fmt.allocPrint(alloc, "{s}\u{2026}", .{text_value[0..end]});
}

/// A parsed timestamp: seconds since the Unix epoch (the local wall clock
/// minus the offset), the sub-second part and the offset when known.
pub const ParsedTimestamp = struct {
    epoch_seconds: i64,
    nanos: u32,
    offset_minutes: ?i32,
};

/// Accepts RFC 3339 (2024-01-02T03:04:05Z, +08:00) or a local
/// YYYY-MM-DD[ T]HH:MM:SS[.f] time, which carries no offset.
pub fn parseTimestamp(bytes: []const u8) ?ParsedTimestamp {
    if (bytes.len < 19 or bytes.len > 64) return null;
    if (bytes[4] != '-' or bytes[7] != '-') return null;
    if (bytes[10] != 'T' and bytes[10] != 't' and bytes[10] != ' ') return null;
    if (bytes[13] != ':' or bytes[16] != ':') return null;
    const year = readDigits(bytes[0..4]) orelse return null;
    const month = readDigits(bytes[5..7]) orelse return null;
    const day = readDigits(bytes[8..10]) orelse return null;
    const hour = readDigits(bytes[11..13]) orelse return null;
    const minute = readDigits(bytes[14..16]) orelse return null;
    const second = readDigits(bytes[17..19]) orelse return null;
    if (month < 1 or month > 12) return null;
    if (day == 0 or day > daysInMonth(year, month)) return null;
    if (hour > 23 or minute > 59 or second > 60) return null;
    var position: usize = 19;
    var nanos: u32 = 0;
    if (position < bytes.len and bytes[position] == '.') {
        position += 1;
        const start = position;
        while (position < bytes.len and bytes[position] >= '0' and bytes[position] <= '9') {
            position += 1;
        }
        const digits = position - start;
        if (digits == 0 or digits > 9) return null;
        const fraction = readDigits(bytes[start..position]) orelse return null;
        nanos = fraction * pow10(@intCast(9 - digits));
    }
    var offset_minutes: ?i32 = null;
    if (position < bytes.len) {
        const marker = bytes[position];
        if ((marker == 'Z' or marker == 'z') and position + 1 == bytes.len) {
            offset_minutes = 0;
        } else if ((marker == '+' or marker == '-') and position + 6 == bytes.len) {
            if (bytes[position + 3] != ':') return null;
            const hours = readDigits(bytes[position + 1 .. position + 3]) orelse return null;
            const minutes = readDigits(bytes[position + 4 .. position + 6]) orelse return null;
            if (hours > 23 or minutes > 59) return null;
            const total: i32 = @intCast(hours * 60 + minutes);
            offset_minutes = if (marker == '-') -total else total;
        } else {
            return null;
        }
    }
    const days = daysFromCivil(@intCast(year), month, day);
    const local_seconds = days * 86_400 +
        @as(i64, @intCast(hour)) * 3_600 +
        @as(i64, @intCast(minute)) * 60 +
        @as(i64, @intCast(@min(second, 59)));
    return .{
        .epoch_seconds = local_seconds - @as(i64, offset_minutes orelse 0) * 60,
        .nanos = nanos,
        .offset_minutes = offset_minutes,
    };
}

fn readDigits(input: []const u8) ?u32 {
    var total: u32 = 0;
    for (input) |digit| {
        if (digit < '0' or digit > '9') return null;
        total = total * 10 + (digit - '0');
    }
    return total;
}

fn pow10(power: u32) u32 {
    var result: u32 = 1;
    var index: u32 = 0;
    while (index < power) : (index += 1) result *= 10;
    return result;
}

fn daysInMonth(year: u32, month: u32) u32 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        else => if ((year % 4 == 0 and year % 100 != 0) or year % 400 == 0) 29 else 28,
    };
}

/// Days since 1970-01-01 (Howard Hinnant civil calendar algorithm).
pub fn daysFromCivil(year: i64, month: u32, day: u32) i64 {
    const adjusted = if (month <= 2) year - 1 else year;
    const era = @divFloor(adjusted, 400);
    const year_of_era = adjusted - era * 400;
    const shifted_month: i64 = @intCast(month);
    const month_term = if (shifted_month > 2) shifted_month - 3 else shifted_month + 9;
    const day_of_year = @divFloor(153 * month_term + 2, 5) + @as(i64, @intCast(day)) - 1;
    const day_of_era = year_of_era * 365 + @divFloor(year_of_era, 4) - @divFloor(year_of_era, 100) + day_of_year;
    return era * 146_097 + day_of_era - 719_468;
}

/// The inverse of `daysFromCivil`.
pub fn civilFromDays(days: i64) struct { year: i64, month: u32, day: u32 } {
    const shifted = days + 719_468;
    const era = @divFloor(shifted, 146_097);
    const day_of_era = shifted - era * 146_097;
    const year_of_era = @divFloor(
        day_of_era - @divFloor(day_of_era, 1_460) + @divFloor(day_of_era, 36_524) - @divFloor(day_of_era, 146_096),
        365,
    );
    const day_of_year = day_of_era - (365 * year_of_era + @divFloor(year_of_era, 4) - @divFloor(year_of_era, 100));
    const month_index = @divFloor(5 * day_of_year + 2, 153);
    const day: u32 = @intCast(day_of_year - @divFloor(153 * month_index + 2, 5) + 1);
    const month: u32 = @intCast(if (month_index < 10) month_index + 3 else month_index - 9);
    const year = year_of_era + era * 400 + @as(i64, if (month <= 2) 1 else 0);
    return .{ .year = year, .month = month, .day = day };
}

const testing = std.testing;

test "identifiers and record types follow the protocol" {
    try testing.expect(validIdentifier("login_time"));
    try testing.expect(!validIdentifier("Login"));
    try testing.expect(!validIdentifier("1abc"));
    try testing.expect(!validIdentifier(""));
    try testing.expect(validRecordType("linux.login"));
    try testing.expect(!validRecordType("login"));
    try testing.expect(!validRecordType("linux..login"));
}

test "timestamps parse the forms the host accepts" {
    try testing.expectEqual(@as(i64, 0), parseTimestamp("1970-01-01T00:00:00Z").?.epoch_seconds);
    try testing.expectEqual(@as(i64, 1_704_164_645), parseTimestamp("2024-01-02T03:04:05Z").?.epoch_seconds);
    try testing.expectEqual(@as(i32, 480), parseTimestamp("2024-01-02T11:04:05+08:00").?.offset_minutes.?);
    // 11:04:05+08:00 is the same instant as 03:04:05Z.
    try testing.expectEqual(
        @as(i64, 1_704_164_645),
        parseTimestamp("2024-01-02T11:04:05+08:00").?.epoch_seconds,
    );
    try testing.expectEqual(@as(u32, 500_000_000), parseTimestamp("2024-01-02T03:04:05.5Z").?.nanos);
    try testing.expectEqual(@as(?i32, null), parseTimestamp("2024-02-29T23:59:59").?.offset_minutes);
    try testing.expectEqual(null, parseTimestamp("2023-02-29T00:00:00Z"));
    try testing.expectEqual(null, parseTimestamp("2024-01-02T03:04Z"));
}

test "civil date conversion round-trips" {
    const days = daysFromCivil(2024, 2, 29);
    const back = civilFromDays(days);
    try testing.expectEqual(@as(i64, 2024), back.year);
    try testing.expectEqual(@as(u32, 2), back.month);
    try testing.expectEqual(@as(u32, 29), back.day);
    try testing.expectEqual(@as(i64, -1), daysFromCivil(1969, 12, 31));
}

test "titles follow the template, then the key fields, then the label" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const fields = [_]Field{
        Field.new("user", "用户", .text).asKey(),
        Field.new("uid", "UID", .int),
    };
    const schema = RecordSchema.new("linux.user", "用户", &fields).withTitle("{user} ({uid})");
    const values = [_]wire.Value{ .{ .string = "root" }, .{ .uint = 0 } };
    try testing.expectEqualStrings("root (0)", try schema.renderTitle(alloc, &values));

    const plain = RecordSchema.new("linux.user", "用户", &fields);
    try testing.expectEqualStrings("root", try plain.renderTitle(alloc, &values));

    const values_nil = [_]wire.Value{ .nil, .nil };
    try testing.expectEqualStrings("用户", try plain.renderTitle(alloc, &values_nil));
}

test "titles use choice labels and drop the space of a missing value" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const outcomes = [_]Choice{
        .{ .id = "success", .label = "成功" },
        .{ .id = "failure", .label = "失败" },
    };
    const fields = [_]Field{
        Field.new("user", "用户", .text).asKey(),
        Field.new("terminal", "终端", .text),
        Field.new("outcome", "结果", .enumeration).withChoices(&outcomes),
    };
    const schema = RecordSchema.new("test.login", "登录", &fields)
        .withTitle("{user} {terminal} {outcome}");
    const values = [_]wire.Value{ .{ .string = "root" }, .nil, .{ .string = "success" } };
    try testing.expectEqualStrings("root 成功", try schema.renderTitle(alloc, &values));

    const only = schema.withTitle("{outcome}");
    try testing.expectEqualStrings("成功", try only.renderTitle(alloc, &values));
}

test "display values render positions and file paths" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const place = try wire.mapOf(alloc, &.{
        wire.entry("lat", .{ .float = 22.5 }),
        wire.entry("lon", .{ .float = 114.0 }),
    });
    try testing.expectEqualStrings("22.5, 114", try displayValue(alloc, place));

    const file = try wire.mapOf(alloc, &.{
        wire.entry("root", wire.str("part:1")),
        wire.entry("path", wire.str("var/log/auth.log")),
    });
    try testing.expectEqualStrings("var/log/auth.log", try displayValue(alloc, file));
}

test "values that do not fit are cut or dropped with a reason" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const text_field = Field.new("value", "值", .text);
    var huge: [300_000]u8 = @splat('x');
    var value: wire.Value = .{ .string = &huge };
    try testing.expect((try fitValue(alloc, text_field, &value)) != null);
    try testing.expect(value.string.len <= MAX_TEXT_BYTES);
    try testing.expect(std.mem.endsWith(u8, value.string, "…"));

    var place: wire.Value = try wire.mapOf(alloc, &.{
        wire.entry("lat", .{ .float = -180.0 }),
        wire.entry("lon", .{ .float = -180.0 }),
    });
    try testing.expect((try fitValue(alloc, Field.new("where", "位置", .file), &place)) != null);
    try testing.expect(switch (place) {
        .nil => true,
        else => false,
    });

    var chunk: [1000]u8 = @splat('x');
    const items: [1000]wire.Value = @splat(.{ .string = &chunk });
    var list: wire.Value = .{ .array = &items };
    try testing.expect((try fitValue(alloc, Field.new("items", "项目", .list), &list)) != null);
    try testing.expectEqual(@as(usize, MAX_TEXT_BYTES / chunk.len), list.array.len);

    var wrong: wire.Value = .{ .string = "12" };
    try testing.expectError(
        error.InvalidRecord,
        fitValue(alloc, Field.new("count", "数量", .int), &wrong),
    );
}

test "ref, geo, url and trait fields validate and serialize" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const fields = [_]Field{
        Field.new("wxid", "账号", .text).asKey(),
        Field.new("nickname", "昵称", .text),
        Field.new("site", "网址", .url),
        Field.new("where", "位置", .geo),
        Field.new("target", "关联账号", .reference).withReferences("chat.account"),
        Field.new("seen", "时间", .timestamp),
    };
    const traits = [_]Trait{
        .{ .name = "account", .roles = &.{
            .{ .role = "id", .field = "wxid" },
            .{ .role = "name", .field = "nickname" },
        } },
        .{ .name = "web_visit", .roles = &.{
            .{ .role = "url", .field = "site" },
            .{ .role = "time", .field = "seen" },
        } },
        .{ .name = "location", .roles = &.{
            .{ .role = "position", .field = "where" },
        } },
    };
    const schema = RecordSchema.new("chat.account", "账号", &fields)
        .withIcon(icon.EXAMPLE_ICON)
        .withTraits(&traits);
    try schema.validate();

    const target = try wire.mapOf(alloc, &.{wire.entry("wxid", wire.str("wxid_a"))});
    const place = try wire.mapOf(alloc, &.{
        wire.entry("lat", .{ .float = 22.5 }),
        wire.entry("lon", .{ .float = 114.0 }),
        wire.entry("accuracy", .{ .float = 12.0 }),
    });
    try schema.validateValues(&.{
        wire.str("wxid_a"),
        wire.str("昵称"),
        wire.str("https://example.com/"),
        place,
        target,
        wire.str("2024-01-02T03:04:05Z"),
    });

    const encoded = try schema.toValue(alloc);
    const target_field = encoded.get("fields").?.array[4];
    try testing.expectEqualStrings("ref", target_field.getString("kind").?);
    try testing.expectEqualStrings("chat.account", target_field.getString("references").?);
    const traits_value = encoded.get("traits").?;
    try testing.expectEqualStrings("wxid", traits_value.get("account").?.getString("id").?);
    try testing.expectEqualStrings("site", traits_value.get("web_visit").?.getString("url").?);
}

test "ref, geo and url values reject what the host refuses" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const ref_field = Field.new("target", "关联", .reference).withReferences("chat.account");
    try validateValue(ref_field, try wire.mapOf(alloc, &.{wire.entry("id", wire.str("a"))}));
    try testing.expectError(
        error.InvalidRecord,
        validateValue(ref_field, try wire.mapOf(alloc, &.{})),
    );
    try testing.expectError(
        error.InvalidRecord,
        validateValue(ref_field, try wire.mapOf(alloc, &.{wire.entry("Bad", wire.str("a"))})),
    );

    const geo_field = Field.new("where", "位置", .geo);
    try validateValue(geo_field, try wire.mapOf(alloc, &.{
        wire.entry("lat", .{ .float = -90.0 }),
        wire.entry("lon", .{ .float = 180.0 }),
    }));
    try testing.expectError(
        error.InvalidRecord,
        validateValue(geo_field, try wire.mapOf(alloc, &.{
            wire.entry("lat", .{ .float = 91.0 }),
            wire.entry("lon", .{ .float = 0.0 }),
        })),
    );

    const url_field = Field.new("site", "网址", .url);
    try validateValue(url_field, wire.str("file:///etc/passwd"));
    try testing.expectError(error.InvalidRecord, validateValue(url_field, wire.str("example.com")));

    // A ref must name the type it references; only a ref may.
    try testing.expectError(
        error.InvalidSchema,
        RecordSchema.new("test.a", "A", &.{Field.new("target", "目标", .reference)}).validate(),
    );
    try testing.expectError(
        error.InvalidSchema,
        RecordSchema.new("test.a", "A", &.{
            Field.new("target", "目标", .text).withReferences("test.b"),
        }).validate(),
    );
    // A trait needs its required role and fields of the right kind.
    try testing.expectError(
        error.InvalidSchema,
        RecordSchema.new("test.a", "A", &.{
            Field.new("name", "名称", .text),
        }).withTraits(&.{.{ .name = "account", .roles = &.{
            .{ .role = "name", .field = "name" },
        } }}).validate(),
    );
    try testing.expectError(
        error.InvalidSchema,
        RecordSchema.new("test.a", "A", &.{
            Field.new("site", "网址", .text),
        }).withTraits(&.{.{ .name = "web_visit", .roles = &.{
            .{ .role = "url", .field = "site" },
        } }}).validate(),
    );
}

test "schema hash matches the Rust SDK for every field kind and trait" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const fields = [_]Field{
        Field.new("wxid", "账号", .text).asKey(),
        Field.new("nickname", "昵称", .text),
        Field.new("site", "网址", .url),
        Field.new("where", "位置", .geo),
        Field.new("target", "关联", .reference).withReferences("chat.account"),
        Field.new("seen", "时间", .timestamp),
        Field.new("photo", "照片", .file),
        Field.new("raw", "原始", .json).asHidden(),
    };
    const schema = RecordSchema.new("chat.account", "账号", &fields)
        .withTitle("{wxid}")
        .withMedia(MediaLayout.new("photo"))
        .withTraits(&.{.{ .name = "account", .roles = &.{
        .{ .role = "id", .field = "wxid" },
        .{ .role = "name", .field = "nickname" },
    } }});
    try schema.validate();
    // schema_hash from lovelycarve-plugin 0.4.0 at 819bb4b.
    try testing.expectEqualStrings("fnv1a64:958b999a5cb65caa", try schemaHash(alloc, &.{schema}));
}
test "schema hash is stable across registration order" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const fields = [_]Field{Field.new("name", "名称", .text)};
    const a = RecordSchema.new("test.a", "甲", &fields);
    const b = RecordSchema.new("test.b", "乙", &fields);
    try a.validate();
    try b.validate();
    const first = try schemaHash(alloc, &.{ a, b });
    const second = try schemaHash(alloc, &.{ b, a });
    try testing.expectEqualStrings(first, second);
    try testing.expect(std.mem.startsWith(u8, first, "fnv1a64:"));
}

test "invalid schemas are rejected" {
    const fields = [_]Field{Field.new("name", "名称", .text)};
    try testing.expectError(error.InvalidSchema, RecordSchema.new("test.a", "标签", &.{}).validate());
    try testing.expectError(error.InvalidSchema, RecordSchema.new("nodot", "标签", &fields).validate());
    try testing.expectError(
        error.InvalidSchema,
        RecordSchema.new("test.a", "标签", &[_]Field{Field.new("Bad", "坏", .text)}).validate(),
    );
    try testing.expectError(
        error.InvalidSchema,
        RecordSchema.new("test.a", "标签", &[_]Field{Field.new("when", "时间", .text).withTimeline("login")}).validate(),
    );
    try testing.expectError(
        error.InvalidSchema,
        RecordSchema.new("test.a", "标签", &fields).withTitle("{missing}").validate(),
    );
    // Icons must be icon documents, not arbitrary markup.
    try testing.expectError(
        error.InvalidSchema,
        RecordSchema.new("test.a", "标签", &fields).withIcon("<svg/>").validate(),
    );
    try RecordSchema.new("test.a", "标签", &fields).withIcon(icon.EXAMPLE_ICON).validate();
}

/// One message record, so the presentation roles can be exercised.
const sms_fields = [_]Field{
    Field.new("number", "号码", .text).asKey(),
    Field.new("content", "内容", .text),
    Field.new("time", "时间", .timestamp),
    Field.new("sent", "发出", .boolean).asHidden(),
    Field.new("folder", "文件夹", .text),
    Field.new("removed", "已删除", .boolean).asHidden(),
    Field.new("size", "大小", .size),
};

fn sms() RecordSchema {
    return RecordSchema.new("test.sms", "短信", &sms_fields);
}

test "message, group and deletion roles name fields of the right kind" {
    const layout = MessageLayout.new("content").withTime("time").withSender("number").withOutgoing("sent");
    const schema = sms().withMessages(layout).withGroup("folder").withDeleted("removed");
    try schema.validate();

    // A hidden flag may carry the direction, but no other role.
    for ([_]RecordSchema{
        sms().withMessages(MessageLayout.new("missing")),
        sms().withMessages(MessageLayout.new("time")),
        sms().withMessages(MessageLayout.new("content").withSender("content")),
        sms().withMessages(MessageLayout.new("content").withOutgoing("number")),
        sms().withMessages(MessageLayout.new("content").withTime("folder")),
        sms().withGroup("size"),
        sms().withGroup("missing"),
        sms().withDeleted("folder"),
    }) |invalid| {
        try testing.expectError(error.InvalidSchema, invalid.validate());
    }
}

test "a blob value uses the host's blob and mime keys" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const fields = [_]Field{
        Field.new("name", "名称", .text).asKey(),
        Field.new("image", "图标", .blob),
    };
    const media = RecordSchema.new("test.media", "媒体", &fields)
        .withMedia(MediaLayout.new("image").withCaption("name"));
    try media.validate();

    const valid = try wire.mapOf(alloc, &.{
        wire.entry("blob", wire.str("blob-1")),
        wire.entry("mime", wire.str("image/png")),
    });
    try media.validateValues(&.{ wire.str("demo"), valid });

    // The old `id` key is what the host refuses; the SDK must not emit it.
    const stale = try wire.mapOf(alloc, &.{
        wire.entry("id", wire.str("blob-1")),
        wire.entry("mime", wire.str("image/png")),
    });
    try testing.expectError(error.InvalidRecord, media.validateValues(&.{ wire.str("demo"), stale }));
}

test "the presentation roles are serialized only when declared" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const encoded = try sms().toValue(alloc);
    for ([_][]const u8{ "icon", "messages", "group", "deleted" }) |key| {
        try testing.expect(encoded.get(key) == null);
    }

    const described = sms()
        .withIcon(icon.EXAMPLE_ICON)
        .withMessages(MessageLayout.new("content").withSender("number"))
        .withGroup("folder")
        .withDeleted("removed");
    try described.validate();
    const value = try described.toValue(alloc);
    try testing.expectEqualStrings(icon.EXAMPLE_ICON, value.getString("icon").?);
    try testing.expectEqualStrings("folder", value.getString("group").?);
    try testing.expectEqualStrings("removed", value.getString("deleted").?);
    const messages = value.get("messages").?;
    try testing.expectEqualStrings("content", messages.getString("body").?);
    try testing.expectEqualStrings("number", messages.getString("sender").?);
    try testing.expect(messages.get("time") == null);
    try testing.expect(messages.get("outgoing") == null);
}
