//! Plugin and record-type icons: SVG documents embedded in the library.
//!
//! Every plugin ships its own icon (`Plugin.icon`) and one per record type it
//! registers (`RecordSchema.withIcon`), usually a constant of [`icons`] or an
//! `@embedFile` of the plugin's own `icons/` directory. They reach the host in
//! `plugin.hello`, the build writes them into `plugin.json`, and record-type
//! icons are kept with the stored schema, so results keep their icons after the
//! plugin is removed.
//!
//! LovelyCarve shows an icon as an image, never as markup of the page: a script
//! would not run and an external reference would not load. The checks here keep
//! icons to what renders that way — a standalone `<svg>` with `xmlns` and a
//! `viewBox`, explicit colours (`currentColor` has nothing to inherit in an
//! image) and no scripts, styles, animation, embedded images or links to other
//! files. The host runs the same checks at every handshake, and the Rust SDK's
//! `icon` module is the reference for both.
//!
//! Everything here is static data and pure scanning: no allocation, so the
//! icon of a record schema costs nothing to validate.

const std = @import("std");

/// Largest icon document.
pub const MAX_ICON_BYTES: usize = 32 * 1024;
/// Most elements of one icon.
pub const MAX_ELEMENTS: usize = 512;
/// Deepest element nesting of one icon.
pub const MAX_DEPTH: usize = 32;

const SVG_NAMESPACE = "http://www.w3.org/2000/svg";

/// Why an icon was refused. The Rust SDK reports the same cases as sentences;
/// here they stay data, so tests can name the one they expect.
pub const Problem = enum {
    /// Whitespace only.
    empty,
    /// Longer than [`MAX_ICON_BYTES`].
    too_large,
    /// Truncated markup: an unclosed tag, attribute or quote.
    malformed,
    /// `<!DOCTYPE ...>`; icons declare no entities or document types.
    doctype,
    /// An entity other than the XML ones (`&amp;`) and character references.
    entity,
    /// No element at all.
    root_missing,
    /// The document's root is not one `<svg>` element.
    root_not_svg,
    /// An element after the `</svg>` root.
    root_closed,
    /// The `<svg>` root lacks `xmlns="http://www.w3.org/2000/svg"`.
    namespace,
    /// The `<svg>` root lacks a `viewBox` of four numbers with a positive width
    /// and height.
    view_box,
    /// `<script>`, `<style>`, `<image>`, `<a>`, animation and the like.
    refused_element,
    /// More than [`MAX_ELEMENTS`] elements.
    too_many_elements,
    /// Nested deeper than [`MAX_DEPTH`] levels.
    too_deep,
    /// An event handler, `currentColor`, a reference to another file, CSS
    /// import or `javascript:` URI.
    refused_attribute,
    /// Text or character data outside the `<svg>` root.
    text_outside,
};

pub const ValidateError = error{InvalidIcon};

/// Whether `svg` is an icon the host renders, as an error for schema and
/// plugin validation.
pub fn validate(svg: []const u8) ValidateError!void {
    if (diagnose(svg) != null) return error.InvalidIcon;
}

/// The icon with `\n` line breaks, as an XML parser reads it anyway.
///
/// A Windows checkout with `core.autocrlf` compiles icons in with CRLF line
/// endings. Storing LF makes the descriptor hash and the schema hash of a
/// record type the same as on Linux or macOS, so one record type registers one
/// schema. Returns `svg` itself when it already uses LF.
pub fn canonical(alloc: std.mem.Allocator, svg: []const u8) error{OutOfMemory}![]const u8 {
    if (std.mem.indexOfScalar(u8, svg, '\r') == null) return svg;
    var out: std.ArrayList(u8) = .empty;
    var index: usize = 0;
    while (index < svg.len) : (index += 1) {
        if (svg[index] != '\r') {
            try out.append(alloc, svg[index]);
            continue;
        }
        try out.append(alloc, '\n');
        if (index + 1 < svg.len and svg[index + 1] == '\n') index += 1;
    }
    return out.toOwnedSlice(alloc);
}

/// Why `svg` is not an icon, or `null` when it is one.
pub fn diagnose(svg: []const u8) ?Problem {
    var checker = Checker{ .svg = svg };
    return checker.run();
}

/// A small valid icon, the one the SDK's own tests and examples use.
pub const EXAMPLE_ICON =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#4f6bed\"/>" ++
    "<circle cx=\"12\" cy=\"12\" r=\"5\" fill=\"#ffffff\"/></svg>";

/// Elements an icon may not contain.
const REFUSED_ELEMENTS = [_][]const u8{
    "script",        "foreignObject",    "image", "feImage", "a",
    "iframe",        "audio",            "video", "style",   "animate",
    "animateMotion", "animateTransform", "set",   "discard",
};

const Checker = struct {
    svg: []const u8,
    pos: usize = 0,
    /// Open elements around the current position.
    depth: usize = 0,
    elements: usize = 0,
    seen_root: bool = false,
    closed_root: bool = false,

    fn run(self: *Checker) ?Problem {
        if (std.mem.trim(u8, self.svg, " \t\r\n").len == 0) return .empty;
        if (self.svg.len > MAX_ICON_BYTES) return .too_large;

        while (self.pos < self.svg.len) {
            const open = std.mem.indexOfScalarPos(u8, self.svg, self.pos, '<');
            const text_end = open orelse self.svg.len;
            if (self.text(self.pos, text_end)) |problem| return problem;
            if (open == null) {
                self.pos = self.svg.len;
                break;
            }
            self.pos = text_end;

            if (std.mem.startsWith(u8, self.svg[self.pos..], "<?")) {
                self.pos = self.after("?>", 2) orelse return .malformed;
            } else if (std.mem.startsWith(u8, self.svg[self.pos..], "<!--")) {
                self.pos = self.after("-->", 4) orelse return .malformed;
            } else if (std.mem.startsWith(u8, self.svg[self.pos..], "<![CDATA[")) {
                if (self.depth == 0) return .text_outside;
                self.pos = self.after("]]>", 9) orelse return .malformed;
            } else if (std.mem.startsWith(u8, self.svg[self.pos..], "<!")) {
                return .doctype;
            } else if (std.mem.startsWith(u8, self.svg[self.pos..], "</")) {
                const end = std.mem.indexOfScalarPos(u8, self.svg, self.pos + 2, '>') orelse
                    return .malformed;
                self.depth -|= 1;
                self.closed_root = self.closed_root or self.depth == 0;
                self.pos = end + 1;
            } else if (self.element()) |problem| {
                return problem;
            }
        }

        if (!self.seen_root) return .root_missing;
        if (self.depth != 0) return .malformed;
        return null;
    }

    /// Position just past `marker`, which starts `from` bytes into the "tag".
    fn after(self: *Checker, marker: []const u8, from: usize) ?usize {
        const at = std.mem.indexOfPos(u8, self.svg, self.pos + from, marker) orelse return null;
        return at + marker.len;
    }

    /// Text between two positions: outside the root it must be whitespace,
    /// inside it only the XML entities and character references may appear.
    fn text(self: *Checker, start: usize, end: usize) ?Problem {
        if (start >= end) return null;
        const content = self.svg[start..end];
        if (self.depth == 0) {
            if (std.mem.trim(u8, content, " \t\r\n").len != 0) return .text_outside;
            return null;
        }
        return entityProblem(content);
    }

    /// One element: name, attributes, root checks. Leaves `pos` after it.
    fn element(self: *Checker) ?Problem {
        var index = self.pos + 1;
        while (index < self.svg.len and !isSpace(self.svg[index]) and
            self.svg[index] != '>' and self.svg[index] != '/') : (index += 1)
        {}
        const name = self.svg[self.pos + 1 .. index];
        if (name.len == 0) return .malformed;
        if (self.closed_root) return .root_closed;

        self.elements += 1;
        if (self.elements > MAX_ELEMENTS) return .too_many_elements;
        const element_depth = self.depth + 1;
        if (element_depth > MAX_DEPTH) return .too_deep;

        var namespace: ?[]const u8 = null;
        var view_box: ?[]const u8 = null;
        var self_closing = false;
        while (true) {
            while (index < self.svg.len and isSpace(self.svg[index])) : (index += 1) {}
            if (index >= self.svg.len) return .malformed;
            switch (self.svg[index]) {
                '>' => {
                    index += 1;
                    break;
                },
                '/' => {
                    if (index + 1 >= self.svg.len or self.svg[index + 1] != '>') return .malformed;
                    self_closing = true;
                    index += 2;
                    break;
                },
                else => {},
            }

            const key_start = index;
            while (index < self.svg.len and !isSpace(self.svg[index]) and
                self.svg[index] != '=' and self.svg[index] != '>' and
                self.svg[index] != '/') : (index += 1)
            {}
            const key = self.svg[key_start..index];
            if (key.len == 0) return .malformed;
            while (index < self.svg.len and isSpace(self.svg[index])) : (index += 1) {}
            if (index >= self.svg.len or self.svg[index] != '=') return .malformed;
            index += 1;
            while (index < self.svg.len and isSpace(self.svg[index])) : (index += 1) {}
            if (index >= self.svg.len) return .malformed;
            const quote = self.svg[index];
            if (quote != '"' and quote != '\'') return .malformed;
            index += 1;
            const value_start = index;
            while (index < self.svg.len and self.svg[index] != quote) : (index += 1) {}
            if (index >= self.svg.len) return .malformed;
            const attribute_value = self.svg[value_start..index];
            index += 1;

            if (attributeProblem(key, attribute_value)) return .refused_attribute;
            if (entityProblem(attribute_value) != null) return .entity;
            if (element_depth == 1) {
                if (std.mem.eql(u8, key, "xmlns")) namespace = attribute_value;
                if (std.mem.eql(u8, key, "viewBox")) view_box = attribute_value;
            }
        }

        if (element_depth == 1) {
            if (self.seen_root or !std.mem.eql(u8, name, "svg")) return .root_not_svg;
            self.seen_root = true;
            const declared = namespace orelse return .namespace;
            if (!std.mem.eql(u8, declared, SVG_NAMESPACE)) return .namespace;
            const box = view_box orelse return .view_box;
            if (!validViewBox(box)) return .view_box;
        }
        for (REFUSED_ELEMENTS) |refused| {
            if (std.ascii.eqlIgnoreCase(localName(name), refused)) return .refused_element;
        }

        self.pos = index;
        if (self_closing) {
            self.closed_root = self.closed_root or self.depth == 0;
        } else {
            self.depth = element_depth;
        }
        return null;
    }
};

fn isSpace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n';
}

/// The name after the last namespace prefix.
fn localName(name: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, name, ':')) |colon| return name[colon + 1 ..];
    return name;
}

/// `&amp;` and friends, or `&#...;`; icons declare no entities of their own.
fn entityProblem(content: []const u8) ?Problem {
    var rest = content;
    while (std.mem.indexOfScalar(u8, rest, '&')) |at| {
        const after = rest[at + 1 ..];
        const end = std.mem.indexOfScalar(u8, after, ';') orelse return .entity;
        const name = after[0..end];
        const predefined = std.mem.eql(u8, name, "amp") or
            std.mem.eql(u8, name, "lt") or
            std.mem.eql(u8, name, "gt") or
            std.mem.eql(u8, name, "quot") or
            std.mem.eql(u8, name, "apos");
        if (!predefined and !(name.len > 0 and name[0] == '#')) return .entity;
        rest = after[end + 1 ..];
    }
    return null;
}

/// Event handlers, `currentColor`, links to other files, CSS imports and
/// script URIs have no place in an icon.
fn attributeProblem(key: []const u8, value: []const u8) bool {
    const local = localName(key);
    if (local.len > 2 and std.ascii.eqlIgnoreCase(local[0..2], "on")) return true;
    if (std.mem.eql(u8, local, "href")) {
        const target = std.mem.trimStart(u8, value, " \t\r\n");
        if (!std.mem.startsWith(u8, target, "#")) return true;
    }
    if (containsIgnoreCase(value, "currentcolor")) return true;
    if (containsIgnoreCase(value, "@import") or containsIgnoreCase(value, "javascript:")) {
        return true;
    }
    var rest = value;
    while (indexOfIgnoreCase(rest, "url(")) |at| {
        const after = rest[at + 4 ..];
        const target = std.mem.trimStart(u8, std.mem.trimStart(u8, after, " \t\r\n"), "\"'");
        if (!std.mem.startsWith(u8, target, "#")) return true;
        rest = after;
    }
    return false;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    return indexOfIgnoreCase(haystack, needle) != null;
}

fn indexOfIgnoreCase(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len == 0) return 0;
    if (haystack.len < needle.len) return null;
    var index: usize = 0;
    while (index + needle.len <= haystack.len) : (index += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[index..][0..needle.len], needle)) return index;
    }
    return null;
}

/// Four numbers, a positive width and height.
fn validViewBox(text: []const u8) bool {
    var numbers: [4]f64 = undefined;
    var count: usize = 0;
    var parts = std.mem.tokenizeAny(u8, text, " \t\r\n,");
    while (parts.next()) |part| {
        if (count == numbers.len) return false;
        numbers[count] = std.fmt.parseFloat(f64, part) catch return false;
        count += 1;
    }
    if (count != numbers.len) return false;
    for (numbers) |number| {
        if (!std.math.isFinite(number)) return false;
    }
    return numbers[2] > 0 and numbers[3] > 0;
}

const testing = std.testing;

const ICON_OPEN = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">";
const ICON_CLOSE = "</svg>";

/// Diagnoses `body` inside an otherwise valid icon.
fn diagnoseBody(comptime body: []const u8) ?Problem {
    const document = ICON_OPEN ++ body ++ ICON_CLOSE;
    return diagnose(document);
}

test "plain drawings with local references are icons" {
    try validate(EXAMPLE_ICON);
    try validate("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\"/>");
    try validate("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- exported -->\n" ++
        ICON_OPEN ++ "<path d=\"M4 4h16v16H4z\" fill=\"#22aa66\"/>" ++ ICON_CLOSE);
    try validate(ICON_OPEN ++ "<defs><linearGradient id=\"g\">" ++
        "<stop offset=\"0\" stop-color=\"#fff\"/></linearGradient>" ++
        "<clipPath id=\"c\"><rect width=\"24\" height=\"24\" rx=\"5\"/></clipPath></defs>" ++
        "<g clip-path=\"url(#c)\"><rect width=\"24\" height=\"24\" fill=\"url('#g')\"/>" ++
        "<use href=\"#c\"/><text x=\"6\" y=\"18\" fill=\"#fff\">12 &amp; 3</text></g>" ++
        ICON_CLOSE);
}

test "canonical icons store LF line breaks" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const crlf = ICON_OPEN ++ "\r\n<rect width=\"24\" height=\"24\"/>\r\n" ++ ICON_CLOSE;
    const normalized = try canonical(alloc, crlf);
    try testing.expect(std.mem.indexOfScalar(u8, normalized, '\r') == null);
    try testing.expect(std.mem.indexOf(u8, normalized, "\n<rect") != null);

    const lf = ICON_OPEN ++ "\n<rect width=\"24\" height=\"24\"/>\n" ++ ICON_CLOSE;
    try testing.expectEqualStrings(lf, try canonical(alloc, lf));
}

test "refused documents name their problem" {
    try testing.expectEqual(@as(?Problem, .empty), diagnose("   \n "));
    try testing.expectEqual(
        @as(?Problem, .root_missing),
        diagnose("<?xml version=\"1.0\"?>\n"),
    );
    try testing.expectEqual(
        @as(?Problem, .namespace),
        diagnose("<svg viewBox=\"0 0 24 24\"/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .view_box),
        diagnose("<svg xmlns=\"http://www.w3.org/2000/svg\"/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .view_box),
        diagnose("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 0 24\"/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .root_not_svg),
        diagnose("<html xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\"/>"),
    );
    try testing.expectEqual(@as(?Problem, .refused_element), diagnoseBody("<script/>"));
    try testing.expectEqual(@as(?Problem, .refused_element), diagnoseBody("<style/>"));
    try testing.expectEqual(
        @as(?Problem, .refused_element),
        diagnoseBody("<image href=\"#a\"/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .refused_element),
        diagnoseBody("<animate attributeName=\"r\"/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .refused_attribute),
        diagnoseBody("<path d=\"M0 0\" onclick=\"x()\"/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .refused_attribute),
        diagnoseBody("<path d=\"M0 0\" fill=\"currentColor\"/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .refused_attribute),
        diagnoseBody("<use href=\"other.svg#a\"/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .refused_attribute),
        diagnoseBody("<path d=\"M0 0\" style=\"fill:url(https://example.org/p.svg#a)\"/>"),
    );
    try testing.expectEqual(@as(?Problem, .malformed), diagnoseBody("<path d=\"M0 0\""));
    try testing.expectEqual(
        @as(?Problem, .root_closed),
        diagnose(ICON_OPEN ++ ICON_CLOSE ++ "<svg/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .doctype),
        diagnose("<!DOCTYPE svg>" ++ ICON_OPEN ++ "<text>x</text>" ++ ICON_CLOSE),
    );
    try testing.expectEqual(@as(?Problem, .entity), diagnoseBody("<text>&custom;</text>"));
    try testing.expectEqual(
        @as(?Problem, .entity),
        diagnoseBody("<path d=\"M0 0\" fill=\"&custom;\"/>"),
    );
    try testing.expectEqual(
        @as(?Problem, .too_deep),
        diagnoseBody("<g><g><g><g><g><g><g><g><g><g>" ++
            "<g><g><g><g><g><g><g><g><g><g>" ++
            "<g><g><g><g><g><g><g><g><g><g>" ++
            "<g><g><g/>"),
    );
    try testing.expectEqual(@as(?Problem, .text_outside), diagnose(ICON_OPEN ++ ICON_CLOSE ++ "text"));
}

test "an oversized document is refused before it is scanned" {
    var filler: [MAX_ICON_BYTES + 1]u8 = @splat('x');
    try testing.expectEqual(@as(?Problem, .too_large), diagnose(&filler));
}
