//! Time conversions, time zones and RFC 3339 text for LovelyCarve plugins.
//!
//! Every timestamp a plugin reads goes through this package so the audit can
//! see which epoch, unit and zone produced a value:
//!
//! ```zig
//! const time = @import("time_zig");
//!
//! // Epoch conversions preserve sub-second precision and do not treat 0 as
//! // "never"; callers decide that from their format's semantics.
//! const installed = time.Instant.fromUnix(1_700_000_000);
//! const filetime = time.Instant.fromFiletime(133_444_736_000_000_000);
//! const converted = time.Conversion.unix_ms.convert(.{ .integer = 1_700_000_000_000 });
//!
//! // Render in an explicit zone: UTC uses `Z`, other offsets use `±HH:MM`.
//! const zone = time.Zone.fixed(8 * 60).?; // or time.Zone.parse("Asia/Shanghai")
//! const text = zone.formatRfc3339(installed, .{}).?;
//! // 2023-11-15T06:13:20+08:00
//!
//! // Human display text uses a space and a `UTC+8` style suffix.
//! const shown = zone.formatDisplay(installed, .{}).?;
//! // 2023-11-15 06:13:20 UTC+8
//! ```
//!
//! `Conversion.read` mirrors the SDK's forensic reader (zero and Apple's
//! distant future mean "never", years outside 1..9999 are rejected); use
//! `convert` or the `Instant.from*` constructors when zero is a real epoch.

const std = @import("std");

/// Seconds from 1601-01-01 to 1970-01-01.
pub const SECONDS_1601_TO_1970: i64 = 11_644_473_600;
/// Seconds from 1970-01-01 to 2001-01-01.
pub const SECONDS_1970_TO_2001: i64 = 978_307_200;
/// The "never" of Apple's systems: 4001-01-01 in Unix seconds.
pub const DISTANT_FUTURE: i64 = 64_092_211_200;
/// The range RFC 3339 timestamps carry: years 1 to 9999.
pub const EARLIEST: i64 = -62_135_596_800;
pub const LATEST: i64 = 253_402_300_799;

/// Longest RFC 3339 timestamp: `YYYY-MM-DDTHH:MM:SS.123456789+HH:MM`.
pub const MAX_RFC3339_BYTES: usize = 40;

/// A point in time, independent of any zone: Unix seconds (floored) plus
/// nanoseconds into that second (`0..999_999_999`).
pub const Instant = struct {
    seconds: i64 = 0,
    nanos: u32 = 0,

    /// 1970-01-01T00:00:00Z.
    pub const epoch: Instant = .{};

    pub fn fromUnix(seconds: i64) Instant {
        return .{ .seconds = seconds, .nanos = 0 };
    }

    pub fn fromUnixMillis(milliseconds: i64) Instant {
        const seconds = @divFloor(milliseconds, 1_000);
        const remainder: u32 = @intCast(@mod(milliseconds, 1_000));
        return .{ .seconds = seconds, .nanos = remainder * 1_000_000 };
    }

    pub fn fromUnixMicros(microseconds: i64) Instant {
        const seconds = @divFloor(microseconds, 1_000_000);
        const remainder: u32 = @intCast(@mod(microseconds, 1_000_000));
        return .{ .seconds = seconds, .nanos = remainder * 1_000 };
    }

    pub fn fromUnixNanos(nanoseconds: i64) Instant {
        const seconds = @divFloor(nanoseconds, 1_000_000_000);
        const remainder: u32 = @intCast(@mod(nanoseconds, 1_000_000_000));
        return .{ .seconds = seconds, .nanos = remainder };
    }

    /// Unix seconds plus a sub-second part.
    pub fn fromUnixSecondsNanos(seconds: i64, nanos: u32) Instant {
        return .{ .seconds = seconds, .nanos = @min(nanos, 999_999_999) };
    }

    /// Windows FILETIME: 100-nanosecond intervals since 1601-01-01 UTC.
    /// Zero stays 1601-01-01 (not the Unix epoch); callers filter "never".
    pub fn fromFiletime(filetime: u64) Instant {
        return scaled(@as(i128, filetime), 10_000_000, -SECONDS_1601_TO_1970) orelse unreachable;
    }

    /// WebKit/Chrome time: microseconds since 1601-01-01 UTC.
    pub fn fromWebkit(microseconds: i64) Instant {
        return scaled(@as(i128, microseconds), 1_000_000, -SECONDS_1601_TO_1970) orelse unreachable;
    }

    /// Apple Cocoa/Core Data absolute time: seconds since 2001-01-01 UTC.
    pub fn fromMacAbsolute(seconds: f64) ?Instant {
        return Conversion.mac_absolute.convert(.{ .float = seconds });
    }

    /// Apple absolute time in nanoseconds since 2001-01-01 UTC.
    pub fn fromMacAbsoluteNanos(nanoseconds: i64) ?Instant {
        return Conversion.mac_absolute_ns.convert(.{ .integer = nanoseconds });
    }

    /// A wall clock at a fixed offset (minutes east of UTC), such as
    /// `2026-07-28 10:21:23 +08:00` or `2026-07-28 02:21:23 UTC`.
    /// Returns null for impossible calendar dates/times or offsets.
    pub fn fromCivil(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
        nanos: u32,
        offset_minutes: i32,
    ) ?Instant {
        if (year < 0 or year > 9999) return null;
        if (month < 1 or month > 12) return null;
        if (day < 1 or day > daysInMonth(@intCast(year), month)) return null;
        if (hour > 23 or minute > 59 or second > 59) return null;
        if (nanos > 999_999_999) return null;
        if (offset_minutes <= -24 * 60 or offset_minutes >= 24 * 60) return null;
        const days = daysFromCivil(year, month, day);
        const local_seconds = days * 86_400 +
            @as(i64, @intCast(hour)) * 3_600 +
            @as(i64, @intCast(minute)) * 60 +
            @as(i64, @intCast(second));
        return .{
            .seconds = local_seconds - @as(i64, offset_minutes) * 60,
            .nanos = nanos,
        };
    }

    /// Unix milliseconds, flooring the sub-millisecond part.
    pub fn toUnixMillis(self: Instant) i64 {
        return self.seconds * 1_000 + @as(i64, @intCast(self.nanos / 1_000_000));
    }

    /// Unix microseconds, flooring the sub-microsecond part.
    pub fn toUnixMicros(self: Instant) i64 {
        return self.seconds * 1_000_000 + @as(i64, @intCast(self.nanos / 1_000));
    }

    /// Unix nanoseconds (wide enough for any instant in `i64` seconds).
    pub fn toUnixNanos(self: Instant) i128 {
        return @as(i128, self.seconds) * 1_000_000_000 + self.nanos;
    }

    pub fn eql(a: Instant, b: Instant) bool {
        return a.seconds == b.seconds and a.nanos == b.nanos;
    }
};

/// A number that counts time.
pub const TimeNumber = union(enum) {
    integer: i64,
    float: f64,
};

/// A number read as a time of a known epoch. This is the one place that knows
/// each epoch's offset from Unix time and each unit's scale.
pub const Conversion = enum {
    /// Seconds since 1970-01-01 UTC.
    unix,
    /// Milliseconds since 1970-01-01 UTC.
    unix_ms,
    /// Microseconds since 1970-01-01 UTC.
    unix_us,
    /// Nanoseconds since 1970-01-01 UTC.
    unix_ns,
    /// Microseconds since 1601-01-01 UTC (Chrome, WebKit).
    webkit,
    /// 100-nanosecond intervals since 1601-01-01 UTC (Windows FILETIME).
    filetime,
    /// Seconds since 2001-01-01 UTC (Apple Cocoa, Core Data).
    mac_absolute,
    /// Nanoseconds since 2001-01-01 UTC (Apple Messages).
    mac_absolute_ns,

    const Scale = struct { per_second: i128, epoch: i128 };

    fn scale(self: Conversion) Scale {
        return switch (self) {
            .unix => .{ .per_second = 1, .epoch = 0 },
            .unix_ms => .{ .per_second = 1_000, .epoch = 0 },
            .unix_us => .{ .per_second = 1_000_000, .epoch = 0 },
            .unix_ns => .{ .per_second = 1_000_000_000, .epoch = 0 },
            .webkit => .{ .per_second = 1_000_000, .epoch = -SECONDS_1601_TO_1970 },
            .filetime => .{ .per_second = 10_000_000, .epoch = -SECONDS_1601_TO_1970 },
            .mac_absolute => .{ .per_second = 1, .epoch = SECONDS_1970_TO_2001 },
            .mac_absolute_ns => .{ .per_second = 1_000_000_000, .epoch = SECONDS_1970_TO_2001 },
        };
    }

    /// Converts a raw count to an instant, preserving zero and out-of-range
    /// epochs as values (no "never" heuristic).
    pub fn convert(self: Conversion, number: TimeNumber) ?Instant {
        return switch (number) {
            .integer => |value| self.integer(value),
            .float => |value| blk: {
                if (!std.math.isFinite(value)) break :blk null;
                if (@floor(value) == value and @abs(value) < 9.0e15) {
                    if (value < @as(f64, @floatFromInt(std.math.minInt(i64))) or
                        value > @as(f64, @floatFromInt(std.math.maxInt(i64))))
                    {
                        break :blk null;
                    }
                    break :blk self.integer(@intFromFloat(value));
                }
                break :blk self.float(value);
            },
        };
    }

    /// Forensic read, matching the SDK's `TimeConversion::read`: integer or
    /// floating zero and Apple's distant future mean "never", and times
    /// outside years 1..9999 are rejected.
    pub fn read(self: Conversion, number: TimeNumber) ?Instant {
        switch (number) {
            .integer => |value| if (value == 0) return null,
            .float => |value| if (value == 0.0) return null,
        }
        const instant = self.convert(number) orelse return null;
        const is_mac = self == .mac_absolute or self == .mac_absolute_ns;
        if (is_mac and instant.seconds == DISTANT_FUTURE) return null;
        if (instant.seconds < EARLIEST or instant.seconds > LATEST) return null;
        return instant;
    }

    fn integer(self: Conversion, number: i64) ?Instant {
        const units = self.scale();
        return scaled(@as(i128, number), units.per_second, units.epoch);
    }

    /// A 64-bit float keeps today's seconds to a fraction of a microsecond;
    /// finer digits are noise.
    fn float(self: Conversion, number: f64) ?Instant {
        const units = self.scale();
        const seconds_float = number / @as(f64, @floatFromInt(units.per_second)) +
            @as(f64, @floatFromInt(units.epoch));
        if (!std.math.isFinite(seconds_float) or @abs(seconds_float) > 1.0e12) return null;
        const micros_float = @round(seconds_float * 1.0e6);
        if (micros_float < @as(f64, @floatFromInt(std.math.minInt(i64))) or
            micros_float > @as(f64, @floatFromInt(std.math.maxInt(i64))))
        {
            return null;
        }
        const micros: i64 = @intFromFloat(micros_float);
        const nanos: u32 = @intCast(@mod(micros, 1_000_000) * 1_000);
        return .{ .seconds = @divFloor(micros, 1_000_000), .nanos = nanos };
    }
};

fn scaled(units: i128, per_second: i128, epoch: i128) ?Instant {
    const seconds = @divFloor(units, per_second) + epoch;
    const nanos = @mod(units, per_second) * @divExact(@as(i128, 1_000_000_000), per_second);
    return .{
        .seconds = std.math.cast(i64, seconds) orelse return null,
        .nanos = std.math.cast(u32, nanos) orelse return null,
    };
}

/// A fixed UTC offset and all calendar rendering/parsing in it.
///
/// The offset is minutes east of UTC (`+08:00` = 480, `-05:00` = -300).
/// `parse` also recognises `UTC`, `Z`, `UTC+8`, `+0800` and common fixed
/// IANA/Windows zone names such as `Asia/Shanghai` and `China Standard Time`;
/// zones with daylight saving are not guessed (pass the bias read from the
/// evidence to `fixed` instead).
pub const Zone = struct {
    offset_minutes: i32 = 0,

    pub const utc: Zone = .{ .offset_minutes = 0 };

    /// A fixed offset; null outside `-23:59..+23:59`.
    pub fn fixed(offset_minutes: i32) ?Zone {
        if (offset_minutes <= -24 * 60 or offset_minutes >= 24 * 60) return null;
        return .{ .offset_minutes = offset_minutes };
    }

    /// A fixed offset in whole hours, e.g. `fromHours(8)` for UTC+8.
    pub fn fromHours(hours: i32) ?Zone {
        if (hours <= -24 or hours >= 24) return null;
        return fixed(hours * 60);
    }

    /// Parses an offset or a known fixed zone name.
    pub fn parse(text: []const u8) ?Zone {
        const trimmed = std.mem.trim(u8, text, " \t\r\n");
        if (trimmed.len == 0) return null;
        if (std.ascii.eqlIgnoreCase(trimmed, "Z") or
            std.ascii.eqlIgnoreCase(trimmed, "UTC") or
            std.ascii.eqlIgnoreCase(trimmed, "GMT") or
            std.ascii.eqlIgnoreCase(trimmed, "Etc/UTC") or
            std.ascii.eqlIgnoreCase(trimmed, "Etc/GMT"))
        {
            return utc;
        }
        if (startsWithIgnoreCase(trimmed, "UTC") or startsWithIgnoreCase(trimmed, "GMT")) {
            const rest = trimmed[3..];
            if (rest.len == 0) return utc;
            if (rest[0] == '+' or rest[0] == '-') {
                if (parseOffset(rest)) |minutes| return fixed(minutes);
            }
        }
        if (trimmed[0] == '+' or trimmed[0] == '-') {
            if (parseOffset(trimmed)) |minutes| return fixed(minutes);
        }
        for (named_zones) |entry| {
            if (std.ascii.eqlIgnoreCase(entry.name, trimmed)) return fixed(entry.minutes);
        }
        return null;
    }

    /// The local calendar/time of `instant` in this zone.
    pub fn localTime(self: Zone, instant: Instant) CivilDateTime {
        const local: i128 = @as(i128, instant.seconds) + @as(i128, self.offset_minutes) * 60;
        const days: i64 = @intCast(@divFloor(local, 86_400));
        const second_of_day: u32 = @intCast(@mod(local, 86_400));
        const civil = civilFromDays(days);
        return .{
            .year = civil.year,
            .month = civil.month,
            .day = civil.day,
            .hour = second_of_day / 3_600,
            .minute = second_of_day % 3_600 / 60,
            .second = second_of_day % 60,
            .nanos = instant.nanos,
            .offset_minutes = self.offset_minutes,
        };
    }

    /// Builds an instant from a wall clock in this zone.
    pub fn fromCivil(
        self: Zone,
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
        nanos: u32,
    ) ?Instant {
        return Instant.fromCivil(
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanos,
            self.offset_minutes,
        );
    }

    /// Formats an RFC 3339 timestamp in this zone. UTC uses `Z` by default;
    /// other fixed offsets use `±HH:MM`. Null when the year is outside 0..9999.
    pub fn formatRfc3339(self: Zone, instant: Instant, options: FormatOptions) ?TimestampText {
        return self.formatWith(instant, options, .rfc3339);
    }

    /// Formats human display text: `YYYY-MM-DD HH:MM:SS` followed by `UTC`,
    /// `UTC+8` or `UTC+5:30` (fractional seconds follow `fraction_digits`).
    /// The stored protocol value for a `timestamp` field stays RFC 3339;
    /// this form is for text columns and messages shown as written.
    pub fn formatDisplay(self: Zone, instant: Instant, options: FormatOptions) ?TimestampText {
        return self.formatWith(instant, options, .display);
    }

    const TextStyle = enum { rfc3339, display };

    fn formatWith(
        self: Zone,
        instant: Instant,
        options: FormatOptions,
        style: TextStyle,
    ) ?TimestampText {
        const local: i128 = @as(i128, instant.seconds) + @as(i128, self.offset_minutes) * 60;
        const days_i128 = @divFloor(local, 86_400);
        const days = std.math.cast(i64, days_i128) orelse return null;
        const civil = civilFromDays(days);
        if (civil.year < 0 or civil.year > 9999) return null;
        const second_of_day: u32 = @intCast(@mod(local, 86_400));

        var builder = TextBuilder{};
        builder.padded(@intCast(civil.year), 4);
        builder.appendChar('-');
        builder.padded(civil.month, 2);
        builder.appendChar('-');
        builder.padded(civil.day, 2);
        builder.appendChar(if (style == .display) ' ' else 'T');
        builder.padded(second_of_day / 3_600, 2);
        builder.appendChar(':');
        builder.padded(second_of_day % 3_600 / 60, 2);
        builder.appendChar(':');
        builder.padded(second_of_day % 60, 2);
        builder.fraction(instant.nanos, options.fraction_digits);
        switch (style) {
            .rfc3339 => switch (options.offset_style) {
                .none => {},
                .auto => if (self.offset_minutes != 0) builder.offset(self.offset_minutes) else builder.appendChar('Z'),
                .numeric => builder.offset(self.offset_minutes),
            },
            .display => {
                if (options.offset_style != .none) {
                    builder.appendChar(' ');
                    builder.utcOffset(self.offset_minutes);
                }
            },
        }
        return builder.finish();
    }
};

/// Calendar date/time in a zone.
pub const CivilDateTime = struct {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    nanos: u32,
    offset_minutes: i32,
};

/// Written timestamp text in a fixed inline buffer.
pub const TimestampText = struct {
    buffer: [MAX_RFC3339_BYTES]u8 = undefined,
    len: usize = 0,

    pub fn asStr(self: *const TimestampText) []const u8 {
        return self.buffer[0..self.len];
    }
};

pub const OffsetStyle = enum {
    /// `Z` for UTC, `±HH:MM` for any other offset.
    auto,
    /// Always `±HH:MM`, including `+00:00` for UTC.
    numeric,
    /// Omit the zone suffix (a local wall clock without a known zone).
    none,
};

pub const FormatOptions = struct {
    /// `null` trims trailing zeros (and writes nothing if zero); `0` writes
    /// no fraction; `1..9` writes exactly that many digits.
    fraction_digits: ?u4 = null,
    offset_style: OffsetStyle = .auto,
};

const TextBuilder = struct {
    buffer: [MAX_RFC3339_BYTES]u8 = undefined,
    len: usize = 0,

    fn appendChar(self: *TextBuilder, char: u8) void {
        std.debug.assert(self.len < self.buffer.len);
        self.buffer[self.len] = char;
        self.len += 1;
    }

    fn padded(self: *TextBuilder, number: u32, width: usize) void {
        var digits: [10]u8 = undefined;
        var value = number;
        var index: usize = digits.len;
        while (true) {
            index -= 1;
            digits[index] = '0' + @as(u8, @intCast(value % 10));
            value /= 10;
            if (value == 0) break;
        }
        const written = digits.len - index;
        var pad = width -| written;
        while (pad > 0) : (pad -= 1) self.appendChar('0');
        for (digits[index..]) |digit| self.appendChar(digit);
    }

    fn decimal(self: *TextBuilder, number: u32) void {
        var digits: [10]u8 = undefined;
        var value = number;
        var index: usize = digits.len;
        while (true) {
            index -= 1;
            digits[index] = '0' + @as(u8, @intCast(value % 10));
            value /= 10;
            if (value == 0) break;
        }
        for (digits[index..]) |digit| self.appendChar(digit);
    }

    /// Human display suffix: `UTC`, `UTC+8` or `UTC+5:30`.
    fn utcOffset(self: *TextBuilder, offset_minutes: i32) void {
        for ("UTC") |char| self.appendChar(char);
        if (offset_minutes == 0) return;
        const sign: u8 = if (offset_minutes < 0) '-' else '+';
        const magnitude: u32 = @intCast(if (offset_minutes < 0) -offset_minutes else offset_minutes);
        self.appendChar(sign);
        self.decimal(magnitude / 60);
        const minutes = magnitude % 60;
        if (minutes != 0) {
            self.appendChar(':');
            self.padded(minutes, 2);
        }
    }

    fn fraction(self: *TextBuilder, nanos: u32, requested: ?u4) void {
        const value = @min(nanos, 999_999_999);
        if (requested) |digits| {
            if (digits == 0) return;
            var digits_text: [9]u8 = undefined;
            var remaining = value;
            var index: usize = digits_text.len;
            while (index > 0) {
                index -= 1;
                digits_text[index] = '0' + @as(u8, @intCast(remaining % 10));
                remaining /= 10;
            }
            self.appendChar('.');
            const count: usize = @min(@as(usize, digits), 9);
            for (digits_text[0..count]) |digit| self.appendChar(digit);
            return;
        }
        if (value == 0) return;
        var digits_text: [9]u8 = undefined;
        var remaining = value;
        var index: usize = digits_text.len;
        while (index > 0) {
            index -= 1;
            digits_text[index] = '0' + @as(u8, @intCast(remaining % 10));
            remaining /= 10;
        }
        var end: usize = digits_text.len;
        while (end > 0 and digits_text[end - 1] == '0') end -= 1;
        self.appendChar('.');
        for (digits_text[0..end]) |digit| self.appendChar(digit);
    }

    fn offset(self: *TextBuilder, offset_minutes: i32) void {
        const sign: u8 = if (offset_minutes < 0) '-' else '+';
        const magnitude: u32 = @intCast(if (offset_minutes < 0) -offset_minutes else offset_minutes);
        self.appendChar(sign);
        self.padded(magnitude / 60, 2);
        self.appendChar(':');
        self.padded(magnitude % 60, 2);
    }

    fn finish(self: *const TextBuilder) TimestampText {
        var text = TimestampText{};
        @memcpy(text.buffer[0..self.len], self.buffer[0..self.len]);
        text.len = self.len;
        return text;
    }
};

/// A parsed timestamp: its instant plus the offset the text carried, if any.
pub const ParsedTimestamp = struct {
    instant: Instant,
    offset_minutes: ?i32,
};

/// Accepts RFC 3339 (`2024-01-02T03:04:05Z`, `...+08:00`) and local
/// `YYYY-MM-DD[ T]HH:MM:SS[.f]` text without an offset. A space or lowercase
/// `t` separator is accepted; `±HHMM` offsets are accepted too.
pub fn parseTimestamp(text: []const u8) ?ParsedTimestamp {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed.len < 19 or trimmed.len > 64) return null;
    if (trimmed[4] != '-' or trimmed[7] != '-') return null;
    if (trimmed[10] != 'T' and trimmed[10] != 't' and trimmed[10] != ' ') return null;
    if (trimmed[13] != ':' or trimmed[16] != ':') return null;

    const year = readDigits(trimmed[0..4]) orelse return null;
    const month = readDigits(trimmed[5..7]) orelse return null;
    const day = readDigits(trimmed[8..10]) orelse return null;
    const hour = readDigits(trimmed[11..13]) orelse return null;
    const minute = readDigits(trimmed[14..16]) orelse return null;
    const second = readDigits(trimmed[17..19]) orelse return null;
    if (year > 9999) return null;
    if (month < 1 or month > 12) return null;
    if (day == 0 or day > daysInMonth(year, month)) return null;
    if (hour > 23 or minute > 59 or second > 60) return null;

    var position: usize = 19;
    var nanos: u32 = 0;
    if (position < trimmed.len and trimmed[position] == '.') {
        position += 1;
        const start = position;
        while (position < trimmed.len and trimmed[position] >= '0' and trimmed[position] <= '9') {
            position += 1;
        }
        const digits = position - start;
        if (digits == 0 or digits > 9) return null;
        const fraction = readDigits(trimmed[start..position]) orelse return null;
        nanos = fraction * pow10(@intCast(9 - digits));
    }

    var offset_minutes: ?i32 = null;
    if (position < trimmed.len) {
        const marker = trimmed[position];
        if ((marker == 'Z' or marker == 'z') and position + 1 == trimmed.len) {
            offset_minutes = 0;
        } else if (marker == '+' or marker == '-') {
            const rest = trimmed[position + 1 ..];
            const magnitude: i32 = if (rest.len == 5 and rest[2] == ':') blk: {
                const hours = readDigits(rest[0..2]) orelse return null;
                const minutes = readDigits(rest[3..5]) orelse return null;
                if (hours > 23 or minutes > 59) return null;
                break :blk @intCast(hours * 60 + minutes);
            } else if (rest.len == 4) blk: {
                const hours = readDigits(rest[0..2]) orelse return null;
                const minutes = readDigits(rest[2..4]) orelse return null;
                if (hours > 23 or minutes > 59) return null;
                break :blk @intCast(hours * 60 + minutes);
            } else return null;
            offset_minutes = if (marker == '-') -magnitude else magnitude;
        } else {
            return null;
        }
    }

    const instant = Instant.fromCivil(
        @intCast(year),
        month,
        day,
        hour,
        minute,
        @min(second, 59),
        nanos,
        offset_minutes orelse 0,
    ) orelse return null;
    return .{ .instant = instant, .offset_minutes = offset_minutes };
}

/// Formats a parsed timestamp preserving whether it carried an offset. A
/// zone-less timestamp keeps its wall clock and omits the suffix.
pub fn formatParsedRfc3339(
    parsed: ParsedTimestamp,
    options: FormatOptions,
) ?TimestampText {
    var effective = options;
    if (parsed.offset_minutes) |offset| {
        if (options.offset_style == .none) effective.offset_style = .auto;
        const zone = Zone.fixed(offset) orelse return null;
        return zone.formatRfc3339(parsed.instant, effective);
    }
    effective.offset_style = .none;
    return Zone.utc.formatRfc3339(parsed.instant, effective);
}

/// Parses an X.509 certificate time: UTCTime `YYMMDDHHMMSSZ` (1950..2049 per
/// RFC 5280) or GeneralizedTime `YYYYMMDDHHMMSSZ`. Both are UTC.
pub fn parseX509(raw: []const u8) ?Instant {
    if (raw.len == 13 and raw[12] == 'Z') {
        const year = twoDigits(raw[0..2]) orelse return null;
        const full_year: i32 = if (year >= 50) 1900 + @as(i32, @intCast(year)) else 2000 + @as(i32, @intCast(year));
        return Instant.fromCivil(
            full_year,
            twoDigits(raw[2..4]) orelse return null,
            twoDigits(raw[4..6]) orelse return null,
            twoDigits(raw[6..8]) orelse return null,
            twoDigits(raw[8..10]) orelse return null,
            twoDigits(raw[10..12]) orelse return null,
            0,
            0,
        );
    }
    if (raw.len == 15 and raw[14] == 'Z') {
        const year = fourDigits(raw[0..4]) orelse return null;
        return Instant.fromCivil(
            @intCast(year),
            twoDigits(raw[4..6]) orelse return null,
            twoDigits(raw[6..8]) orelse return null,
            twoDigits(raw[8..10]) orelse return null,
            twoDigits(raw[10..12]) orelse return null,
            twoDigits(raw[12..14]) orelse return null,
            0,
            0,
        );
    }
    return null;
}

/// Days since 1970-01-01 for a proleptic Gregorian civil date.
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
    const month_guess = @divFloor(5 * day_of_year + 2, 153);
    const day: u32 = @intCast(day_of_year - @divFloor(153 * month_guess + 2, 5) + 1);
    const month: u32 = @intCast(if (month_guess < 10) month_guess + 3 else month_guess - 9);
    const year = year_of_era + era * 400 + @as(i64, if (month <= 2) 1 else 0);
    return .{ .year = year, .month = month, .day = day };
}

fn daysInMonth(year: u32, month: u32) u32 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if ((year % 4 == 0 and year % 100 != 0) or year % 400 == 0) 29 else 28,
        else => 0,
    };
}

fn parseOffset(text: []const u8) ?i32 {
    if (text.len < 2) return null;
    const sign = text[0];
    if (sign != '+' and sign != '-') return null;
    const rest = text[1..];
    var hours: i32 = 0;
    var minutes: i32 = 0;
    if (std.mem.indexOfScalar(u8, rest, ':')) |colon| {
        if (colon == 0 or colon > 2 or rest.len - colon - 1 == 0 or rest.len - colon - 1 > 2) return null;
        hours = @intCast(readDigits(rest[0..colon]) orelse return null);
        minutes = @intCast(readDigits(rest[colon + 1 ..]) orelse return null);
    } else if (rest.len == 4) {
        hours = @intCast(readDigits(rest[0..2]) orelse return null);
        minutes = @intCast(readDigits(rest[2..4]) orelse return null);
    } else if (rest.len >= 1 and rest.len <= 2) {
        hours = @intCast(readDigits(rest) orelse return null);
    } else return null;
    if (hours > 23 or minutes > 59) return null;
    const total = hours * 60 + minutes;
    if (total >= 24 * 60) return null;
    return if (sign == '-') -total else total;
}

fn startsWithIgnoreCase(text: []const u8, prefix: []const u8) bool {
    if (text.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(text[0..prefix.len], prefix);
}

fn readDigits(input: []const u8) ?u32 {
    if (input.len == 0) return null;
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

fn twoDigits(raw: []const u8) ?u32 {
    if (raw.len != 2) return null;
    return readDigits(raw);
}

fn fourDigits(raw: []const u8) ?u32 {
    if (raw.len != 4) return null;
    return readDigits(raw);
}

/// Fixed-offset IANA and Windows zone names. Daylight-saving zones are left
/// out on purpose; use the offset/bias recorded in the evidence for those.
const named_zones = [_]struct { name: []const u8, minutes: i32 }{
    .{ .name = "Asia/Shanghai", .minutes = 8 * 60 },
    .{ .name = "Asia/Chongqing", .minutes = 8 * 60 },
    .{ .name = "Asia/Harbin", .minutes = 8 * 60 },
    .{ .name = "Asia/Hong_Kong", .minutes = 8 * 60 },
    .{ .name = "Asia/Macau", .minutes = 8 * 60 },
    .{ .name = "Asia/Taipei", .minutes = 8 * 60 },
    .{ .name = "PRC", .minutes = 8 * 60 },
    .{ .name = "ROC", .minutes = 8 * 60 },
    .{ .name = "China Standard Time", .minutes = 8 * 60 },
    .{ .name = "Taipei Standard Time", .minutes = 8 * 60 },
    .{ .name = "Asia/Tokyo", .minutes = 9 * 60 },
    .{ .name = "Japan Standard Time", .minutes = 9 * 60 },
    .{ .name = "Asia/Seoul", .minutes = 9 * 60 },
    .{ .name = "Korea Standard Time", .minutes = 9 * 60 },
    .{ .name = "Asia/Singapore", .minutes = 8 * 60 },
    .{ .name = "Asia/Kuala_Lumpur", .minutes = 8 * 60 },
    .{ .name = "Asia/Manila", .minutes = 8 * 60 },
    .{ .name = "Singapore Standard Time", .minutes = 8 * 60 },
    .{ .name = "Asia/Bangkok", .minutes = 7 * 60 },
    .{ .name = "Asia/Ho_Chi_Minh", .minutes = 7 * 60 },
    .{ .name = "Asia/Jakarta", .minutes = 7 * 60 },
    .{ .name = "SE Asia Standard Time", .minutes = 7 * 60 },
    .{ .name = "Asia/Kolkata", .minutes = 5 * 60 + 30 },
    .{ .name = "Asia/Calcutta", .minutes = 5 * 60 + 30 },
    .{ .name = "India Standard Time", .minutes = 5 * 60 + 30 },
    .{ .name = "Asia/Karachi", .minutes = 5 * 60 },
    .{ .name = "Pakistan Standard Time", .minutes = 5 * 60 },
    .{ .name = "Asia/Kabul", .minutes = 4 * 60 + 30 },
    .{ .name = "Afghanistan Standard Time", .minutes = 4 * 60 + 30 },
    .{ .name = "Asia/Dubai", .minutes = 4 * 60 },
    .{ .name = "Asia/Muscat", .minutes = 4 * 60 },
    .{ .name = "Arabian Standard Time", .minutes = 4 * 60 },
    .{ .name = "Asia/Tehran", .minutes = 3 * 60 + 30 },
    .{ .name = "Iran Standard Time", .minutes = 3 * 60 + 30 },
    .{ .name = "Asia/Kathmandu", .minutes = 5 * 60 + 45 },
    .{ .name = "Nepal Standard Time", .minutes = 5 * 60 + 45 },
    .{ .name = "Asia/Dhaka", .minutes = 6 * 60 },
    .{ .name = "Central Asia Standard Time", .minutes = 6 * 60 },
    .{ .name = "Asia/Yangon", .minutes = 6 * 60 + 30 },
    .{ .name = "Myanmar Standard Time", .minutes = 6 * 60 + 30 },
    .{ .name = "Europe/Moscow", .minutes = 3 * 60 },
    .{ .name = "Russian Standard Time", .minutes = 3 * 60 },
};

const testing = std.testing;

test "raw counts convert to instances of their epoch" {
    const whole = Instant.fromUnix(1_700_000_000);
    const cases = [_]struct { conversion: Conversion, number: i64 }{
        .{ .conversion = .unix, .number = 1_700_000_000 },
        .{ .conversion = .unix_ms, .number = 1_700_000_000_000 },
        .{ .conversion = .unix_us, .number = 1_700_000_000_000_000 },
        .{ .conversion = .unix_ns, .number = 1_700_000_000_000_000_000 },
        .{ .conversion = .webkit, .number = 13_344_473_600_000_000 },
        .{ .conversion = .filetime, .number = 133_444_736_000_000_000 },
        .{ .conversion = .mac_absolute, .number = 721_692_800 },
        .{ .conversion = .mac_absolute_ns, .number = 721_692_800_000_000_000 },
    };
    for (cases) |case| {
        const converted = case.conversion.convert(.{ .integer = case.number }).?;
        try testing.expect(converted.eql(whole));
        try testing.expectEqualStrings(
            "2023-11-14T22:13:20Z",
            Zone.utc.formatRfc3339(converted, .{}).?.asStr(),
        );
    }

    const float_time = Conversion.mac_absolute.convert(.{ .float = 721_692_800.25 }).?;
    try testing.expectEqualStrings(
        "2023-11-14T22:13:20.25Z",
        Zone.utc.formatRfc3339(float_time, .{}).?.asStr(),
    );
    const negative = Conversion.mac_absolute.convert(.{ .float = -0.5 }).?;
    try testing.expectEqualStrings(
        "2000-12-31T23:59:59.5Z",
        Zone.utc.formatRfc3339(negative, .{}).?.asStr(),
    );

    try testing.expectEqualStrings(
        "2023-11-14T22:13:20.123456789Z",
        Zone.utc.formatRfc3339(
            Conversion.mac_absolute_ns.convert(.{ .integer = 721_692_800_123_456_789 }).?,
            .{},
        ).?.asStr(),
    );
}

test "convert keeps zero and read treats it as never" {
    const epoch = Conversion.unix.convert(.{ .integer = 0 }).?;
    try testing.expectEqualStrings("1970-01-01T00:00:00Z", Zone.utc.formatRfc3339(epoch, .{}).?.asStr());
    try testing.expectEqual(null, Conversion.unix.read(.{ .integer = 0 }));
    try testing.expectEqual(null, Conversion.unix.read(.{ .float = 0.0 }));
    try testing.expectEqual(null, Conversion.unix.read(.{ .integer = std.math.maxInt(i64) }));
    try testing.expectEqual(null, Conversion.unix.read(.{ .float = std.math.nan(f64) }));
    try testing.expectEqual(null, Conversion.mac_absolute.read(.{ .integer = 63_113_904_000 }));
    try testing.expect(Conversion.unix.read(.{ .integer = 1_700_000_000 }) != null);
}

test "epoch constructors preserve sub-second parts" {
    try testing.expectEqualStrings(
        "2024-01-02T03:04:05.5Z",
        Zone.utc.formatRfc3339(Instant.fromUnixSecondsNanos(1_704_164_645, 500_000_000), .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "1969-12-31T23:59:59.999Z",
        Zone.utc.formatRfc3339(Instant.fromUnixMillis(-1), .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "1970-01-01T00:00:00.000001Z",
        Zone.utc.formatRfc3339(Instant.fromUnixMicros(1), .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "1970-01-01T00:00:00Z",
        Zone.utc.formatRfc3339(Instant.fromFiletime(116_444_736_000_000_000), .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "1601-01-01T00:00:00Z",
        Zone.utc.formatRfc3339(Instant.fromFiletime(0), .{}).?.asStr(),
    );
}

test "a timestamp renders in the requested zone" {
    const instant = Instant.fromUnix(1_785_205_283); // 2026-07-28T02:21:23Z
    const plus_eight = Zone.fixed(8 * 60).?;
    try testing.expectEqualStrings(
        "2026-07-28T02:21:23Z",
        Zone.utc.formatRfc3339(instant, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-28T10:21:23+08:00",
        plus_eight.formatRfc3339(instant, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-28T10:21:23+08:00",
        (Zone.parse("Asia/Shanghai") orelse return error.TestUnexpectedResult)
            .formatRfc3339(instant, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-28T10:21:23+08:00",
        (Zone.parse("UTC+8") orelse return error.TestUnexpectedResult)
            .formatRfc3339(instant, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-28T10:21:23+08:00",
        (Zone.parse("+0800") orelse return error.TestUnexpectedResult)
            .formatRfc3339(instant, .{}).?.asStr(),
    );

    const west = Zone.fixed(-5 * 60).?;
    try testing.expectEqualStrings(
        "2026-07-27T21:21:23-05:00",
        west.formatRfc3339(instant, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-28T02:21:23+00:00",
        Zone.utc.formatRfc3339(instant, .{ .offset_style = .numeric }).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-28T02:21:23",
        Zone.utc.formatRfc3339(instant, .{ .offset_style = .none }).?.asStr(),
    );
}

test "display text uses a space and UTC offset suffix" {
    const instant = Instant.fromUnix(1_785_205_283); // 2026-07-28T02:21:23Z
    const plus_eight = Zone.fixed(8 * 60).?;
    try testing.expectEqualStrings(
        "2026-07-28 10:21:23 UTC+8",
        plus_eight.formatDisplay(instant, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-28 02:21:23 UTC",
        Zone.utc.formatDisplay(instant, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-27 21:21:23 UTC-5",
        Zone.fixed(-5 * 60).?.formatDisplay(instant, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-28 07:51:23 UTC+5:30",
        Zone.parse("Asia/Kolkata").?.formatDisplay(instant, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-28 10:21:23",
        plus_eight.formatDisplay(instant, .{ .offset_style = .none }).?.asStr(),
    );
}

test "fractions and civil dates round-trip" {
    const instant = Instant.fromUnixMillis(1_784_265_393_980);
    const zone = Zone.fixed(8 * 60).?;
    const trimmed = zone.formatRfc3339(instant, .{}).?.asStr();
    try testing.expectEqualStrings("2026-07-17T13:16:33.98+08:00", trimmed);
    try testing.expectEqualStrings(
        "2026-07-17T13:16:33.980+08:00",
        zone.formatRfc3339(instant, .{ .fraction_digits = 3 }).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2026-07-17T13:16:33+08:00",
        zone.formatRfc3339(instant, .{ .fraction_digits = 0 }).?.asStr(),
    );

    const local = zone.localTime(instant);
    try testing.expectEqual(@as(i64, 2026), local.year);
    try testing.expectEqual(@as(u32, 7), local.month);
    try testing.expectEqual(@as(u32, 17), local.day);
    try testing.expectEqual(@as(u32, 13), local.hour);
    try testing.expectEqual(@as(u32, 16), local.minute);
    try testing.expectEqual(@as(u32, 33), local.second);
    try testing.expectEqual(@as(u32, 980_000_000), local.nanos);

    const built = Instant.fromCivil(1975, 2, 26, 2, 43, 51, 375_379_785, 480).?;
    const utc = Zone.utc.formatRfc3339(built, .{}).?.asStr();
    try testing.expectEqualStrings("1975-02-25T18:43:51.375379785Z", utc);
    try testing.expectEqualStrings(
        "1975-02-26T02:43:51.375379785+08:00",
        zone.formatRfc3339(built, .{}).?.asStr(),
    );

    try testing.expectEqual(null, Instant.fromCivil(2023, 2, 29, 0, 0, 0, 0, 0));
    try testing.expectEqual(null, Instant.fromCivil(2024, 13, 1, 0, 0, 0, 0, 0));
    try testing.expectEqual(@as(i64, 0), daysFromCivil(1970, 1, 1));
    try testing.expectEqual(@as(i64, -1), daysFromCivil(1969, 12, 31));
    try testing.expectEqual(@as(i64, 19_752), daysFromCivil(2024, 1, 30));
}

test "zone names and offsets parse without guessing DST" {
    try testing.expectEqual(@as(i32, 0), Zone.parse("Z").?.offset_minutes);
    try testing.expectEqual(@as(i32, 0), Zone.parse("UTC").?.offset_minutes);
    try testing.expectEqual(@as(i32, 480), Zone.parse("+08:00").?.offset_minutes);
    try testing.expectEqual(@as(i32, -300), Zone.parse("-05:00").?.offset_minutes);
    try testing.expectEqual(@as(i32, 480), Zone.parse("China Standard Time").?.offset_minutes);
    try testing.expectEqual(@as(i32, 330), Zone.parse("Asia/Kolkata").?.offset_minutes);
    try testing.expectEqual(@as(?Zone, null), Zone.parse("America/New_York"));
    try testing.expectEqual(@as(?Zone, null), Zone.parse("+24:00"));
    try testing.expectEqual(@as(?Zone, null), Zone.parse("not a zone"));
}

test "timestamp text parses RFC 3339 and local forms" {
    const utc = parseTimestamp("2024-01-02T03:04:05Z").?;
    try testing.expectEqual(@as(i64, 1_704_164_645), utc.instant.seconds);
    try testing.expectEqual(@as(?i32, 0), utc.offset_minutes);

    const offset = parseTimestamp("2024-01-02T11:04:05.5+08:00").?;
    try testing.expectEqual(@as(i64, 1_704_164_645), offset.instant.seconds);
    try testing.expectEqual(@as(u32, 500_000_000), offset.instant.nanos);
    try testing.expectEqual(@as(?i32, 480), offset.offset_minutes);

    const local = parseTimestamp("2024-01-02 03:04:05").?;
    try testing.expectEqual(@as(?i32, null), local.offset_minutes);
    try testing.expectEqualStrings(
        "2024-01-02T03:04:05",
        formatParsedRfc3339(local, .{}).?.asStr(),
    );
    try testing.expectEqualStrings(
        "2024-01-02T11:04:05.5+08:00",
        formatParsedRfc3339(offset, .{}).?.asStr(),
    );

    try testing.expectEqual(@as(?ParsedTimestamp, null), parseTimestamp("2023-02-29T00:00:00Z"));
    try testing.expectEqual(@as(?ParsedTimestamp, null), parseTimestamp("2024-01-02T03:04Z"));
    try testing.expectEqual(@as(?ParsedTimestamp, null), parseTimestamp("yesterday"));
}

test "X.509 times parse to UTC instants" {
    const utc_2024 = parseX509("240101000000Z").?;
    try testing.expectEqualStrings(
        "2024-01-01T00:00:00Z",
        Zone.utc.formatRfc3339(utc_2024, .{}).?.asStr(),
    );
    const utc_1999 = parseX509("991231235959Z").?;
    try testing.expectEqualStrings(
        "1999-12-31T23:59:59Z",
        Zone.utc.formatRfc3339(utc_1999, .{}).?.asStr(),
    );
    const general = parseX509("20340101000000Z").?;
    try testing.expectEqualStrings(
        "2034-01-01T00:00:00Z",
        Zone.utc.formatRfc3339(general, .{}).?.asStr(),
    );
    try testing.expectEqual(@as(?Instant, null), parseX509("240101000000"));
    try testing.expectEqual(@as(?Instant, null), parseX509("24010100000"));
    try testing.expectEqual(@as(?Instant, null), parseX509(""));
}
