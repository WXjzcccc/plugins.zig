//! Numbers read as times: seconds, milliseconds or finer units counted from the
//! epoch of the system that wrote them.
//!
//!     const visited = lc.time.TimeConversion.mac_absolute.read(.{ .float = rowValue });
//!
//! Values that stand for "never" (zero, and Apple's distant future) and times
//! outside the years 1 to 9999 read as `null`, matching the Rust SDK's
//! `TimeConversion`.

const std = @import("std");

const record = @import("record.zig");

/// Seconds from 1601-01-01 to 1970-01-01.
const SECONDS_1601_TO_1970: i64 = 11_644_473_600;
/// Seconds from 1970-01-01 to 2001-01-01.
const SECONDS_1970_TO_2001: i64 = 978_307_200;
/// The "never" of Apple's systems: 4001-01-01.
const DISTANT_FUTURE: i64 = 64_092_211_200;
/// The range `Timestamp` writes: years 1 to 9999.
const EARLIEST: i64 = -62_135_596_800;
const LATEST: i64 = 253_402_300_799;

/// A number that counts time.
pub const TimeNumber = union(enum) {
    integer: i64,
    float: f64,
};

/// A number read as a time, in UTC.
pub const TimeConversion = enum {
    /// Seconds since 1970-01-01.
    unix,
    /// Milliseconds since 1970-01-01.
    unix_ms,
    /// Microseconds since 1970-01-01.
    unix_us,
    /// Nanoseconds since 1970-01-01.
    unix_ns,
    /// Microseconds since 1601-01-01 (Chrome, WebKit).
    webkit,
    /// 100-nanosecond intervals since 1601-01-01 (Windows FILETIME).
    filetime,
    /// Seconds since 2001-01-01 (Apple Cocoa, Core Data).
    mac_absolute,
    /// Nanoseconds since 2001-01-01 (Apple Messages).
    mac_absolute_ns,

    /// The time `number` counts to, in UTC. `null` for what stands for
    /// "never": zero, and Apple's distant future. `null` too for times
    /// outside the years 1 to 9999.
    pub fn read(self: TimeConversion, number: TimeNumber) ?record.Timestamp {
        const nanos = switch (number) {
            .integer => |value| blk: {
                if (value == 0) return null;
                break :blk self.integer(value);
            },
            .float => |value| blk: {
                if (value == 0.0) return null;
                if (@floor(value) == value and @abs(value) < 9.0e15) {
                    if (value < @as(f64, @floatFromInt(std.math.minInt(i64))) or
                        value > @as(f64, @floatFromInt(std.math.maxInt(i64))))
                    {
                        return null;
                    }
                    return self.read(.{ .integer = @intFromFloat(value) });
                }
                break :blk self.float(value);
            },
        } orelse return null;
        return self.finish(nanos.seconds, nanos.nanos);
    }

    /// Counts per second, and the Unix seconds of the epoch.
    const Scale = struct { per_second: i128, epoch: i128 };

    fn scale(self: TimeConversion) Scale {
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

    const Nanos = struct { seconds: i64, nanos: u32 };

    /// Unix seconds and nanoseconds of an integer.
    fn integer(self: TimeConversion, number: i64) ?Nanos {
        const units = self.scale();
        const seconds = @divFloor(@as(i128, number), units.per_second) + units.epoch;
        const nanos = @mod(@as(i128, number), units.per_second) *
            @divExact(@as(i128, 1_000_000_000), units.per_second);
        return .{
            .seconds = std.math.cast(i64, seconds) orelse return null,
            .nanos = std.math.cast(u32, nanos) orelse return null,
        };
    }

    /// Unix seconds and nanoseconds of a fractional number. A 64-bit float
    /// keeps today's seconds to a fraction of a microsecond: finer digits are
    /// noise.
    fn float(self: TimeConversion, number: f64) ?Nanos {
        const units = self.scale();
        const seconds = number / @as(f64, @floatFromInt(units.per_second)) +
            @as(f64, @floatFromInt(units.epoch));
        if (!std.math.isFinite(seconds) or @abs(seconds) > 1.0e12) return null;
        const micros_float = @round(seconds * 1.0e6);
        if (micros_float < @as(f64, @floatFromInt(std.math.minInt(i64))) or
            micros_float > @as(f64, @floatFromInt(std.math.maxInt(i64))))
        {
            return null;
        }
        const micros: i64 = @intFromFloat(micros_float);
        const nanos = @mod(@as(i128, micros), 1_000_000) * 1_000;
        return .{
            .seconds = @divFloor(micros, 1_000_000),
            .nanos = std.math.cast(u32, nanos) orelse return null,
        };
    }

    /// Rejects Apple's "never" and times outside the years 1 to 9999.
    fn finish(self: TimeConversion, seconds: i64, nanos: u32) ?record.Timestamp {
        const never = self == .mac_absolute and seconds == DISTANT_FUTURE;
        if (never or seconds < EARLIEST or seconds > LATEST) return null;
        return record.Timestamp.fromUnixNanos(seconds, nanos);
    }
};

const testing = std.testing;

test "numbers read as times of their epoch" {
    const read = struct {
        fn time(conversion: TimeConversion, number: TimeNumber) ?[]const u8 {
            const timestamp = conversion.read(number) orelse return null;
            return timestamp.asStr();
        }
    }.time;
    const whole = "2023-11-14T22:13:20Z";
    const cases = [_]struct { conversion: TimeConversion, number: i64 }{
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
        try testing.expectEqualStrings(whole, read(case.conversion, .{ .integer = case.number }).?);
    }

    try testing.expectEqualStrings(
        "2023-11-14T22:13:20.25Z",
        read(.mac_absolute, .{ .float = 721_692_800.25 }).?,
    );
    try testing.expectEqualStrings(
        "2023-11-14T22:13:20.123456789Z",
        read(.mac_absolute_ns, .{ .integer = 721_692_800_123_456_789 }).?,
    );
    try testing.expectEqualStrings(
        "2000-12-31T23:59:59.5Z",
        read(.mac_absolute, .{ .float = -0.5 }).?,
    );

    for ([_]TimeNumber{ .{ .integer = 0 }, .{ .float = 0.0 } }) |never| {
        try testing.expectEqual(null, read(.unix, never));
    }
    try testing.expectEqual(null, read(.unix, .{ .integer = std.math.maxInt(i64) }));
    try testing.expectEqual(null, read(.unix, .{ .float = std.math.nan(f64) }));
    try testing.expectEqual(null, read(.mac_absolute, .{ .integer = 63_113_904_000 }));
}
