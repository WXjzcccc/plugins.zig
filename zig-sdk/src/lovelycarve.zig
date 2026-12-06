//! LovelyCarve plugin SDK for Zig — LPP v3 over the C ABI v1, behind one
//! import:
//!
//! ```zig
//! const lc = @import("lovelycarve");
//!
//! const RELEASE_SCHEMA = lc.RecordSchema.new("demo.release", "系统信息", &.{
//!     lc.Field.new("key", "英文名称", .text).asKey(),
//!     lc.Field.new("value", "值", .text),
//! });
//!
//! fn analyze(run: *const lc.Run) lc.Error!void {
//!     const view = try run.requireView();
//!     const file = (try view.open("etc/os-release")) orelse return;
//!     try run.record("demo.release", &.{ lc.wire.str("NAME"), lc.wire.str("Demo") })
//!         .from(&file)
//!         .emit();
//! }
//!
//! pub const plugin = lc.Plugin{
//!     .id = "com.example.demo",
//!     .records = &.{RELEASE_SCHEMA},
//!     .analyzers = &.{lc.analyzer("demo", analyze)},
//! };
//!
//! comptime {
//!     lc.exportPlugin(@This());
//! }
//! ```
//!
//! Every module is also reachable on its own (`@import("lovelycarve").wire`),
//! which keeps the SDK usable from tests that only need one piece.

/// The C ABI v1 layouts, mirroring `sdk/include/lovelycarve_plugin.h`.
pub const abi = @import("abi.zig");

/// The MessagePack subset LPP frames use, plus the dynamic `Value` type.
pub const wire = @import("wire.zig");

/// JSON output for `plugin.json` and `plugin.hello`.
pub const json = @import("json.zig");

/// Descriptor format 3: `plugin.json`, `plugin.hello` and the hash.
pub const descriptor = @import("descriptor.zig");
pub const Detector = descriptor.Detector;
pub const AnalyzerOption = descriptor.AnalyzerOption;
pub const Requires = descriptor.Requires;

/// Payload helpers: field lookup, optionals, ranges, byte replies.
pub const value = @import("value.zig");

/// The LPP error codes and the fault slot that carries their messages.
pub const errorcodes = @import("error.zig");
pub const Error = errorcodes.Error;
pub const Fault = errorcodes.Fault;

/// `splitLines` / `decodeLossy` for parsers of text evidence.
pub const text = @import("text.zig");

/// Numbers read as times: Unix, WebKit, FILETIME and Apple epochs.
pub const time = @import("time.zig");
pub const TimeConversion = time.TimeConversion;

/// Property lists: parsing XML and binary documents, and NSKeyedArchiver.
pub const plist = @import("plist.zig");

/// LPP v3 method names, limits and payload types (`run.start`, `file.*`, ...).
pub const protocol = @import("protocol.zig");

/// Icon checks: the SVG documents a plugin and its record types carry.
pub const icon = @import("icon.zig");

/// A palette of record-type icons (`icons.user`, `icons.network`, ...).
pub const icons = @import("icons.zig");

/// Record schemas: the typed shape of what an analyzer emits.
pub const schema = @import("schema.zig");
pub const Field = schema.Field;
pub const FieldKind = schema.FieldKind;
pub const PropertyLayout = schema.PropertyLayout;
pub const MessageLayout = schema.MessageLayout;
pub const MediaLayout = schema.MediaLayout;
pub const RecordSchema = schema.RecordSchema;

/// Reading the records of other analyzers (`records.read`).
pub const reads = @import("reads.zig");
pub const Reads = reads.Reads;
pub const BlobInfo = reads.BlobInfo;

/// Records and their values: timestamps, severities, sources, dynamic records.
pub const record = @import("record.zig");
pub const DynamicRecord = record.DynamicRecord;
pub const Severity = record.Severity;
pub const SourceRef = record.SourceRef;
pub const Timestamp = record.Timestamp;
pub const Blob = record.Blob;
pub const FileLocation = record.FileLocation;
pub const RecordRef = record.RecordRef;
pub const Geo = record.Geo;
pub const Url = record.Url;

/// Host services: SQLite, text, property lists and registry hives.
pub const services = @import("services.zig");
pub const Sqlite = services.Sqlite;
pub const SqliteKey = services.SqliteKey;
pub const SqliteRow = services.SqliteRow;
pub const TextReader = services.TextReader;
pub const TextLine = services.TextLine;
pub const Plist = services.Plist;
pub const Registry = services.Registry;
pub const RegistryKey = services.RegistryKey;
pub const RegistryValue = services.RegistryValue;
pub const DeletedRow = services.DeletedRow;
pub const ServiceFile = services.ServiceFile;

/// Path-pattern validation for declared inputs and `view.find`.
pub const glob = @import("glob.zig");

/// Host calls, cancellation and logging.
pub const host = @import("host.zig");
pub const Context = host.Context;
pub const HostConnection = host.HostConnection;
pub const LogLevel = host.LogLevel;

/// Read-only image sources handed to a filesystem parser.
pub const source = @import("source.zig");
pub const Source = source.Source;

/// Volumes, parsers and the frozen `fs.*` DTOs.
pub const filesystem = @import("filesystem.zig");
pub const Attributes = filesystem.Attributes;
pub const FileSystemParser = filesystem.FileSystemParser;
pub const FsNode = filesystem.FsNode;
pub const FsStat = filesystem.FsStat;
pub const NodeKind = filesystem.NodeKind;
pub const NodePage = filesystem.NodePage;
pub const Probe = filesystem.Probe;
pub const Timestamps = filesystem.Timestamps;
pub const Volume = filesystem.Volume;
/// Wraps a `Volume` implementation into the vtable the runtime calls.
pub const volumeOf = filesystem.volumeOf;
/// Wraps a `FileSystemParser` implementation into its vtable.
pub const parserOf = filesystem.parserOf;

/// Read-only file handles issued for one run.
pub const file = @import("file.zig");
pub const FileRef = file.FileRef;
pub const MaterializedFile = file.MaterializedFile;

/// A run's read-only path tree (`view.*`).
pub const view = @import("view.zig");
pub const Node = view.Node;
pub const ViewNodeKind = view.NodeKind;
pub const View = view.View;

/// What a plugin declares about itself: identity, record types, analyzers.
pub const plugin_mod = @import("plugin.zig");
pub const Plugin = plugin_mod.Plugin;
pub const analyzer = plugin_mod.analyzer;
pub const Analyzer = plugin_mod.Analyzer;

/// The run an analyzer works in and the records it emits.
pub const run = @import("run.zig");
pub const Emit = run.Emit;
pub const Options = run.Options;
pub const Profile = run.Profile;
pub const Run = run.Run;

/// The C ABI plumbing: the entry point, dispatch and cancellation.
pub const runtime = @import("runtime.zig");
pub const exportPlugin = runtime.exportPlugin;
pub const entry = runtime.entry;

/// Test doubles: a fake host table and a driver, so a plugin's own tests can
/// exercise the real C ABI without a running LovelyCarve.
pub const testing = @import("testing.zig");

/// The host read limit: one `file.read` / `source.read` returns at most 4 MiB.
pub const MAX_HOST_READ: usize = 4 * 1024 * 1024;

/// The LPP protocol version this SDK speaks.
pub const PROTOCOL_VERSION: u16 = protocol.VERSION;

test {
    // Pull every module's tests into `zig build test`.
    _ = abi;
    _ = wire;
    _ = json;
    _ = descriptor;
    _ = value;
    _ = errorcodes;
    _ = text;
    _ = time;
    _ = plist;
    _ = protocol;
    _ = schema;
    _ = icon;
    _ = icons;
    _ = record;
    _ = reads;
    _ = services;
    _ = glob;
    _ = host;
    _ = source;
    _ = filesystem;
    _ = file;
    _ = view;
    _ = run;
    _ = plugin_mod;
    _ = runtime;
    _ = testing;
}
