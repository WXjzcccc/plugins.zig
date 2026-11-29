//! A palette of record-type icons, ready to hand to `RecordSchema.withIcon`.
//!
//! These are the drawings the repository's plugins use: flat 24×24 glyphs with
//! explicit colours, so they render as images in light and dark themes alike.
//! A plugin that needs a more specific drawing embeds its own file instead
//! (`@embedFile("icons/<name>.svg")` under the plugin's `src/`); everything
//! here goes through the same checks ([`icon`]).
//!
//! One concept keeps one icon across plugins: a user is `user` everywhere, a
//! network endpoint `network`, a saved password `credential`.

const std = @import("std");

/// The plugin itself: a puzzle piece.
pub const plugin =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#b45309\"/>" ++
    "<path d=\"M9.2 5.4h2.6a2 2 0 1 1 4 0h2.8v3a2 2 0 1 1 0 4v6.2h-6.2a2 2 0 1 0-4 0H5.4v-2.8a2 2 0 1 0 0-4V5.4z\" " ++
    "fill=\"#ffffff\"/></svg>";

/// The detected operating system or its base information.
pub const system =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#4f6bed\"/>" ++
    "<rect x=\"3.6\" y=\"5.2\" width=\"16.8\" height=\"10.6\" rx=\"2\" fill=\"#ffffff\"/>" ++
    "<rect x=\"9.4\" y=\"17.2\" width=\"5.2\" height=\"2\" rx=\"1\" fill=\"#ffffff\"/></svg>";

/// A person: account, device user, owner of a trace.
pub const user =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#8b5cf6\"/>" ++
    "<circle cx=\"12\" cy=\"9.2\" r=\"3.4\" fill=\"#ffffff\"/>" ++
    "<path d=\"M5.8 19.2c.4-3.6 2.9-5.8 6.2-5.8s5.8 2.2 6.2 5.8z\" fill=\"#ffffff\"/></svg>";

/// A network endpoint: interface, Wi-Fi network, remote session.
pub const network =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#0ea5e9\"/>" ++
    "<circle cx=\"12\" cy=\"12\" r=\"7.2\" fill=\"none\" stroke=\"#ffffff\" stroke-width=\"1.7\"/>" ++
    "<path d=\"M4.9 12h14.2M12 4.9c3 3.5 3 10.7 0 14.2M12 4.9c-3 3.5-3 10.7 0 14.2\" " ++
    "fill=\"none\" stroke=\"#ffffff\" stroke-width=\"1.5\"/></svg>";

/// Installed software, an upgrade, an archive entry set.
pub const package =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#f59e0b\"/>" ++
    "<path d=\"M12 4.4 19 8.2v7.6L12 19.6 5 15.8V8.2z\" fill=\"none\" stroke=\"#ffffff\" " ++
    "stroke-width=\"1.7\"/><path d=\"M5 8.2l7 3.8 7-3.8M12 12v7.6\" fill=\"none\" " ++
    "stroke=\"#ffffff\" stroke-width=\"1.5\"/></svg>";

/// A file or document on the evidence.
pub const file =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#64748b\"/>" ++
    "<rect x=\"7\" y=\"4.2\" width=\"10\" height=\"15.6\" rx=\"1.6\" fill=\"#ffffff\"/>" ++
    "<path d=\"M9.4 9h5.2M9.4 12h5.2M9.4 15h3.4\" stroke=\"#64748b\" stroke-width=\"1.5\" " ++
    "fill=\"none\"/></svg>";

/// An application, a component or a program entry.
pub const app =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#16a34a\"/>" ++
    "<rect x=\"4.4\" y=\"4.4\" width=\"6.6\" height=\"6.6\" rx=\"1.6\" fill=\"#ffffff\"/>" ++
    "<rect x=\"13\" y=\"4.4\" width=\"6.6\" height=\"6.6\" rx=\"1.6\" fill=\"#ffffff\"/>" ++
    "<rect x=\"4.4\" y=\"13\" width=\"6.6\" height=\"6.6\" rx=\"1.6\" fill=\"#ffffff\"/>" ++
    "<rect x=\"13\" y=\"13\" width=\"6.6\" height=\"6.6\" rx=\"1.6\" fill=\"#ffffff\"/></svg>";

/// Credentials: passwords, keys, certificates, authorisations.
pub const credential =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#dc2626\"/>" ++
    "<circle cx=\"9\" cy=\"9\" r=\"3.2\" fill=\"none\" stroke=\"#ffffff\" stroke-width=\"1.9\"/>" ++
    "<path d=\"M11.4 11.4 18 18M15 15l2.2-2.2M17.6 17.6 19.8 15.4\" fill=\"none\" " ++
    "stroke=\"#ffffff\" stroke-width=\"1.9\"/></svg>";

/// A log, an event stream or a diagnostic listing.
pub const log =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#6b7280\"/>" ++
    "<rect x=\"4.6\" y=\"5\" width=\"14.8\" height=\"14\" rx=\"2\" fill=\"#ffffff\"/>" ++
    "<path d=\"M7.6 9h8.8M7.6 12h8.8M7.6 15h5.4\" stroke=\"#6b7280\" stroke-width=\"1.5\" " ++
    "fill=\"none\"/></svg>";

/// A database connection.
pub const database =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#0d9488\"/>" ++
    "<ellipse cx=\"12\" cy=\"6.6\" rx=\"6.2\" ry=\"2.5\" fill=\"#ffffff\"/>" ++
    "<path d=\"M5.8 6.6v10.8c0 1.4 2.8 2.5 6.2 2.5s6.2-1.1 6.2-2.5V6.6\" fill=\"none\" " ++
    "stroke=\"#ffffff\" stroke-width=\"1.7\"/><path d=\"M5.8 12c0 1.4 2.8 2.5 6.2 2.5s6.2-1.1 6.2-2.5\" " ++
    "fill=\"none\" stroke=\"#ffffff\" stroke-width=\"1.5\"/></svg>";

/// A conversation: messages, chats, mail.
pub const message =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#db2777\"/>" ++
    "<path d=\"M5.2 6.4h13.6v8.8h-6.4l-4.2 3.2v-3.2H5.2z\" fill=\"#ffffff\"/></svg>";

/// A phone, a tablet or another device the evidence describes.
pub const device =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#2563eb\"/>" ++
    "<rect x=\"7.4\" y=\"3.4\" width=\"9.2\" height=\"17.2\" rx=\"2.2\" fill=\"#ffffff\"/>" ++
    "<path d=\"M10.8 6.4h2.4\" stroke=\"#2563eb\" stroke-width=\"1.6\" stroke-linecap=\"round\" " ++
    "fill=\"none\"/></svg>";

/// A time: boot records, logins, timeline events.
pub const time =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#9333ea\"/>" ++
    "<circle cx=\"12\" cy=\"12\" r=\"7.4\" fill=\"none\" stroke=\"#ffffff\" stroke-width=\"1.7\"/>" ++
    "<path d=\"M12 7.6V12l3.4 2.1\" fill=\"none\" stroke=\"#ffffff\" stroke-width=\"1.7\" " ++
    "stroke-linecap=\"round\"/></svg>";

/// A finding: permissions, detections, hardening, refusals.
pub const shield =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#e11d48\"/>" ++
    "<path d=\"M12 4.2 18.2 6.4v5.4c0 3.8-2.6 6.6-6.2 8-3.6-1.4-6.2-4.2-6.2-8V6.4z\" " ++
    "fill=\"#ffffff\"/></svg>";

/// A place: a GNSS fix, a location trace.
pub const location =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#059669\"/>" ++
    "<path d=\"M12 3.8c3.2 0 5.8 2.5 5.8 5.7 0 4.2-5.8 10.3-5.8 10.3S6.2 13.7 6.2 9.5c0-3.2 2.6-5.7 5.8-5.7z\" " ++
    "fill=\"#ffffff\"/><circle cx=\"12\" cy=\"9.5\" r=\"2.1\" fill=\"#059669\"/></svg>";

/// A paired wireless device.
pub const bluetooth =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#4f46e5\"/>" ++
    "<path d=\"M9 7.6 15 16.4 12 19V5l3 2.6-6 8.8\" fill=\"none\" stroke=\"#ffffff\" " ++
    "stroke-width=\"1.8\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/></svg>";

/// A starting point: the template plugin's own record.
pub const template =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">" ++
    "<rect width=\"24\" height=\"24\" rx=\"6\" fill=\"#475569\"/>" ++
    "<path d=\"M12 3.8 19.6 8 12 12.2 4.4 8z\" fill=\"#ffffff\"/>" ++
    "<path d=\"M4.4 12 12 16.2 19.6 12M4.4 15.8 12 20l7.6-4.2\" fill=\"none\" " ++
    "stroke=\"#ffffff\" stroke-width=\"1.5\"/></svg>";

/// Every icon of the palette, for a plugin that tests its own schemas.
pub const all = [_][]const u8{
    plugin,   system,   user,    network, package, file,   app,      credential,
    log,      database, message, device,  time,    shield, location, bluetooth,
    template,
};

const testing = std.testing;
const icon = @import("icon.zig");

test "every palette icon is an icon the host renders" {
    for (all) |svg| {
        try icon.validate(svg);
    }
    // Evidence pictures are tiny; a palette entry is a few hundred bytes.
    for (all) |svg| try testing.expect(svg.len < 1024);
}
