//! Length-prefixed message framing for the client/daemon Unix socket.
//!
//! Wire format, little endian:
//!
//!   | type: u8 | payload_len: u32 | payload: [payload_len]u8 |
//!
//! Payloads are opaque bytes; structured payloads (sizes, command argv)
//! are encoded by the helpers below.

const std = @import("std");

/// Maximum payload size. Anything larger is a protocol error; this bounds
/// memory used by a malicious or corrupt peer.
pub const max_payload = 1 << 20;

pub const header_len = 5;

pub const MsgType = enum(u8) {
    // Client to daemon.
    attach = 1,
    input = 2,
    resize = 3,
    detach_req = 4,
    command = 5,
    /// Marks this connection as a `boo ui` view. Sent right before the
    /// attach so the daemon replays scrollback history on attach. A
    /// daemon from before this message existed ignores the unknown type
    /// and simply attaches the view with no history, so a new ui client
    /// stays compatible with an already-running older daemon.
    ui = 6,
    /// The background color of the client's real terminal, as a
    /// `RgbPayload`. The client probes its terminal once at startup and
    /// reports the answer so the daemon can satisfy OSC 11 background
    /// queries (and the color-scheme DSR) from inside the session, where
    /// the application can no longer reach the real terminal. An older
    /// daemon ignores the unknown type, so theme detection simply stays
    /// as it was before this message existed.
    bg_color = 7,
    /// The capabilities a client wants, as names separated by spaces
    /// (`cap_pages`), sent before the attach. A daemon that has any of
    /// them answers with `caps` before anything else the attach brings;
    /// a daemon from before this message ignores it and never answers,
    /// so the first other frame tells the client it has none.
    hello = 8,
    /// Move the attached client's page of history (`ScrollPayload`).
    /// Needs `cap_pages`.
    scroll = 9,
    /// A mouse event for the application (`MousePayload`), which the
    /// daemon encodes from the session's own terminal modes. Needs
    /// `cap_pages`.
    mouse = 10,

    // Daemon to client.
    output = 64,
    detached = 65,
    exit = 66,
    ok = 67,
    err = 68,
    /// Which screen the application is on ("alt" or "primary"),
    /// sent alongside every repaint. The passthrough strips screen
    /// toggles, so clients cannot tell on their own; the ui uses it
    /// to decide what a wheel over the viewport should do.
    screen = 69,
    /// The answer to `hello`: the capabilities this daemon has among
    /// those asked for.
    caps = 70,
    /// The answer to every `scroll`: "history" when a page is on the
    /// client's terminal, "live" when the live screen is. It precedes
    /// the page or the repaint it announces. While a page shows, the
    /// daemon forwards no live output and answers queries itself.
    view = 71,
    /// The application's input modes a plain attach acts on
    /// (`ModesPayload`), sent when they change.
    modes = 72,
    _,
};

pub const Msg = struct {
    type: MsgType,
    payload: []const u8,
};

/// 2x u16 little endian: rows, cols. Used by attach and resize.
pub const SizePayload = struct {
    rows: u16,
    cols: u16,

    pub fn encode(self: SizePayload) [4]u8 {
        var buf: [4]u8 = undefined;
        std.mem.writeInt(u16, buf[0..2], self.rows, .little);
        std.mem.writeInt(u16, buf[2..4], self.cols, .little);
        return buf;
    }

    pub fn decode(payload: []const u8) error{InvalidPayload}!SizePayload {
        if (payload.len != 4) return error.InvalidPayload;
        return .{
            .rows = std.mem.readInt(u16, payload[0..2], .little),
            .cols = std.mem.readInt(u16, payload[2..4], .little),
        };
    }
};

/// A terminal color as three 16-bit channels, matching the precision a
/// terminal reports for an OSC 10/11/12 query (`rgb:RRRR/GGGG/BBBB`).
pub const RgbPayload = struct {
    r: u16,
    g: u16,
    b: u16,

    pub fn encode(self: RgbPayload) [6]u8 {
        var buf: [6]u8 = undefined;
        std.mem.writeInt(u16, buf[0..2], self.r, .little);
        std.mem.writeInt(u16, buf[2..4], self.g, .little);
        std.mem.writeInt(u16, buf[4..6], self.b, .little);
        return buf;
    }

    pub fn decode(payload: []const u8) error{InvalidPayload}!RgbPayload {
        if (payload.len != 6) return error.InvalidPayload;
        return .{
            .r = std.mem.readInt(u16, payload[0..2], .little),
            .g = std.mem.readInt(u16, payload[2..4], .little),
            .b = std.mem.readInt(u16, payload[4..6], .little),
        };
    }

    /// Perceived luminance on a 0..255 scale (Rec. 601 weights), computed
    /// from the high byte of each channel. Used to classify the
    /// background as light or dark for the color-scheme DSR.
    pub fn luminance(self: RgbPayload) u8 {
        const r: u32 = self.r >> 8;
        const g: u32 = self.g >> 8;
        const b: u32 = self.b >> 8;
        return @intCast((r * 299 + g * 587 + b * 114) / 1000);
    }

    pub fn isDark(self: RgbPayload) bool {
        return self.luminance() < 128;
    }
};

/// The `scroll` delta that asks for the live screen, wherever the page is.
pub const scroll_to_live: i32 = std.math.maxInt(i32);

/// The capability a plain attach asks for in `hello`, and the daemon
/// names in `caps` when it has it: paged history and daemon-side mouse
/// encoding (`scroll`, `mouse`, `view`, `modes`).
pub const cap_pages = "pages";

/// Whether a `hello` or `caps` payload (capability names separated by
/// spaces) names `cap`.
pub fn hasCap(payload: []const u8, cap: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, payload, ' ');
    while (it.next()) |name| if (std.mem.eql(u8, name, cap)) return true;
    return false;
}

/// i32 little endian: rows to move the page, negative up, or
/// `scroll_to_live`.
pub const ScrollPayload = struct {
    pub fn encode(delta: i32) [4]u8 {
        var buf: [4]u8 = undefined;
        std.mem.writeInt(i32, &buf, delta, .little);
        return buf;
    }

    pub fn decode(payload: []const u8) error{InvalidPayload}!i32 {
        if (payload.len != 4) return error.InvalidPayload;
        return std.mem.readInt(i32, payload[0..4], .little);
    }
};

/// A mouse report as the client's terminal sent it in SGR form: the raw
/// button code, the 1-based cell, and press or release. 3x u16 little
/// endian, then one byte, 1 for a release.
pub const MousePayload = struct {
    code: u16,
    x: u16,
    y: u16,
    release: bool,

    pub fn encode(self: MousePayload) [7]u8 {
        var buf: [7]u8 = undefined;
        std.mem.writeInt(u16, buf[0..2], self.code, .little);
        std.mem.writeInt(u16, buf[2..4], self.x, .little);
        std.mem.writeInt(u16, buf[4..6], self.y, .little);
        buf[6] = @intFromBool(self.release);
        return buf;
    }

    pub fn decode(payload: []const u8) error{InvalidPayload}!MousePayload {
        if (payload.len != 7) return error.InvalidPayload;
        return .{
            .code = std.mem.readInt(u16, payload[0..2], .little),
            .x = std.mem.readInt(u16, payload[2..4], .little),
            .y = std.mem.readInt(u16, payload[4..6], .little),
            .release = payload[6] != 0,
        };
    }
};

/// The application's input modes a plain attach acts on: its mouse
/// tracking, and whether cursor keys are in application mode (the
/// arrows a wheel becomes on the alternate screen). Two bytes.
pub const ModesPayload = struct {
    mouse: Tracking,
    cursor_keys: bool,

    pub const Tracking = enum(u8) { none = 0, x10 = 1, normal = 2, button = 3, any = 4 };

    pub fn encode(self: ModesPayload) [2]u8 {
        return .{ @intFromEnum(self.mouse), @intFromBool(self.cursor_keys) };
    }

    pub fn decode(payload: []const u8) error{InvalidPayload}!ModesPayload {
        if (payload.len != 2 or payload[0] > 4) return error.InvalidPayload;
        return .{
            .mouse = @enumFromInt(payload[0]),
            .cursor_keys = payload[1] != 0,
        };
    }
};

/// Write a full frame to a fd. Handles short writes.
pub fn writeMsg(fd: std.posix.fd_t, msg_type: MsgType, payload: []const u8) !void {
    std.debug.assert(payload.len <= max_payload);
    var header: [header_len]u8 = undefined;
    header[0] = @intFromEnum(msg_type);
    std.mem.writeInt(u32, header[1..5], @intCast(payload.len), .little);
    try writeAll(fd, &header);
    try writeAll(fd, payload);
}

/// Append a full frame (header + payload) to a growable buffer, for
/// callers that queue output to flush later instead of writing it to a
/// fd right away (e.g. a non-blocking socket with backpressure).
pub fn appendMsg(
    alloc: std.mem.Allocator,
    list: *std.ArrayList(u8),
    msg_type: MsgType,
    payload: []const u8,
) !void {
    std.debug.assert(payload.len <= max_payload);
    var header: [header_len]u8 = undefined;
    header[0] = @intFromEnum(msg_type);
    std.mem.writeInt(u32, header[1..5], @intCast(payload.len), .little);
    try list.appendSlice(alloc, &header);
    try list.appendSlice(alloc, payload);
}

pub fn writeAll(fd: std.posix.fd_t, bytes: []const u8) !void {
    var i: usize = 0;
    while (i < bytes.len) i += try std.posix.write(fd, bytes[i..]);
}

/// Incremental frame decoder. Feed bytes as they arrive from the socket,
/// pop complete messages out with next(). Payloads returned by next() are
/// valid until the following call to feed() or next().
pub const Decoder = struct {
    alloc: std.mem.Allocator,
    buf: std.ArrayList(u8) = .empty,
    consumed: usize = 0,

    pub fn init(alloc: std.mem.Allocator) Decoder {
        return .{ .alloc = alloc };
    }

    pub fn deinit(self: *Decoder) void {
        self.buf.deinit(self.alloc);
    }

    pub fn feed(self: *Decoder, bytes: []const u8) !void {
        self.compact();
        try self.buf.appendSlice(self.alloc, bytes);
    }

    /// Returns the next complete message, or null if more bytes are needed.
    pub fn next(self: *Decoder) error{PayloadTooLarge}!?Msg {
        self.compact();
        const items = self.buf.items;
        if (items.len < header_len) return null;

        const len = std.mem.readInt(u32, items[1..5], .little);
        if (len > max_payload) return error.PayloadTooLarge;
        const total = header_len + @as(usize, len);
        if (items.len < total) return null;

        self.consumed = total;
        return .{
            .type = @enumFromInt(items[0]),
            .payload = items[header_len..total],
        };
    }

    fn compact(self: *Decoder) void {
        if (self.consumed == 0) return;
        self.buf.replaceRangeAssumeCapacity(0, self.consumed, &.{});
        self.consumed = 0;
    }
};

/// Encode argv as a NUL separated string for command payloads.
pub fn encodeArgv(alloc: std.mem.Allocator, argv: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    for (argv, 0..) |arg, i| {
        if (i > 0) try out.append(alloc, 0);
        try out.appendSlice(alloc, arg);
    }
    return out.toOwnedSlice(alloc);
}

/// Decode a NUL separated argv. Caller frees the returned slice (the
/// strings point into payload).
pub fn decodeArgv(alloc: std.mem.Allocator, payload: []const u8) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer list.deinit(alloc);
    var it = std.mem.splitScalar(u8, payload, 0);
    while (it.next()) |part| try list.append(alloc, part);
    return list.toOwnedSlice(alloc);
}

test "size payload roundtrip" {
    const size: SizePayload = .{ .rows = 51, .cols = 213 };
    const enc = size.encode();
    const dec = try SizePayload.decode(&enc);
    try std.testing.expectEqual(size, dec);
    try std.testing.expectError(error.InvalidPayload, SizePayload.decode("abc"));
}

test "rgb payload roundtrip and luminance" {
    const white: RgbPayload = .{ .r = 0xffff, .g = 0xffff, .b = 0xffff };
    const enc = white.encode();
    try std.testing.expectEqual(white, try RgbPayload.decode(&enc));
    try std.testing.expectError(error.InvalidPayload, RgbPayload.decode("abc"));

    // White is light, black is dark.
    try std.testing.expect(!white.isDark());
    try std.testing.expect((RgbPayload{ .r = 0, .g = 0, .b = 0 }).isDark());
    // A typical dark editor background.
    try std.testing.expect((RgbPayload{ .r = 0x2828, .g = 0x2c2c, .b = 0x3434 }).isDark());
}

test "argv roundtrip" {
    const alloc = std.testing.allocator;
    const argv = [_][]const u8{ "stuff", "hello world\n" };
    const enc = try encodeArgv(alloc, &argv);
    defer alloc.free(enc);
    const dec = try decodeArgv(alloc, enc);
    defer alloc.free(dec);
    try std.testing.expectEqual(@as(usize, 2), dec.len);
    try std.testing.expectEqualStrings("stuff", dec[0]);
    try std.testing.expectEqualStrings("hello world\n", dec[1]);
}

test "decoder handles fragmented and coalesced frames" {
    const alloc = std.testing.allocator;
    var dec: Decoder = .init(alloc);
    defer dec.deinit();

    // Build two frames back to back.
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(alloc);
    const payload1 = "hello";
    const payload2 = "";
    try frame.append(alloc, @intFromEnum(MsgType.output));
    try frame.appendSlice(alloc, &std.mem.toBytes(std.mem.nativeToLittle(u32, payload1.len)));
    try frame.appendSlice(alloc, payload1);
    try frame.append(alloc, @intFromEnum(MsgType.detach_req));
    try frame.appendSlice(alloc, &std.mem.toBytes(std.mem.nativeToLittle(u32, payload2.len)));

    // Feed a single byte at a time; messages appear exactly when complete.
    var seen: usize = 0;
    for (frame.items) |byte| {
        try dec.feed(&.{byte});
        while (try dec.next()) |msg| {
            switch (seen) {
                0 => {
                    try std.testing.expectEqual(MsgType.output, msg.type);
                    try std.testing.expectEqualStrings(payload1, msg.payload);
                },
                1 => {
                    try std.testing.expectEqual(MsgType.detach_req, msg.type);
                    try std.testing.expectEqual(@as(usize, 0), msg.payload.len);
                },
                else => return error.TestUnexpectedResult,
            }
            seen += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 2), seen);
}

test "decoder rejects oversized payloads" {
    const alloc = std.testing.allocator;
    var dec: Decoder = .init(alloc);
    defer dec.deinit();

    var header: [header_len]u8 = undefined;
    header[0] = @intFromEnum(MsgType.input);
    std.mem.writeInt(u32, header[1..5], max_payload + 1, .little);
    try dec.feed(&header);
    try std.testing.expectError(error.PayloadTooLarge, dec.next());
}

test "paging payloads roundtrip" {
    try std.testing.expectEqual(@as(i32, -3), try ScrollPayload.decode(&ScrollPayload.encode(-3)));
    try std.testing.expectEqual(scroll_to_live, try ScrollPayload.decode(&ScrollPayload.encode(scroll_to_live)));
    try std.testing.expectError(error.InvalidPayload, ScrollPayload.decode("ab"));

    const m: MousePayload = .{ .code = 64, .x = 300, .y = 2, .release = true };
    try std.testing.expectEqual(m, try MousePayload.decode(&m.encode()));
    try std.testing.expectError(error.InvalidPayload, MousePayload.decode("abc"));

    const md: ModesPayload = .{ .mouse = .button, .cursor_keys = true };
    try std.testing.expectEqual(md, try ModesPayload.decode(&md.encode()));
    try std.testing.expectError(error.InvalidPayload, ModesPayload.decode(&.{ 9, 0 }));

    try std.testing.expect(hasCap("pages", cap_pages));
    try std.testing.expect(hasCap("other pages", cap_pages));
    try std.testing.expect(!hasCap("pagesx", cap_pages));
    try std.testing.expect(!hasCap("", cap_pages));
}
