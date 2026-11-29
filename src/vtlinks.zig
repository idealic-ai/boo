//! VT output from libghostty's formatter, with hyperlinks and soft wraps.
//!
//! The formatter emits OSC 8 only for HTML, and ends every row with CRLF
//! unless it is asked to unwrap. A repaint made from it therefore hands
//! the outer terminal plain text cut at each row edge: a long link that
//! wrapped is no longer a link, and no longer one line, so the terminal's
//! own click handling opens a piece of it.
//!
//! `format` asks for unwrapped output, which leaves the wrap to the
//! outer terminal (a client always paints at the window's width), and
//! asks the formatter which cell every output byte came from, then writes
//! the bytes back out with OSC 8 opened and closed where the cell's
//! hyperlink changes. Nothing in the pinned libghostty is patched.

const std = @import("std");
const vt = @import("ghostty-vt");

const TerminalFormatter = vt.formatter.TerminalFormatter;

/// The hyperlink on one cell, as bytes that live in the page.
const Link = struct {
    uri: []const u8,
    /// The OSC 8 id the application gave it, if any.
    id: ?[]const u8,

    fn eql(a: ?Link, b: ?Link) bool {
        const x = a orelse return b == null;
        const y = b orelse return false;
        if (!std.mem.eql(u8, x.uri, y.uri)) return false;
        const xi = x.id orelse return y.id == null;
        const yi = y.id orelse return false;
        return std.mem.eql(u8, xi, yi);
    }
};

fn linkAt(pin: vt.Pin) ?Link {
    const page = &pin.node.data;
    const cell = pin.rowAndCell().cell;
    if (!cell.hyperlink) return null;
    const id = page.lookupHyperlink(cell) orelse return null;
    const entry = page.hyperlink_set.get(page.memory, id);
    return .{
        .uri = entry.uri.offset.ptr(page.memory)[0..entry.uri.len],
        .id = switch (entry.id) {
            .explicit => |s| s.offset.ptr(page.memory)[0..s.len],
            .implicit => null,
        },
    };
}

/// Control bytes would end the OSC early or smuggle in another sequence.
fn writeClean(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    for (s) |c| if (c >= 0x20 and c != 0x7f) try w.writeByte(c);
}

fn open(w: *std.Io.Writer, l: Link) std.Io.Writer.Error!void {
    try w.writeAll("\x1b]8;");
    if (l.id) |id| {
        try w.writeAll("id=");
        try writeClean(w, id);
    }
    try w.writeByte(';');
    try writeClean(w, l.uri);
    try w.writeAll("\x1b\\");
}

const close_seq = "\x1b]8;;\x1b\\";

/// Whether anything on the active screen needs the pass: a soft-wrapped
/// row or a row with a hyperlink. Without either, the formatter's own
/// output is already right and the per-byte pin map is not worth its cost.
fn needsPass(term: *const vt.Terminal) bool {
    const pages = &term.screens.active.pages;
    var it = pages.rowIterator(.right_down, .{ .screen = .{} }, null);
    while (it.next()) |pin| {
        const row = pin.rowAndCell().row;
        if (row.wrap or row.hyperlink) return true;
    }
    return false;
}

/// Whether the soft break after the row `pin` sits on can be left to the
/// outer terminal: the row is wrapped and runs to the edge, and the row
/// below it has text. A wrapped row whose continuation was erased keeps
/// its flag but not its meaning, and joining it would lose the blank row.
fn joinsNext(pin: vt.Pin) bool {
    const page = &pin.node.data;
    if (!pin.rowAndCell().row.wrap) return false;
    var last = pin;
    last.x = page.size.cols - 1;
    const lc = last.rowAndCell().cell;
    if (!lc.hasText() and lc.wide != .spacer_head) return false;
    const below = pin.down(1) orelse return false;
    const bpage = &below.node.data;
    var x: usize = 0;
    while (x < bpage.size.cols) : (x += 1) {
        var p = below;
        p.x = @intCast(x);
        if (p.rowAndCell().cell.hasText()) return true;
    }
    return false;
}

/// Write `formatter`'s output to `out`, with the soft wraps left to the
/// outer terminal and with OSC 8. `formatter` must be a VT formatter with
/// no pin map. The outer terminal must have autowrap on while this is
/// painted; a screen with autowrap off is left with its row breaks.
pub fn format(
    alloc: std.mem.Allocator,
    formatter: TerminalFormatter,
    out: *std.Io.Writer,
) !void {
    var f = formatter;
    f.opts.unwrap = false;
    if (!needsPass(formatter.terminal)) return out.print("{f}", .{f});
    const join = formatter.terminal.modes.get(.wraparound);

    var pins: std.ArrayList(vt.Pin) = .empty;
    defer pins.deinit(alloc);
    f.pin_map = .{ .alloc = alloc, .map = &pins };

    var buf: std.Io.Writer.Allocating = .init(alloc);
    defer buf.deinit();
    try f.format(&buf.writer);
    const bytes = buf.writer.buffered();
    // The map is one pin per byte. If it ever is not, a link cannot be
    // placed, so write the formatter's bytes as they are, row breaks
    // and all, rather than misplace one.
    if (pins.items.len != bytes.len) return out.writeAll(bytes);

    const State = enum { ground, esc, csi, osc, osc_esc, other };
    var state: State = .ground;
    var current: ?Link = null;
    // Position within an OSC body, and whether it is OSC 8.
    var osc_at: usize = 0;
    var osc8 = false;
    var i: usize = 0;
    while (i < bytes.len) : (i += 1) {
        const c = bytes[i];
        const pin = pins.items[i];
        switch (state) {
            .ground => switch (c) {
                0x1b => state = .esc,
                '\r' => {
                    if (join and i + 1 < bytes.len and bytes[i + 1] == '\n' and joinsNext(pin)) {
                        // Leave the break to the outer terminal's wrap.
                        i += 1;
                        continue;
                    }
                    // A link ends with its row's text, never over a break.
                    if (current != null) try out.writeAll(close_seq);
                    current = null;
                },
                '\n' => {
                    if (current != null) try out.writeAll(close_seq);
                    current = null;
                },
                // Other C0 controls and DEL carry no cell text.
                0x00...0x09, 0x0b, 0x0c, 0x0e...0x1a, 0x1c...0x1f, 0x7f => {},
                else => {
                    const want = linkAt(pin);
                    if (!Link.eql(current, want)) {
                        if (current != null) try out.writeAll(close_seq);
                        if (want) |l| try open(out, l);
                        current = want;
                    }
                },
            },
            .esc => state = switch (c) {
                '[' => .csi,
                ']' => blk: {
                    osc_at = 0;
                    osc8 = false;
                    break :blk .osc;
                },
                '(', ')', '#' => .other,
                else => .ground,
            },
            .other => state = .ground,
            // CSI ends at its final byte, 0x40-0x7e.
            .csi => if (c >= 0x40 and c <= 0x7e) {
                state = .ground;
            },
            .osc => switch (c) {
                0x07, 0x1b => {
                    // The formatter's own OSC 8 (it re-opens the cursor's
                    // link after the content) replaces whatever is open,
                    // so there is nothing of ours left to close.
                    if (osc8) current = null;
                    state = if (c == 0x07) .ground else .osc_esc;
                },
                else => {
                    if (osc_at == 0 and c == '8') osc8 = true;
                    if (osc_at == 1 and c != ';') osc8 = false;
                    osc_at += 1;
                },
            },
            .osc_esc => state = .ground,
        }
        try out.writeByte(c);
    }
    if (current != null) try out.writeAll(close_seq);
}

fn dump(alloc: std.mem.Allocator, term: *vt.Terminal) ![]u8 {
    var f: TerminalFormatter = .init(term, .{ .emit = .vt });
    f.extra = .none;
    var o: std.Io.Writer.Allocating = .init(alloc);
    defer o.deinit();
    try format(alloc, f, &o.writer);
    return alloc.dupe(u8, o.writer.buffered());
}

test "a link that ends at a hard line break is closed before it" {
    const alloc = std.testing.allocator;
    var term = try vt.Terminal.init(alloc, .{ .cols = 30, .rows = 4 });
    defer term.deinit(alloc);
    var s = term.vtStream();
    defer s.deinit();
    s.nextSlice("\x1b]8;;http://a/\x1b\\one\r\ntwo\x1b]8;;\x1b\\ three\r\nfour");
    const got = try dump(alloc, &term);
    defer alloc.free(got);
    try std.testing.expectEqualStrings(
        "\x1b]8;;http://a/\x1b\\one\x1b]8;;\x1b\\\r\n\x1b]8;;http://a/\x1b\\two\x1b]8;;\x1b\\ three\r\nfour",
        got,
    );
}

test "neighbouring links with different uris or ids are separate, text outside has none" {
    const alloc = std.testing.allocator;
    var term = try vt.Terminal.init(alloc, .{ .cols = 40, .rows = 2 });
    defer term.deinit(alloc);
    var s = term.vtStream();
    defer s.deinit();
    s.nextSlice("x\x1b]8;id=1;http://a/\x1b\\A\x1b]8;id=2;http://a/\x1b\\B\x1b]8;;http://b/\x1b\\C\x1b]8;;\x1b\\y");
    const got = try dump(alloc, &term);
    defer alloc.free(got);
    try std.testing.expectEqualStrings(
        "x\x1b]8;id=1;http://a/\x1b\\A\x1b]8;;\x1b\\\x1b]8;id=2;http://a/\x1b\\B\x1b]8;;\x1b\\\x1b]8;;http://b/\x1b\\C\x1b]8;;\x1b\\y",
        got,
    );
}

test "output without links is the formatter's output, wrap left to the terminal" {
    const alloc = std.testing.allocator;
    var term = try vt.Terminal.init(alloc, .{ .cols = 10, .rows = 3 });
    defer term.deinit(alloc);
    var s = term.vtStream();
    defer s.deinit();
    s.nextSlice("0123456789abcde\r\nz");
    const got = try dump(alloc, &term);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("0123456789abcde\r\nz", got);
}
