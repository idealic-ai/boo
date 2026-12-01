//! Scrollback for a plain `boo attach`.
//!
//! The attached client renders in the outer terminal's own alternate
//! screen, which has no scrollback, and a terminal turns the mouse wheel
//! there into arrow keys. This module gives the client what `boo ui`
//! already has: a local libghostty terminal that mirrors the session
//! (seeded with the daemon's history replay, then fed every output
//! frame), a wheel and Shift+PgUp/PgDn that page that history, and a
//! return to the live screen on wheel-down at the bottom, Esc, or any
//! typing.
//!
//! While the view is at the bottom the output still passes through to
//! the terminal byte for byte, so a plain attach looks and costs what it
//! did. Only when the user scrolls back does the client stop writing
//! output (it keeps feeding the mirror) and paint the history viewport
//! itself; leaving repaints the live screen from the mirror.
//!
//! Receiving the wheel needs mouse reporting on the outer terminal, so
//! the client owns it: the application's own mouse mode toggles are
//! stripped from the passthrough, and mouse events are encoded for the
//! application, per the mode the mirror tracked, exactly as `boo ui`
//! does. Plain drag-selection in the outer terminal therefore needs the
//! terminal's bypass modifier (Shift in most terminals); setting
//! BOO_ATTACH_SCROLLBACK=0 restores the old behavior.

const std = @import("std");
const vt = @import("ghostty-vt");

const altscreen = @import("altscreen.zig");
const ui = @import("ui.zig");
const window = @import("window.zig");
const vtlinks = @import("vtlinks.zig");

/// Rows per wheel tick, the same as `boo ui`.
pub const wheel_lines = 3;

/// How long an incomplete escape sequence is held before it is taken
/// for a lone Esc key press and the held bytes are released.
pub const flush_ms = 50;

/// The least mouse tracking that delivers the wheel: button press and
/// release (1000, no motion) in SGR encoding (1006). The client turns it
/// on at attach; the final restore sequence turns it off again. When the
/// application asks for a mode of its own, the client mirrors that mode
/// instead (see `Mirror.syncMouse`).
pub const mouse_on_sequence = "\x1b[?1000h\x1b[?1006h";

/// Default size of the mirror's history, in rows. BOO_ATTACH_SCROLLBACK
/// _LINES overrides it. libghostty bounds scrollback in bytes, so the row
/// count is approximate: it is converted at 16 bytes per cell, which
/// leaves room for the styles and graphemes of ordinary output.
pub const default_lines = 3000;

fn historyBytes(cols: u16) usize {
    var lines: usize = default_lines;
    if (std.posix.getenv("BOO_ATTACH_SCROLLBACK_LINES")) |v| {
        lines = std.fmt.parseInt(usize, v, 10) catch default_lines;
    }
    return lines * @as(usize, @max(cols, 1)) * 16;
}

/// Whether an application's own mouse reporting also takes the wheel on
/// the primary screen. Off unless BOO_ATTACH_WHEEL=app.
fn wheelToApp() bool {
    const v = std.posix.getenv("BOO_ATTACH_WHEEL") orelse return false;
    return std.mem.eql(u8, v, "app");
}

/// Whether a plain attach should do any of this. On unless
/// BOO_ATTACH_SCROLLBACK is set to 0.
pub fn enabled() bool {
    const v = std.posix.getenv("BOO_ATTACH_SCROLLBACK") orelse return true;
    return !std.mem.eql(u8, v, "0");
}

// -- Input ------------------------------------------------------------------

/// Splits the terminal's input into bytes for the session and the few
/// events the client acts on itself: SGR mouse reports, Shift+PgUp and
/// Shift+PgDn, and a lone Esc. Everything else, including plain
/// PgUp/PgDn and the arrows, is forwarded untouched. A sequence that
/// starts like one of these but diverges is replayed verbatim.
pub const Input = struct {
    held: [hold_max]u8 = undefined,
    held_len: u8 = 0,

    const hold_max = 40;

    pub const Page = enum { up, down };

    pub const Event = union(enum) {
        /// Bytes destined for the session.
        forward: []const u8,
        mouse: ui.Mouse,
        /// Shift+PgUp / Shift+PgDn, with the original bytes so a
        /// full-screen application still gets them as typed.
        page: struct { dir: Page, seq: []const u8 },
        /// A lone Esc, released after the flush timeout.
        esc,
    };

    /// Whether a sequence is waiting for its next byte, so the caller
    /// should wake after `flush_ms` and call `flushPending`.
    pub fn pending(self: *const Input) bool {
        return self.held_len > 0;
    }

    pub fn feed(self: *Input, input: []const u8, handler: anytype) !void {
        var start: usize = 0;
        var i: usize = 0;
        while (i < input.len) {
            const byte = input[i];
            if (self.held_len > 0) {
                if (self.accepts(byte)) {
                    self.held[self.held_len] = byte;
                    self.held_len += 1;
                    i += 1;
                    start = i;
                    if (self.complete(byte)) try self.finish(handler);
                    if (self.held_len == hold_max) try self.replay(handler);
                } else {
                    try self.replay(handler);
                    // `byte` is reprocessed from the ground state.
                    start = i;
                }
                continue;
            }
            if (byte == 0x1b) {
                if (i > start) try handler.event(.{ .forward = input[start..i] });
                self.held[0] = byte;
                self.held_len = 1;
                i += 1;
                start = i;
                continue;
            }
            i += 1;
        }
        if (i > start) try handler.event(.{ .forward = input[start..i] });
    }

    /// The hold timed out. A lone ESC is the Esc key; anything longer
    /// is released as ordinary input.
    pub fn flushPending(self: *Input, handler: anytype) !void {
        if (self.held_len == 1) {
            self.held_len = 0;
            return handler.event(.esc);
        }
        try self.replay(handler);
    }

    fn replay(self: *Input, handler: anytype) !void {
        const n = self.held_len;
        self.held_len = 0;
        if (n > 0) try handler.event(.{ .forward = self.held[0..n] });
    }

    /// Whether `byte` keeps the held bytes a candidate: `ESC [ < n ; n ;
    /// n M|m` (mouse) or `ESC [ 5|6 ; 2 ~` (Shift+PgUp/PgDn).
    fn accepts(self: *const Input, byte: u8) bool {
        const len = self.held_len;
        if (len == 1) return byte == '[';
        if (len == 2) return switch (byte) {
            '<', '5', '6' => true,
            else => false,
        };
        return switch (self.held[2]) {
            '<' => switch (byte) {
                '0'...'9', ';', 'M', 'm' => true,
                else => false,
            },
            else => switch (len) {
                3 => byte == ';',
                4 => byte == '2',
                5 => byte == '~',
                else => false,
            },
        };
    }

    fn complete(self: *const Input, byte: u8) bool {
        if (self.held[2] == '<') return byte == 'M' or byte == 'm';
        return byte == '~';
    }

    fn finish(self: *Input, handler: anytype) !void {
        const seq = self.held[0..self.held_len];
        if (self.held[2] != '<') {
            self.held_len = 0;
            return handler.event(.{ .page = .{
                .dir = if (self.held[2] == '5') .up else .down,
                .seq = seq,
            } });
        }
        const body = seq[3 .. seq.len - 1];
        var it = std.mem.splitScalar(u8, body, ';');
        const code = parseField(it.next()) orelse return self.replay(handler);
        const x = parseField(it.next()) orelse return self.replay(handler);
        const y = parseField(it.next()) orelse return self.replay(handler);
        if (it.next() != null) return self.replay(handler);
        self.held_len = 0;
        return handler.event(.{ .mouse = .{
            .code = code,
            .x = x,
            .y = y,
            .release = seq[seq.len - 1] == 'm',
        } });
    }

    fn parseField(field: ?[]const u8) ?u16 {
        const f = field orelse return null;
        return std.fmt.parseInt(u16, f, 10) catch null;
    }
};

// -- The mirror -------------------------------------------------------------

/// A local copy of the session's terminal and the policy that decides
/// what each input and output frame does. The caller supplies a handler
/// with `paint(bytes)` (write to the outer terminal) and
/// `sendInput(bytes)` (send to the session).
pub const Mirror = struct {
    alloc: std.mem.Allocator,
    term: vt.Terminal,
    stream: Stream,
    /// The application is on the alternate screen, per the daemon's
    /// `.screen` messages (the passthrough strips the toggles).
    app_alt: bool = false,
    /// The daemon's attach replay (history, then a repaint ending in a
    /// `.screen` message) is still arriving. Nothing is painted until it
    /// ends, so history never flashes onto the terminal.
    seeding: bool = true,
    mouse_pressed: bool = false,
    mouse_last_cell: ?vt.Coordinate = null,
    /// Removes the application's mouse-mode toggles from what reaches
    /// the outer terminal, whose mouse reporting the client owns.
    out_filter: altscreen.Filter = .{ .strip = .mouse },
    /// Replies to the application's terminal queries that arrived while
    /// the outer terminal could not see them (see `answering`), waiting
    /// to be sent to the session.
    replies: std.ArrayList(u8) = .empty,
    /// The tracking mode (1000, 1002 or 1003) currently set on the outer
    /// terminal.
    outer_mouse: u16 = 1000,

    pub const Stream = vt.TerminalStream;

    /// Heap-allocated and pinned: the stream handler keeps a pointer to
    /// `term`.
    pub fn create(alloc: std.mem.Allocator, rows: u16, cols: u16) !*Mirror {
        const self = try alloc.create(Mirror);
        errdefer alloc.destroy(self);
        self.* = .{
            .alloc = alloc,
            .term = undefined,
            .stream = undefined,
        };
        self.term = try vt.Terminal.init(alloc, .{
            .cols = @max(cols, 1),
            .rows = @max(rows, 1),
            .max_scrollback = historyBytes(cols),
        });
        errdefer self.term.deinit(alloc);

        var handler: Stream.Handler = .init(&self.term);
        // While the output passes through, the outer terminal answers the
        // application's queries and a second answer from here would be a
        // duplicate, so replies are written only while the output is held
        // back (see `answering`).
        handler.effects = .{
            .write_pty = effectWritePty,
            .bell = null,
            .color_scheme = null,
            .device_attributes = effectDeviceAttributes,
            .enquiry = null,
            .size = effectSize,
            .title_changed = null,
            .pwd_changed = null,
            .xtversion = effectXtversion,
        };
        self.stream = .initAlloc(alloc, handler);
        return self;
    }

    pub fn destroy(self: *Mirror) void {
        self.replies.deinit(self.alloc);
        self.stream.deinit();
        self.term.deinit(self.alloc);
        self.alloc.destroy(self);
    }

    fn fromHandler(handler: *Stream.Handler) *Mirror {
        const stream: *Stream = @alignCast(@fieldParentPtr("handler", handler));
        return @alignCast(@fieldParentPtr("stream", stream));
    }

    /// Whether the outer terminal is not seeing the output right now, so
    /// nobody else would answer a query in it: the attach replay is
    /// arriving, or the view is scrolled back.
    fn answering(self: *const Mirror) bool {
        return self.seeding or self.scrolled();
    }

    fn effectWritePty(handler: *Stream.Handler, data: [:0]const u8) void {
        const self = fromHandler(handler);
        if (!self.answering()) return;
        self.replies.appendSlice(self.alloc, data) catch {};
    }

    // The device attributes response type is not re-exported by the
    // ghostty-vt root, so derive it from the effects callback signature.
    const DeviceAttributes = blk: {
        const Effects = Stream.Handler.Effects;
        const field = std.meta.fieldInfo(Effects, .device_attributes);
        const Fn = @typeInfo(field.type).optional.child;
        break :blk @typeInfo(@typeInfo(Fn).pointer.child).@"fn".return_type.?;
    };

    fn effectDeviceAttributes(handler: *Stream.Handler) DeviceAttributes {
        _ = handler;
        return .{};
    }

    fn effectSize(handler: *Stream.Handler) ?vt.size_report.Size {
        const self = fromHandler(handler);
        return .{
            .rows = self.term.rows,
            .columns = self.term.cols,
            .cell_width = ui.cell_px_w,
            .cell_height = ui.cell_px_h,
        };
    }

    fn effectXtversion(handler: *Stream.Handler) []const u8 {
        _ = handler;
        return "boo " ++ @import("main.zig").version;
    }

    pub fn scrolled(self: *const Mirror) bool {
        return !self.term.screens.active.viewportIsBottom();
    }

    // -- Output from the daemon --

    /// An `output` frame. Always fed to the mirror; reaches the terminal
    /// only while the live screen is showing.
    pub fn output(self: *Mirror, bytes: []const u8, handler: anytype) !void {
        self.stream.nextSlice(bytes);
        if (self.replies.items.len > 0) {
            defer self.replies.clearRetainingCapacity();
            try handler.sendInput(self.replies.items);
        }
        if (!self.seeding) try self.syncMouse(handler);
        if (self.seeding or self.scrolled()) return;
        try self.paintFiltered(bytes, handler);
    }

    /// Keep the outer terminal's tracking at the least that serves: 1000
    /// (wheel and clicks, no motion) unless the application asked for
    /// button-motion (1002) or any-motion (1003), which are then mirrored
    /// exactly, so no motion floods the terminal's input unless the
    /// application wants it. Sent directly, not through the output
    /// filter, which strips the application's own toggles.
    fn syncMouse(self: *Mirror, handler: anytype) !void {
        const want: u16 = switch (self.term.flags.mouse_event) {
            .none, .x10, .normal => 1000,
            .button => 1002,
            .any => 1003,
        };
        if (want == self.outer_mouse) return;
        self.outer_mouse = want;
        var buf: [48]u8 = undefined;
        const seq = try std.fmt.bufPrint(&buf, "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?{d}h", .{want});
        try handler.paint(seq);
    }

    /// A `.screen` message: which screen the application is on. It also
    /// ends the attach replay, and follows every repaint the daemon
    /// sends on a screen change.
    pub fn screen(self: *Mirror, payload: []const u8, handler: anytype) !void {
        self.app_alt = std.mem.eql(u8, payload, "alt");
        if (self.seeding) {
            self.seeding = false;
            try self.syncMouse(handler);
            return self.paintLive(handler);
        }
        // The repaint that preceded this message went to the mirror
        // only while scrolled; show the live screen again.
        if (self.scrolled()) {
            self.term.scrollViewport(.{ .bottom = {} });
            try self.paintLive(handler);
        }
    }

    /// The outer terminal was resized.
    pub fn resize(self: *Mirror, rows: u16, cols: u16, handler: anytype) !void {
        const was = self.scrolled();
        try self.term.resize(self.alloc, @max(cols, 1), @max(rows, 1));
        if (was and !self.seeding) {
            self.term.scrollViewport(.{ .bottom = {} });
            try self.paintLive(handler);
        }
    }

    // -- Input from the user --

    pub fn input(self: *Mirror, ev: Input.Event, handler: anytype) !void {
        if (self.seeding) {
            // Nothing is on screen yet. Typed bytes still reach the
            // session; scroll and mouse events have nothing to act on.
            switch (ev) {
                .forward => |bytes| try handler.sendInput(bytes),
                .esc => try handler.sendInput("\x1b"),
                .page => |p| try handler.sendInput(p.seq),
                .mouse => {},
            }
            return;
        }
        switch (ev) {
            .forward => |bytes| {
                try self.leave(handler);
                try handler.sendInput(bytes);
            },
            .esc => {
                // A lone Esc returns a scrolled view to live output
                // instead of reaching the application.
                if (self.scrolled()) return self.leave(handler);
                try handler.sendInput("\x1b");
            },
            .page => |p| {
                // A full-screen application has no history to page; it
                // gets the keys as typed.
                if (self.app_alt) {
                    try self.leave(handler);
                    return handler.sendInput(p.seq);
                }
                const rows: isize = @as(isize, self.term.rows) - 1;
                try self.scrollBy(if (p.dir == .down) rows else -rows, handler);
            },
            .mouse => |m| try self.mouse(m, handler),
        }
    }

    fn mouse(self: *Mirror, m: ui.Mouse, handler: anytype) !void {
        // An application that asked for mouse reporting gets its
        // events, wheel included, as it does under `boo ui`.
        // The wheel is the exception for an application on the primary
        // screen (an inline chat or agent UI): its history lives in the
        // scrollback here, and the application has no scrolling of its
        // own to hand it to. BOO_ATTACH_WHEEL=app turns that off.
        const wheel_is_ours = m.isWheel() and !self.app_alt and !wheelToApp();
        if (self.term.flags.mouse_event != .none and !wheel_is_ours) {
            try self.leave(handler);
            if (!m.isWheel() and !m.isMotion()) self.mouse_pressed = !m.release;
            var buf: [64]u8 = undefined;
            const encoded = ui.encodeMouse(
                &buf,
                &self.term,
                m,
                (m.x -| 1),
                (m.y -| 1),
                self.mouse_pressed,
                &self.mouse_last_cell,
            );
            if (encoded.len > 0) try handler.sendInput(encoded);
            return;
        }
        // Otherwise only the wheel means anything; clicks are dropped
        // so they do not reach an application that never asked.
        if (!m.isWheel() or m.release) return;
        const down = m.code & 1 != 0;
        if (self.app_alt) {
            // Like a terminal's alternate-scroll mode: arrows, so a
            // pager scrolls without mouse support.
            const seq: []const u8 = if (self.term.modes.get(.cursor_keys))
                (if (down) "\x1bOB" else "\x1bOA")
            else
                (if (down) "\x1b[B" else "\x1b[A");
            for (0..wheel_lines) |_| try handler.sendInput(seq);
            return;
        }
        try self.scrollBy(if (down) wheel_lines else -@as(isize, wheel_lines), handler);
    }

    /// Page the viewport and paint the result: the history view while
    /// it is scrolled, the live screen once it reaches the bottom.
    fn scrollBy(self: *Mirror, delta: isize, handler: anytype) !void {
        const was = self.scrolled();
        self.term.scrollViewport(.{ .delta = delta });
        if (self.scrolled()) {
            try self.paintHistory(handler);
        } else if (was) {
            try self.paintLive(handler);
        }
    }

    /// Return to live output, so input lands where the user can see it.
    fn leave(self: *Mirror, handler: anytype) !void {
        if (!self.scrolled()) return;
        self.term.scrollViewport(.{ .bottom = {} });
        try self.paintLive(handler);
    }

    // -- Painting --

    fn paintFiltered(self: *Mirror, bytes: []const u8, handler: anytype) !void {
        var out: std.Io.Writer.Allocating = .init(self.alloc);
        defer out.deinit();
        _ = try self.out_filter.feed(bytes, &out.writer);
        if (out.writer.buffered().len > 0) try handler.paint(out.writer.buffered());
    }

    /// Repaint the live screen from the mirror. The repaint replaces
    /// the passthrough stream, so the filter forgets any held bytes.
    pub fn paintLive(self: *Mirror, handler: anytype) !void {
        const title = self.term.getTitle() orelse "";
        const bytes = try window.repaintTerminal(self.alloc, &self.term, title);
        defer self.alloc.free(bytes);
        self.out_filter.reset();
        try self.paintFiltered(bytes, handler);
    }

    /// Paint the viewport, scrolled into history, with a hint on the
    /// bottom row. Cursor hidden: its coordinates belong to the live
    /// screen, not to the rows on display.
    pub fn paintHistory(self: *Mirror, handler: anytype) !void {
        var out: std.Io.Writer.Allocating = .init(self.alloc);
        defer out.deinit();
        // A link the live stream left open must not cover the rows, and
        // the soft wraps this paints rely on autowrap being on.
        try out.writer.writeAll("\x1b]8;;\x1b\\\x1b[?7h\x1b[0m\x1b[?25l\x1b[H\x1b[2J");

        const pages = &self.term.screens.active.pages;
        const tl = pages.pin(.{ .viewport = .{ .x = 0, .y = 0 } });
        const br = pages.pin(.{ .viewport = .{
            .x = self.term.cols - 1,
            .y = self.term.rows - 1,
        } });
        if (tl != null and br != null) {
            var formatter: vt.formatter.TerminalFormatter = .init(&self.term, .{ .emit = .vt });
            formatter.content = .{ .selection = vt.Selection.init(tl.?, br.?, false) };
            formatter.extra = .none;
            try vtlinks.format(self.alloc, formatter, &out.writer);
        }
        try out.writer.print(
            "\x1b[0m\x1b[{d};1H\x1b[7m\x1b[K scrollback  wheel down or esc to return \x1b[0m",
            .{self.term.rows},
        );
        self.out_filter.reset();
        try handler.paint(out.writer.buffered());
    }
};

// -- Tests ------------------------------------------------------------------

const testing = std.testing;

const Recorder = struct {
    alloc: std.mem.Allocator,
    sent: std.ArrayList(u8) = .empty,
    painted: std.ArrayList(u8) = .empty,

    fn deinit(self: *Recorder) void {
        self.sent.deinit(self.alloc);
        self.painted.deinit(self.alloc);
    }

    pub fn sendInput(self: *Recorder, bytes: []const u8) !void {
        try self.sent.appendSlice(self.alloc, bytes);
    }

    pub fn paint(self: *Recorder, bytes: []const u8) !void {
        try self.painted.appendSlice(self.alloc, bytes);
    }

    fn clear(self: *Recorder) void {
        self.sent.clearRetainingCapacity();
        self.painted.clearRetainingCapacity();
    }
};

/// Test-side input pump: parse `bytes` and apply every event.
const Pump = struct {
    mirror: *Mirror,
    rec: *Recorder,
    parser: Input = .{},

    pub fn event(self: *Pump, ev: Input.Event) !void {
        try self.mirror.input(ev, self.rec);
    }

    fn type_(self: *Pump, bytes: []const u8) !void {
        try self.parser.feed(bytes, self);
    }
};

const wheel_up = "\x1b[<64;5;5M";
const wheel_down = "\x1b[<65;5;5M";

/// A mirror seeded with `lines` numbered lines on a 10x40 screen, past
/// the replay.
fn seeded(alloc: std.mem.Allocator, rec: *Recorder, lines: usize) !*Mirror {
    const m = try Mirror.create(alloc, 10, 40);
    errdefer m.destroy();
    for (1..lines + 1) |n| {
        var buf: [32]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "line {d}\r\n", .{n});
        try m.output(line, rec);
    }
    try m.screen("primary", rec);
    return m;
}

fn viewportText(alloc: std.mem.Allocator, m: *Mirror) ![]u8 {
    const pages = &m.term.screens.active.pages;
    const tl = pages.pin(.{ .viewport = .{ .x = 0, .y = 0 } }).?;
    const br = pages.pin(.{ .viewport = .{ .x = m.term.cols - 1, .y = m.term.rows - 1 } }).?;
    var f: vt.formatter.TerminalFormatter = .init(&m.term, .{ .emit = .plain });
    f.content = .{ .selection = vt.Selection.init(tl, br, false) };
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    try out.writer.print("{f}", .{f});
    return alloc.dupe(u8, out.writer.buffered());
}

test "input: mouse, Shift+PgUp and lone Esc are split from plain input" {
    const Collect = struct {
        alloc: std.mem.Allocator,
        log: std.ArrayList(u8) = .empty,
        fwd: std.ArrayList(u8) = .empty,
        // Adjacent forwards are one run to the session (the client sends
        // them as one message).
        fn flushFwd(self: *@This()) !void {
            if (self.fwd.items.len == 0) return;
            try self.log.writer(self.alloc).print("F[{s}]", .{self.fwd.items});
            self.fwd.clearRetainingCapacity();
        }
        pub fn event(self: *@This(), ev: Input.Event) !void {
            if (ev == .forward) return self.fwd.appendSlice(self.alloc, ev.forward);
            try self.flushFwd();
            switch (ev) {
                .forward => unreachable,
                .mouse => |m| try self.log.writer(self.alloc).print("M{d},{d},{d}{s}", .{ m.code, m.x, m.y, if (m.release) "r" else "p" }),
                .page => |p| try self.log.writer(self.alloc).print("P{s}", .{@tagName(p.dir)}),
                .esc => try self.log.writer(self.alloc).writeAll("ESC"),
            }
        }
    };
    var c: Collect = .{ .alloc = testing.allocator };
    defer c.log.deinit(testing.allocator);
    defer c.fwd.deinit(testing.allocator);
    var p: Input = .{};

    try p.feed("ab\x1b[<64;12;3Mcd", &c);
    try c.flushFwd();
    try testing.expectEqualStrings("F[ab]M64,12,3pF[cd]", c.log.items);

    c.log.clearRetainingCapacity();
    try p.feed("\x1b[5;2~\x1b[6;2~", &c);
    try c.flushFwd();
    try testing.expectEqualStrings("PupPdown", c.log.items);

    // Plain PgUp, arrows, Alt-x and a longer CSI replay verbatim.
    c.log.clearRetainingCapacity();
    try p.feed("\x1b[5~\x1b[A\x1bx\x1b[5;5~", &c);
    try c.flushFwd();
    try testing.expectEqualStrings("F[\x1b[5~\x1b[A\x1bx\x1b[5;5~]", c.log.items);

    // A sequence split across reads still parses.
    c.log.clearRetainingCapacity();
    try p.feed("\x1b[<6", &c);
    try testing.expect(p.pending());
    try p.feed("5;1;1M", &c);
    try c.flushFwd();
    try testing.expectEqualStrings("M65,1,1p", c.log.items);

    // A lone ESC becomes the Esc key only after the flush timeout.
    c.log.clearRetainingCapacity();
    try p.feed("\x1b", &c);
    try c.flushFwd();
    try testing.expectEqualStrings("", c.log.items);
    try p.flushPending(&c);
    try c.flushFwd();
    try testing.expectEqualStrings("ESC", c.log.items);
}

test "wheel-up enters history, wheel-down at the bottom leaves it" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    try testing.expect(!m.scrolled());
    rec.clear();
    try pump.type_(wheel_up);
    try testing.expect(m.scrolled());
    // The history view was painted, with the hint, and nothing reached
    // the application.
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "scrollback  wheel down or esc") != null);
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
    const text = try viewportText(testing.allocator, m);
    defer testing.allocator.free(text);
    try testing.expect(std.mem.indexOf(u8, text, "line 100") == null);

    // Three ticks up then three down returns to the bottom exactly.
    try pump.type_(wheel_up ++ wheel_up);
    rec.clear();
    try pump.type_(wheel_down ++ wheel_down);
    try testing.expect(m.scrolled());
    try pump.type_(wheel_down);
    try testing.expect(!m.scrolled());
    // Leaving repaints the live screen (a sanitized repaint ending at the
    // cursor), not the hint.
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "line 100") != null);
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
}

test "while scrolled, output feeds the mirror but is not painted" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    rec.clear();
    try m.output("live A\r\n", &rec);
    try testing.expectEqualStrings("live A\r\n", rec.painted.items);

    try pump.type_(wheel_up);
    rec.clear();
    try m.output("live B\r\n", &rec);
    try testing.expectEqual(@as(usize, 0), rec.painted.items.len);

    // Esc leaves, and the repaint carries the output that arrived.
    try pump.type_("\x1b");
    try pump.parser.flushPending(&pump);
    try testing.expect(!m.scrolled());
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "live B") != null);
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
}

test "Esc outside scrollback reaches the application" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    rec.clear();
    try pump.type_("\x1b");
    try pump.parser.flushPending(&pump);
    try testing.expectEqualStrings("\x1b", rec.sent.items);
    try testing.expectEqual(@as(usize, 0), rec.painted.items.len);
}

test "typing leaves scrollback and the keys reach the application" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    try pump.type_(wheel_up);
    try testing.expect(m.scrolled());
    rec.clear();
    try pump.type_("hi");
    try testing.expect(!m.scrolled());
    try testing.expectEqualStrings("hi", rec.sent.items);
    try testing.expect(rec.painted.items.len > 0);
}

test "plain PgUp, PgDn and arrows reach the application unchanged" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    rec.clear();
    try pump.type_("\x1b[5~\x1b[6~\x1b[A\x1b[B\x1bOA");
    try testing.expectEqualStrings("\x1b[5~\x1b[6~\x1b[A\x1b[B\x1bOA", rec.sent.items);
    try testing.expect(!m.scrolled());
    try testing.expectEqual(@as(usize, 0), rec.painted.items.len);
}

test "Shift+PgUp and Shift+PgDn page the history" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    rec.clear();
    try pump.type_("\x1b[5;2~");
    try testing.expect(m.scrolled());
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
    const top = try viewportText(testing.allocator, m);
    defer testing.allocator.free(top);

    try pump.type_("\x1b[5;2~");
    const higher = try viewportText(testing.allocator, m);
    defer testing.allocator.free(higher);
    try testing.expect(!std.mem.eql(u8, top, higher));

    // Paging down twice is back at the bottom, live again.
    try pump.type_("\x1b[6;2~\x1b[6;2~");
    try testing.expect(!m.scrolled());
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
}

test "an application with mouse reporting on the primary screen: the wheel pages history, clicks reach it" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    // The application turns on button reporting with SGR encoding. The
    // toggles reach the mirror but never the outer terminal.
    rec.clear();
    try m.output("\x1b[?1002h\x1b[?1006h", &rec);
    try testing.expect(m.term.flags.mouse_event != .none);
    rec.clear();

    try pump.type_(wheel_up);
    try testing.expect(m.scrolled());
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "scrollback  wheel down or esc") != null);

    // A click goes through to the application and leaves the history view.
    rec.clear();
    try pump.type_("\x1b[<0;2;3M\x1b[<0;2;3m");
    try testing.expectEqualStrings("\x1b[<0;2;3M\x1b[<0;2;3m", rec.sent.items);
    try testing.expect(!m.scrolled());
}

test "a full-screen application with mouse reporting gets the wheel" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    rec.clear();
    try m.screen("alt", &rec);
    try m.output("\x1b[?1002h\x1b[?1006h", &rec);
    rec.clear();
    try pump.type_(wheel_up);
    try testing.expect(!m.scrolled());
    try testing.expectEqualStrings("\x1b[<64;5;5M", rec.sent.items);
    try testing.expectEqual(@as(usize, 0), rec.painted.items.len);
}

test "without mouse reporting clicks are dropped, not sent to the application" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 20);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    rec.clear();
    try pump.type_("\x1b[<0;2;3M\x1b[<0;2;3m");
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
    try testing.expectEqual(@as(usize, 0), rec.painted.items.len);
}

test "a full-screen application gets arrows for the wheel and Shift+PgUp as typed" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    try m.screen("alt", &rec);
    rec.clear();
    try pump.type_(wheel_up);
    try testing.expectEqualStrings("\x1b[A\x1b[A\x1b[A", rec.sent.items);
    try testing.expect(!m.scrolled());

    rec.clear();
    try pump.type_(wheel_down);
    try testing.expectEqualStrings("\x1b[B\x1b[B\x1b[B", rec.sent.items);

    rec.clear();
    try pump.type_("\x1b[5;2~");
    try testing.expectEqualStrings("\x1b[5;2~", rec.sent.items);
    try testing.expect(!m.scrolled());

    // Application cursor keys change the arrow encoding.
    try m.output("\x1b[?1h", &rec);
    rec.clear();
    try pump.type_(wheel_up);
    try testing.expectEqualStrings("\x1bOA\x1bOA\x1bOA", rec.sent.items);
}

test "nothing is painted while the attach replay is still arriving" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try Mirror.create(testing.allocator, 10, 40);
    defer m.destroy();

    try m.output("old 1\r\nold 2\r\n", &rec);
    try testing.expectEqual(@as(usize, 0), rec.painted.items.len);
    try m.screen("primary", &rec);
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "old 2") != null);
}

test "queries are answered by the mirror only while the terminal cannot see them" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    // Live: the outer terminal sees the query and answers it.
    rec.clear();
    try m.output("\x1b[c", &rec);
    try testing.expectEqualStrings("\x1b[c", rec.painted.items);
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);

    // Scrolled back: the query is held back, so the mirror answers.
    try pump.type_(wheel_up);
    rec.clear();
    try m.output("\x1b[c", &rec);
    try testing.expectEqual(@as(usize, 0), rec.painted.items.len);
    try testing.expect(std.mem.startsWith(u8, rec.sent.items, "\x1b[?"));
}

test "tracking mode on the outer terminal: 1000 by default, the application's own when it asks" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 20);
    defer m.destroy();

    // The client starts with 1000 (mouse_on_sequence) and an application
    // that asked for nothing leaves it alone.
    try testing.expectEqual(@as(u16, 1000), m.outer_mouse);
    rec.clear();
    try m.output("plain output\r\n", &rec);
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "\x1b[?100") == null);

    // The application asks for button-motion: the outer terminal follows.
    rec.clear();
    try m.output("\x1b[?1002h", &rec);
    try testing.expect(std.mem.endsWith(u8, rec.painted.items, "\x1b[?1002h"));
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "\x1b[?1003h") == null);

    // Any-motion.
    rec.clear();
    try m.output("\x1b[?1003h", &rec);
    try testing.expect(std.mem.endsWith(u8, rec.painted.items, "\x1b[?1003h"));

    // The application stops: back to 1000, never off (the wheel).
    rec.clear();
    try m.output("\x1b[?1003l", &rec);
    try testing.expect(std.mem.endsWith(u8, rec.painted.items, "\x1b[?1000h"));
    try testing.expectEqual(@as(u16, 1000), m.outer_mouse);
}

test "the live repaint keeps mouse reporting owned by the client" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    try m.output("\x1b[?1002h\x1b[?1006h", &rec);
    try pump.type_("\x1b[5;2~");
    rec.clear();
    try pump.type_("x");
    // The repaint re-states the application's modes, minus mouse.
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "\x1b[?1000") == null);
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "\x1b[?1002") == null);
    try testing.expect(std.mem.indexOf(u8, rec.painted.items, "\x1b[?1006") == null);
}

test "the history view and the live repaint keep a wrapped link's OSC 8 and soft wraps" {
    const link = "https://example.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/end";
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try Mirror.create(testing.allocator, 10, 50);
    defer m.destroy();
    // The link wraps over two 50-column rows (the hint needs the width too), then enough lines to push
    // it into history.
    try m.output("\x1b]8;id=k1;" ++ link ++ "\x1b\\" ++ link ++ "\x1b]8;;\x1b\\ tail\r\n", &rec);
    for (1..31) |n| {
        var buf: [32]u8 = undefined;
        try m.output(try std.fmt.bufPrint(&buf, "line {d}\r\n", .{n}), &rec);
    }
    try m.screen("primary", &rec);
    var pump: Pump = .{ .mirror = m, .rec = &rec };

    const open = "\x1b]8;id=k1;" ++ link ++ "\x1b\\";
    const close = "\x1b]8;;\x1b\\";

    // Wheel up until the link is on the viewport.
    var hist: []const u8 = "";
    for (0..30) |_| {
        rec.clear();
        try pump.type_(wheel_up);
        hist = rec.painted.items;
        if (std.mem.indexOf(u8, hist, "example.com") != null) break;
    }
    // The link's last row enters at the top first; one more tick brings
    // in the row that wraps into it.
    rec.clear();
    try pump.type_(wheel_up);
    hist = rec.painted.items;
    const at = std.mem.indexOf(u8, hist, open) orelse return error.TestNoOsc8InHistoryView;
    const end = std.mem.indexOfPos(u8, hist, at + open.len, close) orelse return error.TestNoOsc8CloseInHistoryView;
    try testing.expect(std.mem.indexOfAny(u8, hist[at + open.len .. end], "\r\n") == null);

    // The wrap survives: replay the view on a canvas of the same width.
    var canvas = try vt.Terminal.init(testing.allocator, .{ .cols = 50, .rows = 10 });
    defer canvas.deinit(testing.allocator);
    var cs = canvas.vtStream();
    defer cs.deinit();
    cs.nextSlice(hist[std.mem.lastIndexOf(u8, hist, "\x1b[H\x1b[2J") orelse 0 ..]);
    // Some row of the view holds the link and is soft-wrapped into the
    // next one.
    var wrapped_linked = false;
    for (0..9) |y| {
        const pin = canvas.screens.active.pages.pin(.{ .active = .{ .x = 0, .y = @intCast(y) } }).?;
        const rac = pin.rowAndCell();
        if (rac.row.wrap and pin.node.data.lookupHyperlink(rac.cell) != null) wrapped_linked = true;
    }
    try testing.expect(wrapped_linked);

    // Back to live: the link has scrolled off the live screen, so
    // make a fresh link there and repaint.
    for (0..40) |_| try pump.type_(wheel_down);
    try testing.expect(!m.scrolled());
    try m.output("\x1b]8;id=k2;" ++ link ++ "\x1b\\" ++ link ++ "\x1b]8;;\x1b\\ tail\r\n", &rec);
    try pump.type_(wheel_up);
    while (m.scrolled()) {
        rec.clear();
        try pump.type_(wheel_down);
    }
    const live = rec.painted.items;
    const lopen = "\x1b]8;id=k2;" ++ link ++ "\x1b\\";
    const lat = std.mem.indexOf(u8, live, lopen) orelse return error.TestNoOsc8InLiveRepaint;
    const lend = std.mem.indexOfPos(u8, live, lat + lopen.len, close) orelse return error.TestNoOsc8CloseInLiveRepaint;
    try testing.expect(std.mem.indexOfAny(u8, live[lat + lopen.len .. lend], "\r\n") == null);
}

test "the history view closes a link the live stream left open and turns autowrap on" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    const m = try seeded(testing.allocator, &rec, 100);
    defer m.destroy();
    var pump: Pump = .{ .mirror = m, .rec = &rec };
    rec.clear();
    try pump.type_(wheel_up);
    const hist = rec.painted.items;
    try testing.expect(std.mem.startsWith(u8, hist, "\x1b]8;;\x1b\\\x1b[?7h"));
}
