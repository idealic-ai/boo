//! Scrollback for a plain `boo attach`.
//!
//! The attached client renders in the outer terminal's own alternate
//! screen, which has no scrollback, and a terminal turns the mouse wheel
//! there into arrow keys. The session's daemon already keeps the whole
//! terminal, history included, so the client keeps none: a wheel or
//! Shift+PgUp/PgDn asks the daemon for a page of history (a `scroll`
//! message), and the daemon answers with the page, painted ready for the
//! terminal. While a page is showing the daemon holds the live output
//! back and answers the application's queries itself, as it does for a
//! detached session; wheel-down to the bottom, Esc or any typing asks for
//! the live screen again, which the daemon repaints from its terminal.
//!
//! While the view is live the output passes through to the terminal byte
//! for byte, so a plain attach looks and costs what it did.
//!
//! Receiving the wheel needs mouse reporting on the outer terminal, so
//! the client owns it: the application's own mouse mode toggles are
//! stripped from the passthrough, the daemon reports the application's
//! tracking mode in `modes` messages, and a mouse event meant for the
//! application goes to the daemon, which encodes it from the session's
//! own terminal, exactly as `boo ui` does. Plain drag-selection in the
//! outer terminal therefore needs the terminal's bypass modifier (Shift
//! in most terminals); setting BOO_ATTACH_SCROLLBACK=0 restores the old
//! behavior.
//!
//! A daemon from before paging ignores the `hello` that asks for it, so
//! against one the client falls back to the plain passthrough with no
//! scrollback, and says so after the detach (see client.zig).

const std = @import("std");

const altscreen = @import("altscreen.zig");
const protocol = @import("protocol.zig");
const ui = @import("ui.zig");

pub const Mouse = ui.Mouse;

/// Rows per wheel tick, the same as `boo ui`.
pub const wheel_lines = 3;

/// How long an incomplete escape sequence is held before it is taken
/// for a lone Esc key press and the held bytes are released.
pub const flush_ms = 50;

/// The least mouse tracking that delivers the wheel: button press and
/// release (1000, no motion) in SGR encoding (1006). The client turns it
/// on once the daemon has said it pages history; the final restore
/// sequence turns it off again. When the application asks for a mode of
/// its own, the client mirrors that mode instead (see `View.modes`).
pub const mouse_on_sequence = "\x1b[?1000h\x1b[?1006h";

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

// -- The view ----------------------------------------------------------------

/// What the client knows of the session, which is only what the daemon
/// tells it, and the policy that decides what each input and output
/// frame does. The caller supplies a handler with `paint(bytes)` (write
/// to the outer terminal), `sendInput(bytes)` (send to the session),
/// `scroll(delta)` (ask the daemon for a page) and `mouse(event)` (hand
/// a mouse event to the application).
pub const View = struct {
    /// Rows of the outer terminal; a Shift+PgUp pages one less.
    rows: u16,
    /// The application is on the alternate screen, per the daemon's
    /// `.screen` messages (the passthrough strips the toggles).
    app_alt: bool = false,
    /// The application's mouse tracking and cursor-keys mode, per the
    /// daemon's `.modes` messages.
    app_mouse: protocol.ModesPayload.Tracking = .none,
    cursor_keys: bool = false,
    /// A page of history is on the terminal, or one has been asked for.
    /// Set when a page is asked for, so a key typed before the answer
    /// still returns to live; the daemon's `.view` reply settles it.
    scrolled: bool = false,
    /// Removes the application's mouse-mode toggles from what reaches
    /// the outer terminal, whose mouse reporting the client owns.
    out_filter: altscreen.Filter = .{ .strip = .mouse },
    /// The tracking mode (1000, 1002 or 1003) currently set on the outer
    /// terminal.
    outer_mouse: u16 = 1000,

    // -- From the daemon --

    /// An `output` frame: the live stream, a page of history or a
    /// repaint. All of it goes to the terminal, minus mouse toggles.
    pub fn output(self: *View, bytes: []const u8, handler: anytype) !void {
        var buf: [4096]u8 = undefined;
        var i: usize = 0;
        // The filter only removes bytes, so a chunk never outgrows its
        // input; a fixed buffer per chunk keeps this allocation free.
        while (i < bytes.len) {
            const end = @min(i + buf.len, bytes.len);
            var w = std.Io.Writer.fixed(&buf);
            _ = try self.out_filter.feed(bytes[i..end], &w);
            if (w.buffered().len > 0) try handler.paint(w.buffered());
            i = end;
        }
    }

    /// A `.screen` message: which screen the application is on.
    pub fn screen(self: *View, payload: []const u8) void {
        self.app_alt = std.mem.eql(u8, payload, "alt");
    }

    /// A `.view` message: the daemon's answer to a `scroll`. It precedes
    /// the page or the repaint, which replaces whatever the passthrough
    /// left half-parsed in the filter.
    pub fn view(self: *View, payload: []const u8) void {
        self.scrolled = std.mem.eql(u8, payload, "history");
        self.out_filter.reset();
    }

    /// A `.modes` message. Keeps the outer terminal's tracking at the
    /// least that serves: 1000 (wheel and clicks, no motion) unless the
    /// application asked for button-motion (1002) or any-motion (1003),
    /// which are then mirrored exactly, so no motion floods the
    /// terminal's input unless the application wants it. Sent directly,
    /// not through the output filter, which strips the application's own
    /// toggles.
    pub fn modes(self: *View, payload: []const u8, handler: anytype) !void {
        const m = protocol.ModesPayload.decode(payload) catch return;
        self.app_mouse = m.mouse;
        self.cursor_keys = m.cursor_keys;
        const want: u16 = switch (m.mouse) {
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

    /// The outer terminal was resized. A page cut for the old size is
    /// stale, so return to live; the daemon repaints at the new size.
    pub fn resize(self: *View, rows: u16, handler: anytype) !void {
        self.rows = rows;
        try self.leave(handler);
    }

    // -- From the user --

    pub fn input(self: *View, ev: Input.Event, handler: anytype) !void {
        switch (ev) {
            .forward => |bytes| {
                try self.leave(handler);
                try handler.sendInput(bytes);
            },
            .esc => {
                // A lone Esc returns a scrolled view to live output
                // instead of reaching the application.
                if (self.scrolled) return self.leave(handler);
                try handler.sendInput("\x1b");
            },
            .page => |p| {
                // A full-screen application has no history to page; it
                // gets the keys as typed.
                if (self.app_alt) {
                    try self.leave(handler);
                    return handler.sendInput(p.seq);
                }
                const rows: i32 = @max(@as(i32, self.rows) - 1, 1);
                try self.scrollBy(if (p.dir == .down) rows else -rows, handler);
            },
            .mouse => |m| try self.mouse(m, handler),
        }
    }

    fn mouse(self: *View, m: ui.Mouse, handler: anytype) !void {
        // An application that asked for mouse reporting gets its
        // events, wheel included, as it does under `boo ui`.
        // The wheel is the exception for an application on the primary
        // screen (an inline chat or agent UI): its history lives in the
        // scrollback here, and the application has no scrolling of its
        // own to hand it to. BOO_ATTACH_WHEEL=app turns that off.
        const wheel_is_ours = m.isWheel() and !self.app_alt and !wheelToApp();
        if (self.app_mouse != .none and !wheel_is_ours) {
            try self.leave(handler);
            return handler.mouse(m);
        }
        // Otherwise only the wheel means anything; clicks are dropped
        // so they do not reach an application that never asked.
        if (!m.isWheel() or m.release) return;
        const down = m.code & 1 != 0;
        if (self.app_alt) {
            // Like a terminal's alternate-scroll mode: arrows, so a
            // pager scrolls without mouse support.
            const seq: []const u8 = if (self.cursor_keys)
                (if (down) "\x1bOB" else "\x1bOA")
            else
                (if (down) "\x1b[B" else "\x1b[A");
            for (0..wheel_lines) |_| try handler.sendInput(seq);
            return;
        }
        try self.scrollBy(if (down) wheel_lines else -@as(i32, wheel_lines), handler);
    }

    /// Ask the daemon to move the page. Down from live is nothing to
    /// ask for.
    fn scrollBy(self: *View, delta: i32, handler: anytype) !void {
        if (!self.scrolled and delta >= 0) return;
        if (delta < 0) self.scrolled = true;
        try handler.scroll(delta);
    }

    /// Return to live output, so input lands where the user can see it.
    fn leave(self: *View, handler: anytype) !void {
        if (!self.scrolled) return;
        self.scrolled = false;
        try handler.scroll(protocol.scroll_to_live);
    }
};

// -- Tests ------------------------------------------------------------------

const testing = std.testing;

/// Records what the view asks of the terminal, the session and the
/// daemon, in order, as text.
const Recorder = struct {
    alloc: std.mem.Allocator,
    sent: std.ArrayList(u8) = .empty,
    painted: std.ArrayList(u8) = .empty,
    /// One entry per request: "S-3", "S+3", "LIVE", "M64,5,5p".
    asked: std.ArrayList(u8) = .empty,

    fn deinit(self: *Recorder) void {
        self.sent.deinit(self.alloc);
        self.painted.deinit(self.alloc);
        self.asked.deinit(self.alloc);
    }

    pub fn sendInput(self: *Recorder, bytes: []const u8) !void {
        try self.sent.appendSlice(self.alloc, bytes);
    }

    pub fn paint(self: *Recorder, bytes: []const u8) !void {
        try self.painted.appendSlice(self.alloc, bytes);
    }

    pub fn scroll(self: *Recorder, delta: i32) !void {
        if (delta == protocol.scroll_to_live) return self.asked.appendSlice(self.alloc, "LIVE ");
        try self.asked.writer(self.alloc).print("S{d} ", .{delta});
    }

    pub fn mouse(self: *Recorder, m: ui.Mouse) !void {
        try self.asked.writer(self.alloc).print("M{d},{d},{d}{s} ", .{ m.code, m.x, m.y, if (m.release) "r" else "p" });
    }

    fn clear(self: *Recorder) void {
        self.sent.clearRetainingCapacity();
        self.painted.clearRetainingCapacity();
        self.asked.clearRetainingCapacity();
    }
};

/// Test-side input pump: parse `bytes` and apply every event.
const Pump = struct {
    view: *View,
    rec: *Recorder,
    parser: Input = .{},

    pub fn event(self: *Pump, ev: Input.Event) !void {
        try self.view.input(ev, self.rec);
    }

    fn type_(self: *Pump, bytes: []const u8) !void {
        try self.parser.feed(bytes, self);
    }

    fn esc(self: *Pump) !void {
        try self.parser.feed("\x1b", self);
        try self.parser.flushPending(self);
    }
};

const wheel_up = "\x1b[<64;5;5M";
const wheel_down = "\x1b[<65;5;5M";

fn modesMsg(mouse: protocol.ModesPayload.Tracking, cursor_keys: bool) [2]u8 {
    return (protocol.ModesPayload{ .mouse = mouse, .cursor_keys = cursor_keys }).encode();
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

test "wheel-up asks the daemon for history, wheel-down from the page asks again, down from live asks nothing" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };

    // Down from live: nothing to ask for, nothing reaches the application.
    try pump.type_(wheel_down);
    try testing.expectEqualStrings("", rec.asked.items);

    try pump.type_(wheel_up);
    try testing.expect(v.scrolled);
    try testing.expectEqualStrings("S-3 ", rec.asked.items);
    v.view("history");
    try pump.type_(wheel_down);
    try testing.expectEqualStrings("S-3 S3 ", rec.asked.items);
    // The daemon says the page reached the bottom.
    v.view("live");
    try testing.expect(!v.scrolled);
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
}

test "Esc leaves a page, and reaches the application from live" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };

    try pump.esc();
    try testing.expectEqualStrings("\x1b", rec.sent.items);
    try testing.expectEqualStrings("", rec.asked.items);

    rec.clear();
    try pump.type_(wheel_up);
    v.view("history");
    try pump.esc();
    try testing.expectEqualStrings("S-3 LIVE ", rec.asked.items);
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
    try testing.expect(!v.scrolled);
}

test "typing leaves the page first, then the keys reach the application" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };

    try pump.type_(wheel_up);
    // A key typed before the daemon's answer still returns to live.
    try pump.type_("hi");
    try testing.expectEqualStrings("S-3 LIVE ", rec.asked.items);
    try testing.expectEqualStrings("hi", rec.sent.items);
    try testing.expect(!v.scrolled);
}

test "plain PgUp, PgDn and arrows reach the application unchanged" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };

    try pump.type_("\x1b[5~\x1b[6~\x1b[A\x1b[B\x1bOA");
    try testing.expectEqualStrings("\x1b[5~\x1b[6~\x1b[A\x1b[B\x1bOA", rec.sent.items);
    try testing.expectEqualStrings("", rec.asked.items);
    try testing.expectEqual(@as(usize, 0), rec.painted.items.len);
}

test "Shift+PgUp and Shift+PgDn ask for a page less one row" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };

    try pump.type_("\x1b[5;2~\x1b[5;2~\x1b[6;2~");
    try testing.expectEqualStrings("S-9 S-9 S9 ", rec.asked.items);
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
}

test "an application with mouse reporting on the primary screen: the wheel pages, clicks reach it" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };

    try v.modes(&modesMsg(.button, false), &rec);
    rec.clear();
    try pump.type_(wheel_up);
    try testing.expectEqualStrings("S-3 ", rec.asked.items);
    v.view("history");

    // A click goes to the application, through the daemon, after
    // leaving the page.
    rec.clear();
    try pump.type_("\x1b[<0;2;3M\x1b[<0;2;3m");
    try testing.expectEqualStrings("LIVE M0,2,3p M0,2,3r ", rec.asked.items);
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
}

test "a full-screen application with mouse reporting gets the wheel" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };

    v.screen("alt");
    try v.modes(&modesMsg(.button, false), &rec);
    rec.clear();
    try pump.type_(wheel_up);
    try testing.expectEqualStrings("M64,5,5p ", rec.asked.items);
    try testing.expect(!v.scrolled);
}

test "without mouse reporting clicks are dropped, not sent to the application" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };

    try pump.type_("\x1b[<0;2;3M\x1b[<0;2;3m");
    try testing.expectEqual(@as(usize, 0), rec.sent.items.len);
    try testing.expectEqualStrings("", rec.asked.items);
}

test "a full-screen application gets arrows for the wheel and Shift+PgUp as typed" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };

    v.screen("alt");
    try pump.type_(wheel_up);
    try testing.expectEqualStrings("\x1b[A\x1b[A\x1b[A", rec.sent.items);
    rec.clear();
    try pump.type_(wheel_down);
    try testing.expectEqualStrings("\x1b[B\x1b[B\x1b[B", rec.sent.items);
    rec.clear();
    try pump.type_("\x1b[5;2~");
    try testing.expectEqualStrings("\x1b[5;2~", rec.sent.items);
    try testing.expectEqualStrings("", rec.asked.items);

    // Application cursor keys change the arrow encoding.
    try v.modes(&modesMsg(.none, true), &rec);
    rec.clear();
    try pump.type_(wheel_up);
    try testing.expectEqualStrings("\x1bOA\x1bOA\x1bOA", rec.sent.items);
}

test "tracking mode on the outer terminal: 1000 by default, the application's own when it asks" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };

    try v.modes(&modesMsg(.normal, false), &rec);
    try testing.expectEqual(@as(usize, 0), rec.painted.items.len);

    try v.modes(&modesMsg(.button, false), &rec);
    try testing.expect(std.mem.endsWith(u8, rec.painted.items, "\x1b[?1002h"));
    rec.clear();
    try v.modes(&modesMsg(.any, false), &rec);
    try testing.expect(std.mem.endsWith(u8, rec.painted.items, "\x1b[?1003h"));
    rec.clear();
    try v.modes(&modesMsg(.none, false), &rec);
    try testing.expect(std.mem.endsWith(u8, rec.painted.items, "\x1b[?1000h"));
    try testing.expectEqual(@as(u16, 1000), v.outer_mouse);
}

test "output reaches the terminal without the application's mouse toggles" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    try v.output("a\x1b[?1002h\x1b[?1006hb\x1b[?25l", &rec);
    try testing.expectEqualStrings("ab\x1b[?25l", rec.painted.items);
}

test "a resize leaves the page" {
    var rec: Recorder = .{ .alloc = testing.allocator };
    defer rec.deinit();
    var v: View = .{ .rows = 10 };
    var pump: Pump = .{ .view = &v, .rec = &rec };
    try pump.type_(wheel_up);
    try v.resize(20, &rec);
    try testing.expectEqualStrings("S-3 LIVE ", rec.asked.items);
    try pump.type_("\x1b[5;2~");
    try testing.expectEqualStrings("S-3 LIVE S-19 ", rec.asked.items);
}
