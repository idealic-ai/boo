//! A window: one PTY-attached child process and its libghostty terminal
//! state. All child output is parsed through ghostty-vt so the full screen
//! (including scrollback, styles, modes, and cursor) can be rehydrated at
//! any time for attach, window switching, and hardcopy.

const std = @import("std");
const posix = std.posix;
const vt = @import("ghostty-vt");
const altscreen = @import("altscreen.zig");
const oscquery = @import("oscquery.zig");
const ptypkg = @import("pty.zig");
const protocol = @import("protocol.zig");

const log = std.log.scoped(.window);

pub const Window = struct {
    alloc: std.mem.Allocator,

    /// PTY master; -1 once the child is gone.
    pty_fd: posix.fd_t,
    child_pid: posix.pid_t,
    dead: bool = false,

    /// The child rang the terminal bell since the daemon last serviced
    /// this window. The parser sets this only on a real BEL, never on
    /// the BEL that terminates an OSC string (so a title update cannot
    /// trip it). The daemon reads and clears the latch each service
    /// cycle.
    bell: bool = false,

    /// Fallback title: the command that was launched.
    command_title: []const u8,

    /// Wall-clock time (milliseconds) of the most recent child output,
    /// maintained by the daemon. Drives `wait --idle`.
    last_output_ms: i64,

    /// True while this window is the active window of an attached client.
    /// Controls whether query responses (DSR, DA, ...) are answered by
    /// the daemon or left to the client's real terminal.
    passthrough: bool = false,

    /// True while feeding bytes whose passthrough copy was discarded
    /// (see `feedDiscarded`); forces daemon-side query responses even
    /// when passing through.
    feeding_discarded: bool = false,

    /// Background color of the real terminal, reported by an attached
    /// client. Lets the daemon answer OSC 11 background queries and the
    /// color-scheme DSR from inside the session, where the application
    /// can no longer reach the real terminal. Null until a client
    /// reports it.
    term_bg: ?protocol.RgbPayload = null,
    /// An OSC 11 background query arrived before any client had reported
    /// a background color. Answered as soon as one is reported, so a
    /// session that queries the theme the instant it starts still gets
    /// an answer once the attaching client probes its terminal.
    bg_query_pending: bool = false,
    /// Strips OSC 11 background queries from the child's output so the
    /// daemon answers each exactly once (see oscquery.zig).
    color_filter: oscquery.Filter = .{},

    /// Strips alternate-screen toggles from passthrough output; the
    /// daemon repaints from terminal state on screen switches instead.
    alt_filter: altscreen.Filter = .{ .discard_after_switch = true },

    /// Input bound for the child that the PTY master has not taken yet.
    /// The master is non-blocking: a child that is busy writing output
    /// and not reading its input must never stall the daemon, which has
    /// to keep reading that output. The daemon flushes this on POLLOUT.
    pending_in: std.ArrayList(u8) = .empty,
    /// Bytes of `pending_in` already written.
    pending_head: usize = 0,
    /// The unsent queue may hold a wheel report (set when a chunk with
    /// `ESC [ <` is queued): keeps the cap path from scanning needlessly.
    maybe_wheel: bool = false,
    /// Set by a refusal: every chunk is refused until the unsent queue
    /// has drained to `refuse_resume_at`, so what the child finally reads
    /// is the typed stream up to one point and then the stream from a
    /// later one, never the stream with holes (a paste's end without its
    /// middle).
    refusing: bool = false,

    term: vt.Terminal,
    stream: Stream,

    /// Past this many unsent bytes wheel reports are dropped, then the
    /// newest typed bytes are refused and the daemon says so (a child
    /// that reads nothing for this long is not coming back).
    pub const max_pending_input: usize = 1 << 20;
    /// Unsent bytes beyond which wheel events are coalesced.
    /// A refusing queue accepts input again once it is this small.
    pub const refuse_resume_at: usize = max_pending_input / 2;
    pub const wheel_trim_threshold: usize = 256;
    /// Net wheel steps per axis kept in the unsent queue (events that
    /// cancel are always dropped; this caps only a one-way surplus).
    pub const max_pending_wheel: usize = 1024;

    pub const Stream = vt.TerminalStream;

    /// Window is heap-allocated and pinned: the stream handler keeps a
    /// pointer to `term` and effects callbacks recover the Window with
    /// @fieldParentPtr.
    pub fn create(
        alloc: std.mem.Allocator,
        argv: []const []const u8,
        env: *std.process.EnvMap,
        rows: u16,
        cols: u16,
        cwd: ?[]const u8,
    ) !*Window {
        const self = try alloc.create(Window);
        errdefer alloc.destroy(self);

        const spawned = try ptypkg.spawnInPty(alloc, .{
            .argv = argv,
            .env = env,
            .size = ptypkg.makeWinsize(rows, cols),
            .cwd = cwd,
        });
        errdefer posix.close(spawned.master);

        self.* = .{
            .alloc = alloc,
            .pty_fd = spawned.master,
            .child_pid = spawned.pid,
            .command_title = try alloc.dupe(u8, argv[0]),
            .last_output_ms = std.time.milliTimestamp(),
            .term = undefined,
            .stream = undefined,
        };
        errdefer alloc.free(self.command_title);

        // Non-blocking master: see `pending_in`.
        const fl = try posix.fcntl(spawned.master, posix.F.GETFL, 0);
        const nb: usize = @intCast(@as(u32, @bitCast(posix.O{ .NONBLOCK = true })));
        _ = try posix.fcntl(spawned.master, posix.F.SETFL, fl | nb);

        self.term = try vt.Terminal.init(alloc, .{
            .cols = cols,
            .rows = rows,
            .max_scrollback = 512 * 1024,
        });
        errdefer self.term.deinit(alloc);

        var handler: Stream.Handler = .init(&self.term);
        handler.effects = .{
            .write_pty = effectWritePty,
            .bell = effectBell,
            .color_scheme = effectColorScheme,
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

    pub fn destroy(self: *Window) void {
        self.stream.deinit();
        self.term.deinit(self.alloc);
        self.alloc.free(self.command_title);
        self.pending_in.deinit(self.alloc);
        if (self.pty_fd >= 0) posix.close(self.pty_fd);
        self.alloc.destroy(self);
    }

    fn fromHandler(handler: *Stream.Handler) *Window {
        const stream: *Stream = @alignCast(@fieldParentPtr("handler", handler));
        return @alignCast(@fieldParentPtr("stream", stream));
    }

    /// Query responses generated by the terminal (DSR, DECRQM, OSC color
    /// queries, ...). When a client is attached and this window is being
    /// passed through raw, the client's real terminal sees the query and
    /// answers it, so the daemon stays quiet to avoid double responses.
    /// Bytes the passthrough discarded never reach that terminal, so
    /// queries among them are answered here after all.
    fn effectWritePty(handler: *Stream.Handler, data: [:0]const u8) void {
        const self = fromHandler(handler);
        if (self.passthrough and !self.feeding_discarded) return;
        if (self.pty_fd < 0) return;
        _ = self.queueInput(data) catch |err| {
            log.warn("window: failed writing query response: {}", .{err});
        };
    }

    // The device attributes response type is not re-exported by the
    // ghostty-vt root, so derive it from the effects callback signature.
    const DeviceAttributes = EffectReturn("device_attributes");

    // The color scheme effect returns an optional ColorScheme; recover
    // the enum the same way as the device attributes type above.
    const ColorScheme = @typeInfo(EffectReturn("color_scheme")).optional.child;

    fn EffectReturn(comptime field_name: []const u8) type {
        const Effects = Stream.Handler.Effects;
        const field = std.meta.fieldInfo(
            Effects,
            @field(std.meta.FieldEnum(Effects), field_name),
        );
        const Fn = @typeInfo(field.type).optional.child;
        return @typeInfo(@typeInfo(Fn).pointer.child).@"fn".return_type.?;
    }

    fn effectBell(handler: *Stream.Handler) void {
        fromHandler(handler).bell = true;
    }

    fn effectDeviceAttributes(handler: *Stream.Handler) DeviceAttributes {
        _ = handler;
        return .{};
    }

    /// Answer the color-scheme DSR (CSI ? 996 n) from the reported
    /// background's luminance. Returns null (no reply) until a client
    /// reports a background, matching ghostty-vt's behavior for an
    /// unknown color scheme.
    fn effectColorScheme(handler: *Stream.Handler) ?ColorScheme {
        const self = fromHandler(handler);
        const bg = self.term_bg orelse return null;
        return if (bg.isDark()) .dark else .light;
    }

    fn effectSize(handler: *Stream.Handler) ?vt.size_report.Size {
        const self = fromHandler(handler);
        return .{
            .rows = self.term.rows,
            .columns = self.term.cols,
            .cell_width = 8,
            .cell_height = 16,
        };
    }

    fn effectXtversion(handler: *Stream.Handler) []const u8 {
        _ = handler;
        return "boo " ++ @import("main.zig").version;
    }

    /// Feed child output into the terminal emulator.
    pub fn feed(self: *Window, bytes: []const u8) void {
        self.stream.nextSlice(bytes);
    }

    /// Feed child output that was dropped from the passthrough stream
    /// (everything after an alternate-screen switch until the repaint).
    /// The client's real terminal never sees these bytes, so queries in
    /// them must be answered by the daemon or the application blocks
    /// waiting for a response that nobody sends.
    pub fn feedDiscarded(self: *Window, bytes: []const u8) void {
        self.feeding_discarded = true;
        defer self.feeding_discarded = false;
        self.stream.nextSlice(bytes);
    }

    /// Queue `bytes` for the child; the error is `InputQueueFull` when
    /// some of them were refused (see `queueInput`).
    pub fn writeInput(self: *Window, bytes: []const u8) !void {
        const refused = try self.queueInput(bytes);
        if (refused > 0) return error.InputQueueFull;
    }

    /// Queue `bytes` for the child and write what the master takes now.
    /// Never blocks. Returns how many bytes were REFUSED because the
    /// unsent queue is at `max_pending_input`: then mouse-wheel reports
    /// are dropped first (from the queue, then from `bytes`), and only if
    /// `bytes` still do not fit is the whole chunk refused (never a part
    /// of it, which could cut an escape sequence in half). The caller
    /// must tell the user; nothing here is silent. A refusal also latches:
    /// until the unsent queue drains to `refuse_resume_at` every chunk is
    /// refused too, so the child reads a contiguous prefix of what was
    /// typed and then a contiguous later part, with one gap that is
    /// reported (a smaller chunk is never let through the gap). The
    /// count returned is the length of `bytes`, wheel trimming or not.
    pub fn queueInput(self: *Window, bytes: []const u8) !usize {
        if (self.pty_fd < 0) return error.WindowDead;
        // Fast path: nothing waiting, so write straight through and
        // queue only what the master did not take.
        var rest = bytes;
        if (self.pending_in.items.len == self.pending_head) {
            self.resetPending();
            self.refusing = false;
            while (rest.len > 0) {
                const n = posix.write(self.pty_fd, rest) catch |err| switch (err) {
                    error.WouldBlock => break,
                    else => return err,
                };
                rest = rest[n..];
            }
        }
        if (rest.len == 0) return 0;

        const unsent = self.pending_in.items.len - self.pending_head;
        if (self.refusing) {
            if (unsent > refuse_resume_at) return bytes.len;
            self.refusing = false;
        }
        if (unsent + rest.len > max_pending_input) {
            // Wheel reports first: they are only a scroll position. Scan
            // only what could hold one (a full queue of typed bytes must
            // not cost a pass over 1 MiB per chunk).
            if (self.maybe_wheel) {
                self.trimWheel(0);
                self.maybe_wheel = false;
            }
            const unsent2 = self.pending_in.items.len - self.pending_head;
            var tmp: std.ArrayList(u8) = .empty;
            defer tmp.deinit(self.alloc);
            if (unsent2 + rest.len > max_pending_input and std.mem.indexOf(u8, rest, "\x1b[<") != null) {
                try tmp.appendSlice(self.alloc, rest);
                Window.trimWheelIn(tmp.items, &tmp, 0);
                rest = tmp.items;
            }
            if (unsent2 + rest.len > max_pending_input) {
                // Refuse the whole chunk. Cutting it to fit could leave
                // half an escape sequence (a key or wheel report such as
                // ESC [ < 64 ; 1) in the child's input, which the child
                // would read as the start of the next thing typed.
                self.refusing = true;
                return bytes.len;
            }
            try self.pending_in.appendSlice(self.alloc, rest);
            if (std.mem.indexOf(u8, rest, "\x1b[<") != null) self.maybe_wheel = true;
            return 0;
        }
        try self.pending_in.appendSlice(self.alloc, rest);
        if (std.mem.indexOf(u8, rest, "\x1b[<") != null) self.maybe_wheel = true;
        // Scan only when this chunk could hold a wheel report: a typed
        // stream must not cost a pass over the whole queue per key.
        if (self.pending_in.items.len - self.pending_head > wheel_trim_threshold and
            std.mem.indexOf(u8, rest, "\x1b[<") != null) self.trimWheel(max_pending_wheel);
        return 0;
    }

    pub fn hasPendingInput(self: *const Window) bool {
        return self.pending_in.items.len > self.pending_head;
    }

    /// Forget the queue; give a large backing buffer back.
    fn resetPending(self: *Window) void {
        self.pending_head = 0;
        self.maybe_wheel = false;
        self.refusing = false;
        if (self.pending_in.capacity > 64 * 1024) {
            self.pending_in.clearAndFree(self.alloc);
        } else {
            self.pending_in.clearRetainingCapacity();
        }
    }

    /// Drop the written prefix once it is most of the buffer, so a child
    /// that reads slowly but never empties the queue cannot make the
    /// buffer grow without bound.
    fn compactPending(self: *Window) void {
        if (self.pending_head < 64 * 1024 and self.pending_head * 2 < self.pending_in.items.len) return;
        const rest = self.pending_in.items.len - self.pending_head;
        std.mem.copyForwards(u8, self.pending_in.items[0..rest], self.pending_in.items[self.pending_head..]);
        self.pending_in.shrinkRetainingCapacity(rest);
        self.pending_head = 0;
    }

    /// Write queued input until the master would block.
    pub fn flushInput(self: *Window) void {
        if (self.pty_fd < 0) return;
        while (self.pending_in.items.len > self.pending_head) {
            const n = posix.write(self.pty_fd, self.pending_in.items[self.pending_head..]) catch |err| switch (err) {
                error.WouldBlock => {
                    self.compactPending();
                    return;
                },
                else => {
                    log.warn("window: failed writing input: {}", .{err});
                    self.resetPending();
                    return;
                },
            };
            self.pending_head += n;
        }
        self.resetPending();
    }

    /// Length of the SGR mouse-wheel report (`ESC [ < b ; x ; y M`)
    /// starting at `buf[0]`, or null when it is not one.
    pub fn wheelLen(buf: []const u8) ?usize {
        if (buf.len < 9 or buf[0] != 0x1b or buf[1] != '[' or buf[2] != '<') return null;
        var i: usize = 3;
        var b: usize = 0;
        const start = i;
        while (i < buf.len and std.ascii.isDigit(buf[i])) : (i += 1) {
            b = b * 10 + (buf[i] - '0');
            if (b > 255) return null;
        }
        if (i == start) return null;
        // Wheel: bit 6 set, motion bit clear.
        if (b & 64 == 0 or b & 32 != 0) return null;
        var fields: usize = 0;
        while (fields < 2) : (fields += 1) {
            if (i >= buf.len or buf[i] != ';') return null;
            i += 1;
            const fs = i;
            while (i < buf.len and std.ascii.isDigit(buf[i])) : (i += 1) {}
            if (i == fs or i - fs > 5) return null;
        }
        if (i >= buf.len or buf[i] != 'M') return null;
        return i + 1;
    }

    /// Reduce the wheel reports of the unsent queue to a net scroll of
    /// at most `keep` steps per axis. Reports are deltas, so each axis
    /// is summed (up cancels down, left cancels right) and only the
    /// newest events of the surplus direction stay; typed bytes and
    /// everything else keep their order.
    fn trimWheel(self: *Window, keep: usize) void {
        const items = self.pending_in.items;
        const out = trimWheelSlice(items[self.pending_head..], keep);
        self.pending_in.shrinkRetainingCapacity(self.pending_head + out);
    }

    fn trimWheelIn(items: []u8, list: *std.ArrayList(u8), keep: usize) void {
        const out = trimWheelSlice(items, keep);
        list.shrinkRetainingCapacity(out);
    }

    /// Compact `buf` in place, dropping wheel reports as `trimWheel`
    /// says; returns the new length.
    fn trimWheelSlice(buf: []u8, keep: usize) usize {
        var n = [4]usize{ 0, 0, 0, 0 }; // up, down, left, right
        var i: usize = 0;
        while (i < buf.len) {
            if (wheelLen(buf[i..])) |l| {
                n[wheelDir(buf[i..])] += 1;
                i += l;
            } else i += 1;
        }
        // Net surplus per axis, capped at `keep`.
        var drop = [4]usize{ n[0], n[1], n[2], n[3] };
        const axes = [2][2]usize{ .{ 0, 1 }, .{ 2, 3 } };
        for (axes) |ax| {
            const a = ax[0];
            const b = ax[1];
            if (n[a] >= n[b]) {
                const k = @min(n[a] - n[b], keep);
                drop[a] = n[a] - k;
                drop[b] = n[b];
            } else {
                const k = @min(n[b] - n[a], keep);
                drop[b] = n[b] - k;
                drop[a] = n[a];
            }
        }
        var out: usize = 0;
        i = 0;
        while (i < buf.len) {
            if (wheelLen(buf[i..])) |l| {
                const d = wheelDir(buf[i..]);
                if (drop[d] > 0) {
                    drop[d] -= 1;
                    i += l;
                    continue;
                }
                std.mem.copyForwards(u8, buf[out .. out + l], buf[i .. i + l]);
                out += l;
                i += l;
            } else {
                buf[out] = buf[i];
                out += 1;
                i += 1;
            }
        }
        return out;
    }

    /// 0 up, 1 down, 2 left, 3 right, of a report `wheelLen` accepted.
    fn wheelDir(buf: []const u8) usize {
        var b: usize = 0;
        var i: usize = 3;
        while (std.ascii.isDigit(buf[i])) : (i += 1) b = b * 10 + (buf[i] - '0');
        return b & 3;
    }

    /// Copy `input` to `writer` with OSC 11 background queries removed,
    /// answering each one. The query is answered with the background a
    /// client reported; until one is known the query is recorded and
    /// answered later by `setBackground`. Removing the query keeps it
    /// from also reaching an attached client's real terminal, which
    /// would answer it a second time.
    pub fn filterColorQueries(
        self: *Window,
        input: []const u8,
        writer: *std.Io.Writer,
    ) std.Io.Writer.Error!void {
        const result = try self.color_filter.feed(input, writer);
        for (0..result.background_queries) |_| self.answerBackgroundQuery();
    }

    fn answerBackgroundQuery(self: *Window) void {
        const bg = self.term_bg orelse {
            self.bg_query_pending = true;
            return;
        };
        self.writeBackgroundReply(bg);
    }

    /// Record the real terminal's background color and answer any query
    /// that arrived before it was known.
    pub fn setBackground(self: *Window, bg: protocol.RgbPayload) void {
        self.term_bg = bg;
        if (self.bg_query_pending) {
            self.bg_query_pending = false;
            self.writeBackgroundReply(bg);
        }
    }

    fn writeBackgroundReply(self: *Window, bg: protocol.RgbPayload) void {
        if (self.pty_fd < 0) return;
        var buf: [40]u8 = undefined;
        const reply = std.fmt.bufPrint(
            &buf,
            "\x1b]11;rgb:{x:0>4}/{x:0>4}/{x:0>4}\x07",
            .{ bg.r, bg.g, bg.b },
        ) catch return;
        _ = self.queueInput(reply) catch |err| {
            log.warn("window: failed writing OSC 11 reply: {}", .{err});
        };
    }

    pub fn resize(self: *Window, rows: u16, cols: u16) !void {
        try self.term.resize(self.alloc, cols, rows);
        if (self.pty_fd >= 0) {
            try ptypkg.Pty.setSize(self.pty_fd, ptypkg.makeWinsize(rows, cols));
        }
    }

    pub fn title(self: *Window) []const u8 {
        if (self.term.getTitle()) |t| {
            if (t.len > 0) return t;
        }
        return self.command_title;
    }

    /// Whether the active screen has any kitty keyboard protocol
    /// flags enabled. While attached, the user's terminal mirrors
    /// this state, so the C-a prefix arrives CSI-u encoded.
    pub fn kittyKeysActive(self: *Window) bool {
        return self.term.screens.active.kitty_keyboard.current().int() != 0;
    }

    /// Whether the application has xterm modifyOtherKeys mode 2 set.
    /// While attached, the user's terminal mirrors this state (the
    /// repaint's keyboard extra replays CSI > 4 ; 2 m), so the C-a
    /// prefix may arrive as CSI 27;5;97~ on xterm-faithful terminals.
    pub fn modifyKeysActive(self: *Window) bool {
        return self.term.flags.modify_other_keys_2;
    }

    /// Whether the application is on the alternate screen. The
    /// passthrough strips screen toggles, so clients cannot tell
    /// from the byte stream.
    pub fn onAltScreen(self: *Window) bool {
        return self.term.screens.active_key == .alternate;
    }

    /// Plain-text dump of the screen, for peek.
    pub fn plainScreen(self: *Window, alloc: std.mem.Allocator) ![]const u8 {
        return self.term.plainString(alloc);
    }

    /// Plain-text dump including the full scrollback history.
    pub fn plainScrollback(self: *Window, alloc: std.mem.Allocator) ![]const u8 {
        return self.term.screens.active.dumpStringAlloc(alloc, .{ .screen = .{} });
    }

    /// VT bytes that reproduce this window's visible screen on a
    /// freshly sanitized terminal: contents, styles, cursor, and modes.
    pub fn repaint(self: *Window, alloc: std.mem.Allocator) ![]u8 {
        var raw: std.Io.Writer.Allocating = .init(alloc);
        defer raw.deinit();

        var formatter: vt.formatter.TerminalFormatter = .init(&self.term, .{ .emit = .vt });
        // Repaint the visible screen only. Every canvas drops
        // scrolled-off rows (attached clients render in the user
        // terminal's alternate screen and ui views keep no
        // scrollback), and the formatter always trims trailing blank
        // rows from its dump. Including history scrolls the canvas,
        // so whenever the screen ends in blank rows the content lands
        // shifted up by the trimmed count and the cursor restore below
        // points at the wrong row; every relative redraw the
        // application makes after that corrupts the client's view.
        formatter.content = .{ .selection = self.screenSelection() };
        formatter.extra = .{
            // Keep the client's own palette: colors are emitted as
            // palette references, not redefined.
            .palette = false,
            .modes = true,
            .scrolling_region = true,
            .tabstops = true,
            .pwd = false,
            .keyboard = true,
            .screen = .all,
        };
        try raw.writer.print("{f}", .{formatter});

        // The formatter re-emits alternate-screen modes when the window
        // is on the alt screen, but the client canvas always shows the
        // active screen, so screen toggles must never reach it.
        var out: std.Io.Writer.Allocating = .init(alloc);
        defer out.deinit();
        try out.writer.writeAll(sanitize_sequence);
        // The formatter does not emit the title, so without this the
        // client terminal's title would go stale across reattach and
        // window switches.
        try writeTitle(self.title(), &out.writer);
        var filter: altscreen.Filter = .{};
        _ = try filter.feed(raw.writer.buffered(), &out.writer);

        // Tabstop and scrolling-region rehydration is emitted after the
        // screen extras and moves the cursor, so position it last.
        try self.writeCursorPos(&out.writer);

        return alloc.dupe(u8, out.writer.buffered());
    }

    /// VT bytes that reproduce this window's scrollback HISTORY (the rows
    /// above the visible screen) as a styled, scrolling stream. A fresh
    /// ui-view terminal that feeds historyReplay() and then repaint() ends
    /// up holding the same scrollback, so a wheel-up pages real history
    /// instead of an empty buffer. Returns null when there is no history.
    ///
    /// Only ui views request this. A plain `boo attach` is raw passthrough
    /// to the user's real terminal, where replaying history would dump the
    /// whole buffer onto their screen.
    pub fn historyReplay(self: *Window, alloc: std.mem.Allocator) !?[]u8 {
        const pages = &self.term.screens.active.pages;
        const br = pages.getBottomRight(.history) orelse return null; // no history
        const tl = pages.getTopLeft(.history);
        const sel = vt.Selection.init(tl, br, false);

        var out: std.Io.Writer.Allocating = .init(alloc);
        defer out.deinit();

        // Content only (per-cell SGR is part of content emission); no
        // cursor, modes, or other terminal state — the repaint that
        // follows re-establishes all of that.
        var formatter: vt.formatter.TerminalFormatter = .init(&self.term, .{ .emit = .vt });
        formatter.content = .{ .selection = sel };
        formatter.extra = .none;
        try out.writer.print("{f}", .{formatter});

        // The history selection reproduces as a stream that fills the
        // canvas's visible screen with its last rows; the repaint that
        // follows opens with ED (erase display), which would drop those
        // still-visible rows. Reset SGR, then scroll a full screen so
        // every history row lands in scrollback before the erase. The
        // blank rows this leaves are in the visible area, so ED discards
        // them rather than committing them to scrollback.
        try out.writer.writeAll("\x1b[0m");
        for (0..self.term.rows) |_| try out.writer.writeAll("\r\n");

        const bytes = try alloc.dupe(u8, out.writer.buffered());
        return bytes;
    }

    /// Selection spanning the visible screen of the active terminal
    /// screen, so a repaint excludes scrollback history. Null (the
    /// formatter's dump-everything default) only if the pins cannot
    /// resolve, which a sized terminal never produces.
    fn screenSelection(self: *Window) ?vt.Selection {
        const pages = &self.term.screens.active.pages;
        const tl = pages.pin(.{ .active = .{ .x = 0, .y = 0 } }) orelse return null;
        const br = pages.pin(.{ .active = .{
            .x = self.term.cols - 1,
            .y = self.term.rows - 1,
        } }) orelse return null;
        return vt.Selection.init(tl, br, false);
    }

    fn writeCursorPos(self: *Window, writer: *std.Io.Writer) !void {
        const cursor = &self.term.screens.active.cursor;
        var row: usize = cursor.y;
        var col: usize = cursor.x;
        // CUP is relative to the scrolling region in origin mode.
        if (self.term.modes.get(.origin)) {
            row -|= self.term.scrolling_region.top;
            col -|= self.term.scrolling_region.left;
        }
        try writer.print("\x1b[{d};{d}H", .{ row + 1, col + 1 });
    }
};

/// OSC 2: set the client terminal's window title. Control bytes are
/// dropped so the title text cannot terminate or corrupt the sequence.
fn writeTitle(title: []const u8, writer: *std.Io.Writer) !void {
    try writer.writeAll("\x1b]2;");
    for (title) |byte| {
        if (byte < 0x20 or byte == 0x7f) continue;
        try writer.writeByte(byte);
    }
    try writer.writeByte(0x07);
}

/// Resets every piece of terminal state a window's repaint or
/// passthrough may have changed, without touching the screen choice or
/// the saved cursor. DECSTR is deliberately avoided: it clears the
/// cursor position that `1049h` saved, which the client needs intact
/// for the final `1049l` restore on detach.
pub const reset_state_sequence =
    "\x0f\x1b(B" ++ // locking shift and G0 charset to ASCII
    "\x1b[0m" ++ // SGR reset
    "\x1b[0 q" ++ // default cursor style
    "\x1b[?1l\x1b[?5l\x1b[?6l\x1b[?7h" ++ // cursor keys, reverse video, origin, autowrap
    "\x1b[4l" ++ // insert mode off
    "\x1b[r\x1b[?69l" ++ // scrolling margins reset
    "\x1b[?25h" ++ // cursor visible
    "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l" ++ // mouse off
    "\x1b[?2004l" ++ // bracketed paste off
    "\x1b[?1004l" ++ // focus reporting off
    "\x1b[>4;0m" ++ // modifyOtherKeys off
    "\x1b[=0;1u"; // kitty keyboard flags cleared

/// Repaint preamble: reset state, then clear the client canvas. The
/// canvas is the client terminal's own alternate screen, so no screen
/// toggles belong here.
pub const sanitize_sequence = reset_state_sequence ++ "\x1b[H\x1b[2J";

test "window state machine without a child" {
    // Exercise the terminal+stream wiring directly (no PTY): construct
    // the pieces the same way Window.create does.
    const alloc = std.testing.allocator;

    var term = try vt.Terminal.init(alloc, .{ .cols = 20, .rows = 5 });
    defer term.deinit(alloc);
    var stream = term.vtStream();
    defer stream.deinit();

    stream.nextSlice("hello \x1b[1;31mred\x1b[0m\r\nline2");

    const plain = try term.plainString(alloc);
    defer alloc.free(plain);
    try std.testing.expect(std.mem.indexOf(u8, plain, "hello red") != null);
    try std.testing.expect(std.mem.indexOf(u8, plain, "line2") != null);

    // Styled repaint contains the bold+red SGR introducer and content.
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var formatter: vt.formatter.TerminalFormatter = .init(&term, .{ .emit = .vt });
    formatter.extra = .{
        .palette = false,
        .modes = true,
        .scrolling_region = true,
        .tabstops = false,
        .pwd = false,
        .keyboard = true,
        .screen = .all,
    };
    try out.writer.print("{f}", .{formatter});
    const repainted = out.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, repainted, "red") != null);
    try std.testing.expect(std.mem.indexOf(u8, repainted, "\x1b[") != null);
}

test "repaint reproduces the screen once output has scrolled" {
    // The shape every frame-based TUI leaves behind (Claude Code's
    // idle prompt is the motivating case): output has scrolled into
    // history, the application then redraws a short frame at the top
    // and erases the rest, leaving trailing blank rows below the
    // cursor. The repaint must land every row and the cursor exactly
    // where the emulator has them, or every subsequent relative
    // redraw by the application corrupts the client's view.
    const alloc = std.testing.allocator;

    var win: Window = .{
        .alloc = alloc,
        .pty_fd = -1,
        .child_pid = -1,
        .command_title = "test",
        .last_output_ms = 0,
        .term = try vt.Terminal.init(alloc, .{
            .cols = 20,
            .rows = 5,
            .max_scrollback = 512 * 1024,
        }),
        .stream = undefined,
    };
    defer win.term.deinit(alloc);
    var stream = win.term.vtStream();
    defer stream.deinit();

    // Eight lines scroll three into history, then a two-row frame
    // is drawn and everything below it erased: the screen is
    // L4, "boo>", and three blank rows, cursor after the "boo>".
    stream.nextSlice("L1\r\nL2\r\nL3\r\nL4\r\nL5\r\nL6\r\nL7\r\nL8");
    stream.nextSlice("\x1b[2;1Hboo>\x1b[0J");

    const bytes = try win.repaint(alloc);
    defer alloc.free(bytes);

    // Replay on a fresh terminal of the same size, standing in for
    // an attached client's alternate-screen canvas or a ui view.
    var canvas = try vt.Terminal.init(alloc, .{ .cols = 20, .rows = 5 });
    defer canvas.deinit(alloc);
    var canvas_stream = canvas.vtStream();
    defer canvas_stream.deinit();
    canvas_stream.nextSlice(bytes);

    const want = try win.term.plainString(alloc);
    defer alloc.free(want);
    const got = try canvas.plainString(alloc);
    defer alloc.free(got);
    try std.testing.expectEqualStrings(want, got);

    const want_cursor = win.term.screens.active.cursor;
    const got_cursor = canvas.screens.active.cursor;
    try std.testing.expectEqual(want_cursor.y, got_cursor.y);
    try std.testing.expectEqual(want_cursor.x, got_cursor.x);
}

test "historyReplay reconstructs scrollback for a ui view canvas" {
    // A switched-to ui view starts with an empty terminal; feeding
    // historyReplay() then repaint() must leave it holding the same
    // scrollback the daemon window has, so a wheel-up pages real history.
    const alloc = std.testing.allocator;

    var win: Window = .{
        .alloc = alloc,
        .pty_fd = -1,
        .child_pid = -1,
        .command_title = "test",
        .last_output_ms = 0,
        .term = try vt.Terminal.init(alloc, .{
            .cols = 20,
            .rows = 5,
            .max_scrollback = 512 * 1024,
        }),
        .stream = undefined,
    };
    defer win.term.deinit(alloc);
    var stream = win.term.vtStream();
    defer stream.deinit();

    // Ten lines on a five-row screen: five scroll into history, five
    // stay visible. The first row carries color, to prove styling
    // survives the round trip.
    stream.nextSlice("\x1b[31mL1\x1b[0m\r\nL2\r\nL3\r\nL4\r\nL5\r\nL6\r\nL7\r\nL8\r\nL9\r\nL10");

    const history = (try win.historyReplay(alloc)) orelse return error.TestUnexpectedResult;
    defer alloc.free(history);
    // The colored history row keeps its SGR.
    try std.testing.expect(std.mem.indexOf(u8, history, "\x1b[") != null);

    const repaint = try win.repaint(alloc);
    defer alloc.free(repaint);

    // A fresh canvas, standing in for a ui view's terminal.
    var canvas = try vt.Terminal.init(alloc, .{ .cols = 20, .rows = 5, .max_scrollback = 512 * 1024 });
    defer canvas.deinit(alloc);
    var canvas_stream = canvas.vtStream();
    defer canvas_stream.deinit();
    canvas_stream.nextSlice(history);
    canvas_stream.nextSlice(repaint);

    // Full dump (history + visible) matches: the canvas holds the same
    // scrollback as the window, with no blank gap.
    const want_full = try win.term.screens.active.dumpStringAlloc(alloc, .{ .screen = .{} });
    defer alloc.free(want_full);
    const got_full = try canvas.screens.active.dumpStringAlloc(alloc, .{ .screen = .{} });
    defer alloc.free(got_full);
    try std.testing.expectEqualStrings(want_full, got_full);

    // The viewport still sits at the live bottom.
    const want_screen = try win.term.plainString(alloc);
    defer alloc.free(want_screen);
    const got_screen = try canvas.plainString(alloc);
    defer alloc.free(got_screen);
    try std.testing.expectEqualStrings(want_screen, got_screen);
}

test "historyReplay returns null without scrollback" {
    const alloc = std.testing.allocator;
    var win: Window = .{
        .alloc = alloc,
        .pty_fd = -1,
        .child_pid = -1,
        .command_title = "test",
        .last_output_ms = 0,
        .term = try vt.Terminal.init(alloc, .{ .cols = 20, .rows = 5, .max_scrollback = 512 * 1024 }),
        .stream = undefined,
    };
    defer win.term.deinit(alloc);
    var stream = win.term.vtStream();
    defer stream.deinit();
    // Two lines, nothing scrolled off: no history.
    stream.nextSlice("hello\r\nworld");
    try std.testing.expect((try win.historyReplay(alloc)) == null);
}

test "title set via OSC is tracked and emitted sanitized" {
    const alloc = std.testing.allocator;

    var term = try vt.Terminal.init(alloc, .{ .cols = 20, .rows = 5 });
    defer term.deinit(alloc);
    var stream = term.vtStream();
    defer stream.deinit();

    stream.nextSlice("\x1b]2;my title\x07");
    try std.testing.expectEqualStrings("my title", term.getTitle().?);

    var buf: [64]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    try writeTitle(term.getTitle().?, &writer);
    try std.testing.expectEqualStrings("\x1b]2;my title\x07", writer.buffered());

    // Control bytes in a title cannot break out of the sequence.
    writer = std.Io.Writer.fixed(&buf);
    try writeTitle("a\x1b\x07b\x7f!", &writer);
    try std.testing.expectEqualStrings("\x1b]2;ab!\x07", writer.buffered());
}

/// Build a childless window whose PTY master is the write end of a pipe,
/// so a test can read back whatever the window writes to the child.
fn testWindowWithPipe(alloc: std.mem.Allocator, read_fd: *posix.fd_t) !Window {
    const fds = try posix.pipe();
    read_fd.* = fds[0];
    return .{
        .alloc = alloc,
        .pty_fd = fds[1],
        .child_pid = -1,
        .command_title = "test",
        .last_output_ms = 0,
        .term = try vt.Terminal.init(alloc, .{ .cols = 20, .rows = 5 }),
        .stream = undefined,
    };
}

test "OSC 11 background query is answered from the reported background" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try testWindowWithPipe(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);

    // A query before any background is known is deferred, not dropped.
    var sink: [16]u8 = undefined;
    var w = std.Io.Writer.fixed(&sink);
    try win.filterColorQueries("\x1b]11;?\x07", &w);
    try std.testing.expectEqualStrings("", w.buffered()); // query stripped
    try std.testing.expect(win.bg_query_pending);

    // Learning the background answers the pending query.
    win.setBackground(.{ .r = 0xffff, .g = 0xffff, .b = 0xffff });
    try std.testing.expect(!win.bg_query_pending);
    var buf: [64]u8 = undefined;
    const n = try posix.read(read_fd, &buf);
    try std.testing.expectEqualStrings("\x1b]11;rgb:ffff/ffff/ffff\x07", buf[0..n]);

    // A later query is answered immediately, now that the color is known.
    w = std.Io.Writer.fixed(&sink);
    try win.filterColorQueries("\x1b]11;?\x07", &w);
    const n2 = try posix.read(read_fd, &buf);
    try std.testing.expectEqualStrings("\x1b]11;rgb:ffff/ffff/ffff\x07", buf[0..n2]);
}

test "color-scheme DSR answered from background luminance" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try testWindowWithPipe(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);

    // Wire the real handler so CSI ? 996 n routes through effectColorScheme.
    var handler: Window.Stream.Handler = .init(&win.term);
    handler.effects = .{
        .write_pty = Window.effectWritePty,
        .bell = null,
        .color_scheme = Window.effectColorScheme,
        .device_attributes = null,
        .enquiry = null,
        .size = null,
        .title_changed = null,
        .pwd_changed = null,
        .xtversion = null,
    };
    win.stream = .initAlloc(alloc, handler);
    defer win.stream.deinit();

    // A light background reports color scheme 2 (light).
    win.setBackground(.{ .r = 0xffff, .g = 0xffff, .b = 0xffff });
    win.feed("\x1b[?996n");
    var buf: [32]u8 = undefined;
    const n = try posix.read(read_fd, &buf);
    try std.testing.expectEqualStrings("\x1b[?997;2n", buf[0..n]);

    // A dark background reports color scheme 1 (dark).
    win.setBackground(.{ .r = 0x1e1e, .g = 0x1e1e, .b = 0x2222 });
    win.feed("\x1b[?996n");
    const n2 = try posix.read(read_fd, &buf);
    try std.testing.expectEqualStrings("\x1b[?997;1n", buf[0..n2]);
}

fn nonblockingPipeWindow(alloc: std.mem.Allocator, read_fd: *posix.fd_t) !Window {
    const fds = try posix.pipe2(.{ .NONBLOCK = true });
    read_fd.* = fds[0];
    return .{
        .alloc = alloc,
        .pty_fd = fds[1],
        .child_pid = -1,
        .command_title = "test",
        .last_output_ms = 0,
        .term = try vt.Terminal.init(alloc, .{ .cols = 20, .rows = 5 }),
        .stream = undefined,
    };
}

test "input to a child that reads nothing is queued, never blocks, and flushes in order" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try nonblockingPipeWindow(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);
    defer win.pending_in.deinit(alloc);

    // Far more than a pipe holds (64 KiB): a blocking write would hang here.
    var chunk: [1024]u8 = undefined;
    for (&chunk, 0..) |*b, i| b.* = 'a' + @as(u8, @intCast(i % 16));
    for (0..300) |_| _ = try win.queueInput(&chunk);
    try std.testing.expect(win.hasPendingInput());

    // Drain what the child "reads" and flush the rest, repeatedly.
    var total: usize = 0;
    var buf: [4096]u8 = undefined;
    var guard: usize = 0;
    while (total < 300 * 1024 and guard < 100_000) : (guard += 1) {
        win.flushInput();
        const n = posix.read(read_fd, &buf) catch |err| switch (err) {
            error.WouldBlock => continue,
            else => return err,
        };
        for (buf[0..n], 0..) |b, i| {
            try std.testing.expectEqual('a' + @as(u8, @intCast((total + i) % 16)), b);
        }
        total += n;
    }
    try std.testing.expectEqual(@as(usize, 300 * 1024), total);
    try std.testing.expect(!win.hasPendingInput());
}

test "a burst of wheel events is reduced to a net scroll, typed bytes are all kept" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try nonblockingPipeWindow(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);
    defer win.pending_in.deinit(alloc);

    // Fill the pipe so everything after queues.
    var fill: [4096]u8 = undefined;
    @memset(&fill, 'x');
    for (0..32) |_| _ = try win.queueInput(&fill);
    const base = win.pending_in.items.len - win.pending_head;
    try std.testing.expect(base > 0);

    _ = try win.queueInput("typed-1");
    for (0..500) |_| _ = try win.queueInput("\x1b[<64;10;20M");
    _ = try win.queueInput("typed-2");
    for (0..500) |_| _ = try win.queueInput("\x1b[<65;10;20M");

    const queued = win.pending_in.items[win.pending_head..];
    var wheels: usize = 0;
    var i: usize = 0;
    while (i < queued.len) {
        if (Window.wheelLen(queued[i..])) |l| {
            wheels += 1;
            i += l;
        } else i += 1;
    }
    // 500 up and 500 down cancel: the burst trims to nothing, not a
    // reversed scroll.
    try std.testing.expectEqual(@as(usize, 0), wheels);
    try std.testing.expect(std.mem.indexOf(u8, queued, "typed-1") != null);
    try std.testing.expect(std.mem.indexOf(u8, queued, "typed-2") != null);
    try std.testing.expect(std.mem.endsWith(u8, queued, "typed-2"));
}

test "a net scroll survives wheel trimming in its own direction, capped" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try nonblockingPipeWindow(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);
    defer win.pending_in.deinit(alloc);
    var fill: [4096]u8 = undefined;
    @memset(&fill, 'x');
    for (0..32) |_| _ = try win.queueInput(&fill);
    for (0..400) |_| _ = try win.queueInput("\x1b[<64;10;20M");
    for (0..100) |_| _ = try win.queueInput("\x1b[<65;10;20M");
    const queued = win.pending_in.items[win.pending_head..];
    // Net 300 up (400 - 100), no down left.
    try std.testing.expectEqual(@as(usize, 300), std.mem.count(u8, queued, "\x1b[<64;10;20M"));
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, queued, "\x1b[<65;10;20M"));
}

test "after a refusal every chunk is refused until the queue drains to half, so the stream has no holes" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try nonblockingPipeWindow(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);
    defer win.pending_in.deinit(alloc);

    var chunk: [4000]u8 = undefined; // does not divide the cap: room is left
    @memset(&chunk, 'k');
    var refused: usize = 0;
    var n: usize = 0;
    while (refused == 0) : (n += 1) {
        refused = try win.queueInput(&chunk);
        if (n > 1024) return error.NeverReachedCap;
    }
    // Room for a small chunk remains (the queue stops short of the cap),
    // yet it is refused: letting it in would leave a hole before it.
    const unsent = win.pending_in.items.len - win.pending_head;
    try std.testing.expect(Window.max_pending_input - unsent >= 1);
    try std.testing.expectEqual(@as(usize, 1), try win.queueInput("z"));
    try std.testing.expectEqual(unsent, win.pending_in.items.len - win.pending_head);
    // Drained above half: still refusing.
    win.pending_head += unsent - Window.refuse_resume_at - 1;
    try std.testing.expectEqual(@as(usize, 1), try win.queueInput("z"));
    // Drained to half: accepted again, and nothing is lost after it.
    win.pending_head += 1;
    try std.testing.expectEqual(@as(usize, 0), try win.queueInput("z"));
    try std.testing.expectEqual(@as(u8, 'z'), win.pending_in.items[win.pending_in.items.len - 1]);
}

test "at the cap wheel reports go first, then the newest typed bytes are refused and counted" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try nonblockingPipeWindow(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);
    defer win.pending_in.deinit(alloc);

    // Jam the pipe, then fill the queue to the brim with typed bytes.
    var chunk: [4096]u8 = undefined;
    @memset(&chunk, 'k');
    var refused: usize = 0;
    var queued_total: usize = 0;
    while (refused == 0) {
        refused = try win.queueInput(&chunk);
        queued_total += chunk.len - refused;
        if (queued_total > 4 * Window.max_pending_input) return error.NeverReachedCap;
    }
    try std.testing.expectEqual(chunk.len, refused);
    // A chunk that does not fit is refused whole: the queue stops short of
    // the cap by less than one chunk, never more than the cap.
    const unsent = win.pending_in.items.len - win.pending_head;
    try std.testing.expect(unsent <= Window.max_pending_input);
    try std.testing.expect(Window.max_pending_input - unsent < chunk.len);
    // Whatever still fits is taken, and what does not is refused, visibly (counted).
    const room = Window.max_pending_input - unsent;
    var one_more: [4096]u8 = undefined;
    @memset(&one_more, 'z');
    try std.testing.expectEqual(@as(usize, 0), try win.queueInput(one_more[0..room]));
    try std.testing.expectEqual(@as(usize, 1), try win.queueInput("z"));
    try std.testing.expectError(error.InputQueueFull, win.writeInput("z"));
    // The queue keeps its own bytes: nothing already accepted was lost.
    try std.testing.expectEqual(room, std.mem.count(u8, win.pending_in.items[win.pending_head..], "z"));
}

test "at the cap a chunk that does not fit is refused whole, never cut inside an escape sequence" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try nonblockingPipeWindow(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);
    defer win.pending_in.deinit(alloc);
    var fill: [4096]u8 = undefined;
    @memset(&fill, 'x');
    for (0..32) |_| _ = try win.queueInput(&fill); // jam the pipe
    win.pending_in.clearRetainingCapacity();
    win.pending_head = 0;
    // Three bytes of room: less than a key report (ESC [ 1 ; 5 A, ctrl-up).
    try win.pending_in.appendNTimes(alloc, 'a', Window.max_pending_input - 3);

    const key = "\x1b[1;5A";
    try std.testing.expectEqual(key.len, try win.queueInput(key));
    try std.testing.expectEqual(Window.max_pending_input - 3, win.pending_in.items.len - win.pending_head);
    try std.testing.expect(std.mem.indexOfScalar(u8, win.pending_in.items, 0x1b) == null);

    // A chunk with typed bytes ahead of the report is refused whole too.
    try std.testing.expectEqual("ab\x1b[1;5A".len, try win.queueInput("ab\x1b[1;5A"));
    try std.testing.expectEqual(Window.max_pending_input - 3, win.pending_in.items.len - win.pending_head);

    // A chunk that would fit is refused too while the queue is full: the
    // refusal latches (see `refusing`), so no hole opens in the stream.
    try std.testing.expectEqual(@as(usize, 3), try win.queueInput("abc"));
    try std.testing.expectEqual(Window.max_pending_input - 3, win.pending_in.items.len - win.pending_head);
}

test "at the cap queued wheel reports are dropped to make room for typed bytes" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try nonblockingPipeWindow(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);
    defer win.pending_in.deinit(alloc);
    var fill: [4096]u8 = undefined;
    @memset(&fill, 'x');
    for (0..32) |_| _ = try win.queueInput(&fill); // jam the pipe
    // Leave wheel reports that do not cancel (alternating pairs would).
    win.pending_in.clearRetainingCapacity();
    win.pending_head = 0;
    try win.pending_in.appendNTimes(alloc, 'a', Window.max_pending_input - 13 * 4);
    for (0..4) |_| try win.pending_in.appendSlice(alloc, "\x1b[<64;10;20M\x1b");
    win.maybe_wheel = true;
    try std.testing.expectEqual(@as(usize, 0), try win.queueInput("typed!"));
    try std.testing.expect(std.mem.endsWith(u8, win.pending_in.items, "typed!"));
}

test "a child that reads slowly never lets the queue buffer grow without bound" {
    const alloc = std.testing.allocator;
    var read_fd: posix.fd_t = undefined;
    var win = try nonblockingPipeWindow(alloc, &read_fd);
    defer posix.close(read_fd);
    defer posix.close(win.pty_fd);
    defer win.term.deinit(alloc);
    defer win.pending_in.deinit(alloc);
    var big: [4096]u8 = undefined;
    @memset(&big, 'a');
    // 900 KiB unsent, then rounds of: the child reads 4 KiB, flush, 4 KiB typed.
    for (0..32 + 225) |_| _ = try win.queueInput(&big);
    var rbuf: [4096]u8 = undefined;
    for (0..2000) |_| {
        _ = posix.read(read_fd, &rbuf) catch {};
        win.flushInput();
        _ = try win.queueInput(&big);
    }
    try std.testing.expect(win.pending_in.capacity < 4 * Window.max_pending_input);
}

test "wheelLen recognises SGR wheel reports and nothing else" {
    try std.testing.expectEqual(@as(?usize, 12), Window.wheelLen("\x1b[<64;10;20Mrest"));
    try std.testing.expectEqual(@as(?usize, 11), Window.wheelLen("\x1b[<65;1;20M"));
    // Ctrl+wheel (64 + 16), still a wheel.
    try std.testing.expect(Window.wheelLen("\x1b[<80;10;20M") != null);
    // A click, a motion, a release, an arrow key and plain text are not.
    try std.testing.expect(Window.wheelLen("\x1b[<0;10;20M") == null);
    try std.testing.expect(Window.wheelLen("\x1b[<35;10;20M") == null);
    try std.testing.expect(Window.wheelLen("\x1b[<64;10;20m") == null);
    try std.testing.expect(Window.wheelLen("\x1b[A") == null);
    try std.testing.expect(Window.wheelLen("hello world!") == null);
}
