//! Session naming and socket directory resolution.

const std = @import("std");

pub const max_name_len = 64;

pub const NameError = error{InvalidSessionName};

/// Session names become file names, so restrict them to a safe set.
pub fn validateName(name: []const u8) NameError!void {
    if (name.len == 0 or name.len > max_name_len) return error.InvalidSessionName;
    for (name) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '.', '_', '-' => {},
        else => return error.InvalidSessionName,
    };
    // Avoid names that look like path traversal or hidden files.
    if (name[0] == '.' or name[0] == '-') return error.InvalidSessionName;
}

/// Resolve the runtime directory that holds session sockets:
/// $BOO_DIR, else $XDG_RUNTIME_DIR/boo, else /tmp/boo-<uid>.
/// The directory is created with mode 0700.
pub fn socketDir(alloc: std.mem.Allocator) ![]u8 {
    return socketDirFrom(
        alloc,
        std.posix.getenv("BOO_DIR"),
        std.posix.getenv("XDG_RUNTIME_DIR"),
    );
}

/// The XDG runtime directory is created by the login session, never by
/// applications. When $XDG_RUNTIME_DIR names a directory that does not
/// exist (common on macOS, where dotfiles shared with Linux export a
/// /run/user/<uid> path), creating it would mean writing to system
/// directories: mkdir /run on the sealed macOS system volume fails with
/// error.ReadOnlyFileSystem. Honor the variable only when the directory
/// exists and the boo subdirectory is creatable inside it; otherwise
/// fall back to /tmp/boo-<uid>. $BOO_DIR is an explicit override, so
/// errors there stay fatal rather than being silently redirected.
fn socketDirFrom(
    alloc: std.mem.Allocator,
    boo_dir: ?[]const u8,
    runtime_dir: ?[]const u8,
) ![]u8 {
    if (boo_dir) |d| {
        if (d.len > 0) {
            const dir = try alloc.dupe(u8, d);
            errdefer alloc.free(dir);
            try ensureDir(dir);
            return dir;
        }
    }
    if (runtime_dir) |d| usable: {
        if (d.len == 0) break :usable;
        var parent = std.fs.cwd().openDir(d, .{}) catch break :usable;
        parent.close();
        const dir = try std.fs.path.join(alloc, &.{ d, "boo" });
        ensureDir(dir) catch {
            alloc.free(dir);
            break :usable;
        };
        return dir;
    }
    const dir = try std.fmt.allocPrint(alloc, "/tmp/boo-{d}", .{std.c.getuid()});
    errdefer alloc.free(dir);
    try ensureDir(dir);
    return dir;
}

fn ensureDir(dir: []const u8) !void {
    std.fs.cwd().makePath(dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };
    // Best effort: sockets must not be reachable by other users.
    std.posix.fchmodat(std.posix.AT.FDCWD, dir, 0o700, 0) catch {};
}

pub fn socketPath(alloc: std.mem.Allocator, dir: []const u8, name: []const u8) ![]u8 {
    const file = try std.fmt.allocPrint(alloc, "{s}.sock", .{name});
    defer alloc.free(file);
    return std.fs.path.join(alloc, &.{ dir, file });
}

/// Map an arbitrary string onto the session-name character set: bytes
/// outside the allowed set become '-' and overlong input is truncated.
/// Returns null when the result still fails validation, e.g. empty input
/// or a leading '.' or '-'.
fn sanitizeName(buf: []u8, base: []const u8) ?[]const u8 {
    const len = @min(base.len, @min(buf.len, max_name_len));
    if (len == 0) return null;
    for (base[0..len], buf[0..len]) |c, *out| {
        out.* = switch (c) {
            'a'...'z', 'A'...'Z', '0'...'9', '.', '_', '-' => c,
            else => '-',
        };
    }
    const name = buf[0..len];
    validateName(name) catch return null;
    return name;
}

/// Default session name for sessions created without a name: the basename
/// of the current directory when it is usable and no session socket with
/// that name exists in dir, otherwise the creating process id (like GNU
/// screen's pid prefix).
pub fn defaultName(buf: []u8, dir: []const u8) []const u8 {
    cwd: {
        var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
        const cwd = std.posix.getcwd(&cwd_buf) catch break :cwd;
        const name = sanitizeName(buf, std.fs.path.basename(cwd)) orelse break :cwd;
        var sock_buf: [std.fs.max_path_bytes]u8 = undefined;
        const sock = std.fmt.bufPrint(
            &sock_buf,
            "{s}/{s}.sock",
            .{ dir, name },
        ) catch break :cwd;
        // An existing socket means the name is taken; fall back to the pid.
        std.fs.cwd().access(sock, .{}) catch return name;
        break :cwd;
    }
    return std.fmt.bufPrint(buf, "{d}", .{std.c.getpid()}) catch unreachable;
}

/// Iterate sessions in dir: every "*.sock" file. Returns names without
/// the extension; caller frees each name and the list.
pub fn listSessions(alloc: std.mem.Allocator, dir_path: []const u8) ![][]u8 {
    var names: std.ArrayList([]u8) = .empty;
    errdefer {
        for (names.items) |n| alloc.free(n);
        names.deinit(alloc);
    }

    var dir = std.fs.cwd().openDir(dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return names.toOwnedSlice(alloc),
        else => return err,
    };
    defer dir.close();

    var it = dir.iterate();
    while (try it.next()) |entry| {
        if (!std.mem.endsWith(u8, entry.name, ".sock")) continue;
        const name = entry.name[0 .. entry.name.len - ".sock".len];
        validateName(name) catch continue;
        try names.append(alloc, try alloc.dupe(u8, name));
    }

    return names.toOwnedSlice(alloc);
}

/// The lock file of a session socket: `<name>.sock` -> `<name>.lock`. The
/// daemon holds an exclusive flock on it for its whole life, so the lock
/// says "a daemon is alive" even when its socket refuses connections
/// (a full backlog) or is gone. The kernel drops the lock when the
/// daemon dies, however it dies. A lock file is never unlinked (a daemon
/// that dies leaves its 0-byte `<name>.lock` behind and the next daemon of
/// that name reuses it), so one remains for every session name ever used;
/// they are harmless, and `ls` lists only `.sock` files.
pub fn lockPath(buf: []u8, sock: []const u8) ?[]const u8 {
    const stem = if (std.mem.endsWith(u8, sock, ".sock")) sock[0 .. sock.len - 5] else sock;
    return std.fmt.bufPrint(buf, "{s}.lock", .{stem}) catch null;
}

/// Create the lock file for `sock` and take the lock. The returned fd
/// stays open (close-on-exec) for the daemon's life. Error.WouldBlock
/// means another daemon holds the name. A probe (`ownerAlive`) holds the
/// lock for an instant, so a few tries ride over it.
pub fn acquireLock(sock: []const u8) !std.posix.fd_t {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = lockPath(&buf, sock) orelse return error.NameTooLong;
    const fd = try std.posix.open(path, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true }, 0o600);
    errdefer std.posix.close(fd);
    var tries: usize = 0;
    while (true) : (tries += 1) {
        std.posix.flock(fd, std.posix.LOCK.EX | std.posix.LOCK.NB) catch |err| {
            if (err == error.WouldBlock and tries < 5) {
                std.Thread.sleep(10 * std.time.ns_per_ms);
                continue;
            }
            return err;
        };
        return fd;
    }
}

/// Whether a daemon holds the lock of `sock`. False when there is no
/// lock file (a daemon older than the lock, or none) or nobody holds it.
pub fn ownerAlive(sock: []const u8) bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = lockPath(&buf, sock) orelse return false;
    const fd = std.posix.open(path, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0) catch return false;
    defer std.posix.close(fd);
    std.posix.flock(fd, std.posix.LOCK.EX | std.posix.LOCK.NB) catch |err| return err == error.WouldBlock;
    return false;
}

/// Remove a socket file that answers nothing, unless a daemon still owns
/// it: a daemon that is only busy (a full listen backlog refuses
/// connections too) must keep its socket. True when the file was removed.
/// Lock files are never unlinked: a daemon may hold one, and deleting
/// and recreating it would let two daemons hold "the" lock.
pub fn removeIfStale(sock: []const u8) bool {
    if (ownerAlive(sock)) return false;
    std.fs.cwd().deleteFile(sock) catch {};
    return true;
}

/// Move the lock file with a renamed socket (the held flock follows the
/// inode). False when it could not be moved.
pub fn renameLock(old_sock: []const u8, new_sock: []const u8) bool {
    var a: [std.fs.max_path_bytes]u8 = undefined;
    var b: [std.fs.max_path_bytes]u8 = undefined;
    const from = lockPath(&a, old_sock) orelse return false;
    const to = lockPath(&b, new_sock) orelse return false;
    std.fs.cwd().rename(from, to) catch |e| return e == error.FileNotFound;
    return true;
}

/// Bind and listen on a Unix socket at `path` (listen backlog 8).
pub fn bindUnix(path: []const u8) !std.posix.fd_t {
    const posix = std.posix;
    const fd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(fd);
    var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = undefined };
    if (path.len >= addr.path.len) return error.NameTooLong;
    @memset(&addr.path, 0);
    @memcpy(addr.path[0..path.len], path);
    try posix.bind(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    try posix.listen(fd, 8);
    return fd;
}

test "validateName" {
    try validateName("work");
    try validateName("a-b_c.d2");
    try std.testing.expectError(error.InvalidSessionName, validateName(""));
    try std.testing.expectError(error.InvalidSessionName, validateName("a/b"));
    try std.testing.expectError(error.InvalidSessionName, validateName(".hidden"));
    try std.testing.expectError(error.InvalidSessionName, validateName("-flag"));
    try std.testing.expectError(error.InvalidSessionName, validateName("a" ** 65));
    try std.testing.expectError(error.InvalidSessionName, validateName("sp ace"));
}

test "sanitizeName" {
    var buf: [max_name_len]u8 = undefined;
    try std.testing.expectEqualStrings("my-proj", sanitizeName(&buf, "my proj").?);
    try std.testing.expectEqualStrings("a.b_c-1", sanitizeName(&buf, "a.b_c-1").?);
    try std.testing.expectEqualStrings("h--llo", sanitizeName(&buf, "héllo").?);
    try std.testing.expect(sanitizeName(&buf, "") == null);
    try std.testing.expect(sanitizeName(&buf, ".hidden") == null);
    try std.testing.expect(sanitizeName(&buf, "-flag") == null);
    try std.testing.expectEqualStrings(
        "x" ** max_name_len,
        sanitizeName(&buf, "x" ** 100).?,
    );
}

test "socketPath" {
    const alloc = std.testing.allocator;
    const p = try socketPath(alloc, "/run/gs", "work");
    defer alloc.free(p);
    try std.testing.expectEqualStrings("/run/gs/work.sock", p);
}

test "socketDirFrom prefers BOO_DIR and creates it" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);

    const want = try std.fs.path.join(alloc, &.{ base, "override", "boo" });
    defer alloc.free(want);

    const dir = try socketDirFrom(alloc, want, null);
    defer alloc.free(dir);
    try std.testing.expectEqualStrings(want, dir);
    var d = try std.fs.cwd().openDir(dir, .{});
    d.close();
}

test "socketDirFrom uses an existing runtime dir" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const runtime = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(runtime);

    const dir = try socketDirFrom(alloc, null, runtime);
    defer alloc.free(dir);

    const want = try std.fs.path.join(alloc, &.{ runtime, "boo" });
    defer alloc.free(want);
    try std.testing.expectEqualStrings(want, dir);
    var d = try std.fs.cwd().openDir(dir, .{});
    d.close();
}

test "socketDirFrom falls back when the runtime dir is unusable" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);

    const fallback = try std.fmt.allocPrint(alloc, "/tmp/boo-{d}", .{std.c.getuid()});
    defer alloc.free(fallback);

    // Missing directory, like /run/user/<uid> on macOS. The fallback
    // must not attempt to create the runtime dir or its parents.
    const missing = try std.fs.path.join(alloc, &.{ base, "run", "user", "501" });
    defer alloc.free(missing);
    {
        const dir = try socketDirFrom(alloc, null, missing);
        defer alloc.free(dir);
        try std.testing.expectEqualStrings(fallback, dir);
        try std.testing.expectError(
            error.FileNotFound,
            std.fs.cwd().access(missing, .{}),
        );
    }

    // A runtime dir that is not a directory at all.
    try tmp.dir.writeFile(.{ .sub_path = "not-a-dir", .data = "" });
    const file_path = try std.fs.path.join(alloc, &.{ base, "not-a-dir" });
    defer alloc.free(file_path);
    {
        const dir = try socketDirFrom(alloc, null, file_path);
        defer alloc.free(dir);
        try std.testing.expectEqualStrings(fallback, dir);
    }
}

test "a session lock reports a live owner and goes stale when the owner's fd closes" {
    const alloc = std.testing.allocator;
    const dir = try std.fmt.allocPrint(alloc, "/tmp/bootest-lock-{x}", .{std.crypto.random.int(u32)});
    defer alloc.free(dir);
    try std.fs.cwd().makePath(dir);
    defer std.fs.cwd().deleteTree(dir) catch {};
    const sock = try std.fmt.allocPrint(alloc, "{s}/s.sock", .{dir});
    defer alloc.free(sock);

    // No lock file at all: not alive (a daemon older than the lock).
    try std.testing.expect(!ownerAlive(sock));

    const fd = try acquireLock(sock);
    try std.testing.expect(ownerAlive(sock));
    // A second daemon cannot take the same name.
    try std.testing.expectError(error.WouldBlock, acquireLock(sock));
    // removeIfStale leaves a live owner's socket file alone.
    try std.fs.cwd().writeFile(.{ .sub_path = sock, .data = "" });
    try std.testing.expect(!removeIfStale(sock));
    try std.fs.cwd().access(sock, .{});

    std.posix.close(fd);
    try std.testing.expect(!ownerAlive(sock));
    try std.testing.expect(removeIfStale(sock));
    try std.testing.expectError(error.FileNotFound, std.fs.cwd().access(sock, .{}));
}
