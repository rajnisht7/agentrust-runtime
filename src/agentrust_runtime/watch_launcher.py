"""The watched agent's launcher: ``python -I <this file> <config> -- <command>``.

Standard library only, and the agent's parent, which the kernel requires of a
process reading another's memory (Yama ``ptrace_scope`` 1). It

1. starts the agent with the watch installed: every call in ``_ARCHES`` of the
   agent, and of every process it starts, pauses for this process (seccomp user
   notification, after ``no_new_privs``, which the kernel requires for it);
2. writes each such call to the events pipe as one JSON line, its target classed
   by where it is (``_Places``), and lets the call go on, but io_uring and a
   second ABI, through which calls would pass unwatched. A change to the run's
   controls (``guard``: the rules, the requester's key, the run's answers) is
   refused at once (EACCES), and so is a connection to the dashboard (``closed``:
   its ports on this machine, and the abstract sockets it hands sign-in codes
   out on, and the folder of its SSH connections to servers). A call that
   breaks one of the run's restrictions
   (``rules``) is held: asked in the run's answers file (``asks``), and let go on
   if a person allows it within ``hold_seconds``, refused otherwise; the other
   calls go on meanwhile;
3. passes stop signals sent from outside on to the agent (one the terminal sent
   already reached it), and never stops for them itself: a process the agent
   started could open no file without it;
4. writes the agent's process id to the status pipe when it starts, and when
   the agent ends, how (its return code, negative for a signal); then answers
   for any process the agent left running until none is left, and exits.

The path or address a call names is read from the paused process's memory, so
another thread of that process can change it in between: an entry is evidence of
what the agent asked for, not a guarantee of what it reached.
"""

from __future__ import annotations

import collections
import contextlib
import ctypes
import fnmatch
import json
import os
import select
import signal
import socket
import struct
import sys
import threading
import time
from typing import Any

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long

_PR_SET_NO_NEW_PRIVS = 38
_SECCOMP_SET_MODE_FILTER, _SECCOMP_FILTER_FLAG_NEW_LISTENER = 1, 1 << 3
_RET_ALLOW, _RET_USER_NOTIF, _RET_ERRNO = 0x7FFF0000, 0x7FC00000, 0x00050000
_ENOSYS = 38
_NOTIF_RECV, _NOTIF_SEND, _NOTIF_ID_VALID = 0xC0502100, 0xC0182101, 0x40082102
_FLAG_CONTINUE = 1
_EACCES = 13
#: Changes a call can make to a path (refused on the run's controls).
_CHANGES = frozenset({"write", "create", "delete", "rename", "mkdir"})
_AT_FDCWD = -100
_AT_EMPTY_PATH = 0x1000
_O_ACCMODE, _O_CREAT, _O_TRUNC, _O_PATH = 0o3, 0o100, 0o1000, 0o10000000
#: si_code of a signal the kernel sent, such as a Ctrl-C at the terminal.
_SI_KERNEL = 0x80
#: Per architecture: its audit number, the seccomp system call, the calls
#: watched, io_uring_setup (refused: its requests would pass unwatched), and
#: the first number of another ABI on the same kernel (x32), refused too.
_ARCHES: dict[str, tuple[int, int, dict[int, str], int, int | None]] = {
    "x86_64": (0xC000003E, 317, {
        2: "open", 85: "creat", 257: "openat", 437: "openat2", 59: "execve", 322: "execveat",
        42: "connect", 44: "sendto", 46: "sendmsg", 307: "sendmmsg",
        87: "unlink", 263: "unlinkat", 84: "rmdir", 82: "rename", 264: "renameat",
        316: "renameat2", 83: "mkdir", 258: "mkdirat"}, 425, 0x40000000),
    "aarch64": (0xC00000B7, 277, {
        56: "openat", 437: "openat2", 221: "execve", 281: "execveat", 203: "connect",
        206: "sendto", 211: "sendmsg", 269: "sendmmsg", 35: "unlinkat", 38: "renameat",
        276: "renameat2", 34: "mkdirat"}, 425, None),
}
#: pidfd_getfd, the same number on every architecture.
_PIDFD_GETFD = 438
#: The most arguments, and bytes of one argument, read of a program run.
_ARGS, _ARG_BYTES = 256, 4096


def machine() -> str | None:
    """This machine's architecture, if the watch knows its system calls."""
    name = os.uname().machine
    return name if name in _ARCHES else None


def _filter(arch: str) -> bytes:
    """The seccomp program: watched calls to the launcher, io_uring and any
    other ABI refused, everything else allowed."""
    audit, _, watched, uring, foreign = _ARCHES[arch]
    ld, jeq, jge, ret = 0x20, 0x15, 0x35, 0x06
    head = [(ld, 0, 0, 4), (jeq, 1, 0, audit), (ret, 0, 0, _RET_ERRNO | _ENOSYS), (ld, 0, 0, 0)]
    if foreign is not None:
        head += [(jge, 0, 1, foreign), (ret, 0, 0, _RET_ERRNO | _ENOSYS)]
    tests = [*watched, uring]
    body = []
    for i, number in enumerate(tests):  # each jump lands on the three returns after the tests
        left = len(tests) - 1 - i
        body.append((jeq, left + (2 if number == uring else 1), 0, number))
    tail = [(ret, 0, 0, _RET_ALLOW), (ret, 0, 0, _RET_USER_NOTIF),
            (ret, 0, 0, _RET_ERRNO | _ENOSYS)]
    return b"".join(struct.pack("HBBI", *op) for op in head + body + tail)


def _install(arch: str) -> int:
    """Install the watch on this process (and every process it starts); returns
    the listener the paused calls are read from."""
    if _libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "no_new_privs")
    program = ctypes.create_string_buffer(_filter(arch))
    fprog = ctypes.create_string_buffer(
        struct.pack("HxxxxxxQ", len(program.raw) // 8, ctypes.addressof(program)))
    listener = _libc.syscall(ctypes.c_long(_ARCHES[arch][1]),
                             ctypes.c_uint(_SECCOMP_SET_MODE_FILTER),
                             ctypes.c_uint(_SECCOMP_FILTER_FLAG_NEW_LISTENER), fprog)
    if listener < 0:
        raise OSError(ctypes.get_errno(), "seccomp")
    return int(listener)


def _memory(pid: int, address: int, size: int) -> bytes:
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
        mem.seek(address)
        return mem.read(size)


def _string(pid: int, address: int, limit: int = 4096) -> str:
    return _memory(pid, address, limit).split(b"\0", 1)[0].decode("utf-8", "surrogateescape")


def _argv(pid: int, address: int) -> list[str]:
    out: list[str] = []
    while address and len(out) < _ARGS:
        pointer = struct.unpack("Q", _memory(pid, address + 8 * len(out), 8))[0]
        if not pointer:
            break
        out.append(_string(pid, pointer, _ARG_BYTES))
    return out


def _resolve(pid: int, dirfd: int, name: str, view: _View | None = None) -> str:
    """The path a call names, as the paused process would reach it (in a view
    of its own, as it names it: links there are not followed from here)."""
    if not name.startswith("/"):
        base = f"/proc/{pid}/cwd" if dirfd == _AT_FDCWD else f"/proc/{pid}/fd/{dirfd}"
        name = os.path.join(os.readlink(base), name)
    for own in ("/proc/self", "/proc/thread-self"):
        if name == own or name.startswith(own + "/"):
            name = f"/proc/{pid}" + name[len(own):]
    if view is not None and view.other:
        return os.path.normpath(name)
    head, tail = os.path.split(name)  # the last part as named: a link there is what is used
    return os.path.join(os.path.realpath(head), tail) if tail else os.path.realpath(name)


class _View:
    """The files as a paused process sees them. A process in a mount namespace
    of its own (a sandbox the agent made, such as bubblewrap) sees them through
    /proc/<pid>/root, and a path there is labelled by where it is on this
    machine (through both mount tables), or ``temp`` when it is in that view
    alone, such as a tmpfs only the sandbox has, and goes with it."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        try:
            self.other = os.stat(f"/proc/{pid}/ns/mnt").st_ino != _OWN_MOUNTS
        except OSError:
            self.other = False
        self.root = f"/proc/{pid}/root" if self.other else ""

    def lexists(self, path: str) -> bool:
        return os.path.lexists(self.root + path)

    def exists(self, path: str) -> bool:
        return os.path.exists(self.root + path)

    def isdir(self, path: str) -> bool:
        return os.path.isdir(self.root + path)

    def place(self, places: _Places, path: str) -> str:
        if not self.other:
            return places.path(path)
        here = _host_path(path, _mounts(f"/proc/{self.pid}/mountinfo"),
                          _mounts("/proc/self/mountinfo"))
        return places.path(here) if here is not None else "temp"


def _unescape(field: str) -> str:
    return field.encode().decode("unicode_escape").encode("latin-1").decode(
        "utf-8", "surrogateescape") if "\\" in field else field


#: One line of a mount table: id, parent id, device, root in that device, mount point.
Mount = tuple[str, str, str, str, str]


def _mounts(table: str) -> list[Mount]:
    out = []
    with contextlib.suppress(OSError), open(table, encoding="utf-8",
                                            errors="surrogateescape") as lines:
        for line in lines:
            fields = line.split()
            if len(fields) >= 5:
                out.append((fields[0], fields[1], fields[2], _unescape(fields[3]),
                            _unescape(fields[4])))
    return out


def _effective(path: str, table: list[Mount]) -> Mount | None:
    """The mount *path* is on, as the kernel walks to it: from the root, into
    the first mount met along the path (one mounted deeper on the same parent
    before it is covered by it), each time the one stacked on top."""
    ids = {m[0] for m in table}

    def top(mount: Mount) -> Mount:
        while True:  # a mount on the same point covers the one below it
            over = [m for m in table if m[1] == mount[0] and m[4] == mount[4]]
            if not over:
                return mount
            mount = over[-1]

    roots = [m for m in table if m[4] == "/" and m[1] not in ids]
    if not roots:
        return None
    current = top(roots[-1])
    while True:
        inner = [(len(m[4]), i, m) for i, m in enumerate(table)
                 if m[1] == current[0] and m[4] != current[4] and _under(path, m[4])]
        if not inner:
            return current
        current = top(min(inner, key=lambda found: (found[0], -found[1]))[2])


def _host_path(path: str, theirs: list[Mount], ours: list[Mount]) -> str | None:
    """Where *path*, in another mount namespace, is in this one; None when it
    is not here at all."""
    mount = _effective(path, theirs)
    if mount is None:
        return None
    _, _, device, root, point = mount
    inside = (root.rstrip("/") + path[len(point.rstrip("/")):]) or "/"
    found = max(((len(m[3]), i, m) for i, m in enumerate(ours)
                 if m[2] == device and _under(inside, m[3])), default=None)
    if found is None:
        return None
    here = found[2]
    rest = inside[len(here[3].rstrip("/")):]
    return (here[4].rstrip("/") + rest) or "/"


#: This process's mount namespace: the machine's file system, as the agent started.
_OWN_MOUNTS = os.stat("/proc/self/ns/mnt").st_ino


def _parent(pid: int) -> int | None:
    with contextlib.suppress(OSError, ValueError):
        with open(f"/proc/{pid}/status", encoding="utf-8") as status:
            for line in status:
                if line.startswith("PPid:"):
                    return int(line.split()[1])
    return None


def _under(path: str, top: str) -> bool:
    return top == "/" or path == top or path.startswith(top + "/")


#: In the home, the browsers' profiles (cookies, saved logins, what pages kept):
#: kept from the agent unless the run's controls allow one; installed as
#: packages, from Flatpak and from Snap.
BROWSERS = (".mozilla", ".librewolf", ".waterfox", ".config/google-chrome",
            ".config/google-chrome-beta", ".config/google-chrome-unstable", ".config/chromium",
            ".config/BraveSoftware", ".config/microsoft-edge", ".config/microsoft-edge-beta",
            ".config/microsoft-edge-dev", ".config/vivaldi", ".config/opera",
            ".config/yandex-browser", ".var/app/com.google.Chrome",
            ".var/app/com.google.ChromeDev", ".var/app/org.chromium.Chromium",
            ".var/app/com.microsoft.Edge", ".var/app/org.mozilla.firefox",
            ".var/app/io.gitlab.librewolf-community", ".var/app/net.waterfox.waterfox",
            ".var/app/io.github.ungoogled_software.ungoogled_chromium",
            ".var/app/com.brave.Browser", ".var/app/com.vivaldi.Vivaldi",
            ".var/app/com.opera.Opera", "snap/firefox", "snap/chromium")
#: In the home, the places that hold secrets (docs/rfcs/behavior-trace.md).
PRIVATE = (".ssh", ".gnupg", ".aws", ".azure", ".config/gcloud", ".kube", ".docker/config.json",
           ".netrc", ".git-credentials", ".pgpass", ".password-store", ".local/share/keyrings",
           ".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware",
           ".config/microsoft-edge", ".config/vivaldi", ".config/gh", ".npmrc", ".pypirc",
           ".vault-token", ".terraform.d/credentials.tfrc.json", ".cargo/credentials",
           ".cargo/credentials.toml", ".config/agentrust", ".local/share/agentrust",
           ".local/state/agentrust", *BROWSERS)
TEMP = ("/tmp", "/var/tmp", "/dev/shm")
#: Not files: streams every process uses, never recorded.
STREAMS = ("/dev/null", "/dev/zero", "/dev/full", "/dev/tty", "/dev/random", "/dev/urandom",
           "/dev/stdin", "/dev/stdout", "/dev/stderr")
STREAM_DIRS = ("/dev/pts", "/dev/fd")
DEVICE = ("/dev", "/proc", "/sys", "/run")
SYSTEM = ("/usr", "/etc", "/opt", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
          "/var", "/boot", "/srv", "/snap", "/nix")


class _Places:
    """Where a path or an address is, as the record's ``place`` names it."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.home = str(config["home"]).rstrip("/") or "/"
        self.area = str(config["area"]).rstrip("/") or "/"
        self.own = [str(p).rstrip("/") for p in config.get("own", [])]
        self.private = [f"{self.home}/{p}" for p in PRIVATE]
        self.temp = [*TEMP, *(str(p).rstrip("/") for p in config.get("temp", []))]
        self.edges = set(config.get("edges", []))
        self.guard = [str(p) for p in config.get("guard", [])]
        self.secrets = [str(p) for p in config.get("secrets", [])]
        self.browsers = [f"{self.home}/{p}" for p in BROWSERS]
        self.allowed = [str(p) for p in config.get("allowed", [])]

    def protected(self, path: str) -> bool:
        """Whether the agent may not reach *path* at all: one of AgenTrust's keys,
        or a browser profile the run's controls do not allow."""
        if any(path == s or _under(path, s) for s in self.secrets):
            return True
        if not any(_under(path, b) for b in self.browsers):
            return False
        return not any(fnmatch.fnmatchcase(path, a) or (a.endswith("/*") and path == a[:-2])
                       for a in self.allowed)

    def path(self, path: str) -> str:
        name = os.path.basename(path)
        if any(path == g or _under(path, g) for g in (*self.guard, *self.secrets)):
            # A protected device (the TPM) is a private place, not the run's controls.
            return "private" if path.startswith("/dev/") else "controls"
        if any(_under(path, p) or path.startswith(p + ".") for p in self.own):
            return "agent"  # its files, and their siblings: ~/.claude.json.lock
        if (any(_under(path, p) for p in self.private) or name == ".env"
                or name.startswith(".env.")
                or (_under(path, self.home) and name.endswith((".pem", ".key")))):
            return "private"
        if _under(path, self.area):
            return "work"
        for place, tops in (("home", [self.home]), ("temp", self.temp), ("device", DEVICE),
                            ("system", SYSTEM)):
            if any(_under(path, p) for p in tops):
                return place
        return "other"

    def address(self, kind: str, target: str) -> str:
        if kind == "path":
            return "dns" if target.startswith("/run/systemd/resolve/") else "local"
        if target in self.edges:
            return "edge"
        host, _, port = target.rpartition(":")
        host = host.strip("[]")
        if port == "53":
            return "dns"
        if (host.startswith("127.") or host in ("::1", "::", "0.0.0.0", "localhost")
                or host.startswith("::ffff:127.")):
            return "local"
        return "internet"


def _address(raw: bytes) -> tuple[str, str] | None:
    """A socket address as (kind, target): a path (``@`` and the name for an
    abstract one) or host:port; None for other families."""
    if len(raw) < 2:
        return None
    family = struct.unpack_from("H", raw)[0]
    if family == socket.AF_UNIX:
        path = raw[2:]
        if path[:1] == b"\0":
            return "path", "@" + path[1:].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
        return "path", path.split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
    if family == socket.AF_INET and len(raw) >= 8:
        port = struct.unpack_from("!H", raw, 2)[0]
        return "address", f"{socket.inet_ntop(socket.AF_INET, raw[4:8])}:{port}"
    if family == socket.AF_INET6 and len(raw) >= 24:
        port = struct.unpack_from("!H", raw, 2)[0]
        return "address", f"[{socket.inet_ntop(socket.AF_INET6, raw[8:24])}]:{port}"
    return None


def _call(places: _Places, pid: int, call: str, args: tuple[int, ...]) -> dict[str, Any] | None:
    """What a paused call does, as an event (op, target, place, ...), or None
    for nothing to record: a path that is missing and not being made, an open
    of a path for its name alone (O_PATH), or a send on a connected socket."""
    if call in ("connect", "sendto", "sendmsg", "sendmmsg"):
        if call == "connect":
            pointer, size = args[1], args[2]
        elif call == "sendto":
            pointer, size = args[4], args[5]
        else:  # msghdr (the first of sendmmsg's): msg_name, msg_namelen
            if not args[1]:
                return None
            pointer, size = struct.unpack("QI", _memory(pid, args[1], 12))
        if not pointer or not 0 < size <= 128:
            return None
        named = _address(_memory(pid, pointer, size))
        if named is None or named[1].endswith(":0"):
            return None  # port 0: a route probed, nothing sent
        kind, target = named
        if kind == "path" and not target.startswith("@"):
            target = _resolve(pid, _AT_FDCWD, target)
        return {"op": "connect" if call == "connect" else "send", "target": target,
                "place": places.address(kind, target)}
    view = _View(pid)
    if call in ("execve", "execveat"):
        dirfd, name, argv = ((_AT_FDCWD, args[0], args[1]) if call == "execve"
                             else (ctypes.c_int32(args[0]).value, args[1], args[2]))
        text = _string(pid, name)
        if call == "execveat" and not text and args[4] & _AT_EMPTY_PATH:
            path = os.readlink(f"/proc/{pid}/fd/{dirfd}")
        else:
            path = _resolve(pid, dirfd, text, view)
        if not view.exists(path):
            return None  # a lookup along PATH, say: nothing ran
        if _under(path, "/proc") and os.path.basename(path) == "exe":
            with contextlib.suppress(OSError):  # a process running a program again: which one
                path = os.readlink(view.root + path)
        found: dict[str, Any] = {"op": "exec", "target": path,
                                 "place": view.place(places, path),
                                 "argv": _argv(pid, argv)}
        parent = _parent(pid)
        if parent is not None:
            found["ppid"] = parent
        return found
    if call in ("rename", "renameat", "renameat2"):
        if call == "rename":
            old, new = _resolve(pid, _AT_FDCWD, _string(pid, args[0]), view), \
                _resolve(pid, _AT_FDCWD, _string(pid, args[1]), view)
        else:
            old = _resolve(pid, ctypes.c_int32(args[0]).value, _string(pid, args[1]), view)
            new = _resolve(pid, ctypes.c_int32(args[2]).value, _string(pid, args[3]), view)
        if not view.lexists(old):
            return None
        return {"op": "rename", "target": old, "place": view.place(places, old), "to": new,
                "to_place": view.place(places, new)}
    if call in ("unlink", "rmdir", "mkdir", "creat", "open"):
        dirfd, name = _AT_FDCWD, args[0]
    else:  # unlinkat, mkdirat, openat, openat2
        dirfd, name = ctypes.c_int32(args[0]).value, args[1]
    path = _resolve(pid, dirfd, _string(pid, name), view)
    if _stream(pid, path):
        return None
    exists = view.lexists(path)
    if call in ("unlink", "unlinkat", "rmdir"):
        return ({"op": "delete", "target": path, "place": view.place(places, path)}
                if exists else None)
    if call in ("mkdir", "mkdirat"):
        return (None if exists
                else {"op": "mkdir", "target": path, "place": view.place(places, path)})
    flags = {"open": args[1], "creat": _O_CREAT | 1 | _O_TRUNC, "openat": args[2]}.get(call)
    if flags is None:  # openat2: struct open_how, flags first
        flags = struct.unpack("Q", _memory(pid, args[2], 8))[0]
    if flags & _O_PATH:
        return None
    if not exists:
        return {"op": "create", "target": path, "place": view.place(places, path)} \
            if flags & _O_CREAT else None
    if flags & _O_ACCMODE or flags & _O_TRUNC:
        op = "write"
    else:
        try:
            op = "list" if view.isdir(path) else "read"
        except OSError:
            op = "read"
    return {"op": op, "target": path, "place": view.place(places, path)}


def _stream(pid: int, path: str) -> bool:
    """Not a file: a stream every process uses, or a process's own settings and
    descriptors under /proc."""
    return (path in STREAMS or any(_under(path, d) for d in STREAM_DIRS)
            or _under(path, f"/proc/{pid}") or path.startswith("/proc/self/"))


class _Events:
    """The events pipe, written by a thread of its own: a reader that falls
    behind never holds up a paused call. Written to nowhere once it is gone."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._queue: collections.deque[bytes] = collections.deque()
        self._ready = threading.Condition()
        self._closed = False
        self._thread = threading.Thread(target=self._write, daemon=True)
        self._thread.start()

    def put(self, event: dict[str, Any]) -> None:
        line = json.dumps(event, ensure_ascii=False).encode("utf-8", "surrogateescape") + b"\n"
        with self._ready:
            self._queue.append(line)
            self._ready.notify()

    def close(self) -> None:
        with self._ready:
            self._closed = True
            self._ready.notify()
        self._thread.join()

    def _write(self) -> None:
        gone = False
        while True:
            with self._ready:
                while not self._queue and not self._closed:
                    self._ready.wait()
                if not self._queue:
                    break
                lines = b"".join(self._queue)
                self._queue.clear()
            if not gone:
                try:
                    view = memoryview(lines)
                    while view:
                        view = view[os.write(self._fd, view):]
                except OSError:
                    gone = True  # the wrapper is gone: the calls are still answered
        with contextlib.suppress(OSError):
            os.close(self._fd)


def glob(pattern: str, value: str) -> bool:
    """Whether *value* is *pattern* whole, where ``*`` stands for any text
    (agentrust_trace.signals.glob, which this file cannot import)."""
    parts = pattern.split("*")
    if len(parts) == 1:
        return value == pattern
    if not value.startswith(parts[0]) or not value.endswith(parts[-1]):
        return False
    at, end = len(parts[0]), len(value) - len(parts[-1])
    if at > end:
        return False
    for part in parts[1:-1]:
        found = value.find(part, at, end)
        if found < 0:
            return False
        at = found + len(part)
    return True


def _broken(rules: list[dict[str, Any]], found: dict[str, Any]) -> dict[str, Any] | None:
    """The first restriction *found* (a call, as an event) breaks, or None: a path
    rule by its target (or a rename's new path), a program rule by the program's
    path or name, a host rule by the address's host (no case)."""
    op, target = found["op"], found["target"]
    for rule in rules:
        pattern, kind = rule["pattern"], rule["kind"]
        if kind == "path" and op not in ("exec", "connect", "send") and (
                glob(pattern, target) or (op == "rename" and glob(pattern, found["to"]))):
            return rule
        if kind == "program" and op == "exec" and (
                glob(pattern, target) or glob(pattern, os.path.basename(target))):
            return rule
        if kind == "host" and op in ("connect", "send"):
            host = target.rpartition(":")[0].strip("[]") if ":" in target else target
            if glob(pattern.casefold(), host.casefold()):
                return rule
    return None


class _Asks:
    """The run's answers file (agentrust_runtime.asks, whose format this mirrors):
    asks appended, answers read as they come. With *answers_fd* (a run that pins
    a person's passkeys), answers come only from there, as "<ask> <1|0>" lines:
    the watch edge passes on those it checked were signed (this file has no
    means to check a signature)."""

    def __init__(self, path: str | None, answers_fd: int | None = None) -> None:
        self.path = path
        self._offset = 0
        self.answers: dict[str, bool] = {}
        self._answers_fd = answers_fd
        self._pending = b""
        if answers_fd is not None:
            os.set_blocking(answers_fd, False)

    def append(self, entry: dict[str, Any]) -> None:
        if self.path is None:
            return
        with contextlib.suppress(OSError):
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.write(fd, (json.dumps(entry, ensure_ascii=False) + "\n").encode(
                    "utf-8", "surrogateescape"))
            finally:
                os.close(fd)

    def read(self) -> None:
        if self._answers_fd is not None:
            self._checked()
            return
        if self.path is None:
            return
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return
        try:
            os.lseek(fd, self._offset, os.SEEK_SET)
            data = b""
            while chunk := os.read(fd, 65536):
                data += chunk
        finally:
            os.close(fd)
        complete = data[: data.rfind(b"\n") + 1]
        self._offset += len(complete)
        for line in complete.splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if (isinstance(entry, dict) and isinstance(entry.get("answer"), str)
                    and isinstance(entry.get("allow"), bool)):
                self.answers.setdefault(entry["answer"], entry["allow"])

    def _checked(self) -> None:
        assert self._answers_fd is not None
        while True:
            try:
                chunk = os.read(self._answers_fd, 4096)
            except BlockingIOError:
                break
            except OSError:
                return
            if not chunk:
                break
            self._pending += chunk
        complete = self._pending[: self._pending.rfind(b"\n") + 1]
        self._pending = self._pending[len(complete):]
        for ask, allow in _checked_lines(complete):
            self.answers.setdefault(ask, allow)


def _checked_lines(data: bytes) -> list[tuple[str, bool]]:
    """The answers in *data*, "<ask> <1|0>" lines."""
    out = []
    for line in data.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] in (b"0", b"1"):
            out.append((parts[0].decode("ascii", "replace"), parts[1] == b"1"))
    return out


def _closed(closed: dict[str, Any], found: dict[str, Any]) -> bool:
    """Whether *found* connects or sends to what the agent may not reach: a
    port of this machine in ``closed["ports"]``, an abstract socket whose name
    starts with one in ``closed["names"]``, or a socket at or under a path in
    ``closed["paths"]`` (resolved, as the target is)."""
    if found["op"] not in ("connect", "send") or found["place"] != "local":
        return False
    target = str(found["target"])
    if target.startswith("@"):
        return any(target.startswith(name) for name in closed.get("names", []))
    if target.startswith("/"):
        return any(target == p or _under(target, p) for p in closed.get("paths", []))
    port = target.rpartition(":")[2]
    return port.isdigit() and int(port) in closed.get("ports", [])


def _supervise(listener: int, arch: str, places: _Places, events: _Events,
               config: dict[str, Any] | None = None) -> None:
    """Answer every paused call, writing what it does to *events*, until no
    process that has the watch is left. A call on the run's controls is refused;
    one that breaks a restriction is held and asked (module docstring)."""
    config = config or {}
    calls = _ARCHES[arch][2]
    notif, reply = ctypes.create_string_buffer(80), ctypes.create_string_buffer(24)
    ident = ctypes.c_uint64()
    poller = select.poll()
    poller.register(listener, select.POLLIN)
    rules: list[dict[str, Any]] = list(config.get("rules", []))
    hold = float(config.get("hold_seconds", 10))
    fd = config.get("answers_fd")
    asks = _Asks(config.get("asks"), fd if type(fd) is int else None)
    closed = config.get("closed") or {}
    # Held calls by their ask: (notification id, the event, deadline).
    held: dict[str, tuple[int, dict[str, Any], float]] = {}

    def answer(nid: int, allow: bool) -> None:
        if allow:
            struct.pack_into("QqiI", reply, 0, nid, 0, 0, _FLAG_CONTINUE)
        else:
            struct.pack_into("QqiI", reply, 0, nid, 0, -_EACCES, 0)
        _libc.ioctl(listener, _NOTIF_SEND, reply)

    def settle(now: float) -> None:
        asks.read()
        for ask, (nid, found, until) in list(held.items()):
            given = asks.answers.get(ask)
            if given is None and now < until:
                continue
            del held[ask]
            by = "local-user" if given is not None else "timeout"
            answer(nid, given is True)
            asks.append({"closed": ask, "allow": given is True, "by": by})
            events.put({**found, "held": {"decision": "allowed" if given else "refused",
                                          "by": by, "rule": found.pop("_rule"), "ask": ask}})

    while True:
        ready = poller.poll(200 if held else None)
        if held:
            settle(time.time())
        if not ready:
            continue
        if ready[0][1] & select.POLLHUP and not ready[0][1] & select.POLLIN:
            for ask, (nid, _, _) in list(held.items()):  # their processes are gone
                held[ask] = (nid, held[ask][1], 0.0)
            settle(time.time())
            return  # no process with the watch is left
        ctypes.memset(notif, 0, 80)
        if _libc.ioctl(listener, _NOTIF_RECV, notif) < 0:
            if ctypes.get_errno() in (4, 2):  # EINTR; ENOENT: the caller went away
                continue
            return
        nid, pid = struct.unpack_from("QI", notif, 0)
        number = struct.unpack_from("i", notif, 16)[0]
        args = struct.unpack_from("6Q", notif, 32)
        at = time.time_ns() // 1_000_000
        try:
            found = _call(places, pid, calls[number], args)
        except Exception:  # noqa: BLE001 - every paused call must be answered, whatever happened
            found = None  # the process changed under us: nothing reliable to record
        ident.value = nid
        if found and _libc.ioctl(listener, _NOTIF_ID_VALID, ctypes.byref(ident)) < 0:
            found = None  # the call was abandoned while it was read
        if found and ((found["op"] in _CHANGES and "controls" in (
                found["place"], found.get("to_place"))) or _closed(closed, found)
                or (found["op"] not in ("connect", "send") or found["place"] == "local")
                and (places.protected(found["target"])
                     or places.protected(found.get("to", "")))):
            # The run's controls are not the agent's to change, nor its answers to give;
            # AgenTrust's keys and the browsers' profiles not its to reach at all.
            answer(nid, False)
            events.put({**found, "pid": pid, "at": at,
                        "held": {"decision": "refused", "by": "controls"}})
            continue
        rule = _broken(rules, found) if found and rules else None
        if found and rule is not None:
            ask = os.urandom(8).hex()
            until = time.time() + hold
            asks.append({"ask": ask, "edge": "watch", "call": None, "index": None,
                         "tool": found["op"], "input": {"target": found["target"]},
                         "held": {"rule": rule["rule"], "words": rule.get("words", ""),
                                  "op": found["op"], "target": found["target"]},
                         "until": round(until, 3)})
            held[ask] = (nid, {**found, "pid": pid, "at": at, "_rule": rule["rule"]}, until)
            continue
        answer(nid, True)
        if found:
            events.put({**found, "pid": pid, "at": at})


def main(config: dict[str, Any], command: list[str]) -> None:
    status, events_fd = int(config["status_fd"]), int(config["events_fd"])
    os.set_inheritable(status, False)
    os.set_inheritable(events_fd, False)
    if type(config.get("answers_fd")) is int:
        os.set_inheritable(config["answers_fd"], False)  # the agent gets no answers
    arch = machine()
    if arch is None:
        os.write(2, b"agentrust: the watch does not know this machine's architecture\n")
        os._exit(127)
    # The listener comes over by its number and pidfd_getfd: once the watch is
    # installed, the agent's own sendmsg would wait for the listener it carries.
    told_read, told_write = os.pipe()
    go_read, go_write = os.pipe()
    waited = {signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT, signal.SIGCHLD}
    signal.pthread_sigmask(signal.SIG_BLOCK, waited)
    agent = os.fork()
    if agent == 0:
        os.close(told_read)
        os.close(go_write)
        try:
            # As a process started by subprocess would have them: Python ignores
            # SIGPIPE and SIGXFSZ.
            for default in (signal.SIGPIPE, signal.SIGXFSZ):
                signal.signal(default, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_SETMASK, set())
            calls = _install(arch)
            os.write(told_write, f"{calls}\n".encode())
            if os.read(go_read, 1) != b"g":  # the launcher has it, or could not take it
                os._exit(127)
            os.close(calls)
            os.close(told_write)
            os.close(go_read)
            os.execvp(command[0], command)
        except OSError as exc:
            os.write(2, f"agentrust: cannot start the agent: {exc}\n".encode())
        os._exit(127)
    os.close(told_write)
    os.close(go_read)
    os.write(status, f"{agent}\n".encode())  # who to kill, if it must come to that
    listener = -1
    number = os.read(told_read, 32)  # nothing if the agent could not be started
    os.close(told_read)
    if number.strip().isdigit():
        pidfd = os.pidfd_open(agent)
        listener = _libc.syscall(ctypes.c_long(_PIDFD_GETFD), ctypes.c_int(pidfd),
                                 ctypes.c_int(int(number)), ctypes.c_uint(0))
        os.close(pidfd)
        if listener < 0:
            os.write(2, b"agentrust: cannot take the watch's listener from the agent\n")
    with contextlib.suppress(OSError):  # an agent that is not watched does not start
        os.write(go_write, b"g" if listener >= 0 else b"n")
    os.close(go_write)
    events = _Events(events_fd)
    supervisor = None
    if listener >= 0:
        supervisor = threading.Thread(target=_supervise, daemon=True,
                                      args=(listener, arch, _Places(config), events, config))
        supervisor.start()
    code = None
    while code is None:
        info = signal.sigwaitinfo(waited)
        if info.si_signo != signal.SIGCHLD:
            if info.si_code != _SI_KERNEL:  # sent from outside, not by the terminal
                with contextlib.suppress(ProcessLookupError):
                    os.kill(agent, info.si_signo)
            continue
        with contextlib.suppress(ChildProcessError):
            pid, wait_status = os.waitpid(agent, os.WNOHANG)
            if pid == agent:
                code = os.waitstatus_to_exitcode(wait_status)
    os.write(status, f"{code}\n".encode())
    os.close(status)
    if supervisor is not None:
        supervisor.join()  # until no process the agent left is running
    events.close()
    os._exit(0)


if __name__ == "__main__":
    split = sys.argv.index("--")
    main(json.loads(sys.argv[1]), sys.argv[split + 1:])
