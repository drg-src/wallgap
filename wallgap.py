#!/usr/bin/env python3
"""wallgap: for each local port, compare what listens, what the firewall allows and what Docker publishes, and report
where they disagree. Read-only, local host only: never a scan, never a fix. Standard library only.

Usage:
  python3 -I wallgap.py > report.json            JSON report on stdout (not to a terminal), summary on stderr
  python3 -I wallgap.py -o report.json --sarif report.sarif [--fail-on low] [--accept accepted.json]
  python3 -I wallgap.py --version

It reads the listeners and their owners, the nftables ruleset (with iptables-nft and legacy rules), ufw's and
firewalld's own files, the network facts, Docker's DNAT rules and container config, and dockerd's process, then reports
HEA001-007 with the service, what exposes it, what says otherwise and one advice line each. A run that cannot see
everything (a reader that matters not ok, an unknown or unchecked verdict) is partial, never clean. As root, -o and
--sarif go only into a folder that root owns and only root can write; every output path is checked before the first
reader runs.

Exit codes (deterministic; when several apply, the first in 1 > 4 > 3 > 2 > 0 wins):
  0  full sight, nothing at or above the failure level
  1  error: bad arguments, a refused environment, an OS error, or an interruption
  2  findings, full sight
  3  partial sight, no findings
  4  partial sight with findings
"""
import sys

if __name__ == "__main__" and not sys.flags.isolated:
    sys.stderr.write("wallgap: run it as `python3 -I wallgap.py` (isolated mode, so no file in the current folder can "
                     "stand in for a standard module)" + chr(10))
    sys.exit(1)

import argparse
import datetime
import errno
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import struct
import subprocess
import textwrap
import threading
import time
from pathlib import Path
from xml.parsers import expat

VERSION = "0.1.0"
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2
EXIT_PARTIAL = 3
EXIT_PARTIAL_FINDINGS = 4
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
CHILD_ENV = {"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C"}
PROC = Path("/proc")
DEADLINE_S = 30.0
ERR_CAP = 64 * 1024
SANITIZE_CAP = 200
LINK_HOPS_MAX = 16
WRITABLE_BY_OTHERS = stat.S_IWGRP | stat.S_IWOTH
BIDI = frozenset(chr(c) for c in (0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)))
ZERO_WIDTH = frozenset(chr(c) for c in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF))

PROC_NET_CAP = 64 * 1024 * 1024
DIAG_CAP = 64 * 1024 * 1024
DIAG_RECV = 1024 * 1024
DIAG_TRIES = 3
FD_BUDGET = 1000000
OWNERS_SHOWN = 8
TCP_LISTEN = 0x0A
TCP_CLOSE = 0x07
WIRE_FAMILY = {4: 2, 6: 10}
WIRE_PROTO = {"tcp": 6, "udp": 17}
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST = 0x1
NLM_F_DUMP = 0x300
NLM_F_DUMP_INTR = 0x10
NLMSG_NOOP = 1
NLMSG_ERROR = 2
NLMSG_DONE = 3
MSG_TRUNC = 0x20
NLMSG_HDR = struct.Struct("=IHHII")
INET_DIAG_MSG_LEN = 72
INET_DIAG_SKV6ONLY = 11
HEX_WORD = re.compile(r"[0-9A-Fa-f]{8}")
HEX_PORT = re.compile(r"[0-9A-Fa-f]{4}")
HEX_STATE = re.compile(r"[0-9A-Fa-f]{2}")
DECIMAL = re.compile(r"[0-9]+")
SOCKET_LINK = re.compile(r"socket:\[([0-9]+)\]")


class Refused(ValueError):
    """The environment or the input is refused, before any reader runs."""


class _Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        if sys.version_info >= (3, 14):
            kwargs.setdefault("color", False)
        super().__init__(*args, **kwargs)

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, chr(10).join(say(f"error: {message}") + [exit_line(EXIT_ERROR, EXIT_WORDS[EXIT_ERROR])]) + chr(10))


def final_exit(error: bool = False, partial: bool = False, findings: bool = False) -> int:
    """The exit code by precedence 1 > 4 > 3 > 2 > 0: an error wins, lost sight never reads as clean."""
    if error:
        return EXIT_ERROR
    if partial:
        return EXIT_PARTIAL_FINDINGS if findings else EXIT_PARTIAL
    return EXIT_FINDINGS if findings else EXIT_OK


def plural(n: int, one: str, many: str = "") -> str:
    """'1 port', '2 ports'; `many` for irregular words."""
    return f"{n} {one if n == 1 else (many or one + 's')}"


def sanitize(text, cap: int = SANITIZE_CAP) -> str:
    """Names and rule comments come from the host and may be hostile: control characters (C0, DEL, C1), bidirectional
    overrides and zero-width characters are shown as escapes, and the result is cut at `cap` characters."""
    out, used = [], 0
    for ch in str(text):
        code = ord(ch)
        if code < 32 or code == 127 or 0x80 <= code <= 0x9F or ch in BIDI or ch in ZERO_WIDTH:
            piece = f"{chr(92)}x{code:02x}" if code < 256 else f"{chr(92)}u{code:04x}"
        else:
            piece = ch
        if used + len(piece) > cap:
            return "".join(out) + f"...[{len(str(text)) - len(out)} more]"
        out.append(piece)
        used += len(piece)
    return "".join(out)


def check_platform(platform: "str | None" = None, proc: "Path | None" = None) -> None:
    """wallgap reads Linux kernel state: refuse anything else, and a Linux without procfs."""
    platform = sys.platform if platform is None else platform
    proc = PROC if proc is None else proc
    if not platform.startswith("linux"):
        raise Refused(f"wallgap audits Linux hosts only; this system is {sanitize(platform)}")
    if not (proc / "net" / "tcp").is_file():
        raise Refused(f"no procfs: {proc / 'net' / 'tcp'} is missing")


def check_owner(tool_path: Path, euid: "int | None" = None, owner_uid: int = 0) -> None:
    """As root, the tool file and its folder must be owned by root and not writable by group or others: otherwise any
    user who can edit the file runs code as root at the next run."""
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid != 0:
        return
    real = Path(os.path.realpath(tool_path))
    for path in (real, real.parent):
        st = os.stat(path)
        if st.st_uid != owner_uid or st.st_mode & WRITABLE_BY_OTHERS:
            raise Refused(f"{sanitize(str(path))} must be owned by root and not writable by group or others when "
                          "wallgap runs as root")
    folder = real.parent
    while folder.parent != folder:
        folder = folder.parent
        st = os.stat(folder)
        if st.st_uid not in (owner_uid, 0) or (st.st_mode & WRITABLE_BY_OTHERS and not st.st_mode & stat.S_ISVTX):
            raise Refused(f"{sanitize(str(folder))} above the tool must be owned by root and writable by group or "
                          "others only with the sticky bit when wallgap runs as root")


def _unsafe(st, owner_uid: int) -> bool:
    return st.st_uid != owner_uid or bool(st.st_mode & WRITABLE_BY_OTHERS)


def trusted_chain(path: Path, owner_uid: int = 0, top: Path = Path("/")) -> "str | None":
    """None when the binary is safe to run, else why not. Every hop of a link chain (an alternatives link to a
    multicall binary, for example) and every folder above each hop, up to `top`, must be owned by `owner_uid` and not
    writable by group or others; the final file must be a regular, executable file."""
    current = Path(os.path.abspath(path))
    top = Path(os.path.abspath(top))
    for _ in range(LINK_HOPS_MAX + 1):
        folder = current.parent
        while True:
            try:
                st = os.stat(folder)
            except OSError as e:
                return f"cannot check the folder {sanitize(str(folder))} ({e.strerror})"
            if _unsafe(st, owner_uid):
                return f"the folder {sanitize(str(folder))} is not owned by root or is writable by others"
            if folder == top or folder.parent == folder:
                break
            folder = folder.parent
        try:
            st = os.lstat(current)
        except OSError as e:
            return f"cannot check {sanitize(str(current))} ({e.strerror})"
        if stat.S_ISLNK(st.st_mode):
            current = Path(os.path.abspath(os.path.join(current.parent, os.readlink(current))))
            continue
        if not stat.S_ISREG(st.st_mode) or not st.st_mode & stat.S_IXUSR:
            return f"{sanitize(str(current))} is not a regular executable file"
        if _unsafe(st, owner_uid):
            return f"{sanitize(str(current))} is not owned by root or is writable by others"
        return None
    return f"more than {LINK_HOPS_MAX} links from {sanitize(str(path))}"


def resolve_binary(name: str, owner_uid: int = 0, top: Path = Path("/"),
                   path_dirs: "tuple[str, ...]" = tuple(SAFE_PATH.split(":"))) -> "tuple[Path | None, str, str]":
    """(path, status, note). Looked up only in the fixed PATH, never the caller's. The path returned is the original
    one, not the link target, so a multicall binary still sees its applet name in argv[0]."""
    for folder in path_dirs:
        candidate = Path(folder) / name
        if os.path.lexists(candidate):
            reason = trusted_chain(candidate, owner_uid, top)
            if reason is None:
                return candidate, "ok", ""
            return None, "untrusted-binary", reason
    return None, "failed", f"{name} was not found in {SAFE_PATH}"


def _pump(stream, buf: bytearray, limit: int, over: threading.Event) -> None:
    while True:
        chunk = stream.read(65536)
        if not chunk:
            return
        room = limit - len(buf)
        if len(chunk) > room:
            buf.extend(chunk[:max(room, 0)])
            over.set()
            return
        buf.extend(chunk)


def run_reader(argv, cap: int, deadline_at: float, env: "dict | None" = None, on_start=None) -> dict:
    """Run one reader with a fixed, minimal environment, a byte cap on its output and a share of the run's total
    deadline. A flood is stopped (status truncated) and a hang is killed at the deadline (status failed); the child is
    always reaped. Neither is ever 'ok', so lost sight cannot read as an empty, clean answer."""
    remaining = deadline_at - time.monotonic()
    if remaining <= 0:
        return {"status": "failed", "rc": None, "out": b"", "err": "", "note": "no time left before the deadline"}
    out, err, over = bytearray(), bytearray(), threading.Event()
    proc = subprocess.Popen([str(a) for a in argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=CHILD_ENV if env is None else env, close_fds=True)
    threads = [threading.Thread(target=_pump, args=(proc.stdout, out, cap, over), daemon=True),
               threading.Thread(target=_pump, args=(proc.stderr, err, ERR_CAP, threading.Event()), daemon=True)]
    try:
        if on_start is not None:
            on_start(proc)
        for t in threads:
            t.start()
        note = ""
        while proc.poll() is None:
            if over.is_set():
                note = f"output passed the cap of {cap} bytes"
                break
            if time.monotonic() >= deadline_at:
                note = "stopped at the deadline"
                break
            over.wait(0.02)
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        for t in threads:
            t.join(timeout=2)
        if over.is_set() and not note:
            note = f"output passed the cap of {cap} bytes"
    except BaseException:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        raise
    finally:
        for stream in (proc.stdout, proc.stderr):
            stream.close()
    if note.startswith("output"):
        status = "truncated"
    elif note:
        status = "failed"
    elif proc.returncode != 0:
        status, note = "failed", f"exit {proc.returncode}"
    else:
        status = "ok"
    return {"status": status, "rc": proc.returncode, "out": bytes(out),
            "err": sanitize(err.decode("utf-8", "replace"), 500), "note": note}


class DiagError(ValueError):
    """A sock_diag answer that cannot be trusted as the whole dump."""


def _scope(addr: str) -> str:
    ip = ipaddress.ip_address(addr)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return "wildcard"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    return "specific"


def _judged_as(family: int, addr: str, v6only) -> "tuple[int, ...]":
    """The families whose firewall path can reach this socket. An IPv6 wildcard socket also takes IPv4 traffic unless it
    is v6only; when v6only is not known (the /proc/net fallback), it is judged under both, so no path is missed."""
    if family == 4:
        return (4,)
    ip = ipaddress.ip_address(addr)
    if ip.ipv4_mapped is not None:
        return (4,)
    if ip.is_unspecified and v6only is not True:
        return (4, 6)
    return (6,)


def make_listener(proto: str, family: int, addr: str, port: int, uid: int, inode: int, v6only=None,
                  ifindex=None) -> dict:
    v6only = v6only if family == 6 else None
    return {"proto": proto, "family": family, "port": port, "bind": addr, "scope": _scope(addr), "v6only": v6only,
            "judged_as": _judged_as(family, addr, v6only), "ifindex": ifindex, "uid": uid, "inode": inode,
            "owners": [], "owner_count": 0, "owner_status": "unchecked"}


def _sort_key(item: dict):
    return item["proto"], item["port"], item["family"], item["bind"], item["inode"]


def proc_addr(hexaddr: str, byteorder: str = sys.byteorder) -> str:
    """/proc/net prints each 32-bit word of an address as the hex of its value in host byte order, so on a
    little-endian host 127.0.0.1 reads 0100007F. Each word is turned back into its bytes on its own: reversing the whole
    IPv6 string would scramble the words."""
    if len(hexaddr) not in (8, 32):
        raise ValueError("an address is not 8 or 32 hex digits")
    words = [hexaddr[i:i + 8] for i in range(0, len(hexaddr), 8)]
    if not all(HEX_WORD.fullmatch(w) for w in words):
        raise ValueError("an address is not hex")
    return str(ipaddress.ip_address(b"".join(int(w, 16).to_bytes(4, byteorder) for w in words)))


def _is_listener(proto: str, state: int, rport: int, remote_zero: bool) -> bool:
    """TCP: only LISTEN. UDP: only an unconnected socket (state 07, no remote address or port); a connected UDP socket
    answers one peer and is not a listener."""
    if proto == "tcp":
        return state == TCP_LISTEN
    return state == TCP_CLOSE and rport == 0 and remote_zero


def parse_procnet(text: str, proto: str, family: int, byteorder: str = sys.byteorder) -> "tuple[list, int]":
    """Listeners from one /proc/net/{tcp,tcp6,udp,udp6} table, and the number of rows that could not be read."""
    lines = text.splitlines()
    if not lines or not lines[0].split()[:1] == ["sl"]:
        return [], 1
    width = 8 if family == 4 else 32
    found, bad = [], 0
    for line in lines[1:]:
        f = line.split()
        if not f:
            continue
        try:
            if len(f) < 10:
                raise ValueError("short row")
            laddr, _, lport = f[1].partition(":")
            raddr, _, rport = f[2].partition(":")
            if len(laddr) != width or len(raddr) != width or not HEX_PORT.fullmatch(lport) \
                    or not HEX_PORT.fullmatch(rport) or not HEX_STATE.fullmatch(f[3]) \
                    or not DECIMAL.fullmatch(f[7]) or not DECIMAL.fullmatch(f[9]):
                raise ValueError("bad field")
            addr = proc_addr(laddr, byteorder)
            remote_zero = proc_addr(raddr, byteorder) in ("0.0.0.0", "::")
        except ValueError:
            bad += 1
            continue
        port = int(lport, 16)
        if port == 0 or not _is_listener(proto, int(f[3], 16), int(rport, 16), remote_zero):
            continue
        found.append(make_listener(proto, family, addr, port, int(f[7]), int(f[9])))
    return found, bad


def read_procnet(proto: str, family: int, proc: "Path | None" = None, cap: int = PROC_NET_CAP) -> dict:
    """One /proc/net table. A missing tcp6 or udp6 file is positive evidence that the kernel has no IPv6
    (not-applicable); a missing IPv4 table, a cap hit or an unreadable row is never ok."""
    proc = PROC if proc is None else proc
    path = proc / "net" / (proto + ("6" if family == 6 else ""))
    if family == 6 and not os.path.lexists(path):
        return {"status": "not-applicable", "listeners": [], "note": f"no {path.name}: this kernel has no IPv6"}
    try:
        with open(path, "rb") as fh:
            data = fh.read(cap + 1)
    except OSError as e:
        return {"status": "failed", "listeners": [], "note": f"cannot read {path.name} ({e.strerror})"}
    if len(data) > cap:
        return {"status": "truncated", "listeners": [], "note": f"{path.name} passed the cap of {cap} bytes"}
    found, bad = parse_procnet(data.decode("ascii", "replace"), proto, family)
    if bad:
        return {"status": "partial", "listeners": found, "note": f"{plural(bad, 'row')} of {path.name} could not be read"}
    return {"status": "ok", "listeners": found, "note": ""}


def diag_request(family: int, proto: str, seq: int) -> bytes:
    """An inet_diag dump request: TCP sockets in LISTEN only (filtered by the kernel), UDP sockets in every state."""
    states = 1 << TCP_LISTEN if proto == "tcp" else 0xFFFFFFFF
    req = struct.pack("=BBBBI", WIRE_FAMILY[family], WIRE_PROTO[proto], 0, 0, states)
    req += bytes(4) + bytes(32) + bytes(4) + struct.pack("=II", 0xFFFFFFFF, 0xFFFFFFFF)
    return NLMSG_HDR.pack(NLMSG_HDR.size + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, seq, 0) + req


def diag_record(body: bytes, family: int, proto: str) -> "dict | None":
    """One inet_diag_msg: a listener, or None for a socket that is not one. v6only comes from INET_DIAG_SKV6ONLY,
    which the kernel adds for every IPv6 socket; without it v6only stays unknown and both families are judged."""
    if len(body) < INET_DIAG_MSG_LEN:
        raise DiagError("a socket record is cut short")
    if body[0] != WIRE_FAMILY[family]:
        raise DiagError("a socket record of another family")
    state = body[1]
    sport, dport = struct.unpack_from("!HH", body, 4)
    src, dst = body[8:24], body[24:40]
    ifindex = struct.unpack_from("=I", body, 40)[0]
    uid, inode = struct.unpack_from("=II", body, 64)
    v6only, at = None, INET_DIAG_MSG_LEN
    while at + 4 <= len(body):
        alen, atype = struct.unpack_from("=HH", body, at)
        if alen < 4 or at + alen > len(body):
            raise DiagError("a socket attribute length does not fit")
        if atype & 0x3FFF == INET_DIAG_SKV6ONLY and alen >= 5:
            v6only = bool(body[at + 4])
        at += (alen + 3) & ~3
    if sport == 0 or not _is_listener(proto, state, dport, not any(dst)):
        return None
    addr = str(ipaddress.ip_address(src[:4] if family == 4 else src))
    return make_listener(proto, family, addr, sport, uid, inode, v6only, ifindex)


def parse_diag(data: bytes, seq: int, family: int, proto: str) -> "tuple[list, bool, bool]":
    """(listeners, done, interrupted) from one netlink datagram. A message for another request, a length that does not
    fit, an unknown type or a netlink error stops the read: a half-read dump is never taken as the whole."""
    found, off, done, interrupted = [], 0, False, False
    while off < len(data):
        if len(data) - off < NLMSG_HDR.size:
            raise DiagError("a netlink header is cut short")
        length, kind, flags, mseq, _port = NLMSG_HDR.unpack_from(data, off)
        if length < NLMSG_HDR.size or off + length > len(data):
            raise DiagError("a netlink message length does not fit")
        if mseq != seq:
            raise DiagError("a netlink message answers another request")
        if flags & NLM_F_DUMP_INTR:
            interrupted = True
        body = data[off + NLMSG_HDR.size:off + length]
        if kind == NLMSG_DONE:
            code = -struct.unpack_from("=i", body)[0] if len(body) >= 4 else 0
            if code > 0:
                raise DiagError(f"the dump ended with netlink error {code} ({os.strerror(code)})")
            done = True
            break
        if kind == NLMSG_ERROR:
            code = -struct.unpack_from("=i", body)[0] if len(body) >= 4 else 0
            raise DiagError(f"netlink error {code} ({os.strerror(code) if code > 0 else 'no code'})")
        if kind == SOCK_DIAG_BY_FAMILY:
            record = diag_record(body, family, proto)
            if record is not None:
                found.append(record)
        elif kind != NLMSG_NOOP:
            raise DiagError(f"an unexpected netlink message type {kind}")
        off += (length + 3) & ~3
    return found, done, interrupted


def _open_diag_socket():
    return socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG)


def read_sock_diag(family: int, proto: str, deadline_at: float, cap: int = DIAG_CAP, open_socket=None) -> dict:
    """The kernel's own socket table over netlink (standard library only). A dump the kernel marks as interrupted by a
    change is read again, up to DIAG_TRIES times. A cut datagram, a cap hit, a timeout or the deadline is never ok."""
    if open_socket is None:
        if not hasattr(socket, "AF_NETLINK"):
            return {"status": "failed", "listeners": [], "note": "netlink is not available"}
        open_socket = _open_diag_socket
    for attempt in range(1, DIAG_TRIES + 1):
        try:
            sock = open_socket()
        except OSError as e:
            return {"status": "failed", "listeners": [], "note": f"no netlink socket ({e.strerror})"}
        with sock:
            found, total, done, interrupted = [], 0, False, False
            try:
                sock.send(diag_request(family, proto, attempt))
                while not done:
                    left = deadline_at - time.monotonic()
                    if left <= 0:
                        return {"status": "failed", "listeners": [], "note": "stopped at the deadline"}
                    sock.settimeout(min(left, 5.0))
                    data, _anc, flags, sender = sock.recvmsg(DIAG_RECV)
                    if flags & MSG_TRUNC:
                        return {"status": "failed", "listeners": [], "note": "a netlink message was cut short"}
                    if sender and sender[0] != 0:
                        continue
                    if not data:
                        return {"status": "failed", "listeners": [], "note": "netlink closed before the dump ended"}
                    total += len(data)
                    if total > cap:
                        return {"status": "truncated", "listeners": [], "note": f"the dump passed the cap of {cap} bytes"}
                    more, done, intr = parse_diag(data, attempt, family, proto)
                    found.extend(more)
                    interrupted = interrupted or intr
            except socket.timeout:
                return {"status": "failed", "listeners": [], "note": "netlink did not answer in time"}
            except DiagError as e:
                return {"status": "failed", "listeners": [], "note": str(e)}
            except OSError as e:
                return {"status": "failed", "listeners": [], "note": f"netlink: {e.strerror or e}"}
        if not interrupted:
            return {"status": "ok", "listeners": found, "note": ""}
    return {"status": "failed", "listeners": [], "note": f"the dump was interrupted by changes {DIAG_TRIES} times"}


WORST = ("failed", "truncated", "partial", "ok", "not-applicable")


def read_listeners(deadline_at: float, proc: "Path | None" = None, use_diag: bool = True, open_socket=None) -> dict:
    """Every TCP and UDP listener of this network namespace, IPv4 and IPv6. sock_diag first (it knows v6only); /proc/net
    when sock_diag fails, and then an IPv6 wildcard listener is judged under both families."""
    proc = PROC if proc is None else proc
    listeners, parts = [], {}
    for proto, family in (("tcp", 4), ("tcp", 6), ("udp", 4), ("udp", 6)):
        name = f"{proto}{family}"
        if family == 6 and not os.path.lexists(proc / "net" / (proto + "6")):
            parts[name] = {"status": "not-applicable", "source": "", "note": "this kernel has no IPv6"}
            continue
        why = "not used"
        if use_diag:
            got = read_sock_diag(family, proto, deadline_at, open_socket=open_socket)
            if got["status"] == "ok":
                listeners.extend(got["listeners"])
                parts[name] = {"status": "ok", "source": "sock_diag", "note": ""}
                continue
            why = got["note"]
        got = read_procnet(proto, family, proc)
        listeners.extend(got["listeners"])
        note = f"sock_diag: {why}; v6only unknown, IPv6 wildcard listeners judged under both families"
        parts[name] = {"status": got["status"], "source": "procfs", "note": "; ".join(x for x in (got["note"], note) if x)}
    status = min((p["status"] for p in parts.values()), key=WORST.index)
    return {"status": "ok" if status == "not-applicable" else status, "parts": parts,
            "listeners": sorted(listeners, key=_sort_key)}


def _starttime(proc: Path, pid: str) -> "int | None":
    """Field 22 of /proc/<pid>/stat. The name in field 2 may hold spaces and ')', so the fields are counted from the
    last ')'."""
    try:
        with open(proc / pid / "stat", "rb") as fh:
            data = fh.read(4096)
    except OSError:
        return None
    rest = data.rpartition(b")")[2].split()
    try:
        return int(rest[19])
    except (IndexError, ValueError):
        return None


def _small_text(path: Path) -> str:
    try:
        with open(path, "rb") as fh:
            return sanitize(fh.read(256).decode("utf-8", "replace").strip(), 64)
    except OSError:
        return ""


def read_owners(inodes, deadline_at: float, proc: "Path | None" = None, budget: int = FD_BUDGET,
                euid: "int | None" = None, between=None) -> dict:
    """Socket inode to owning processes, by readlink of /proc/<pid>/fd/* only: an fd is never opened, stat'ed or followed,
    so a FIFO or a device behind it cannot hang the run or change anything. A process is kept only when its start time
    is the same before and after its fds are read, so a PID reused in between cannot lend its sockets to a new process.
    Not root, the fds of other users cannot be read, so the reader is partial, never ok. The comm name is set by the
    process itself and is shown only as a hint."""
    proc = PROC if proc is None else proc
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    wanted = set(inodes)
    owners, denied, changed, seen, notes = {}, 0, 0, 0, []
    try:
        pids = sorted((p for p in os.listdir(proc) if DECIMAL.fullmatch(p)), key=int)
    except OSError as e:
        return {"status": "failed", "owners": {}, "note": f"cannot list {proc} ({e.strerror})"}
    status = "ok"
    for pid in pids:
        if time.monotonic() >= deadline_at:
            status = "partial"
            notes.append("stopped at the deadline")
            break
        first = _starttime(proc, pid)
        if first is None:
            continue
        try:
            fds = os.listdir(proc / pid / "fd")
        except FileNotFoundError:
            continue
        except OSError:
            denied += 1
            continue
        hits = set()
        for fd in fds:
            seen += 1
            if seen > budget:
                break
            try:
                target = os.readlink(proc / pid / "fd" / fd)
            except FileNotFoundError:
                continue
            except OSError:
                denied += 1
                break
            match = SOCKET_LINK.fullmatch(target)
            if match and int(match[1]) in wanted:
                hits.add(int(match[1]))
        if seen > budget:
            status = "partial"
            notes.append(f"stopped at the budget of {budget} fds")
            break
        if not hits:
            continue
        try:
            uid = os.stat(proc / pid).st_uid
        except OSError:
            continue
        try:
            exe = sanitize(os.readlink(proc / pid / "exe"), 200)
        except OSError:
            exe = None
        owner = {"pid": int(pid), "comm": _small_text(proc / pid / "comm"), "uid": uid, "exe": exe}
        if between is not None:
            between(pid)
        if _starttime(proc, pid) != first:
            changed += 1
            continue
        for inode in hits:
            owners.setdefault(inode, []).append(owner)
    if denied:
        status = "partial"
        notes.append(f"{plural(denied, 'process', 'processes')} could not be read")
    if changed:
        status = "partial"
        notes.append(f"{plural(changed, 'process', 'processes')} changed while read (PID reused or exited)")
    if euid != 0:
        status = "partial"
        notes.append("not root: only this user's processes can be seen")
    return {"status": status, "owners": owners, "note": "; ".join(notes)}


def attach_owners(listeners: list, owners: dict) -> None:
    """ok: owners found. not-found: the full walk found no process (a kernel socket, for example). unknown: the walk
    was partial, so an owner may exist that could not be seen."""
    complete = owners["status"] == "ok"
    for item in listeners:
        found = sorted(owners["owners"].get(item["inode"], []), key=lambda o: o["pid"])
        item["owners"], item["owner_count"] = found[:OWNERS_SHOWN], len(found)
        item["owner_status"] = "ok" if found else ("not-found" if complete else "unknown")
        item["owners_complete"] = complete


NFT_CAP = 64 * 1024 * 1024
RULE_CAP = 200000
STEP_BUDGET = 2000000
JUMP_DEPTH = 64
ENTRIES_SHOWN = 8
NAT_DST_PRIO = -100
ACCEPT, DROP, NEXT, UNKNOWN, REWRITE = "accept", "drop", "next", "unknown", "rewrite"
YES, NO, MAYBE, UNPARSED = "yes", "no", "maybe", "unparsed"
FILTER_FAMILIES = {4: ("ip", "inet", "ip-legacy"), 6: ("ip6", "inet", "ip6-legacy")}
PROTO_VALUES = {"tcp": ("tcp", 6), "udp": ("udp", 17)}
IPV6_EXT_HEADERS = (("hopopt", "ip", 0), ("ipv6-route", 43), ("ipv6-frag", 44), ("ipv6-opts", 60))
UDP_EXTRA_DADDRS = {4: (ipaddress.ip_address("255.255.255.255"), ipaddress.ip_address("224.0.0.1")),
                    6: (ipaddress.ip_address("ff02::1"),)}
NFPROTO_VALUES = {4: ("ipv4", 2), 6: ("ipv6", 10)}
ETHERTYPE_VALUES = {4: ("ip", 0x0800), 6: ("ip6", 0x86DD)}
OTHER_L4 = frozenset(("icmp", "icmpv6", "igmp", "sctp", "dccp", "udplite", "ah", "esp", "comp", "gre"))
LINK_LAYER = frozenset(("ether", "vlan", "arp"))
BINOPS = frozenset(("&", "|", "^", "<<", ">>"))
CONDITION_ONLY = frozenset(("socket", "rt", "ipsec", "osf", "numgen", "jhash", "symhash", "exthdr", "tcp option",
                            "sctp chunk", "dccp option"))
META_CONDITIONS = frozenset(("mark", "skuid", "skgid", "pkttype", "cpu", "cgroup", "iiftype", "iifgroup", "iifkind",
                             "oif", "oifname", "oiftype", "oifgroup", "oifkind", "length", "priority", "rtclassid",
                             "secmark", "random", "nftrace", "ibrname", "obrname", "ibrpvid", "ibrvproto", "day",
                             "hour", "time", "secpath", "sdif", "sdifname", "broute"))
CT_CONDITIONS = frozenset(("mark", "zone", "helper", "label", "expiration", "direction", "l3proto", "protocol",
                           "bytes", "packets", "avgpkt", "event", "id", "secmark", "saddr", "daddr", "ip saddr",
                           "ip daddr", "ip6 saddr", "ip6 daddr", "proto-src"))
MATCH_STATEMENTS = frozenset(("limit", "quota", "ct count", "meter"))
NO_EFFECT = frozenset(("counter", "log", "mangle", "notrack", "set", "map", "flow", "ct helper", "ct timeout",
                       "ct expectation", "secmark", "dup", "last"))
VERDICTS = frozenset(("accept", "drop", "reject", "return", "continue", "jump", "goto", "queue"))
NAT_STATEMENTS = frozenset(("dnat", "snat", "masquerade", "redirect"))
STATE_ORDER = (NO, UNPARSED, MAYBE, YES)
OR_ORDER = (YES, UNPARSED, MAYBE, NO)


class NftError(ValueError):
    """nft output that cannot be read as a whole ruleset."""


class _Budget(Exception):
    pass


class _Deadline(Exception):
    pass


def _no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise NftError(f"duplicate key '{sanitize(key, 40)}' in the nft JSON")
        seen[key] = value
    return seen


def _no_constant(name):
    raise NftError(f"{name} in the nft JSON is not valid JSON")


def parse_nft_json(data: bytes):
    """Strict JSON: UTF-8 only, a duplicate key or NaN/Infinity refuses the whole document, so two parsers can never
    read two different rulesets from it."""
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except UnicodeDecodeError:
        raise NftError("the nft output is not UTF-8") from None
    except RecursionError:
        raise NftError("the nft JSON is nested too deeply") from None
    except json.JSONDecodeError as e:
        raise NftError(f"the nft output is not JSON (character {e.pos})") from None
    except NftError:
        raise
    except ValueError:
        raise NftError("the nft output holds a number wallgap refuses") from None


def _text(body: dict, key: str) -> "str | None":
    value = body.get(key)
    return value if isinstance(value, str) else None


def _flags(value) -> "list | None":
    value = [] if value is None else ([value] if isinstance(value, str) else value)
    return value if isinstance(value, list) else None


def build_model(doc, rule_cap: int = RULE_CAP) -> dict:
    """Tables, chains, rules and sets from `nft -j list ruleset`. A chain, table or rule that cannot be placed breaks
    the whole model (every verdict unknown); a rule whose expressions cannot be read is kept and judged unknown when a
    packet reaches it. Past `rule_cap` rules the model is truncated."""
    if not isinstance(doc, dict) or list(doc) != ["nftables"] or not isinstance(doc["nftables"], list):
        raise NftError("the nft JSON has no top-level nftables list")
    model = {"tables": {}, "chains": {}, "sets": {}, "rules": 0, "bad": 0, "xt_tables": set(), "truncated": False,
             "broken": None, "blind": {}}
    for item in doc["nftables"]:
        if not isinstance(item, dict) or len(item) != 1:
            model["bad"] += 1
            continue
        (kind, body), = item.items()
        if kind not in ("table", "chain", "rule", "set", "map"):
            continue
        fam = _text(body, "family") if isinstance(body, dict) else None
        table = _text(body, "name" if kind == "table" else "table") if isinstance(body, dict) else None
        if fam is None or table is None:
            model["broken"] = model["broken"] or f"a {kind} entry without a readable family or table"
            continue
        if kind == "table":
            flags = _flags(body.get("flags"))
            if flags is None:
                model["broken"] = model["broken"] or "a table with unreadable flags"
                continue
            model["tables"][(fam, table)] = {"dormant": "dormant" in flags}
            continue
        if (fam, table) not in model["tables"]:
            model["broken"] = model["broken"] or f"a {kind} in a table that is not listed"
            continue
        if kind == "chain":
            name, hook, ctype = _text(body, "name"), body.get("hook"), body.get("type")
            if name is None or (fam, table, name) in model["chains"]:
                model["broken"] = model["broken"] or "a chain without a name, or listed twice"
                continue
            if hook is not None and not (isinstance(hook, str) and isinstance(ctype, str)):
                model["broken"] = model["broken"] or "a base chain with an unreadable hook or type"
                continue
            policy = body.get("policy")
            model["chains"][(fam, table, name)] = {
                "key": (fam, table, name), "hook": hook, "type": ctype if hook is not None else None,
                "prio": body.get("prio"), "policy": policy if policy in ("accept", "drop") else None, "rules": []}
        elif kind in ("set", "map"):
            name, flags, elem = _text(body, "name"), _flags(body.get("flags")), body.get("elem", [])
            if name is None:
                model["bad"] += 1
                continue
            dynamic = flags is None or bool({"dynamic", "timeout"} & {f for f in flags if isinstance(f, str)})
            model["sets"][(fam, table, name)] = {"dynamic": dynamic, "elem": elem if isinstance(elem, list) else None}
        else:
            name = _text(body, "chain")
            chain = model["chains"].get((fam, table, name)) if name is not None else None
            if chain is None:
                model["broken"] = model["broken"] or "a rule for a chain that is not listed"
                continue
            if model["rules"] >= rule_cap:
                model["truncated"] = True
                continue
            model["rules"] += 1
            expr, handle, comment = body.get("expr"), body.get("handle"), body.get("comment")
            xt = False
            if not isinstance(expr, list):
                model["bad"] += 1
                expr = None
            elif any(isinstance(e, dict) and "xt" in e for e in expr):
                xt = True
                model["xt_tables"].add((fam, table))
            chain["rules"].append({"handle": handle if type(handle) is int else None,
                                   "comment": sanitize(comment) if isinstance(comment, str) else None, "expr": expr,
                                   "xt": xt})
    return model


def _and(state: str, more: str) -> str:
    return min(state, more, key=STATE_ORDER.index)


def _elements(right, model: dict, tkey) -> "tuple[list | None, str]":
    """The values a match compares with: a literal, a flag list, an anonymous set, a range, or a named set of the same
    table. (None, MAYBE) for a set filled at run time; (None, UNPARSED) for anything else."""
    if isinstance(right, str) and right.startswith("@"):
        found = model["sets"].get((tkey[0], tkey[1], right[1:]))
        if found is None or (not found["dynamic"] and found["elem"] is None):
            return None, UNPARSED
        return (None, MAYBE) if found["dynamic"] else (found["elem"], YES)
    if type(right) in (int, str):
        return [right], YES
    if isinstance(right, list):
        return right, YES
    if isinstance(right, dict) and len(right) == 1:
        (kind, value), = right.items()
        if kind == "set" and isinstance(value, list):
            return value, YES
        if kind == "range":
            return [right], YES
        if kind == "prefix":
            return None, MAYBE
    return None, UNPARSED


def _atom_has(atom, values) -> "bool | None":
    if type(atom) in (int, str):
        return atom in values
    if isinstance(atom, dict) and len(atom) == 1:
        (kind, value), = atom.items()
        if kind == "range" and isinstance(value, list) and len(value) == 2 and all(type(x) is int for x in value):
            return any(type(v) is int and value[0] <= v <= value[1] for v in values)
        if kind == "elem" and isinstance(value, dict):
            return _atom_has(value.get("val"), values)
    return None


def _compare(op, right, values, model: dict, tkey) -> str:
    """YES or NO when every packet of this kind matches or none does; MAYBE or UNPARSED otherwise."""
    if op in ("<", ">", "<=", ">="):
        if type(right) is not int or not all(type(v) is int for v in values):
            return UNPARSED
        v = values[0]
        return YES if {"<": v < right, ">": v > right, "<=": v <= right, ">=": v >= right}[op] else NO
    if op not in ("==", "!=", "in"):
        return UNPARSED
    elems, why = _elements(right, model, tkey)
    if elems is None:
        return why
    hits = [_atom_has(a, values) for a in elems]
    if True in hits:
        hit = True
    elif None in hits:
        return UNPARSED
    else:
        hit = False
    return YES if hit == (op != "!=") else NO


def _flag_match(op, right, wanted, model: dict, tkey) -> str:
    """`iif lo` and `ct status dnat`: decided only when every value named is one wallgap models (`wanted`, a string
    or a tuple of them)."""
    if op not in ("==", "!=", "in"):
        return UNPARSED
    elems, why = _elements(right, model, tkey)
    if elems is None:
        return why
    wanted = (wanted,) if isinstance(wanted, str) else wanted
    if elems and all(isinstance(e, str) and e in wanted for e in elems):
        return YES if op != "!=" else NO
    return MAYBE


def _oif_match(op, right, oif: str, model: dict, tkey) -> str:
    """`oifname "docker0"` on the forward path, where the route decides the output interface. A name ending in an
    unescaped `*` is a prefix, as in nft."""
    if op not in ("==", "!=", "in"):
        return UNPARSED
    elems, why = _elements(right, model, tkey)
    if elems is None:
        return why
    if not elems or not all(isinstance(e, str) and "\\" not in e for e in elems):
        return UNPARSED
    hit = any(oif.startswith(e[:-1]) if e.endswith("*") else oif == e for e in elems)
    return YES if hit == (op != "!=") else NO


def _to_host(pkt: dict) -> "bool | None":
    """Whether the packet is addressed to this host where it is judged: on the input path and before DNAT yes, on the
    forward path after DNAT no; None where wallgap does not know."""
    if pkt.get("to_host") is not None:
        return pkt["to_host"]
    return {"input": True, "forward": False}.get(pkt["hook"])


def _daddrs(pkt: dict) -> "tuple | None":
    """The destination addresses a packet of this kind can have: the translated one after DNAT, the listener's own
    address, or any local address of this host (a packet from another host is addressed to one of them). None when
    wallgap does not know them."""
    if pkt.get("daddr") is not None:
        return (pkt["daddr"],)
    return pkt.get("local") or None


def _local_spans(pkt: dict) -> "tuple | None":
    """The local ranges (_local_nets) a packet of this kind can also be addressed to, as (first, last): a packet from
    another host to any of their addresses reaches a wildcard listener. Empty once the packet has one destination
    address; None when the ranges could not be read."""
    if pkt.get("daddr") is not None:
        return ()
    nets = pkt.get("local_nets", ())
    return None if nets is None else tuple((n[0], n[-1]) for n in nets)


def _span_hit(span: tuple, ranges: list) -> "bool | None":
    """Whether an address match's ranges hold every address of a local range (True), none of them (False), or only
    some (None)."""
    first, last = span
    parts = sorted((max(r[0], first), min(r[1], last)) for r in ranges
                   if r is not None and r[0].version == first.version and r[0] <= last and r[1] >= first)
    if not parts:
        return False
    reach = first
    for low, high in parts:
        if low > reach:
            return None
        if high >= last:
            return True
        reach = max(reach, high + 1)
    return None


def _over(hits: list) -> str:
    """One hit per possible destination address: YES when every one matches, NO when none does."""
    if not hits:
        return MAYBE
    return YES if all(hits) else NO if not any(hits) else MAYBE


def _addr_range(atom) -> "tuple | None":
    """An address value of nft JSON (an address, a prefix, a range, a set element) as (first, last), or None."""
    try:
        if isinstance(atom, str):
            net = ipaddress.ip_network(atom, strict=False)
            return net[0], net[-1]
        if isinstance(atom, dict) and len(atom) == 1:
            (kind, value), = atom.items()
            if kind == "prefix" and isinstance(value, dict) and isinstance(value.get("addr"), str) \
                    and type(value.get("len")) is int:
                net = ipaddress.ip_network(f"{value['addr']}/{value['len']}", strict=False)
                return net[0], net[-1]
            if kind == "range" and isinstance(value, list) and len(value) == 2 and all(isinstance(x, str) for x in value):
                first, last = ipaddress.ip_address(value[0]), ipaddress.ip_address(value[1])
                return (first, last) if first.version == last.version else None
            if kind == "elem" and isinstance(value, dict):
                return _addr_range(value.get("val"))
    except ValueError:
        return None
    return None


def _udp_wildcard(pkt: dict) -> bool:
    """A UDP datagram on the input path to a wildcard listener: it can also be a broadcast or multicast datagram, which
    no address in this host's LOCAL set names."""
    return pkt.get("proto") == "udp" and pkt.get("hook") == "input" and pkt.get("daddr") is None


def _rewrites_to(rule: dict, pkt: dict) -> bool:
    """A payload mangle that writes this packet's destination port, or a value wallgap cannot read: a packet sent to
    another port can be rewritten into this one and arrive untracked, whatever this rule matches on."""
    for item in rule.get("expr") or []:
        body = item.get("mangle") if isinstance(item, dict) and len(item) == 1 else None
        key = body.get("key") if isinstance(body, dict) else None
        payload = key.get("payload") if isinstance(key, dict) else None
        if isinstance(payload, dict) and payload.get("field") == "dport" and payload.get("protocol") in (pkt["proto"], "th"):
            value = body.get("value")
            if type(value) is not int or value == pkt["dport"]:
                return True
    return False


def _addr_match(op, right, pkt: dict, model: dict, tkey) -> str:
    """`ip daddr 172.17.0.2` and the like against every destination address the packet can have (_daddrs), and every
    local range it can be addressed to (_local_spans): a range counts as matched only when the rule names all of it,
    as missed only when it names none of it, and as maybe otherwise."""
    if op not in ("==", "!=", "in"):
        return UNPARSED
    cands, spans = _daddrs(pkt), _local_spans(pkt)
    if cands is None or spans is None:
        return MAYBE
    if isinstance(right, dict) and list(right) == ["prefix"]:
        elems = [right]
    else:
        elems, why = _elements(right, model, tkey)
        if elems is None:
            return why
    ranges = [_addr_range(a) for a in elems]
    if _udp_wildcard(pkt):
        cands = list(cands) + list(UDP_EXTRA_DADDRS[pkt["family"]])
    hits = []
    for a in cands:
        hit = any(r is not None and r[0].version == a.version and r[0] <= a <= r[1] for r in ranges)
        if not hit and None in ranges:
            return UNPARSED
        hits.append(hit == (op != "!="))
    partial = False
    for span in spans:
        cover = _span_hit(span, ranges)
        if cover is not True and None in ranges:
            return UNPARSED
        if cover is None:
            partial = True
        else:
            hits.append(cover == (op != "!="))
    return MAYBE if partial else _over(hits)


def _dependency(left, pkt: dict) -> str:
    """NO when the expression only exists for another protocol or family (nft adds that check itself)."""
    if not isinstance(left, dict) or len(left) != 1:
        return UNPARSED
    (kind, arg), = left.items()
    if kind == "payload" and isinstance(arg, dict):
        proto = arg.get("protocol")
        if proto in ("tcp", "udp") and proto != pkt["proto"]:
            return NO
        if proto in ("ip", "ip6") and (proto == "ip") != (pkt["family"] == 4):
            return NO
        if proto in OTHER_L4:
            return NO
    return YES


def _concat_match(op, parts, right, pkt: dict, model: dict, tkey) -> str:
    """`ip saddr . tcp dport @set`: each element is matched part by part, so only the ports the set names can match."""
    if not isinstance(parts, list) or not parts:
        return UNPARSED
    deps = [_dependency(part, pkt) for part in parts]
    if NO in deps:
        return NO
    if op not in ("==", "in"):
        return UNPARSED if UNPARSED in deps else MAYBE
    if isinstance(right, dict) and list(right) == ["concat"]:
        elems, why = [right], YES
    else:
        elems, why = _elements(right, model, tkey)
    if elems is None:
        return why
    best = NO
    for elem in elems:
        if isinstance(elem, dict) and list(elem) == ["elem"] and isinstance(elem["elem"], dict):
            elem = elem["elem"].get("val")
        if not (isinstance(elem, dict) and list(elem) == ["concat"] and isinstance(elem["concat"], list)
                and len(elem["concat"]) == len(parts)):
            return UNPARSED
        state = YES
        for part, value in zip(parts, elem["concat"]):
            state = _and(state, _match({"op": "==", "left": part, "right": value}, pkt, model, tkey))
        best = min(best, state, key=OR_ORDER.index)
        if best == YES:
            break
    return best


def _match(body, pkt: dict, model: dict, tkey) -> str:
    if not isinstance(body, dict):
        return UNPARSED
    op, left, right = body.get("op"), body.get("left"), body.get("right")
    if not isinstance(op, str) or not isinstance(left, dict) or len(left) != 1:
        return UNPARSED
    (kind, arg), = left.items()
    if kind == "concat":
        return _concat_match(op, arg, right, pkt, model, tkey)
    if kind in BINOPS:
        if not isinstance(arg, list) or not arg:
            return UNPARSED
        return NO if _dependency(arg[0], pkt) == NO else MAYBE
    if kind in CONDITION_ONLY:
        return MAYBE
    if not isinstance(arg, dict):
        return UNPARSED
    if kind == "payload":
        proto, field = arg.get("protocol"), arg.get("field")
        if not isinstance(field, str) or not isinstance(proto, str):
            return UNPARSED
        if proto in ("tcp", "udp", "th"):
            if proto != "th" and proto != pkt["proto"]:
                return NO
            return _compare(op, right, (pkt["dport"],), model, tkey) if field == "dport" else MAYBE
        if proto in ("ip", "ip6"):
            if (proto == "ip") != (pkt["family"] == 4):
                return NO
            if field == "protocol":
                return _compare(op, right, PROTO_VALUES[pkt["proto"]], model, tkey)
            if field == "nexthdr":
                l4 = _compare(op, right, PROTO_VALUES[pkt["proto"]], model, tkey)
                ext = [_compare(op, right, h, model, tkey) for h in IPV6_EXT_HEADERS]
                return l4 if all(e == l4 for e in ext) else MAYBE
            if field == "daddr":
                return _addr_match(op, right, pkt, model, tkey)
            return MAYBE
        if proto in OTHER_L4:
            return NO
        return MAYBE if proto in LINK_LAYER else UNPARSED
    if kind == "meta":
        key = arg.get("key")
        if not isinstance(key, str):
            return UNPARSED
        if key == "l4proto":
            return _compare(op, right, PROTO_VALUES[pkt["proto"]], model, tkey)
        if key == "nfproto":
            return _compare(op, right, NFPROTO_VALUES[pkt["family"]], model, tkey)
        if key == "protocol":
            return _compare(op, right, ETHERTYPE_VALUES[pkt["family"]], model, tkey)
        if key in ("iif", "iifname"):
            got = _flag_match(op, right, ("lo", *pkt.get("not_iif", ())), model, tkey)
            return {YES: NO, NO: YES}.get(got, got)
        if key in ("oif", "oifname") and pkt.get("oif") is not None:
            return _oif_match(op, right, pkt["oif"], model, tkey)
        return MAYBE if key in META_CONDITIONS else UNPARSED
    if kind == "ct":
        key, direction = arg.get("key"), arg.get("dir")
        if not isinstance(key, str):
            return UNPARSED
        if key == "state":
            return _compare(op, right, ("new",), model, tkey)
        if key == "status":
            got = _flag_match(op, right, "dnat", model, tkey)
            if got in (YES, NO) and not pkt["dnat"]:
                return {YES: NO, NO: YES}[got]
            return got
        if key == "proto-dst":
            if direction == "original":
                return _compare(op, right, (pkt["orig_dport"],), model, tkey)
            return MAYBE if direction == "reply" else UNPARSED
        return MAYBE if key in CT_CONDITIONS else UNPARSED
    if kind == "fib":
        flags = _flags(arg.get("flags"))
        if arg.get("result") == "type" and flags == ["daddr"] and right == "local" and op in ("==", "!="):
            to_host = _to_host(pkt)
            if to_host is None or _udp_wildcard(pkt):
                return MAYBE
            return YES if to_host == (op == "==") else NO
        return MAYBE
    return UNPARSED


def _vmap(body, pkt: dict, model: dict, tkey) -> list:
    if not isinstance(body, dict):
        return [(YES, ("unknown", "a verdict map wallgap does not read"), None)]
    key, data = body.get("key"), body.get("data")
    if isinstance(data, dict) and list(data) == ["set"] and isinstance(data["set"], list):
        pairs = data["set"]
    elif isinstance(data, str) and data.startswith("@"):
        found = model["sets"].get((tkey[0], tkey[1], data[1:]))
        if found is None or found["dynamic"] or found["elem"] is None:
            return [(UNPARSED, None, "a verdict map whose elements cannot be read")]
        pairs = found["elem"]
    else:
        return [(YES, ("unknown", "a verdict map wallgap does not read"), None)]
    out = []
    for pair in pairs:
        if not (isinstance(pair, list) and len(pair) == 2 and isinstance(pair[1], dict) and len(pair[1]) == 1):
            out.append((UNPARSED, None, "a verdict map element wallgap does not read"))
            return out
        state = _match({"op": "==", "left": key, "right": pair[0]}, pkt, model, tkey)
        if state == NO:
            continue
        (vkind, vbody), = pair[1].items()
        out.append((state, (vkind, vbody), "a verdict map key wallgap cannot evaluate" if state == UNPARSED else None))
        if state == YES:
            break
    return out


def _rule_effects(rule: dict, pkt: dict, model: dict, tkey, nat: bool) -> list:
    """(match state, verdict, why) in order; the first whose state is YES applies and ends the list. Empty when the rule
    cannot match this packet or has no verdict."""
    if rule.get("ipt") is not None:
        return _ipt_effects(rule["ipt"], pkt, nat)
    expr = rule["expr"]
    if expr is None:
        return [(YES, ("unknown", "a rule whose expressions wallgap cannot read"), None)]
    state, why = YES, None
    for item in expr:
        if not isinstance(item, dict) or len(item) != 1:
            return [(state, ("unknown", "an expression wallgap cannot read"), why)]
        (kind, body), = item.items()
        if kind == "match":
            got = _match(body, pkt, model, tkey)
            if got == UNPARSED and why is None:
                why = "a match wallgap cannot evaluate comes before the decision"
        elif kind == "xt":
            if isinstance(body, dict) and body.get("type") == "target":
                return [(state, ("unknown", "an iptables-nft target (xt) that nft cannot show"), why)]
            got = UNPARSED
            if why is None:
                why = "an iptables-nft match (xt) that nft cannot show comes before the decision"
        elif kind in MATCH_STATEMENTS:
            got = MAYBE
        elif kind in NO_EFFECT:
            continue
        elif kind in VERDICTS:
            return [(state, (kind, body), why)]
        elif kind == "vmap":
            return [(_and(state, s), v, why or w) for s, v, w in _vmap(body, pkt, model, tkey)]
        elif kind in NAT_STATEMENTS:
            if not nat:
                return [(state, ("unknown", f"a {kind} statement outside a NAT chain"), why)]
            if kind in ("dnat", "redirect"):
                return [(state, (REWRITE, _nft_dnat_to(body) if kind == "dnat" else None), why)]
            continue
        else:
            return [(state, ("unknown", f"the statement '{sanitize(kind, 40)}' is not read by wallgap"), why)]
        state = _and(state, got)
        if state == NO:
            return []
    return []


def _entry(chain: dict, rule: "dict | None" = None, policy: bool = False, reason: "str | None" = None) -> dict:
    fam, table, name = chain["key"]
    backend = (rule or {}).get("backend") or chain.get("backend", "nft")
    return {"backend": backend, "family": fam, "table": table, "chain": name,
            "rule": None if rule is None else rule["handle"], "policy": policy,
            "comment": None if rule is None else rule["comment"], "reason": reason}


class _Entries(list):
    """The entries behind one outcome. `cut` is True once _add left one out (it keeps at most ENTRIES_SHOWN), so no
    reader takes the list for complete."""
    cut = False


def _entries(src, cut: bool = False) -> "_Entries":
    """A copy of a list of entries that keeps its cut mark."""
    out = _Entries(src)
    out.cut = bool(cut or getattr(src, "cut", False))
    return out


def _tagged(entries) -> "_Entries":
    """Accept entries marked as reached through a rule that names a port (no catch-all), keeping the cut mark."""
    return _entries([dict(e, via_port=True) for e in entries], getattr(entries, "cut", False))


def _add(out: dict, kind: str, entry: dict) -> None:
    got = out.get(kind)
    if got is None:
        got = out[kind] = _Entries()
    if entry in got:
        return
    if len(got) < ENTRIES_SHOWN:
        got.append(entry)
    else:
        got.cut = True


def _merge(out: dict, more: dict, skip=()) -> None:
    for kind, entries in more.items():
        if kind not in skip:
            for entry in entries:
                _add(out, kind, entry)
            if getattr(entries, "cut", False):
                out[kind].cut = True


def _verdict(vkind, vbody, chain: dict, rule: dict, model: dict, pkt: dict, ctx: dict, stack: list):
    """The outcomes a verdict adds, and whether the walk goes on in this chain afterwards."""
    here = _entry(chain, rule)
    if vkind == "accept":
        return {ACCEPT: [here]}, False
    if vkind in ("drop", "reject"):
        return {DROP: [here]}, False
    if vkind == "return":
        return {NEXT: [here]}, False
    if vkind == "continue":
        return {}, True
    if vkind == REWRITE:
        return {REWRITE: [dict(here, to=vbody)]}, False
    if vkind in ("jump", "goto"):
        target = vbody.get("target") if isinstance(vbody, dict) else None
        if not isinstance(target, str):
            return {UNKNOWN: [_entry(chain, rule, reason=f"a {vkind} without a readable target")]}, False
        sub = _chain_outcomes(model, (chain["key"][0], chain["key"][1], target), pkt, ctx, stack)
        if ACCEPT in sub and _names_port(rule):
            sub = dict(sub, **{ACCEPT: _tagged(sub[ACCEPT])})
        if vkind == "goto":
            return sub, False
        return {k: v for k, v in sub.items() if k != NEXT}, NEXT in sub
    if vkind == "unknown":
        return {UNKNOWN: [_entry(chain, rule, reason=vbody)]}, False
    return {UNKNOWN: [_entry(chain, rule, reason=f"the verdict '{sanitize(vkind, 40)}' hands the packet elsewhere")]}, False


def _chain_outcomes(model: dict, ckey, pkt: dict, ctx: dict, stack: list) -> dict:
    """Every outcome a packet of this kind can have in this chain: accept, drop, next (back to the caller), rewrite
    (NAT) or unknown, each with the rules that give it."""
    if ckey in ctx["memo"]:
        return ctx["memo"][ckey]
    chain = model["chains"].get(ckey)
    if chain is None:
        return {UNKNOWN: [{"backend": "nft", "family": ckey[0], "table": ckey[1], "chain": sanitize(ckey[2], 80),
                           "rule": None, "policy": False, "comment": None,
                           "reason": "a jump to a chain that is not in the ruleset"}]}
    if ckey in stack:
        return {UNKNOWN: [_entry(chain, reason="a jump cycle")]}
    if len(stack) >= JUMP_DEPTH:
        return {UNKNOWN: [_entry(chain, reason=f"jumps nested deeper than {JUMP_DEPTH}")]}
    out, spared = {}, False
    stack.append(ckey)
    try:
        for rule in chain["rules"]:
            ctx["steps"] += 1
            if ctx["steps"] > ctx["budget"]:
                raise _Budget
            if ctx["steps"] % 1024 == 0 and ctx["deadline"] is not None and time.monotonic() >= ctx["deadline"]:
                raise _Deadline
            ended = False
            effects = _rule_effects(rule, pkt, model, ckey[:2], ctx["nat"])
            if not effects and not spared:
                spared = _spares_port(rule, pkt, model, ckey[:2])
            for state, verdict, why in effects:
                if state == UNPARSED:
                    _add(out, UNKNOWN, _entry(chain, rule, reason=why))
                    continue
                kinds, goes_on = _verdict(verdict[0], verdict[1], chain, rule, model, pkt, ctx, stack)
                if spared and ACCEPT in kinds:
                    kinds = dict(kinds, **{ACCEPT: _tagged(kinds[ACCEPT])})
                _merge(out, kinds)
                if state == YES:
                    ended = not goes_on
                    break
            if ended:
                break
        else:
            _add(out, NEXT, _entry(chain, reason="end of chain"))
    finally:
        stack.pop()
    ctx["memo"][ckey] = out
    return out


def _base_outcomes(model: dict, chain: dict, pkt: dict, ctx: dict) -> dict:
    out = {k: _entries(v) for k, v in _chain_outcomes(model, chain["key"], pkt, ctx, []).items()}
    if NEXT in out:
        del out[NEXT]
        policy = chain["policy"]
        kind = ACCEPT if policy == "accept" else DROP if policy == "drop" else UNKNOWN
        _add(out, kind, _entry(chain, policy=True, reason=None if policy else "a base chain without a readable policy"))
    return out


def _prio_key(chain: dict):
    prio = chain["prio"]
    return (0, prio, chain["key"]) if type(prio) is int else (1, 0, chain["key"])


def _active(model: dict, chain: dict) -> bool:
    return chain["hook"] is not None and not model["tables"][chain["key"][:2]]["dormant"]


def _combine(sets: list) -> "tuple[str, list]":
    """Base chains on one hook: a drop in any chain is final, an accept ends only its own chain, so allow needs every
    chain to accept."""
    if not sets:
        return "allow", [{"backend": "nft", "family": None, "table": None, "chain": None, "rule": None, "policy": True,
                          "comment": None, "reason": "no base chain on this hook, so the kernel accepts"}]
    for s in sets:
        if set(s) == {DROP}:
            return "deny", s[DROP]
    possible = {}
    for s in sets:
        _merge(possible, s, skip=(ACCEPT,))
    if all(ACCEPT in s for s in sets):
        for s in sets:
            _merge(possible, {ACCEPT: s[ACCEPT]})
    if UNKNOWN in possible:
        return "unknown", possible[UNKNOWN]
    if set(possible) == {ACCEPT}:
        return "allow", possible[ACCEPT]
    if set(possible) == {DROP}:
        return "deny", possible[DROP]
    return "conditional", possible.get(ACCEPT, []) + possible.get(DROP, [])


def _view(pkt: dict, chain: dict) -> dict:
    """The packet as a chain on another hook sees it. Ingress, and prerouting before the DNAT priority (raw, mangle),
    come before the translation: they see the published port and a local address, not the container's. After it,
    prerouting sees the translated packet, which is not addressed to this host on the forward path."""
    hook, prio = chain["hook"], chain["prio"]
    if hook == "ingress" or (hook == "prerouting" and not (type(prio) is int and prio >= NAT_DST_PRIO)):
        if pkt.get("dnat"):
            return dict(pkt, hook=hook, dport=pkt["orig_dport"], daddr=None, dnat=False, oif=None, to_host=True)
        return dict(pkt, hook=hook, to_host=_to_host(pkt) if pkt["hook"] == "input" else pkt.get("to_host"))
    if hook == "prerouting":
        return dict(pkt, hook=hook, to_host=_to_host(pkt))
    return dict(pkt, hook=hook)


def _side_hooks(model: dict, pkt: dict, ctx: dict) -> "tuple[list, list]":
    """Hooks the engine does not model: filter chains on prerouting or ingress, netdev and bridge chains. A rule there
    that could drop the packet is listed. On the input path, a NAT rule that could rewrite the port is listed too."""
    loose, rewrites = [], []
    families = FILTER_FAMILIES[pkt["family"]]
    for chain in sorted((c for c in model["chains"].values() if _active(model, c)), key=_prio_key):
        fam, hook, ctype = chain["key"][0], chain["hook"], chain["type"]
        side = _view(pkt, chain)
        if (fam in families and ctype == "filter" and hook in ("prerouting", "ingress")) or \
                (fam in ("netdev", "bridge") and hook in ("ingress", "prerouting", "input", "forward")):
            sub = dict(ctx, memo={}, nat=False)
            got = _base_outcomes(model, chain, side, sub)
            ctx["steps"] = sub["steps"]
            for kind in (DROP, UNKNOWN):
                for entry in got.get(kind, []):
                    loose.append(dict(entry, reason=f"a hook wallgap does not model ({hook}) could drop this port"))
        elif pkt["hook"] == "input" and not pkt["dnat"] and fam in families and ctype == "nat" and hook == "prerouting":
            sub = dict(ctx, memo={}, nat=True)
            got = _chain_outcomes(model, chain["key"], side, sub, [])
            ctx["steps"] = sub["steps"]
            for kind in (REWRITE, UNKNOWN):
                for entry in got.get(kind, []):
                    rewrites.append(dict(entry, reason="a NAT rule could rewrite this port before the input path"))
    return loose[:ENTRIES_SHOWN], rewrites[:ENTRIES_SHOWN]


UNTRACK_NOTE = "a notrack or a packet rewrite on the prerouting path could change how the rules see this packet"


def _untrack_state(rule: dict, pkt: dict, model: dict, tkey) -> "str | None":
    """The match state under which a prerouting rule stops connection tracking for this packet or rewrites its header
    (nft notrack or a payload mangle; iptables NOTRACK or CT --notrack), or None when it cannot. An untracked packet
    matches ct state untracked instead of new, so the input rules may decide differently than the engine assumes. A
    rule, a part of a rule or a verdict map that wallgap cannot read, or a target it does not know, counts as one that
    could."""
    ipt = rule.get("ipt")
    if ipt is not None:
        target = ipt["target"]
        unread = ipt["stop"] is not None or (target is not None and target[0] == "other")
        if not unread and not (target and target[0] == "continue" and len(target) > 2 and target[2]):
            return None
        state = YES
        for cond in ipt["conds"]:
            state = _and(state, _ipt_cond(cond, pkt))
            if state == NO:
                return None
        return _and(state, MAYBE) if unread else state
    if rule["expr"] is None:
        return MAYBE
    if _rewrites_to(rule, pkt):
        return MAYBE
    state = YES
    for item in rule["expr"]:
        if not isinstance(item, dict) or len(item) != 1:
            return _and(state, MAYBE)
        (kind, body), = item.items()
        if kind == "notrack" or (kind == "mangle" and isinstance(body, dict) and isinstance(body.get("key"), dict)
                                 and "payload" in body["key"]):
            return state
        if kind == "xt" and isinstance(body, dict) and body.get("type") == "target":
            return None if body.get("name") in NON_TERMINAL - {"CT", "NOTRACK"} else _and(state, MAYBE)
        if kind == "match":
            state = _and(state, _match(body, pkt, model, tkey))
        elif kind in MATCH_STATEMENTS or kind == "xt":
            state = _and(state, MAYBE)
        elif kind == "vmap":
            return _and(state, MAYBE) if _vmap_unread(body, pkt, model, tkey) else None
        elif kind in ("jump", "goto"):
            return _and(state, MAYBE) if _jump_name((kind, body)) is None else None
        elif kind in VERDICTS or kind in NAT_STATEMENTS:
            return None
        elif kind not in NO_EFFECT:
            return _and(state, MAYBE)
        if state == NO:
            return None
    return None


def _jump_name(verdict) -> "str | None":
    if verdict is not None and verdict[0] in ("jump", "goto") and isinstance(verdict[1], dict):
        target = verdict[1].get("target")
        return target if isinstance(target, str) else None
    return None


def _vmap_unread(body, pkt: dict, model: dict, tkey) -> bool:
    """Whether a part of a verdict map that could apply to this packet cannot be read (its elements, a verdict or a
    jump target)."""
    for _state, verdict, _why in _vmap(body, pkt, model, tkey):
        if verdict is None or verdict[0] == "unknown" or (verdict[0] in ("jump", "goto") and _jump_name(verdict) is None):
            return True
    return False


def _jump_targets(rule: dict, pkt: dict, model: dict, tkey) -> list:
    """The chains a prerouting rule can jump or go to for this packet, read as the main walk reads them: its own jump
    or goto, or those of its verdict map. A rule that cannot match this packet jumps nowhere."""
    names = (_jump_name(verdict) for _state, verdict, _why in _rule_effects(rule, pkt, model, tkey, False))
    return [name for name in names if name is not None]


def _untrack_entries(model: dict, pkt: dict, ctx: dict) -> list:
    """The prerouting rules (base chains and every chain they jump to) that could stop connection tracking for this
    packet or rewrite it. The engine judges a new, tracked packet, so such a rule makes allow and deny uncertain."""
    out, seen = [], set()
    families = FILTER_FAMILIES[pkt["family"]]
    todo = [(c, _view(pkt, c)) for c in sorted(model["chains"].values(), key=_prio_key)
            if _active(model, c) and c["key"][0] in families and c["hook"] == "prerouting" and c["type"] == "filter"]
    while todo:
        chain, side = todo.pop(0)
        if chain["key"] in seen:
            continue
        seen.add(chain["key"])
        for rule in chain["rules"]:
            ctx["steps"] += 1
            if ctx["steps"] > ctx["budget"]:
                raise _Budget
            if _untrack_state(rule, side, model, chain["key"][:2]) is not None:
                out.append(_entry(chain, rule, reason=UNTRACK_NOTE))
            for name in _jump_targets(rule, side, model, chain["key"][:2]):
                target = model["chains"].get(chain["key"][:2] + (name,))
                if target is not None:
                    todo.append((target, side))
    return out[:ENTRIES_SHOWN]


def judge(model: dict, pkt: dict, budget: int = STEP_BUDGET, deadline_at: "float | None" = None) -> dict:
    """The verdict for one kind of packet: allow, deny, conditional (it depends on the source, an interface, a set
    filled at run time, a rate, or a hook wallgap does not model) or unknown (something wallgap cannot evaluate comes
    before the decision, or the step budget or the run's deadline ran out). Unknown is never turned into allow or
    deny. rules_verdict is the base chains' own answer, before the not-modelled hooks and NAT rewrites are weighed;
    untranslated_verdict weighs everything but the NAT rewrites (the packets no NAT rule translates)."""
    if model["broken"]:
        return {"verdict": "unknown", "decided_by": [], "notes": [model["broken"]], "not_modelled": []}
    if model["truncated"]:
        return {"verdict": "unknown", "decided_by": [], "notes": [f"the ruleset has more than {RULE_CAP} rules"],
                "not_modelled": []}
    if model["blind"].get(pkt["family"]):
        return {"verdict": "unknown", "decided_by": [], "notes": [model["blind"][pkt["family"]]], "not_modelled": []}
    stopped = {"verdict": "unknown", "decided_by": [], "notes": ["stopped at the run's deadline"], "not_modelled": []}
    if deadline_at is not None and time.monotonic() >= deadline_at:
        return stopped
    ctx = {"steps": 0, "budget": budget, "memo": {}, "nat": False, "deadline": deadline_at}
    try:
        families = FILTER_FAMILIES[pkt["family"]]
        bases = sorted((c for c in model["chains"].values() if _active(model, c) and c["hook"] == pkt["hook"]
                        and c["type"] == "filter" and c["key"][0] in families), key=_prio_key)
        verdict, decided = _combine([_base_outcomes(model, c, pkt, ctx) for c in bases])
        loose, rewrites = _side_hooks(model, pkt, ctx)
        untracked = _untrack_entries(model, pkt, ctx)
    except _Budget:
        return {"verdict": "unknown", "decided_by": [], "notes": [f"the step budget of {budget} rule visits ran out"],
                "not_modelled": []}
    except _Deadline:
        return stopped
    except RecursionError:
        return {"verdict": "unknown", "decided_by": [], "notes": ["the ruleset is nested too deeply"],
                "not_modelled": []}
    notes, rules_verdict = [], verdict
    if loose and verdict == "allow":
        verdict = "conditional"
        notes.append("a hook wallgap does not model could drop this port")
    if rewrites and verdict in ("allow", "deny"):
        verdict = "conditional"
        notes.append("a NAT rule could rewrite this port")
    if untracked and verdict in ("allow", "deny"):
        verdict = "conditional"
        notes.append(UNTRACK_NOTE)
    untranslated = "conditional" if (loose and rules_verdict == "allow") or (
        untracked and rules_verdict in ("allow", "deny")) else rules_verdict
    return {"verdict": verdict, "decided_by": decided, "notes": notes, "not_modelled": loose + rewrites + untracked,
            "rules_verdict": rules_verdict, "untranslated_verdict": untranslated,
            "decided_cut": getattr(decided, "cut", False)}


VERSION_CAP = 4096
VERSION_TIMEOUT_S = 2.0
_TOOL_VERSION = re.compile(r"[A-Za-z0-9_.+-]{1,40} v[0-9][0-9A-Za-z.+-]{0,30}(?: [(][A-Za-z0-9_ .+#-]{1,40}[)])?")


def tool_version(path, deadline_at: float, run=run_reader) -> "str | None":
    """The first line of `path --version` when it reads exactly like "name vX.Y.Z (note)", else None. For the report's
    environment only: it runs a binary a reader has already trusted and run, and a failure here never changes a
    reader's status or the exit code."""
    try:
        got = run([path, "--version"], VERSION_CAP, min(deadline_at, time.monotonic() + VERSION_TIMEOUT_S))
    except OSError:
        return None
    lines = got["out"].decode("ascii", "replace").splitlines() if got["status"] == "ok" else []
    found = _TOOL_VERSION.fullmatch(lines[0].strip()) if lines else None
    return found.group(0) if found else None


def read_nft(deadline_at: float, euid: "int | None" = None, resolve=resolve_binary, run=run_reader) -> dict:
    """`nft -j list ruleset` through the safe runner. Not root, a missing nft and an untrusted binary are never ok:
    no sight of the rules is not the same as no rules."""
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid != 0:
        return {"status": "unchecked", "note": "not root: nft needs root to read the ruleset", "model": None}
    path, status, note = resolve("nft")
    if path is None:
        return {"status": "unchecked" if status == "failed" else status, "note": note, "model": None}
    got = run([path, "-j", "list", "ruleset"], NFT_CAP, deadline_at)
    if got["status"] != "ok":
        return {"status": got["status"], "note": "; ".join(x for x in (got["note"], got["err"]) if x), "model": None}
    try:
        model = build_model(parse_nft_json(got["out"]))
    except NftError as e:
        return {"status": "failed", "note": str(e), "model": None}
    status, notes = "ok", []
    if model["broken"]:
        status = "failed"
        notes.append(model["broken"])
    if model["truncated"]:
        status = min(status, "truncated", key=WORST.index)
        notes.append(f"more than {RULE_CAP} rules; the rest were not read")
    if model["bad"]:
        status = min(status, "partial", key=WORST.index)
        notes.append(f"{plural(model['bad'], 'entry', 'entries')} in a shape wallgap does not read")
    if model["xt_tables"]:
        xt = len(model["xt_tables"])
        notes.append(f"{plural(xt, 'table')} {'holds' if xt == 1 else 'hold'} iptables-nft extensions (xt); a rule with one is read "
                     "from iptables-nft-save, or judged unknown")
    return {"status": status, "note": "; ".join(notes), "model": model, "version": tool_version(path, deadline_at, run)}


SAVE_CAP = 16 * 1024 * 1024
NAMES_CAP = 64 * 1024
SAVE_TOOLS = {4: ("iptables-nft-save", "iptables-legacy-save", "ip_tables_names"),
              6: ("ip6tables-nft-save", "ip6tables-legacy-save", "ip6_tables_names")}
SAVE_FAMILY = {4: "ip", 6: "ip6"}
LEGACY_FAMILY = {4: "ip-legacy", 6: "ip6-legacy"}
LEGACY_HOOKS = {
    "raw": {"PREROUTING": ("prerouting", "filter", -300), "OUTPUT": ("output", "filter", -300)},
    "mangle": {"PREROUTING": ("prerouting", "filter", -150), "INPUT": ("input", "filter", -150),
               "FORWARD": ("forward", "filter", -150), "OUTPUT": ("output", "route", -150),
               "POSTROUTING": ("postrouting", "filter", -150)},
    "nat": {"PREROUTING": ("prerouting", "nat", -100), "INPUT": ("input", "nat", 100),
            "OUTPUT": ("output", "nat", -100), "POSTROUTING": ("postrouting", "nat", 100)},
    "filter": {"INPUT": ("input", "filter", 0), "FORWARD": ("forward", "filter", 0),
               "OUTPUT": ("output", "filter", 0)},
    "security": {"INPUT": ("input", "filter", 50), "FORWARD": ("forward", "filter", 50),
                 "OUTPUT": ("output", "filter", 50)},
}
IPT_STATUS_ORDER = ("failed", "untrusted-binary", "unchecked", "truncated", "partial", "ok", "not-applicable")
GENERAL_OPTIONS = {"-p": 1, "--protocol": 1, "-s": 1, "--source": 1, "-d": 1, "--destination": 1, "-i": 1,
                   "--in-interface": 1, "-o": 1, "--out-interface": 1, "-f": 0, "--fragment": 0}
_PORT_OPTIONS = {"--dport": 1, "--destination-port": 1, "--sport": 1, "--source-port": 1}
MATCH_OPTIONS = {
    "tcp": dict(_PORT_OPTIONS, **{"--tcp-flags": 2, "--syn": 0, "--tcp-option": 1}),
    "udp": dict(_PORT_OPTIONS),
    "multiport": {"--dports": 1, "--destination-ports": 1, "--sports": 1, "--source-ports": 1, "--ports": 1},
    "conntrack": {o: 1 for o in ("--ctstate", "--ctproto", "--ctorigsrc", "--ctorigdst", "--ctreplsrc", "--ctrepldst",
                                 "--ctorigsrcport", "--ctorigdstport", "--ctreplsrcport", "--ctrepldstport",
                                 "--ctstatus", "--ctexpire", "--ctdir")},
    "state": {"--state": 1},
    "comment": {"--comment": 1},
    "addrtype": {"--src-type": 1, "--dst-type": 1, "--limit-iface-in": 0, "--limit-iface-out": 0},
    "limit": {"--limit": 1, "--limit-burst": 1},
    "hashlimit": dict({o: 1 for o in ("--hashlimit", "--hashlimit-upto", "--hashlimit-above", "--hashlimit-burst",
                                      "--hashlimit-mode", "--hashlimit-name", "--hashlimit-htable-size",
                                      "--hashlimit-htable-max", "--hashlimit-htable-gcinterval",
                                      "--hashlimit-htable-expire", "--hashlimit-srcmask", "--hashlimit-dstmask",
                                      "--hashlimit-rate-interval")}, **{"--hashlimit-rate-match": 0}),
    "recent": {"--set": 0, "--rcheck": 0, "--update": 0, "--remove": 0, "--name": 1, "--rsource": 0, "--rdest": 0,
               "--mask": 1, "--seconds": 1, "--reap": 0, "--hitcount": 1, "--rttl": 0},
    "set": {"--match-set": 2, "--return-nomatch": 0, "--update-counters": 0, "--update-subcounters": 0,
            "--packets-eq": 1, "--packets-lt": 1, "--packets-gt": 1, "--bytes-eq": 1, "--bytes-lt": 1,
            "--bytes-gt": 1},
    "mark": {"--mark": 1},
    "connmark": {"--mark": 1},
    "mac": {"--mac-source": 1},
    "iprange": {"--src-range": 1, "--dst-range": 1},
    "length": {"--length": 1},
    "ttl": {"--ttl-eq": 1, "--ttl-gt": 1, "--ttl-lt": 1},
    "hl": {"--hl-eq": 1, "--hl-gt": 1, "--hl-lt": 1},
    "connlimit": {"--connlimit-upto": 1, "--connlimit-above": 1, "--connlimit-mask": 1, "--connlimit-saddr": 0,
                  "--connlimit-daddr": 0},
    "pkttype": {"--pkt-type": 1},
    "physdev": {"--physdev-in": 1, "--physdev-out": 1, "--physdev-is-in": 0, "--physdev-is-out": 0,
                "--physdev-is-bridged": 0},
    "time": {"--datestart": 1, "--datestop": 1, "--timestart": 1, "--timestop": 1, "--monthdays": 1,
             "--weekdays": 1, "--kerneltz": 0, "--contiguous": 0},
    "statistic": {"--mode": 1, "--probability": 1, "--every": 1, "--packet": 1},
    "string": {"--algo": 1, "--from": 1, "--to": 1, "--string": 1, "--hex-string": 1, "--icase": 0},
    "helper": {"--helper": 1},
    "dscp": {"--dscp": 1, "--dscp-class": 1},
    "tos": {"--tos": 1},
    "devgroup": {"--src-group": 1, "--dst-group": 1},
    "cpu": {"--cpu": 1},
    "quota": {"--quota": 1},
    "connbytes": {"--connbytes": 1, "--connbytes-dir": 1, "--connbytes-mode": 1},
    "icmp": {"--icmp-type": 1},
    "icmp6": {"--icmpv6-type": 1},
}
STANDARD_TARGETS = {"ACCEPT": "accept", "DROP": "drop", "RETURN": "return", "QUEUE": "queue", "REJECT": "reject",
                    "NFQUEUE": "queue"}
REWRITE_TARGETS = frozenset(("DNAT", "REDIRECT", "NETMAP"))
SOURCE_NAT_TARGETS = frozenset(("SNAT", "MASQUERADE"))
NON_TERMINAL = frozenset(("LOG", "NFLOG", "ULOG", "MARK", "CONNMARK", "CT", "NOTRACK", "TRACE", "TCPMSS", "CLASSIFY",
                          "DSCP", "TOS", "TTL", "HL", "SET", "AUDIT", "CHECKSUM", "CONNSECMARK", "SECMARK",
                          "IDLETIMER", "LED", "RATEEST", "TEE"))
CT_STATES = {"NEW": YES, "ESTABLISHED": NO, "RELATED": NO, "INVALID": NO, "UNTRACKED": NO, "SNAT": MAYBE}
_SAVE_LEX = re.compile(r'(\n)|([ \t]+)|((?<![^\n])#[^\n]*)|((?:[^\s"\\]|\\.|"(?:[^"\\]|\\.)*")+)|(.)', re.S)
_UNQUOTE = re.compile(r'\\(.)|"', re.S)
_INCOMPATIBLE = re.compile(r"# Table `([^']*)' is incompatible")
_PORT_RANGE = re.compile(r"([0-9]{0,5})(?::([0-9]{0,5}))?")


class SaveError(ValueError):
    """iptables-save output that cannot be read as a whole."""


def _unquote(token: str) -> str:
    return _UNQUOTE.sub(lambda m: "" if m.group(1) is None else m.group(1), token)


def save_lines(text: str) -> list:
    """iptables-save output as lines of tokens. A quoted value may hold spaces, escaped quotes and even a line break
    (a rule comment with a newline is printed raw inside its quotes), so the text is read as one stream and a line
    ends only at a newline outside quotes: a comment can never start a rule of its own, and text inside quotes never
    becomes an option. A line starting with '#' is kept whole as ('#', text)."""
    lines, cur = [], []
    for m in _SAVE_LEX.finditer(text):
        newline, _space, remark, token, stray = m.groups()
        if newline is not None:
            if cur:
                lines.append(cur)
                cur = []
        elif remark is not None:
            lines.append(("#", remark))
        elif token is not None:
            cur.append(_unquote(token))
        elif stray is not None:
            raise SaveError(f"an unterminated quote or a stray character on line {text.count(chr(10), 0, m.start()) + 1}")
    if cur:
        lines.append(cur)
    return lines


def parse_save(data: bytes) -> dict:
    """Tables, chains and rule tokens from iptables-save. Anything outside the known line shapes refuses the whole
    output: a reader that half-understands a dump would judge rules it has not read."""
    doc = {"tables": {}, "incompatible": [], "legacy_warning": False}
    table = None
    for line in save_lines(data.decode("utf-8", "backslashreplace")):
        if isinstance(line, tuple):
            found = _INCOMPATIBLE.match(line[1])
            if found:
                doc["incompatible"].append(found.group(1))
            elif "iptables-legacy tables present" in line[1]:
                doc["legacy_warning"] = True
            continue
        head = line[0]
        if table is None:
            if len(line) == 1 and head.startswith("*") and len(head) > 1:
                if head[1:] in doc["tables"]:
                    raise SaveError(f"the table '{sanitize(head[1:], 40)}' is listed twice")
                table = doc["tables"][head[1:]] = {}
                continue
            raise SaveError("a line outside a table")
        if line == ["COMMIT"]:
            table = None
        elif head.startswith(":") and len(head) > 1 and len(line) == 3:
            if head[1:] in table or line[1] not in ("ACCEPT", "DROP", "-"):
                raise SaveError(f"the chain '{sanitize(head[1:], 40)}' is listed twice or has an unreadable policy")
            table[head[1:]] = {"policy": line[1], "rules": []}
        elif head == "-A" and len(line) >= 2:
            chain = table.get(line[1])
            if chain is None:
                raise SaveError(f"a rule for the chain '{sanitize(line[1], 40)}', which is not declared")
            chain["rules"].append(line[2:])
        else:
            raise SaveError("a line wallgap does not read")
    if table is not None:
        raise SaveError("the last table has no COMMIT (the output was cut short)")
    return doc


def _ports(text: str) -> "list | None":
    """'22', '1000:2000', ':1023', '1024:' and comma lists of them; None when any part is not a port or range."""
    out = []
    for part in text.split(","):
        found = _PORT_RANGE.fullmatch(part)
        if not found or not part or part == ":":
            return None
        low, high = found.group(1), found.group(2)
        a = int(low) if low else 0
        b = a if high is None else (int(high) if high else 65535)
        if high is None and not low or a > 65535 or b > 65535 or a > b:
            return None
        out.append((a, b))
    return out


def _general_cond(option: str, neg: bool, value: str):
    if option in ("-p", "--protocol"):
        return ("proto", neg, value)
    if option in ("-i", "--in-interface"):
        return ("iface", neg, value)
    if option in ("-s", "--source", "-d", "--destination") and value in ("0.0.0.0/0", "::/0"):
        return ("const", NO if neg else YES)
    if option in ("-d", "--destination"):
        try:
            return ("daddr", neg, ipaddress.ip_network(value, strict=False))
        except ValueError:
            return ("unparsed", "an address wallgap cannot read")
    if option in ("-o", "--out-interface"):
        return ("const", NO if neg else YES) if value == "+" else ("oface", neg, value)
    return ("maybe",)


def _match_cond(match: str, option: str, neg: bool, values: list):
    if match in ("tcp", "udp") and option in ("--dport", "--destination-port") or \
            match == "multiport" and option in ("--dports", "--destination-ports", "--ports"):
        ports = _ports(values[0])
        if ports is None or match in ("tcp", "udp") and "," in values[0]:
            return ("unparsed", "a port wallgap cannot read")
        return ("ports" if option == "--ports" else "dport", neg, ports)
    if match == "conntrack" and option == "--ctstate" or match == "state" and option == "--state":
        return ("ctstate", neg, values[0].split(","))
    if match == "conntrack" and option == "--ctorigdstport":
        ports = _ports(values[0])
        if ports is None or "," in values[0]:
            return ("unparsed", "a port wallgap cannot read")
        return ("origdport", neg, ports)
    if match == "conntrack" and option == "--ctproto":
        return ("proto", neg, values[0])
    if match == "conntrack" and option == "--ctdir":
        return ("ctdir", neg, values[0])
    if match == "addrtype" and option == "--dst-type":
        return ("dsttype", neg, values[0].split(","))
    if match == "comment":
        return None
    return ("maybe",)


def _dnat_address(addr: str, port) -> "tuple | None":
    """(address, port or None) when the DNAT target names one address and at most one port; None otherwise (a range,
    a map, a name), so the forward path is unknown rather than guessed."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if port is not None and not (type(port) is int and 1 <= port <= 65535):
        return None
    return str(ip), port


def _dnat_to(options: list) -> "tuple | None":
    """iptables-save's `--to-destination 172.17.0.2:80` (or `[2001:db8::2]:80`, or an address alone)."""
    if len(options) != 2 or options[0] != "--to-destination":
        return None
    value = options[1]
    found = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::([0-9]{1,5}))?", value) or \
        re.fullmatch(r"([0-9.]+)(?::([0-9]{1,5}))?", value) or re.fullmatch(r"([0-9A-Fa-f:]*:[0-9A-Fa-f:.]*)()", value)
    if found is None:
        return None
    return _dnat_address(found[1], int(found[2]) if found[2] else None)


def _nft_dnat_to(body) -> "tuple | None":
    """nft JSON's `{"dnat": {"addr": "172.17.0.2", "port": 80}}`."""
    if not isinstance(body, dict) or not isinstance(body.get("addr"), str) or set(body) - {"addr", "port", "family"}:
        return None
    return _dnat_address(body["addr"], body.get("port"))


def parse_ipt_rule(tokens: list, chains) -> dict:
    """One rule's tokens (after `-A CHAIN`) as conditions and a target. iptables-save prints the general options
    first, then each match with its options, then the target with its own options. A match or option wallgap does not
    know stops the reading there: the rest of the rule is unknown, never skipped."""
    conds, target, comment, stop = [], None, None, None
    i, n, match, neg, implicit = 0, len(tokens), None, False, None
    while i < n:
        tok = tokens[i]
        if tok == "!":
            if neg:
                stop = "a doubled '!'"
                break
            neg = True
            i += 1
            continue
        if tok in ("-j", "--jump", "-g", "--goto"):
            if neg or i + 1 >= n or tok in ("-g", "--goto") and i + 2 != n:
                stop = "a target wallgap cannot read"
                break
            name = tokens[i + 1]
            if tok in ("-g", "--goto"):
                target = ("goto", name)
            elif name in ("ACCEPT", "DROP", "RETURN", "QUEUE"):
                target = (STANDARD_TARGETS[name],)
            elif name in chains:
                target = ("jump", name)
            elif name in STANDARD_TARGETS:
                target = (STANDARD_TARGETS[name],)
            elif name in REWRITE_TARGETS:
                target = ("rewrite", name, _dnat_to(tokens[i + 2:]) if name == "DNAT" else None)
            elif name in SOURCE_NAT_TARGETS:
                target = ("source-nat", name)
            elif name in NON_TERMINAL:
                target = ("continue", name, name == "NOTRACK" or (name == "CT" and "--notrack" in tokens[i + 2:]))
            else:
                target = ("other", name)
            break
        if tok in ("-m", "--match"):
            if neg or i + 1 >= n:
                stop = "a match wallgap cannot read"
                break
            match = tokens[i + 1]
            if match not in MATCH_OPTIONS:
                stop = f"the match '{sanitize(match, 40)}' is not read by wallgap"
                break
            if match in ("tcp", "udp"):
                conds.append(("l4", match))
            i += 2
            continue
        if tok in GENERAL_OPTIONS:
            arity, match = GENERAL_OPTIONS[tok], None
        elif match is not None and tok in MATCH_OPTIONS[match]:
            arity = MATCH_OPTIONS[match][tok]
        elif implicit in ("tcp", "udp") and tok in MATCH_OPTIONS[implicit]:
            match, arity = implicit, MATCH_OPTIONS[implicit][tok]
            conds.append(("l4", implicit))
        else:
            stop = f"the option '{sanitize(tok, 40)}' is not read by wallgap"
            break
        if i + arity >= n:
            stop = f"the option '{sanitize(tok, 40)}' has no value"
            break
        values = tokens[i + 1:i + 1 + arity]
        if match is None:
            cond = _general_cond(tok, neg, values[0]) if arity else ("maybe",)
            if tok in ("-p", "--protocol"):
                implicit = None if neg else values[0].lower()
        else:
            cond = _match_cond(match, tok, neg, values)
            if match == "comment":
                comment = values[0]
        if cond is not None:
            conds.append(cond)
            if cond[0] == "unparsed":
                stop = cond[1]
                break
        neg = False
        i += 1 + arity
    if stop is None and neg:
        stop = "a '!' with nothing after it"
    return {"conds": conds, "target": target, "comment": comment, "stop": stop}


def _flip(state: str, neg: bool) -> str:
    return {YES: NO, NO: YES}.get(state, state) if neg else state


def _in_ports(port: int, ports: list) -> bool:
    return any(a <= port <= b for a, b in ports)


def _ipt_cond(cond: tuple, pkt: dict) -> str:
    kind = cond[0]
    if kind == "const":
        return cond[1]
    if kind == "maybe":
        return MAYBE
    if kind == "unparsed":
        return UNPARSED
    if kind == "l4":
        return YES if cond[1] == pkt["proto"] else NO
    neg, value = cond[1], cond[2]
    if kind == "proto":
        name, number = PROTO_VALUES[pkt["proto"]]
        return _flip(YES if value.lower() in (name, str(number), "all", "0") else NO, neg)
    if kind == "iface":
        if value == "lo" or value in pkt.get("not_iif", ()):
            return _flip(NO, neg)
        return _flip(YES, neg) if value == "+" else MAYBE
    if kind == "oface":
        oif = pkt.get("oif")
        if oif is None:
            return MAYBE
        hit = oif.startswith(value[:-1]) if value.endswith("+") else oif == value
        return _flip(YES if hit else NO, neg)
    if kind == "daddr":
        cands, spans = _daddrs(pkt), _local_spans(pkt)
        if cands is None or spans is None:
            return MAYBE
        cover = [_span_hit(s, [(value[0], value[-1])]) for s in spans]
        if None in cover:
            return MAYBE
        return _flip(_over([a in value for a in cands] + cover), neg)
    if kind == "dport":
        return _flip(YES if _in_ports(pkt["dport"], value) else NO, neg)
    if kind == "ports":
        return _flip(YES, neg) if _in_ports(pkt["dport"], value) else MAYBE
    if kind == "origdport":
        return _flip(YES if _in_ports(pkt["orig_dport"], value) else NO, neg)
    if kind == "ctstate":
        states = []
        for s in value:
            states.append(YES if s == "DNAT" and pkt["dnat"] else NO if s == "DNAT" else CT_STATES.get(s, UNPARSED))
        return _flip(min(states, key=OR_ORDER.index), neg)
    if kind == "ctdir":
        return _flip({"ORIGINAL": YES, "REPLY": NO}.get(value, UNPARSED), neg)
    if kind == "dsttype":
        to_host = _to_host(pkt)
        if to_host is True:
            return _flip(YES if "LOCAL" in value else NO, neg)
        if to_host is False and set(value) == {"LOCAL"}:
            return _flip(NO, neg)
        return MAYBE
    return UNPARSED


def _ipt_effects(rule: dict, pkt: dict, nat: bool) -> list:
    """The same (match state, verdict, why) list as _rule_effects, for a rule read from iptables-save."""
    state = YES
    for cond in rule["conds"]:
        state = _and(state, _ipt_cond(cond, pkt))
        if state == NO:
            return []
    if rule["stop"] is not None:
        return [(_and(state, UNPARSED), ("unknown", rule["stop"]), rule["stop"])]
    why = None if state != UNPARSED else "an iptables match wallgap cannot evaluate comes before the decision"
    target = rule["target"]
    if target is None or target[0] == "continue":
        return []
    kind = target[0]
    if kind in ("goto", "jump"):
        verdict = (kind, {"target": target[1]})
    elif kind == "rewrite":
        verdict = (REWRITE, target[2]) if nat else ("unknown", f"a {target[1]} target outside a NAT chain")
    elif kind == "source-nat":
        if nat:
            return []
        verdict = ("unknown", f"a {target[1]} target outside a NAT chain")
    elif kind == "other":
        verdict = ("unknown", f"the target '{sanitize(target[1], 40)}' is not read by wallgap")
    else:
        verdict = (kind, None)
    return [(state, verdict, why)]


def _nft_target(rule: dict):
    """A rule's target in the words iptables-save uses, to check that two listings describe the same rule."""
    for item in rule["expr"] or ():
        if not isinstance(item, dict) or len(item) != 1:
            continue
        (kind, body), = item.items()
        if kind in ("accept", "drop", "reject", "return", "queue"):
            return kind
        if kind in ("jump", "goto"):
            return (kind, body.get("target") if isinstance(body, dict) else None)
        if kind == "xt" and isinstance(body, dict) and body.get("type") == "target":
            name = body.get("name")
            mapped = STANDARD_TARGETS.get(name) if isinstance(name, str) else None
            return mapped or ("other", name)
        if kind in NAT_STATEMENTS:
            return ("other", kind.upper())
    return None


def _save_target(parsed: dict):
    target = parsed["target"]
    if target is None:
        return None
    if target[0] in ("goto", "jump"):
        return target
    return ("other", target[1]) if len(target) > 1 else target[0]


def _same_target(parsed: dict, rule: dict) -> bool:
    mine, theirs = _save_target(parsed), _nft_target(rule)
    return mine == theirs or (theirs is None and isinstance(mine, tuple) and mine[0] == "other"
                              and mine[1] in NON_TERMINAL)


def place_iptables_nft(model: dict, family: int, doc: dict) -> "list[str]":
    """Read the rules nft cannot show (xt) from iptables-nft-save. Coverage by evidence, never by table name: only a
    table that holds an xt rule is looked up, and a chain is used only when both listings have the same rule count and
    every rule the same target. Returns the problems found; a rule that stays unread is judged unknown."""
    fam, problems = SAVE_FAMILY[family], []
    for tname in sorted(t for f, t in model["xt_tables"] if f == fam):
        if tname in doc["incompatible"]:
            problems.append(f"iptables-nft-save calls the {fam} table '{sanitize(tname, 40)}' incompatible")
            continue
        saved = doc["tables"].get(tname)
        if saved is None:
            problems.append(f"the {fam} table '{sanitize(tname, 40)}' holds iptables-nft rules but is missing from "
                            "iptables-nft-save")
            continue
        for key in sorted(k for k in model["chains"] if k[:2] == (fam, tname)):
            chain = model["chains"][key]
            if not any(r["xt"] for r in chain["rules"]):
                continue
            theirs = saved.get(key[2])
            parsed = [parse_ipt_rule(t, saved) for t in theirs["rules"]] if theirs is not None else []
            if theirs is None or len(parsed) != len(chain["rules"]) or not all(
                    p["stop"] is not None or _same_target(p, r) for p, r in zip(parsed, chain["rules"])):
                problems.append(f"nft and iptables-nft-save disagree on the {fam} chain '{sanitize(tname, 40)} "
                                f"{sanitize(key[2], 40)}'")
                continue
            for p, r in zip(parsed, chain["rules"]):
                if r["xt"]:
                    r["ipt"], r["backend"] = p, "iptables-nft"
                    if r["comment"] is None and p["comment"] is not None:
                        r["comment"] = sanitize(p["comment"])
    return problems


def add_legacy(model: dict, family: int, doc: dict, rule_cap: int = RULE_CAP) -> None:
    """Legacy tables as base chains of their own (family ip-legacy or ip6-legacy) on the hooks and priorities the
    kernel gives them, so the engine combines them with the nft chains. A table or built-in chain wallgap does not know
    refuses the whole dump."""
    fam = LEGACY_FAMILY[family]
    for tname, chains in doc["tables"].items():
        hooks = LEGACY_HOOKS.get(tname)
        if hooks is None:
            raise SaveError(f"a legacy table wallgap does not know ('{sanitize(tname, 40)}')")
        model["tables"][(fam, tname)] = {"dormant": False}
        for cname, saved in chains.items():
            hook = None
            if saved["policy"] != "-":
                hook = hooks.get(cname)
                if hook is None:
                    raise SaveError(f"a legacy built-in chain wallgap does not know ('{sanitize(cname, 40)}')")
            rules = []
            model["chains"][(fam, tname, cname)] = {
                "key": (fam, tname, cname), "hook": hook and hook[0], "type": hook and hook[1],
                "prio": hook and hook[2], "policy": saved["policy"].lower() if hook else None, "rules": rules,
                "backend": "iptables-legacy"}
            for number, tokens in enumerate(saved["rules"], 1):
                if rule_cap <= model["rules"]:
                    model["truncated"] = True
                    return
                model["rules"] += 1
                parsed = parse_ipt_rule(tokens, chains)
                rules.append({"handle": number, "expr": [], "xt": False, "ipt": parsed, "backend": "iptables-legacy",
                              "comment": None if parsed["comment"] is None else sanitize(parsed["comment"])})


def _legacy_names(proc: Path, name: str) -> "tuple[list | None, str]":
    """The legacy tables the kernel holds. No file means the x_tables module for this family is not loaded, so no
    legacy table can exist; an unreadable file is never read as none."""
    path = proc / "net" / name
    if not os.path.lexists(path):
        return [], ""
    try:
        with open(path, "rb") as fh:
            data = fh.read(NAMES_CAP + 1)
    except OSError as e:
        return None, f"cannot read {name} ({e.strerror})"
    if len(data) > NAMES_CAP:
        return None, f"{name} passed the cap of {NAMES_CAP} bytes"
    return data.decode("ascii", "replace").split(), ""


def _run_save(name: str, deadline_at: float, resolve, run, versions: dict) -> "tuple[str, str, dict | None]":
    path, status, note = resolve(name)
    if path is None:
        return ("unchecked" if status == "failed" else status), note, None
    got = run([path], SAVE_CAP, deadline_at)
    if got["status"] != "ok":
        return got["status"], f"{name}: " + "; ".join(x for x in (got["note"], got["err"]) if x), None
    versions[name] = tool_version(path, deadline_at, run)
    try:
        return "ok", "", parse_save(got["out"])
    except SaveError as e:
        return "failed", f"{name}: {e}", None


def read_iptables(model: "dict | None", deadline_at: float, euid: "int | None" = None, resolve=resolve_binary,
                  run=run_reader, proc: "Path | None" = None, rule_cap: int = RULE_CAP) -> dict:
    """Fill in what nft cannot show: the xt rules of iptables-nft tables and the legacy tables. Each save tool runs
    only when the kernel shows it is needed. A legacy table that cannot be read makes every verdict of that family
    unknown, since it could drop anything."""
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid != 0:
        return {"status": "unchecked", "note": "not root: iptables-save needs root to read the rules"}
    if model is None:
        return {"status": "unchecked", "note": "the nft ruleset was not read, so the iptables tables cannot be placed"}
    proc = PROC if proc is None else proc
    status, notes, versions = "not-applicable", [], {}

    def worse(new: str, note: str = "") -> None:
        nonlocal status
        status = min(status, new, key=IPT_STATUS_ORDER.index)
        if note:
            notes.append(note)

    for family in (4, 6):
        nft_tool, legacy_tool, names_file = SAVE_TOOLS[family]
        legacy_warning = False
        if any(f == SAVE_FAMILY[family] for f, _ in model["xt_tables"]):
            got, note, doc = _run_save(nft_tool, deadline_at, resolve, run, versions)
            worse(got, note)
            if doc is not None:
                legacy_warning = doc["legacy_warning"]
                for problem in place_iptables_nft(model, family, doc):
                    worse("partial", problem)
        names, note = _legacy_names(proc, names_file)
        if names is None:
            worse("failed", note)
            model["blind"][family] = f"the legacy iptables tables could not be listed ({note})"
            continue
        if not names:
            if legacy_warning:
                worse("partial", f"{nft_tool} reports legacy tables but the kernel lists none")
                model["blind"][family] = "legacy iptables tables may be present but were not read"
            continue
        got, note, doc = _run_save(legacy_tool, deadline_at, resolve, run, versions)
        worse(got, note)
        missing = sorted(set(names) - set(doc["tables"])) if doc is not None else names
        if doc is not None and missing:
            worse("partial", f"{legacy_tool} did not list the legacy {'table' if len(missing) == 1 else 'tables'} "
                             f"{sanitize(', '.join(missing), 80)}")
        if doc is None or missing:
            model["blind"][family] = "the legacy iptables tables could not all be read"
            continue
        cut_before = model["truncated"]
        try:
            add_legacy(model, family, doc, rule_cap)
        except SaveError as e:
            worse("failed", f"{legacy_tool}: {e}")
            model["blind"][family] = "the legacy iptables tables could not all be read"
            continue
        if model["truncated"] and not cut_before:
            worse("truncated", f"more than {rule_cap} rules; the rest were not read")
    return {"status": status, "note": "; ".join(notes), "versions": versions}


UFW_DIR = Path("/etc/ufw")
UFW_FILE_CAP = 4 * 1024 * 1024
UFW_RULES = {4: ("user.rules", "ufw-user-input", ("ip", "ip-legacy")),
             6: ("user6.rules", "ufw6-user-input", ("ip6", "ip6-legacy"))}
UFW_ACTIONS = frozenset(("allow", "deny", "reject", "limit"))
UFW_ANY = frozenset(("0.0.0.0/0", "::/0", "any"))
UFW_STATUS_ORDER = ("failed", "untrusted", "truncated", "partial", "ok")
UFW_TUPLE = "### tuple ### "
UFW_EXPECTS = {"allow": "accept", "deny": "drop", "reject": "reject"}


def read_config(path, cap: int, owner_uid: "int | None" = 0, dir_fd: "int | None" = None) -> "tuple[bytes | None, str, str]":
    """(data, 'ok', '') or (None, kind, why) with kind missing, untrusted, truncated or failed. Opened without following
    a link and without blocking (a FIFO cannot hang the run); only a regular file, owned by `owner_uid` and not
    writable by group or others (None skips the owner check, for tests where root does not exist), and at most `cap`
    bytes. With `dir_fd`, `path` is a name inside that already checked folder."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, "missing", "missing"
    except OSError as e:
        if e.errno == errno.ELOOP:
            return None, "untrusted", "a link, not followed"
        return None, "failed", f"cannot open ({e.strerror})"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "untrusted", "not a regular file"
        if owner_uid is not None and _unsafe(st, owner_uid):
            return None, "untrusted", "not owned by root or writable by group or others"
        chunks, size = [], 0
        while size <= cap:
            chunk = os.read(fd, min(65536, cap + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > cap:
            return None, "truncated", f"passed the cap of {cap} bytes"
        return b"".join(chunks), "ok", ""
    finally:
        os.close(fd)


def ufw_enabled(text: str) -> "bool | None":
    """ENABLED from ufw.conf (it lives there, not in /etc/default/ufw); the last assignment wins, as when the
    shell reads the file. None when it is missing or neither yes nor no."""
    found = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("ENABLED="):
            found = {"yes": True, "no": False}.get(line[8:].strip().strip("\"'").lower())
    return found


def _hex_text(value: str) -> "str | None":
    try:
        return bytes.fromhex(value).decode("utf-8")
    except ValueError:
        return None


def ufw_tuple(text: str) -> "dict | None":
    """One '### tuple ###' line: action proto dport dst sport src [dapp sapp] direction [comment=hex]."""
    parts = text.split()
    comment = None
    if parts and parts[-1].startswith("comment="):
        comment = _hex_text(parts.pop()[8:])
    if len(parts) == 7:
        action, proto, dport, dst, sport, src, direction = parts
        app = "-"
    elif len(parts) == 9:
        action, proto, dport, dst, sport, src, app, _sapp, direction = parts
    else:
        return None
    base = action.split(":")[-1].split("_")[0]
    ports = None if dport == "any" else _ports(dport)
    if base not in UFW_ACTIONS or dport != "any" and ports is None:
        return None
    iface = None
    for way in ("in", "out"):
        if direction.startswith(way + "_"):
            direction, iface = way, direction[len(way) + 1:]
    return {"action": base, "route": action.startswith("route:"), "proto": proto, "dport": dport, "ports": ports,
            "src": None if src in UFW_ANY else src, "dst": None if dst in UFW_ANY else dst,
            "sport": None if sport == "any" else sport, "iface": iface, "direction": direction,
            "app": None if app == "-" else app, "comment": comment, "lines": []}


def parse_ufw_rules(data: bytes, chain: str) -> dict:
    """The tuples of user.rules (or user6.rules) and every line ufw loads into `chain`, in order, each line tied to
    the tuple above it. A tuple wallgap cannot read is counted; its lines still count for the comparison with the
    kernel."""
    out = {"tuples": [], "lines": [], "bad": 0, "reordered": False}
    current, in_rules = None, False
    for line in save_lines(data.decode("utf-8", "backslashreplace")):
        if isinstance(line, tuple):
            text = line[1]
            if text.startswith("### RULES ###"):
                in_rules = True
            elif text.startswith("### END RULES ###"):
                in_rules, current = False, None
            elif text.startswith(UFW_TUPLE) and in_rules:
                current = ufw_tuple(text[len(UFW_TUPLE):])
                if current is None:
                    out["bad"] += 1
                else:
                    out["tuples"].append(current)
            continue
        if len(line) >= 2 and line[1] == chain:
            if line[0] == "-A":
                if current is not None:
                    current["lines"].append(len(out["lines"]))
                out["lines"].append(line[2:])
            else:
                out["reordered"] = True
    return out


def read_ufw(euid: "int | None" = None, root: Path = UFW_DIR, owner_uid: "int | None" = 0) -> dict:
    """ufw.conf and the two rule files. Not root: unchecked (the rule files are root's only). No /etc/ufw: ufw is not
    installed (not-applicable). A folder or file that is a link, not root's, or writable by others is untrusted and
    not read: whoever can write it could plant labels."""
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    out = {"status": "ok", "note": "", "enabled": None, "families": {}}
    if euid != 0:
        return dict(out, status="unchecked", note="not root: ufw's rule files are readable by root only")
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return dict(out, status="not-applicable", note=f"no {root}: ufw is not installed")
    except OSError as e:
        return dict(out, status="failed", note=f"cannot check {root} ({e.strerror})")
    if not stat.S_ISDIR(st.st_mode) or owner_uid is not None and _unsafe(st, owner_uid):
        return dict(out, status="untrusted", note=f"{root} is a link, not a folder, not root's or writable by others")
    status, notes = "ok", []

    def worse(new: str, note: str) -> None:
        nonlocal status
        status = min(status, new, key=UFW_STATUS_ORDER.index)
        notes.append(note)

    data, kind, why = read_config(root / "ufw.conf", UFW_FILE_CAP, owner_uid)
    if data is None:
        worse("partial" if kind == "missing" else kind, f"ufw.conf: {why}")
    else:
        out["enabled"] = ufw_enabled(data.decode("utf-8", "replace"))
        if out["enabled"] is None:
            worse("partial", "ufw.conf: no readable ENABLED=yes or no")
    for family, (name, chain, _families) in UFW_RULES.items():
        data, kind, why = read_config(root / name, UFW_FILE_CAP, owner_uid)
        if data is None:
            worse("partial" if kind == "missing" else kind, f"{name}: {why}")
            continue
        try:
            parsed = parse_ufw_rules(data, chain)
        except SaveError as e:
            worse("failed", f"{name}: {e}")
            continue
        if parsed["bad"]:
            worse("partial", f"{name}: {plural(parsed['bad'], 'rule line')} wallgap cannot read")
        out["families"][family] = parsed
    out["status"], out["note"] = status, "; ".join(notes)
    return out


def ufw_label(t: dict) -> str:
    text = f"ufw: {t['action']} {t['dport'] if t['ports'] is not None else 'any port'}"
    text += f"/{t['proto']}" if t["proto"] != "any" else ""
    for word, key in (("from", "src"), ("source port", "sport"), ("to", "dst"), ("on", "iface")):
        if t[key]:
            text += f" {word} {t[key]}"
    if t["app"]:
        text += f" ({t['app']})"
    label = sanitize(text, 160)
    if t["comment"] is not None:
        label += ' (comment "' + sanitize(t["comment"].replace(chr(92), chr(92) * 2).replace('"', chr(92) + '"'), 80) + '")'
    return label


def _ufw_applies(t: dict, proto: str, port: int) -> bool:
    return (not t["route"] and t["direction"] == "in" and t["proto"] in ("any", proto)
            and (t["ports"] is None or _in_ports(port, t["ports"])))


def _effects_key(effects: list) -> list:
    out = []
    for state, verdict, _why in effects:
        if not (isinstance(verdict, tuple) and len(verdict) == 2):
            out.append((state, None, None))
            continue
        kind, body = verdict
        out.append((state, kind, body.get("target") if isinstance(body, dict) else None))
    return out


def _ufw_consistent(t: dict, effects: list) -> bool:
    """The tuple's own lines must do what the tuple says for this port: ufw writes both, a hand edit may not."""
    seen = [e for line in effects for e in line]
    if t["action"] == "limit":
        return any(kind == "jump" and (target or "").endswith("user-limit-accept") for _s, kind, target in seen)
    return any(kind == UFW_EXPECTS[t["action"]] for _s, kind, _t in seen)


def attach_ufw_labels(listeners: list, model: "dict | None", ufw: dict) -> "list[str]":
    """Give each judged listener the ufw rules that name its port, only where the kernel's ufw-user-input chain holds
    ufw's saved lines (same count) and, for that port, each of the tuple's lines does exactly what the kernel's rule at
    the same place does. Returns what did not match, for the report."""
    notes = []
    if model is None or not ufw["families"]:
        return notes
    held_any = False
    for family, (name, chain, families) in UFW_RULES.items():
        rules = ufw["families"].get(family)
        kernel = next((model["chains"][(f, "filter", chain)] for f in families if (f, "filter", chain) in model["chains"]),
                      None)
        held_any = held_any or (kernel is not None and bool(kernel["rules"]))
        if rules is None:
            continue
        if kernel is None or len(kernel["rules"]) != len(rules["lines"]) or rules["reordered"]:
            if rules["tuples"]:
                notes.append(f"the kernel does not hold the rules saved in {name} (no {chain} chain, or another "
                             f"rule count); no ufw labels for IPv{family}")
            continue
        tkey = kernel["key"][:2]
        names = {k[2] for k in model["chains"] if k[:2] == tkey}
        saved = [parse_ipt_rule(tokens, names) for tokens in rules["lines"]]
        for item in listeners:
            verdict = item.get("input", {}).get(family)
            if verdict is None or verdict["verdict"] == "unchecked":
                continue
            pkt = {"family": family, "proto": item["proto"], "dport": item["port"], "orig_dport": item["port"],
                   "hook": "input", "dnat": False}
            labels = []
            for t in rules["tuples"]:
                if not _ufw_applies(t, item["proto"], item["port"]):
                    continue
                mine = [_effects_key(_ipt_effects(saved[i], pkt, False)) for i in t["lines"]]
                if not _ufw_consistent(t, mine):
                    notes.append(f"{ufw_label(t)} in {name} disagrees with its own rule lines; not shown")
                    continue
                theirs = [_effects_key(_rule_effects(kernel["rules"][i], pkt, model, tkey, False)) for i in t["lines"]]
                if mine != theirs:
                    notes.append(f"the kernel's rule for {ufw_label(t)} ({name}) differs from the saved one; not shown")
                    continue
                labels.append(ufw_label(t))
            verdict["labels"] = labels[:ENTRIES_SHOWN]
    if ufw["enabled"] is True and not held_any:
        notes.append("ufw.conf says ENABLED=yes but the kernel holds no ufw rules (ufw is not running)")
    elif ufw["enabled"] is False and held_any:
        notes.append("ufw.conf says ENABLED=no but ufw's rules are in the kernel")
    return list(dict.fromkeys(notes))[:ENTRIES_SHOWN]


FIREWALLD_DIRS = (Path("/usr/lib/firewalld"), Path("/etc/firewalld"))
FIREWALLD_TABLE = ("inet", "firewalld")
FW_FILE_CAP = 1024 * 1024
FW_FILES_MAX = 512
FW_XML_DEPTH = 32
FW_XML_ELEMENTS = 20000
FW_INCLUDE_DEPTH = 8
FW_PROTOS = frozenset(("tcp", "udp", "sctp", "dccp"))
FW_TARGETS = frozenset(("ACCEPT", "DROP", "REJECT", "%%REJECT%%", "default"))
FW_NOT_READ = frozenset(("rule", "forward-port", "source-port", "protocol"))
FW_STATUS_ORDER = ("failed", "untrusted", "truncated", "partial", "ok")
_FW_NAME = {"zones": re.compile(r"[A-Za-z0-9_.+-]{1,17}"), "services": re.compile(r"[A-Za-z0-9_.+-]{1,64}")}
_FW_PORT = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?")


class FirewalldError(ValueError):
    """A firewalld XML file wallgap refuses or cannot read."""


def _fw_refuse(*_args):
    raise FirewalldError("a document type, entity or notation declaration (refused)")


def fw_xml_children(data: bytes) -> "tuple[str, list]":
    """(root name, [(name, attributes)] of the root's direct children) from XML bytes, in one parse. A DOCTYPE, an
    entity, a notation or an external entity is refused by the parser that reads the elements, so no second parser can
    read the same bytes another way; depth and element counts are capped."""
    if not isinstance(data, (bytes, bytearray)):
        raise FirewalldError("XML input must be bytes")
    p = expat.ParserCreate()
    p.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    p.StartDoctypeDeclHandler = _fw_refuse
    p.EntityDeclHandler = _fw_refuse
    p.UnparsedEntityDeclHandler = _fw_refuse
    p.NotationDeclHandler = _fw_refuse
    p.ExternalEntityRefHandler = _fw_refuse
    state = {"depth": 0, "count": 0, "root": None, "children": []}

    def start(name, attrs):
        state["depth"] += 1
        state["count"] += 1
        if state["depth"] > FW_XML_DEPTH:
            raise FirewalldError(f"nested deeper than {FW_XML_DEPTH}")
        if state["count"] > FW_XML_ELEMENTS:
            raise FirewalldError(f"more than {FW_XML_ELEMENTS} elements")
        if state["depth"] == 1:
            state["root"] = (name, dict(attrs))
        elif state["depth"] == 2:
            state["children"].append((name, dict(attrs)))

    def end(_name):
        state["depth"] -= 1

    p.StartElementHandler = start
    p.EndElementHandler = end
    try:
        p.Parse(bytes(data), True)
    except expat.ExpatError as e:
        raise FirewalldError(f"not well-formed XML ({sanitize(str(e), 120)})") from None
    except (RecursionError, ValueError) as e:
        if isinstance(e, FirewalldError):
            raise
        raise FirewalldError(f"XML rejected ({type(e).__name__})") from None
    if state["root"] is None:
        raise FirewalldError("no root element")
    return state["root"], state["children"]


def fw_port(text, proto) -> "tuple | None":
    """(proto, low, high) from port="N" or "N-M" and protocol="tcp|udp|sctp|dccp"; None when it is not that."""
    if not isinstance(text, str) or proto not in FW_PROTOS:
        return None
    got = _FW_PORT.fullmatch(text)
    if got is None:
        return None
    low = int(got.group(1))
    high = int(got.group(2)) if got.group(2) is not None else low
    if not 1 <= low <= high <= 65535:
        return None
    return proto, low, high


def parse_zone(data: bytes) -> dict:
    (root, attrs), children = fw_xml_children(data)
    if root != "zone":
        raise FirewalldError(f"the root element is {quote(root)}, not zone")
    target = attrs.get("target")
    zone = {"target": target if target in FW_TARGETS else None, "services": [], "ports": [], "bad": 0, "not_read": 0}
    if target is not None and target not in FW_TARGETS:
        zone["bad"] += 1
    for name, a in children:
        if name == "service":
            if isinstance(a.get("name"), str) and _FW_NAME["services"].fullmatch(a["name"]):
                zone["services"].append(a["name"])
            else:
                zone["bad"] += 1
        elif name == "port":
            got = fw_port(a.get("port"), a.get("protocol"))
            if got is None:
                zone["bad"] += 1
            else:
                zone["ports"].append(got)
        elif name in FW_NOT_READ:
            zone["not_read"] += 1
    return zone


def parse_service(data: bytes) -> dict:
    (root, _attrs), children = fw_xml_children(data)
    if root != "service":
        raise FirewalldError(f"the root element is {quote(root)}, not service")
    service = {"ports": [], "includes": [], "bad": 0}
    for name, a in children:
        if name == "port":
            if a.get("port") == "" and a.get("protocol") in FW_PROTOS:
                continue
            got = fw_port(a.get("port"), a.get("protocol"))
            if got is None:
                service["bad"] += 1
            else:
                service["ports"].append(got)
        elif name == "include":
            if isinstance(a.get("service"), str) and _FW_NAME["services"].fullmatch(a["service"]):
                service["includes"].append(a["service"])
            else:
                service["bad"] += 1
    return service


def _fw_folder(fd: int, kind: str, owner_uid: "int | None") -> "tuple[dict, list]":
    """{name: (data | None, kind, why)} for the *.xml files in an opened zones/ or services/ folder, and the notes."""
    files, notes = {}, []
    try:
        names = sorted(os.listdir(fd))
    except OSError as e:
        return files, [("failed", f"{kind}: cannot list ({e.strerror})")]
    xml = [n for n in names if n.endswith(".xml")]
    if len(xml) > FW_FILES_MAX:
        notes.append(("truncated", f"{kind}: more than {FW_FILES_MAX} files; the rest were not read"))
        xml = xml[:FW_FILES_MAX]
    skipped = 0
    for name in xml:
        if not _FW_NAME[kind].fullmatch(name[:-4]):
            skipped += 1
            continue
        files[name[:-4]] = read_config(name, FW_FILE_CAP, owner_uid, dir_fd=fd)
    if skipped:
        notes.append(("partial", f"{kind}: {plural(skipped, 'file name')} wallgap does not read"))
    return files, notes


def read_firewalld(euid: "int | None" = None, roots=FIREWALLD_DIRS, owner_uid: "int | None" = 0) -> dict:
    """The saved zones and services. Not root: unchecked (the nft ruleset the labels need is root's only). Neither
    folder: firewalld is not installed (not-applicable). A folder or file that is a link, not root's or writable by
    others is untrusted and not read: whoever can write it could plant labels. A same-name file in a later folder
    replaces the earlier one; a later file that cannot be read never falls back to the earlier one."""
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    out = {"status": "ok", "note": "", "zones": {}, "services": {}}
    if euid != 0:
        return dict(out, status="unchecked", note="not root: the labels need the nft ruleset, which is root's only")
    status, notes, found = "ok", [], False
    raw = {"zones": {}, "services": {}}

    def worse(new: str, note: str) -> None:
        nonlocal status
        status = min(status, new, key=FW_STATUS_ORDER.index)
        notes.append(note)

    for root in roots:
        fd, kind, why = _open_dir(str(root), None, owner_uid)
        if fd is None:
            if kind != "missing":
                found = True
                worse(kind, f"{root}: {why}")
            continue
        found = True
        try:
            for sub in ("zones", "services"):
                sfd, kind, why = _open_dir(sub, fd, owner_uid)
                if sfd is None:
                    if kind != "missing":
                        worse(kind, f"{root}/{sub}: {why}")
                    continue
                try:
                    files, more = _fw_folder(sfd, sub, owner_uid)
                finally:
                    os.close(sfd)
                for new, note in more:
                    worse(new, f"{root}/{note}")
                raw[sub].update({name: (got, f"{root}/{sub}/{name}.xml") for name, got in files.items()})
        finally:
            os.close(fd)
    if not found:
        return dict(out, status="not-applicable", note="no firewalld folder: firewalld is not installed")
    for sub, parse in (("zones", parse_zone), ("services", parse_service)):
        for name, ((data, kind, why), where) in sorted(raw[sub].items()):
            if data is None:
                worse("partial" if kind == "missing" else kind, f"{where}: {why}")
                continue
            try:
                parsed = parse(data)
            except FirewalldError as e:
                worse("failed", f"{where}: {e}")
                continue
            if parsed["bad"]:
                worse("partial", f"{where}: {plural(parsed['bad'], 'entry', 'entries')} wallgap cannot read")
            out[sub][name] = parsed
    out["status"], out["note"] = status, "; ".join(notes[:ENTRIES_SHOWN])
    return out


def fw_service_ports(fw: dict, name: str) -> "tuple[list, list]":
    """The ports a service opens, its includes followed up to FW_INCLUDE_DEPTH deep, each service once; and the
    services named but not defined."""
    ports, missing, seen = [], [], set()
    todo = [(name, 0)]
    while todo:
        current, depth = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        service = fw["services"].get(current)
        if service is None:
            missing.append(current)
            continue
        ports.extend(service["ports"])
        if depth < FW_INCLUDE_DEPTH:
            todo.extend((inc, depth + 1) for inc in service["includes"])
    return ports, missing


def fw_zone_table(fw: dict) -> "tuple[list, list]":
    """Each saved zone resolved once, before any listener: (name, accepts every port, [(proto, low, high, service or
    None)]), its own ports first; and the services named but not defined."""
    table, missing = [], []
    for zname, zone in sorted(fw["zones"].items()):
        ranges = [(p, low, high, None) for p, low, high in zone["ports"]]
        for name in zone["services"]:
            ports, gone = fw_service_ports(fw, name)
            missing.extend(gone)
            ranges += [(p, low, high, name) for p, low, high in ports]
        table.append((zname, zone["target"] == "ACCEPT", ranges))
    return table, list(dict.fromkeys(missing))


def _fw_opens(entry: tuple, proto: str, port: int) -> list:
    """The labels for what in one saved zone opens this port, each once."""
    zname, accepts, ranges = entry
    why = ["accepts every port (target ACCEPT)"] if accepts else []
    for p, low, high, service in ranges:
        if p == proto and low <= port <= high:
            text = f"opens {port}/{proto}" + (f" with service {quote(service)}" if service is not None else "")
            if text not in why:
                why.append(text)
    return [f"firewalld (basic): zone {quote(zname)} {w}" for w in why]


def attach_firewalld_labels(listeners: list, model: "dict | None", fw: dict) -> "list[str]":
    """Add to each judged listener the saved zones that open its port, only where the base chains allow it and an
    accept rule in table inet firewalld decided it. Returns what did not match, for the report."""
    notes = []
    if model is None or not fw["zones"]:
        return notes
    if FIREWALLD_TABLE not in model["tables"]:
        return [f"{plural(len(fw['zones']), 'saved firewalld zone')}, but the kernel holds no inet firewalld table "
                "(firewalld is not running, or uses its iptables backend); no firewalld labels"]
    table, missing = fw_zone_table(fw)
    notes += [f"a saved zone names service {quote(name)}, which no service file defines" for name in missing]
    for item in listeners:
        for family, verdict in item.get("input", {}).items():
            if verdict["verdict"] == "unchecked":
                continue
            opens = [label for entry in table for label in _fw_opens(entry, item["proto"], item["port"])]
            rules = verdict.get("rules_verdict", verdict["verdict"])
            by_fw = any((e.get("family"), e.get("table")) == FIREWALLD_TABLE and not e.get("policy")
                        for e in verdict.get("decided_by", []))
            where = f"{item['port']}/{item['proto']} (IPv{family})"
            if rules == "allow" and by_fw:
                if opens:
                    verdict["labels"] = (verdict.get("labels", []) + opens)[:ENTRIES_SHOWN]
                else:
                    notes.append(f"{where} is accepted by a rule in firewalld's table, but no saved zone opens it (a "
                                 "runtime-only change, a rich rule or a policy); no firewalld label")
            elif rules == "deny" and opens:
                notes.append(f"{where}: a saved zone opens it, but the kernel denies it; no firewalld label")
    return list(dict.fromkeys(notes))[:ENTRIES_SHOWN]


SYS_NET = Path("/sys/class/net")
NET_CAP = 64 * 1024 * 1024
PUBLISHED_CAP = 4096
RTF_UP, RTF_REJECT = 0x1, 0x200
DOCKER_ROOT = Path("/var/lib/docker")
DOCKER_DAEMON_JSON = Path("/etc/docker/daemon.json")
DOCKER_FILE_CAP = 8 * 1024 * 1024
DOCKER_TOTAL_CAP = 256 * 1024 * 1024
CONTAINERS_CAP = 4096
CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
DOCKER_PROXY_EXES = frozenset(("/usr/bin/docker-proxy", "/usr/sbin/docker-proxy", "/usr/libexec/docker/docker-proxy",
                               "/usr/local/bin/docker-proxy"))
DOCKER_STATUS_ORDER = ("failed", "untrusted", "unchecked", "truncated", "partial", "ok", "not-applicable")
_HOST_PORT = re.compile(r"[0-9]{1,5}")
_PORT_KEY = re.compile(r"([0-9]{1,5})/(tcp|udp|sctp)")


class DockerError(ValueError):
    """A container config that cannot be read. The message names the file and a character offset, never content, so
    a secret in the config cannot reach an error message."""


def _read_capped(path: Path, cap: int) -> "tuple[str | None, str]":
    try:
        with open(path, "rb") as fh:
            data = fh.read(cap + 1)
    except FileNotFoundError:
        return None, "missing"
    except OSError as e:
        return None, f"cannot read {path.name} ({e.strerror})"
    if len(data) > cap:
        return None, f"{path.name} passed the cap of {cap} bytes"
    return data.decode("ascii", "replace"), ""


FIB_MAIN_TABLES = ("Local:", "Main:")


def _fib_leaves(text: str):
    """The leaves of /proc/net/fib_trie as (table, address, words). The file prints each routing table under its own
    header at the start of a line: table is "main" under `Local:` or `Main:`, "other" under another table's (`Id N:`,
    policy routing), "unknown" under a header wallgap does not know, and None before the first header."""
    table, last = None, None
    for line in text.splitlines():
        s = line.strip()
        if s.endswith(":") and not line[:1].isspace():
            table = "main" if s in FIB_MAIN_TABLES else "other" if re.fullmatch(r"Id -?[0-9]+:", s) else "unknown"
            last = None
        elif s.startswith("|-- "):
            last = s[4:].strip()
        elif s.startswith("+-- "):
            last = None
        elif last is not None:
            yield table, last, s.split()


def parse_fib_trie(text: str) -> "tuple[set, int, set]":
    """The IPv4 addresses of this host: the `/32 host LOCAL` leaves of /proc/net/fib_trie, from every routing table.
    Returns (addresses, rows that could not be read, the addresses that only a table other than local and main holds,
    or one under a header wallgap does not know). Leaves before the first header count as the local and main tables'."""
    found, main, bad = set(), set(), 0
    for table, last, words in _fib_leaves(text):
        if words[:3] != ["/32", "host", "LOCAL"]:
            continue
        try:
            addr = ipaddress.IPv4Address(last)
        except ValueError:
            bad += 1
            continue
        found.add(addr)
        if table in ("main", None):
            main.add(addr)
    return found, bad, found - main


def parse_fib_ranges(text: str, policy: bool = False) -> "tuple | None":
    """IPv4 ranges this host delivers locally besides its own addresses: `host LOCAL` leaves wider than /32 in
    /proc/net/fib_trie (an AnyIP route such as `ip route add local 192.0.2.0/24 dev lo`), 127.0.0.0/8 left out. Only
    the local and main tables count; with `policy`, only the other tables (`Id N:`), whose routes serve only the
    packets a policy rule sends there, such as a TPROXY table's `local 0.0.0.0/0`. None when such a leaf stands before
    the first table header or under a header wallgap does not know: the ranges are then unknown, never empty."""
    found = set()
    for table, last, words in _fib_leaves(text):
        if words[1:3] != ["host", "LOCAL"] or words[0] == "/32":
            continue
        try:
            net = ipaddress.IPv4Network(last + words[0], strict=False)
        except ValueError:
            continue
        if net.is_loopback:
            continue
        if table not in ("main", "other"):
            return None
        if (table == "other") == policy:
            found.add(net)
    return tuple(sorted(found))


RTF_LOCAL = 0x80000000


def parse_local_ranges6(text: str) -> "tuple":
    """The IPv6 routes with RTF_LOCAL in /proc/net/ipv6_route, ::1 left out: an AnyIP route such as `ip -6 route add
    local 2001:db8::/64 dev lo`, a /128 route of one address, or a policy-routing table's local route (a TPROXY
    table's `local ::/0`). The file lists every routing table without naming it, so these cannot be told apart."""
    found = set()
    for line in text.splitlines():
        f = line.split()
        try:
            if len(f) != 10 or not int(f[8], 16) & RTF_LOCAL:
                continue
            net = ipaddress.IPv6Network((bytes.fromhex(f[0]), int(f[1], 16)), strict=False)
        except ValueError:
            continue
        if not net.is_loopback:
            found.add(net)
    return tuple(sorted(found))


def parse_if_inet6(text: str) -> "tuple[set, int]":
    """The IPv6 addresses of this host from /proc/net/if_inet6, without ::1 (a packet from another host never carries
    it)."""
    found, bad = set(), 0
    for line in text.splitlines():
        f = line.split()
        if not f:
            continue
        if len(f) != 6 or not re.fullmatch(r"[0-9a-fA-F]{32}", f[0]):
            bad += 1
            continue
        ip = ipaddress.IPv6Address(bytes.fromhex(f[0]))
        if not ip.is_loopback:
            found.add(ip)
    return found, bad


def parse_routes(text: str, family: int, byteorder: str = sys.byteorder) -> "tuple[list, set, int]":
    """The main routing table from /proc/net/route (IPv4, words in host byte order) or /proc/net/ipv6_route: routes
    that are up and not reject routes, as (network, interface, metric); the interfaces of the default routes; and the
    rows that could not be read."""
    routes, defaults, bad = [], set(), 0
    for n, line in enumerate(text.splitlines()):
        f = line.split()
        if not f or (family == 4 and n == 0 and f[0] == "Iface"):
            continue
        try:
            if family == 4:
                if len(f) < 8:
                    raise ValueError
                iface, flags, metric = f[0], int(f[3], 16), int(f[6])
                net = ipaddress.IPv4Network(f"{proc_addr(f[1], byteorder)}/{proc_addr(f[7], byteorder)}", strict=False)
            else:
                if len(f) != 10:
                    raise ValueError
                iface, flags, metric = f[9], int(f[8], 16), int(f[5], 16)
                net = ipaddress.IPv6Network((bytes.fromhex(f[0]), int(f[1], 16)), strict=False)
        except ValueError:
            bad += 1
            continue
        if not flags & RTF_UP or flags & RTF_REJECT:
            continue
        routes.append((net, iface, metric))
        if net.prefixlen == 0 and iface != "lo":
            defaults.add(iface)
    return routes, defaults, bad


def route_ifaces(net: dict, addr) -> frozenset:
    """Every interface the routes may send `addr` out of: the longest prefix, then the lowest metric; several when
    routes through different interfaces tie on both (/proc/net/ipv6_route lists every routing table, unnamed)."""
    routes = (net or {}).get("routes", {}).get(addr.version)
    if not routes:
        return frozenset()
    best = None
    for network, iface, metric in routes:
        if addr in network and (best is None or (network.prefixlen, -metric) > (best[0].prefixlen, -best[2])):
            best = (network, iface, metric)
    if best is None:
        return frozenset()
    return frozenset(i for n, i, m in routes if addr in n and (n.prefixlen, m) == (best[0].prefixlen, best[2]))


def route_iface(net: dict, addr) -> "str | None":
    """The interface the routes send `addr` out of, or None when no route matches or routes through different
    interfaces tie on prefix and metric: a rule that matches the out-interface then stays undecided, never guessed."""
    found = route_ifaces(net, addr)
    return next(iter(found)) if len(found) == 1 else None


def _flag_file(path: Path) -> "bool | None":
    text, _ = _read_capped(path, 64)
    return {"0": False, "1": True}.get(text.strip()) if text is not None else None


def _forwarding(conf: Path, extra: "Path | None" = None) -> "bool | None":
    """Whether the kernel can forward this family: on when any interface (or all) has forwarding on, off only when
    every flag reads 0, and None when a flag cannot be read. For IPv4 the input device's own flag decides for a
    packet, so one interface with forwarding on is enough; for IPv6 the same rule can only report more exposure,
    never less."""
    try:
        names = [n for n in os.listdir(conf) if n not in ("lo", "default")]
    except OSError:
        return None
    flags = [_flag_file(conf / n / "forwarding") for n in names] + ([_flag_file(extra)] if extra is not None else [])
    if True in flags:
        return True
    return None if None in flags or not flags else False


def read_netinfo(proc: "Path | None" = None, sys_net: "Path | None" = None) -> dict:
    """What the forward path needs to know: this host's addresses (a packet from another host is addressed to one of
    them before DNAT), the routes (which interface a translated packet leaves on), which interfaces are bridges, and
    whether IP forwarding is on. Loopback addresses count as reachable only when route_localnet is on somewhere (or
    cannot be read). Anything unread is None, so the rules that need it stay undecided instead of guessed."""
    proc = PROC if proc is None else proc
    sys_net = SYS_NET if sys_net is None else sys_net
    notes = []
    out = {"status": "ok", "local": {4: None, 6: None}, "local_ranges": {4: None, 6: None},
           "local_other": {4: (), 6: ()}, "local_ranges_other": {4: (), 6: ()},
           "routes": {4: None, 6: None}, "defaults": frozenset(),
           "bridges": None, "forwarding": {4: None, 6: None}, "localnet": None, "note": ""}
    text, why = _read_capped(proc / "net" / "fib_trie", NET_CAP)
    if text is None:
        notes.append(f"fib_trie: {why}")
    else:
        found, bad, other = parse_fib_trie(text)
        if bad:
            notes.append(f"{plural(bad, 'address', 'addresses')} of fib_trie could not be read")
        out["local"][4] = found
        out["local_other"][4] = tuple(sorted(other))
        out["local_ranges"][4] = parse_fib_ranges(text)
        out["local_ranges_other"][4] = parse_fib_ranges(text, policy=True)
        if out["local_ranges"][4] is None:
            notes.append("fib_trie: a local route stands before the first table header or under a header wallgap does "
                         "not know")
    text, why = _read_capped(proc / "net" / "if_inet6", NET_CAP)
    if text is not None:
        found, bad = parse_if_inet6(text)
        if bad:
            notes.append(f"{plural(bad, 'row')} of if_inet6 could not be read")
        out["local"][6] = tuple(sorted(found))
    elif why != "missing":
        notes.append(f"if_inet6: {why}")
    defaults = set()
    for family, name in ((4, "route"), (6, "ipv6_route")):
        text, why = _read_capped(proc / "net" / name, NET_CAP)
        if text is None:
            if not (family == 6 and why == "missing"):
                notes.append(f"{name}: {why}")
            continue
        routes, found, bad = parse_routes(text, family)
        if family == 6:
            out["local_ranges"][6] = parse_local_ranges6(text)
        if bad:
            notes.append(f"{plural(bad, 'row')} of {name} could not be read")
        out["routes"][family] = routes
        defaults |= found
    out["defaults"] = frozenset(defaults)
    try:
        out["bridges"] = frozenset(n for n in os.listdir(sys_net) if os.path.isdir(sys_net / n / "bridge"))
    except OSError as e:
        notes.append(f"cannot list {sys_net} ({e.strerror})")
    ipv4 = proc / "sys" / "net" / "ipv4"
    out["forwarding"] = {4: _forwarding(ipv4 / "conf", ipv4 / "ip_forward"),
                         6: _forwarding(proc / "sys" / "net" / "ipv6" / "conf")}
    conf = proc / "sys" / "net" / "ipv4" / "conf"
    try:
        flags = [_flag_file(conf / n / "route_localnet") for n in os.listdir(conf) if n not in ("lo", "default")]
        out["localnet"] = True if True in flags else None if None in flags or not flags else False
    except OSError:
        out["localnet"] = None
    if out["local"][4] is not None:
        out["local"][4] = tuple(sorted(a for a in out["local"][4] if out["localnet"] is not False or not a.is_loopback))
    if notes:
        out["status"] = "partial"
        out["note"] = "; ".join(notes)
    return out


def _rewrite_rules(model: dict):
    """Every rule that can translate a destination (DNAT, REDIRECT), with its table key."""
    for chain in model["chains"].values():
        for rule in chain["rules"]:
            ipt = rule.get("ipt")
            if ipt is not None:
                if ipt["target"] is not None and ipt["target"][0] == "rewrite":
                    yield chain["key"][:2], rule
            elif rule["expr"] and any(isinstance(e, dict) and ("dnat" in e or "redirect" in e) for e in rule["expr"]):
                yield chain["key"][:2], rule


def _rule_dnat_to(rule: dict) -> "tuple | None":
    ipt = rule.get("ipt")
    if ipt is not None:
        return ipt["target"][2]
    for item in rule["expr"]:
        if isinstance(item, dict) and "dnat" in item:
            return _nft_dnat_to(item["dnat"])
    return None


def _port_values(values, out: set, proto, limit: int) -> bool:
    """Add (proto, port) for every port in `values` (ints and (first, last) pairs); False past the cap."""
    for v in values:
        first, last = v if isinstance(v, tuple) else (v, v)
        for port in range(max(first, 1), min(last, 65535) + 1):
            for p in proto:
                out.add((p, port))
            if len(out) > limit:
                return False
    return True


def _rule_ports(rule: dict, model: dict, tkey) -> "tuple[list, list]":
    """The protocols and the destination ports (ints and (first, last) pairs) a rule's own port match names."""
    ipt = rule.get("ipt")
    if ipt is not None:
        protos = [c[2].lower() for c in ipt["conds"] if c[0] == "proto" and not c[1]]
        protos += [c[1] for c in ipt["conds"] if c[0] == "l4"]
        found = [p for c in ipt["conds"] if c[0] == "dport" and not c[1] for p in c[2]]
        return protos, found
    protos, found = [], []
    for item in rule["expr"] or ():
        body = item.get("match") if isinstance(item, dict) else None
        left = body.get("left") if isinstance(body, dict) else None
        pay = left.get("payload") if isinstance(left, dict) else None
        if isinstance(pay, dict) and pay.get("field") == "dport" and body.get("op") in ("==", "in"):
            elems, _ = _elements(body.get("right"), model, tkey)
            for e in elems or ():
                rng = e.get("range") if isinstance(e, dict) else None
                if type(e) is int:
                    found.append((e, e))
                elif isinstance(rng, list) and len(rng) == 2 and all(type(x) is int for x in rng):
                    found.append(tuple(rng))
            if pay.get("protocol") in ("tcp", "udp"):
                protos.append(pay["protocol"])
    return protos, found


def dnat_ports(model: dict, limit: int = PUBLISHED_CAP) -> "tuple[set, bool, bool]":
    """The (proto, port) pairs a DNAT rule names, from its own port match. Returns (ports, a rule names no port it can
    be read for, the cap was passed)."""
    ports, open_rule = set(), False
    for tkey, rule in _rewrite_rules(model):
        protos, found = _rule_ports(rule, model, tkey)
        if not found:
            open_rule = True
            continue
        wanted = tuple(sorted({p for p in protos if p in ("tcp", "udp")})) or ("tcp", "udp")
        if not _port_values(found, ports, wanted, limit):
            return ports, open_rule, True
    return ports, open_rule, False


def inner_bridges(model: dict, net: dict) -> frozenset:
    """The bridges a DNAT target lives behind (Docker's docker0 and br-*): a packet from another host never arrives on
    them, the same assumption Docker's own `! -i docker0` rules make. A bridge that carries a default route is the
    uplink and is never counted. When routes to a target tie through several interfaces, none of them is the route
    for sure (a LAN bridge can share the subnet): a tied bridge counts only when the DNAT rule itself leaves out the
    packets that arrive on it, as Docker's `! -i docker0` does; otherwise the DNAT and the forward rules that match it
    stay undecided, never guessed."""
    bridges = (net or {}).get("bridges")
    if not bridges:
        return frozenset()
    found = set()
    for _, rule in _rewrite_rules(model):
        to = _rule_dnat_to(rule)
        if to is not None:
            tied = route_ifaces(net, ipaddress.ip_address(to[0]))
            for iface in tied:
                if iface in bridges and iface not in net["defaults"] and (len(tied) == 1 or _excludes_iif(rule, iface)):
                    found.add(iface)
    return frozenset(found)


IIF_KEYS = ({"meta": {"key": "iifname"}}, {"meta": {"key": "iif"}})


def _excludes_iif(rule: dict, iface: str) -> bool:
    """True when a DNAT rule's own match leaves out the packets that arrive on `iface`: iptables `! -i docker0`, or nft
    `iifname != "docker0"` among the matches before the rule's first statement."""
    ipt = rule.get("ipt")
    if ipt is not None:
        return any(c[0] == "iface" and c[1] and c[2] == iface for c in ipt["conds"])
    for item in rule.get("expr") or ():
        body = item.get("match") if isinstance(item, dict) and len(item) == 1 else None
        if not isinstance(body, dict):
            break
        if body.get("op") == "!=" and body.get("left") in IIF_KEYS and body.get("right") == iface:
            return True
    return False


def _local(net: dict, family: int):
    return ((net or {}).get("local") or {}).get(family)


LOOPBACK_NET4 = ipaddress.ip_network("127.0.0.0/8")


def _local_nets(net: dict, family: int):
    """The local ranges a packet from another host can be addressed to, or None when they could not be read: IPv4
    AnyIP routes of the local and main tables, and 127.0.0.0/8 while route_localnet is on; every IPv6 local route but
    a default one (`local ::/0` makes a host take every address, so only a policy-routing table holds it, such as a
    TPROXY table)."""
    nets = ((net or {}).get("local_ranges") or {}).get(family, ())
    if nets is None:
        return None
    if family == 6:
        return tuple(n for n in nets if n.prefixlen)
    return tuple(nets) + ((LOOPBACK_NET4,) if (net or {}).get("localnet") is True else ())


def find_dnat(model: dict, net: dict, family: int, proto: str, port: int, not_iif=frozenset(),
              budget: int = STEP_BUDGET, deadline_at: "float | None" = None) -> dict:
    """Whether a new connection from another host to this port is translated by DNAT on the prerouting path: yes (the
    targets), maybe (only some packets: it depends on the source, an interface, a rate), no, or unknown."""
    unknown = {"state": "unknown", "rewrites": [], "decided_by": [], "notes": []}
    if model["broken"] or model["truncated"] or model["blind"].get(family):
        return dict(unknown, notes=["the ruleset could not be read in full"])
    if deadline_at is not None and time.monotonic() >= deadline_at:
        return dict(unknown, notes=["stopped at the run's deadline"])
    pkt = {"family": family, "proto": proto, "dport": port, "orig_dport": port, "hook": "prerouting", "dnat": False,
           "daddr": None, "local": _local(net, family), "oif": None, "not_iif": not_iif, "to_host": True}
    pkt["local_nets"] = _local_nets(net, family)
    families = FILTER_FAMILIES[family]
    chains = sorted((c for c in model["chains"].values() if _active(model, c) and c["hook"] == "prerouting"
                     and c["type"] == "nat" and c["key"][0] in families), key=_prio_key)
    ctx = {"steps": 0, "budget": budget, "memo": {}, "nat": True, "deadline": deadline_at}
    collected, partial = [], False
    try:
        for chain in chains:
            out = _chain_outcomes(model, chain["key"], pkt, ctx, [])
            if UNKNOWN in out or DROP in out:
                why = out.get(UNKNOWN, []) + [dict(e, reason="a drop in a NAT chain, not modelled") for e in out.get(DROP, [])]
                rewrites = (collected + out.get(REWRITE, []))[:ENTRIES_SHOWN]
                return dict(unknown, rewrites=rewrites, decided_by=why[:ENTRIES_SHOWN])
            if REWRITE in out:
                collected += out[REWRITE]
                if not (ACCEPT in out or NEXT in out):
                    return {"state": "maybe" if partial else "yes", "rewrites": collected[:ENTRIES_SHOWN],
                            "decided_by": collected[:ENTRIES_SHOWN], "notes": []}
                partial = True
        if collected:
            return {"state": "maybe", "rewrites": collected[:ENTRIES_SHOWN], "decided_by": collected[:ENTRIES_SHOWN],
                    "notes": []}
    except _Budget:
        return dict(unknown, notes=[f"the step budget of {budget} rule visits ran out"])
    except _Deadline:
        return dict(unknown, notes=["stopped at the run's deadline"])
    except RecursionError:
        return dict(unknown, notes=["the ruleset is nested too deeply"])
    return {"state": "no", "rewrites": [], "decided_by": [], "notes": []}


def judge_forward(model: dict, net: dict, family: int, proto: str, port: int, to, not_iif=frozenset(),
                  budget: int = STEP_BUDGET, deadline_at: "float | None" = None) -> dict:
    """The forward-path verdict for a published port, judged on the translated packet: the container's address and
    port, leaving on the interface the route names. Only conntrack's original-tuple matches see the published
    port. `path` is "input" only on the input-path judge of a target on this host, the marker reconcile reads;
    `target_path` names where the target is for the report: "input" for this host (one of its addresses, a local range
    or a loopback address), "forward" for another host, None when wallgap cannot place it. It says where the target
    is, not that rules on that path decided: a kernel drop or an unknown verdict carries it too."""
    def fixed(verdict, note, target_path=None):
        return {"verdict": verdict, "decided_by": [], "notes": [note], "not_modelled": [], "target_path": target_path}
    if to is None:
        return fixed("unknown", "a NAT target wallgap cannot follow (REDIRECT, an address range or a map)")
    addr = ipaddress.ip_address(to[0])
    if addr.version != family:
        return fixed("unknown", "a DNAT target of the other address family")
    local = _local(net, family)
    if addr.is_loopback:
        if family == 6:
            return fixed("unknown", "a DNAT target on the IPv6 loopback address, which wallgap does not follow", "input")
        localnet = (net or {}).get("localnet")
        if localnet is False:
            return fixed("deny", "a DNAT target on a loopback address while route_localnet is off: the kernel drops "
                                 "the translated packet", "input")
        if localnet is None:
            return fixed("unknown", "a DNAT target on a loopback address, and route_localnet could not be read", "input")
    if local is None:
        return fixed("unknown", "this host's own addresses could not be read, so wallgap cannot tell whether the DNAT "
                                "target is this host (input path) or another one (forward path)")
    ranges = ((net or {}).get("local_ranges") or {}).get(family, ())
    if ranges is None and not addr.is_loopback and addr not in local:
        return fixed("unknown", "this host's local routes could not be read, so wallgap cannot tell whether the DNAT "
                                "target is delivered here (input path) or forwarded")
    own_other = ((net or {}).get("local_other") or {}).get(family) or ()
    if addr in own_other and not any(addr in r4 for r4 in ranges or ()):
        return fixed("unknown", "the DNAT target is a local address only in a routing table other than local and main "
                                "(policy routing), so wallgap cannot tell whether it is delivered here (input path) or "
                                "forwarded")
    if family == 6 and addr not in local and any(addr in r6 for r6 in ranges):
        return fixed("unknown", "a local route covers the DNAT target, and /proc/net/ipv6_route does not say which "
                                "routing table holds it (the local table or a policy-routing table), so wallgap cannot "
                                "tell whether it is delivered here (input path) or forwarded")
    if addr.is_loopback or addr in local or any(addr in r for r in ranges):
        pkt = {"family": family, "proto": proto, "dport": to[1] or port, "orig_dport": port, "hook": "input",
               "dnat": True, "daddr": addr, "local": local, "oif": None, "not_iif": not_iif, "to_host": True}
        return dict(judge(model, pkt, budget, deadline_at), path="input", target_path="input")
    ranges_other = ((net or {}).get("local_ranges_other") or {}).get(family) or ()
    if any(addr in p for p in ranges_other) and (net or {}).get("forwarding", {}).get(family) is False:
        return fixed("unknown", "a local route in a policy-routing table covers the DNAT target and IP forwarding is "
                                "off, so whether a policy rule delivers it here (input path) cannot be read")
    if (net or {}).get("forwarding", {}).get(family) is False:
        return fixed("deny", "IP forwarding is off, so the kernel does not forward the translated packet", "forward")
    pkt = {"family": family, "proto": proto, "dport": to[1] or port, "orig_dport": port, "hook": "forward", "dnat": True,
           "daddr": addr, "local": _local(net, family), "oif": route_iface(net, addr), "not_iif": not_iif,
           "to_host": False}
    got = judge(model, pkt, budget, deadline_at)
    if got["verdict"] == "deny" and any(addr in p for p in ranges_other):
        got = dict(got, verdict="conditional", notes=got["notes"] + [
            "a local route in a policy-routing table covers the DNAT target, so a policy rule wallgap cannot read may "
            "deliver it here (input path) instead of forwarding it"])
    return dict(got, target_path="forward")


def _one_verdict(verdicts: list) -> str:
    kinds = {v["verdict"] for v in verdicts}
    if "unknown" in kinds:
        return "unknown"
    return kinds.pop() if len(kinds) == 1 else "conditional"


def judge_published(model: "dict | None", net: dict, listeners: list, budget: int = STEP_BUDGET,
                    deadline_at: "float | None" = None) -> dict:
    """Every port a DNAT rule names, and every listener's port, walked through the prerouting NAT chains of each
    family. A port that is (or may be) translated gets a record with its forward-path verdict."""
    if model is None:
        return {"status": "unchecked", "records": [], "note": "no firewall ruleset to read"}
    ports, open_rule, capped = dnat_ports(model)
    ports |= {(x["proto"], x["port"]) for x in listeners}
    not_iif = inner_bridges(model, net)
    records, notes, status = [], [], "ok"
    for proto, port in sorted(ports):
        if deadline_at is not None and time.monotonic() >= deadline_at:
            status = "partial"
            notes.append("stopped at the run's deadline")
            break
        for family in (4, 6):
            walk = find_dnat(model, net, family, proto, port, not_iif, budget, deadline_at)
            if walk["state"] == "no":
                continue
            targets = list(dict.fromkeys(e.get("to") for e in walk["rewrites"]))
            forward = [judge_forward(model, net, family, proto, port, t, not_iif, budget, deadline_at) for t in targets]
            if walk["state"] == "unknown" or not forward:
                fwd = {"verdict": "unknown", "decided_by": walk["decided_by"], "notes": walk["notes"], "not_modelled": []}
            elif len(forward) == 1:
                fwd = forward[0]
            else:
                joined = {}
                for f in forward:
                    _merge(joined, {ACCEPT: _entries(f["decided_by"], f.get("decided_cut", False))})
                by = joined.get(ACCEPT, _Entries())
                fwd = {"verdict": _one_verdict(forward), "decided_by": list(by), "decided_cut": by.cut,
                       "notes": list(dict.fromkeys(n for f in forward for n in f["notes"])), "not_modelled": []}
                if all(f.get("path") == "input" for f in forward):
                    fwd["path"] = "input"
                places = {f.get("target_path") for f in forward}
                if len(places) == 1:
                    fwd["target_path"] = places.pop()
            records.append({"proto": proto, "port": port, "family": family, "state": walk["state"],
                            "to": targets, "nat_rules": walk["rewrites"][:ENTRIES_SHOWN], "forward": fwd,
                            "container": None, "config_status": "unchecked"})
    if open_rule:
        status = "partial" if status == "ok" else status
        notes.append("a DNAT rule names no port wallgap can read, so only the ports it names elsewhere and listener ports "
                     "are checked")
    if capped:
        status = "truncated"
        notes.append(f"DNAT rules name more than {PUBLISHED_CAP} ports")
    return {"status": status, "records": records, "note": "; ".join(notes)}


def _open_dir(name, dir_fd: "int | None", owner_uid: "int | None") -> "tuple[int | None, str, str]":
    """A folder opened without following a link; it must be owned by `owner_uid` and not writable by group or others
    (whoever can write it could plant a container config)."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, "missing", "missing"
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            return None, "untrusted", "a link or not a folder, not followed"
        return None, "failed", f"cannot open ({e.strerror})"
    try:
        st = os.fstat(fd)
    except OSError as e:
        os.close(fd)
        return None, "failed", f"cannot read its mode ({e.strerror})"
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        return None, "untrusted", "not a folder"
    if owner_uid is not None and _unsafe(st, owner_uid):
        os.close(fd)
        return None, "untrusted", "not owned by root or writable by group or others"
    return fd, "ok", ""


def _docker_pairs(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise DockerError("a duplicate key")
        seen[key] = value
    return seen


def _docker_constant(name):
    raise DockerError("NaN or Infinity")


def _docker_json(data: bytes, where: str):
    """Strict JSON (as for nft). An error names the file and an offset, never a value from it."""
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_docker_pairs, parse_constant=_docker_constant)
    except UnicodeDecodeError as e:
        raise DockerError(f"{where}: not UTF-8 (byte {e.start})") from None
    except json.JSONDecodeError as e:
        raise DockerError(f"{where}: not valid JSON (character {e.pos})") from None
    except RecursionError:
        raise DockerError(f"{where}: nested too deeply") from None
    except DockerError as e:
        raise DockerError(f"{where}: {e}") from None
    except ValueError:
        raise DockerError(f"{where}: a number wallgap refuses") from None


def _get(doc, *keys):
    for key in keys:
        doc = doc.get(key) if isinstance(doc, dict) else None
    return doc


def parse_container(data: bytes, where: str) -> dict:
    """The allowlisted fields of one config.v2.json: the name, the image, whether it runs, its network addresses
    and its published ports. The parsed document is dropped at once; the environment, labels, mounts and the command
    are never kept."""
    doc = _docker_json(data, where)
    try:
        name, image, running = _get(doc, "Name"), _get(doc, "Config", "Image"), _get(doc, "State", "Running") is True
        pid, started = _get(doc, "State", "Pid"), _get(doc, "State", "StartedAt")
        pid = pid if type(pid) is int and pid > 0 else None
        started = started if isinstance(started, str) and len(started) <= 40 else None
        nets, ports = _get(doc, "NetworkSettings", "Networks"), _get(doc, "NetworkSettings", "Ports")
        addrs = []
        for value in (nets.values() if isinstance(nets, dict) else ()):
            for key in ("IPAddress", "GlobalIPv6Address"):
                got = _get(value, key)
                if isinstance(got, str) and got:
                    try:
                        addrs.append(str(ipaddress.ip_address(got)))
                    except ValueError:
                        pass
        published = []
        for key, binds in (ports.items() if isinstance(ports, dict) else ()):
            key_match = _PORT_KEY.fullmatch(key) if isinstance(key, str) else None
            for bind in (binds if key_match and isinstance(binds, list) else ()):
                host_port, host_ip = _get(bind, "HostPort"), _get(bind, "HostIp")
                if isinstance(host_port, str) and _HOST_PORT.fullmatch(host_port) and isinstance(host_ip, str):
                    published.append({"proto": key_match[2], "port": int(host_port), "host_ip": host_ip,
                                      "container_port": int(key_match[1])})
    finally:
        del doc
    if not isinstance(name, str) or not isinstance(image, str):
        raise DockerError(f"{where}: no readable Name or Config.Image")
    return {"name": sanitize(name[1:] if name.startswith("/") else name), "image": sanitize(image), "running": running,
            "addrs": addrs, "ports": published, "pid": pid, "started": started}


def _docker_root(daemon_json: Path, owner_uid: "int | None") -> "tuple[Path | None, str]":
    """The data root: /var/lib/docker unless daemon.json names another (`data-root`)."""
    data, kind, why = read_config(daemon_json, DOCKER_FILE_CAP, owner_uid)
    if kind == "missing":
        return DOCKER_ROOT, ""
    if data is None:
        return None, f"daemon.json: {why}"
    try:
        root = _get(_docker_json(data, "daemon.json"), "data-root")
    except DockerError as e:
        return None, str(e)
    if root is None:
        return DOCKER_ROOT, ""
    if not isinstance(root, str) or not root.startswith("/") or ".." in root.split("/"):
        return None, "daemon.json: a data-root wallgap does not follow"
    return Path(root), ""


def read_docker_config(euid: "int | None" = None, root: "Path | None" = None, owner_uid: "int | None" = 0,
                       daemon_json: Path = DOCKER_DAEMON_JSON) -> dict:
    """The containers' allowlisted config fields, read as root only, without following a link at any step (the data
    root, containers/, each container folder, config.v2.json), with caps per file, in total and on the number of
    containers."""
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    result = {"status": "ok", "containers": [], "note": ""}
    if euid != 0:
        return dict(result, status="unchecked", note="not root: the container config is root's only")
    if root is None:
        root, why = _docker_root(daemon_json, owner_uid)
        if root is None:
            return dict(result, status="partial", note=why)
    fd, kind, why = _open_dir(str(root), None, owner_uid)
    if fd is None:
        return dict(result, status="missing" if kind == "missing" else kind, note=f"{root}: {why}")
    problems, total = [], 0
    try:
        cfd, kind, why = _open_dir("containers", fd, owner_uid)
        if cfd is None:
            return dict(result, status="missing" if kind == "missing" else kind, note=f"{root}/containers: {why}")
        try:
            names = sorted(n for n in os.listdir(cfd) if CONTAINER_ID.fullmatch(n))
            if len(names) > CONTAINERS_CAP:
                return dict(result, status="truncated", note=f"more than {CONTAINERS_CAP} containers")
            for name in names:
                where = f"containers/{name[:12]}/config.v2.json"
                sfd, kind, why = _open_dir(name, cfd, owner_uid)
                if sfd is None:
                    problems.append(f"containers/{name[:12]}: {why}")
                    continue
                try:
                    data, kind, why = read_config("config.v2.json", DOCKER_FILE_CAP, owner_uid, dir_fd=sfd)
                finally:
                    os.close(sfd)
                if data is None:
                    if kind != "missing":
                        problems.append(f"{where}: {why}")
                    continue
                total += len(data)
                if total > DOCKER_TOTAL_CAP:
                    return dict(result, status="truncated", containers=result["containers"],
                                note=f"the container configs pass the cap of {DOCKER_TOTAL_CAP} bytes")
                try:
                    found = parse_container(data, where)
                except DockerError as e:
                    problems.append(str(e))
                    continue
                result["containers"].append(dict(found, id12=name[:12]))
        finally:
            os.close(cfd)
    finally:
        os.close(fd)
    if problems:
        return dict(result, status="partial", note="; ".join(problems[:ENTRIES_SHOWN]))
    return result


def docker_in_kernel(model: "dict | None") -> "bool | None":
    """Positive evidence that Docker manages this host's firewall: a table or chain whose name starts with docker
    (DOCKER, DOCKER-USER, DOCKER-FORWARD, docker-bridges). None when there is no ruleset to look at."""
    if model is None:
        return None
    names = [k[1] for k in model["tables"]] + [k[2] for k in model["chains"]]
    return any(n.lower().startswith("docker") for n in names)


def is_docker_proxy(owner: dict) -> bool:
    """docker-proxy is known by its executable's path and uid 0, never by the process name, which any user can set."""
    return owner.get("uid") == 0 and owner.get("exe") in DOCKER_PROXY_EXES


def _bind_fits(host_ip: str, item: dict) -> bool:
    if host_ip == "":
        return True
    if host_ip in ("0.0.0.0", "::"):
        return item["scope"] == "wildcard" and (host_ip == "::") == (item["family"] == 6)
    return host_ip == item["bind"]


def _container_ref(c: dict) -> dict:
    return {"name": c["name"], "image": c["image"], "id12": c["id12"]}


def attach_docker(listeners: list, published: dict, config: dict) -> "list[str]":
    """Names on top of the kernel's answer: each published port's DNAT target is matched to the container with that
    address, and each docker-proxy listener to the container that publishes its port. Each listener gets its
    effective verdict per family: the forward path when its port is translated, the input path when not."""
    notes = []
    read = config["status"] in ("ok", "partial")
    running = [c for c in config["containers"] if c["running"]]
    for rec in published["records"]:
        hits = [c for c in running if any(t is not None and t[0] in c["addrs"] for t in rec["to"])]
        if not read:
            rec["config_status"] = "unchecked"
        elif len(hits) == 1:
            rec["container"], rec["config_status"] = _container_ref(hits[0]), "matched"
        else:
            rec["config_status"] = "no running container has this address" if not hits else "several containers match"
            notes.append(f"{rec['port']}/{rec['proto']} (IPv{rec['family']}): {rec['config_status']}")
    by_key = {(r["family"], r["proto"], r["port"]): r for r in published["records"]}
    for item in listeners:
        item["forward"], item["effective"] = {}, {}
        proxy = any(is_docker_proxy(o) for o in item.get("owners", []))
        if proxy:
            hits = [c for c in running if any(p["proto"] == item["proto"] and p["port"] == item["port"]
                                              and _bind_fits(p["host_ip"], item) for p in c["ports"])]
            item["service"] = {"kind": "docker-proxy", "container": _container_ref(hits[0]) if len(hits) == 1 else None}
        for family, verdict in item.get("input", {}).items():
            rec = by_key.get((family, item["proto"], item["port"]))
            if rec is None or published["status"] == "unchecked":
                item["effective"][family] = verdict["verdict"]
                continue
            item["forward"][family] = rec["forward"]
            item.setdefault("dnat_state", {})[family] = rec["state"]
            item.setdefault("dnat_to", {})[family] = rec["to"]
            if rec["state"] == "yes":
                item["effective"][family] = rec["forward"]["verdict"]
            elif rec["state"] == "maybe":
                item["effective"][family] = _one_verdict([verdict, rec["forward"]])
            else:
                item["effective"][family] = "unknown"
    return list(dict.fromkeys(notes))[:ENTRIES_SHOWN]


def docker_status(model: "dict | None", config: dict, wiped: bool = False) -> str:
    """not-applicable only on positive evidence: a ruleset with no Docker table or chain, and no running dockerd
    whose rules should be there. A dockerd whose state or settings cannot be told keeps it partial."""
    seen = docker_in_kernel(model)
    if seen is None:
        return "unchecked"
    if not seen and not wiped:
        return "partial" if config["status"] == "partial" else "not-applicable"
    return "partial" if config["status"] == "missing" else config["status"]


DOCKERD_EXES = frozenset(("/usr/bin/dockerd", "/usr/sbin/dockerd", "/usr/local/bin/dockerd", "/bin/dockerd"))
DOCKERD_FLAGS = ("--iptables", "--config-file", "--data-root", "--firewall-backend")
CMDLINE_CAP = 64 * 1024
PROC_WALK_MAX = 1000000
ALIVE_SLACK_S = 2.0


def _status_line(text: str, key: str) -> "list | None":
    for line in text.splitlines():
        if line.startswith(key + ":"):
            return line[len(key) + 1:].split()
    return None


def _read_small(path: Path, cap: int = 8192) -> "bytes | None":
    try:
        with open(path, "rb") as fh:
            return fh.read(cap + 1)
    except OSError:
        return None


def find_dockerd(proc: "Path | None" = None, euid: "int | None" = None, deadline_at: "float | None" = None) -> dict:
    """found: exactly one process with a known dockerd executable, uid 0 on all four Uid fields (not os.stat) and
    this process's network and mount namespaces. absent: the whole /proc walk ran as root and no uid-0 process is
    named dockerd or runs a known dockerd executable. unknown: anything else, such as a uid-0 'dockerd' with another,
    deleted or unreadable executable, or in another namespace. A name only ever lowers certainty."""
    proc = PROC if proc is None else proc
    euid = (os.geteuid() if hasattr(os, "geteuid") else -1) if euid is None else euid
    out = {"state": "unknown", "pid": None, "args": [], "note": ""}
    if euid != 0:
        return dict(out, note="not root: other users' processes cannot be read")
    try:
        mine = {ns: os.readlink(proc / "self" / "ns" / ns) for ns in ("net", "mnt")}
        pids = sorted((n for n in os.listdir(proc) if n.isdigit()), key=int)
    except OSError as e:
        return dict(out, note=f"cannot read {proc} ({e.strerror})")
    found, doubt, elsewhere = [], [], []
    for i, pid in enumerate(pids):
        if i >= PROC_WALK_MAX or (deadline_at is not None and time.monotonic() >= deadline_at):
            return dict(out, note="the process walk stopped before the end")
        raw = _read_small(proc / pid / "status")
        if raw is None:
            continue
        text = raw.decode("utf-8", "replace")
        name, uids = (_status_line(text, "Name") or [""])[0], _status_line(text, "Uid") or []
        if uids != ["0", "0", "0", "0"]:
            continue
        try:
            exe = os.readlink(proc / pid / "exe")
        except FileNotFoundError:
            exe = None
        except OSError:
            exe = "?"
        if exe not in DOCKERD_EXES and name != "dockerd":
            continue
        try:
            same = all(os.readlink(proc / pid / "ns" / ns) == mine[ns] for ns in ("net", "mnt"))
        except OSError:
            same = False
        if exe in DOCKERD_EXES and same:
            found.append(pid)
        elif exe in DOCKERD_EXES:
            elsewhere.append("a dockerd in another namespace")
        else:
            doubt.append(f"a root process named dockerd (executable {sanitize(str(exe), 80)})")
    if len(found) == 1 and not doubt:
        raw = _read_small(proc / found[0] / "cmdline", CMDLINE_CAP)
        if raw is None or len(raw) > CMDLINE_CAP:
            return dict(out, note="dockerd's command line cannot be read in full")
        args = [sanitize(a.decode("utf-8", "replace"), 400) for a in raw.split(b"\0") if a]
        return {"state": "found", "pid": int(found[0]), "args": args, "note": ""}
    if found or doubt or elsewhere:
        return dict(out, note="; ".join(([f"{len(found)} dockerd processes"] if len(found) > 1 else []) + doubt
                                        + elsewhere[:1])[:400])
    return {"state": "absent", "pid": None, "args": [], "note": "dockerd was not found"}


def dockerd_flags(args: list) -> dict:
    """The command-line settings that override daemon.json. A value wallgap cannot follow is listed as bad."""
    out = {"iptables": None, "config_file": None, "data_root": None, "backend": None, "bad": []}
    keys = {"--iptables": "iptables", "--config-file": "config_file", "--data-root": "data_root",
            "--firewall-backend": "backend"}
    i = 1
    while i < len(args):
        arg = args[i]
        for flag in DOCKERD_FLAGS:
            if arg == flag or arg.startswith(flag + "="):
                if "=" in arg:
                    value = arg.split("=", 1)[1]
                elif flag == "--iptables":
                    value = "true"
                else:
                    i += 1
                    value = args[i] if i < len(args) else None
                out[keys[flag]] = value
        i += 1
    if out["iptables"] is not None:
        out["iptables"] = {"true": True, "1": True, "false": False, "0": False}.get(str(out["iptables"]).lower(), "bad")
        if out["iptables"] == "bad":
            out["bad"].append("--iptables has a value wallgap cannot read")
    for key, flag in (("config_file", "--config-file"), ("data_root", "--data-root")):
        value = out[key]
        if value is not None and (not value.startswith("/") or ".." in value.split("/")):
            out["bad"].append(f"{flag} names a path wallgap does not follow")
    return out


def docker_settings(dockerd: dict, daemon_json: Path = DOCKER_DAEMON_JSON, owner_uid: "int | None" = 0) -> dict:
    """Whether this dockerd writes iptables rules, with which backend, and where its data lives: the command line
    first, then its daemon.json. Anything wallgap cannot read with certainty is unknown, never a default."""
    flags = dockerd_flags(dockerd["args"])
    out = {"state": "unknown", "iptables": None, "data_root": None, "note": ""}
    if flags["bad"]:
        return dict(out, note="; ".join(flags["bad"]))
    path = Path(flags["config_file"]) if flags["config_file"] else daemon_json
    data, kind, why = read_config(path, DOCKER_FILE_CAP, owner_uid)
    if data is None and kind != "missing":
        return dict(out, note=f"{sanitize(str(path), 120)}: {why}")
    try:
        doc = {} if data is None else _docker_json(data, "daemon.json")
    except DockerError as e:
        return dict(out, note=str(e))
    if not isinstance(doc, dict):
        return dict(out, note="daemon.json is not an object")
    iptables = flags["iptables"] if flags["iptables"] is not None else doc.get("iptables", True)
    if type(iptables) is not bool:
        return dict(out, note="daemon.json: iptables is not true or false")
    backend = flags["backend"] if flags["backend"] is not None else doc.get("firewall-backend")
    if backend not in (None, "iptables"):
        return dict(out, note="a firewall backend other than iptables (not covered)")
    root = flags["data_root"] if flags["data_root"] is not None else doc.get("data-root", DOCKER_ROOT.as_posix())
    if not isinstance(root, str) or not root.startswith("/") or ".." in root.split("/"):
        return dict(out, note="a data-root wallgap does not follow")
    return {"state": "ok", "iptables": iptables, "data_root": Path(root), "note": ""}


def _started_at(text) -> "float | None":
    """Docker's State.StartedAt (RFC 3339 in UTC, nanoseconds) as seconds since the epoch."""
    m = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:[.]([0-9]{1,9}))?Z", str(text or ""))
    if m is None:
        return None
    try:
        base = datetime.datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    return base.timestamp() + (int(m[2]) / 10 ** len(m[2]) if m[2] else 0.0)


def _process_start(proc: Path, pid: int) -> "float | None":
    """When a process started, in seconds since the epoch: the boot time plus field 22 of its stat."""
    ticks = _starttime(proc, str(pid))
    raw = _read_small(proc / "stat", 1 << 20)
    if ticks is None or raw is None:
        return None
    for line in raw.decode("ascii", "replace").splitlines():
        if line.startswith("btime "):
            try:
                return int(line.split()[1]) + ticks / os.sysconf("SC_CLK_TCK")
            except (ValueError, IndexError, OSError, AttributeError):
                return None
    return None


def container_alive(c: dict, listeners: list, proc: "Path | None" = None) -> bool:
    """The config's Running flag may be stale after a crash or a restart. A container counts as running only with
    a docker-proxy (by executable and uid) listening on one of its ports, or its State.Pid alive and started within 2 s
    of its State.StartedAt (a reused pid fails the second test)."""
    ports = {(p["proto"], p["port"]) for p in c.get("ports", [])}
    for item in listeners:
        if (item["proto"], item["port"]) in ports and any(is_docker_proxy(o) for o in item.get("owners", [])):
            return True
    if c.get("pid") is None:
        return False
    began, said = _process_start(PROC if proc is None else proc, c["pid"]), _started_at(c.get("started"))
    return began is not None and said is not None and abs(began - said) <= ALIVE_SLACK_S


def docker_folder() -> bool:
    """Whether Docker's default containers folder exists (a stat, nothing read)."""
    return os.path.isdir(DOCKER_ROOT / "containers")


def judge_listeners(listeners: list, model: "dict | None", budget: int = STEP_BUDGET,
                    deadline_at: "float | None" = None, net: "dict | None" = None) -> None:
    """The input-path verdict per family a listener can be reached by (judged_as). With the network facts, the packet
    is addressed to the listener's own address, or to any local address for a wildcard listener."""
    for item in listeners:
        item["input"] = {}
        for family in item["judged_as"]:
            if model is None:
                item["input"][family] = {"verdict": "unchecked", "decided_by": [], "notes": [], "not_modelled": [],
                                         "labels": []}
                continue
            pkt = {"family": family, "proto": item["proto"], "dport": item["port"], "orig_dport": item["port"],
                   "hook": "input", "dnat": False}
            if net is not None:
                pkt.update(local=_local(net, family), not_iif=frozenset(), to_host=True, daddr=None,
                           local_nets=_local_nets(net, family))
                ip = ipaddress.ip_address(item["bind"])
                ip = ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped is not None else ip
                if item["scope"] != "wildcard" and ip.version == family:
                    pkt["daddr"] = ip
            item["input"][family] = dict(judge(model, pkt, budget, deadline_at), labels=[])


FINDINGS = {"HEA001": ("high", "docker-published-past-deny"), "HEA002": ("high", "family-gap"),
            "HEA003": ("medium", "listener-default-accept"), "HEA004": ("medium", "docker-config-kernel-mismatch"),
            "HEA005": ("low", "allow-rule-no-listener"), "HEA006": ("note", "loopback-listener-with-allow"),
            "HEA007": ("medium", "verdict-unknown")}
LEVELS = ("note", "low", "medium", "high")
FAIL_ON = "medium"
ALLOW_PORTS_CAP = 4096
SCAN_SHARE_S = 5.0
ALLOW_RANGE_MAX = 64
FINDINGS_SHOWN = 50
SCOPE_NOTE = "local rules only, not an outside-in scan"


def quote(value) -> str:
    """A host value in a sentence (a name, an image, a chain, a comment) is quoted, with its backslashes and
    quotes escaped, then sanitized, so it can never close the quote or pose as wallgap's own words."""
    return '"' + sanitize(str(value).replace(chr(92), chr(92) * 2).replace('"', chr(92) + '"')) + '"'


def _explicit(verdict: dict) -> bool:
    return any(not e.get("policy") for e in verdict.get("decided_by", []))


def _policy_only(verdict: dict) -> bool:
    """True when only chain policies decided; never for a list that was cut (an entry left out may be a rule)."""
    got = verdict.get("decided_by", [])
    return bool(got) and not verdict.get("decided_cut") and all(e.get("policy") for e in got)


DPORT_CONDS = ("dport", "ports", "origdport")


def _port_key(node) -> bool:
    """True when an nft expression reads a destination port in any form: a payload dport (also inside a
    concatenation), a raw payload offset (it may be one), or ct proto-dst."""
    if isinstance(node, list):
        return any(_port_key(v) for v in node)
    if not isinstance(node, dict):
        return False
    pay = node.get("payload")
    if isinstance(pay, dict) and (pay.get("field") == "dport" or "field" not in pay):
        return True
    ct = node.get("ct")
    if isinstance(ct, dict) and ct.get("key") == "proto-dst":
        return True
    return any(_port_key(v) for v in node.values() if isinstance(v, (dict, list)))


def _names_port(rule: dict) -> bool:
    """True when a rule's own match names a destination port in any form, negated or not, or when it decides by a
    verdict map whose key reads a port. A rule, or a verdict map key, wallgap cannot read counts as naming one."""
    ipt = rule.get("ipt")
    if ipt is not None:
        return any(c[0] in DPORT_CONDS for c in ipt["conds"])
    if rule.get("expr") is None:
        return True
    for item in rule["expr"]:
        if not isinstance(item, dict) or len(item) != 1:
            return True
        vmap = item.get("vmap")
        if "vmap" in item and not (isinstance(vmap, dict) and isinstance(vmap.get("key"), dict)
                                   and not _port_key(vmap["key"])):
            return True
        body = item.get("match")
        if isinstance(body, dict) and (_port_key(body.get("left")) or _port_key(body.get("right"))):
            return True
    return False


PORT_STOPS = ("drop", "reject", "return", "goto")


def _spares_port(rule: dict, pkt: dict, model: dict, tkey) -> bool:
    """True when a rule that sends packets away (drop, reject, return or goto) misses this packet only because its
    destination port is in the rule's one negated port match (`tcp dport != 22 drop`, `! --dport 22 -j RETURN`), and
    every other match of the rule surely holds for it. Every other port goes away there, so a later accept on this path
    names the port. A match that only may hold (an interface or source match) or that wallgap cannot read, an
    either-port match (`--ports`) or a second port match makes the rule spare nothing: other packets to every port
    pass it."""
    ipt = rule.get("ipt")
    if ipt is not None:
        if ipt["stop"] is not None or ipt["target"] is None or ipt["target"][0] not in PORT_STOPS \
                or not any(c[0] in DPORT_CONDS and c[1] for c in ipt["conds"]):
            return False
        port_conds = [c for c in ipt["conds"] if c[0] in DPORT_CONDS]
        if len(port_conds) != 1 or port_conds[0][0] == "ports":
            return False
        named = False
        for cond in ipt["conds"]:
            if cond[0] in DPORT_CONDS and cond[1] and _ipt_cond((cond[0], False) + tuple(cond[2:]), pkt) == YES:
                named = True
            elif _ipt_cond(cond, pkt) != YES:
                return False
        return named
    expr = rule.get("expr") or ()
    if not any(isinstance(i, dict) and isinstance(i.get("match"), dict) and i["match"].get("op") == "!="
               and _port_key(i["match"].get("left")) for i in expr):
        return False
    if sum(1 for i in expr if isinstance(i, dict) and isinstance(i.get("match"), dict)
           and _port_key(i["match"].get("left"))) != 1:
        return False
    named = False
    for item in expr:
        if not isinstance(item, dict) or len(item) != 1:
            return False
        (kind, body), = item.items()
        if kind in PORT_STOPS:
            return named
        if kind in NO_EFFECT:
            continue
        if kind != "match" or not isinstance(body, dict):
            return False
        if body.get("op") == "!=" and _port_key(body.get("left")) and _match(dict(body, op="=="), pkt, model, tkey) == YES:
            named = True
        elif _match(body, pkt, model, tkey) != YES:
            return False
    return False


def _reaches_listener(item: dict, targets: list) -> bool:
    """True when every target of a DNAT to this host is this listener's own port and address (a wildcard listener
    takes any address of its family)."""
    return bool(targets) and all(
        t is not None and (t[1] or item["port"]) == item["port"]
        and (item["scope"] == "wildcard" or t[0] == item["bind"]) for t in targets)


def _open_accept(verdict: dict, model: "dict | None") -> bool:
    """True when the allow rests only on chain policies and on accept rules whose own match names no destination
    port, each reached without a rule that names one: a catch-all accept opens every port as a policy accept does.
    An accept this packet reached only through a jump, goto or verdict map that names a port, or after a rule that
    sent the other ports away (both tagged in the walk), a deciding rule wallgap cannot find or read again, and a list
    of deciding rules that was cut count as naming the port, so this never adds a finding on a guess. An accept also
    reached without such a rule is judged by that path."""
    got = verdict.get("decided_by", [])
    if not got or model is None:
        return False
    if verdict.get("decided_cut"):
        return False
    try:
        for entry in got:
            if entry.get("policy"):
                continue
            if entry.get("via_port") and {k: v for k, v in entry.items() if k != "via_port"} in got:
                continue
            if entry.get("rule") is None or entry.get("chain") is None or entry.get("via_port"):
                return False
            chain = model["chains"].get((entry["family"], entry["table"], entry["chain"]))
            if chain is None:
                return False
            rule = next((r for r in chain.get("rules", []) if r.get("handle") == entry["rule"]), None)
            if rule is None or _names_port(rule):
                return False
    except RecursionError:
        return False
    return True


def _by(entry: dict) -> str:
    if entry.get("chain") is None:
        return "no base chain on this hook, so the kernel accepts"
    where = f"{entry['family']} table {quote(entry['table'])} chain {quote(entry['chain'])}"
    if entry.get("policy"):
        return f"the policy of {where}"
    if entry.get("rule") is None:
        return f"{entry.get('reason') or 'a chain wallgap cannot follow'} ({where})"
    comment = f" (comment {quote(entry['comment'])})" if entry.get("comment") else ""
    return f"rule {entry['rule']} in {where}{comment}"


USUAL_PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3", 143: "imap",
               443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 2375: "docker",
               2376: "docker-s", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5900: "rfb", 6379: "redis",
               8080: "http-alt", 11211: "memcache", 27017: "mongodb"}
ADVICE = {"HEA001": "for Docker, bind the published port to 127.0.0.1 or drop the translated (container) port in DOCKER-USER; "
                     "for another DNAT rule, drop the translated port on the path it takes (the input path when the target is "
                     "this host, otherwise the forward path) or remove the rule",
          "HEA002": "add the matching rule for the other address family, or bind the service to one family",
          "HEA003": "add an explicit rule for this port, or bind the service to loopback",
          "HEA004": "check which side is current (restart the container or reload the firewall); the kernel side is "
                    "what is forwarded now",
          "HEA005": "remove the rule, or start the service it was meant for",
          "HEA006": "none needed (a note only)",
          "HEA007": "read the named rule by hand: wallgap could not evaluate it"}


def service_of(port: int, item: "dict | None" = None, container: "dict | None" = None) -> dict:
    """What is exposed: a container (name and image from its root-read config), a process (from the
    owner walk; comm is the process's own claim), or none, with why: the owners could not be seen, or no process
    holds the socket. The port's usual service is a guess and never decides anything."""
    out = {"kind": "none", "name": None, "pid": None, "uid": None, "exe": None, "count": 0, "complete": None,
           "id12": None, "image": None, "owner_status": None, "usual_for_port": USUAL_PORTS.get(port)}
    if container is None and item is not None:
        container = (item.get("service") or {}).get("container")
    if container:
        out.update(kind="container", name=container["name"], id12=container["id12"], image=container["image"])
        return out
    if item is None:
        return out
    owners = item.get("owners") or []
    out["owner_status"] = item.get("owner_status")
    if owners:
        first = owners[0]
        out.update(kind="process", name=first.get("comm"), count=max(item.get("owner_count") or 0, len(owners)),
                   complete=bool(item.get("owners_complete")))
        if out["count"] == 1:
            out.update(pid=first.get("pid"), uid=first.get("uid"), exe=first.get("exe"))
    return out


def subject(service: dict) -> str:
    """The sentence's subject: every host value quoted; the service usual for the port only when no name is known."""
    kind = service["kind"]
    if kind == "container":
        text = f"container {quote(service['name'])} (image {quote(service['image'])})"
    elif kind == "process" and service["count"] == 1:
        text = f"process {quote(service['name'])} (pid {service['pid']}, uid {service['uid']})"
    elif kind == "process":
        text = f"{service['count']} processes (the first {quote(service['name'])})"
    elif service["owner_status"] == "unknown":
        text = "an unknown process (run as root to see owners)"
    elif service["owner_status"] == "not-found":
        text = "a socket no process holds"
    else:
        text = "no known service"
    guess = service["usual_for_port"]
    if guess and not service["name"]:
        text += f" (port usually {guess})"
    return text


def _finding(fid: str, proto: str, port: int, families, detail: str, verdicts=(), service: "dict | None" = None,
             where: "str | None" = None, contradicts=()) -> dict:
    """One finding: the sentence (subject, where, detail), the advice line, what exposes the port
    (exposed_by: the rules that decided) and what says otherwise (contradicts)."""
    service = service if service is not None else service_of(port)
    exposed = [_by(e) for v in verdicts for e in v.get("decided_by", [])]
    place = where or f"port {port}/{proto}"
    return {"id": fid, "severity": FINDINGS[fid][0], "name": FINDINGS[fid][1], "proto": proto, "port": port,
            "families": sorted(set(families)), "message": f"{subject(service)} on {place}: {detail}",
            "advice": ADVICE[fid], "service": service, "exposed_by": list(dict.fromkeys(exposed))[:ENTRIES_SHOWN],
            "contradicts": list(dict.fromkeys(contradicts))[:ENTRIES_SHOWN], "_detail": detail, "_where": where}


def public_finding(f: dict) -> dict:
    """The finding as the JSON report holds it: the terminal-only keys (leading underscore) left out."""
    return {k: v for k, v in f.items() if not k.startswith("_")}


def _at(item: dict) -> str:
    bind = f"[{item['bind']}]" if ":" in item["bind"] else item["bind"]
    return f"{bind}:{item['port']}/{item['proto']}"


def _labels(verdicts) -> list:
    return [label for v in verdicts for label in v.get("labels", [])]


def probe_input(model: dict, net: "dict | None", families, proto: str, port: int,
                deadline_at: "float | None" = None) -> dict:
    """The input-path verdict per family for a port no listener stands for (a published port, a port a rule names),
    judged exactly as a wildcard listener on it would be."""
    items = [{"judged_as": (f,), "proto": proto, "port": port, "scope": "wildcard", "bind": "0.0.0.0" if f == 4 else "::"}
             for f in families]
    judge_listeners(items, model, deadline_at=deadline_at, net=net)
    return {f: item["input"][f] for f, item in zip(families, items)}


def allow_rule_ports(model: dict, limit: int = ALLOW_PORTS_CAP) -> "tuple[set, bool, bool]":
    """HEA005 candidates: every (proto, port) a filter rule's own port match names (DNAT rules are the NAT walk's).
    Ranges wider than ALLOW_RANGE_MAX ports are not expanded. Returns (ports, a range was too wide, the cap was passed);
    the engine then decides which candidates an explicit rule allows."""
    ports, wide = set(), False
    families = set(FILTER_FAMILIES[4] + FILTER_FAMILIES[6])
    rewrites = {id(rule) for _, rule in _rewrite_rules(model)}
    for chain in model["chains"].values():
        if chain["key"][0] not in families:
            continue
        for rule in chain["rules"]:
            if id(rule) in rewrites:
                continue
            protos, found = _rule_ports(rule, model, chain["key"][:2])
            narrow = [v for v in found if not isinstance(v, tuple) or v[1] - v[0] < ALLOW_RANGE_MAX]
            wide = wide or len(narrow) < len(found)
            wanted = tuple(sorted({p for p in protos if p in ("tcp", "udp")})) or ("tcp", "udp")
            if not _port_values(narrow, ports, wanted, limit):
                return ports, wide, True
    return ports, wide, False


def _docker_chain(rec: dict) -> bool:
    return any(str(e.get("chain") or "").lower().startswith("docker") for e in rec["nat_rules"])


CT_ORIGIN_DPORT = {"ct": {"key": "proto-dst", "dir": "original"}}


def _int_atom(atom) -> "int | None":
    """An integer set element, also one nft prints with a comment (`{"elem": {"val": 8080, "comment": "app"}}`)."""
    if isinstance(atom, dict) and list(atom) == ["elem"] and isinstance(atom["elem"], dict):
        atom = atom["elem"].get("val")
    return atom if type(atom) is int else None


def _names_origin(rule: dict, port: int) -> bool:
    """True when a rule's own match names `port` as the connection's original destination port: nft
    `ct original proto-dst` compared with == to the port alone or to an anonymous set holding it as one element (with
    or without a comment), or iptables `--ctorigdstport` with the port alone, not negated. Only the matches before the
    rule's verdict count, as the engine reads them. A range, a comparison such as >=, a named set, a negation, a
    verdict map or a rule wallgap cannot read does not name it."""
    ipt = rule.get("ipt")
    if ipt is not None:
        return any(c[0] == "origdport" and not c[1] and c[2] == [(port, port)] for c in ipt["conds"])
    for item in rule.get("expr") or ():
        if not isinstance(item, dict) or len(item) != 1:
            break
        (kind, body), = item.items()
        if kind in VERDICTS or kind == "vmap" or kind in NAT_STATEMENTS:
            break
        if kind != "match" or not isinstance(body, dict) or body.get("op") not in ("==", "in") \
                or body.get("left") != CT_ORIGIN_DPORT:
            continue
        right = body.get("right")
        elems = right["set"] if isinstance(right, dict) and list(right) == ["set"] else [right]
        if isinstance(elems, list) and port in [_int_atom(e) for e in elems]:
            return True
    return False


def _origin_accept(verdict: dict, model: "dict | None", port: int, passes=None) -> bool:
    """True when every rule that lets a translated packet in names the DNAT's published port as its original
    destination port (_names_origin): the owner let in exactly what the DNAT carries. A chain policy counts only when
    `passes` says that its base chain lets every direct packet to the translated port through too: such a chain
    (another tool's chain with policy accept, an empty chain) denies nothing there, so its policy is not what lets the
    packet past a deny. A policy of a chain that denies the port, an accept that names no port or only
    `ct status dnat`, a deciding rule wallgap cannot find again, a list of deciding rules that was cut, and a list
    without one rule naming the port all count as not naming it, so a DNAT is never left unreported on a guess."""
    got = verdict.get("decided_by", [])
    if model is None or verdict.get("decided_cut"):
        return False
    named = False
    for entry in got:
        key = (entry.get("family"), entry.get("table"), entry.get("chain"))
        if entry.get("policy") and entry.get("rule") is None:
            if entry.get("chain") is None or passes is None or not passes(key):
                return False
            continue
        if entry.get("rule") is None:
            return False
        chain = model["chains"].get(key) or {}
        rule = next((r for r in chain.get("rules", []) if r.get("handle") == entry["rule"]), None)
        if rule is None or not _names_origin(rule, port):
            return False
        named = True
    return named


def _passes_all(model: dict, net: "dict | None", key, family: int, proto: str, port: int,
                deadline_at: "float | None" = None) -> bool:
    """True when the input base chain `key` accepts every direct packet from another host to this port, the packet a
    wildcard listener on it gets: the chain denies nothing there. A drop, an unknown or a conditional outcome, a chain
    not on the input hook, or a walk that runs out of steps or time is False."""
    chain = model["chains"].get(key)
    if chain is None or chain.get("hook") != "input":
        return False
    pkt = {"family": family, "proto": proto, "dport": port, "orig_dport": port, "hook": "input", "dnat": False}
    if net is not None:
        pkt.update(local=_local(net, family), not_iif=frozenset(), to_host=True, daddr=None,
                   local_nets=_local_nets(net, family))
    ctx = {"steps": 0, "budget": STEP_BUDGET, "memo": {}, "nat": False, "deadline": deadline_at}
    try:
        return set(_base_outcomes(model, chain, pkt, ctx)) == {ACCEPT}
    except (_Budget, _Deadline, RecursionError):
        return False


def reconcile(listeners: list, model: "dict | None", net: "dict | None", published: dict, config: dict,
              deadline_at: "float | None" = None, wiped: bool = False, alive=None,
              scan_share: float = SCAN_SHARE_S) -> dict:
    """The named disagreements HEA001-007 between listeners, firewall and Docker, and why sight is lost (an unknown
    or unchecked verdict on a port with a listener or a DNAT). A loopback listener with route_localnet off on every
    interface cannot be reached from other hosts: it gets only HEA006, and only for an explicit allow."""
    found, lost, notes, seen = [], [], [], set()

    def add(f: dict) -> None:
        key = (f["id"], f["proto"], f["port"], tuple(f["families"]))
        if key not in seen:
            seen.add(key)
            found.append(f)

    wild = {}
    for item in listeners:
        effective = item.get("effective") or {}
        for family, verdict in item.get("input", {}).items():
            eff = effective.get(family, verdict["verdict"])
            if eff == "unchecked":
                lost.append("unchecked verdicts")
                continue
            if eff == "unknown":
                why = (item.get("forward", {}).get(family) or verdict)
                reason = (why.get("notes") or [e.get("reason") for e in why.get("decided_by", []) if e.get("reason")]
                          or ["something before the decision cannot be evaluated"])[0]
                add(_finding("HEA007", item["proto"], item["port"], [family], f"no verdict can be decided: {reason}", [why],
                             service_of(item["port"], item), _at(item)))
                lost.append("unknown verdicts (HEA007)")
                continue
            fwd = item.get("forward", {}).get(family)
            if fwd is not None and item.get("dnat_state", {}).get(family) == "yes":
                if fwd.get("path") != "input":
                    continue
                if not _reaches_listener(item, item.get("dnat_to", {}).get(family) or []):
                    continue
                verdict = fwd
            elif fwd is not None:
                eff = verdict.get("untranslated_verdict", verdict["verdict"])
            localnet = (net or {}).get("localnet")
            v4_loopback = item["scope"] == "loopback" and family == 4
            reachable = item["scope"] in ("wildcard", "specific", "link-local") or (v4_loopback and localnet is True)
            if item["scope"] == "wildcard":
                wild.setdefault((item["proto"], item["port"]), {})[family] = (verdict, item)
            open_only = eff == "allow" and (_policy_only(verdict) or _open_accept(verdict, model))
            if reachable:
                if open_only:
                    add(_finding("HEA003", item["proto"], item["port"], [family],
                                 f"the port is reachable over IPv{family} only because of a chain policy or a rule "
                                 "that names no port", [verdict], service_of(item["port"], item), _at(item),
                                 _labels([verdict])))
            elif v4_loopback and localnet is None:
                if open_only:
                    lost.append("route_localnet unreadable, so HEA003 is undecided for loopback listeners")
            elif item["scope"] == "loopback":
                if eff == "allow" and _explicit(verdict):
                    why = ("other hosts cannot reach it while route_localnet is off" if family == 4 else
                           "other hosts can never reach an IPv6 loopback address")
                    add(_finding("HEA006", item["proto"], item["port"], [family],
                                 f"a rule allows this loopback-only listener; {why}", [verdict],
                                 service_of(item["port"], item), _at(item), _labels([verdict])))
    for (proto, port), fams in sorted(wild.items()):
        allowed = sorted(f for f, (v, _) in fams.items() if v["verdict"] == "allow")
        denied = sorted(f for f, (v, _) in fams.items() if v["verdict"] == "deny")
        if allowed and denied:
            item = fams[allowed[0]][1]
            deny_by = [f"IPv{f}: {_by(e)}" for f in denied for e in fams[f][0].get("decided_by", [])]
            add(_finding("HEA002", proto, port, allowed,
                         f"the port is allowed over IPv{allowed[0]} but denied over IPv{denied[0]}; nothing denies it "
                         f"over IPv{allowed[0]}", [fams[f][0] for f in allowed], service_of(port, item), _at(item),
                         deny_by + _labels([fams[f][0] for f in denied + allowed])))
    if model is None:
        return {"findings": _ordered(found), "lost": list(dict.fromkeys(lost)), "notes": notes, "scan_lost": []}

    for rec in published["records"]:
        verdict = rec["forward"]["verdict"]
        target = ", ".join(f"{t[0]}:{t[1]}" if t[1] else t[0] for t in rec["to"] if t is not None) or "a target wallgap cannot follow"
        if verdict == "unknown":
            reason = (rec["forward"].get("notes") or [e.get("reason") for e in rec["forward"].get("decided_by", [])
                                                      if e.get("reason")] or ["it cannot be evaluated"])[0]
            add(_finding("HEA007", rec["proto"], rec["port"], [rec["family"]],
                         f"a DNAT rule sends this port to {target}, and no verdict can be decided for the translated "
                         "packet: "
                         f"{reason}",
                         [rec["forward"]], service_of(rec["port"], container=rec.get("container"))))
            lost.append("unknown verdicts (HEA007)")
            continue
        if verdict == "unchecked":
            lost.append("unchecked verdicts")
            continue
        if verdict == "allow":
            fam, proto, to_ports = rec["family"], rec["proto"], sorted(
                {t[1] for t in rec["to"] if t is not None and t[1] and t[1] != rec["port"]})
            def passes(key, fam=fam, proto=proto, port=(to_ports or [rec["port"]])[0]):
                return _passes_all(model, net, key, fam, proto, port, deadline_at)
            single = rec["forward"].get("path") == "input" and len(rec["to"]) == 1 \
                and _origin_accept(rec["forward"], model, rec["port"], passes)
            denied, denied_port = "", None
            if single and rec["state"] == "yes":
                host = {"verdict": "allow", "decided_by": []}
            else:
                host = probe_input(model, net, (fam,), proto, rec["port"], deadline_at)[fam]
            if rec["forward"].get("path") == "input" and host.get("rules_verdict", host["verdict"]) != "deny":
                for to_port in () if single else to_ports:
                    tgt = probe_input(model, net, (fam,), proto, to_port, deadline_at)[fam]
                    if tgt.get("rules_verdict", tgt["verdict"]) == "deny":
                        host, denied, denied_port = tgt, f" (port {to_port})", to_port
                        break
            if host.get("rules_verdict", host["verdict"]) == "deny":
                verb = "may forward" if rec["state"] == "maybe" else "forwards"
                actor = "Docker" if rec.get("container") or _docker_chain(rec) else "a DNAT rule"
                hea1 = _finding("HEA001", rec["proto"], rec["port"], [rec["family"]],
                                f"{actor} {verb} this port to {target}, past the host's input rules that deny it{denied}",
                                [rec["forward"]],
                                service_of(rec["port"], container=rec.get("container")),
                                contradicts=[f"input: {_by(e)}" for e in host.get("decided_by", [])])
                hea1["_input_port"] = denied_port or rec["port"]
                add(hea1)
            elif host.get("rules_verdict", host["verdict"]) == "unknown":
                reason = (host.get("notes") or [e.get("reason") for e in host.get("decided_by", []) if e.get("reason")]
                          or ["it cannot be evaluated"])[0]
                add(_finding("HEA007", rec["proto"], rec["port"], [rec["family"]],
                             f"a DNAT rule sends this port to {target}, and whether the host's input rules deny it "
                             f"cannot be decided: {reason}", [host], service_of(rec["port"], container=rec.get("container"))))
                lost.append("unknown verdicts (HEA007)")
            elif host.get("rules_verdict", host["verdict"]) == "unchecked":
                lost.append("unchecked verdicts")
        if rec["state"] == "yes" and rec.get("config_status") == "no running container has this address" \
                and _docker_chain(rec) and docker_in_kernel(model):
            add(_finding("HEA004", rec["proto"], rec["port"], [rec["family"]],
                         f"Docker's DNAT rule sends this port to {target}, an address no running container holds "
                         "(a stale rule)", [{"decided_by": rec["nat_rules"]}],
                         contradicts=["Docker's container config: no running container has this address"]))

    alive = alive or (lambda c: container_alive(c, listeners))
    if published["status"] == "ok" and config.get("status") == "ok" and (docker_in_kernel(model) or wiped):
        nat = {(r["proto"], r["port"]) for r in published["records"] if r["state"] in ("yes", "maybe")}
        for c in config["containers"]:
            stale = False
            for p in (c["ports"] if c["running"] else ()):
                ip = p["host_ip"]
                if ":" in ip or ip.startswith("127."):
                    continue
                if (p["proto"], p["port"]) not in nat and not alive(c):
                    stale = True
                    continue
                if (p["proto"], p["port"]) not in nat:
                    why = ("Docker's daemon runs, but the kernel holds none of Docker's rules (flushed, for example by "
                           "`nft flush ruleset` or a firewall reload)") if wiped else (
                        "the container's config publishes this port, but the kernel has no DNAT rule for it (Docker's "
                        "rules may have been flushed, for example by a firewall reload)")
                    add(_finding("HEA004", p["proto"], p["port"], [4], why, [],
                                 service_of(p["port"], container=_container_ref(c)),
                                 contradicts=[f"Docker's container config: publishes {p['port']}/{p['proto']}"]))
            if stale:
                notes.append(f"container {quote(c['name'])}: its config says running, but no live process stands behind "
                             "it (a stale state), so no HEA004 is reported for it")

    candidates, wide, capped = allow_rule_ports(model)
    taken = {(x["proto"], x["port"]) for x in listeners} | {(r["proto"], r["port"]) for r in published["records"]}
    undecided, cut = 0, 0
    pending = sorted(candidates - taken)
    scan_until = time.monotonic() + scan_share
    scan_until = scan_until if deadline_at is None else min(scan_until, deadline_at)
    for i, (proto, port) in enumerate(pending):
        if time.monotonic() >= scan_until:
            cut = len(pending) - i
            break
        verdicts = probe_input(model, net, (4, 6), proto, port, scan_until)
        undecided += any(v["verdict"] in ("unknown", "unchecked") for v in verdicts.values())
        fams = [f for f, v in verdicts.items() if v["verdict"] == "allow" and _explicit(v)]
        if fams:
            add(_finding("HEA005", proto, port, fams, "a rule allows this port, but nothing listens on it and no DNAT "
                         "uses it", [verdicts[f] for f in fams], contradicts=_labels([verdicts[f] for f in fams])))
    if wide:
        notes.append(f"port ranges wider than {ALLOW_RANGE_MAX} ports were not checked for HEA005")
    if capped:
        notes.append(f"rules name more than {ALLOW_PORTS_CAP} ports; HEA005 checked only the first of them")
    if cut:
        notes.append(f"HEA005 used its {scan_share:g} s share of the run: {cut} of "
                     f"{plural(len(pending), 'candidate port')} {'was' if cut == 1 else 'were'} not checked")
    if undecided:
        notes.append(f"{plural(undecided, 'HEA005 candidate port')} had an undecided verdict")
    scan_lost = [f"{plural(undecided, 'HEA005 candidate port')} with an undecided verdict"] if undecided else []
    scan_lost += [f"HEA005 stopped at its time share ({plural(cut, 'port')} not checked)"] if cut else []
    scan_lost += (["HEA005 skipped wide port ranges"] if wide else []) + (["HEA005 candidate cap reached"] if capped else [])
    return {"findings": _ordered(found), "lost": list(dict.fromkeys(lost)), "notes": notes, "scan_lost": scan_lost}


def _ordered(found: list) -> list:
    return sorted(found, key=lambda f: (-LEVELS.index(f["severity"]), f["proto"], f["port"], f["id"], f["families"]))


def fails(findings: list, level: str = FAIL_ON) -> bool:
    """Findings at or above the failure level; HEA007 is lost sight, never a finding level."""
    return any(f["id"] != "HEA007" and LEVELS.index(f["severity"]) >= LEVELS.index(level) for f in findings)


ACCEPT_CAP = 1024 * 1024
ACCEPT_DAYS_MAX = 180
ACCEPT_KEYS = frozenset(("id", "proto", "port", "family", "service", "reason", "expires"))
REASON_MAX = 500


def _accept_pairs(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise Refused(f"--accept: duplicate key '{sanitize(key, 40)}'")
        seen[key] = value
    return seen


def _accept_constant(name):
    raise Refused(f"--accept: {name} is not valid JSON")


def _day(text) -> "int | None":
    """A YYYY-MM-DD date as a day number (the proleptic Gregorian ordinal), or None."""
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
        return None
    try:
        return datetime.date.fromisoformat(text).toordinal()
    except ValueError:
        return None


def _accept_service(value, where: str) -> dict:
    """An accepted service names a process by its verified executable and uid, or a container by name and image; never
    by the process name."""
    if isinstance(value, dict) and set(value) == {"exe", "uid"}:
        if isinstance(value["exe"], str) and value["exe"].startswith("/") and ".." not in value["exe"].split("/") \
                and type(value["uid"]) is int and value["uid"] >= 0:
            return {"exe": value["exe"], "uid": value["uid"]}
    if isinstance(value, dict) and set(value) == {"container", "image"}:
        if all(isinstance(value[k], str) and value[k] for k in ("container", "image")):
            return {"container": value["container"], "image": value["image"]}
    raise Refused(f"--accept: {where}: service must be {{\"exe\": \"/abs/path\", \"uid\": N}} or "
                  "{\"container\": NAME, \"image\": IMAGE}")


def parse_accept(data: bytes, today: str) -> dict:
    """The accept file's entries, every rule checked; anything wrong refuses the whole file (exit 1). An entry is valid
    through the end of its `expires` day; an expired one is listed and matches nothing."""
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_accept_pairs, parse_constant=_accept_constant)
    except UnicodeDecodeError:
        raise Refused("--accept: the file is not UTF-8") from None
    except RecursionError:
        raise Refused("--accept: nested too deeply") from None
    except ValueError as e:
        if isinstance(e, Refused):
            raise
        raise Refused(f"--accept: not valid JSON ({sanitize(str(e), 120)})") from None
    if not isinstance(doc, dict) or set(doc) != {"accept"} or not isinstance(doc["accept"], list):
        raise Refused('--accept: the file must be {"accept": [entries]}')
    now = _day(today)
    entries, expired = [], []
    for i, e in enumerate(doc["accept"]):
        where = f"entry {i + 1}"
        if not isinstance(e, dict) or not set(e) <= ACCEPT_KEYS or not {"id", "proto", "port", "family", "reason",
                                                                         "expires"} <= set(e):
            raise Refused(f"--accept: {where}: keys must be {', '.join(sorted(ACCEPT_KEYS))} (service optional "
                          "for HEA004-006)")
        if e["id"] not in FINDINGS or e["id"] == "HEA007":
            raise Refused(f"--accept: {where}: id must be HEA001 to HEA006 (HEA007 is lost sight and cannot be accepted)")
        if e["proto"] not in ("tcp", "udp") or type(e["port"]) is not int or not 1 <= e["port"] <= 65535 \
                or type(e["family"]) is not int or e["family"] not in (4, 6):
            raise Refused(f"--accept: {where}: one proto (tcp or udp), one port (1-65535) and one family (4 or 6); "
                          "no wildcards or ranges")
        if e["id"] in ("HEA001", "HEA002", "HEA003") and "service" not in e:
            raise Refused(f"--accept: {where}: {e['id']} needs a service")
        service = _accept_service(e["service"], where) if "service" in e else None
        if not isinstance(e["reason"], str) or not e["reason"].strip() or len(e["reason"]) > REASON_MAX:
            raise Refused(f"--accept: {where}: a reason of 1 to {REASON_MAX} characters is required")
        day = _day(e["expires"])
        if day is None:
            raise Refused(f"--accept: {where}: expires must be a date YYYY-MM-DD")
        if day > now + ACCEPT_DAYS_MAX:
            raise Refused(f"--accept: {where}: expires more than {ACCEPT_DAYS_MAX} days after today")
        entry = {"id": e["id"], "proto": e["proto"], "port": e["port"], "family": e["family"], "service": service,
                 "reason": sanitize(e["reason"], REASON_MAX), "expires": e["expires"]}
        (expired if day < now else entries).append(entry)
    return {"entries": entries, "expired": expired}


def read_accept(path: str, today: str) -> dict:
    """Read before the first reader runs: no link followed, no blocking on a FIFO, a regular file of at most 1 MiB;
    on POSIX owned by the running user (root as root) and not writable by group or others."""
    owner = os.geteuid() if hasattr(os, "geteuid") else None
    data, kind, why = read_config(path, ACCEPT_CAP, owner_uid=owner)
    if data is None:
        raise Refused(f"--accept: {sanitize(path, 120)}: {why}")
    out = parse_accept(data, today)
    out["sha256"] = hashlib.sha256(data).hexdigest()
    return out


def _accept_matches(entry: dict, f: dict, family: int) -> bool:
    if (entry["id"], entry["proto"], entry["port"], entry["family"]) != (f["id"], f["proto"], f["port"], family):
        return False
    want, s = entry["service"], f["service"]
    if want is None:
        return True
    if "exe" in want:
        return s["kind"] == "process" and s["count"] == 1 and s["owner_status"] == "ok" and s["complete"] is True \
            and s["exe"] == want["exe"] and s["uid"] == want["uid"]
    return s["kind"] == "container" and s["name"] == want["container"] and s["image"] == want["image"]


def apply_accept(findings: list, accept: "dict | None") -> list:
    """Mark accepted findings (they stay in every output; only the exit code ignores them). A finding is accepted only
    when every family in it is covered. Returns the entries that matched nothing."""
    used = set()
    for f in findings:
        f["accepted"] = None
        if accept is None or f["id"] == "HEA007":
            continue
        cover = {}
        for i, entry in enumerate(accept["entries"]):
            for family in f["families"]:
                if _accept_matches(entry, f, family):
                    cover.setdefault(family, (i, entry))
        if set(f["families"]) <= set(cover):
            first = cover[f["families"][0]][1]
            f["accepted"] = {"reason": first["reason"], "expires": first["expires"]}
            used |= {i for i, _ in cover.values()}
    return [] if accept is None else [e for i, e in enumerate(accept["entries"]) if i not in used]


SCHEMA = "wallgap/report"
SCHEMA_VERSION = 1
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
TABLE_WIDTH = 32
INDENT = "  "
PLAIN_NAME = re.compile(r"[A-Za-z0-9_.@:+-]+")


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _check_dir_stat(st, where: str, last: bool, me: int) -> None:
    if not stat.S_ISDIR(st.st_mode):
        raise Refused(f"{where} is not a folder")
    if last:
        if st.st_uid != me or st.st_mode & WRITABLE_BY_OTHERS:
            raise Refused(f"{where} must be a folder owned by you that only you can write")
    elif st.st_uid not in (0, me) or (st.st_mode & WRITABLE_BY_OTHERS and not st.st_mode & stat.S_ISVTX):
        raise Refused(f"{where} (above the output folder) is owned or writable by another user")


def open_private_dir(folder) -> int:
    """POSIX, as root: open a folder by walking from / one name at a time with O_NOFOLLOW, so no link anywhere in
    the path is followed and nothing is looked up twice. Every folder above must be root's or the running user's and
    not writable by group or others (sticky folders such as /tmp excepted); the folder itself must be the running
    user's and writable by no one else. Returns the folder's fd; the caller closes it."""
    me = os.geteuid()
    parts = [p for p in os.path.abspath(str(folder)).split("/") if p]
    fd = os.open("/", os.O_RDONLY | O_DIRECTORY)
    where = "/"
    try:
        _check_dir_stat(os.fstat(fd), where, not parts, me)
        for i, name in enumerate(parts):
            where = os.path.join(where, name)
            try:
                nfd = os.open(name, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise Refused(f"{where} is a link or not a folder; give the real output folder") from None
                raise
            os.close(fd)
            fd = nfd
            _check_dir_stat(os.fstat(fd), where, i == len(parts) - 1, me)
        return fd
    except BaseException:
        os.close(fd)
        raise


def check_target(value: str, flag: str) -> Path:
    """An output path is checked before any reader runs: not empty, no NUL, no '..' part, not a folder; as root
    its folder must already exist and pass the walk."""
    if not value or chr(0) in value:
        raise Refused(f"{flag}: give a file name")
    if ".." in re.split(r"[\\/]", value):
        raise Refused(f"{flag}: a path with '..' is refused")
    path = Path(value)
    if path.is_dir():
        raise Refused(f"{flag}: {sanitize(value)} is a folder; give a file name")
    refuse_special(str(path), f"{flag}: {sanitize(value)}")
    if _is_root():
        try:
            os.close(open_private_dir(path.parent))
        except OSError as e:
            raise Refused(f"{flag}: cannot open the folder {sanitize(str(path.parent))} ({e.strerror})") from None
    return path


def _same_file(a: Path, b: Path) -> bool:
    if os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b)):
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def check_targets(args) -> dict:
    """Every output path (and the accept file) is checked before the first reader; two of them naming the same file
    are refused."""
    targets = {"output": None, "sarif": None}
    if args.output is not None:
        targets["output"] = check_target(args.output, "-o")
    if args.sarif is not None:
        targets["sarif"] = check_target(args.sarif, "--sarif")
    named = [p for p in (targets["output"], targets["sarif"], Path(args.accept) if args.accept else None) if p]
    for i, a in enumerate(named):
        if any(_same_file(a, b) for b in named[i + 1:]):
            raise Refused("-o, --sarif and --accept must name different files")
    return targets


def _safe_write_text(path: Path, text: str, dir_fd=None) -> None:
    """Write a new file next to the target (O_EXCL, never following a link, mode 0600) and rename it into place, so an
    existing regular file at the target name is replaced, never written through (a link or special file there is
    refused before this runs). With dir_fd, the temp file and the
    rename both happen inside that already-opened folder, so no path part is looked up again."""
    if dir_fd is None:
        tmp, target, at, ren = str(path.with_name(f".{path.name}.{os.urandom(6).hex()}.tmp")), str(path), {}, {}
    else:
        tmp, target = f".{path.name}.{os.urandom(6).hex()}.tmp", path.name
        at, ren = {"dir_fd": dir_fd}, {"src_dir_fd": dir_fd, "dst_dir_fd": dir_fd}
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600, **at)
    try:
        try:
            fh = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with fh:
            fh.write(text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target, **ren)
    except BaseException:
        try:
            os.unlink(tmp, **at)
        except OSError:
            pass
        raise


def refuse_special(name: str, shown: str, dir_fd=None) -> None:
    """An existing name at an output path must be a regular file. A link, a device such as /dev/null, a FIFO or any
    other special file is refused, so the rename never replaces it (as root that would break the device for every
    process until a reboot). Links are not followed; with dir_fd the name is looked up inside the walked folder."""
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False) if dir_fd is not None else os.lstat(name)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise Refused(f"{shown} already exists and is not a regular file (a link, device or other special file); "
                      "give a new file name")


def write_file(path: Path, text: str) -> None:
    if _is_root():
        fd = open_private_dir(path.parent)
        try:
            refuse_special(path.name, sanitize(str(path)), dir_fd=fd)
            _safe_write_text(path, text, dir_fd=fd)
        finally:
            os.close(fd)
    else:
        refuse_special(str(path), sanitize(str(path)))
        _safe_write_text(path, text)


def _stdout_to_devnull() -> None:
    """Point fd 1 at devnull so the interpreter's last flush cannot fail again on a broken stdout."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass


def emit_stdout(text: str) -> None:
    """The JSON on stdout. Any failure, the reader gone included (EPIPE; EINVAL on a Windows pipe), raises OSError:
    the JSON is wallgap's product, so a lost document always exits 1."""
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except (OSError, ValueError, AttributeError) as e:
        _stdout_to_devnull()
        raise OSError(getattr(e, "errno", None) or errno.EPIPE, "stdout is closed or cannot be written") from None


def report_json(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=True, allow_nan=False) + chr(10)


def error_doc(generated: str, kind: str) -> dict:
    """The document every requested output gets when the run ends in an error, so no older report survives as the
    newest one."""
    return {"schema": SCHEMA, "schema_version": SCHEMA_VERSION, "tool_version": VERSION, "generated": generated,
            "exit_code": EXIT_ERROR, "error": kind, "scope": SCOPE_NOTE,
            "sight": {"partial": True, "lost": ["the run ended in an error"]}, "findings": []}


def deliver(targets: dict, code: int, steps) -> "tuple[int, list]":
    """The exit code is final before the first write. SARIF comes first, the JSON last-but-one (the stderr
    summary last, by the caller). A failed write makes the code 1, and every later document carries it; the messages
    name each document already written, whose exit_code is then stale."""
    written, messages = [], []
    for name, path, build in steps:
        text = build(code)
        try:
            if path is None:
                emit_stdout(text)
            else:
                write_file(path, text)
            written.append((name, code))
        except (OSError, Refused) as e:
            why = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
            messages.append(f"cannot write the {name} document ({sanitize(why, 200)})")
            for done, said in written:
                if said != EXIT_ERROR:
                    messages.append(f"the {done} document already written says exit {said}; that is stale now: the "
                                    "run exits 1")
            code = EXIT_ERROR
    return code, messages


SARIF_SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "note": "note"}
LOST_RULE = ("HEA000", "lost-sight")
SARIF_TEXT = {"HEA001": "is forwarded by a DNAT rule past the host's input rules, which deny this port",
              "HEA002": "is allowed over one address family and denied over the other",
              "HEA003": "is reachable only because of a chain policy or a rule that names no port",
              "HEA004": "Docker's container config and the kernel's DNAT rules disagree",
              "HEA005": "is allowed by a rule, but nothing listens on it and no DNAT uses it",
              "HEA006": "is allowed by a rule, but listens on loopback only",
              "HEA007": "has a verdict wallgap cannot decide (lost sight)"}


def sarif_escape(text: str) -> str:
    """message.text: a backslash first, then brackets, so no host value can form an embedded link."""
    return text.replace(chr(92), chr(92) * 2).replace("[", chr(92) + "[").replace("]", chr(92) + "]")


def short_image(image) -> str:
    """An image name without its registry host and digest, as the SARIF shows it."""
    name = str(image).split("@", 1)[0]
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]
    return "/".join(parts)


def sarif_subject(service: dict) -> str:
    if service["kind"] == "container":
        text = f"container {quote(service['name'])} (image {quote(short_image(service['image']))})"
    elif service["kind"] == "process":
        text = f"process {quote(service['name'])}"
    elif service["owner_status"] == "unknown":
        text = "an unknown process"
    else:
        text = "a port"
    guess = service["usual_for_port"]
    if guess and not service["name"]:
        text += f" (port usually {guess})"
    return text


def _sarif_location(name: str, uri: str, kind: str) -> list:
    return [{"physicalLocation": {"artifactLocation": {"uri": uri}},
             "logicalLocations": [{"name": name, "kind": kind}]}]


def _sarif_rules() -> list:
    rules = [{"id": LOST_RULE[0], "name": LOST_RULE[1],
              "shortDescription": {"text": "wallgap could not see everything; a missing alert is not a fixed one"},
              "defaultConfiguration": {"level": "error"}}]
    for fid, (level, name) in FINDINGS.items():
        rules.append({"id": fid, "name": name, "shortDescription": {"text": SARIF_TEXT[fid]},
                      "help": {"text": ADVICE[fid]}, "defaultConfiguration": {"level": SARIF_LEVEL[level]}})
    return rules


def build_sarif(code: int, partial: bool, lost: list, findings: list) -> dict:
    """A partial run is never an empty or successful SARIF: executionSuccessful false, one notification and one
    HEA000 result per lost reason, and exitCode equal to the process exit."""
    rules = _sarif_rules()
    index = {r["id"]: i for i, r in enumerate(rules)}
    results = []
    for reason in lost:
        results.append({"ruleId": LOST_RULE[0], "ruleIndex": 0, "level": "error",
                        "message": {"text": sarif_escape(f"lost sight: {sanitize(reason, 300)}")},
                        "locations": _sarif_location("this host", "host", "host"),
                        "partialFingerprints": {"wallgapFinding/v1": hashlib.sha256(
                            f"{LOST_RULE[0]}|{reason}".encode()).hexdigest()}})
    for f in findings:
        fams = "/".join(f"IPv{x}" for x in f["families"])
        where = f"{f['port']}/{f['proto']} {fams}"
        result = {"ruleId": f["id"], "ruleIndex": index[f["id"]], "level": SARIF_LEVEL[f["severity"]],
                  "message": {"text": sarif_escape(f"{sarif_subject(f['service'])} on {where} {SARIF_TEXT[f['id']]}")},
                  "locations": _sarif_location(where, f"ports/{f['port']}-{f['proto']}-{'-'.join(f'ipv{x}' for x in f['families'])}",
                                               "port"),
                  "partialFingerprints": {"wallgapFinding/v1": hashlib.sha256(
                      f"{f['id']}|{f['proto']}|{f['port']}|{','.join(map(str, f['families']))}".encode()).hexdigest()},
                  "properties": {"id": f["id"], "port": f["port"], "proto": f["proto"], "family": list(f["families"]),
                                 "service": sanitize(f["service"]["name"] or "", 120)}}
        if f.get("accepted"):
            result["suppressions"] = [{"kind": "external", "justification": sanitize(f["accepted"]["reason"], REASON_MAX)}]
        results.append(result)
    invocation = {"executionSuccessful": not partial and code != EXIT_ERROR, "exitCode": code}
    if lost:
        invocation["toolExecutionNotifications"] = [{"level": "error", "message": {"text": sarif_escape(sanitize(r, 300))}}
                                                    for r in lost]
    return {"$schema": SARIF_SCHEMA_URI, "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "wallgap", "version": VERSION, "rules": rules}},
                      "invocations": [invocation], "results": results}]}


ESC = chr(27)
ANSI = re.compile(ESC + r"\[[0-9;]*m")
SGR = {"bold": "1", "dim": "2", "cyan": "36", "head": "1;36", "magenta": "95", "chip_red": "97;41",
       "chip_yellow": "30;43", "chip_cyan": "30;46", "chip_magenta": "30;45", "chip_dim": "2", "chip_bold": "1"}
LEVEL_CHIP = {"high": ("HIGH", "chip_red"), "medium": ("MEDIUM", "chip_yellow"), "low": ("LOW", "chip_cyan"),
              "note": ("NOTE", "chip_dim")}
UNDECIDED_CHIP = ("UNDECIDED", "chip_magenta")
SHORT_NAME = {"HEA001": "DNAT past deny", "HEA002": "family gap", "HEA003": "open by policy",
              "HEA004": "docker/kernel mismatch", "HEA005": "allow, no listener", "HEA006": "loopback allow",
              "HEA007": "undecided"}
EXIT_CHIP = {EXIT_OK: "chip_bold", EXIT_ERROR: "chip_magenta", EXIT_FINDINGS: "chip_red", EXIT_PARTIAL: "chip_yellow",
             EXIT_PARTIAL_FINDINGS: "chip_yellow"}
EXIT_WORDS = {EXIT_OK: "no finding at or above {level}, full sight",
              EXIT_ERROR: "error",
              EXIT_FINDINGS: "findings at or above {level}, full sight",
              EXIT_PARTIAL: "partial sight, no finding at or above {level} in what was read",
              EXIT_PARTIAL_FINDINGS: "partial sight and findings at or above {level}"}
NEXT_ROOT = "run as root to read the firewall rules:"
NEXT_ROOT_CMD = "sudo python3 -I /root/wallgap/wallgap.py"
NEXT_FINDINGS = "start with the {chip} findings; each block ends with its advice line"
NEXT_PARTIAL = "the run is partial: {reason}"
HINT = "report: not printed on a terminal; use -o FILE or redirect (> report.json)"
HEADER = f"-- wallgap {VERSION} -- this host, local rules only --"
TABLE_ROW_MAX = 50
_COLOR = [False]


def _isatty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def set_color(no_color: bool, stream=None) -> None:
    """Colour on stderr only when it is a terminal and neither NO_COLOR, TERM=dumb nor --no-color says otherwise."""
    tty = _isatty(sys.stderr if stream is None else stream)
    _COLOR[0] = not (no_color or bool(os.environ.get("NO_COLOR")) or os.environ.get("TERM") == "dumb" or not tty)


def paint(text: str, style: str) -> str:
    """Text in one style on a terminal; the text alone otherwise."""
    if not _COLOR[0] or not style:
        return text
    return f"{ESC}[{SGR[style]}m{text}{ESC}[0m"


def chip(word: str, style: str) -> str:
    """A state word on a coloured background on a terminal, `[WORD]` without colour (the same width)."""
    return paint(f" {word} ", style) if _COLOR[0] else f"[{word}]"


def visible_len(text: str) -> int:
    return len(ANSI.sub("", text))


def term_width() -> int:
    """The width prose wraps at: COLUMNS when set; else the terminal's own width when stderr is one (sudo drops
    COLUMNS); else 80. Never below 40."""
    try:
        if "COLUMNS" in os.environ:
            return max(40, int(os.environ["COLUMNS"]))
        if _isatty(sys.stderr):
            return max(40, os.get_terminal_size(sys.stderr.fileno()).columns)
    except (ValueError, OSError):
        pass
    return 80


def wrap(text: str, first: str = "", rest: str = "") -> list:
    """Prose wrapped at the terminal width; `first` and `rest` are the indents of the first and the later lines."""
    return textwrap.wrap(text, width=term_width(), initial_indent=first, subsequent_indent=rest,
                         break_long_words=False, break_on_hyphens=False) or [first.rstrip()]


def lead_wrap(plain: str, shown: str, text: str, first: str = "", rest: str = "") -> list:
    """A line that starts with a label: wrapped on its plain text, then the label styled, so colour codes never
    shorten a line."""
    lines = wrap(plain + text, first, rest)
    lines[0] = first + shown + lines[0][len(first) + len(plain):]
    return lines


def say(text: str) -> list:
    """A summary line: `wallgap:` (dim on a terminal), wrapped under its own text."""
    return lead_wrap("wallgap:", paint("wallgap:", "dim"), " " + text, rest=" " * 9)


def table_lines(header, rows) -> list:
    """Rows of already styled cells aligned by visible width, the header in the heading style. Never wrapped."""
    widths = [max(visible_len(c) for c in col) for col in zip(header, *rows)]

    def line(cells, style=""):
        out = [(paint(c, style) if style else c) + (" " * (width - visible_len(c)) if i < len(cells) - 1 else "")
               for i, (c, width) in enumerate(zip(cells, widths))]
        return (INDENT + "  ".join(out)).rstrip()
    return [line(header, "head")] + [line(r) for r in rows]


def level_chip(fid: str, level: str, width: int = 0) -> str:
    word, style = UNDECIDED_CHIP if fid == "HEA007" else LEVEL_CHIP[level]
    return chip(word.ljust(width), style)


def exit_line(code: int, words: str) -> str:
    """The last line of a run: an EXIT chip coloured by meaning, then the words for that exit, wrapped under the
    words."""
    head = chip(f"EXIT {code}", EXIT_CHIP.get(code, "chip_red"))
    pad = visible_len(head) + 1
    body = textwrap.wrap(words, width=max(20, term_width() - pad), break_long_words=False,
                         break_on_hyphens=False) or [""]
    return head + " " + body[0] + "".join(chr(10) + " " * pad + more for more in body[1:])


def exit_words(code: int, level: str) -> str:
    return EXIT_WORDS[code].format(level=level)


def _cell(text, width: int = TABLE_WIDTH) -> str:
    text = sanitize(text, 400)
    return text if len(text) <= width else text[:width - 3] + "..."


def _short(service: dict) -> str:
    """The table's listener column: a plain name as it is, any other name quoted, so a space in it cannot fake a
    column."""
    if service["kind"] in ("container", "process"):
        name = str(service["name"])
        return name if PLAIN_NAME.fullmatch(name) else quote(name)
    return "unknown process" if service["owner_status"] == "unknown" else "-"


def _hostport(addr, port) -> str:
    return f"[{addr}]:{port}" if ":" in str(addr) else f"{addr}:{port}"


def _input_cell(rec: dict, deny_at=None) -> str:
    """The input verdicts of the record's listeners. A row without a listener takes the verdict its finding states:
    HEA005 (a rule allows the port) gives allow; HEA001 gives deny only when the input rules deny this very port (a
    DNAT to this host may be denied on its translated port instead, which that port's own row shows); else '-'."""
    verdicts = list(dict.fromkeys(str(x["effective"]) for x in rec["listeners"]))
    if verdicts:
        return "/".join(verdicts)
    if "HEA001" in rec["findings"]:
        key = (rec["proto"], rec["port"], rec["family"])
        return "deny" if (deny_at or {}).get(key, rec["port"]) == rec["port"] else "-"
    return "allow" if "HEA005" in rec["findings"] else "-"


def _dnat_cell(rec: dict, into: dict) -> str:
    """'-> address:port' on a port a DNAT rule translates (its state first when not sure, '+N' for more targets);
    '<- 8080 (DNAT allow)' on the port such a rule sends to on this host, with the DNAT path's own verdict; else '-'."""
    dock = rec["docker"]
    if dock is not None:
        to = [_hostport(t[0], rec["port"] if t[1] is None else t[1]) for t in dock["to"] if t is not None]
        first = (to[0] + (f" +{len(to) - 1}" if len(to) > 1 else "")) if to else "unknown target"
        return ("" if dock["dnat"] == "yes" else f"({dock['dnat']}) ") + "-> " + first
    froms = into.get((rec["proto"], rec["port"], rec["family"]))
    return "<- " + ", ".join(f"{p} (DNAT {v})" for p, v in sorted(set(froms))) if froms else "-"


def matrix_lines(records: list, findings: list, report_out: bool = True) -> list:
    """The Matrix: one row per port and family with its listener, input verdict, DNAT and findings, worst first, then
    by port. Rows whose every verdict is deny, with no finding and no DNAT, are counted, not listed."""
    accepted = {(f["id"], f["proto"], f["port"], fam) for f in findings if f.get("accepted") for fam in f["families"]}
    into = {}
    for rec in records:
        if rec["docker"] is not None and (rec["forward"] or {}).get("path") == "input":
            for t in rec["docker"]["to"]:
                if t is not None:
                    into.setdefault((rec["proto"], rec["port"] if t[1] is None else t[1], rec["family"]), []).append(
                        (rec["port"], rec["forward"].get("verdict", "unknown")))
    deny_at = {(f["proto"], f["port"], fam): f.get("_input_port", f["port"]) for f in findings if f["id"] == "HEA001"
               for fam in f["families"]}
    rows, denied = [], 0
    for rec in records:
        ids = sorted(dict.fromkeys(rec["findings"]), key=lambda i: (-LEVELS.index(FINDINGS[i][0]), i))
        inp, dnat = _input_cell(rec, deny_at), _dnat_cell(rec, into)
        if not ids and dnat == "-" and inp == "deny":
            denied += 1
            continue
        rank = -LEVELS.index(FINDINGS[ids[0]][0]) if ids else 1
        rows.append(((rank, rec["port"], rec["proto"], rec["family"]), rec, ids, inp, dnat))
    if not rows and not denied:
        return [INDENT + "no listener and no published port"]
    rows.sort(key=lambda r: r[0])
    words = [UNDECIDED_CHIP[0] if i == "HEA007" else LEVEL_CHIP[FINDINGS[i][0]][0] for r in rows for i in r[2]]
    width = max(map(len, words), default=0)
    def build(named: bool) -> list:
        table = []
        for _, rec, ids, inp, dnat in rows[:TABLE_ROW_MAX]:
            names = list(dict.fromkeys(_short(x["service"]) for x in rec["listeners"]))
            cells = [f"{rec['port']}/{rec['proto']} IPv{rec['family']}", _cell(",".join(names) or "-"),
                     paint(inp, "magenta") if inp in ("unknown", "unchecked") else inp, _cell(dnat, 80)]
            if not ids:
                table.append(cells + ["-"])
            for n, fid in enumerate(ids):
                cell = f"{level_chip(fid, FINDINGS[fid][0], width)} {fid}" + (f" {SHORT_NAME[fid]}" if named else "")
                cell += " accepted" if (fid, rec["proto"], rec["port"], rec["family"]) in accepted else ""
                table.append((cells if n == 0 else ["", "", "", ""]) + [cell])
        return table_lines(("PORT", "LISTENER", "INPUT", "DNAT", "FINDING"), table) if table else []
    out = build(True)
    if any(visible_len(x) > term_width() for x in out):
        out = build(False)
    if len(rows) > TABLE_ROW_MAX:
        out.append(INDENT + f"... and {len(rows) - TABLE_ROW_MAX} more " +
                   ("(the JSON report lists all)" if report_out else "(-o FILE lists all)"))
    if denied:
        out.append(INDENT + f"{plural(denied, 'more port and family pair')} denied, with no finding" if rows else
                   INDENT + f"{plural(denied, 'port and family pair')} denied, with no finding")
    return out


def finding_block(f: dict) -> list:
    """One finding for the terminal: a header (level chip, id, short name, port, family, subject), the sentence, then
    what exposes the port, what says otherwise and the advice, each wrapped at the terminal width. Host values are
    sanitized."""
    fams = "/".join(f"IPv{x}" for x in f["families"])
    where = f.get("_where")
    if where and where.endswith(f"/{f['proto']}"):
        where = where[:-len(f["proto"]) - 1]
    head = f"{f['id']} {SHORT_NAME[f['id']]}  {f['port']}/{f['proto']} {fams}  {subject(f['service'])}"
    head += f" on {where}" if where else ""
    if f["accepted"]:
        head += f" (accepted until {f['accepted']['expires']}: {f['accepted']['reason']})"
    word = UNDECIDED_CHIP[0] if f["id"] == "HEA007" else LEVEL_CHIP[f["severity"]][0]
    detail = str(f.get("_detail") or f["message"])
    sentence = detail[:1].upper() + detail[1:]
    sentence += "" if sentence.endswith(".") else "."
    lines = [""] + lead_wrap(f"[{word}]", level_chip(f["id"], f["severity"]), " " + sanitize(head, 600),
                             INDENT, INDENT * 3)
    lines += wrap(sanitize(sentence, 1200), INDENT * 2, INDENT * 2)
    hang = INDENT * 2 + " " * 16
    for label, items in (("exposed by:", f["exposed_by"]), ("firewall says:", f["contradicts"])):
        for i, item in enumerate(items):
            lines += wrap(f"{label if i == 0 else '':<15} " + sanitize(item, 400), INDENT * 2, hang)
    lines += wrap(f"{'advice:':<15} {f['advice']}", INDENT * 2, hang)
    return lines


def _verdict_out(v: "dict | None", path: "str | None" = None) -> "dict | None":
    """A verdict for the JSON report. `path` says where the packet goes: "input" for this host, "forward" for another
    host, None when wallgap cannot place it (SCHEMA.md). One rule reached two ways is listed once."""
    if v is None:
        return None
    return {"verdict": v["verdict"], "path": path,
            "decided_by": list(dict.fromkeys(_by(e) for e in v.get("decided_by", [])))[:ENTRIES_SHOWN],
            "notes": [sanitize(n, 300) for n in v.get("notes", [])],
            "not_modelled": [_by(e) for e in v.get("not_modelled", [])][:ENTRIES_SHOWN]}


def build_records(listeners: list, published: dict, findings: list) -> list:
    """One record per (proto, port, family): its listeners with their input verdicts, Docker's DNAT and the forward
    path, and the ids of the findings on it."""
    recs = {}

    def rec(proto, port, family):
        return recs.setdefault((proto, port, family), {"proto": proto, "port": port, "family": family, "listeners": [],
                                                       "docker": None, "forward": None, "findings": []})
    for item in listeners:
        for family, verdict in item.get("input", {}).items():
            rec(item["proto"], item["port"], family)["listeners"].append(
                {"bind": item["bind"], "scope": item["scope"], "service": service_of(item["port"], item),
                 "input": _verdict_out(verdict, "input"),
                 "effective": (item.get("effective") or {}).get(family, verdict["verdict"]),
                 "labels": list(verdict.get("labels", []))})
    for r in published["records"]:
        out = rec(r["proto"], r["port"], r["family"])
        out["docker"] = {"dnat": r["state"], "to": [list(t) if t is not None else None for t in r["to"]],
                         "nat_rules": [_by(e) for e in r["nat_rules"]], "container": r.get("container"),
                         "config_status": r.get("config_status")}
        out["forward"] = _verdict_out(r["forward"], r["forward"].get("target_path"))
    for f in findings:
        for family in f["families"]:
            rec(f["proto"], f["port"], family)["findings"].append(f["id"])
    return [recs[k] for k in sorted(recs, key=lambda k: (k[0], k[1], k[2]))]


def build_parser() -> argparse.ArgumentParser:
    codes = chr(10).join(f"  {c}  {exit_words(c, '--fail-on')}" for c in sorted(EXIT_WORDS))
    parser = _Parser(prog="wallgap.py", allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
                     description=f"wallgap {VERSION}" + chr(10) + "Compare what listens, what the firewall allows and "
                                 "what Docker publishes," + chr(10) + "port by port, on this host. Read-only.",
                     epilog="exit codes:" + chr(10) + codes + chr(10) * 2 + "examples:" + chr(10)
                            + "  sudo python3 -I /root/wallgap/wallgap.py -o /root/wallgap/report.json" + chr(10)
                            + "  sudo python3 -I /root/wallgap/wallgap.py > report.json" + chr(10)
                            + "  sudo python3 -I /root/wallgap/wallgap.py --fail-on low")
    parser._optionals.title = "options"
    for action in parser._actions:
        if isinstance(action, argparse._HelpAction):
            action.help = "Show this help and exit"
    parser.add_argument("--version", action="version", version=f"wallgap {VERSION}", help="Show the version and exit")
    out = parser.add_argument_group("output", "The table, the findings and the summary go to stderr; the JSON report"
                                              + chr(10) + "to stdout (not to a terminal) or to -o.")
    out.add_argument("-o", "--output", metavar="FILE", help="Write the JSON report to FILE instead of stdout")
    out.add_argument("--sarif", metavar="FILE", help="Also write a SARIF 2.1.0 file")
    out.add_argument("--no-color", action="store_true", dest="no_color",
                     help="No colour on the terminal (NO_COLOR does the same)")
    gate = parser.add_argument_group("exit code")
    gate.add_argument("--fail-on", choices=LEVELS, default=FAIL_ON, dest="fail_on",
                      help=f"The lowest finding level that makes the exit 2 or 4 (default {FAIL_ON})")
    gate.add_argument("--accept", metavar="FILE", help="A JSON file of accepted findings (they stay in the report; "
                                                       "only the exit code ignores them)")
    return parser


def run(args, generated: str, accept: "dict | None" = None, report_out: bool = True) -> dict:
    """Read, judge and reconcile. Returns the report document, the exit code and the stderr lines; writes nothing."""
    deadline_at = time.monotonic() + DEADLINE_S
    found = read_listeners(deadline_at)
    owners = read_owners({item["inode"] for item in found["listeners"]}, deadline_at)
    attach_owners(found["listeners"], owners)
    nft = read_nft(deadline_at)
    model = nft["model"]
    ipt = read_iptables(model, deadline_at)
    ufw = read_ufw()
    fw = read_firewalld()
    net = read_netinfo()
    judge_listeners(found["listeners"], model, deadline_at=deadline_at, net=net)
    ufw_notes = attach_ufw_labels(found["listeners"], model, ufw)
    fw_notes = attach_firewalld_labels(found["listeners"], model, fw)
    published = judge_published(model, net, found["listeners"], deadline_at=deadline_at)
    in_kernel = docker_in_kernel(model)
    dockerd = find_dockerd(deadline_at=deadline_at)
    settings = docker_settings(dockerd) if dockerd["state"] == "found" else None
    data_root = settings["data_root"] if settings and settings["state"] == "ok" else None
    wiped = False
    if in_kernel:
        config = read_docker_config(root=data_root)
    elif in_kernel is False and settings and settings["state"] == "ok" and settings["iptables"]:
        config, wiped = read_docker_config(root=data_root), True
    else:
        config = {"status": "not-applicable", "containers": [], "note": ""}
        if in_kernel is False and settings and settings["state"] != "ok":
            config = dict(config, status="partial", note=f"dockerd runs, but its settings are unknown: {settings['note']}")
        elif in_kernel is False and settings:
            config = dict(config, note="dockerd runs with iptables off, so it writes no rules to compare")
        elif in_kernel is False and dockerd["state"] == "unknown" and docker_folder():
            config = dict(config, status="partial", note=f"whether dockerd runs is unknown: {dockerd['note']}")
        elif in_kernel is False and docker_folder():
            config = dict(config, note="dockerd was not found, so Docker's container config is not used")
    docker = docker_status(model, config, wiped)
    docker_notes = attach_docker(found["listeners"], published, config)
    if config["status"] == "not-applicable" and config["note"]:
        docker_notes.append(config["note"])
    result = reconcile(found["listeners"], model, net, published, config, deadline_at, wiped=wiped)
    readers = {"listeners": found["status"], "owners": owners["status"], "nft": nft["status"],
               "iptables": ipt["status"], "net": net["status"],
               "nat": published["status"], "docker": docker}
    lost = [f"{name} {status}" for name, status in readers.items() if status not in ("ok", "not-applicable")]
    lost += result["lost"]
    if LEVELS.index(args.fail_on) <= LEVELS.index("low"):
        lost += result["scan_lost"]
    if args.fail_on == "note" and (net or {}).get("localnet") is None and \
            any(x["scope"] == "loopback" for x in found["listeners"]):
        lost.append("route_localnet unreadable, so HEA006 is undecided for loopback listeners")
    partial = bool(lost)
    tools = dict({"nft": nft["version"]} if "version" in nft else {}, **ipt.get("versions", {}))
    findings = result["findings"]
    unmatched = apply_accept(findings, accept)
    code = final_exit(partial=partial, findings=fails([f for f in findings if not f["accepted"]], args.fail_on))
    severities = [f["severity"] for f in findings if f["id"] != "HEA007"]
    accepted = sum(1 for f in findings if f["accepted"])
    counts, labels, fw_labels = {}, 0, 0
    for item in found["listeners"]:
        for verdict in item["input"].values():
            counts[verdict["verdict"]] = counts.get(verdict["verdict"], 0) + 1
            fw_labels += sum(1 for x in verdict["labels"] if x.startswith("firewalld"))
            labels += sum(1 for x in verdict["labels"] if not x.startswith("firewalld"))
    kinds = ("allow", "deny", "conditional", "unknown", "unchecked")
    tally = ", ".join(f"{counts.get(k, 0)} {k}" for k in kinds)
    fwd, to_self = {}, {}
    for rec in published["records"]:
        tally_of = to_self if rec["forward"].get("target_path") == "input" else fwd
        tally_of[rec["forward"]["verdict"]] = tally_of.get(rec["forward"]["verdict"], 0) + 1
    named = sum(1 for rec in published["records"] if rec["container"] is not None)
    if severities:
        by = ", ".join(f"{severities.count(k)} {k}" for k in reversed(LEVELS) if severities.count(k))
        found_text = f"{plural(len(severities), 'finding')} ({by}{f', {accepted} accepted' if accept is not None else ''})"
    else:
        found_text = "no findings in what was read" if partial else "no findings"
    undecided = sum(1 for f in findings if f["id"] == "HEA007")
    found_text += f", {undecided} undecided (HEA007)" if undecided else ""
    if partial:
        sight = lead_wrap("[PARTIAL SIGHT]", chip("PARTIAL SIGHT", "chip_magenta"),
                          f" ({SCOPE_NOTE}): " + "; ".join(lost), rest=INDENT)
    else:
        sight = lead_wrap("full sight", paint("full sight", "bold"), f" ({SCOPE_NOTE})", rest=INDENT)
    status = dict(listeners=found["status"], owners=owners["status"], nft=nft["status"], iptables=ipt["status"],
                  ufw=ufw["status"], firewalld=fw["status"], net=net["status"], nat=published["status"], docker=docker)
    read = ", ".join(f"{n} {s}" for n, s in status.items() if s != "not-applicable")
    absent = [n for n, s in status.items() if s == "not-applicable"]
    input_line = f"input path: {tally}"
    input_line += f"; {plural(labels, 'ufw label')}" if labels else ""
    input_line += f"; {plural(fw_labels, 'firewalld label')}" if fw_labels else ""
    forward_line = f"forward path: {', '.join(f'{fwd.get(k, 0)} {k}' for k in kinds[:4])}"
    if to_self:
        forward_line += f"; DNAT to this host: {', '.join(f'{to_self[k]} {k}' for k in kinds if k in to_self)}"
    forward_line += f"; {named} named by container" if named else ""
    summary = [f"{plural(len(found['listeners']), 'listener')}, {plural(len(published['records']), 'published port')}, "
               f"{found_text}",
               f"readers: {read or 'none'}" + (f"; not applicable: {', '.join(absent)}" if absent else ""),
               input_line, forward_line]
    blocks = [line for f in findings[:FINDINGS_SHOWN] for line in finding_block(f)]
    if len(findings) > FINDINGS_SHOWN:
        blocks += [""] + say(f"and {plural(len(findings) - FINDINGS_SHOWN, 'more finding')}, " +
                             ("all in the JSON report" if report_out else "all in the report -o FILE writes"))
    warnings = []
    for label, items in (("expired", (accept or {}).get("expired", [])), ("matched nothing", unmatched)):
        warnings += [f"accept: {e['id']} {e['port']}/{e['proto']} IPv{e['family']} {label}" for e in items]
    notes = {"nft": nft, "iptables": ipt, "ufw": ufw, "firewalld": fw, "net": net, "nat": published, "docker": config,
             "listeners": found, "owners": owners}
    not_root = []
    for name in ("nft", "iptables", "ufw", "firewalld", "net", "nat", "docker"):
        part = notes[name]
        if part["status"] not in ("ok", "not-applicable") and part.get("note"):
            if str(part["note"]).startswith("not root:"):
                not_root.append(name)
            else:
                warnings.append(f"{name}: {part['note']}")
    if not_root:
        names = not_root[0] if len(not_root) == 1 else ", ".join(not_root[:-1]) + " and " + not_root[-1]
        warnings.append(f"not root: {names} could not be read (each needs root" +
                        ("; the JSON readers notes say why)" if report_out else ")"))
    shown_docker = [n for n in docker_notes if published["records"] or not n.startswith("dockerd was not found")]
    info = [f"findings: {note}" for note in result["notes"]] + [f"ufw: {n}" for n in ufw_notes] \
        + [f"firewalld: {n}" for n in fw_notes] + [f"docker: {n}" for n in shown_docker]
    counted = [f for f in findings if not f["accepted"] and f["id"] != "HEA007"]
    top = max(counted, key=lambda f: LEVELS.index(f["severity"]), default=None)
    top_word = LEVEL_CHIP[top["severity"]][0] if top else UNDECIDED_CHIP[0]
    records = build_records(found["listeners"], published, findings)
    console = {"table": matrix_lines(records, findings, report_out),
               "sight": sight, "blocks": blocks, "summary": summary, "warnings": warnings, "notes": info,
               "not_root": bool(not_root), "first_lost": lost[0] if lost else "", "top": top_word}
    doc = {"schema": SCHEMA, "schema_version": SCHEMA_VERSION, "tool_version": VERSION, "generated": generated,
           "exit_code": code, "fail_on": args.fail_on, "scope": SCOPE_NOTE,
           "sight": {"partial": partial, "lost": lost},
           "readers": {name: {"status": status[name], "note": sanitize(notes[name].get("note") or "", 400)}
                       for name in ("listeners", "owners", "nft", "iptables", "ufw", "firewalld", "net", "nat",
                                    "docker")},
           "environment": {"tool_version": VERSION, "python": sys.version.split()[0],
                           "kernel": os.uname().release if hasattr(os, "uname") else None, "root": _is_root(),
                           "namespace": "this network namespace only", "tools": tools,
                           "accept_sha256": accept["sha256"] if accept else None},
           "records": records,
           "findings": [public_finding(f) for f in findings],
           "accept": None if accept is None else {"entries": len(accept["entries"]) + len(accept["expired"]),
                                                  "expired": accept["expired"], "unmatched": unmatched},
           "notes": list(result["notes"]) + ufw_notes + fw_notes + docker_notes}
    return {"doc": doc, "code": code, "console": console, "partial": partial, "lost": lost, "findings": findings}


def next_lines(code: int, console: dict) -> list:
    """next: lines as spec section 4 lists them: exit 2 and 4 the findings line; exit 3 and 4 as not root the root
    line (README Install and Use); exit 4 also the partial reason. None on exit 0 or 1, nor on exit 3 for a reason
    other than root (the sight line already names it)."""
    out = []
    if code in (EXIT_FINDINGS, EXIT_PARTIAL_FINDINGS):
        out.append(NEXT_FINDINGS.format(chip=console["top"]))
    if code in (EXIT_PARTIAL, EXIT_PARTIAL_FINDINGS) and console["not_root"]:
        out.append(NEXT_ROOT)
    if code == EXIT_PARTIAL_FINDINGS:
        out.append(NEXT_PARTIAL.format(reason=console["first_lost"]))
    lines = []
    for text in out:
        lines += lead_wrap("next:", paint("next:", "bold"), " " + text, rest=INDENT)
        if text == NEXT_ROOT:
            lines.append(INDENT + NEXT_ROOT_CMD)
    return lines


def console_lines(console: dict, code: int, level: str, hint: bool, messages: list) -> list:
    """The stderr view after the header, in the order of every run (spec section 2): the table, the report hint
    (stdout a terminal), the sight line, warnings, the finding blocks, the summary, write messages, notes, next lines
    and the exit line."""
    lines = [""] + console["table"]
    if hint:
        lines += [paint(x, "cyan") for x in wrap(HINT, rest=INDENT)]
    lines += console["sight"]
    for text in console["warnings"]:
        lines += say(text)
    lines += console["blocks"] + [""]
    for text in console["summary"] + messages + console["notes"]:
        lines += say(text)
    lines += next_lines(code, console)
    return lines + [exit_line(code, exit_words(code, level))]


def _emit(lines) -> None:
    """stderr lines; a closed stderr stops them quietly (the exit code still says what happened)."""
    for line in lines:
        try:
            print(line, file=sys.stderr)
        except (OSError, ValueError):
            return


def main(argv=None, clock=None) -> int:
    args = build_parser().parse_args(argv)
    set_color(args.no_color)
    generated = (clock or _utc_now)()
    _emit([paint(HEADER, "bold")])
    targets, report, kind = None, None, None
    try:
        check_platform()
        targets = check_targets(args)
        check_owner(Path(__file__))
        accept = read_accept(args.accept, generated[:10]) if args.accept else None
        report = run(args, generated, accept, not (targets["output"] is None and _isatty(sys.stdout)))
    except Refused as e:
        _emit(say(f"refused: {e}"))
        kind = "refused"
    except OSError as e:
        _emit(say(sanitize(str(e), 500)))
        kind = "os_error"
    except KeyboardInterrupt:
        _emit(say("interrupted"))
        kind = "interrupted"
    except Exception as e:
        _emit(say(f"unexpected error ({type(e).__name__})"))
        kind = "unexpected"
    if report is None or targets is None:
        messages = []
        if targets is None:
            targets = {"output": None, "sarif": None} if args.output is None else None
        if targets is not None:
            text = report_json(error_doc(generated, kind or "unexpected"))
            steps = [] if targets["output"] is None and _isatty(sys.stdout) else [("JSON", targets["output"], lambda c: text)]
            if targets["sarif"] is not None:
                why = [f"the run ended in an error ({kind or 'unexpected'})"]
                steps.insert(0, ("SARIF", targets["sarif"], lambda c: report_json(build_sarif(EXIT_ERROR, True, why, []))))
            try:
                _, messages = deliver(targets, EXIT_ERROR, steps)
            except KeyboardInterrupt:
                messages = ["interrupted while writing the error document"]
        _emit([line for m in messages for line in say(m)] + [exit_line(EXIT_ERROR, exit_words(EXIT_ERROR, args.fail_on))])
        return EXIT_ERROR
    doc = report["doc"]
    to_terminal = targets["output"] is None and _isatty(sys.stdout)
    steps = [] if to_terminal else [("JSON", targets["output"], lambda c: report_json(dict(doc, exit_code=c)))]
    if targets["sarif"] is not None:
        steps.insert(0, ("SARIF", targets["sarif"], lambda c: report_json(
            build_sarif(c, report["partial"], report["lost"], report["findings"]))))
    try:
        code, messages = deliver(targets, report["code"], steps)
    except KeyboardInterrupt:
        code, messages = EXIT_ERROR, ["interrupted while writing; a document may be missing or stale"]
    _emit(console_lines(report["console"], code, args.fail_on, to_terminal, messages))
    if to_terminal and not _isatty(sys.stderr):
        try:
            sys.stdout.write(HINT + chr(10))
            sys.stdout.flush()
        except (OSError, ValueError):
            pass
    return code


if __name__ == "__main__":
    sys.exit(main())
