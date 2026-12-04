import ast, contextlib, gc, hashlib, importlib.util, io, json, os, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time, warnings
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SRC = REPO / "wallgap.py"
TEMP_DIRS = []
_real_mkdtemp = tempfile.mkdtemp
def _tracked_mkdtemp(*args, **kwargs):
    made = _real_mkdtemp(*args, **kwargs)
    TEMP_DIRS.append(made)
    return made
tempfile.mkdtemp = _tracked_mkdtemp
TMP = Path(tempfile.mkdtemp(prefix="tool_test_"))

LEAKS = []
_orig_showwarning = warnings.showwarning
def _record_leaks(message, category, filename, lineno, file=None, line=None):
    if issubclass(category, ResourceWarning):
        LEAKS.append(f"{Path(filename).name}:{lineno}: {message}")
    else:
        _orig_showwarning(message, category, filename, lineno, file, line)
warnings.showwarning = _record_leaks
warnings.simplefilter("always", ResourceWarning)

spec = importlib.util.spec_from_file_location("tool", SRC)
tool = importlib.util.module_from_spec(spec); spec.loader.exec_module(tool)

results = []
def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  :: {detail}" if detail and not cond else ""))

def skip(name):
    results.append((name, None, "SKIP"))
    print(f"  SKIP  {name}")

def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = tool.main(argv)
        except SystemExit as e:
            code = 0 if e.code is None else e.code
    return code, out.getvalue(), err.getvalue()

class _TtyIO(io.StringIO):
    def isatty(self):
        return True

def _unwrap(text):
    out = []
    for line in text.splitlines():
        if out and line.startswith(" " * 9) and out[-1].startswith("wallgap: "):
            out[-1] += " " + line.strip()
        else:
            out.append(line)
    return chr(10).join(out)

def _counts(text):
    return next((x for x in _unwrap(text).splitlines() if re.match(r"wallgap: [0-9]+ listeners?, ", x)), "")

def real(args, cwd=None):
    return subprocess.run([sys.executable, "-I", "-B", *args], capture_output=True, text=True, timeout=120, cwd=cwd)

LINUX = sys.platform.startswith("linux")
PY_ENV = dict(tool.CHILD_ENV)
if os.name == "nt":
    PY_ENV["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")

def py_child(code):
    return [sys.executable, "-I", "-c", code]

print("Exit codes")
_rc, _o, _e = run_main(["--no-such-flag"])
check("a usage error exits 1, not 2", _rc == 1, f"rc={_rc}")
_rc, _o, _e = run_main(["--version"])
check("--version exits 0 and names the version", _rc == 0 and tool.VERSION in _o, f"rc={_rc} {_o!r}")
check("VERSION is X.Y.Z", re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", tool.VERSION) is not None)
check("EXIT_PARTIAL is 3 and EXIT_PARTIAL_FINDINGS is 4, and the docstring table lists 0 to 4",
      (tool.EXIT_OK, tool.EXIT_ERROR, tool.EXIT_FINDINGS, tool.EXIT_PARTIAL, tool.EXIT_PARTIAL_FINDINGS) == (0, 1, 2, 3, 4)
      and all(f"  {n}  " in (ast.get_docstring(ast.parse(SRC.read_text(encoding="utf-8"))) or "") for n in range(5)))
check("exit precedence 1 > 4 > 3 > 2 > 0",
      [tool.final_exit(True, True, True), tool.final_exit(False, True, True), tool.final_exit(False, True, False),
       tool.final_exit(False, False, True), tool.final_exit()] == [1, 4, 3, 2, 0])

print("Environment checks")
try:
    tool.check_platform(platform="win32", proc=TMP)
    _msg = ""
except tool.Refused as e:
    _msg = str(e)
check("a non-Linux system is refused: wallgap audits Linux hosts only", "Linux hosts only" in _msg, _msg)
try:
    tool.check_platform(platform="linux", proc=TMP / "no-proc")
    _msg = ""
except tool.Refused as e:
    _msg = str(e)
check("a Linux system without /proc/net/tcp is refused (no procfs), never treated as empty", "no procfs" in _msg, _msg)
_rc, _o, _e = run_main([])
if LINUX and Path("/proc/net/tcp").is_file():
    _root = os.geteuid() == 0
    check("on a Linux host the run ends in a defined exit with its sight named; as a normal user (no firewall rules "
          "readable) it is partial (3 or 4), never 0 or 2",
          (_rc in (0, 2, 3, 4) if _root else _rc in (3, 4)) and ("[PARTIAL SIGHT] (" in _e) == (_rc in (3, 4))
          and (chr(10) + "full sight (" in _e) == (_rc in (0, 2)) and tool.SCOPE_NOTE in _e, f"rc={_rc} {_e!r}")
    _e = _unwrap(_e)
    _lines = [_counts(_e)]
    check("on a Linux host the run reads the listeners and says how many and with what status",
          re.match(r"wallgap: [0-9]+ listeners?, [0-9]+ published ports?, (no findings in what was read|no findings|[0-9]+ findings? [(][^)]*[)])"
                   r"(, [0-9]+ undecided [(]HEA007[)])?$", _lines[0]) is not None
          and re.search(r"^wallgap: readers: listeners (ok|partial|failed|truncated), owners ", _e, re.M) is not None, _e)
    _rl = next((x for x in _e.splitlines() if x.startswith("wallgap: readers: ")), "")
    _read, _, _absent = _rl[len("wallgap: readers: "):].partition("; not applicable: ")
    _named = dict(p.split(" ", 1) for p in _read.split(", ") if " " in p)
    _allowed = {"listeners": {"ok", "partial", "failed", "truncated"}, "owners": {"ok", "partial", "failed", "truncated"},
                "nft": {"ok", "partial", "failed", "truncated", "unchecked", "untrusted-binary"},
                "iptables": {"ok", "partial", "failed", "truncated", "unchecked", "untrusted-binary"},
                "ufw": {"ok", "partial", "failed", "truncated", "unchecked", "untrusted"},
                "firewalld": {"ok", "partial", "failed", "truncated", "unchecked", "untrusted"},
                "net": {"ok", "partial"}, "nat": {"ok", "partial", "truncated", "unchecked"},
                "docker": {"ok", "partial", "failed", "truncated", "unchecked", "untrusted"}}
    _may_be_absent = {"iptables", "ufw", "firewalld", "docker"}
    _absent_set = set(filter(None, _absent.split(", ")))
    check("on a Linux host the run reads nft, iptables, ufw, firewalld, the network facts, NAT and Docker (or says why not) and "
          "counts verdicts, published ports, container names, ufw and firewalld labels",
          all(_named.get(n) in s or (n in _absent_set and n in _may_be_absent) for n, s in _allowed.items())
          and _absent_set <= _may_be_absent
          and re.search(r"^wallgap: input path: [0-9]+ allow, [0-9]+ deny, [0-9]+ conditional, [0-9]+ unknown, "
                        r"[0-9]+ unchecked(; [0-9]+ ufw labels?)?(; [0-9]+ firewalld labels?)?$", _e, re.M) is not None
          and re.search(r"^wallgap: forward path: [0-9]+ allow, [0-9]+ deny, [0-9]+ conditional, [0-9]+ unknown"
                        r"(; DNAT to this host: [0-9]+ [a-z]+(, [0-9]+ [a-z]+)*)?(; [0-9]+ named by container)?$", _e, re.M)
          is not None, _e)
else:
    check("on this non-Linux system a run exits 1 with the reason", _rc == 1 and "Linux hosts only" in _e, f"rc={_rc} {_e!r}")
try:
    tool.check_owner(SRC, euid=0, owner_uid=123456)
    _msg = ""
except tool.Refused as e:
    _msg = str(e)
check("as root, a tool file not owned by root is refused",
      "must be owned by root and not writable by group or others" in _msg and "above the tool" not in _msg, _msg)
check("not as root, the owner check does not apply", tool.check_owner(SRC, euid=1000) is None)
if LINUX:
    _own = TMP / "own"
    _own.mkdir()
    shutil.copyfile(SRC, _own / "wallgap.py")
    os.chmod(_own, 0o775)
    try:
        tool.check_owner(_own / "wallgap.py", euid=0, owner_uid=os.getuid())
        _msg = ""
    except tool.Refused as e:
        _msg = str(e)
    check("as root, a group-writable tool folder is refused", "writable by group or others" in _msg, _msg)
    _anc = TMP / "anc"
    (_anc / "bin").mkdir(parents=True)
    shutil.copyfile(SRC, _anc / "bin" / "wallgap.py")
    os.chmod(_anc / "bin", 0o755)
    _res = []
    for _mode in (0o777, 0o1777, 0o755):
        os.chmod(_anc, _mode)
        try:
            tool.check_owner(_anc / "bin" / "wallgap.py", euid=0, owner_uid=os.getuid())
            _res.append("ok")
        except tool.Refused as e:
            _res.append("above the tool" if "above the tool" in str(e) else str(e))
    os.chmod(_anc, 0o755)
    check("as root, a folder above the tool's folder that others can write is refused, unless it has the sticky bit",
          _res == ["above the tool", "ok", "ok"], str(_res))
else:
    skip("as root, a group-writable tool folder is refused (Linux file modes)")
    skip("as root, a folder above the tool's folder that others can write is refused (Linux file modes)")

print("Runner: fixed PATH, environment, binary trust")
_fake = TMP / "fakebin"
_fake.mkdir()
(_fake / "nft").write_bytes(b"#!/bin/sh" + chr(10).encode() + b"echo fake" + chr(10).encode())
os.chmod(_fake / "nft", 0o755)
_old_path = os.environ.get("PATH", "")
os.environ["PATH"] = str(_fake) + os.pathsep + _old_path
try:
    _found, _status, _note = tool.resolve_binary("nft")
finally:
    os.environ["PATH"] = _old_path
check("a fake nft first in the caller's PATH is never used or even looked at (only the fixed PATH is searched)",
      (_found is None or not str(_found).startswith(str(_fake))) and str(_fake) not in _note, f"{_found} {_status} {_note}")
_found, _status, _note = tool.resolve_binary("no-such-reader-xyz")
check("a missing reader binary gives status failed, and the run is partial (exit 3), never 0",
      _found is None and _status == "failed" and tool.final_exit(partial=True) == 3, f"{_status} {_note}")
if LINUX:
    _r = tool.run_reader(["/usr/bin/env"], 4096, time.monotonic() + 10)
    _lines = sorted(_r["out"].decode().split())
    check("the reader sees only PATH=/usr/sbin:/usr/bin:/sbin:/bin, LC_ALL and LANG from the runner, nothing of the caller",
          _r["status"] == "ok" and _lines == sorted(["LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"]), f"{_lines}")
    _top = TMP / "trust"
    for _d in ("sbin", "alt", "bin"):
        (_top / _d).mkdir(parents=True)
    _final = _top / "sbin" / "xtables-multi"
    _final.write_bytes(b"#!/bin/sh" + chr(10).encode())
    os.chmod(_final, 0o755)
    os.symlink(_final, _top / "alt" / "iptables")
    os.symlink(_top / "alt" / "iptables", _top / "bin" / "iptables")
    for _d in (_top, _top / "sbin", _top / "alt", _top / "bin"):
        os.chmod(_d, 0o755)
    _uid = os.getuid()
    _found, _status, _note = tool.resolve_binary("iptables", owner_uid=_uid, top=_top, path_dirs=(str(_top / "bin"),))
    check("a clean link chain is trusted and the original path is returned (the applet name stays in argv[0])",
          _status == "ok" and _found == _top / "bin" / "iptables", f"{_found} {_status} {_note}")
    os.chmod(_top / "alt", 0o775)
    _found, _status, _note = tool.resolve_binary("iptables", owner_uid=_uid, top=_top, path_dirs=(str(_top / "bin"),))
    check("a writable folder in the middle of the link chain makes the binary untrusted, and it is not run",
          _found is None and _status == "untrusted-binary" and "alt" in _note, f"{_status} {_note}")
    os.chmod(_top / "alt", 0o755)
    os.chmod(_final, 0o775)
    _found, _status, _note = tool.resolve_binary("iptables", owner_uid=_uid, top=_top, path_dirs=(str(_top / "bin"),))
    check("a group-writable final binary is untrusted", _status == "untrusted-binary" and "xtables-multi" in _note,
          f"{_status} {_note}")
    os.chmod(_final, 0o755)
    _loop = _top / "bin" / "loop"
    os.symlink(_loop, _loop)
    check("a link loop ends with 'more than 16 links', untrusted",
          "more than 16 links" in (tool.trusted_chain(_loop, owner_uid=_uid, top=_top) or ""))
else:
    for _n in ("the reader sees only the runner's fixed environment", "a clean link chain is trusted",
               "a writable folder in the middle of the link chain makes the binary untrusted",
               "a group-writable final binary is untrusted", "a link loop ends untrusted"):
        skip(_n + " (Linux links and file modes)")

print("Runner: byte cap, deadline, kill and reap")
_r = tool.run_reader(py_child("print('hello')"), 4096, time.monotonic() + 30, env=PY_ENV)
check("a reader that answers is ok and its output is kept", _r["status"] == "ok" and _r["out"].strip() == b"hello", str(_r))
_r = tool.run_reader(py_child("import sys; sys.exit(3)"), 4096, time.monotonic() + 30, env=PY_ENV)
check("a reader that exits non-zero is failed, with its exit code", _r["status"] == "failed" and _r["note"] == "exit 3", str(_r))
_r = tool.run_reader(py_child("import sys, time\nfor _ in range(80): sys.stdout.write('x' * 65536)\nsys.stdout.flush(); time.sleep(30)"),
                     1000, time.monotonic() + 4, env=PY_ENV)
check("a reader that floods is stopped at the cap: status truncated, never ok, child reaped",
      _r["status"] == "truncated" and len(_r["out"]) == 1000 and _r["rc"] is not None, str({k: _r[k] for k in ("status", "rc", "note")}))
_r = tool.run_reader(py_child("import sys; sys.stdout.write('x' * 1100)"), 1000, time.monotonic() + 30, env=PY_ENV,
                     on_start=lambda p: p.wait(timeout=20))
check("a reader that writes past the cap and exits at once is truncated too, never ok",
      _r["status"] == "truncated" and len(_r["out"]) <= 1001 and _r["rc"] == 0, str({k: _r[k] for k in ("status", "rc", "note")}))
_t0 = time.monotonic()
_r = tool.run_reader(py_child("import time; time.sleep(30)"), 4096, time.monotonic() + 1, env=PY_ENV)
check("a reader that hangs is killed at the deadline and reaped: status failed, never ok",
      _r["status"] == "failed" and "deadline" in _r["note"] and _r["rc"] is not None and time.monotonic() - _t0 < 8, str(_r))
_deadline = time.monotonic() + 1.0
_r1 = tool.run_reader(py_child("import time; time.sleep(0.6)"), 4096, _deadline, env=PY_ENV)
_r2 = tool.run_reader(py_child("import time; time.sleep(0.6)"), 4096, _deadline, env=PY_ENV)
check("the deadline is for the whole run: a second 0.6 s reader after a first one on a 1 s deadline is stopped",
      _r1["status"] == "ok" and _r2["status"] == "failed", f"{_r1['status']} {_r2['status']} {_r2['note']}")
_started = []
def _interrupt_soon(proc):
    _started.append(proc)
    import _thread
    threading.Timer(0.5, _thread.interrupt_main).start()
try:
    tool.run_reader(py_child("import time; time.sleep(30)"), 4096, time.monotonic() + 30, env=PY_ENV, on_start=_interrupt_soon)
    _interrupted = False
except KeyboardInterrupt:
    _interrupted = True
check("Ctrl+C during a reader run kills and reaps the child, then passes the interrupt on",
      _interrupted and _started and _started[0].returncode is not None)

print("Sanitizer")
check("plain text is unchanged", tool.sanitize("sshd on 0.0.0.0:22") == "sshd on 0.0.0.0:22")
_in = "a" + chr(0) + "b" + chr(27) + "c" + chr(0x85) + "d" + chr(127)
check(f"C0, C1 and DEL characters in {ascii(_in)} are shown as escapes", tool.sanitize(_in) == r"a\x00b\x1bc\x85d\x7f",
      ascii(tool.sanitize(_in)))
_in = "x" + chr(0x202E) + "y" + chr(0x200B) + "z" + chr(0x2066) + chr(0xFEFF)
check(f"bidi overrides and zero-width characters in {ascii(_in)} are shown as escapes",
      tool.sanitize(_in) == r"x\u202ey\u200bz\u2066\ufeff", ascii(tool.sanitize(_in)))
_out = tool.sanitize("a" * 10000)
check("a 10,000-character name is cut at the cap with a marker", len(_out) <= tool.SANITIZE_CAP + 20 and _out.endswith("[9800 more]"),
      ascii(_out[-30:]))

print("Listeners: /proc/net tables")
NL = chr(10)
_HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
def _row(i, local, rem, st, uid, inode):
    return f"  {i}: {local} {rem} {st} 00000000:00000000 00:00000000 00000000 {uid:>5}        0 {inode} 1 0000000000000000 100 0 0 10 0"
_Z4, _Z6 = "00000000", "0" * 32
_TCP4 = NL.join([_HDR, _row(0, "00000000:B79B", _Z4 + ":0000", "0A", 0, 26920),
                 _row(1, "0100007F:B79C", _Z4 + ":0000", "0A", 0, 26921),
                 _row(2, "0100007F:0016", "0100007F:C350", "01", 1000, 26930),
                 _row(3, "0100007F:C351", "0100007F:0016", "06", 0, 0)]) + NL
_UDP4 = NL.join([_HDR, _row(0, "00000000:B79B", _Z4 + ":0000", "07", 0, 26924),
                 _row(1, "0100007F:B7A0", "0100007F:B79B", "01", 0, 26926)]) + NL
_TCP6 = NL.join([_HDR, _row(0, _Z6 + ":B79F", _Z6 + ":0000", "0A", 0, 26923),
                 _row(1, "00000000000000000000000001000000:1F90", _Z6 + ":0000", "0A", 0, 26940),
                 _row(2, "000080FE000000000000000001000000:0050", _Z6 + ":0000", "0A", 0, 26941),
                 _row(3, "B80D0120000000000000000005000000:01BB", _Z6 + ":0000", "0A", 0, 26942),
                 _row(4, "0000000000000000FFFF00000100007F:1A0A", _Z6 + ":0000", "0A", 0, 26943)]) + NL
_UDP6 = NL.join([_HDR, _row(0, _Z6 + ":B7A1", _Z6 + ":0000", "07", 0, 26925)]) + NL
_l, _bad = tool.parse_procnet(_TCP4, "tcp", 4, "little")
check("only LISTEN rows of a TCP table are listeners (an established and a TIME_WAIT row are not)",
      _bad == 0 and [(x["bind"], x["port"]) for x in _l] == [("0.0.0.0", 47003), ("127.0.0.1", 47004)], f"{_bad} {_l}")
check("a TCP listener on 0.0.0.0 has scope wildcard and one on 127.0.0.1 scope loopback, with uid and inode",
      [(x["scope"], x["uid"], x["inode"]) for x in _l] == [("wildcard", 0, 26920), ("loopback", 0, 26921)], f"{_l}")
_l, _bad = tool.parse_procnet(_UDP4, "udp", 4, "little")
check("a connected UDP socket (state 01 with a remote address) is not a listener; an unconnected one (07) is",
      _bad == 0 and [(x["bind"], x["port"]) for x in _l] == [("0.0.0.0", 47003)], f"{_l}")
_l, _bad = tool.parse_procnet(_TCP6, "tcp", 6, "little")
check("IPv6 words are decoded one by one in host order: ::, ::1, fe80::1, 2001:db8::5, ::ffff:127.0.0.1",
      _bad == 0 and [x["bind"] for x in _l] == ["::", "::1", "fe80::1", "2001:db8::5", "::ffff:127.0.0.1"], f"{_bad} {[x['bind'] for x in _l]}")
check("IPv6 scopes: wildcard, loopback, link-local, specific, and a mapped 127.0.0.1 is loopback",
      [x["scope"] for x in _l] == ["wildcard", "loopback", "link-local", "specific", "loopback"], f"{[x['scope'] for x in _l]}")
check("from /proc/net, v6only is unknown, so an IPv6 wildcard listener is judged under both families; a mapped address only under IPv4",
      _l[0]["v6only"] is None and _l[0]["judged_as"] == (4, 6) and _l[1]["judged_as"] == (6,) and _l[4]["judged_as"] == (4,),
      f"{[(x['v6only'], x['judged_as']) for x in _l]}")
check("the address decoder follows the host byte order it is given (127.0.0.1 from 0100007F little, 7F000001 big)",
      tool.proc_addr("0100007F", "little") == "127.0.0.1" and tool.proc_addr("7F000001", "big") == "127.0.0.1")
_hostile = NL.join([_HDR, "  0: ZZZZZZZZ:0016 00000000:0000 0A", _row(1, "0x00007F:0016", _Z4 + ":0000", "0A", 0, 1),
                    _row(2, "00000000:+016", _Z4 + ":0000", "0A", 0, 1), _row(3, "00000000:0016", _Z4 + ":0000", "0A", "-1", 1),
                    _row(4, "00000000:0016", _Z4 + ":0000", "0A", 0, 77)])
_l, _bad = tool.parse_procnet(_hostile, "tcp", 4, "little")
check("rows that are short, not hex, carry a 0x or + prefix or a negative uid are counted as unreadable, never guessed",
      _bad == 4 and [x["inode"] for x in _l] == [77], f"{_bad} {_l}")
check("a table without its header line is unreadable", tool.parse_procnet(_TCP4.split(NL, 1)[1], "tcp", 4, "little")[1] == 1)
_fp = TMP / "fakeproc"
(_fp / "net").mkdir(parents=True)
for _name, _text in (("tcp", _TCP4), ("tcp6", _TCP6), ("udp", _UDP4), ("udp6", _UDP6)):
    (_fp / "net" / _name).write_bytes(_text.encode("ascii"))
_r = tool.read_procnet("tcp", 6, _fp)
check("a readable /proc/net table is ok", _r["status"] == "ok" and len(_r["listeners"]) == 5, str(_r["status"]))
_r = tool.read_procnet("tcp", 4, _fp, cap=100)
check("a /proc/net table over the cap is truncated, never ok and never a partial list", _r["status"] == "truncated" and not _r["listeners"])
_fp2 = TMP / "fakeproc-v4only"
(_fp2 / "net").mkdir(parents=True)
(_fp2 / "net" / "tcp").write_bytes(_hostile.encode("ascii"))
_r = tool.read_procnet("tcp", 6, _fp2)
check("a missing tcp6 file is positive evidence of no IPv6: not-applicable", _r["status"] == "not-applicable", str(_r))
_r = tool.read_procnet("udp", 4, _fp2)
check("a missing IPv4 table is failed, never empty and ok", _r["status"] == "failed", str(_r))
_r = tool.read_procnet("tcp", 4, _fp2)
check("a table with unreadable rows is partial and keeps the rows it could read", _r["status"] == "partial" and len(_r["listeners"]) == 1, str(_r))
_r = tool.read_listeners(time.monotonic() + 10, proc=_fp, use_diag=False)
check("read_listeners from /proc/net reads all four tables and sorts by proto, port, family",
      _r["status"] == "ok" and all(p["source"] == "procfs" for p in _r["parts"].values())
      and [(x["proto"], x["port"]) for x in _r["listeners"]] == sorted((x["proto"], x["port"]) for x in _r["listeners"])
      and len(_r["listeners"]) == 9, f"{_r['status']} {len(_r['listeners'])}")

print("Listeners: sock_diag records")
NLMSG = struct.Struct("=IHHII")
def _diag(family, state, sport, dport=0, src=b"", dst=b"", ifindex=0, uid=0, inode=0, v6only=None, seq=1, kind=20, flags=2):
    body = bytes([10 if family == 6 else 2, state, 0, 0]) + struct.pack("!HH", sport, dport) + src.ljust(16, bytes(1)) \
        + dst.ljust(16, bytes(1)) + struct.pack("=I", ifindex) + bytes(8) + bytes(12) + struct.pack("=II", uid, inode)
    if v6only is not None:
        body += struct.pack("=HH", 5, 11) + bytes([v6only]) + bytes(3)
    return NLMSG.pack(NLMSG.size + len(body), kind, flags, seq, 0) + body
def _done(seq=1, flags=2):
    return NLMSG.pack(20, 3, flags, seq, 0) + bytes(4)
_V4LO = bytes([127, 0, 0, 1])
_l, _d, _i = tool.parse_diag(_diag(4, 10, 8080, src=_V4LO, ifindex=3, uid=33, inode=901) + _done(), 1, 4, "tcp")
check("a sock_diag LISTEN record gives bind, port, uid, inode and the bound interface, and DONE ends the dump",
      _d and not _i and [(x["bind"], x["port"], x["uid"], x["inode"], x["ifindex"], x["scope"]) for x in _l]
      == [("127.0.0.1", 8080, 33, 901, 3, "loopback")], f"{_l}")
_l, _d, _i = tool.parse_diag(_diag(4, 1, 40000, 8080, _V4LO, _V4LO) + _diag(4, 1, 5353, 53, _V4LO, _V4LO), 1, 4, "udp")
check("sock_diag: a connected UDP record is not a listener", _l == [] and not _d, f"{_l}")
_l, _d, _i = tool.parse_diag(_diag(6, 10, 22, v6only=1) + _diag(6, 10, 23, v6only=0) + _diag(6, 10, 24), 1, 6, "tcp")
check("a v6only IPv6 wildcard socket is judged as IPv6 only; v6only 0 is judged under both families",
      [(x["v6only"], x["judged_as"]) for x in _l[:2]] == [(True, (6,)), (False, (4, 6))], f"{[(x['v6only'], x['judged_as']) for x in _l]}")
check("an IPv6 record without the v6only attribute keeps v6only unknown and is judged under both families",
      _l[2]["v6only"] is None and _l[2]["judged_as"] == (4, 6), f"{_l[2]}")
for _what, _data, _want in (
        ("a message for another request (sequence)", _diag(4, 10, 80, seq=7), "another request"),
        ("a length past the datagram", NLMSG.pack(500, 20, 2, 1, 0) + bytes(72), "does not fit"),
        ("a header cut short", bytes(9), "cut short"),
        ("a netlink error", NLMSG.pack(36, 2, 0, 1, 0) + struct.pack("=i", -13) + bytes(16), "netlink error 13"),
        ("an unknown message type", _diag(4, 10, 80, kind=99), "unexpected netlink message type"),
        ("a record of another family", _diag(6, 10, 80), "another family"),
        ("a DONE message that carries an error code (the kernel could not finish the dump)",
         _diag(4, 10, 80) + NLMSG.pack(20, 3, 2, 1, 0) + struct.pack("=i", -16), "the dump ended with netlink error 16")):
    try:
        tool.parse_diag(_data, 1, 4, "tcp")
        _msg = ""
    except tool.DiagError as e:
        _msg = str(e)
    check(f"sock_diag: {_what} stops the read (DiagError), never a half dump taken as whole", _want in _msg, _msg)
_bad_attr = _diag(6, 10, 80)
_bad_attr = NLMSG.pack(NLMSG.size + 72 + 8, 20, 2, 1, 0) + _bad_attr[16:] + struct.pack("=HH", 40, 11) + bytes(4)
try:
    tool.parse_diag(_bad_attr, 1, 6, "tcp")
    _msg = ""
except tool.DiagError as e:
    _msg = str(e)
check("sock_diag: an attribute longer than its record stops the read", "attribute length" in _msg, _msg)
_l, _d, _i = tool.parse_diag(_diag(4, 10, 80, flags=2 | 0x10) + _done(), 1, 4, "tcp")
check("sock_diag: a dump the kernel marks as interrupted (NLM_F_DUMP_INTR) is reported as interrupted", _i and _d)

class FakeDiag:
    def __init__(self, replies):
        self.replies, self.closed = list(replies), False
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        self.closed = True
    def send(self, data):
        self.request = data
    def settimeout(self, t):
        pass
    def recvmsg(self, n):
        item = self.replies.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item
def _factory(*socks):
    pool = list(socks)
    return lambda: pool.pop(0)
def _ok(data, flags=0, sender=(0, 0)):
    return (data, [], flags, sender)
_s = FakeDiag([_ok(_diag(4, 10, 80) + _done())])
_r = tool.read_sock_diag(4, "tcp", time.monotonic() + 5, open_socket=_factory(_s))
check("read_sock_diag: a whole dump is ok, and the socket is closed", _r["status"] == "ok" and len(_r["listeners"]) == 1 and _s.closed, str(_r))
_req = _s.request
check("the request asks the kernel for TCP sockets in LISTEN only (states mask 1 << 10), as a dump",
      NLMSG.unpack_from(_req)[1:3] == (20, 0x301) and struct.unpack_from("=BBBBI", _req, 16) == (2, 6, 0, 0, 1 << 10), f"{_req[:24].hex()}")
_r = tool.read_sock_diag(4, "tcp", time.monotonic() + 5, open_socket=_factory(FakeDiag([_ok(_diag(4, 10, 80) + _done(), flags=0x20)])))
check("read_sock_diag: a datagram cut by the receive buffer (MSG_TRUNC) is failed, never ok", _r["status"] == "failed" and "cut short" in _r["note"], str(_r))
_r = tool.read_sock_diag(4, "tcp", time.monotonic() + 5, open_socket=_factory(
    FakeDiag([_ok(_diag(4, 10, 6666), sender=(4242, 0)), _ok(_diag(4, 10, 80) + _done())])))
check("read_sock_diag: a datagram not from the kernel (sender port not 0) is ignored",
      _r["status"] == "ok" and [x["port"] for x in _r["listeners"]] == [80], str(_r))
_r = tool.read_sock_diag(4, "tcp", time.monotonic() + 5, open_socket=_factory(
    FakeDiag([_ok(_diag(4, 10, 1111, flags=0x12, seq=1) + _done(1, 0x12))]), FakeDiag([_ok(_diag(4, 10, 2222, seq=2) + _done(2))])))
check("read_sock_diag: an interrupted dump is read again and only the clean answer is kept",
      _r["status"] == "ok" and [x["port"] for x in _r["listeners"]] == [2222], str(_r))
_r = tool.read_sock_diag(4, "tcp", time.monotonic() + 5, open_socket=_factory(
    *[FakeDiag([_ok(_done(n, 0x12))]) for n in (1, 2, 3)]))
check("read_sock_diag: a dump interrupted three times is failed", _r["status"] == "failed" and "interrupted" in _r["note"], str(_r))
_r = tool.read_sock_diag(4, "tcp", time.monotonic() + 5, cap=50, open_socket=_factory(FakeDiag([_ok(_diag(4, 10, 80) + _done())])))
check("read_sock_diag: a dump over the cap is truncated, never ok", _r["status"] == "truncated" and not _r["listeners"], str(_r))
_r = tool.read_sock_diag(4, "tcp", time.monotonic() + 5, open_socket=_factory(FakeDiag([socket.timeout("timed out")])))
check("read_sock_diag: no answer in time is failed", _r["status"] == "failed" and "in time" in _r["note"], str(_r))
_r = tool.read_sock_diag(4, "tcp", time.monotonic() - 1, open_socket=_factory(FakeDiag([_ok(_diag(4, 10, 80) + _done())])))
check("read_sock_diag: past the run's deadline it is failed without waiting", _r["status"] == "failed" and "deadline" in _r["note"], str(_r))
_r = tool.read_sock_diag(4, "tcp", time.monotonic() + 5, open_socket=_factory(FakeDiag([_ok(b"")])))
check("read_sock_diag: netlink closing before DONE is failed", _r["status"] == "failed", str(_r))
_r = tool.read_sock_diag(4, "tcp", time.monotonic() + 5, open_socket=_factory(
    FakeDiag([_ok(NLMSG.pack(36, 2, 0, 1, 0) + struct.pack("=i", -1) + bytes(16))])))
check("read_sock_diag: a netlink error is failed with its code", _r["status"] == "failed" and "netlink error 1" in _r["note"], str(_r))
def _no_socket():
    raise OSError(97, "Address family not supported by protocol")
_r = tool.read_listeners(time.monotonic() + 10, proc=_fp, open_socket=_no_socket)
check("when sock_diag cannot be used, /proc/net is read instead and the reason is kept",
      _r["status"] == "ok" and all(p["source"] == "procfs" and "Address family not supported" in p["note"] for p in _r["parts"].values()), str(_r["parts"]))
class SmartDiag(FakeDiag):
    def __init__(self):
        super().__init__([])
    def send(self, data):
        fam, proto = struct.unpack_from("=BB", data, 16)
        seq = NLMSG.unpack_from(data)[3]
        family = 6 if fam == 10 else 4
        rec = _diag(family, 10 if proto == 6 else 7, 7000 + proto + family, seq=seq, inode=55, v6only=1 if family == 6 else None)
        self.replies = [_ok(rec + _done(seq))]
_r = tool.read_listeners(time.monotonic() + 10, proc=_fp, open_socket=SmartDiag)
check("sock_diag first: when it works, /proc/net is not used and v6only comes from the kernel",
      _r["status"] == "ok" and all(p["source"] == "sock_diag" for p in _r["parts"].values())
      and sorted(x["port"] for x in _r["listeners"]) == [7010, 7012, 7021, 7023]
      and [x["v6only"] for x in _r["listeners"] if x["family"] == 6] == [True, True], str(_r))

print("Owners: readlink-only fd walk, start-time check")
_op = TMP / "ownerproc"
def _mkpid(pid, start, fds, comm="srv"):
    d = _op / str(pid)
    (d / "fd").mkdir(parents=True)
    (d / "stat").write_text(f"{pid} ({comm}) S " + " ".join(["0"] * 18) + f" {start} 0 0", encoding="ascii")
    (d / "comm").write_text(comm + NL, encoding="ascii")
    for n, target in fds.items():
        os.symlink(target, d / "fd" / str(n))
    os.symlink("/usr/sbin/" + comm.split()[0], d / "exe")
try:
    _op.mkdir()
    _mkpid(100, 5000, {3: "socket:[5001]", 4: "pipe:[9]", 5: "socket:[5003]", 6: "socket:[5001]"}, comm="srv) x")
    _mkpid(200, 6000, {3: "socket:[5002]"})
    _mkpid(300, 7000, {0: "/dev/null"})
    (_op / "self").mkdir()
    _links = True
except (OSError, NotImplementedError):
    _links = False
if _links:
    _r = tool.read_owners({5001, 5002, 5003}, time.monotonic() + 10, proc=_op, euid=0)
    check("as root with every process readable, the owner reader is ok and maps inodes to pid, comm and exe (a socket in two fds is one owner)",
          _r["status"] == "ok" and [(o["pid"], o["comm"], o["exe"]) for o in _r["owners"].get(5001, [])] == [(100, "srv) x", "/usr/sbin/srv)")]
          and [o["pid"] for o in _r["owners"].get(5002, [])] == [200], f"{_r}")
    check("fd entries are read by readlink only: a socket link whose target does not exist as a file is still found",
          [o["pid"] for o in _r["owners"].get(5003, [])] == [100], f"{_r['owners']}")
    _r = tool.read_owners({5001, 5002}, time.monotonic() + 10, proc=_op, euid=1000)
    check("not root, the owner reader is partial even when it could read everything it saw, never ok",
          _r["status"] == "partial" and "not root" in _r["note"] and 5001 in _r["owners"], f"{_r}")
    def _swap(pid):
        if pid == "200":
            (_op / "200" / "stat").write_text("200 (other) S " + " ".join(["0"] * 18) + " 9999 0 0", encoding="ascii")
    _r = tool.read_owners({5001, 5002}, time.monotonic() + 10, proc=_op, euid=0, between=_swap)
    (_op / "200" / "stat").write_text("200 (srv) S " + " ".join(["0"] * 18) + " 6000 0 0", encoding="ascii")
    check("a PID whose start time changed while it was read (reused) lends no socket, and the reader is partial",
          _r["status"] == "partial" and 5002 not in _r["owners"] and 5001 in _r["owners"] and "changed" in _r["note"], f"{_r}")
    _r = tool.read_owners({5001, 5002}, time.monotonic() + 10, proc=_op, budget=2, euid=0)
    check("the fd walk stops at its budget and is partial", _r["status"] == "partial" and "budget" in _r["note"], f"{_r}")
    _r = tool.read_owners({5001}, time.monotonic() - 1, proc=_op, euid=0)
    check("the fd walk past the run's deadline is partial", _r["status"] == "partial" and "deadline" in _r["note"], f"{_r}")
    _real_listdir = os.listdir
    def _deny(path):
        if Path(path) == _op / "200" / "fd":
            raise PermissionError(13, "Permission denied")
        return _real_listdir(path)
    os.listdir = _deny
    try:
        _r = tool.read_owners({5001, 5002}, time.monotonic() + 10, proc=_op, euid=0)
    finally:
        os.listdir = _real_listdir
    check("a process whose fds cannot be read makes the owner reader partial, even as root",
          _r["status"] == "partial" and "could not be read" in _r["note"], f"{_r}")
    _items = [tool.make_listener("tcp", 4, "0.0.0.0", 80, 0, 5001), tool.make_listener("tcp", 4, "0.0.0.0", 81, 0, 4444)]
    tool.attach_owners(_items, tool.read_owners({5001, 4444}, time.monotonic() + 10, proc=_op, euid=0))
    _part = [tool.make_listener("tcp", 4, "0.0.0.0", 81, 0, 4444)]
    tool.attach_owners(_part, tool.read_owners({4444}, time.monotonic() + 10, proc=_op, euid=1000))
    check("owner status: ok when found, not-found after a complete walk, unknown after a partial one",
          [x["owner_status"] for x in _items] == ["ok", "not-found"] and _part[0]["owner_status"] == "unknown"
          and _items[0]["owner_count"] == 1, f"{[x['owner_status'] for x in _items]} {_part[0]['owner_status']}")
else:
    for _n in ("the owner reader maps inodes as root", "fd entries are read by readlink only", "not root, the owner reader is partial",
               "a reused PID lends no socket", "the fd walk stops at its budget", "the fd walk past the deadline is partial",
               "an unreadable process makes the owner reader partial", "owner status ok, not-found, unknown"):
        skip(_n + " (no symlink right here)")

print("Listeners and owners: live sockets")
if LINUX:
    _socks = []
    def _open(fam, typ, addr, v6=None):
        s = socket.socket(fam, typ)
        _socks.append(s)
        if v6 is not None:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, v6)
        s.bind((addr, 0))
        if typ == socket.SOCK_STREAM:
            s.listen(4)
        return s.getsockname()[1]
    try:
        _p = {"t4w": _open(socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0"),
              "t4l": _open(socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1"),
              "t6d": _open(socket.AF_INET6, socket.SOCK_STREAM, "::", 0),
              "t6o": _open(socket.AF_INET6, socket.SOCK_STREAM, "::", 1),
              "u4": _open(socket.AF_INET, socket.SOCK_DGRAM, "0.0.0.0"),
              "u6o": _open(socket.AF_INET6, socket.SOCK_DGRAM, "::", 1)}
        _c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _socks.append(_c)
        _c.bind(("127.0.0.1", 0))
        _c.connect(("127.0.0.1", _p["u4"]))
        _p["uconn"] = _c.getsockname()[1]
        _cl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _socks.append(_cl)
        _cl.connect(("127.0.0.1", _p["t4l"]))
        _p["tcl"] = _cl.getsockname()[1]
        _acc, _ = _socks[1].accept()
        _socks.append(_acc)
        _live = tool.read_listeners(time.monotonic() + 20)
        def _find(r, proto, fam, port):
            return [x for x in r["listeners"] if (x["proto"], x["family"], x["port"]) == (proto, fam, port)]
        check("live: every table is read by sock_diag and ok",
              _live["status"] == "ok" and all(p["source"] == "sock_diag" for p in _live["parts"].values() if p["status"] != "not-applicable"),
              str(_live["parts"]))
        _a, _b = _find(_live, "tcp", 4, _p["t4w"]), _find(_live, "tcp", 4, _p["t4l"])
        check("live: TCP on 0.0.0.0 is a wildcard listener and TCP on 127.0.0.1 a loopback one",
              [x["scope"] for x in _a] == ["wildcard"] and [x["scope"] for x in _b] == ["loopback"], f"{_a} {_b}")
        _a, _b = _find(_live, "tcp", 6, _p["t6d"]), _find(_live, "tcp", 6, _p["t6o"])
        check("live: sock_diag tells v6only: a dual-stack [::] is judged under both families, a v6only one under IPv6 only",
              [(x["v6only"], x["judged_as"]) for x in _a] == [(False, (4, 6))] and [(x["v6only"], x["judged_as"]) for x in _b] == [(True, (6,))],
              f"{_a} {_b}")
        _a, _b = _find(_live, "udp", 4, _p["u4"]), _find(_live, "udp", 6, _p["u6o"])
        check("live: unconnected UDP on 0.0.0.0 and a v6only UDP on [::] are listeners",
              len(_a) == 1 and [x["v6only"] for x in _b] == [True], f"{_a} {_b}")
        check("live: a connected UDP socket and a TCP client's port are not listeners",
              not _find(_live, "udp", 4, _p["uconn"]) and not _find(_live, "tcp", 4, _p["tcl"]))
        _fall = tool.read_listeners(time.monotonic() + 20, use_diag=False)
        _mine = lambda r: sorted((x["proto"], x["family"], x["port"]) for x in r["listeners"] if x["port"] in _p.values())
        check("live: /proc/net finds the same listeners as sock_diag", _mine(_fall) == _mine(_live), f"{_mine(_fall)} {_mine(_live)}")
        _b = _find(_fall, "tcp", 6, _p["t6o"])
        check("live: from /proc/net the v6only listener is judged under both families (v6only cannot be seen there)",
              [(x["v6only"], x["judged_as"]) for x in _b] == [(None, (4, 6))], f"{_b}")
        _own = tool.read_owners({x["inode"] for x in _live["listeners"]}, time.monotonic() + 20)
        tool.attach_owners(_live["listeners"], _own)
        _a = _find(_live, "tcp", 4, _p["t4w"])
        check("live: our own listener is owned by this process, with our uid",
              _a and [(o["pid"], o["uid"]) for o in _a[0]["owners"]] == [(os.getpid(), os.geteuid())] and _a[0]["owner_status"] == "ok", f"{_a}")
        if os.geteuid() == 0:
            check("live as root: the owner reader is ok", _own["status"] == "ok", f"{_own['status']} {_own['note']}")
        else:
            check("live as a normal user: the owner reader is partial (other users' fds are hidden), never ok",
                  _own["status"] == "partial" and "not root" in _own["note"], f"{_own['status']} {_own['note']}")
    finally:
        for _s in _socks:
            _s.close()
    if os.geteuid() == 0:
        _nb = Path(tempfile.mkdtemp(prefix="wg_nobody_"))
        shutil.copyfile(SRC, _nb / "wallgap.py")
        os.chmod(_nb, 0o755)
        os.chmod(_nb / "wallgap.py", 0o644)
        _code = ("import importlib.util, time; s = importlib.util.spec_from_file_location('w', " + repr(str(_nb / "wallgap.py"))
                 + "); t = importlib.util.module_from_spec(s); s.loader.exec_module(t); "
                 "print(t.read_owners(set(), time.monotonic() + 20)['status'])")
        _r = subprocess.run([sys.executable, "-I", "-B", "-c", _code], capture_output=True, text=True, timeout=60, user=65534, cwd="/")
        check("live as nobody: the owner reader is partial, never ok", _r.stdout.strip() == "partial", f"{_r.stdout} {_r.stderr[-200:]}")
    else:
        skip("live as nobody: the owner reader is partial (needs root to switch user; the normal-user check above covers it)")
else:
    for _n in ("live: every table is read by sock_diag", "live: TCP wildcard and loopback", "live: sock_diag tells v6only",
               "live: UDP listeners", "live: connected UDP and a TCP client are not listeners", "live: /proc/net finds the same",
               "live: /proc/net judges v6only under both", "live: our own listener is owned by this process",
               "live: owner reader status for this user", "live as nobody: the owner reader is partial"):
        skip(_n + " (Linux sockets)")

print("Firewall: nft JSON is read strictly")
def _nft(*items):
    return json.dumps({"nftables": [{"metainfo": {"version": "1.1.6", "json_schema_version": 1}}, *items]}).encode()
def _refused(raw):
    try:
        tool.build_model(tool.parse_nft_json(raw))
    except tool.NftError as e:
        return str(e)
    return ""
_m = _refused(b'{"nftables": [{"table": {"family": "ip", "name": "a", "name": "b", "handle": 1}}]}')
check("nft JSON: a duplicate key refuses the whole document", "duplicate key" in _m, _m)
_m = [_refused(b'{"nftables": [' + _w + b']}') for _w in (b"NaN", b"Infinity", b"-Infinity")]
check("nft JSON: NaN and Infinity are refused", all("not valid JSON" in _x for _x in _m), str(_m))
check("nft JSON: output that is not UTF-8, not JSON, or has no top-level nftables list is refused",
      "UTF-8" in _refused(b'{"nftables": []}' + bytes([255])) and "not JSON" in _refused(b'{"nftables": [')
      and "top-level" in _refused(b"[]") and "top-level" in _refused(b'{"nftables": {}}'))
check("nft JSON: nesting deep enough to exhaust the parser is refused, not a crash",
      "nested too deeply" in _refused(b"[" * 200000 + b"]" * 200000))

print("Firewall: the verdict engine")
_hd = [1000]
def _T(fam, name, flags=None):
    d = {"family": fam, "name": name, "handle": 1}
    if flags is not None:
        d["flags"] = flags
    return {"table": d}
def _C(fam, table, name, hook=None, policy="accept", prio=0, ctype="filter"):
    d = {"family": fam, "table": table, "name": name, "handle": 1}
    if hook is not None:
        d.update(type=ctype, hook=hook, prio=prio)
        if policy is not None:
            d["policy"] = policy
    return {"chain": d}
def _R(fam, table, chain, *expr, comment=None):
    _hd[0] += 1
    d = {"family": fam, "table": table, "chain": chain, "handle": _hd[0], "expr": list(expr)}
    if comment is not None:
        d["comment"] = comment
    return {"rule": d}
def _M(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}
def _P(proto, field):
    return {"payload": {"protocol": proto, "field": field}}
def _dport(port, proto="tcp", op="=="):
    return _M(_P(proto, "dport"), port, op)
_ACC, _DROP = {"accept": None}, {"drop": None}
def _J(target, kind="jump"):
    return {kind: {"target": target}}
def _mod(*items):
    return tool.build_model(tool.parse_nft_json(_nft(*items)))
def _inet(*rules, policy="accept"):
    return _mod(_T("inet", "t"), _C("inet", "t", "c", "input", policy), *(_R("inet", "t", "c", *r) for r in rules))
def _pk(port, family=4, proto="tcp", hook="input", orig=None, dnat=False):
    return {"family": family, "proto": proto, "dport": port, "orig_dport": port if orig is None else orig, "hook": hook,
            "dnat": dnat}
def _v(model, *a, **k):
    return tool.judge(model, _pk(*a, **k))["verdict"]
_SADDR = _M(_P("ip", "saddr"), {"prefix": {"addr": "192.0.2.0", "len": 24}})

_e = tool.judge(_mod(), _pk(22))
check("no base chain on the hook: allow, decided by the kernel default (marked as policy)",
      _e["verdict"] == "allow" and _e["decided_by"][0]["policy"] is True, str(_e))
_a, _b = tool.judge(_inet(policy="drop"), _pk(22)), tool.judge(_inet(policy="accept"), _pk(22))
check("an empty base chain is decided by its policy: drop is deny, accept is allow, both marked as policy",
      _a["verdict"] == "deny" and _b["verdict"] == "allow" and _a["decided_by"][0]["policy"] and _b["decided_by"][0]["policy"],
      f"{_a} {_b}")
check("a base chain without a readable policy is unknown, never allow",
      _v(_mod(_T("inet", "t"), _C("inet", "t", "c", "input", policy=None)), 22) == "unknown")
_m = _inet([_dport(22), _ACC], policy="drop")
_e = tool.judge(_m, _pk(22))
check("tcp dport 22 accept with policy drop: tcp 22 allow (decided by that rule), udp 22 and tcp 80 deny",
      _e["verdict"] == "allow" and _e["decided_by"][0]["rule"] is not None and not _e["decided_by"][0]["policy"]
      and _v(_m, 22, proto="udp") == "deny" and _v(_m, 80) == "deny", str(_e))
check("unknown is never allow: an unreadable match before an accept, with policy accept, is unknown",
      _v(_inet([_M({"wobble": {"key": "x"}}, 1), _ACC]), 22) == "unknown")
check("unknown is never allow: an unknown statement, an xt match and an xt target are unknown",
      _v(_inet([{"frobnicate": {}}, _DROP]), 22) == "unknown"
      and _v(_inet([{"xt": {"type": "match", "name": "conntrack"}}, _ACC]), 22) == "unknown"
      and _v(_inet([_dport(22), {"xt": {"type": "target", "name": "LOG"}}]), 22) == "unknown"
      and _v(_inet([_dport(22), {"xt": {"type": "target", "name": "LOG"}}]), 80) == "allow")
_a = _mod(_T("ip6", "t"), _C("ip6", "t", "c", "input", "drop"))
_b = _inet([_M(_P("ip", "saddr"), "192.0.2.1"), _DROP])
check("families: an ip6 table judges only IPv6, and an ip saddr rule in an inet table never matches IPv6",
      _v(_a, 22) == "allow" and _v(_a, 22, 6) == "deny" and _v(_b, 22) == "conditional" and _v(_b, 22, 6) == "allow")
_m = _mod(_T("inet", "a"), _C("inet", "a", "c", "input", "accept", 0), _R("inet", "a", "c", _dport(22), _ACC),
          _T("inet", "b"), _C("inet", "b", "c", "input", "accept", 10), _R("inet", "b", "c", _dport(22), _DROP))
check("multi-base-chain: an accept in one base chain does not stop a drop in another on the same hook (deny)",
      _v(_m, 22) == "deny" and _v(_m, 80) == "allow")
_m = _mod(_T("inet", "a"), _C("inet", "a", "c", "input", "drop"), _R("inet", "a", "c", _dport(22), _ACC),
          _T("ip", "b"), _C("ip", "b", "c", "input", "accept", 10))
check("multi-base-chain: allow needs every base chain to accept (an inet and an ip table together)",
      _v(_m, 22) == "allow" and _v(_m, 80) == "deny" and _v(_m, 22, 6) == "allow")
_e = tool.judge(_inet([_SADDR, _dport(22), _ACC], policy="drop"), _pk(22))
check("an accept that depends on the source address is conditional, and both deciding entries are listed",
      _e["verdict"] == "conditional" and len(_e["decided_by"]) == 2, str(_e))
def _jumps(n):
    items = [_T("inet", "t"), _C("inet", "t", "c", "input", "drop")] + [_C("inet", "t", f"j{i}") for i in range(n)]
    items.append(_R("inet", "t", "c", _J("j0")))
    items += [_R("inet", "t", f"j{i}", _J(f"j{i + 1}")) for i in range(n - 1)]
    items.append(_R("inet", "t", f"j{n - 1}", _ACC))
    return _mod(*items)
_e = tool.judge(_jumps(70), _pk(22))
check("jump depth: a chain of jumps deeper than 64 is unknown, with the reason",
      _e["verdict"] == "unknown" and "deeper than 64" in str(_e["decided_by"]), str(_e)[:300])
check("jump depth: a chain of 60 jumps is followed to its accept", _v(_jumps(60), 22) == "allow")
check("a jump to a chain that is not in the ruleset is unknown", _v(_inet([_J("nowhere")]), 22) == "unknown")
_m = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "accept"), _C("inet", "t", "a"), _C("inet", "t", "b"),
          _R("inet", "t", "c", _J("a")), _R("inet", "t", "a", _J("b")), _R("inet", "t", "b", _J("a")))
_e = tool.judge(_m, _pk(22))
check("a jump cycle is unknown and named as a cycle, never followed forever",
      _e["verdict"] == "unknown" and "cycle" in str(_e["decided_by"]), str(_e)[:300])
_m = _inet(*[[_M(_P("ip", "saddr"), "192.0.2.1"), _ACC]] * 3000, policy="drop")
_e = tool.judge(_m, _pk(22), budget=500)
check("step budget: a verdict that needs more rule visits than the budget is unknown, with the reason",
      _e["verdict"] == "unknown" and "step budget" in " ".join(_e["notes"]), str(_e)[:300])
check("step budget: the same ruleset within the default budget is judged (conditional)", _v(_m, 22) == "conditional")
_e = tool.judge(_inet(policy="drop"), _pk(22), deadline_at=time.monotonic() - 1)
check("deadline: a verdict asked for after the run's deadline is unknown, even on a small ruleset",
      _e["verdict"] == "unknown" and "deadline" in _e["notes"][0], str(_e)[:200])
class _LateClock:
    def __init__(self):
        self.calls = 0
    def monotonic(self):
        self.calls += 1
        return 0.0 if self.calls == 1 else 100.0
_real_time, tool.time = tool.time, _LateClock()
try:
    _e = tool.judge(_m, _pk(22), deadline_at=50.0)
finally:
    tool.time = _real_time
check("deadline: a walk that passes the run's deadline stops as unknown, not as a guess",
      _e["verdict"] == "unknown" and "deadline" in " ".join(_e["notes"]), str(_e)[:200])
_doc = tool.parse_nft_json(_nft(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), *[_R("inet", "t", "c", _dport(22), _ACC)] * 6))
_m = tool.build_model(_doc, rule_cap=5)
check("rule cap: past the cap the model is truncated and every verdict is unknown",
      _m["truncated"] and _m["rules"] == 5 and _v(_m, 22) == "unknown")
check("rule cap: at the cap the model is whole", not tool.build_model(_doc, rule_cap=6)["truncated"])
_m = _mod(_T("inet", "t"), _C("inet", "t", "f", "forward", "accept"), _R("inet", "t", "f", _dport(8080), _DROP))
check("post-DNAT: published 8080:80 with a forward drop on dport 8080 is not a deny (forward rules see port 80)",
      _v(_m, 80, hook="forward", orig=8080, dnat=True) == "allow")
_m = _mod(_T("inet", "t"), _C("inet", "t", "f", "forward", "accept"),
          _R("inet", "t", "f", _M({"ct": {"key": "proto-dst", "dir": "original"}}, 8080), _DROP))
check("post-DNAT: ct original proto-dst 8080 sees the published port and denies",
      _v(_m, 80, hook="forward", orig=8080, dnat=True) == "deny" and _v(_m, 8080, hook="forward") == "deny")
_CTD = _M({"ct": {"key": "status"}}, "dnat", "in")
_m = _mod(_T("inet", "t"), _C("inet", "t", "f", "forward", "drop"), _C("inet", "t", "i", "input", "drop"),
          _R("inet", "t", "f", _CTD, _ACC), _R("inet", "t", "i", _CTD, _ACC))
check("ct status dnat matches a DNAT'd packet on the forward path and not a direct one on the input path",
      _v(_m, 80, hook="forward", orig=8080, dnat=True) == "allow" and _v(_m, 80) == "deny")
def _via(kind):
    return _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "x"),
                _R("inet", "t", "c", _J("x", kind)), _R("inet", "t", "c", _ACC))
check("goto does not come back: the end of a goto target ends the base chain (policy drop); a jump comes back to the accept",
      _v(_via("goto"), 22) == "deny" and _v(_via("jump"), 22) == "allow")
_m = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "x"),
          _R("inet", "t", "x", {"return": None}), _R("inet", "t", "x", _DROP), _R("inet", "t", "c", _J("x")), _R("inet", "t", "c", _ACC))
check("return in a jumped-to chain goes back to the caller", _v(_m, 22) == "allow")
def _cs(right, op="in"):
    return _M({"ct": {"key": "state"}}, right, op)
check("a new connection: ct state new accepts; ct state established,related (a list or a set) does not",
      _v(_inet([_cs("new"), _ACC], policy="drop"), 22) == "allow"
      and _v(_inet([_cs(["established", "related"]), _ACC], policy="drop"), 22) == "deny"
      and _v(_inet([_cs({"set": ["established", "related"]}), _ACC], policy="drop"), 22) == "deny")
def _ii(key, right, op="=="):
    return _M({"meta": {"key": key}}, right, op)
check("from another host: iif lo accept does not apply, iifname != lo does, another interface name is conditional",
      _v(_inet([_ii("iif", "lo"), _ACC], policy="drop"), 22) == "deny"
      and _v(_inet([_ii("iifname", "lo", "!="), _DROP]), 22) == "deny"
      and _v(_inet([_ii("iifname", "eth0"), _ACC], policy="drop"), 22) == "conditional")
check("a dormant table is not active and decides nothing",
      _v(_mod(_T("inet", "t", ["dormant"]), _C("inet", "t", "c", "input", "drop")), 22) == "allow")
_m = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "accept"), _C("inet", "t", "raw", "prerouting", "accept", -300),
          _R("inet", "t", "raw", _dport(22), _DROP))
_e = tool.judge(_m, _pk(22))
check("hooks not modelled: a prerouting drop that could match makes an allow conditional and is listed",
      _e["verdict"] == "conditional" and "prerouting" in _e["not_modelled"][0]["reason"] and _v(_m, 80) == "allow", str(_e)[:300])
_a = _mod(_T("netdev", "n"), _C("netdev", "n", "ing", "ingress", "accept"), _R("netdev", "n", "ing", _dport(22), _DROP))
_b = _mod(_T("bridge", "b"), _C("bridge", "b", "in", "input", "drop"))
check("hooks not modelled: netdev ingress and bridge chains are listed too",
      _v(_a, 22) == "conditional" and _v(_a, 80) == "allow" and _v(_b, 22) == "conditional")
_m = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
          _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 80}}))
_e = tool.judge(_m, _pk(8080))
check("a NAT rule that could rewrite the port makes the input verdict conditional and is listed; other ports stay allow",
      _e["verdict"] == "conditional" and "NAT" in _e["not_modelled"][0]["reason"] and _v(_m, 22) == "allow"
      and _v(_m, 8080, 6) == "allow", str(_e)[:300])
check("a NAT statement in a filter chain is unknown", _v(_inet([_dport(22), {"dnat": {"addr": "192.0.2.10"}}]), 22) == "unknown")
_m = _mod(_T("inet", "t"),
          {"set": {"family": "inet", "table": "t", "name": "dyn", "type": "inet_service", "handle": 2, "flags": ["dynamic"], "elem": [22]}},
          {"set": {"family": "inet", "table": "t", "name": "st", "type": "inet_service", "handle": 3, "elem": [22, {"range": [1000, 2000]}]}},
          _C("inet", "t", "c", "input", "drop"), _R("inet", "t", "c", _M(_P("tcp", "dport"), "@st"), _ACC),
          _R("inet", "t", "c", _M(_P("udp", "dport"), "@dyn"), _ACC), _R("inet", "t", "c", _M(_P("tcp", "dport"), "@gone"), _ACC))
check("named sets: a static set decides (a port and a range), a set filled at run time is conditional, a missing set is unknown",
      [_v(_m, 22), _v(_m, 1500), _v(_m, 22, proto="udp"), _v(_m, 80)] == ["allow", "allow", "conditional", "unknown"])
check("reject is a deny, and queue (the packet goes to a program) is unknown",
      _v(_inet([_dport(22), {"reject": None}]), 22) == "deny" and _v(_inet([_dport(22), {"queue": {"num": 1}}]), 22) == "unknown")
_m = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "x"), _R("inet", "t", "x", _ACC),
          _R("inet", "t", "c", {"vmap": {"key": _P("tcp", "dport"),
                                         "data": {"set": [[22, _J("x")], [{"range": [100, 200]}, _DROP]]}}}))
check("a verdict map can jump and can hold ranges", [_v(_m, 22), _v(_m, 150), _v(_m, 80)] == ["allow", "deny", "deny"])
check("operators: != and < on dport, and meta l4proto with a set of protocols",
      _v(_inet([_dport(22, op="!="), _DROP]), 22) == "allow" and _v(_inet([_dport(22, op="!="), _DROP]), 80) == "deny"
      and _v(_inet([_dport(1024, op="<"), _DROP]), 22) == "deny" and _v(_inet([_dport(1024, op="<"), _DROP]), 8080) == "allow"
      and _v(_inet([_M({"meta": {"key": "l4proto"}}, {"set": ["tcp", "udp"]}), _ACC], policy="drop"), 22, proto="udp") == "allow")
_m = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "accept"),
          {"rule": {"family": "inet", "table": "t", "chain": "c", "handle": 5, "expr": "oops"}})
check("a rule whose expressions cannot be read is counted and judged unknown, never skipped",
      _m["bad"] == 1 and _v(_m, 22) == "unknown")
_m = _mod(_T("inet", "t"), _R("inet", "t", "nochain", _ACC))
check("a rule for a chain that is not listed breaks the model: every verdict unknown", bool(_m["broken"]) and _v(_m, 22) == "unknown")
_m = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _R("inet", "t", "c", _dport(22), _ACC, comment="ok" + chr(27) + "[31m"))
_e = tool.judge(_m, _pk(22))
check("a rule comment is shown sanitized in decided_by", _e["decided_by"][0]["comment"] == "ok" + chr(92) + "x1b[31m", str(_e))

print("Firewall: rulesets recorded from nft 1.1.6")
MIXED_NFT = ('{"nftables": [{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7", "json_schema_version": 1}}, '
          '{"table": {"family": "ip", "name": "filter", "handle": 1}}, {"chain": {"family": "ip", "table": "filter", "name": "WGP1", "handle": 1}}, '
          '{"chain": {"family": "ip", "table": "filter", "name": "INPUT", "handle": 4, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}, '
          '{"rule": {"family": "ip", "table": "filter", "chain": "WGP1", "handle": 2, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 47001}}, '
          '{"xt": {"type": "match", "name": "comment"}}, {"xt": {"type": "match", "name": "conntrack"}}, {"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}}, '
          '{"rule": {"family": "ip", "table": "filter", "chain": "WGP1", "handle": 3, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 47002}}, '
          '{"xt": {"type": "match", "name": "comment"}}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}}, '
          '{"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 5, "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"jump": {"target": "WGP1"}}]}}, '
          '{"table": {"family": "ip6", "name": "filter", "handle": 2}}, '
          '{"chain": {"family": "ip6", "table": "filter", "name": "INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}, '
          '{"rule": {"family": "ip6", "table": "filter", "chain": "INPUT", "handle": 2, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 47001}}, '
          '{"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}}, {"table": {"family": "inet", "name": "wgnative", "handle": 3}}, '
          '{"chain": {"family": "inet", "table": "wgnative", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}, '
          '{"rule": {"family": "inet", "table": "wgnative", "chain": "input", "handle": 2, "comment": "native probe -j DROP", "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 47005}}, '
          '{"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}}]}')
NATIVE_NFT = ('{"nftables": [{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7", "json_schema_version": 1}}, '
           '{"table": {"family": "inet", "name": "wgnat", "handle": 7}}, '
           '{"chain": {"family": "inet", "table": "wgnat", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 10, "policy": "drop"}}, '
           '{"chain": {"family": "inet", "table": "wgnat", "name": "pre", "handle": 2, "type": "filter", "hook": "prerouting", "prio": -300, "policy": "accept"}}, '
           '{"set": {"family": "inet", "name": "ports", "table": "wgnat", "type": "inet_service", "handle": 3, "flags": ["interval"], "elem": [47020, {"range": [47021, 47023]}]}}, '
           '{"set": {"family": "inet", "name": "pairs", "table": "wgnat", "type": ["ipv4_addr", "inet_service"], "handle": 4, "elem": [{"concat": ["192.0.2.1", 47024]}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "input", "handle": 5, "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "input", "handle": 6, "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "invalid"}}, {"drop": null}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "input", "handle": 7, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "lo"}}, {"accept": null}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "input", "handle": 9, "expr": [{"vmap": {"key": {"payload": {"protocol": "tcp", "field": "dport"}}, "data": {"set": [[47025, {"accept": null}], [47026, {"drop": null}]]}}}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "input", "handle": 10, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": "@ports"}}, {"accept": null}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "input", "handle": 11, "expr": [{"match": {"op": "==", "left": {"concat": [{"payload": {"protocol": "ip", "field": "saddr"}}, {"payload": {"protocol": "tcp", "field": "dport"}}]}, "right": "@pairs"}}, {"accept": null}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "input", "handle": 12, "expr": [{"match": {"op": "==", "left": {"ct": {"key": "proto-dst", "dir": "original"}}, "right": 47027}}, {"accept": null}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "input", "handle": 13, "expr": [{"match": {"op": "==", "left": {"fib": {"result": "type", "flags": ["daddr"]}}, "right": "local"}}, '
           '{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 47028}}, {"accept": null}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "input", "handle": 14, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 47029}}, '
           '{"limit": {"rate": 5, "burst": 5, "per": "second"}}, {"accept": null}]}}, '
           '{"rule": {"family": "inet", "table": "wgnat", "chain": "pre", "handle": 15, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 47030}}, {"drop": null}]}}]}')
_mixed = tool.build_model(tool.parse_nft_json(MIXED_NFT.encode()))
check("mixed ruleset: the iptables-nft table (xt matches) is marked, the native ones are not",
      _mixed["xt_tables"] == {("ip", "filter")} and _mixed["rules"] == 5 and _mixed["bad"] == 0, str(_mixed["xt_tables"]))
check("mixed ruleset: a port whose rule holds an iptables-nft match (xt) is unknown, never deny or allow",
      _v(_mixed, 47001) == "unknown" and _v(_mixed, 47002, proto="udp") == "unknown")
check("mixed ruleset: other ports are judged natively: the inet accept, the ip6 drop, the policy",
      [_v(_mixed, 47005), _v(_mixed, 47005, 6), _v(_mixed, 47001, 6), _v(_mixed, 80)] == ["allow", "allow", "deny", "allow"])
_native = tool.build_model(tool.parse_nft_json(NATIVE_NFT.encode()))
check("native ruleset: a named set with a range, a verdict map, ct original and fib daddr local decide allow and deny",
      [_v(_native, p) for p in (47020, 47022, 47025, 47026, 47027, 47028)] == ["allow", "allow", "allow", "deny", "allow", "allow"])
check("native ruleset: ip saddr . tcp dport @set is conditional only for the port the set names, and never matches IPv6",
      [_v(_native, 47024), _v(_native, 47024, 6), _v(_native, 47031)] == ["conditional", "deny", "deny"])
check("native ruleset: a new connection from another host does not match ct state established, invalid or iif lo",
      _v(_native, 47031) == "deny" and _v(_native, 47031, 6) == "deny")
check("native ruleset: a rate limit makes the accept conditional", _v(_native, 47029, proto="udp") == "conditional")
_e = tool.judge(_native, _pk(47030))
check("native ruleset: a drop on the prerouting hook is listed as not modelled; the input verdict stays deny",
      _e["verdict"] == "deny" and len(_e["not_modelled"]) == 1 and "prerouting" in _e["not_modelled"][0]["reason"], str(_e)[:300])
_setdrop = _mod(_T("ip", "filter"),
           {"set": {"family": "ip", "table": "filter", "name": "wgset", "type": ["ipv4_addr", "inet_service"], "handle": 2,
                    "elem": [{"concat": ["192.0.2.8", 47008]}]}},
           _C("ip", "filter", "INPUT", "input", "accept"),
           _R("ip", "filter", "INPUT", _M({"concat": [_P("ip", "saddr"), _P("tcp", "dport")]}, "@wgset"), _DROP))
check("concat-set ruleset: the native rule iptables-save prints as '-p tcp -j DROP' is conditional for its port and allow for others, never deny",
      _v(_setdrop, 47008) == "conditional" and _v(_setdrop, 80) == "allow")

print("Firewall: the nft reader")
_calls = []
def _run_with(out=b"", status="ok", note="", err=""):
    def run(argv, cap, deadline_at):
        _calls.append((list(argv), cap))
        return {"status": status, "rc": 0 if status == "ok" else 1, "out": out, "err": err, "note": note}
    return run
_NFT_PATH = Path("/usr/sbin/nft")
def _ok_nft(name):
    return _NFT_PATH, "ok", ""
_dl = time.monotonic() + 30
_calls.clear()
_r = tool.read_nft(_dl, euid=1000, resolve=_ok_nft, run=_run_with(MIXED_NFT.encode()))
check("read_nft: not root is unchecked (nft needs root), never ok, and nothing is run",
      _r["status"] == "unchecked" and "not root" in _r["note"] and _r["model"] is None and not _calls, str(_r)[:200])
_r = tool.read_nft(_dl, euid=0, resolve=lambda n: (None, "failed", "nft was not found"), run=_run_with(MIXED_NFT.encode()))
check("read_nft: a missing nft is unchecked, not an empty ruleset", _r["status"] == "unchecked" and _r["model"] is None, str(_r)[:200])
_r = tool.read_nft(_dl, euid=0, resolve=lambda n: (None, "untrusted-binary", "writable by others"), run=_run_with(MIXED_NFT.encode()))
check("read_nft: an untrusted nft binary is untrusted-binary and is not run", _r["status"] == "untrusted-binary" and not _calls)
_r = tool.read_nft(_dl, euid=0, resolve=_ok_nft, run=_run_with(MIXED_NFT.encode()))
check("read_nft: argv is fixed (nft -j list ruleset with the 64 MiB cap, then nft --version with a 4 KiB cap for the report)",
      _calls == [([_NFT_PATH, "-j", "list", "ruleset"], 64 * 1024 * 1024), ([_NFT_PATH, "--version"], 4096)], str(_calls))
check("read_nft: the mixed ruleset is ok and says that a table holds iptables-nft extensions",
      _r["status"] == "ok" and "xt" in _r["note"] and _r["model"]["rules"] == 5, str(_r)[:200])
check("read_nft: a failed or truncated nft run keeps its status and gives no model",
      [(tool.read_nft(_dl, euid=0, resolve=_ok_nft, run=_run_with(status=s, note="n")))["status"] for s in ("failed", "truncated")]
      == ["failed", "truncated"])
_r = tool.read_nft(_dl, euid=0, resolve=_ok_nft, run=_run_with(b'{"nftables": [NaN]}'))
check("read_nft: output that is not valid JSON is failed with the reason", _r["status"] == "failed" and "not valid JSON" in _r["note"])
_r = tool.read_nft(_dl, euid=0, resolve=_ok_nft, run=_run_with(_nft(_T("inet", "t"), "junk")))
check("read_nft: an entry in a shape wallgap does not read makes it partial", _r["status"] == "partial", str(_r)[:200])
_r = tool.read_nft(_dl, euid=0, resolve=_ok_nft, run=_run_with(_nft(_T("inet", "t"), _R("inet", "t", "nochain", _ACC))))
check("read_nft: a ruleset that cannot be placed is failed", _r["status"] == "failed", str(_r)[:200])
def _vrun(out=b"", status="ok", boom=False):
    def run(argv, cap, deadline_at):
        if boom:
            raise OSError("exec failed")
        return {"status": status, "rc": 0, "out": out, "err": "", "note": ""}
    return run
_LF = chr(10).encode()
_NFTV = b"nftables v1.1.6 (Commodore Bullmoose #7)"
_vv = [tool.tool_version("/x", _dl, _vrun(x)) for x in (_NFTV + _LF, b"iptables-nft-save v1.8.11 (nf_tables)" + _LF,
                                                         _NFTV + _LF + b"  cli:" + chr(9).encode() * 2 + b"editline" + _LF)]
check("tool_version: the first line of --version as the tools print it (nft 1.1.6, iptables-nft-save 1.8.11)",
      _vv == ["nftables v1.1.6 (Commodore Bullmoose #7)", "iptables-nft-save v1.8.11 (nf_tables)",
              "nftables v1.1.6 (Commodore Bullmoose #7)"], str(_vv))
def _tv(run):
    try:
        return tool.tool_version("/x", _dl, run)
    except Exception as e:
        return f"raised {type(e).__name__}"
check("tool_version: any other shape, extra text, a failed run, an empty answer or an OS error is None, never an exception",
      [_tv(r) for r in (_vrun(b"hello"), _vrun(b"nft v1.0 now open " + b"x" * 50),
                                                 _vrun(b"nft v1.0 (a" + bytes([27]) + b"[31m)"), _vrun(b"nft v1.0", status="failed"),
                                                 _vrun(b""), _vrun(boom=True))] == [None] * 6)
def _nftv(argv, cap, deadline_at):
    out = _NFTV + _LF if argv[-1] == "--version" else MIXED_NFT.encode()
    return {"status": "ok", "rc": 0, "out": out, "err": "", "note": ""}
def _nftv_fail(argv, cap, deadline_at):
    if argv[-1] == "--version":
        return {"status": "failed", "rc": 1, "out": b"", "err": "x", "note": "exit 1"}
    return {"status": "ok", "rc": 0, "out": MIXED_NFT.encode(), "err": "", "note": ""}
_r, _r2 = tool.read_nft(_dl, euid=0, resolve=_ok_nft, run=_nftv), tool.read_nft(_dl, euid=0, resolve=_ok_nft, run=_nftv_fail)
check("read_nft: the nft version is kept for the report; a failed version call leaves the reader ok with no version",
      _r["version"] == "nftables v1.1.6 (Commodore Bullmoose #7)" and _r2["status"] == "ok" and _r2["version"] is None, f"{_r2}")
_ls = [tool.make_listener("tcp", 6, "::", 22, 0, 1), tool.make_listener("tcp", 4, "127.0.0.1", 80, 0, 2)]
tool.judge_listeners(_ls, _inet([_dport(22), _ACC], policy="drop"))
check("judge_listeners: a dual-stack [::] listener gets a verdict per family, an IPv4 one only for IPv4",
      {k: v["verdict"] for k, v in _ls[0]["input"].items()} == {4: "allow", 6: "allow"}
      and {k: v["verdict"] for k, v in _ls[1]["input"].items()} == {4: "deny"})
tool.judge_listeners(_ls, None)
check("judge_listeners: with no ruleset every verdict is unchecked",
      all(v["verdict"] == "unchecked" for x in _ls for v in x["input"].values()))

print("Firewall: live nft in a throwaway network namespace")
_ipb = shutil.which("ip", path=tool.SAFE_PATH) if LINUX else None
_nftb = shutil.which("nft", path=tool.SAFE_PATH) if LINUX else None
_LIVE_NFT = ("live nft: the reader is ok on a real ruleset", "live nft: verdicts match the loaded rules",
             "live nft: reading changed nothing", "live nft: the main namespace's ruleset is untouched")
if LINUX and os.geteuid() == 0 and _ipb and _nftb:
    _ns = "wgs3test"
    _rules = ("table inet wgs3 {\n chain input {\n  type filter hook input priority 0; policy drop;\n"
              "  ct state established,related accept\n  iif lo accept\n  tcp dport 47040 accept\n"
              "  ip saddr 192.0.2.0/24 tcp dport 47041 accept\n  udp dport 47042 drop\n }\n}\n"
              "table ip wgs3x {\n chain input {\n  type filter hook input priority 10; policy accept;\n  tcp dport 47040 drop\n }\n}\n")
    def _hash(ns=None):
        cmd = ([_ipb, "netns", "exec", ns] if ns else []) + [_nftb, "-s", "list", "ruleset"]
        return hashlib.sha256(subprocess.run(cmd, capture_output=True, timeout=60).stdout).hexdigest()
    _main_before = _hash()
    subprocess.run([_ipb, "netns", "add", _ns], check=True, timeout=60)
    try:
        subprocess.run([_ipb, "netns", "exec", _ns, _nftb, "-f", "-"], input=_rules.encode(), check=True, timeout=60)
        _ns_before = _hash(_ns)
        _code = ("import importlib.util, json, time; s = importlib.util.spec_from_file_location('w', " + repr(str(SRC))
                 + "); t = importlib.util.module_from_spec(s); s.loader.exec_module(t); r = t.read_nft(time.monotonic() + 20); "
                 "pk = lambda f, p, n: {'family': f, 'proto': p, 'dport': n, 'orig_dport': n, 'hook': 'input', 'dnat': False}; "
                 "print(json.dumps({'status': r['status'], 'note': r['note'], 'v': [t.judge(r['model'], pk(*a))['verdict'] "
                 "for a in ((4, 'tcp', 47040), (6, 'tcp', 47040), (4, 'tcp', 47041), (6, 'tcp', 47041), (4, 'udp', 47042), "
                 "(4, 'tcp', 47043))] if r['model'] else []}))")
        _r = subprocess.run([_ipb, "netns", "exec", _ns, sys.executable, "-I", "-B", "-c", _code], capture_output=True,
                            text=True, timeout=120)
        _got = json.loads(_r.stdout) if _r.returncode == 0 and _r.stdout.strip() else {}
        check(_LIVE_NFT[0] + " loaded in a throwaway namespace", _got.get("status") == "ok",
              f"{_r.returncode} {_r.stdout[-200:]} {_r.stderr[-300:]}")
        check(_LIVE_NFT[1] + " (a drop in a second table beats an accept, a source match is conditional, ip saddr never matches IPv6)",
              _got.get("v") == ["deny", "allow", "conditional", "deny", "deny", "deny"], f"{_got}")
        _tables = subprocess.run([_ipb, "netns", "exec", _ns, _nftb, "list", "tables"], capture_output=True, text=True,
                                 timeout=60).stdout
        check(_LIVE_NFT[2] + ": the namespace ruleset is byte-identical and both tables, the look-alike too, are still there",
              _hash(_ns) == _ns_before and "table inet wgs3\n" in _tables and "table ip wgs3x\n" in _tables, _tables)
    finally:
        subprocess.run([_ipb, "netns", "del", _ns], timeout=60)
    check(_LIVE_NFT[3] + " by the whole test", _hash() == _main_before)
else:
    if LINUX and os.geteuid() != 0:
        _r = tool.read_nft(time.monotonic() + 10)
        check("live nft: as a normal user the nft reader is unchecked, never ok", _r["status"] == "unchecked", str(_r)[:200])
    for _n in _LIVE_NFT:
        skip(_n + (" (needs root, ip and nft)" if LINUX else " (Linux)"))

print("Firewall: iptables-save is read strictly")
QUOTED_SAVE = ('# Generated by iptables-save v1.8.11 (nf_tables) on Tue Nov 24 09:13:34 2026\n*filter\n:INPUT ACCEPT [0:0]\n'
           ':FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:WGP1 - [0:0]\n-A INPUT -j WGP1\n'
           '-A WGP1 -p tcp -m tcp --dport 47001 -m comment --comment "wg \\"quoted\\" -j ACCEPT probe" -m conntrack --ctstate NEW -j DROP\n'
           '-A WGP1 -p udp -m udp --dport 47002 -m comment --comment "' + "c" * 251 + '-j AC" -j ACCEPT\n'
           'COMMIT\n# Completed on Tue Nov 24 09:13:34 2026\n')
XT_SAVE4 = r'''# Generated by iptables-nft-save v1.8.11 (nf_tables) on Wed Nov 25 16:02:23 2026
*mangle
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 47055 -j DROP
COMMIT
# Completed on Wed Nov 25 16:02:23 2026
# Generated by iptables-nft-save v1.8.11 (nf_tables) on Wed Nov 25 16:02:23 2026
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:WGC - [0:0]
-A INPUT -p tcp -m tcp --dport 47040 -m comment --comment "it\'s a \\ back \"q\"" -j ACCEPT
-A INPUT -p tcp -m tcp --dport 47041 -m comment --comment "line1
-A INPUT -p tcp --dport 47099 -j ACCEPT" -j DROP
-A INPUT -p tcp -m multiport --dports 47042,47043:47045 -j DROP
-A INPUT -p tcp -m conntrack --ctstate NEW --ctorigdstport 47046 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 47047 -j REJECT --reject-with tcp-reset
-A INPUT -p tcp -m tcp --dport 47048 -j LOG --log-prefix "wg pfx "
-A INPUT -p tcp -m tcp --dport 47049 -g WGC
-A INPUT ! -i lo -p udp -m udp --dport 47050 -j WGC
-A INPUT -p tcp -m addrtype --dst-type LOCAL -m tcp --dport 47051 -m state --state NEW -j ACCEPT
-A INPUT -p tcp -m tcp --dport 47052 -m limit --limit 5/sec -j ACCEPT
-A INPUT -p tcp -m tcp ! --dport 47053 -m comment --comment neg -j DROP
-A INPUT ! -p udp -m comment --comment notudp -j ACCEPT
-A INPUT -s 192.0.2.1/32 -p tcp -m tcp --dport 47056 -j DROP
-A FORWARD -p tcp -m tcp --dport 80 -m conntrack --ctstate DNAT -j ACCEPT
-A WGC -s 192.0.2.0/24 -j RETURN
-A WGC -j DROP
COMMIT
# Completed on Wed Nov 25 16:02:23 2026
# Generated by iptables-nft-save v1.8.11 (nf_tables) on Wed Nov 25 16:02:23 2026
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 47054 -j DNAT --to-destination 192.0.2.5:80
COMMIT
# Completed on Wed Nov 25 16:02:23 2026
'''
XT_SAVE6 = ('# Generated by ip6tables-nft-save v1.8.11 (nf_tables) on Wed Nov 25 16:02:23 2026\n*filter\n:INPUT ACCEPT [0:0]\n'
             ':FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 47040 -m comment --comment v6 -j DROP\n'
             'COMMIT\n# Completed on Wed Nov 25 16:02:23 2026\n')
_d = tool.parse_save(QUOTED_SAVE.encode())
_w = _d["tables"]["filter"]["WGP1"]["rules"]
check("tokenizer: a quoted comment with escaped quotes and '-j ACCEPT' inside is one token; the real target ends the rule",
      _w[0][_w[0].index("--comment") + 1] == 'wg "quoted" -j ACCEPT probe' and _w[0][-2:] == ["-j", "DROP"]
      and _w[0].count("-j") == 1, str(_w[0]))
check("tokenizer: a 256-character comment ending in '-j AC' is kept whole and the rule still ends in -j ACCEPT",
      len(_w[1][_w[1].index("--comment") + 1]) == 256 and _w[1][-2:] == ["-j", "ACCEPT"], str(_w[1])[:120])
def _ps(text):
    try:
        return tool.parse_save(text.encode())
    except tool.SaveError:
        return {"tables": {}, "incompatible": [], "legacy_warning": False}
_d = _ps(XT_SAVE4)
_in = _d["tables"].get("filter", {}).get("INPUT", {}).get("rules", [])
check("tokenizer: a comment holding a newline and a whole fake rule stays inside its rule; INPUT has its 13 rules, no more",
      len(_in) == 13 and _in[1][_in[1].index("--comment") + 1] == "line1" + NL + "-A INPUT -p tcp --dport 47099 -j ACCEPT"
      and _in[1][-2:] == ["-j", "DROP"] and not any("47099" in t for r in _in for t in r[:-4]), str(_in[1:2]))
check("tokenizer: backslash escapes are undone (\\' \\\\ \\\") and every table and chain is read",
      _in[0][_in[0].index("--comment") + 1] == "it's a " + chr(92) + ' back "q"'
      and sorted(_d["tables"]) == ["filter", "mangle", "nat"] and len(_d["tables"]["filter"]["WGC"]["rules"]) == 2
      if len(_in) > 0 else False)
def _save_refused(text):
    try:
        tool.parse_save(text.encode())
    except tool.SaveError as e:
        return str(e)
    return ""
_bad = {"unterminated quote": '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -m comment --comment "open -j ACCEPT\nCOMMIT\n',
        "line outside a table": "-A INPUT -j ACCEPT\n",
        "no COMMIT": "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j ACCEPT\n",
        "undeclared chain": "*filter\n:INPUT ACCEPT [0:0]\n-A NOPE -j ACCEPT\nCOMMIT\n",
        "table twice": "*filter\nCOMMIT\n*filter\nCOMMIT\n",
        "chain twice": "*filter\n:INPUT ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\nCOMMIT\n",
        "odd policy": "*filter\n:INPUT MAYBE [0:0]\nCOMMIT\n",
        "unknown line": "*filter\n:INPUT ACCEPT [0:0]\n-I INPUT -j ACCEPT\nCOMMIT\n",
        "carriage return": "*filter\r\nCOMMIT\r\n"}
_got = {k: _save_refused(v) for k, v in _bad.items()}
check("iptables-save: an unterminated quote, a stray line, a missing COMMIT or any unknown shape refuses the whole output",
      all(_got.values()), str({k: v for k, v in _got.items() if not v}))
_d = tool.parse_save(b"# Warning: iptables-legacy tables present, use iptables-legacy-save to see them\n"
                     b"# Table `filter' is incompatible, use 'nft' tool.\n")
check("iptables-save: an 'incompatible table' line and the legacy-tables warning are kept, not skipped",
      _d["incompatible"] == ["filter"] and _d["legacy_warning"] and _d["tables"] == {}, str(_d))

print("Firewall: iptables rules in the verdict engine")
def _flt(*rules, policy="ACCEPT", chains=(), fwd="ACCEPT", table="filter"):
    lines = ["*" + table, ":INPUT " + policy + " [0:0]", ":FORWARD " + fwd + " [0:0]", ":OUTPUT ACCEPT [0:0]"]
    return lines + [":" + c + " - [0:0]" for c in chains] + list(rules) + ["COMMIT"]
def _lg(*lines, family=4, model=None):
    m = _mod() if model is None else model
    tool.add_legacy(m, family, tool.parse_save((NL.join(lines) + NL).encode()))
    return m
def _lv(rules, *a, policy="ACCEPT", chains=(), **k):
    return _v(_lg(*_flt(*rules, policy=policy, chains=chains)), *a, **k)
_m = _lg(*_flt("-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT", policy="DROP"))
_e = tool.judge(_m, _pk(22))
check("legacy: -p tcp --dport 22 -j ACCEPT with policy DROP: tcp 22 allow (rule 1, backend iptables-legacy), udp 22 and tcp 80 deny",
      _e["verdict"] == "allow" and _e["decided_by"][0]["rule"] == 1 and _e["decided_by"][0]["backend"] == "iptables-legacy"
      and _v(_m, 22, proto="udp") == "deny" and _v(_m, 80) == "deny" and _v(_m, 22, 6) == "allow", str(_e))
check("iptables: '! --dport' and '! -p' invert the match",
      [_lv(["-A INPUT -p tcp -m tcp ! --dport 22 -j DROP"], p) for p in (22, 80)] == ["allow", "deny"]
      and [_lv(["-A INPUT ! -p udp -j DROP"], 22, proto=x) for x in ("tcp", "udp")] == ["deny", "allow"])
check("iptables: multiport --dports with a list and a range; --ports (either port) is conditional for other ports",
      [_lv(["-A INPUT -p tcp -m multiport --dports 22,1000:2000 -j DROP"], p) for p in (22, 1500, 80)] == ["deny", "deny", "allow"]
      and [_lv(["-A INPUT -p tcp -m multiport --ports 22 -j DROP"], p) for p in (22, 80)] == ["deny", "conditional"])
check("iptables: a new connection: --ctstate NEW and --state NEW accept, ESTABLISHED,RELATED does not, ! --ctstate NEW does not drop",
      _lv(["-A INPUT -m conntrack --ctstate NEW -j ACCEPT"], 22, policy="DROP") == "allow"
      and _lv(["-A INPUT -m state --state NEW -j ACCEPT"], 22, policy="DROP") == "allow"
      and _lv(["-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"], 22, policy="DROP") == "deny"
      and _lv(["-A INPUT -m conntrack ! --ctstate NEW -j DROP"], 22) == "allow")
_fw = ["*filter", ":INPUT ACCEPT [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"]
_a = _lg(*_fw, "-A FORWARD -p tcp -m tcp --dport 8080 -j DROP", "COMMIT")
_b = _lg(*_fw, "-A FORWARD -p tcp -m conntrack --ctorigdstport 8080 -j DROP", "COMMIT")
check("post-DNAT in iptables: --dport 8080 on FORWARD does not deny published 8080:80; --ctorigdstport 8080 does",
      _v(_a, 80, hook="forward", orig=8080, dnat=True) == "allow" and _v(_b, 80, hook="forward", orig=8080, dnat=True) == "deny")
_m = _lg("*filter", ":INPUT DROP [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]",
         "-A INPUT -m conntrack --ctstate DNAT -j ACCEPT", "-A FORWARD -m conntrack --ctstate DNAT -j ACCEPT", "COMMIT")
check("iptables: --ctstate DNAT matches a DNAT'd packet on the forward path, not a direct one on the input path",
      _v(_m, 80, hook="forward", orig=8080, dnat=True) == "allow" and _v(_m, 80) == "deny")
check("iptables: from another host: -i lo accept does not apply, ! -i lo does, another interface is conditional, -i + always",
      _lv(["-A INPUT -i lo -j ACCEPT"], 22, policy="DROP") == "deny" and _lv(["-A INPUT ! -i lo -j DROP"], 22) == "deny"
      and _lv(["-A INPUT -i eth0 -j ACCEPT"], 22, policy="DROP") == "conditional"
      and _lv(["-A INPUT -i + -j ACCEPT"], 22, policy="DROP") == "allow")
check("iptables: a source address, a rate limit or an ipset makes an accept conditional",
      all(_lv([r], 22, policy="DROP") == "conditional" for r in ("-A INPUT -s 192.0.2.0/24 -j ACCEPT",
          "-A INPUT -m limit --limit 5/sec -j ACCEPT", "-A INPUT -m set --match-set allowed src -j ACCEPT")))
_m = _lg("*filter", ":INPUT DROP [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]",
         "-A INPUT -m addrtype --dst-type LOCAL -j ACCEPT", "-A FORWARD -m addrtype --dst-type LOCAL -j ACCEPT", "COMMIT")
check("iptables: --dst-type LOCAL matches on the input path and not on the forward path",
      _v(_m, 22) == "allow" and _v(_m, 80, hook="forward", orig=8080, dnat=True) == "deny")
check("unknown is never allow: an unknown match, an unknown option of a known match and an unknown target are unknown",
      all(_lv([r], 22) == "unknown" for r in ("-A INPUT -m frobnicate --x 1 -j DROP", "-A INPUT -p tcp -m tcp --frob 1 -j DROP",
                                              "-A INPUT -p tcp -j FROBNICATE")))
check("unknown is never allow: an unreadable part of a rule for another port or protocol never poisons this port",
      _lv(["-A INPUT -p tcp -m tcp --dport 22 -m frobnicate --x 1 -j ACCEPT"], 80, policy="DROP") == "deny"
      and _lv(["-A INPUT -p udp -m frobnicate --x 1 -j ACCEPT"], 22, policy="DROP") == "deny"
      and _lv(["-A INPUT -p tcp -m tcp --dport 22 -m frobnicate --x 1 -j ACCEPT"], 22, policy="DROP") == "unknown")
check("iptables: malformed rules are unknown: a doubled '!', a trailing '!', an option without its value, a bad port",
      all(_lv([r], 22) == "unknown" for r in ("-A INPUT ! ! -p tcp -j DROP", "-A INPUT -p tcp !",
                                              "-A INPUT -p", "-A INPUT -p tcp -m tcp --dport 99999 -j DROP")))
check("iptables targets: REJECT is a deny, LOG goes on to the next rule, QUEUE and NFQUEUE are unknown, DNAT outside NAT is unknown",
      _lv(["-A INPUT -p tcp -j REJECT --reject-with tcp-reset"], 22) == "deny"
      and _lv(["-A INPUT -j LOG --log-prefix x", "-A INPUT -j DROP"], 22) == "deny"
      and _lv(["-A INPUT -j LOG --log-prefix x"], 22, policy="DROP") == "deny"
      and _lv(["-A INPUT -j NFQUEUE --queue-num 1"], 22) == "unknown" and _lv(["-A INPUT -j QUEUE"], 22) == "unknown"
      and _lv(["-A INPUT -p tcp -j DNAT --to-destination 192.0.2.5"], 22) == "unknown")
check("iptables: a jump comes back, RETURN goes back to the caller, goto does not come back",
      _lv(["-A X -j RETURN", "-A X -j DROP", "-A INPUT -j X", "-A INPUT -j ACCEPT"], 22, policy="DROP", chains=["X"]) == "allow"
      and _lv(["-A INPUT -g X", "-A INPUT -j ACCEPT"], 22, policy="DROP", chains=["X"]) == "deny"
      and _lv(["-A INPUT -j X", "-A INPUT -j ACCEPT"], 22, policy="DROP", chains=["X"]) == "allow")
check("iptables: a jump to a chain that is not declared is unknown", _lv(["-A INPUT -g NOPE"], 22) == "unknown")
_m = _lg(*_flt("-A INPUT -p tcp -m comment --comment " + '"ok' + chr(27) + '[31m" -j DROP'))
check("iptables: a rule comment is shown sanitized in decided_by",
      tool.judge(_m, _pk(22))["decided_by"][0]["comment"] == "ok" + chr(92) + "x1b[31m")
_m = _lg("*mangle", ":PREROUTING ACCEPT [0:0]", ":INPUT ACCEPT [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
         ":POSTROUTING ACCEPT [0:0]", "-A INPUT -p tcp -m tcp --dport 22 -j DROP", "-A PREROUTING -p tcp -m tcp --dport 23 -j DROP",
         "COMMIT", "*nat", ":PREROUTING ACCEPT [0:0]", ":INPUT ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]", ":POSTROUTING ACCEPT [0:0]",
         "-A PREROUTING -p tcp -m tcp --dport 8080 -j DNAT --to-destination 192.0.2.5:80", "COMMIT")
_e = tool.judge(_m, _pk(8080))
check("legacy hooks: a mangle INPUT drop denies, a mangle PREROUTING drop is listed as not modelled, a nat DNAT is listed as a rewrite",
      _v(_m, 22) == "deny" and _v(_m, 23) == "conditional" and _e["verdict"] == "conditional"
      and "NAT" in _e["not_modelled"][0]["reason"] and _v(_m, 80) == "allow", str(_e)[:300])
_a = _lg(*_flt(policy="DROP"), model=_inet(policy="accept"))
_b = _lg(*_flt(), model=_inet([_dport(22), _DROP]))
check("legacy and nft together: a legacy policy DROP beats an nft accept, and an nft drop beats a legacy accept",
      _v(_a, 22) == "deny" and _v(_b, 22) == "deny" and _v(_b, 80) == "allow")
_got = []
for _t in ("*broute\n:BROUTING ACCEPT [0:0]\nCOMMIT\n", "*filter\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n"):
    try:
        tool.add_legacy(_mod(), 4, tool.parse_save(_t.encode()))
        _got.append("")
    except tool.SaveError as e:
        _got.append(str(e))
check("legacy: a table or built-in chain wallgap does not know refuses the dump", all(_got), str(_got))
_m = _mod()
tool.add_legacy(_m, 4, tool.parse_save((NL.join(_flt(*["-A INPUT -j ACCEPT"] * 6)) + NL).encode()), rule_cap=5)
check("legacy: past the rule cap the model is truncated and every verdict is unknown",
      _m["truncated"] and _m["rules"] == 5 and _v(_m, 22) == "unknown")

print("Firewall: iptables-nft rules that nft cannot show")
def _xt(name, kind="match"):
    return {"xt": {"type": kind, "name": name}}
_CNT = {"counter": {"packets": 0, "bytes": 0}}
def _proto(p, op="=="):
    return _M(_P("ip", "protocol"), p, op)
def _xt_nft():
    f = ("ip", "filter")
    return _mod(_T(*f), _C(*f, "INPUT", "input", "accept", 0), _C(*f, "WGC"), _C(*f, "FORWARD", "forward", "accept", 0),
                _R(*f, "INPUT", _dport(47040), _xt("comment"), _CNT, _ACC), _R(*f, "INPUT", _dport(47041), _xt("comment"), _CNT, _DROP),
                _R(*f, "INPUT", _proto("tcp"), _xt("multiport"), _CNT, _DROP), _R(*f, "INPUT", _proto("tcp"), _xt("conntrack"), _CNT, _ACC),
                _R(*f, "INPUT", _dport(47047), _CNT, _xt("REJECT", "target")), _R(*f, "INPUT", _dport(47048), _CNT, _xt("LOG", "target")),
                _R(*f, "INPUT", _dport(47049), _CNT, _J("WGC", "goto")),
                _R(*f, "INPUT", _ii("iifname", "lo", "!="), _dport(47050, "udp"), _CNT, _J("WGC")),
                _R(*f, "INPUT", _proto("tcp"), _xt("addrtype"), _dport(47051), _xt("conntrack"), _CNT, _ACC),
                _R(*f, "INPUT", _dport(47052), {"limit": {"rate": 5, "burst": 5, "per": "second"}}, _CNT, _ACC),
                _R(*f, "INPUT", _dport(47053, op="!="), _xt("comment"), _CNT, _DROP),
                _R(*f, "INPUT", _proto("udp", "!="), _xt("comment"), _CNT, _ACC),
                _R(*f, "INPUT", _M(_P("ip", "saddr"), "192.0.2.1"), _dport(47056), _DROP),
                _R(*f, "WGC", _SADDR, _CNT, {"return": None}), _R(*f, "WGC", _CNT, _DROP),
                _R(*f, "FORWARD", _dport(80), _xt("conntrack"), _CNT, _ACC),
                _T("ip", "nat"), _C("ip", "nat", "PREROUTING", "prerouting", "accept", -100, "nat"),
                _R("ip", "nat", "PREROUTING", _dport(47054), _CNT, _xt("DNAT", "target")),
                _T("ip", "mangle"), _C("ip", "mangle", "INPUT", "input", "accept", -150), _R("ip", "mangle", "INPUT", _dport(47055), _CNT, _DROP),
                _T("ip6", "filter"), _C("ip6", "filter", "INPUT", "input", "accept", 0),
                _R("ip6", "filter", "INPUT", _dport(47040), _xt("comment"), _CNT, _DROP))
_setdrop_save = tool.parse_save(b"*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp -j DROP\nCOMMIT\n")
_m = _mod(_T("ip", "filter"), _C("ip", "filter", "INPUT", "input", "accept"),
          _R("ip", "filter", "INPUT", _M({"concat": [_P("ip", "saddr"), _P("tcp", "dport")]}, {"set": [{"concat": ["192.0.2.8", 47008]}]}), _DROP))
_probs = tool.place_iptables_nft(_m, 4, _setdrop_save)
check("a native table named filter is never read from iptables-save ('-p tcp -j DROP'); its verdicts stay native",
      _probs == [] and _v(_m, 80) == "allow" and _v(_m, 47008) == "conditional"
      and "ipt" not in _m["chains"][("ip", "filter", "INPUT")]["rules"][0])
_m = _xt_nft()
_before = [_v(_m, p) for p in (47041, 47042, 47053)]
_probs = tool.place_iptables_nft(_m, 4, tool.parse_save(XT_SAVE4.encode())) + tool.place_iptables_nft(_m, 6, tool.parse_save(XT_SAVE6.encode()))
_ports = (47040, 47041, 47042, 47044, 47046, 47047, 47048, 47049, 47051, 47052, 47053, 47056)
check("before iptables-nft-save is read, the xt rules are unknown", _before == ["unknown"] * 3, str(_before))
check("both listings agree, so every xt rule is placed with no problem", _probs == [], str(_probs))
check("verdicts from the placed rules: comment, multiport, ctorigdstport, REJECT, LOG then the negated drop, goto, addrtype, limit",
      [_v(_m, p) for p in _ports] == ["allow", "deny", "deny", "deny", "allow", "deny", "deny", "conditional", "allow",
                                      "conditional", "allow", "deny"], str([_v(_m, p) for p in _ports]))
_e = tool.judge(_m, _pk(47099))
check("the fake '--dport 47099 -j ACCEPT' inside a comment is never a rule: 47099 is denied by the '! --dport 47053' drop",
      _e["verdict"] == "deny" and _e["decided_by"][0]["comment"] == "neg" and _e["decided_by"][0]["backend"] == "iptables-nft", str(_e))
_e = tool.judge(_m, _pk(47054))
check("IPv6 and UDP verdicts, the mangle drop, and the iptables DNAT read as a NAT rewrite",
      [_v(_m, 47040, 6), _v(_m, 80, 6), _v(_m, 47050, proto="udp"), _v(_m, 9999, proto="udp"), _v(_m, 47055)]
      == ["deny", "allow", "conditional", "allow", "deny"] and _e["verdict"] == "conditional"
      and "NAT" in _e["not_modelled"][0]["reason"] and _e["not_modelled"][0]["backend"] == "iptables-nft", str(_e)[:300])
_rs = _m["chains"][("ip", "filter", "INPUT")]["rules"]
check("only xt rules are read from iptables-nft-save; native rules (the concat-set shape too) stay with nft JSON; comments are filled in",
      all(("ipt" in r) == r["xt"] for r in _rs) and _rs[0]["comment"] == "it's a " + chr(92) + ' back "q"'
      and _rs[1]["comment"].startswith("line1" + chr(92) + "x0a"), str([r.get("comment") for r in _rs][:3]))
_m = _xt_nft()
_probs = tool.place_iptables_nft(_m, 4, tool.parse_save(XT_SAVE4.replace("*filter", "*filtex").encode()))
check("coverage: a table with xt rules that iptables-nft-save does not list is a problem and its xt rules stay unknown",
      len(_probs) == 1 and "missing" in _probs[0] and _v(_m, 47041) == "unknown", str(_probs))
_m = _xt_nft()
_probs = tool.place_iptables_nft(_m, 4, tool.parse_save(XT_SAVE4.replace(
    "-A INPUT -s 192.0.2.1/32 -p tcp -m tcp --dport 47056 -j DROP\n", "").encode()))
check("coverage: a chain whose rule count differs between the listings is not placed (unknown, a problem)",
      len(_probs) == 1 and "INPUT" in _probs[0] and _v(_m, 47041) == "unknown", str(_probs))
_m = _xt_nft()
_probs = tool.place_iptables_nft(_m, 4, tool.parse_save(XT_SAVE4.replace('-j ACCEPT" -j DROP', '-j ACCEPT" -j ACCEPT').encode()))
check("coverage: a rule whose target differs between the listings stops the chain from being placed (unknown, a problem)",
      len(_probs) == 1 and "disagree" in _probs[0] and _v(_m, 47041) == "unknown", str(_probs))
_m = _xt_nft()
_probs = tool.place_iptables_nft(_m, 4, tool.parse_save(b"# Table `filter' is incompatible, use 'nft' tool.\n"))
check("coverage: a table iptables-nft-save calls incompatible is a problem and stays unknown",
      len(_probs) == 2 and "incompatible" in _probs[0] and "'nat'" in _probs[1] and _v(_m, 47041) == "unknown", str(_probs))

print("Firewall: the iptables reader")
def _ipt_env(outputs, missing=(), untrusted=(), failing=()):
    calls = []
    def resolve(name):
        if name in missing:
            return None, "failed", f"{name} was not found"
        if name in untrusted:
            return None, "untrusted-binary", "writable by others"
        return Path("/usr/sbin") / name, "ok", ""
    def run(argv, cap, deadline_at):
        calls.append((list(argv), cap))
        name = Path(argv[0]).name
        if name in failing:
            return {"status": "failed", "rc": 1, "out": b"", "err": "boom", "note": "exit 1"}
        return {"status": "ok", "rc": 0, "out": outputs.get(name, b"").encode() if isinstance(outputs.get(name, b""), str)
                else outputs.get(name, b""), "err": "", "note": ""}
    return resolve, run, calls
_px = TMP / "proc_ipt"
(_px / "net").mkdir(parents=True)
def _names(v4=None, v6=None):
    for _f, _v in (("ip_tables_names", v4), ("ip6_tables_names", v6)):
        _p = _px / "net" / _f
        if _p.is_dir():
            _p.rmdir()
        elif _p.exists():
            _p.unlink()
        if _v == "dir":
            _p.mkdir()
        elif _v is not None:
            _p.write_text(_v, encoding="ascii")
def _ri(model, outputs=None, euid=0, rule_cap=tool.RULE_CAP, **k):
    resolve, run, calls = _ipt_env(outputs or {}, **k)
    return tool.read_iptables(model, _dl, euid=euid, resolve=resolve, run=run, proc=_px, rule_cap=rule_cap), calls
_names()
_r, _c = _ri(_xt_nft(), euid=1000)
check("read_iptables: not root is unchecked, never ok, and nothing is run", _r["status"] == "unchecked" and not _c, str(_r))
_r, _c = _ri(None)
check("read_iptables: with no nft ruleset it is unchecked (the tables cannot be placed)", _r["status"] == "unchecked" and not _c)
_r, _c = _ri(_inet())
_names("", "")
_r2, _c2 = _ri(_inet())
check("read_iptables: no xt table and no legacy table (file absent or empty) is not-applicable and runs nothing",
      _r["status"] == "not-applicable" and _r2["status"] == "not-applicable" and not _c and not _c2, f"{_r} {_r2}")
_m = _xt_nft()
_r, _c = _ri(_m, {"iptables-nft-save": XT_SAVE4, "ip6tables-nft-save": XT_SAVE6})
check("read_iptables: xt tables in both families: each save tool runs once with fixed argv and the 16 MiB cap (then its "
      "--version for the report); status ok",
      _r["status"] == "ok" and _c == [([Path("/usr/sbin/iptables-nft-save")], 16 * 1024 * 1024),
                                      ([Path("/usr/sbin/iptables-nft-save"), "--version"], 4096),
                                      ([Path("/usr/sbin/ip6tables-nft-save")], 16 * 1024 * 1024),
                                      ([Path("/usr/sbin/ip6tables-nft-save"), "--version"], 4096)]
      and _v(_m, 47041) == "deny" and _v(_m, 47040, 6) == "deny", f"{_r} {_c}")
_r, _c = _ri(_xt_nft(), {"iptables-nft-save": XT_SAVE4, "ip6tables-nft-save": XT_SAVE6})
check("read_iptables: the versions of the save tools that ran are kept for the report (None when the answer is not a version line)",
      _r["versions"] == {"iptables-nft-save": None, "ip6tables-nft-save": None}, str(_r.get("versions")))
_m = _xt_nft()
_r, _c = _ri(_m, {"ip6tables-nft-save": XT_SAVE6}, missing=("iptables-nft-save",))
check("read_iptables: a missing save tool is unchecked and the xt rules stay unknown; the other family is still read",
      _r["status"] == "unchecked" and _v(_m, 47041) == "unknown" and _v(_m, 47040, 6) == "deny", str(_r))
_r, _c = _ri(_xt_nft(), untrusted=("iptables-nft-save", "ip6tables-nft-save"))
check("read_iptables: an untrusted save tool is untrusted-binary and is not run", _r["status"] == "untrusted-binary" and not _c)
_r, _c = _ri(_xt_nft(), {"iptables-nft-save": "*filter\n-A INPUT -j ACCEPT\n", "ip6tables-nft-save": XT_SAVE6})
check("read_iptables: save output that cannot be read is failed with the reason", _r["status"] == "failed" and "iptables-nft-save" in _r["note"])
_r, _c = _ri(_xt_nft(), {"iptables-nft-save": XT_SAVE4.replace("*filter", "*filtex"), "ip6tables-nft-save": XT_SAVE6})
check("read_iptables: a coverage problem makes the reader partial and says so", _r["status"] == "partial" and "missing" in _r["note"], str(_r))
_LEG = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j DROP\nCOMMIT\n"
_names("filter\n")
_m = _inet()
_r, _c = _ri(_m, {"iptables-legacy-save": _LEG})
check("read_iptables: legacy tables listed by the kernel are read from iptables-legacy-save and judged with the nft rules",
      _r["status"] == "ok" and [x[0] for x in _c] == [[Path("/usr/sbin/iptables-legacy-save")],
                                                      [Path("/usr/sbin/iptables-legacy-save"), "--version"]]
      and _v(_m, 22) == "deny"
      and _v(_m, 80) == "allow" and _v(_m, 22, 6) == "allow", f"{_r} {_c}")
_names("filter\nnat\n")
_m = _inet()
_r, _c = _ri(_m, {"iptables-legacy-save": _LEG})
check("read_iptables: a legacy table the kernel lists but the save tool does not is partial, and that family is unknown",
      _r["status"] == "partial" and "nat" in _r["note"] and _v(_m, 80) == "unknown" and _v(_m, 80, 6) == "allow", str(_r))
_names("dir")
_m = _inet()
_r, _c = _ri(_m)
check("read_iptables: an unreadable list of legacy tables is failed, never none, and that family is unknown",
      _r["status"] == "failed" and _v(_m, 80) == "unknown" and not _c, str(_r))
_names("filter\n")
_m = _inet()
_r, _c = _ri(_m, failing=("iptables-legacy-save",))
_m2 = _inet()
_r2, _c2 = _ri(_m2, {"iptables-legacy-save": _LEG + "*broute\n:BROUTING ACCEPT [0:0]\nCOMMIT\n"})
check("read_iptables: a failed legacy save or a legacy table wallgap does not know leaves that family unknown",
      _r["status"] == "failed" and _v(_m, 80) == "unknown" and _r2["status"] == "failed" and _v(_m2, 80) == "unknown", f"{_r} {_r2}")
_m = _inet()
_r, _c = _ri(_m, {"iptables-legacy-save": _LEG.replace("COMMIT", "-A INPUT -j ACCEPT\nCOMMIT")}, rule_cap=1)
_m2 = _inet()
_m2["truncated"] = True
_r2, _c2 = _ri(_m2, {"iptables-legacy-save": _LEG})
check("read_iptables: legacy rules past the rule cap are truncated (every verdict unknown); a cut made by nft is not blamed on it",
      _r["status"] == "truncated" and _v(_m, 22) == "unknown" and _r2["status"] == "ok", f"{_r} {_r2}")
_names()
_m = _xt_nft()
_r, _c = _ri(_m, {"iptables-nft-save": "# Warning: iptables-legacy tables present, use iptables-legacy-save to see them\n" + XT_SAVE4,
                  "ip6tables-nft-save": XT_SAVE6})
check("read_iptables: iptables-nft-save warning of legacy tables the kernel does not list is partial, and that family is unknown",
      _r["status"] == "partial" and _v(_m, 47041) == "unknown" and _v(_m, 47040, 6) == "deny", str(_r))

print("Firewall: live iptables-nft in a throwaway network namespace")
_iptb = shutil.which("iptables-nft", path=tool.SAFE_PATH) if LINUX else None
_ip6b = shutil.which("ip6tables-nft", path=tool.SAFE_PATH) if LINUX else None
_LIVE_IPT = ("live iptables: both readers are ok on real iptables-nft rules", "live iptables: verdicts match the loaded rules",
             "live iptables: reading changed nothing", "live iptables: the main namespace's ruleset is untouched")
if LINUX and os.geteuid() == 0 and _ipb and _nftb and _iptb and _ip6b:
    _ns = "wgs4test"
    _main_before = _hash()
    subprocess.run([_ipb, "netns", "add", _ns], check=True, timeout=60)
    try:
        for _cmd in ([_iptb, "-P", "INPUT", "DROP"],
                     [_iptb, "-A", "INPUT", "-p", "tcp", "--dport", "47060", "-m", "comment", "--comment", 'x" -j ACCEPT', "-j", "DROP"],
                     [_iptb, "-A", "INPUT", "-p", "tcp", "--dport", "47061", "-m", "comment", "--comment",
                      "a" + NL + "-A INPUT -p tcp --dport 47062 -j ACCEPT", "-j", "DROP"],
                     [_iptb, "-A", "INPUT", "-p", "tcp", "-m", "conntrack", "--ctstate", "NEW", "-m", "multiport", "--dports",
                      "47063,47064", "-j", "ACCEPT"],
                     [_iptb, "-A", "INPUT", "-p", "tcp", "--dport", "47065", "-s", "192.0.2.0/24", "-m", "comment", "--comment",
                      "src", "-j", "ACCEPT"],
                     [_ip6b, "-A", "INPUT", "-p", "tcp", "--dport", "47060", "-m", "comment", "--comment", "v6", "-j", "ACCEPT"]):
            subprocess.run([_ipb, "netns", "exec", _ns] + _cmd, check=True, timeout=60)
        _ns_before = _hash(_ns)
        _code = ("import importlib.util, json, time; s = importlib.util.spec_from_file_location('w', " + repr(str(SRC))
                 + "); t = importlib.util.module_from_spec(s); s.loader.exec_module(t); d = time.monotonic() + 20; "
                 "r = t.read_nft(d); i = t.read_iptables(r['model'], d); "
                 "pk = lambda f, p, n: {'family': f, 'proto': p, 'dport': n, 'orig_dport': n, 'hook': 'input', 'dnat': False}; "
                 "print(json.dumps({'nft': r['status'], 'ipt': i['status'], 'note': i['note'], 'v': [t.judge(r['model'], pk(*a))['verdict'] "
                 "for a in ((4, 'tcp', 47060), (4, 'tcp', 47061), (4, 'tcp', 47062), (4, 'tcp', 47064), (4, 'tcp', 47065), "
                 "(6, 'tcp', 47060))] if r['model'] else []}))")
        _r = subprocess.run([_ipb, "netns", "exec", _ns, sys.executable, "-I", "-B", "-c", _code], capture_output=True,
                            text=True, timeout=120)
        _got = json.loads(_r.stdout) if _r.returncode == 0 and _r.stdout.strip() else {}
        check(_LIVE_IPT[0] + " with hostile comments, loaded in a throwaway namespace",
              _got.get("nft") == "ok" and _got.get("ipt") == "ok", f"{_r.returncode} {_r.stdout[-300:]} {_r.stderr[-300:]}")
        check(_LIVE_IPT[1] + " (a fake '-j ACCEPT' and a fake rule after a newline inside comments are never read; multiport, source)",
              _got.get("v") == ["deny", "deny", "deny", "allow", "conditional", "allow"], f"{_got}")
        check(_LIVE_IPT[2] + ": the namespace ruleset is byte-identical", _hash(_ns) == _ns_before)
    finally:
        subprocess.run([_ipb, "netns", "del", _ns], timeout=60)
    check(_LIVE_IPT[3] + " by the whole test", _hash() == _main_before)
else:
    if LINUX and os.geteuid() != 0:
        _r = tool.read_iptables({"xt_tables": set()}, time.monotonic() + 10)
        check("live iptables: as a normal user the iptables reader is unchecked, never ok", _r["status"] == "unchecked", str(_r))
    for _n in _LIVE_IPT:
        skip(_n + (" (needs root, ip, nft and iptables-nft)" if LINUX else " (Linux)"))

print("ufw: files are read safely")
UFW_USER_RULES = r'''*filter
:ufw-user-input - [0:0]
:ufw-user-output - [0:0]
:ufw-user-forward - [0:0]
:ufw-user-limit - [0:0]
:ufw-user-limit-accept - [0:0]
### RULES ###

### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 22 -j ACCEPT

### tuple ### deny tcp 5432 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 5432 -j DROP

### tuple ### allow tcp 8080 0.0.0.0/0 any 192.0.2.0/24 in
-A ufw-user-input -p tcp --dport 8080 -s 192.0.2.0/24 -j ACCEPT

### tuple ### limit tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 2222 -m conntrack --ctstate NEW -m recent --set
-A ufw-user-input -p tcp --dport 2222 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 -j ufw-user-limit
-A ufw-user-input -p tcp --dport 2222 -j ufw-user-limit-accept

### tuple ### reject any 25 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 25 -j REJECT --reject-with tcp-reset
-A ufw-user-input -p udp --dport 25 -j REJECT

### tuple ### allow udp 6000:6010 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p udp -m multiport --dports 6000:6010 -j ACCEPT

### tuple ### allow tcp 9090 0.0.0.0/0 any 0.0.0.0/0 in_eth0 comment=776720227122202d6a20414343455054
-A ufw-user-input -i eth0 -p tcp --dport 9090 -j ACCEPT

### tuple ### allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp -m multiport --dports 80,443 -j ACCEPT

### tuple ### route:allow tcp 8081 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-forward -p tcp --dport 8081 -j ACCEPT

### END RULES ###

### LOGGING ###
-A ufw-after-logging-input -j LOG --log-prefix "[UFW BLOCK] " -m limit --limit 3/min --limit-burst 10
-I ufw-logging-deny -m conntrack --ctstate INVALID -j RETURN -m limit --limit 3/min --limit-burst 10
### END LOGGING ###

### RATE LIMITING ###
-A ufw-user-limit -m limit --limit 3/minute -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT
-A ufw-user-limit-accept -j ACCEPT
### END RATE LIMITING ###
COMMIT
'''
UFW_USER6_RULES = ('*filter\n:ufw6-user-input - [0:0]\n### RULES ###\n\n### tuple ### allow tcp 22 ::/0 any ::/0 in\n'
                   '-A ufw6-user-input -p tcp --dport 22 -j ACCEPT\n\n### END RULES ###\nCOMMIT\n')
UFW_SAVE4 = r'''# Generated by iptables-nft-save v1.8.11 (nf_tables) on Wed Nov 25 16:53:31 2026
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:ufw-after-forward - [0:0]
:ufw-after-input - [0:0]
:ufw-after-logging-forward - [0:0]
:ufw-after-logging-input - [0:0]
:ufw-after-logging-output - [0:0]
:ufw-after-output - [0:0]
:ufw-before-forward - [0:0]
:ufw-before-input - [0:0]
:ufw-before-logging-forward - [0:0]
:ufw-before-logging-input - [0:0]
:ufw-before-logging-output - [0:0]
:ufw-before-output - [0:0]
:ufw-logging-allow - [0:0]
:ufw-logging-deny - [0:0]
:ufw-not-local - [0:0]
:ufw-reject-forward - [0:0]
:ufw-reject-input - [0:0]
:ufw-reject-output - [0:0]
:ufw-skip-to-policy-forward - [0:0]
:ufw-skip-to-policy-input - [0:0]
:ufw-skip-to-policy-output - [0:0]
:ufw-track-forward - [0:0]
:ufw-track-input - [0:0]
:ufw-track-output - [0:0]
:ufw-user-forward - [0:0]
:ufw-user-input - [0:0]
:ufw-user-limit - [0:0]
:ufw-user-limit-accept - [0:0]
:ufw-user-logging-forward - [0:0]
:ufw-user-logging-input - [0:0]
:ufw-user-logging-output - [0:0]
:ufw-user-output - [0:0]
-A INPUT -j ufw-before-logging-input
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A INPUT -j ufw-after-logging-input
-A INPUT -j ufw-reject-input
-A INPUT -j ufw-track-input
-A FORWARD -j ufw-before-logging-forward
-A FORWARD -j ufw-before-forward
-A FORWARD -j ufw-after-forward
-A FORWARD -j ufw-after-logging-forward
-A FORWARD -j ufw-reject-forward
-A FORWARD -j ufw-track-forward
-A OUTPUT -j ufw-before-logging-output
-A OUTPUT -j ufw-before-output
-A OUTPUT -j ufw-after-output
-A OUTPUT -j ufw-after-logging-output
-A OUTPUT -j ufw-reject-output
-A OUTPUT -j ufw-track-output
-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 138 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 139 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 445 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 67 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 68 -j ufw-skip-to-policy-input
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input
-A ufw-after-logging-forward -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-after-logging-input -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 11 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 12 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-forward -j ufw-user-forward
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 11 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 12 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -d 239.255.255.250/32 -p udp -m udp --dport 1900 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-before-output -o lo -j ACCEPT
-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-output -j ufw-user-output
-A ufw-logging-allow -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW ALLOW] "
-A ufw-logging-deny -m conntrack --ctstate INVALID -m limit --limit 3/min --limit-burst 10 -j RETURN
-A ufw-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m addrtype --dst-type MULTICAST -j RETURN
-A ufw-not-local -m addrtype --dst-type BROADCAST -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny
-A ufw-not-local -j DROP
-A ufw-skip-to-policy-forward -j DROP
-A ufw-skip-to-policy-input -j DROP
-A ufw-skip-to-policy-output -j ACCEPT
-A ufw-track-output -p tcp -m conntrack --ctstate NEW -j ACCEPT
-A ufw-track-output -p udp -m conntrack --ctstate NEW -j ACCEPT
-A ufw-user-forward -p tcp -m tcp --dport 8081 -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 5432 -j DROP
-A ufw-user-input -s 192.0.2.0/24 -p tcp -m tcp --dport 8080 -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 2222 -m conntrack --ctstate NEW -m recent --set --name DEFAULT --mask 255.255.255.255 --rsource
-A ufw-user-input -p tcp -m tcp --dport 2222 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 --name DEFAULT --mask 255.255.255.255 --rsource -j ufw-user-limit
-A ufw-user-input -p tcp -m tcp --dport 2222 -j ufw-user-limit-accept
-A ufw-user-input -p tcp -m tcp --dport 25 -j REJECT --reject-with tcp-reset
-A ufw-user-input -p udp -m udp --dport 25 -j REJECT --reject-with icmp-port-unreachable
-A ufw-user-input -p udp -m multiport --dports 6000:6010 -j ACCEPT
-A ufw-user-input -i eth0 -p tcp -m tcp --dport 9090 -j ACCEPT
-A ufw-user-input -p tcp -m multiport --dports 80,443 -j ACCEPT
-A ufw-user-limit -m limit --limit 3/min -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
-A ufw-user-limit-accept -j ACCEPT
COMMIT
# Completed on Wed Nov 25 16:53:31 2026
'''
_POSIX = hasattr(os, "getuid")
_ME = os.getuid() if _POSIX else None
_uf = TMP / "ufw"
def _ufw_dir(conf="ENABLED=yes\nLOGLEVEL=low\n", user=UFW_USER_RULES, user6=UFW_USER6_RULES, where=None):
    d = where or _uf
    if d.exists():
        shutil.rmtree(d)
    d.mkdir()
    for _n, _t in (("ufw.conf", conf), ("user.rules", user), ("user6.rules", user6)):
        if _t is not None:
            (d / _n).write_bytes(_t.encode("utf-8"))
    return d
_d = _ufw_dir()
_data, _kind, _why = tool.read_config(_d / "ufw.conf", 1024, _ME)
check("read_config: a regular file is read whole", _kind == "ok" and _data == b"ENABLED=yes\nLOGLEVEL=low\n", f"{_kind} {_why}")
check("read_config: a missing file is missing and a file past the cap is truncated, never read in part",
      tool.read_config(_d / "nope", 1024, _ME)[1] == "missing" and tool.read_config(_d / "ufw.conf", 10, _ME)[:2] == (None, "truncated"))
if _POSIX:
    os.mkfifo(_d / "fifo")
    _t0 = time.monotonic()
    _f = tool.read_config(_d / "fifo", 1024, _ME)
    check("read_config: a FIFO is refused at once (not a regular file), never read or waited on",
          _f[:2] == (None, "untrusted") and time.monotonic() - _t0 < 5, str(_f))
    os.symlink(_d / "ufw.conf", _d / "link.conf")
    check("read_config: a link is not followed (untrusted)", tool.read_config(_d / "link.conf", 1024, _ME)[:2] == (None, "untrusted"))
    os.chmod(_d / "ufw.conf", 0o664)
    check("read_config: a file writable by group or others is untrusted (whoever can write it could plant labels)",
          tool.read_config(_d / "ufw.conf", 1024, _ME)[:2] == (None, "untrusted")
          and tool.read_config(_d / "ufw.conf", 1024, _ME + 1)[:2] == (None, "untrusted"))
    os.chmod(_d / "ufw.conf", 0o644)
else:
    for _n in ("read_config: a FIFO is refused at once", "read_config: a link is not followed",
               "read_config: a file writable by group or others is untrusted"):
        skip(_n + " (POSIX)")
_r = tool.read_ufw(euid=1000, root=_ufw_dir(), owner_uid=_ME)
check("read_ufw: not root is unchecked and reads nothing", _r["status"] == "unchecked" and not _r["families"], str(_r))
_r = tool.read_ufw(euid=0, root=TMP / "no-ufw-here", owner_uid=_ME)
check("read_ufw: no /etc/ufw is not-applicable (ufw is not installed)", _r["status"] == "not-applicable", str(_r))
_r = tool.read_ufw(euid=0, root=_ufw_dir(), owner_uid=_ME)
check("read_ufw: ufw.conf and both rule files are read: ENABLED, 9 IPv4 tuples with 11 ufw-user-input lines, 1 IPv6 tuple",
      _r["status"] == "ok" and _r["enabled"] is True and len(_r["families"][4]["tuples"]) == 9
      and len(_r["families"][4]["lines"]) == 11 and len(_r["families"][6]["tuples"]) == 1, str(_r)[:300])
_r = tool.read_ufw(euid=0, root=_ufw_dir(conf=None, user=UFW_USER_RULES.replace("allow tcp 22 ", "allow tcp 22 extra ")), owner_uid=_ME)
check("read_ufw: a missing ufw.conf and a tuple wallgap cannot read make it partial, with the reasons",
      _r["status"] == "partial" and "ufw.conf" in _r["note"] and "cannot read" in _r["note"] and len(_r["families"][4]["tuples"]) == 8, str(_r)[:300])
_r = tool.read_ufw(euid=0, root=_ufw_dir(user='*filter\n-A ufw-user-input -m comment --comment "open\n'), owner_uid=_ME)
check("read_ufw: a rule file the tokenizer refuses is failed", _r["status"] == "failed" and "user.rules" in _r["note"], str(_r)[:200])
if _POSIX:
    _d = _ufw_dir()
    os.chmod(_d, 0o775)
    _r = tool.read_ufw(euid=0, root=_d, owner_uid=_ME)
    os.chmod(_d, 0o755)
    check("read_ufw: a ufw folder writable by group or others is untrusted and nothing in it is read",
          _r["status"] == "untrusted" and not _r["families"], str(_r))
else:
    skip("read_ufw: a ufw folder writable by group or others is untrusted (POSIX)")

print("ufw: tuples and labels")
check("ufw.conf: ENABLED is read (the last one wins, quotes allowed); anything else is unknown",
      tool.ufw_enabled("ENABLED=no\nENABLED=yes\n") is True and tool.ufw_enabled('ENABLED="no"') is False
      and tool.ufw_enabled("ENABLED=maybe") is None and tool.ufw_enabled("# ENABLED=yes") is None)
_t = tool.ufw_tuple("allow tcp 9090 0.0.0.0/0 any 0.0.0.0/0 in_eth0 comment=776720227122202d6a20414343455054")
check("ufw tuple: interface, comment (hex) and the action are read; route rules are flagged; bad tuples are refused",
      _t["iface"] == "eth0" and _t["direction"] == "in" and _t["comment"] == 'wg "q" -j ACCEPT'
      and tool.ufw_tuple("route:allow tcp 8081 0.0.0.0/0 any 0.0.0.0/0 in")["route"]
      and tool.ufw_tuple("allow_log-all tcp 22 0.0.0.0/0 any 0.0.0.0/0 in")["action"] == "allow"
      and tool.ufw_tuple("allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in")["app"] == "OpenSSH"
      and all(tool.ufw_tuple(x) is None for x in ("allow tcp 22 0.0.0.0/0 any in", "permit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
                                                  "allow tcp 99999 0.0.0.0/0 any 0.0.0.0/0 in")), str(_t))
_p = tool.parse_ufw_rules(UFW_USER_RULES.encode(), "ufw-user-input")
check("ufw rules: each line is tied to its tuple (limit has 3, reject any has 2), the route rule has none here",
      [len(t["lines"]) for t in _p["tuples"]] == [1, 1, 1, 3, 2, 1, 1, 1, 0] and not _p["reordered"], str([t["lines"] for t in _p["tuples"]]))
check("iptables: the short form ufw writes ('-p tcp --dport 22', no -m tcp) is read like the long one",
      _lv(["-A INPUT -p tcp --dport 22 -j DROP"], 22) == "deny" and _lv(["-A INPUT -p tcp --dport 22 -j DROP"], 80) == "allow"
      and _lv(["-A INPUT -p udp --dport 22 -j DROP"], 22) == "allow")
def _kernel(save=UFW_SAVE4):
    return _lg(*save.strip().split(NL))
_m = _kernel()
_pp = [(22, "tcp"), (5432, "tcp"), (8080, "tcp"), (2222, "tcp"), (25, "tcp"), (25, "udp"), (6005, "udp"), (9090, "tcp"),
       (443, "tcp"), (3306, "tcp"), (68, "udp")]
check("ufw's ruleset (enabled): allow, deny, source, limit, reject, range, interface, multiport, the policy, DHCP",
      [_v(_m, p, proto=x) for p, x in _pp] == ["allow", "deny", "conditional", "conditional", "deny", "deny", "allow",
                                               "conditional", "allow", "deny", "conditional"], str([_v(_m, p, proto=x) for p, x in _pp]))
def _labels(save=UFW_SAVE4, user=UFW_USER_RULES, conf="ENABLED=yes\n", user6=UFW_USER6_RULES):
    m = _kernel(save) if save is not None else _mod()
    ls = [tool.make_listener(x, 4, "0.0.0.0", p, 0, i) for i, (p, x) in enumerate(_pp)] + [tool.make_listener("tcp", 6, "::", 22, 0, 99, v6only=True)]
    tool.judge_listeners(ls, m)
    u = tool.read_ufw(euid=0, root=_ufw_dir(conf=conf, user=user, user6=user6), owner_uid=_ME)
    notes = tool.attach_ufw_labels(ls, m, u)
    return {(x["port"], x["proto"], f): v["labels"] for x in ls for f, v in x["input"].items()}, notes
_lb, _nt = _labels()
check("ufw labels: each port gets what ufw says about it, from the tuples the kernel holds",
      [_lb[(p, x, 4)] for p, x in _pp] == [["ufw: allow 22/tcp"], ["ufw: deny 5432/tcp"], ["ufw: allow 8080/tcp from 192.0.2.0/24"],
                                           ["ufw: limit 2222/tcp"], ["ufw: reject 25"], ["ufw: reject 25"], ["ufw: allow 6000:6010/udp"],
                                           ['ufw: allow 9090/tcp on eth0 (comment "wg ' + chr(92) + '"q' + chr(92) + '" -j ACCEPT")'],
                                           ["ufw: allow 80,443/tcp"], [], []], str(_lb))
check("ufw labels: IPv6 tuples get no label when the kernel holds no ufw6 chain, and the report says so",
      _lb[(22, "tcp", 6)] == [] and any("user6.rules" in n for n in _nt), str(_nt))
_lb, _nt = _labels(save=UFW_SAVE4.replace("--dport 5432 -j DROP", "--dport 5433 -j DROP"))
check("a label is shown only when the kernel holds that rule: a kernel rule for 5433 hides the 5432 label, others stay",
      _lb[(5432, "tcp", 4)] == [] and _lb[(22, "tcp", 4)] == ["ufw: allow 22/tcp"] and any("differs" in n for n in _nt), str(_nt))
_lb, _nt = _labels(save=UFW_SAVE4.replace("-A ufw-user-limit -m limit", "-A ufw-user-input -p tcp -m tcp --dport 1 -j DROP\n-A ufw-user-limit -m limit"))
check("a kernel ufw-user-input chain with another rule count gives no ufw labels for that family, and says so",
      all(v == [] for k, v in _lb.items() if k[2] == 4) and any("rule count" in n for n in _nt), str(_nt))
_lb, _nt = _labels(save=None)
check("no ufw chain in the kernel: no labels, and ENABLED=yes without kernel rules is reported",
      all(v == [] for v in _lb.values()) and any("ENABLED=yes" in n for n in _nt), str(_nt))
_lb, _nt = _labels(conf="ENABLED=no\n")
check("ufw labels: ENABLED=no while ufw's rules are in the kernel is reported; the kernel decides, so labels stay",
      _lb[(22, "tcp", 4)] == ["ufw: allow 22/tcp"] and any("ENABLED=no" in n for n in _nt), str(_nt))
_lb, _nt = _labels(save=UFW_SAVE4.replace("--dport 22 -j ACCEPT", "--dport 22 -j DROP"),
                   user=UFW_USER_RULES.replace("--dport 22 -j ACCEPT", "--dport 22 -j DROP"))
check("ufw labels: a tuple whose own lines do something else (a hand edit) is not shown, even when the kernel agrees with the lines",
      _lb[(22, "tcp", 4)] == [] and any("disagrees" in n for n in _nt), str(_nt))
_lb, _nt = _labels(user=UFW_USER_RULES.replace("### END RULES ###", "### END RULES ###\n-I ufw-user-input -p tcp --dport 1 -j DROP"))
check("ufw labels: a rule inserted out of order (-I) in the file gives no labels for that family",
      all(v == [] for k, v in _lb.items() if k[2] == 4), str(_lb)[:200])

print("ufw: live labels against a real ufw ruleset in a throwaway network namespace")
_rstb = shutil.which("iptables-nft-restore", path=tool.SAFE_PATH) if LINUX else None
_LIVE_UFW = ("live ufw: the readers are ok", "live ufw: verdicts and labels match", "live ufw: reading changed nothing",
             "live ufw: the main namespace and /etc/ufw are untouched")
if LINUX and os.geteuid() == 0 and _ipb and _nftb and _iptb and _rstb:
    _ns = "wgs5test"
    _etc = Path("/etc/ufw")
    def _etc_hash():
        return hashlib.sha256(b"".join(p.read_bytes() for p in sorted(_etc.glob("*")) if p.is_file())).hexdigest() if _etc.is_dir() else "none"
    _main_before, _etc_before = _hash(), _etc_hash()
    _ud = _ufw_dir(where=TMP / "ufw-live")
    os.chmod(_ud, 0o755)
    subprocess.run([_ipb, "netns", "add", _ns], check=True, timeout=60)
    try:
        subprocess.run([_ipb, "netns", "exec", _ns, _rstb], input=UFW_SAVE4.encode(), check=True, timeout=60)
        _ns_before = _hash(_ns)
        _code = ("import importlib.util, json, time; from pathlib import Path; s = importlib.util.spec_from_file_location('w', "
                 + repr(str(SRC)) + "); t = importlib.util.module_from_spec(s); s.loader.exec_module(t); d = time.monotonic() + 20; "
                 "r = t.read_nft(d); i = t.read_iptables(r['model'], d); u = t.read_ufw(root=Path(" + repr(str(_ud)) + ")); "
                 "ls = [t.make_listener(x, 4, '0.0.0.0', p, 0, n) for n, (p, x) in enumerate(((22, 'tcp'), (5432, 'tcp'), "
                 "(8080, 'tcp'), (9090, 'tcp'), (3306, 'tcp')))]; t.judge_listeners(ls, r['model'], deadline_at=d); "
                 "notes = t.attach_ufw_labels(ls, r['model'], u); "
                 "print(json.dumps({'s': [r['status'], i['status'], u['status']], 'v': [x['input'][4]['verdict'] for x in ls], "
                 "'l': [x['input'][4]['labels'] for x in ls], 'n': notes}))")
        _r = subprocess.run([_ipb, "netns", "exec", _ns, sys.executable, "-I", "-B", "-c", _code], capture_output=True,
                            text=True, timeout=120)
        _got = json.loads(_r.stdout) if _r.returncode == 0 and _r.stdout.strip() else {}
        check(_LIVE_UFW[0] + " (nft, iptables, ufw) on ufw's ruleset restored into a throwaway namespace",
              _got.get("s") == ["ok", "ok", "ok"], f"{_r.returncode} {_r.stdout[-300:]} {_r.stderr[-300:]}")
        check(_LIVE_UFW[1] + " (allow, deny, source, interface, policy; labels only where the kernel holds the rule)",
              _got.get("v") == ["allow", "deny", "conditional", "conditional", "deny"]
              and _got.get("l", [None])[:2] == [["ufw: allow 22/tcp"], ["ufw: deny 5432/tcp"]] and _got["l"][4] == [], f"{_got}")
        check(_LIVE_UFW[2] + ": the namespace ruleset is byte-identical", _hash(_ns) == _ns_before)
    finally:
        subprocess.run([_ipb, "netns", "del", _ns], timeout=60)
    check(_LIVE_UFW[3] + " by the whole test", _hash() == _main_before and _etc_hash() == _etc_before)
else:
    if LINUX and os.geteuid() != 0:
        check("live ufw: as a normal user the ufw reader is unchecked, never ok", tool.read_ufw()["status"] == "unchecked")
    for _n in _LIVE_UFW:
        skip(_n + (" (needs root, ip, nft and iptables-nft-restore)" if LINUX else " (Linux)"))

print("Docker: network facts")
_ipa = tool.ipaddress
_pn = TMP / "proc_net6"
for _d in ("net", "sys/net/ipv4/conf/eth0", "sys/net/ipv4/conf/lo", "sys/net/ipv4/conf/all", "sys/net/ipv6/conf/all"):
    (_pn / _d).mkdir(parents=True, exist_ok=True)
_sn = TMP / "sys_net6"
for _d in ("docker0/bridge", "br-29d54082ffac/bridge", "eth0", "lo"):
    (_sn / _d).mkdir(parents=True, exist_ok=True)
FIB_TRIE = ("Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     +-- 127.0.0.0/8 2 0 2\n"
            "        +-- 127.0.0.0/31 1 0 0\n           |-- 127.0.0.0\n              /8 host LOCAL\n           |-- 127.0.0.1\n"
            "              /32 host LOCAL\n     |-- 172.17.0.1\n        /32 host LOCAL\n     |-- 172.17.0.0\n"
            "        /16 link UNICAST\n     |-- 192.0.2.10\n        /32 host LOCAL\n        /24 link UNICAST\n"
            "Local:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 192.0.2.10\n        /32 host LOCAL\n")
IF_INET6 = ("00000000000000000000000000000001 01 80 10 80       lo\n20010db8000000000000000000000010 02 40 00 80     eth0\n"
            "fe800000000000000000000000000010 02 40 20 80     eth0\n")
ROUTE4 = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
          "eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
          "eth0\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
          "eth0\t000010AC\t00000000\t0001\t0\t0\t100\t0000F0FF\t0\t0\t0\n"
          "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
          "eth0\t000013AC\t00000000\t0201\t0\t0\t0\t0000FFFF\t0\t0\t0\n")
ROUTE6 = ("20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 "
          "00000001 00000000 00000001     eth0\n00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
          "20010db8000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n"
          "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff "
          "00000001 00000000 00200200       lo\n")
def _netfiles(fib=FIB_TRIE, inet6=IF_INET6, route=ROUTE4, route6=ROUTE6, fwd="1\n", fwd6="0\n", localnet="0\n"):
    for _name, _text in (("net/fib_trie", fib), ("net/if_inet6", inet6), ("net/route", route), ("net/ipv6_route", route6),
                         ("sys/net/ipv4/ip_forward", fwd), ("sys/net/ipv6/conf/all/forwarding", fwd6),
                         ("sys/net/ipv4/conf/eth0/route_localnet", localnet), ("sys/net/ipv4/conf/all/route_localnet", "0\n"),
                         ("sys/net/ipv4/conf/lo/route_localnet", "1\n")):
        _p = _pn / _name
        if _text is None:
            if _p.exists():
                _p.unlink()
        else:
            _p.write_text(_text, encoding="ascii")
    return tool.read_netinfo(proc=_pn, sys_net=_sn)
_ni = _netfiles()
check("netinfo: the host's IPv4 addresses are the /32 host LOCAL leaves of fib_trie, without loopback while route_localnet is off",
      _ni["status"] == "ok" and _ni["local"][4] == tuple(_ipa.ip_address(a) for a in ("172.17.0.1", "192.0.2.10")), str(_ni))
check("netinfo: IPv6 addresses from if_inet6 without ::1 (link-local kept: a neighbour can reach it)",
      _ni["local"][6] == (_ipa.ip_address("2001:db8::10"), _ipa.ip_address("fe80::10")), str(_ni["local"][6]))
check("netinfo: route_localnet on for a real interface makes loopback addresses reachable (lo's own flag does not count)",
      _ipa.ip_address("127.0.0.1") in _netfiles(localnet="1\n")["local"][4] and _ni["localnet"] is False)
check("netinfo: routes that are up and not reject routes; the default route's interface; bridges from sysfs; forwarding flags",
      [str(n) for n, _, _ in _ni["routes"][4]] == ["0.0.0.0/0", "192.0.2.0/24", "172.16.0.0/12", "172.17.0.0/16"]
      and _ni["defaults"] == {"eth0"} and _ni["bridges"] == {"docker0", "br-29d54082ffac"}
      and _ni["forwarding"] == {4: True, 6: False} and [str(n) for n, _, _ in _ni["routes"][6]] == ["2001:db8::/64", "::/0"],
      str(_ni)[:400])
check("netinfo: the route is the longest prefix (172.17.0.2 leaves on docker0, not on the /12 or the default route)",
      tool.route_iface(_ni, _ipa.ip_address("172.17.0.2")) == "docker0" and tool.route_iface(_ni, _ipa.ip_address("172.18.0.2")) == "eth0"
      and tool.route_iface(_ni, _ipa.ip_address("198.51.100.1")) == "eth0" and tool.route_iface(_ni, _ipa.ip_address("2001:db8::5")) == "eth0")
_ni2 = _netfiles(inet6=None, route6=None)
check("netinfo: no if_inet6 and no ipv6_route (a kernel without IPv6) is still ok, with no IPv6 facts",
      _ni2["status"] == "ok" and _ni2["local"][6] is None and _ni2["routes"][6] is None, str(_ni2)[:300])
_ni2 = _netfiles(fib=None, route="Iface\tDestination\nbad row\n")
check("netinfo: a missing fib_trie or an unreadable route row is partial and those facts stay unknown",
      _ni2["status"] == "partial" and _ni2["local"][4] is None and "fib_trie" in _ni2["note"] and "route" in _ni2["note"], str(_ni2)[:300])
_netfiles()

print("Docker: published ports and the forward path (ruleset recorded from Docker 29.1.3)")
FIX = HERE / "fixtures"
DOCKER_NFT = (FIX / "docker-published-nft.json").read_bytes()
DOCKER_SAVE4 = (FIX / "docker-published-save4.txt").read_text(encoding="ascii")
DOCKER_SAVE6 = (FIX / "docker-published-save6.txt").read_text(encoding="ascii")
def _net(fwd4=True, bridges=("docker0", "br-29d54082ffac"), defaults=("eth0",), localnet=False):
    local4 = ["192.0.2.10", "172.17.0.1", "172.19.0.1"] + (["127.0.0.1"] if localnet else [])
    r4 = [("0.0.0.0/0", "eth0", 100), ("192.0.2.0/24", "eth0", 100), ("172.17.0.0/16", "docker0", 0),
          ("172.19.0.0/16", "br-29d54082ffac", 0)]
    return {"status": "ok", "local": {4: tuple(_ipa.ip_address(a) for a in local4), 6: (_ipa.ip_address("2001:db8::10"),)},
            "routes": {4: [(_ipa.ip_network(n), i, m) for n, i, m in r4], 6: [(_ipa.ip_network("::/0"), "eth0", 100)]},
            "defaults": frozenset(defaults), "bridges": frozenset(bridges), "forwarding": {4: fwd4, 6: True},
            "localnet": localnet, "note": ""}
def _docker_rules(user27=None, raw=()):
    doc = json.loads(DOCKER_NFT)
    for _it in doc["nftables"]:
        _r = _it.get("rule")
        if user27 is not None and _r and _r["chain"] == "DOCKER-USER" and _r["handle"] == 27:
            _r["expr"] = user27 + [_DROP]
    doc["nftables"] += [_R("ip", "raw", "PREROUTING", *x) for x in raw]
    m = tool.build_model(tool.parse_nft_json(json.dumps(doc).encode()))
    probs = tool.place_iptables_nft(m, 4, tool.parse_save(DOCKER_SAVE4.encode())) + tool.place_iptables_nft(m, 6, tool.parse_save(DOCKER_SAVE6.encode()))
    return m, probs
def _pub(m, net=None, listeners=()):
    return tool.judge_published(m, _net() if net is None else net, list(listeners))
class _Recs(dict):
    def __missing__(self, key):
        return (None, None, None)
def _fv(pub):
    return _Recs({(r["port"], r["proto"], r["family"]): (r["state"], r["to"], r["forward"]["verdict"]) for r in pub["records"]})
_NO_REC = {"forward": {"verdict": None, "decided_by": [{}], "notes": [""]}, "nat_rules": [{}], "container": None}
def _rec_for(pub, port):
    return next((r for r in pub["records"] if r["port"] == port), _NO_REC)
_m, _probs = _docker_rules()
_pb = _pub(_m)
check("nft and iptables-nft-save agree on Docker's ruleset (every xt rule placed)", _probs == [], str(_probs))
check("the DNAT rules name 8080, 5432, 5353/udp and 9000-9002, all readable",
      tool.dnat_ports(_m) == ({("tcp", 8080), ("tcp", 5432), ("udp", 5353), ("tcp", 9000), ("tcp", 9001), ("tcp", 9002)}, False, False))
check("Docker's bridges are the inner ones (a packet from another host never arrives on them)",
      tool.inner_bridges(_m, _net()) == {"docker0", "br-29d54082ffac"} and tool.inner_bridges(_m, _net(defaults=("docker0",))) == {"br-29d54082ffac"})
check("Docker golden: published ports, targets and forward verdicts (9000 denied by DOCKER-USER's --ctorigdstport; the loopback-only 5432 "
      "is not published to other hosts; no IPv6 DNAT)",
      _fv(_pb) == {(8080, "tcp", 4): ("yes", [("172.17.0.2", 80)], "allow"), (9000, "tcp", 4): ("yes", [("172.19.0.2", 9000)], "deny"),
                   (9001, "tcp", 4): ("yes", [("172.19.0.2", 9001)], "allow"), (9002, "tcp", 4): ("yes", [("172.19.0.2", 9002)], "allow"),
                   (5353, "udp", 4): ("yes", [("172.17.0.4", 53)], "allow")} and _pb["status"] == "ok", str(_fv(_pb)))
_r8080 = _rec_for(_pb, 8080)
check("post-DNAT golden: DOCKER-USER '--dport 8080 -j DROP' is NOT a deny for the published 8080:80; the DOCKER chain's accept decides",
      _r8080["forward"]["verdict"] == "allow" and _r8080["forward"]["decided_by"][0].get("chain") == "DOCKER"
      and _r8080["nat_rules"][0].get("chain") == "DOCKER" and _r8080["nat_rules"][0].get("backend") == "iptables-nft", str(_r8080)[:400])
_m2, _ = _docker_rules(user27=[_dport(80)])
check("a DOCKER-USER drop of the translated port (80) is a deny for the published 8080",
      _fv(_pub(_m2))[(8080, "tcp", 4)][2] == "deny" and _fv(_pub(_m2))[(9001, "tcp", 4)][2] == "allow")
_m2, _ = _docker_rules(user27=[_M(_P("ip", "daddr"), "172.17.0.2"), _dport(80)])
_m3, _ = _docker_rules(user27=[_M(_P("ip", "daddr"), "192.0.2.10")])
check("DOCKER-USER: a drop of the container's address is a deny; a drop of the host's own address never meets the translated packet",
      _fv(_pub(_m2))[(8080, "tcp", 4)][2] == "deny" and _fv(_pub(_m3))[(8080, "tcp", 4)][2] == "allow")
_m2, _ = _docker_rules(raw=[[_dport(8080), _DROP]])
_m3, _ = _docker_rules(raw=[[_dport(80), _DROP]])
check("raw PREROUTING comes before DNAT: a drop of 8080 there can stop it (conditional), a drop of 80 never meets it",
      _fv(_pub(_m2))[(8080, "tcp", 4)][2] == "conditional" and _fv(_pub(_m3))[(8080, "tcp", 4)][2] == "allow")
check("forward: IP forwarding off denies every published port, and says why",
      set(v[2] for v in _fv(_pub(_m, _net(fwd4=False))).values()) == {"deny"}
      and "forwarding is off" in (_rec_for(_pub(_m, _net(fwd4=False)), 8080)["forward"]["notes"] or [""])[0])
check("forward: without bridge facts Docker's '! -i docker0' cannot be decided, so the DNAT is only maybe (never a sure yes)",
      _fv(_pub(_m, _net(bridges=())))[(8080, "tcp", 4)][0] == "maybe")
check("loopback publish: with route_localnet on, the 127.0.0.1-only DNAT for 5432 may be reached (maybe), and is listed",
      _fv(_pub(_m, _net(localnet=True)))[(5432, "tcp", 4)][0] == "maybe")
check("DNAT targets: one address and at most one port, else unknown (a range is never guessed)",
      [tool._dnat_to(["--to-destination", x]) for x in ("172.17.0.2:80", "172.17.0.2", "[2001:db8::2]:80", "2001:db8::2",
                                                          "172.17.0.2:80-90", "172.17.0.2-172.17.0.9", "a:b:c")]
      == [("172.17.0.2", 80), ("172.17.0.2", None), ("2001:db8::2", 80), ("2001:db8::2", None), None, None, None]
      and tool._dnat_to(["--to-destination", "172.17.0.2:80", "--random"]) is None)
_m2 = _lg("*nat", ":PREROUTING ACCEPT [0:0]", ":DOCKER - [0:0]", "-A PREROUTING -j DOCKER",
          "-A DOCKER -p tcp -m tcp --dport 7000 -j DNAT --to-destination 172.17.0.9:7000-7001", "-A DOCKER -p tcp -j DNAT --to-destination 172.17.0.9",
          "COMMIT")
_pb2 = _pub(_m2, listeners=[tool.make_listener("tcp", 4, "0.0.0.0", 22, 0, 1)])
check("NAT: a DNAT target wallgap cannot follow is unknown; a DNAT rule with no port checks only the ports named elsewhere and listener "
      "ports, and says so (partial)",
      _fv(_pb2)[(7000, "tcp", 4)][2] == "unknown" and _fv(_pb2)[(22, "tcp", 4)][:2] == ("yes", [("172.17.0.9", None)])
      and _pb2["status"] == "partial" and "no port" in _pb2["note"], str(_fv(_pb2)))
_m2 = _lg("*nat", ":PREROUTING ACCEPT [0:0]", "-A PREROUTING -p tcp -m tcp --dport 1:5000 -j DNAT --to-destination 172.17.0.9", "COMMIT")
check("NAT: DNAT rules naming more ports than the cap make the walk truncated, never ok",
      _pub(_m2)["status"] == "truncated")
check("NAT: no ruleset is unchecked", tool.judge_published(None, _net(), [])["status"] == "unchecked")

print("Docker: listeners, names and the effective verdict")
def _own(exe="/usr/bin/docker-proxy", uid=0, comm="docker-proxy"):
    return [{"pid": 4242, "comm": comm, "uid": uid, "exe": exe}]
def _ls():
    out = [tool.make_listener("tcp", 4, "0.0.0.0", 8080, 0, 1), tool.make_listener("tcp", 6, "::", 8080, 0, 2, v6only=True),
           tool.make_listener("tcp", 6, "::", 7070, 0, 3, v6only=True), tool.make_listener("tcp", 4, "0.0.0.0", 22, 0, 4),
           tool.make_listener("tcp", 4, "127.0.0.1", 5432, 0, 5)]
    for _x in out[:3] + out[4:]:
        _x["owners"] = _own()
    return out
CONTAINERS = [{"name": "wgp13-web", "image": "busybox:latest", "running": True, "addrs": ["172.17.0.2"], "id12": "016704b8acaa",
               "ports": [{"proto": "tcp", "port": 8080, "host_ip": "0.0.0.0", "container_port": 80},
                         {"proto": "tcp", "port": 8080, "host_ip": "::", "container_port": 80}]},
              {"name": "wgp13-v6", "image": "busybox:latest", "running": True, "addrs": ["172.17.0.5"], "id12": "3520dfd36c44",
               "ports": [{"proto": "tcp", "port": 7070, "host_ip": "::", "container_port": 70}]},
              {"name": "wgp13-net", "image": "busybox:latest", "running": True, "addrs": ["172.19.0.2"], "id12": "50c9768e26e2",
               "ports": []},
              {"name": "old", "image": "busybox:latest", "running": False, "addrs": ["172.17.0.4"], "id12": "aaaaaaaaaaaa", "ports": []}]
def _eff(m, net=None, containers=CONTAINERS, status="ok", ls=None):
    ls = _ls() if ls is None else ls
    tool.judge_listeners(ls, m, net=_net() if net is None else net)
    pub = tool.judge_published(m, _net() if net is None else net, ls)
    notes = tool.attach_docker(ls, pub, {"status": status, "containers": containers, "note": ""})
    return ls, pub, notes
_m2, _ = _docker_rules(user27=[_dport(80)])
_l, _pb, _nt = _eff(_m2)
check("IPv6 golden: docker-proxy on [::]:8080 with no IPv6 DNAT is judged on the input path; IPv4 8080 takes the forward path",
      _l[0]["effective"] == {4: "deny"} and _l[1]["effective"] == {6: "allow"} and 6 not in _l[1]["forward"]
      and _l[0]["forward"].get(4, {}).get("verdict") == "deny", f"{_l[0]['effective']} {_l[1]['effective']}")
check("input path with network facts: Docker's raw PREROUTING drops for container addresses never meet a host listener (allow)",
      _l[3]["input"][4]["verdict"] == "allow" and _l[3]["effective"] == {4: "allow"}, str(_l[3]["input"]))
_l0 = _ls()
tool.judge_listeners(_l0, _m2)
check("input path without network facts: those raw drops cannot be ruled out (conditional), so the facts are what makes it exact",
      _l0[3]["input"][4]["verdict"] == "conditional")
_rec = {(r["port"], r["family"]): r for r in _pb["records"]}
check("names: a published port is named by the running container with the DNAT target's address; a stopped one never is",
      _rec[(8080, 4)]["container"] == {"name": "wgp13-web", "image": "busybox:latest", "id12": "016704b8acaa"}
      and (_rec[(9000, 4)]["container"] or {}).get("name") == "wgp13-net" and _rec[(5353, 4)]["container"] is None
      and _rec[(5353, 4)]["config_status"] == "no running container has this address", str(_rec[(5353, 4)]))
check("docker-proxy is known by its executable and uid 0, and names the container that publishes its port and family",
      _l[0]["service"] == {"kind": "docker-proxy", "container": {"name": "wgp13-web", "image": "busybox:latest", "id12": "016704b8acaa"}}
      and (_l[2].get("service", {}).get("container") or {}).get("name") == "wgp13-v6" and "service" not in _l[3],
      str(_l[2].get("service")))
_lf = _ls()
_lf[0]["owners"] = _own(uid=1000)
_lf[1]["owners"] = _own(exe="/home/u/docker-proxy")
_lf[2]["owners"] = _own(exe="/usr/bin/python3")
_l, _, _ = _eff(_m2, ls=_lf)
check("a process that only calls itself docker-proxy (other uid, other path, or just the name) is never taken for it",
      all("service" not in x for x in _l[:3]))
_two = CONTAINERS + [dict(CONTAINERS[0], name="twin", id12="bbbbbbbbbbbb")]
_l, _pb, _nt = _eff(_m2, containers=_two)
check("names: two running containers with the DNAT target's address name nothing, and the report says so",
      _rec_for(_pb, 8080) is not _NO_REC and _rec_for(_pb, 8080)["container"] is None and any("several" in n for n in _nt), str(_nt))
_l, _pb, _nt = _eff(_m2, containers=[], status="unchecked")
check("names: an unread container config leaves names unchecked; the verdicts are the kernel's either way",
      all(r["config_status"] == "unchecked" for r in _pb["records"]) and _l[0]["effective"] == {4: "deny"})
check("docker status: not-applicable only on positive evidence (a ruleset with no docker table or chain); no ruleset is unchecked",
      tool.docker_in_kernel(_m) is True and tool.docker_status(_inet(), {"status": "missing"}) == "not-applicable"
      and tool.docker_status(None, {"status": "ok"}) == "unchecked" and tool.docker_status(_m, {"status": "missing"}) == "partial"
      and tool.docker_status(_m, {"status": "ok"}) == "ok")

print("Docker: the container config is read safely")
CANARY = "wg-canary-" + "5be1c7"
def _cfg(name="/web", image="busybox:latest", running=True, ip="172.17.0.2", extra=""):
    return ('{"ID": "x", "Name": "' + name + '", "Config": {"Image": "' + image + '", "Env": ["SECRET=' + CANARY + '"], '
            '"Labels": {"k": "' + CANARY + '"}}, "State": {"Running": ' + ("true" if running else "false") + '}, '
            '"NetworkSettings": {"Networks": {"bridge": {"IPAddress": "' + ip + '", "GlobalIPv6Address": ""}}, '
            '"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}], '
            '"53/udp": null}}' + extra + '}').encode()
def _droot(*configs, where=None):
    root = Path(tempfile.mkdtemp(prefix="docker_")) if where is None else where
    for n, data in enumerate(configs):
        d = root / "containers" / (f"{n:x}" * 64)[:64]
        d.mkdir(parents=True, exist_ok=True)
        if data is not None:
            (d / "config.v2.json").write_bytes(data)
    (root / "containers").mkdir(exist_ok=True)
    return root
def _rd(root, **k):
    return tool.read_docker_config(euid=0, root=root, owner_uid=_ME, **k)
_c = tool.parse_container(_cfg(), "containers/x/config.v2.json")
check("only the allowlist is kept: name (without the slash), image, running, addresses, published ports, "
      "State.Pid and State.StartedAt",
      _c == {"name": "web", "image": "busybox:latest", "running": True, "addrs": ["172.17.0.2"],
             "ports": [{"proto": "tcp", "port": 8080, "host_ip": "0.0.0.0", "container_port": 80},
                       {"proto": "tcp", "port": 8080, "host_ip": "::", "container_port": 80}], "pid": None, "started": None}, str(_c))
_msgs = []
for _bad in (_cfg(extra=', "Name": "dup"'), _cfg()[:-30] + CANARY.encode() + b"}", _cfg().replace(b"true", b"NaN"),
             _cfg().replace(b"busybox", b"busy\xffbox")):
    try:
        tool.parse_container(_bad, "containers/x/config.v2.json")
        _msgs.append("")
    except tool.DockerError as e:
        _msgs.append(str(e))
check("canary: a duplicate key, broken JSON, NaN or non-UTF-8 is refused with the file and an offset, never a value from it",
      all(m.startswith("containers/x/config.v2.json: ") for m in _msgs) and not any(CANARY in m or "SECRET" in m for m in _msgs)
      and "duplicate key" in _msgs[0] and "character" in _msgs[1] and "byte" in _msgs[3], str(_msgs))
check("a hostile name is sanitized (escape and newline)",
      tool.parse_container(_cfg(name="/x" + chr(92) + "u001b[31m" + chr(92) + "nz"), "c")["name"] == "x" + chr(92) + "x1b[31m" + chr(92) + "x0az")
if _POSIX:
    _root = _droot(_cfg(), _cfg(name="/old", running=False, ip="172.17.0.4"), b'{"Name": "/x", "Name": "/y"}', None)
    _rc_ = _rd(_root)
    check("read_docker_config: names and images of each container; a broken config makes it partial and names only the file; "
          "a folder without config.v2.json is skipped",
          [c["name"] for c in _rc_["containers"]] == ["web", "old"] and _rc_["status"] == "partial"
          and "duplicate key" in _rc_["note"] and _rc_["containers"][0]["id12"] == "0" * 12, str(_rc_)[:300])
    _all = json.dumps(_rc_) + repr(_rc_)
    check("canary: the environment and labels in config.v2.json appear nowhere in what the reader returns", CANARY not in _all)
    check("read_docker_config: not root is unchecked, and nothing is read",
          tool.read_docker_config(euid=1000, root=_root)["status"] == "unchecked")
    check("read_docker_config: no data root is missing (the kernel decides whether that is partial)",
          _rd(TMP / "no-docker-here")["status"] == "missing")
    _lnk = Path(tempfile.mkdtemp(prefix="dlink_"))
    os.symlink(_root / "containers", _lnk / "containers")
    check("a containers folder that is a link is never followed", _rd(_lnk)["status"] == "untrusted")
    _root2 = _droot(_cfg())
    _cd = next((_root2 / "containers").iterdir())
    (_cd / "config.v2.json").rename(_cd / "real.json")
    os.symlink(_cd / "real.json", _cd / "config.v2.json")
    _r2 = _rd(_root2)
    check("a config.v2.json that is a link is never followed (partial, named)",
          _r2["status"] == "partial" and "link" in _r2["note"] and not _r2["containers"], str(_r2))
    _root3 = _droot(_cfg())
    _cd = next((_root3 / "containers").iterdir())
    (_cd / "config.v2.json").unlink()
    os.mkfifo(_cd / "config.v2.json")
    _t0 = time.monotonic()
    _r3 = _rd(_root3)
    check("a FIFO in place of config.v2.json is refused at once, never waited on",
          _r3["status"] == "partial" and "regular" in _r3["note"] and time.monotonic() - _t0 < 5, str(_r3))
    _root4 = _droot(_cfg())
    os.chmod(_root4 / "containers", 0o777)
    check("a containers folder writable by others is untrusted (whoever can write it could plant a container)",
          _rd(_root4)["status"] == "untrusted")
    os.chmod(_root4 / "containers", 0o755)
    os.chmod(next((_root4 / "containers").iterdir()), 0o777)
    _r4 = _rd(_root4)
    check("one container folder writable by others is skipped and named (partial)", _r4["status"] == "partial" and not _r4["containers"])
    _old_cap = tool.CONTAINERS_CAP
    tool.CONTAINERS_CAP = 1
    try:
        check("more containers than the cap is truncated, never ok", _rd(_droot(_cfg(), _cfg()))["status"] == "truncated")
    finally:
        tool.CONTAINERS_CAP = _old_cap
    _old_cap = tool.DOCKER_FILE_CAP
    tool.DOCKER_FILE_CAP = 100
    try:
        _r5 = _rd(_droot(_cfg()))
        check("a config.v2.json past the per-file cap is not read (partial, named)", _r5["status"] == "partial" and "cap" in _r5["note"], str(_r5))
    finally:
        tool.DOCKER_FILE_CAP = _old_cap
    _dj = Path(tempfile.mkdtemp(prefix="djson_"))
    (_dj / "daemon.json").write_text('{"data-root": "' + str(_root).replace(chr(92), "/") + '"}', encoding="utf-8")
    _r6 = tool.read_docker_config(euid=0, owner_uid=_ME, daemon_json=_dj / "daemon.json")
    (_dj / "daemon.json").write_text('{"data-root": "/var/lib/../../etc"}', encoding="utf-8")
    _r7 = tool.read_docker_config(euid=0, owner_uid=_ME, daemon_json=_dj / "daemon.json")
    check("daemon.json: its data-root is followed; one with '..' is refused (partial)",
          [c["name"] for c in _r6["containers"]] == ["web", "old"] and _r7["status"] == "partial" and "data-root" in _r7["note"], f"{_r6} {_r7}")
else:
    for _n in ("read_docker_config: names, partial, skipped", "canary: nowhere in the reader's result", "read_docker_config: not root",
               "read_docker_config: missing data root", "read_docker_config: containers link", "read_docker_config: config link",
               "read_docker_config: FIFO", "read_docker_config: containers writable",
               "read_docker_config: container folder writable", "read_docker_config: container cap",
               "read_docker_config: file cap", "daemon.json: data-root"):
        skip(_n + " (POSIX)")

print("Docker: live published ports in a throwaway network namespace")
_rstb6 = shutil.which("ip6tables-nft-restore", path=tool.SAFE_PATH) if LINUX else None
_LIVE_DOCKER = ("live docker: the readers are ok", "live docker: published ports and forward verdicts match the golden",
                "live docker: reading changed nothing", "live docker: the main namespace is untouched")
if LINUX and os.geteuid() == 0 and _ipb and _nftb and _rstb and _rstb6:
    _ns = "wgs6test"
    _main_before = _hash()
    subprocess.run([_ipb, "netns", "add", _ns], check=True, timeout=60)
    try:
        for _cmd in (["link", "add", "eth0", "type", "dummy"], ["addr", "add", "192.0.2.10/24", "dev", "eth0"], ["link", "set", "eth0", "up"],
                     ["route", "add", "default", "dev", "eth0"], ["link", "add", "docker0", "type", "bridge"],
                     ["addr", "add", "172.17.0.1/16", "dev", "docker0"], ["link", "set", "docker0", "up"],
                     ["link", "add", "br-29d54082ffac", "type", "bridge"], ["addr", "add", "172.19.0.1/16", "dev", "br-29d54082ffac"],
                     ["link", "set", "br-29d54082ffac", "up"]):
            subprocess.run([_ipb, "-n", _ns] + _cmd, check=True, timeout=60)
        subprocess.run([_ipb, "netns", "exec", _ns, "/usr/sbin/sysctl", "-q", "-w", "net.ipv4.ip_forward=1"], check=True, timeout=60)
        subprocess.run([_ipb, "netns", "exec", _ns, _rstb], input=DOCKER_SAVE4.encode(), check=True, timeout=60)
        subprocess.run([_ipb, "netns", "exec", _ns, _rstb6], input=DOCKER_SAVE6.encode(), check=True, timeout=60)
        _ns_before = _hash(_ns)
        _code = ("import importlib.util, json, time; s = importlib.util.spec_from_file_location('w', " + repr(str(SRC))
                 + "); t = importlib.util.module_from_spec(s); s.loader.exec_module(t); d = time.monotonic() + 20; "
                 "r = t.read_nft(d); i = t.read_iptables(r['model'], d); n = t.read_netinfo(); "
                 "p = t.judge_published(r['model'], n, [], deadline_at=d); "
                 "print(json.dumps({'s': [r['status'], i['status'], n['status'], p['status']], 'b': sorted(t.inner_bridges(r['model'], n)), "
                 "'v': sorted([x['port'], x['proto'], x['family'], x['state'], x['to'], x['forward']['verdict']] for x in p['records'])}))")
        _r = subprocess.run([_ipb, "netns", "exec", _ns, sys.executable, "-I", "-B", "-c", _code], capture_output=True,
                            text=True, timeout=120)
        _got = json.loads(_r.stdout) if _r.returncode == 0 and _r.stdout.strip() else {}
        check(_LIVE_DOCKER[0] + " (nft, iptables, net, nat) on Docker's recorded ruleset restored into a throwaway namespace with its bridges",
              _got.get("s") == ["ok", "ok", "ok", "ok"] and _got.get("b") == ["br-29d54082ffac", "docker0"],
              f"{_r.returncode} {_r.stdout[-400:]} {_r.stderr[-400:]}")
        check(_LIVE_DOCKER[1] + " (8080 allow past the DOCKER-USER 8080 drop, 9000 deny, 9001/9002/5353 allow, 5432 not published)",
              _got.get("v") == [[5353, "udp", 4, "yes", [["172.17.0.4", 53]], "allow"], [8080, "tcp", 4, "yes", [["172.17.0.2", 80]], "allow"],
                                [9000, "tcp", 4, "yes", [["172.19.0.2", 9000]], "deny"], [9001, "tcp", 4, "yes", [["172.19.0.2", 9001]], "allow"],
                                [9002, "tcp", 4, "yes", [["172.19.0.2", 9002]], "allow"]], f"{_got}")
        check(_LIVE_DOCKER[2] + ": the namespace ruleset is byte-identical", _hash(_ns) == _ns_before)
    finally:
        subprocess.run([_ipb, "netns", "del", _ns], timeout=60)
    check(_LIVE_DOCKER[3] + " by the whole test", _hash() == _main_before)
else:
    if LINUX and os.geteuid() != 0:
        check("live docker: as a normal user the container config is unchecked, never ok",
              tool.read_docker_config()["status"] == "unchecked")
    for _n in _LIVE_DOCKER:
        skip(_n + (" (needs root, ip, nft, iptables-nft-restore and ip6tables-nft-restore)" if LINUX else " (Linux)"))

print("Findings: HEA001-007, the floor and the exit")
_L = tool.make_listener
def _fd(m, ls=(), net=None, containers=(), status="ok", alive=lambda c: True, wiped=False):
    ls = [dict(x) for x in ls]
    net = _net() if net is None else net
    tool.judge_listeners(ls, m, net=net)
    pub = tool.judge_published(m, net, ls) if m is not None else {"status": "unchecked", "records": [], "note": ""}
    cfg = {"status": status, "containers": list(containers), "note": ""}
    tool.attach_docker(ls, pub, cfg)
    return tool.reconcile(ls, m, net, pub, cfg, wiped=wiped, alive=alive)
def _ids(res):
    return sorted((f["id"], f["port"], f["proto"], tuple(f["families"])) for f in res["findings"])
def _empty():
    return tool.build_model(tool.parse_nft_json(_nft()))
_S22 = _L("tcp", 4, "0.0.0.0", 22, 0, 1)
_r = _fd(_inet(), [_S22])
check("HEA003 golden: a wildcard listener allowed only by the chain policy is HEA003 (medium), with the policy as evidence",
      _ids(_r) == [("HEA003", 22, "tcp", (4,))] and _r["findings"][0]["severity"] == "medium"
      and "policy" in _r["findings"][0]["exposed_by"][0] and _r["lost"] == [], str(_r))
_r = _fd(_empty(), [_S22])
check("HEA003: no base chain at all (no firewall) is HEA003 too, and says the kernel accepts",
      _ids(_r) == [("HEA003", 22, "tcp", (4,))] and "kernel accepts" in _r["findings"][0]["exposed_by"][0], str(_r))
check("HEA003: a rule that allows the port by name is not HEA003 (no finding at all)",
      _ids(_fd(_inet([_dport(22), _ACC], policy="drop"), [_S22])) == [])
check("HEA003: a specific-address listener other hosts can reach, allowed only by the policy, is HEA003",
      _ids(_fd(_inet(), [_L("tcp", 4, "192.0.2.10", 22, 0, 1)])) == [("HEA003", 22, "tcp", (4,))])
check("HEA003: a link-local listener allowed only by the policy is HEA003",
      _ids(_fd(_inet(), [_L("tcp", 6, "fe80::1", 2222, 0, 1)])) == [("HEA003", 2222, "tcp", (6,))])
check("HEA003: a loopback listener with route_localnet on is HEA003; with it off it is not",
      _ids(_fd(_inet(), [_L("tcp", 4, "127.0.0.1", 6379, 0, 1)], net=_net(localnet=True))) == [("HEA003", 6379, "tcp", (4,))]
      and _ids(_fd(_inet(), [_L("tcp", 4, "127.0.0.1", 6379, 0, 1)], net=_net(localnet=False))) == [])
check("HEA003: a catch-all accept (no port named) with policy drop is HEA003 like a policy accept",
      _ids(_fd(_inet([_ACC], policy="drop"), [_L("tcp", 4, "0.0.0.0", 6379, 0, 1)])) == [("HEA003", 6379, "tcp", (4,))])
check("HEA003: `meta l4proto tcp accept` names no port and is HEA003",
      _ids(_fd(_inet([_M({"meta": {"key": "l4proto"}}, "tcp"), _ACC], policy="drop"), [_L("tcp", 4, "0.0.0.0", 6379, 0, 1)]))
      == [("HEA003", 6379, "tcp", (4,))])
check("HEA003: `tcp dport 6379 accept` names the port and is not HEA003",
      _ids(_fd(_inet([_dport(6379), _ACC], policy="drop"), [_L("tcp", 4, "0.0.0.0", 6379, 0, 1)])) == [])
check("HEA003: a source-limited accept with no port is conditional, not HEA003",
      _ids(_fd(_inet([_SADDR, _ACC], policy="drop"), [_L("tcp", 4, "0.0.0.0", 6379, 0, 1)])) == [])
def _self_dnat(target, port=None, input_rules=(), policy="drop"):
    dn = {"addr": target} if port is None else {"addr": target, "port": port}
    return _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
                _R("ip", "n", "pre", _dport(8080), {"dnat": dn}),
                _T("inet", "host"), _C("inet", "host", "in", "input", policy),
                *(_R("inet", "host", "in", *r) for r in input_rules))
_CTDNAT = _M({"ct": {"key": "status"}}, "dnat")
_ms = _self_dnat("192.0.2.10", 22, input_rules=[[_CTDNAT, _ACC]])
_vs = tool.judge_forward(_ms, _net(fwd4=False), 4, "tcp", 8080, ("192.0.2.10", 22))
check("DNAT target: a DNAT to this host with forwarding off is judged on the input path (ct status dnat accept: allow), "
      "never 'forwarding is off'",
      _vs["verdict"] == "allow" and _vs.get("path") == "input" and "forwarding is off" not in " ".join(_vs["notes"]), str(_vs))
_rs = _fd(_ms, net=_net(fwd4=False))
check("DNAT target: that DNAT to this host is HEA001 (the translated packet reaches the app) and no message says forwarding is off",
      ("HEA001", 8080, "tcp", (4,)) in _ids(_rs) and not any("forwarding is off" in f["message"] for f in _rs["findings"]),
      str(_ids(_rs)))
_vd = tool.judge_forward(_self_dnat("192.0.2.10", 22), _net(), 4, "tcp", 8080, ("192.0.2.10", 22))
check("DNAT target: a DNAT to this host with input policy drop and no accept is deny on the input path (forward rules do "
      "not decide it)", _vd["verdict"] == "deny" and _vd.get("path") == "input", str(_vd))
_vl_on = tool.judge_forward(_self_dnat("127.0.0.1", 3000, policy="accept"), _net(localnet=True), 4, "tcp", 8080, ("127.0.0.1", 3000))
_vl_off = tool.judge_forward(_self_dnat("127.0.0.1", 3000, policy="accept"), _net(localnet=False), 4, "tcp", 8080, ("127.0.0.1", 3000))
_vl_unk = tool.judge_forward(_self_dnat("127.0.0.1", 3000, policy="accept"), dict(_net(), localnet=None), 4, "tcp", 8080, ("127.0.0.1", 3000))
check("DNAT target: a DNAT to 127.0.0.1 with route_localnet on is the input-path verdict; off is deny naming route_localnet; "
      "unreadable is unknown",
      _vl_on["verdict"] == "allow" and _vl_on.get("path") == "input"
      and _vl_off["verdict"] == "deny" and "route_localnet" in _vl_off["notes"][0] and _vl_unk["verdict"] == "unknown",
      f"{_vl_on} {_vl_off} {_vl_unk}")
_vn = tool.judge_forward(_ms, dict(_net(), local={4: None, 6: None}), 4, "tcp", 8080, ("192.0.2.10", 22))
check("DNAT target: with this host's addresses unreadable the DNAT target cannot be placed: unknown (HEA007), never a guess",
      _vn["verdict"] == "unknown" and "own addresses" in _vn["notes"][0], str(_vn))
_v6l = tool.judge_forward(_self_dnat("127.0.0.1", 3000), _net(), 6, "tcp", 8080, ("::1", 3000))
check("DNAT target: a DNAT to the IPv6 loopback address is unknown", _v6l["verdict"] == "unknown", str(_v6l))
_vfar = tool.judge_forward(_self_dnat("198.51.100.7", 80), _net(fwd4=False), 4, "tcp", 8080, ("198.51.100.7", 80))
check("DNAT target: a DNAT to another host still uses the forward path (forwarding off is deny there)",
      _vfar["verdict"] == "deny" and "forwarding is off" in _vfar["notes"][0] and _vfar.get("path") is None, str(_vfar))
_vfon = tool.judge_forward(_self_dnat("198.51.100.7", 80), _net(), 4, "tcp", 8080, ("198.51.100.7", 80))
_vnone = tool.judge_forward(_ms, _net(), 4, "tcp", 8080, None)
_vfam = tool.judge_forward(_ms, _net(), 4, "tcp", 8080, ("2001:db8::7", 80))
_tps = [v.get("target_path") for v in (_vfon, _vfar, _vs, _vl_off, _vl_unk, _v6l, _vnone, _vfam, _vn)]
check("DNAT target: where the target is, is named for the report: forward for another host (also with forwarding off), "
      "input for this host and a loopback target (route_localnet off or unreadable, and IPv6), none when wallgap cannot "
      "place it; the input-path marker stays only on the input-path judge",
      _tps == ["forward", "forward", "input", "input", "input", "input", None, None, None]
      and [v.get("path") for v in (_vfon, _vfar, _vl_off, _vl_unk, _v6l)] == [None] * 5 and _vs.get("path") == "input",
      str(_tps))
def _lodnat(*targets):
    return _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
                *(_R("ip", "n", "pre", *(_SADDR,) * (i < len(targets) - 1), _dport(3000), {"dnat": {"addr": a, "port": 3000}})
                  for i, a in enumerate(targets)),
                _T("inet", "host"), _C("inet", "host", "in", "input", "accept"))
_rlo = [_ids(_fd(_lodnat(*t), [_L("tcp", 6, "::", 3000, 0, 1, v6only=False)], net=_net(localnet=False)))
        for t in (("127.0.0.1",), ("127.0.0.1", "127.0.0.2"))]
check("DNAT target: a DNAT to a loopback address with route_localnet off (one target or two) changes nothing for a "
      "dual-stack listener on that port: HEA003 for IPv6 only, no HEA002",
      _rlo == [[("HEA003", 3000, "tcp", (6,))]] * 2, str(_rlo))
_mnh = _inet([_M(_P("ip6", "nexthdr"), "tcp"), _dport(22), _DROP])
_ml4 = _inet([_M({"meta": {"key": "l4proto"}}, "tcp"), _dport(22), _DROP])
check("ip6 nexthdr: `ip6 nexthdr tcp tcp dport 22 drop` is conditional for IPv6 (an extension header skips it); "
      "`meta l4proto tcp` stays exact (deny)",
      _v(_mnh, 22, family=6) == "conditional" and _v(_ml4, 22, family=6) == "deny", f"{_v(_mnh, 22, family=6)} {_v(_ml4, 22, family=6)}")
def _wpk(port, proto):
    return {"family": 4, "proto": proto, "dport": port, "orig_dport": port, "hook": "input", "dnat": False,
            "local": (_ipa.ip_address("192.0.2.10"),), "not_iif": frozenset(), "to_host": True, "daddr": None}
_mud = _inet([_M(_P("ip", "daddr"), "192.0.2.10"), _dport(137, "udp"), _DROP], [_M(_P("ip", "daddr"), "192.0.2.10"), _dport(137), _DROP])
_mfib = _inet([_M({"fib": {"flags": ["daddr"], "result": "type"}}, "local"), _dport(137, "udp"), _DROP],
              [_M({"fib": {"flags": ["daddr"], "result": "type"}}, "local"), _dport(137), _DROP])
check("UDP broadcast: `ip daddr <this host> udp dport 137 drop` and `fib daddr type local` are conditional for a wildcard UDP "
      "listener (broadcast and multicast pass them); the same rules on TCP stay deny",
      tool.judge(_mud, _wpk(137, "udp"))["verdict"] == "conditional" and tool.judge(_mud, _wpk(137, "tcp"))["verdict"] == "deny"
      and tool.judge(_mfib, _wpk(137, "udp"))["verdict"] == "conditional" and tool.judge(_mfib, _wpk(137, "tcp"))["verdict"] == "deny",
      str([tool.judge(m, _wpk(137, p))["verdict"] for m in (_mud, _mfib) for p in ("udp", "tcp")]))
_mrw = _mod(_T("ip", "raw"), _C("ip", "raw", "PRE", "prerouting", "accept", -300),
            _R("ip", "raw", "PRE", _dport(2222), {"notrack": None},
               {"mangle": {"key": {"payload": {"protocol": "tcp", "field": "dport"}}, "value": 22}}),
            _T("inet", "t"), _C("inet", "t", "c", "input", "accept"),
            _R("inet", "t", "c", _M({"ct": {"key": "state"}}, "untracked"), _ACC), _R("inet", "t", "c", _dport(22), _DROP))
_mrw_other = _mod(_T("ip", "raw"), _C("ip", "raw", "PRE", "prerouting", "accept", -300),
                  _R("ip", "raw", "PRE", _dport(2222), {"notrack": None},
                     {"mangle": {"key": {"payload": {"protocol": "tcp", "field": "dport"}}, "value": 25}}),
                  _T("inet", "t"), _C("inet", "t", "c", "input", "accept"), _R("inet", "t", "c", _dport(22), _DROP))
check("port rewrite: a raw-table rewrite of port 2222 into 22 makes 22 conditional (not deny); a rewrite into another "
      "port leaves 22 deny", _v(_mrw, 22) == "conditional" and _v(_mrw_other, 22) == "deny",
      f"{_v(_mrw, 22)} {_v(_mrw_other, 22)}")
_mrw_map = _mod(_T("ip", "raw"), _C("ip", "raw", "PRE", "prerouting", "accept", -300),
                _R("ip", "raw", "PRE", _dport(2222), {"notrack": None},
                   {"mangle": {"key": {"payload": {"protocol": "tcp", "field": "dport"}},
                               "value": {"map": {"key": {"numgen": {"mode": "inc", "mod": 2, "offset": 0}},
                                                 "data": {"set": [[0, 22], [1, 25]]}}}}}),
                _T("inet", "t"), _C("inet", "t", "c", "input", "accept"),
                _R("inet", "t", "c", _M({"ct": {"key": "state"}}, "untracked"), _ACC), _R("inet", "t", "c", _dport(22), _DROP))
check("port rewrite: a rewrite whose new port is not a literal (a map) makes 22 conditional, never deny",
      _v(_mrw_map, 22) == "conditional", _v(_mrw_map, 22))
_msp = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "pre", _dport(22), {"dnat": {"addr": "192.0.2.10", "port": 22}}),
            _T("inet", "host"), _C("inet", "host", "in", "input", "accept"))
_rsp = _fd(_msp, [_L("tcp", 4, "0.0.0.0", 22, 0, 1)], net=_net(fwd4=False))
check("DNAT target: a same-port DNAT to this host, input open only by the policy, keeps the listener's HEA003 "
      "(the translated packet goes up the input path)",
      ("HEA003", 22, "tcp", (4,)) in _ids(_rsp) and not any("forwarding is off" in f["message"] for f in _rsp["findings"]),
      str(_ids(_rsp)))
def _pdnat(*match):
    return _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
                _R("ip", "n", "pre", *match, _dport(6379), {"dnat": {"addr": "198.51.100.7", "port": 6379}}),
                _T("inet", "host"), _C("inet", "host", "in", "input", "accept"))
_rpd = _fd(_pdnat(_SADDR), [_L("tcp", 4, "0.0.0.0", 6379, 0, 1)])
_rfd = _fd(_pdnat(), [_L("tcp", 4, "0.0.0.0", 6379, 0, 1)])
check("HEA003: a listener whose port a partial DNAT covers (one source net) is still HEA003 for the other packets; "
      "a full DNAT leaves it to the forward path (no HEA003)",
      ("HEA003", 6379, "tcp", (4,)) in _ids(_rpd) and not any(i[0] == "HEA003" for i in _ids(_rfd)),
      f"{_ids(_rpd)} {_ids(_rfd)}")
_mps = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "pre", _SADDR, _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
            _T("inet", "host"), _C("inet", "host", "in", "input", "accept"))
_rps = _fd(_mps, [_L("tcp", 4, "0.0.0.0", 8080, 0, 1)])
check("HEA003: a partial DNAT to this host on another port leaves the listener HEA003 for the packets it does not "
      "translate (judged on their own verdict, not the translated packet's)",
      ("HEA003", 8080, "tcp", (4,)) in _ids(_rps), str(_ids(_rps)))
def _pdnat_plus(*items):
    return _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
                _R("ip", "n", "pre", _SADDR, _dport(6379), {"dnat": {"addr": "198.51.100.7", "port": 6379}}),
                _T("inet", "host"), _C("inet", "host", "in", "input", "accept"), *items)
_jun = tool.judge(_pdnat(_SADDR), _pk(6379))
_jlo = tool.judge(_pdnat_plus(_C("inet", "host", "early", "prerouting", "accept", -150),
                              _R("inet", "host", "early", _dport(6379), _DROP)), _pk(6379))
_jnt = tool.judge(_pdnat_plus(_T("ip", "raw"), _C("ip", "raw", "PRE", "prerouting", "accept", -300),
                              _R("ip", "raw", "PRE", _dport(6379), {"notrack": None})), _pk(6379))
check("judge: the untranslated verdict leaves out only the NAT rewrites: allow with a NAT rule alone, conditional when "
      "a hook wallgap does not model could drop the port or a notrack changes how the rules see it",
      _jun["verdict"] == "conditional" and _jun["untranslated_verdict"] == "allow"
      and _jlo["untranslated_verdict"] == "conditional" and _jnt["untranslated_verdict"] == "conditional",
      f"{_jun} {_jlo} {_jnt}")
_mca = _inet([_ACC], policy="drop")
_vca = tool.judge(_mca, _pk(6379))
_gone = dict(_vca, decided_by=[dict(e, rule=999999) if not e.get("policy") else e for e in _vca["decided_by"]])
check("HEA003: a catch-all accept is open (HEA003 basis); the same verdict whose rule cannot be found again, or no "
      "model, is not",
      tool._open_accept(_vca, _mca) is True and tool._open_accept(_gone, _mca) is False
      and tool._open_accept(_vca, None) is False, f"{_vca} {_gone}")
_L22 = _L("tcp", 4, "0.0.0.0", 22, 0, 1)
_L6379 = _L("tcp", 4, "0.0.0.0", 6379, 0, 1)
_mvmap = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"),
              _R("inet", "t", "c", {"vmap": {"key": _P("tcp", "dport"), "data": {"set": [[22, _ACC]]}}}))
_mjmp = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "ssh"),
             _R("inet", "t", "ssh", {"counter": {"packets": 0, "bytes": 0}}, _ACC), _R("inet", "t", "c", _dport(22), _J("ssh")))
_mctd = _inet([_M({"ct": {"key": "proto-dst", "dir": "original"}}, 6379), _ACC], policy="drop")
check("HEA003: an accept in a verdict map (`tcp dport vmap { 22 : accept }`) names the port: no HEA003",
      _v(_mvmap, 22) == "allow" and _ids(_fd(_mvmap, [_L22])) == [], str(_ids(_fd(_mvmap, [_L22]))))
check("HEA003: an accept in a chain reached by `tcp dport 22 jump ssh` names the port through the jump: no HEA003",
      _v(_mjmp, 22) == "allow" and _ids(_fd(_mjmp, [_L22])) == [], str(_ids(_fd(_mjmp, [_L22]))))
check("HEA003: `ct original proto-dst 6379 accept` names the port: no HEA003",
      _ids(_fd(_mctd, [_L6379])) == [], str(_ids(_fd(_mctd, [_L6379]))))
_mmp = _lg(*_flt("-A INPUT -p tcp -m multiport --ports 6379 -j ACCEPT", policy="DROP"))
_mod_ct = _lg(*_flt("-A INPUT -p tcp -m conntrack --ctstate NEW --ctorigdstport 6379 -j ACCEPT", policy="DROP"))
check("HEA003: iptables `-m multiport --ports 6379` and `--ctorigdstport 6379` accepts name the port: no HEA003",
      _ids(_fd(_mmp, [_L6379])) == [] and _ids(_fd(_mod_ct, [_L6379])) == [],
      f"{_ids(_fd(_mmp, [_L6379]))} {_ids(_fd(_mod_ct, [_L6379]))}")
_mall = _lg(*_flt("-A INPUT -j allow_all", "-A allow_all -j ACCEPT", policy="DROP", chains=("allow_all",)))
check("HEA003: a catch-all accept in a chain reached by a plain jump (`-A INPUT -j allow_all`, `-A allow_all -j ACCEPT`) "
      "is HEA003", _ids(_fd(_mall, [_L6379])) == [("HEA003", 6379, "tcp", (4,))], str(_ids(_fd(_mall, [_L6379]))))
_mufw = _kernel(UFW_SAVE4.replace("-A ufw-user-input -p tcp -m multiport --dports 80,443 -j ACCEPT" + NL,
                                  "-A ufw-user-input -p tcp -m multiport --dports 80,443 -j ACCEPT" + NL
                                  + "-A ufw-user-input -j ACCEPT" + NL))
_rufw = _fd(_mufw, [_L("tcp", 4, "0.0.0.0", 3306, 0, 1), _L22])
check("HEA003: a catch-all accept added to the recorded ufw chain ufw-user-input (two plain jumps below INPUT) is "
      "HEA003; the port that chain allows by name (22) is not",
      ("HEA003", 3306, "tcp", (4,)) in _ids(_rufw) and not any(i[:2] == ("HEA003", 22) for i in _ids(_rufw)),
      str(_ids(_rufw)))
_ZN = ("inet", "z")
_mzone = _mod(_T(*_ZN), _C(*_ZN, "zin", "input", "accept"), _C(*_ZN, "zones"), _C(*_ZN, "zone_a"), _C(*_ZN, "zone_a_allow"),
              _R(*_ZN, "zin", _cs(["established", "related"]), _ACC), _R(*_ZN, "zin", _ii("iifname", "lo"), _ACC),
              _R(*_ZN, "zin", _J("zones")), _R(*_ZN, "zin", {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}),
              _R(*_ZN, "zones", _J("zone_a", "goto")), _R(*_ZN, "zone_a", _J("zone_a_allow")), _R(*_ZN, "zone_a", _ACC))
check("HEA003: a zone-style layout (a goto from a zones chain into a chain that ends in a plain accept; synthetic "
      "ruleset) is HEA003", _ids(_fd(_mzone, [_L6379])) == [("HEA003", 6379, "tcp", (4,))], str(_ids(_fd(_mzone, [_L6379]))))
_ML4 = {"meta": {"key": "l4proto"}}
_ml4v = _inet([{"vmap": {"key": _ML4, "data": {"set": [["tcp", _ACC]]}}}], policy="drop")
check("HEA003: `meta l4proto vmap { tcp : accept }` names no port and is HEA003",
      _v(_ml4v, 6379) == "allow" and _ids(_fd(_ml4v, [_L6379])) == [("HEA003", 6379, "tcp", (4,))],
      str(_ids(_fd(_ml4v, [_L6379]))))
def _l4jump(data, *more):
    return _mod(_T("inet", "t"), *more, _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "tcp_in"),
                _R("inet", "t", "tcp_in", _ACC), _R("inet", "t", "c", {"vmap": {"key": _ML4, "data": data}}))
_PROTOS = {"map": {"family": "inet", "table": "t", "name": "protos", "type": "inet_proto", "map": "verdict", "handle": 4,
                   "elem": [["tcp", _J("tcp_in")]]}}
_rvj = [_ids(_fd(_l4jump({"set": [["tcp", _J("tcp_in")]]}), [_L6379])), _ids(_fd(_l4jump("@protos", _PROTOS), [_L6379]))]
check("HEA003: an accept in a chain that a verdict map keyed on the protocol jumps to (anonymous or named map) is HEA003",
      _rvj == [[("HEA003", 6379, "tcp", (4,))]] * 2, str(_rvj))
def _mixc(*first):
    return _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "x"), _R("inet", "t", "x", _ACC),
                _R("inet", "t", "c", *first), _R("inet", "t", "c", _J("x")))
_mmx = [_mixc(_dport(22), _J("x")), _mixc({"vmap": {"key": _P("tcp", "dport"), "data": {"set": [[22, _J("x")]]}}}),
        _lg(*_flt("-A INPUT -p tcp --dport 22 -j x", "-A INPUT -j x", "-A x -j ACCEPT", policy="DROP", chains=("x",)))]
_rmx = [_ids(_fd(m, [_L22, _L6379])) for m in _mmx]
check("HEA003: an accept in chain x that `tcp dport 22 jump x` and a plain `jump x` both enter (nft jump, verdict map, "
      "iptables -j): 22 takes the port-named jump (no HEA003), 6379 only the plain one (HEA003)",
      [(_v(m, 22), _v(m, 6379)) for m in _mmx] == [("allow", "allow")] * 3 and _rmx == [[("HEA003", 6379, "tcp", (4,))]] * 3,
      str(_rmx))
_mgo = _lg(*_flt("-A INPUT -p tcp --dport 22 -g x", "-A INPUT -j x", "-A x -j ACCEPT", policy="DROP", chains=("x",)))
check("HEA003: a port named by an iptables goto (`-p tcp --dport 22 -g x`) next to a plain `-j x`: no HEA003 on 22, "
      "HEA003 on 6379", _ids(_fd(_mgo, [_L22, _L6379])) == [("HEA003", 6379, "tcp", (4,))], str(_ids(_fd(_mgo, [_L22, _L6379]))))
_m2l = [_mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "a"), _C("inet", "t", "b"),
             _R("inet", "t", "b", _ACC), _R("inet", "t", "a", _J("b")), _R("inet", "t", "c", _dport(22), _J("a"))),
        _lg(*_flt("-A INPUT -p tcp --dport 22 -j a", "-A a -j b", "-A b -j ACCEPT", policy="DROP", chains=("a", "b")))]
check("HEA003: a port named two chains up (`tcp dport 22 jump a`, `a: jump b`, `b: accept`, and the iptables form) still "
      "names the port: no HEA003",
      [_v(m, 22) for m in _m2l] == ["allow"] * 2 and [_ids(_fd(m, [_L22])) for m in _m2l] == [[]] * 2,
      str([_ids(_fd(m, [_L22])) for m in _m2l]))
_L53 = _L("tcp", 4, "0.0.0.0", 53, 0, 1)
_mng = [_lg(*_flt("-A INPUT -j svc", "-A svc -p tcp -m tcp ! --dport 22 -j RETURN", "-A svc -j ACCEPT", policy="DROP",
                  chains=("svc",))),
        _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "svc"),
             _R("inet", "t", "svc", _dport({"set": [22, 443]}, op="!="), _DROP), _R("inet", "t", "svc", _ACC),
             _R("inet", "t", "c", _J("svc"))),
        _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "x"), _R("inet", "t", "x", _ACC),
             _R("inet", "t", "c", _dport(22, op="!="), {"return": None}), _R("inet", "t", "c", _J("x"))),
        _lg(*_flt("-A INPUT -j a", "-A a -p tcp -m tcp ! --dport 22 -j DROP", "-A a -j b", "-A b -j ACCEPT",
                  policy="DROP", chains=("a", "b"))),
        _lg(*_flt("-A INPUT -p tcp -m tcp ! --dport 22 -j DROP", "-A INPUT -j ACCEPT", policy="DROP"))]
_rng = [(_v(m, 22), _v(m, 6379), _ids(_fd(m, [_L22, _L6379]))) for m in _mng]
check("HEA003: none for a port that an earlier rule on its path lets by with a negated port match, every other port "
      "going away there (`! --dport 22 -j RETURN` in a chain INPUT jumps to, `tcp dport != { 22, 443 } drop`, "
      "`tcp dport != 22 return` before a jump, two chains deep, and in INPUT itself)",
      _rng == [("allow", "deny", [])] * 5, str(_rng))
def _nk(*rules, chains=()):
    return _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), *(_C("inet", "t", n) for n in chains),
                *(_R("inet", "t", *r) for r in rules))
_mnk = [(_nk(("c", _dport(23), _DROP), ("c", _ACC)), [_L6379]),
        (_nk(("log", _CNT), ("c", _dport(22, op="!="), _J("log")), ("c", _ACC), chains=("log",)), [_L22, _L6379]),
        (_nk(("c", _dport(53, proto="udp", op="!="), _DROP), ("c", _ACC)), [_L53, _L6379]),
        (_nk(("c", _M({"meta": {"key": "l4proto"}}, "udp"), _M(_P("th", "dport"), 53, op="!="), _DROP), ("c", _ACC)), [_L53]),
        (_lg(*_flt("-A INPUT -p udp -m udp ! --dport 53 -j DROP", "-A INPUT -j ACCEPT", policy="DROP")), [_L53])]
_rnk = [[i[:2] for i in _ids(_fd(m, ls))] for m, ls in _mnk]
check("HEA003: a negated port match names no port when its rule comes back or misses the packet for another reason: "
      "a plain blacklist (`tcp dport 23 drop`, then accept) on 6379, `tcp dport != 22 jump log` (the chain comes back) "
      "on 22 and 6379, and a UDP-only negated match (`udp dport != 53 drop`, `meta l4proto udp th dport != 53 drop`, "
      "`-p udp ! --dport 53 -j DROP`) on TCP 53 and 6379 stay HEA003",
      _rnk == [[("HEA003", 6379)], [("HEA003", 22), ("HEA003", 6379)], [("HEA003", 53), ("HEA003", 6379)],
               [("HEA003", 53)], [("HEA003", 53)]], str(_rnk))
_IIF = {"meta": {"key": "iifname"}}
_msp = [_nk(("c", _M(_IIF, "eth1"), _dport(22, op="!="), _DROP), ("c", _ACC)),
        _lg(*_flt("-A INPUT -i eth1 -p tcp -m tcp ! --dport 22 -j DROP", "-A INPUT -j ACCEPT", policy="DROP")),
        _nk(("c", _M(_P("ip", "saddr"), {"prefix": {"addr": "10.0.0.0", "len": 8}}, op="!="), _dport(22, op="!="),
             _DROP), ("c", _ACC)),
        _lg(*_flt("-A INPUT ! -s 10.0.0.0/8 -p tcp -m tcp ! --dport 22 -j DROP", "-A INPUT -j ACCEPT", policy="DROP")),
        _lg(*_flt("-A INPUT -p tcp -m multiport ! --ports 22 -j DROP", "-A INPUT -j ACCEPT", policy="DROP")),
        _nk(("c", _dport({"range": [1, 1023]}), _dport(22, op="!="), _DROP), ("c", _ACC)),
        _lg(*_flt("-A INPUT -p tcp -m multiport --dports 1:1023 -m tcp ! --dport 22 -j DROP", "-A INPUT -j ACCEPT",
                  policy="DROP")),
        _nk(("c", _M({"meta": {"key": "nosuchkey"}}, 1), _dport(22, op="!="), _DROP), ("c", _ACC))]
_rsp = [("HEA003", 22) in [i[:2] for i in _ids(_fd(m, [_L22]))] for m in _msp]
check("HEA003: a negated port match spares no port when another match of its rule only may hold or cannot be read, "
      "or the rule has an either-port or a second port match (`iifname \"eth1\" tcp dport != 22 drop`, "
      "`-i eth1 ! --dport 22 -j DROP`, `ip saddr != 10.0.0.0/8` and `! -s 10.0.0.0/8` with `dport != 22`, "
      "`-m multiport ! --ports 22`, `tcp dport 1-1023 tcp dport != 22 drop` and its iptables form, an unreadable match, "
      "each before a catch-all accept): HEA003 on 22",
      _rsp == [True] * 8, str(_rsp))
_mkp = [_nk(("c", _M(_IIF, "lo", op="!="), _dport(22, op="!="), _DROP), ("c", _ACC)),
        _nk(("c", _M({"ct": {"key": "state"}}, "new"), _dport(22, op="!="), _DROP), ("c", _ACC)),
        _lg(*_flt("-A INPUT -p tcp -m conntrack --ctstate NEW -m tcp ! --dport 22 -j DROP", "-A INPUT -j ACCEPT",
                  policy="DROP")),
        _nk(("c", _M({"meta": {"key": "l4proto"}}, "tcp"), _dport(22, op="!="), _DROP), ("c", _ACC))]
_rkp = [(_v(m, 22), _ids(_fd(m, [_L22]))) for m in _mkp]
check("HEA003: a negated port match still names its port when every other match of the rule surely holds "
      "(`iifname != \"lo\"`, `ct state new` in nft and iptables, `meta l4proto tcp`, each with `dport != 22` before a "
      "catch-all accept): no HEA003 on 22",
      _rkp == [("allow", [])] * 4, str(_rkp))
_mtw = _nk(("x", _ACC), ("c", _M(_P("ip", "saddr"), {"prefix": {"addr": "10.0.0.0", "len": 8}}), _dport(6379), _J("x")),
           ("c", _J("x")), chains=("x",))
check("HEA003: an accept that both a port-named jump that may not match (`ip saddr 10.0.0.0/8 tcp dport 6379 jump x`) "
      "and a plain `jump x` reach is HEA003: the plain path opens the port to every other source",
      _v(_mtw, 6379) == "allow" and _ids(_fd(_mtw, [_L6379])) == [("HEA003", 6379, "tcp", (4,))],
      str(_ids(_fd(_mtw, [_L6379]))))
_SAD8 = [f"-A INPUT -s 198.51.100.{n} -j ACCEPT" for n in range(1, 9)]
_mcut = [_lg(*_flt(*_SAD8[:7])), _lg(*_flt(*_SAD8)), _lg(*_flt(*_SAD8, "-A INPUT -j ACCEPT", policy="DROP"))]
_rcut = [(_v(m, 6379), len(tool.judge(m, _pk(6379))["decided_by"]), _ids(_fd(m, [_L6379]))) for m in _mcut]
check("HEA003: an allow resting on exactly eight deciding entries, none left out (seven source-limited accepts and the "
      "policy accept), is HEA003; with nine (eight such accepts and the policy, or a catch-all accept) one was left out "
      "of the list, so there is none",
      _rcut == [("allow", 8, [("HEA003", 6379, "tcp", (4,))]), ("allow", 8, []), ("allow", 8, [])], str(_rcut))
_m443 =_lg(*_flt(*[f"-A INPUT -s 198.51.100.{n} -j ACCEPT" for n in range(1, 9)], "-A INPUT -p tcp --dport 443 -j ACCEPT",
                  policy="DROP"))
_m9p = _mod(*[x for n in range(9) for x in (_T("inet", f"t{n}"), _C("inet", f"t{n}", "c", "input", "drop" if n == 8 else "accept"))],
            _R("inet", "t8", "c", _dport(443), _ACC))
_r443 = [_ids(_fd(m, [_L("tcp", 4, "0.0.0.0", 443, 0, 1)])) for m in (_m443, _m9p)]
check("HEA003: an allow resting on more deciding entries than the eight a verdict lists (one left out may be the rule "
      "that names the port) is no HEA003: eight source-limited accepts before `--dport 443 -j ACCEPT`, or eight "
      "policy-accept chains before a chain that names 443",
      [_v(m, 443) for m in (_m443, _m9p)] == ["allow"] * 2 and _r443 == [[], []], str(_r443))
_deep = 0
for _n in range(5000):
    _deep = [_deep]
_mdp = _inet([_M({"meta": {"key": "mark"}}, 1), _ACC])
_vdp = tool.judge(_mdp, _pk(6379))
_mdp["chains"][("inet", "t", "c")]["rules"][0]["expr"][0]["match"]["right"] = _deep
def _oa_safe(v, m):
    try:
        return tool._open_accept(v, m)
    except RecursionError:
        return "RecursionError"
check("HEA003: a deciding rule nested too deeply to read again is no catch-all (no finding, no crash)",
      _vdp["verdict"] == "allow" and _oa_safe(_vdp, _mdp) is False, f"{_vdp['verdict']} {_oa_safe(_vdp, _mdp)}")
check("HEA003: a verdict map counts as naming the port when its key reads one or cannot be read, not when it reads only "
      "the protocol",
      tool._names_port({"expr": [{"vmap": {"key": "oops", "data": {"set": [["tcp", _ACC]]}}}]}) is True
      and tool._names_port({"expr": [{"vmap": {"key": _P("tcp", "dport"), "data": {"set": [[22, _ACC]]}}}]}) is True
      and tool._names_port({"expr": [{"vmap": {"key": _ML4, "data": {"set": [["tcp", _ACC]]}}}]}) is False)
_RAWTH = {"payload": {"base": "th", "offset": 16, "len": 16}}
_mraw = _inet([_M({"&": [_RAWTH, 0xfff0]}, 16), _ACC])
check("HEA003: an accept on a masked raw payload (`@th,16,16 & 0xfff0 == 16`, it may be the port) names the port: "
      "no HEA003", _v(_mraw, 22) == "allow" and _ids(_fd(_mraw, [_L22])) == [], str(_ids(_fd(_mraw, [_L22]))))
check("HEA003: a rule wallgap cannot read counts as naming the port (a catch-all is never guessed)",
      tool._names_port({"handle": 5, "comment": None, "expr": None}) is True)
_lo6 = _L("tcp", 6, "::1", 5432, 0, 1)
_r6a = _fd(_inet(), [_lo6], net=_net(localnet=True))
_r6b = _fd(_inet([_dport(5432), _ACC], policy="drop"), [_lo6], net=_net(localnet=True))
check("HEA003: an IPv6 loopback listener ([::1]) is never reachable, whatever route_localnet says: no HEA003; an explicit "
      "allow is HEA006 naming the IPv6 loopback address",
      _ids(_r6a) == [] and _ids(_r6b) == [("HEA006", 5432, "tcp", (6,))]
      and "IPv6 loopback address" in _r6b["findings"][0]["message"], f"{_ids(_r6a)} {_ids(_r6b)}")
_rln = _fd(_inet(), [_L("tcp", 4, "127.0.0.1", 6379, 0, 1)], net=dict(_net(), localnet=None))
check("HEA003: route_localnet unreadable: a loopback listener open by policy is lost sight, not HEA003",
      _ids(_rln) == [] and "route_localnet unreadable, so HEA003 is undecided for loopback listeners" in _rln["lost"],
      str(_rln))
_m3000 = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
              _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
              _T("inet", "host"), _C("inet", "host", "in", "input", "accept"),
              _R("inet", "host", "in", _M({"ct": {"key": "status"}}, "dnat"), _ACC), _R("inet", "host", "in", _dport(3000), _DROP))
_r3000 = _fd(_m3000, [_L("tcp", 4, "0.0.0.0", 3000, 0, 1)], net=_net(fwd4=False))
_h3000 = [f for f in _r3000["findings"] if f["id"] == "HEA001"]
check("HEA001: a DNAT 8080 -> this host's port 3000 that the input rules drop directly, let in by ct status dnat: HEA001 on "
      "8080 naming port 3000",
      [(f["port"]) for f in _h3000] == [8080] and "(port 3000)" in _h3000[0]["message"], str(_ids(_r3000)))
_mmis = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
             _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
             _T("inet", "host"), _C("inet", "host", "in", "input", "accept"))
_rmis = _fd(_mmis, [_L("tcp", 4, "0.0.0.0", 8080, 0, 1), _L("tcp", 4, "0.0.0.0", 3000, 0, 1)], net=_net(fwd4=False))
check("HEA003: a full DNAT 8080 -> this host's port 3000 puts HEA003 on the 3000 listener that is reached, never on the "
      "8080 listener that gets no outside packet",
      _ids(_rmis) == [("HEA003", 3000, "tcp", (4,))], str(_ids(_rmis)))
_CTO = {"ct": {"key": "proto-dst", "dir": "original"}}
_n4 = _net(fwd4=False)
_mog = _self_dnat("192.0.2.10", 3000, input_rules=[[_M(_CTO, 8080), _ACC]])
_mos = _self_dnat("192.0.2.10", 3000, input_rules=[[_M(_CTO, {"set": [8443, 8080]}), _ACC]])
_fog = [(tool.judge_forward(m, _n4, 4, "tcp", 8080, ("192.0.2.10", 3000))["verdict"],
         tool.probe_input(m, _n4, (4,), "tcp", 3000)[4]["rules_verdict"], _ids(_fd(m, net=_n4))) for m in (_mog, _mos)]
check("HEA001: none for a DNAT 8080 -> this host's port 3000 when only `ct original proto-dst 8080` (alone or in a set) "
      "lets the translated packet in, though port 3000 is denied directly",
      _fog == [("allow", "deny", []), ("allow", "deny", [])], str(_fog))
def _ipt_dn(*lines):
    m = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
             _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}))
    return _lg(*_flt(*lines, policy="DROP"), model=m)
_mio = _ipt_dn("-A INPUT -p tcp -m conntrack --ctorigdstport 8080 -j ACCEPT")
_rio = (tool.probe_input(_mio, _n4, (4,), "tcp", 3000)[4]["rules_verdict"], _ids(_fd(_mio, net=_n4)))
check("HEA001: none for a DNAT 8080 -> this host's port 3000 when only iptables `--ctorigdstport 8080` lets the "
      "translated packet in", _rio == ("deny", []), str(_rio))
_mfwl = _self_dnat("192.0.2.10", 3000, input_rules=[[_dport(8080), _ACC], [_CTDNAT, _ACC], [_dport(3000), _DROP]])
_rfwl = [f for f in _fd(_mfwl, net=_n4)["findings"] if f["id"] == "HEA001"]
check("HEA001: kept for a planted DNAT behind a generic `ct status dnat accept` (tcp dport 8080 accept, ct status dnat "
      "accept, tcp dport 3000 drop)", [f["port"] for f in _rfwl] == [8080] and "(port 3000)" in _rfwl[0]["message"], str(_rfwl))
_mmx2 = _self_dnat("192.0.2.10", 3000, input_rules=[[_SADDR, _M(_CTO, 8080), _ACC], [_CTDNAT, _ACC]])
check("HEA001: kept when one of the rules that let the translated packet in does not name the published port",
      ("HEA001", 8080, "tcp", (4,)) in _ids(_fd(_mmx2, net=_n4)), str(_ids(_fd(_mmx2, net=_n4))))
_mrg = _self_dnat("192.0.2.10", 3000, input_rules=[[_M(_CTO, 8080, op=">="), _ACC]])
_mir = _ipt_dn("-A INPUT -p tcp -m conntrack --ctorigdstport 8000:9000 -j ACCEPT")
_rrg = [_ids(_fd(m, net=_n4)) for m in (_mrg, _mir)]
check("HEA001: kept when the rule names a range of original ports (`ct original proto-dst >= 8080`, "
      "`--ctorigdstport 8000:9000`)", _rrg == [[("HEA001", 8080, "tcp", (4,))]] * 2, str(_rrg))
_mtr = _self_dnat("192.0.2.10", 3000, input_rules=[[_SADDR, _M(_CTO, 8080), _ACC]] * 8 + [[_CTDNAT, _ACC]])
_vtr = tool.judge_forward(_mtr, _n4, 4, "tcp", 8080, ("192.0.2.10", 3000))
check("HEA001: kept when more rules let the translated packet in than the verdict lists",
      _vtr["verdict"] == "allow" and len(_vtr["decided_by"]) == tool.ENTRIES_SHOWN
      and ("HEA001", 8080, "tcp", (4,)) in _ids(_fd(_mtr, net=_n4)), f"{_vtr} {_ids(_fd(_mtr, net=_n4))}")
_mtx = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
            _T("inet", "host"), _C("inet", "host", "in", "input", "drop"), _C("inet", "host", "app"),
            *[_R("inet", "host", "app", _M(_P("ip", "saddr"), f"198.51.100.{n}"), _M(_CTO, 8080), _ACC) for n in range(1, 9)],
            _R("inet", "host", "app", _CTDNAT, _ACC), _R("inet", "host", "in", _M(_CTO, 8080), _J("app")))
check("HEA001: kept when the chain that `ct original proto-dst 8080 jump app` enters holds more rules that let the "
      "translated packet in than the verdict lists",
      [f["message"].endswith("(port 3000)") for f in _fd(_mtx, net=_n4)["findings"] if f["id"] == "HEA001"] == [True],
      str(_ids(_fd(_mtx, net=_n4))))
_mvmo =_self_dnat("192.0.2.10", 3000, input_rules=[[{"vmap": {"key": _CTO, "data": {"set": [[8080, _ACC]]}}}]])
_mjo = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
            _T("inet", "host"), _C("inet", "host", "in", "input", "drop"), _C("inet", "host", "app"),
            _R("inet", "host", "app", _ACC), _R("inet", "host", "in", _M(_CTO, 8080), _J("app")))
_rvo = [[f["message"] for f in _fd(m, net=_n4)["findings"] if f["id"] == "HEA001"] for m in (_mvmo, _mjo)]
check("HEA001: kept when a verdict map keyed on `ct original proto-dst`, or `ct original proto-dst 8080 jump app` into "
      "a plain accept, lets the translated packet in",
      [len(x) for x in _rvo] == [1, 1] and all("(port 3000)" in x[0] for x in _rvo), str(_rvo))
_mpl = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "pre", _SADDR, _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 22}}),
            _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
            _T("inet", "host"), _C("inet", "host", "in", "input", "drop"), _R("inet", "host", "in", _M(_CTO, 8080), _ACC))
_rpl = [f for f in _fd(_mpl, net=_n4)["findings"] if f["id"] == "HEA001"]
check("HEA001: kept when the DNAT on the published port has several targets on this host, though only "
      "`ct original proto-dst 8080` lets them in", [f["port"] for f in _rpl] == [8080] and "(port 22)" in _rpl[0]["message"],
      str(_rpl))
_mav = _self_dnat("192.0.2.10", 3000, input_rules=[[_M({"ct": {"key": "status"}}, "dnat", op="!="), _dport(3000), _DROP],
                                                   [_ACC, _M(_CTO, 8080)]])
_rav = [f["message"] for f in _fd(_mav, net=_n4)["findings"] if f["id"] == "HEA001"]
check("HEA001: kept when `ct original proto-dst 8080` stands after the rule's accept (the accept takes every packet)",
      len(_rav) == 1 and "(port 3000)" in _rav[0], str(_rav))
_mhl = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
            _T("inet", "host"), _C("inet", "host", "in", "input", "drop"),
            {"rule": {"family": "inet", "table": "host", "chain": "in", "expr": [_M(_CTO, 8080), _ACC]}})
check("HEA001: kept when the rule that lets the translated packet in has no handle, so it cannot be found again",
      ("HEA001", 8080, "tcp", (4,)) in _ids(_fd(_mhl, net=_n4)), str(_ids(_fd(_mhl, net=_n4))))
def _ipt_rule(text):
    return {"ipt": tool.parse_ipt_rule(text.split(), {})}
_on = tool._names_origin
check("DNAT origin: only a positive `ct original proto-dst` or `--ctorigdstport` naming the published port alone, before "
      "the rule's verdict, names it",
      _on({"expr": [_M(_CTO, 8080), _ACC]}, 8080) and _on({"expr": [_M(_CTO, {"set": [8443, 8080]}), _ACC]}, 8080)
      and _on(_ipt_rule("-p tcp -m conntrack --ctorigdstport 8080 -j ACCEPT"), 8080)
      and not any(_on({"expr": [m, _ACC]}, 8080) for m in (
          _M(_CTO, 9090), _M(_CTO, 8080, op="!="), _M(_CTO, {"range": [8000, 9000]}),
          _M(_CTO, {"set": [{"range": [8000, 9000]}]}), _M(_CTO, "@ports"),
          _M({"ct": {"key": "proto-dst", "dir": "reply"}}, 8080), _M({"ct": {"key": "proto-dst"}}, 8080), _dport(8080)))
      and not any(_on(_ipt_rule(t), 8080) for t in (
          "-p tcp -m conntrack ! --ctorigdstport 8080 -j ACCEPT", "-p tcp -m conntrack --ctorigdstport 8000:9000 -j ACCEPT",
          "-p tcp -m tcp --dport 8080 -j ACCEPT"))
      and not _on({"expr": None}, 8080) and not _on({"expr": [_ACC, _M(_CTO, 8080)]}, 8080))
_vog = tool.judge_forward(_mog, _n4, 4, "tcp", 8080, ("192.0.2.10", 3000))
_gog = dict(_vog, decided_by=[dict(e, rule=999999) for e in _vog["decided_by"]])
_pog = dict(_vog, decided_by=_vog["decided_by"] + [dict(_vog["decided_by"][0], rule=None, policy=True, comment=None)])
_oa = tool._origin_accept
check("DNAT origin: every rule that lets the translated packet in must be found again and name the published port",
      _oa(_vog, _mog, 8080) is True and _oa(_vog, _mog, 9090) is False and _oa(_gog, _mog, 8080) is False
      and _oa(_pog, _mog, 8080) is False and _oa(dict(_vog, decided_by=[]), _mog, 8080) is False
      and _oa(_vog, None, 8080) is False, str(_vog))
def _two_in(*rules, origin=True):
    return _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
                _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
                *((_T("inet", "host"), _C("inet", "host", "in", "input", "drop"), _R("inet", "host", "in", _M(_CTO, 8080), _ACC))
                  if origin else ()),
                _T("inet", "f2b"), _C("inet", "f2b", "f2b-chain", "input", "accept", -1),
                *(_R("inet", "f2b", "f2b-chain", *r) for r in rules))
_CTNOT = _M({"ct": {"key": "status"}}, "dnat", op="!=")
_mpass = [_two_in([_dport(22), _SADDR, {"reject": None}]), _two_in(),
          _lg(*_flt(), model=_self_dnat("192.0.2.10", 3000, input_rules=[[_M(_CTO, 8080), _ACC]]))]
_mdeny = [_two_in([_CTNOT, _dport(3000), _DROP]), _two_in([_CTNOT, _SADDR, _dport(3000), _DROP]),
          _two_in([_CTNOT, _dport(3000), _DROP], origin=False)]
_rpass = [_ids(_fd(m, net=_n4)) for m in _mpass]
_rdeny = [[f["message"].endswith("(port 3000)") for f in _fd(m, net=_n4)["findings"] if f["id"] == "HEA001"] for m in _mdeny]
_vpa = tool.judge_forward(_mpass[0], _n4, 4, "tcp", 8080, ("192.0.2.10", 3000))
_ppa = dict(_vpa, decided_by=[e for e in _vpa["decided_by"] if e.get("policy")])
check("HEA001: none for a DNAT 8080 -> this host's port 3000 that only `ct original proto-dst 8080` lets in, when another "
      "input chain with policy accept denies nothing on port 3000 (a fail2ban-style chain, an empty chain, an empty "
      "iptables INPUT chain); kept when the chain whose policy lets the translated packet in denies port 3000 itself "
      "(`ct status != dnat tcp dport 3000 drop`, also for some sources only, and with no rule naming the original port)",
      _rpass == [[], [], []] and _rdeny == [[True]] * 3 and len(_ppa["decided_by"]) == 1
      and _oa(_ppa, _mpass[0], 8080, lambda key: True) is False
      and tool._passes_all(_mpass[0], _n4, ("inet", "f2b", "f2b-chain"), 4, "tcp", 3000) is True
      and tool._passes_all(_mpass[0], _n4, ("ip", "n", "pre"), 4, "tcp", 3000) is False, f"{_rpass} {_rdeny}")
_mst = [_self_dnat("192.0.2.10", 3000, input_rules=[[_CTDNAT, _M(_CTO, 8080), _ACC]]),
        _ipt_dn("-A INPUT -p tcp -m conntrack --ctstate DNAT --ctorigdstport 8080 -j ACCEPT")]
_mstm = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
             _R("ip", "n", "pre", _SADDR, _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
             _T("inet", "host"), _C("inet", "host", "in", "input", "drop"),
             _R("inet", "host", "in", _CTDNAT, _M(_CTO, 8080), _ACC))
_rst = [_ids(_fd(m, net=_n4)) for m in _mst]
_rstm = [f["message"] for f in _fd(_mstm, net=_n4)["findings"] if f["id"] == "HEA001"]
check("HEA001: none for a DNAT 8080 -> this host's port 3000 that every packet from another host takes, when the accept "
      "also asks for the translation (nft `ct status dnat ct original proto-dst 8080 accept`, iptables `--ctstate DNAT "
      "--ctorigdstport 8080`); kept when the DNAT translates only some packets, so the others meet the deny of 8080",
      _rst == [[], []] and len(_rstm) == 1 and "may forward" in _rstm[0], f"{_rst} {_rstm}")
_CTOC = {"set": [{"elem": {"val": 8080, "comment": "app"}}]}
check("DNAT origin: an anonymous-set element that nft prints with a comment (`{ 8080 comment \"app\" }`) and the `in` "
      "form name the published port too",
      _on({"expr": [_M(_CTO, _CTOC), _ACC]}, 8080) and _on({"expr": [_M(_CTO, {"set": [8443, 8080]}, op="in"), _ACC]}, 8080)
      and not _on({"expr": [_M(_CTO, {"set": [{"elem": {"val": 9090, "comment": "app"}}]}), _ACC]}, 8080)
      and _ids(_fd(_self_dnat("192.0.2.10", 3000, input_rules=[[_M(_CTO, _CTOC), _ACC]]), net=_n4)) == [])
check("DNAT origin: a match after an item wallgap cannot read, or after a NAT statement, does not name the port",
      not _on({"expr": ["oops", _M(_CTO, 8080), _ACC]}, 8080)
      and not _on({"expr": [{"dnat": {"addr": "192.0.2.10", "port": 3000}}, _M(_CTO, 8080), _ACC]}, 8080))
_mmt = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "pre", _SADDR, _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
            _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "172.17.0.1", "port": 3000}}),
            _T("inet", "host"), _C("inet", "host", "in", "input", "accept"))
_pmt = tool.judge_published(_mmt, _net(fwd4=False), [])
_rec_mt = next((r for r in _pmt["records"] if r["port"] == 8080 and r["family"] == 4), {"forward": {}, "to": []})
check("DNAT target: two DNAT targets, both this host's addresses, keep the input path on the combined record",
      len(_rec_mt["to"]) == 2 and _rec_mt["forward"].get("path") == "input", str(_rec_mt)[:300])
def _dnat_pair(a, b):
    m = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
             _R("ip", "n", "pre", _SADDR, _dport(8080), {"dnat": {"addr": a, "port": 3000}}),
             _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": b, "port": 3000}}),
             _T("inet", "host"), _C("inet", "host", "in", "input", "accept"))
    return next((r for r in tool.judge_published(m, _net(), [])["records"] if r["port"] == 8080 and r["family"] == 4),
                {"forward": {}, "to": []})
_rpm, _rff = _dnat_pair("192.0.2.10", "198.51.100.7"), _dnat_pair("198.51.100.7", "198.51.100.8")
check("DNAT target: several DNAT targets are placed for the report only when they share one place: this host and "
      "another host name none, two other hosts name forward, two of this host's addresses name input",
      len(_rpm["to"]) == 2 and _rpm["forward"].get("target_path") is None and len(_rff["to"]) == 2
      and _rff["forward"].get("target_path") == "forward" and _rec_mt["forward"].get("target_path") == "input",
      f"{_rpm['forward'].get('target_path')} {_rff['forward'].get('target_path')}")
_mcm = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "pre", _SADDR, _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 8080}}),
            _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "172.17.0.1", "port": 8080}}),
            _T("inet", "host"), _C("inet", "host", "in", "input", "drop"),
            *[_R("inet", "host", "in", _M(_P("ip", "saddr"), f"198.51.100.{n}"), _ACC) for n in range(1, 9)],
            _R("inet", "host", "in", _dport(8080), _ACC))
_rcm = _fd(_mcm, [_L("tcp", 4, "0.0.0.0", 8080, 0, 1)], net=_n4)
_pcm = tool.judge_published(_mcm, _n4, [])["records"]
check("HEA003: none for a listener that a DNAT with two targets on this host reaches, when more rules let the translated "
      "packet in than the verdict lists (the one left out names the port)",
      [(r["state"], len(r["to"]), r["forward"]["verdict"], r["forward"].get("path")) for r in _pcm] == [("yes", 2, "allow", "input")]
      and _ids(_rcm) == [], f"{_ids(_rcm)} {[(r['state'], r['forward']['verdict']) for r in _pcm]}")
_FIB_ANYIP = ("Local:\n  +-- 0.0.0.0/0 2 0 2\n     +-- 127.0.0.0/8 2 0 2\n        +-- 127.0.0.0/31 1 0 0\n"
              "           |-- 127.0.0.0\n              /8 host LOCAL\n           |-- 127.0.0.1\n              /32 host LOCAL\n"
              "     |-- 198.18.77.0\n        /24 host LOCAL\n     |-- 192.0.2.10\n        /32 host LOCAL\n")
_V6_ANYIP = ("00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 "
             "00000000 00000003 00000000 80200001       lo\n"
             "20010db8007700000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 "
             "00000400 00000001 00000000 80000001       lo\n"
             "20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 "
             "00000100 00000001 00000000 00000001     eth0\n")
check("netinfo: local ranges are `host LOCAL` leaves wider than /32 (fib_trie) and RTF_LOCAL routes (ipv6_route), "
      "loopback left out",
      tool.parse_fib_ranges(_FIB_ANYIP) == (_ipa.ip_network("198.18.77.0/24"),)
      and tool.parse_local_ranges6(_V6_ANYIP) == (_ipa.ip_network("2001:db8:77::/64"),)
      and tool.parse_fib_trie(_FIB_ANYIP)[0] == {_ipa.ip_address("192.0.2.10"), _ipa.ip_address("127.0.0.1")},
      f"{tool.parse_fib_ranges(_FIB_ANYIP)} {tool.parse_local_ranges6(_V6_ANYIP)}")
_nar = dict(_net(fwd4=False), local_ranges={4: (_ipa.ip_network("198.18.77.0/24"),), 6: ()})
_var = tool.judge_forward(_self_dnat("198.18.77.5", 3000, policy="accept"), _nar, 4, "tcp", 8080, ("198.18.77.5", 3000))
_vnr = tool.judge_forward(_self_dnat("198.18.77.5", 3000, policy="accept"), dict(_nar, local_ranges={4: None, 6: None}),
                          4, "tcp", 8080, ("198.18.77.5", 3000))
check("DNAT target: a target inside a local range (AnyIP) is judged on the input path, never 'forwarding is off'; local "
      "ranges unreadable give unknown",
      _var["verdict"] == "allow" and _var.get("path") == "input" and "forwarding is off" not in " ".join(_var["notes"])
      and _vnr["verdict"] == "unknown" and "local routes" in _vnr["notes"][0], f"{_var} {_vnr}")
check("netinfo: read_netinfo fills local_ranges from fib_trie (127.0.0.0/8 left out)",
      _ni["local_ranges"][4] == () and isinstance(_ni["local_ranges"][6], tuple), str(_ni.get("local_ranges")))
_FIB_POLICY = ("Id 100:\n  |-- 0.0.0.0\n     /0 host LOCAL\nMain:\n  +-- 0.0.0.0/0 3 0 6\n     |-- 0.0.0.0\n"
               "        /0 universe UNICAST\n     |-- 192.0.2.0\n        /24 link UNICAST\nLocal:\n  +-- 0.0.0.0/0 2 0 2\n"
               "     +-- 127.0.0.0/8 2 0 2\n        +-- 127.0.0.0/31 1 0 0\n           |-- 127.0.0.0\n              /8 host LOCAL\n"
               "           |-- 127.0.0.1\n              /32 host LOCAL\n        |-- 127.255.255.255\n           /32 link BROADCAST\n"
               "     +-- 192.0.0.0/5 2 0 2\n        +-- 192.0.2.0/24 2 0 2\n           |-- 192.0.2.10\n              /32 host LOCAL\n"
               "           |-- 192.0.2.255\n              /32 link BROADCAST\n        |-- 198.18.77.0\n           /24 host LOCAL\n")
_ID200 = "Id 200:\n  |-- 203.0.113.9\n     /32 host LOCAL\n"
_FIB_NOHDR = _FIB_ANYIP.replace("Local:\n", "")
_FIB_ODDHDR = _FIB_ANYIP.replace("Local:", "Table 7:")
_N_ANYIP, _N_ALL4 = _ipa.ip_network("198.18.77.0/24"), _ipa.ip_network("0.0.0.0/0")
check("netinfo: local ranges come only from the local and main tables of fib_trie; a policy table's `local 0.0.0.0/0` "
      "(TPROXY style) is kept apart",
      tool.parse_fib_ranges(_FIB_POLICY) == (_N_ANYIP,) and tool.parse_fib_ranges(_FIB_POLICY, policy=True) == (_N_ALL4,)
      and tool.parse_fib_ranges(_FIB_ANYIP.replace("Local:", "Main:")) == (_N_ANYIP,),
      f"{tool.parse_fib_ranges(_FIB_POLICY)} {tool.parse_fib_ranges(_FIB_POLICY, policy=True)}")
check("netinfo: a local range before any table header of fib_trie, or under a header wallgap does not know, makes the "
      "local ranges unknown (None), never empty; with no such range they stay empty",
      tool.parse_fib_ranges(_FIB_NOHDR) is None and tool.parse_fib_ranges(_FIB_ODDHDR) is None
      and tool.parse_fib_ranges(_FIB_ODDHDR, policy=True) is None and tool.parse_fib_ranges(FIB_TRIE.replace("Main:\n", "")) == (),
      f"{tool.parse_fib_ranges(_FIB_NOHDR)} {tool.parse_fib_ranges(_FIB_ODDHDR)}")
_FIB_NEGID = "Id -1294967296:\n  |-- 0.0.0.0\n     /0 host LOCAL\n" + _FIB_ANYIP
_FIB_ENDS = "Main:\n  |-- 198.18.77.0\n     /24 host LOCAL\nId 100:\n     /16 host LOCAL\n"
check("netinfo: a table header of fib_trie counts only at the start of a line and ends the leaf before it; `Id -N:` (a "
      "table id the kernel may print as a negative number) is another table's header",
      tool.parse_fib_ranges("Main:\n  |-- 198.18.77.0\n  Odd:\n     /24 host LOCAL\n") == (_N_ANYIP,)
      and tool.parse_fib_ranges(_FIB_ENDS) == (_N_ANYIP,) and tool.parse_fib_ranges(_FIB_ENDS, policy=True) == ()
      and tool.parse_fib_ranges(_FIB_NEGID) == (_N_ANYIP,) and tool.parse_fib_ranges(_FIB_NEGID, policy=True) == (_N_ALL4,),
      f"{tool.parse_fib_ranges(_FIB_NEGID)} {tool.parse_fib_ranges(_FIB_ENDS, policy=True)}")
_t4 = tool.parse_fib_trie(_FIB_POLICY + _ID200)
check("netinfo: a /32 host LOCAL that only a policy-routing table holds (Id N in fib_trie) is still this host's address "
      "and is listed as held only there; one under Main: alone (merged tables) or before any header is not, one under a "
      "header wallgap does not know is",
      _t4[0] == {_ipa.ip_address(a) for a in ("127.0.0.1", "192.0.2.10", "203.0.113.9")}
      and _t4[2] == {_ipa.ip_address("203.0.113.9")} and tool.parse_fib_trie(_FIB_ANYIP.replace("Local:", "Main:"))[2] == set()
      and tool.parse_fib_trie(_FIB_NOHDR)[2] == set()
      and tool.parse_fib_trie(_FIB_ODDHDR)[2] == {_ipa.ip_address("192.0.2.10"), _ipa.ip_address("127.0.0.1")}, str(_t4))
_nip = _netfiles(fib=_FIB_POLICY + _ID200)
_netfiles()
check("netinfo: read_netinfo takes the IPv4 local ranges from the local and main tables, keeps a policy table's apart "
      "and lists the addresses a policy-routing table alone holds",
      _nip["local_ranges"][4] == (_N_ANYIP,) and (_nip.get("local_ranges_other") or {}).get(4) == (_N_ALL4,)
      and (_nip.get("local_other") or {}).get(4) == (_ipa.ip_address("203.0.113.9"),)
      and _ipa.ip_address("203.0.113.9") in _nip["local"][4],
      str({k: _nip.get(k) for k in ("local", "local_ranges", "local_ranges_other", "local_other")}))
_nvrf = dict(_net(fwd4=False), local={4: _net()["local"][4] + (_ipa.ip_address("203.0.113.9"), _ipa.ip_address("198.18.77.5")),
                                      6: ()},
             local_other={4: (_ipa.ip_address("198.18.77.5"), _ipa.ip_address("203.0.113.9")), 6: ()},
             local_ranges={4: (_N_ANYIP,), 6: ()})
_vvrf = tool.judge_forward(_self_dnat("203.0.113.9", 3000, policy="accept"), _nvrf, 4, "tcp", 8080, ("203.0.113.9", 3000))
_vovl = tool.judge_forward(_self_dnat("198.18.77.5", 3000, policy="accept"), _nvrf, 4, "tcp", 8080, ("198.18.77.5", 3000))
check("DNAT target: a target that only a policy-routing table holds as a local address is unknown (HEA007), never the "
      "input path; inside a local range of the local or main table it stays on the input path",
      _vvrf["verdict"] == "unknown" and _vvrf.get("path") is None and "policy routing" in _vvrf["notes"][0]
      and _vovl["verdict"] == "allow" and _vovl.get("path") == "input", f"{_vvrf} {_vovl}")
_V6_POLICY = ("00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 "
              "00000400 00000001 00000000 80000001       lo\n" + _V6_ANYIP)
_r6p = tool.parse_local_ranges6(_V6_POLICY)
_n6p = dict(_net(), local_ranges={4: (), 6: _r6p})
_m6p = _self_dnat("127.0.0.1", 3000, policy="accept")
_v6p = tool.judge_forward(_m6p, _n6p, 6, "tcp", 8080, ("2001:db8:99::5", 80))
_v6a = tool.judge_forward(_m6p, _n6p, 6, "tcp", 8080, ("2001:db8:77::5", 80))
_v6o = tool.judge_forward(_m6p, _n6p, 6, "tcp", 8080, ("2001:db8::10", 22))
check("DNAT target: an IPv6 target that only a local route covers (a policy table's `local ::/0` or an AnyIP range; "
      "ipv6_route does not name the table) is unknown, never the input or forward path; this host's own IPv6 address "
      "stays on the input path",
      _ipa.ip_network("::/0") in _r6p and _v6p["verdict"] == "unknown" and _v6a["verdict"] == "unknown"
      and _v6p.get("path") is None and "routing table" in _v6p["notes"][0] and _v6o.get("path") == "input",
      f"{_v6p} {_v6a} {_v6o}")
_V6_HOST = ("20010db8000500000000000000000005 80 00000000000000000000000000000000 00 00000000000000000000000000000000 "
            "00000400 00000001 00000000 80000001       lo\n")
_r6h = tool.parse_local_ranges6(_V6_HOST + _V6_ANYIP)
_v6h = tool.judge_forward(_self_dnat("127.0.0.1", 3000, policy="accept"),
                          dict(_net(), forwarding={4: True, 6: False}, local_ranges={4: (), 6: _r6h}),
                          6, "tcp", 8080, ("2001:db8:5::5", 80))
check("DNAT target: an IPv6 target that only a /128 local route covers (not an address in if_inet6) is unknown, never "
      "'forwarding is off'; ::1 stays out of the local routes",
      _ipa.ip_network("2001:db8:5::5/128") in _r6h and _ipa.ip_network("::1/128") not in _r6h
      and _v6h["verdict"] == "unknown" and "forwarding is off" not in " ".join(_v6h["notes"]), f"{_r6h} {_v6h}")
_V6_OWN128 = ("20010db8000000000000000000000010 80 00000000000000000000000000000000 00 00000000000000000000000000000000 "
              "00000000 00000002 00000000 80200001     eth0\n")
_r6f = tool.parse_local_ranges6(_V6_OWN128 + _V6_ANYIP)
_v6f = tool.judge_forward(_mod(_T("inet", "f"), _C("inet", "f", "fwd", "forward", "accept")),
                          dict(_net(), local_ranges={4: (), 6: _r6f}), 6, "tcp", 8080, ("2001:db8:99::5", 80))
check("DNAT target: an IPv6 target outside every local route (this host's own /128 route, an AnyIP range) stays on the "
      "forward path: the forward rules decide it, never unknown",
      _ipa.ip_network("2001:db8::10/128") in _r6f and _v6f["verdict"] == "allow" and _v6f.get("path") is None, str(_v6f))
_npol = dict(_net(fwd4=False), local_ranges={4: (), 6: ()}, local_ranges_other={4: (_ipa.ip_network("198.51.100.0/24"),), 6: ()})
_mpol = _self_dnat("198.51.100.5", 3000, input_rules=[[_CTDNAT, _ACC]])
_vpol = tool.judge_forward(_mpol, _npol, 4, "tcp", 8080, ("198.51.100.5", 3000))
_vpon = tool.judge_forward(_mpol, dict(_npol, forwarding={4: True, 6: True}), 4, "tcp", 8080, ("198.51.100.5", 3000))
check("DNAT target: an IPv4 target inside a local range that only a policy-routing table holds is unknown with IP "
      "forwarding off, never a deny; with forwarding on it is judged on the forward path",
      _vpol["verdict"] == "unknown" and "policy-routing table" in _vpol["notes"][0]
      and _vpon["verdict"] == "allow" and _vpon.get("path") is None, f"{_vpol} {_vpon}")
_tpn = [v.get("target_path", "missing") for v in (_vnr, _vvrf, _v6p, _v6h, _vpol)]
check("DNAT target: a target wallgap cannot place names no place for the report: local routes unreadable, a local "
      "address only a policy-routing table holds, an IPv6 target only a local route covers, a policy table's range with "
      "IP forwarding off", _tpn == [None] * 5, str(_tpn))
_mfd = _mod(_T("inet", "f"), _C("inet", "f", "fwd", "forward", "drop"))
_vpfd, _vpfo = (tool.judge_forward(_mfd, dict(_npol, forwarding={4: True, 6: True}), 4, "tcp", 8080, (a, 3000))
                for a in ("198.51.100.5", "203.0.113.5"))
check("DNAT target: with IP forwarding on, a forward-path deny for a target inside a local range that only a "
      "policy-routing table holds reads conditional (a policy rule may deliver it here), never deny; outside that range "
      "it stays deny",
      _vpfd["verdict"] == "conditional" and "policy-routing table" in _vpfd["notes"][-1]
      and _vpfd.get("target_path") == "forward" and _vpfo["verdict"] == "deny", f"{_vpfd} {_vpfo}")
_nt6 = dict(_net(), routes={4: _net()["routes"][4],
                            6: [(_ipa.ip_network("::/0"), "wg0", 1024), (_ipa.ip_network("::/0"), "eth0", 1024),
                                (_ipa.ip_network("2001:db8::/64"), "eth0", 256), (_ipa.ip_network("2001:db8:1::/64"), "eth0", 256),
                                (_ipa.ip_network("2001:db8:2::/64"), "wg0", 256)]})
_nm6 = dict(_net(), routes={4: _net()["routes"][4],
                            6: [(_ipa.ip_network("::/0"), "wg0", 1024), (_ipa.ip_network("::/0"), "eth0", 100)]})
_mo6 = _mod(_T("inet", "f"), _C("inet", "f", "fwd", "forward", "drop"),
            _R("inet", "f", "fwd", _M({"meta": {"key": "oifname"}}, "eth0"), _ACC))
_nb6 = dict(_net(), routes={4: _net()["routes"][4],
                            6: [(_ipa.ip_network("::/0"), "wg0", 256), (_ipa.ip_network("2001:db8::/64"), "eth0", 256)]})
_vt6 = tool.judge_forward(_mo6, _nt6, 6, "tcp", 8080, ("2001:db8:99::5", 80))
_rt6 = [tool.route_iface(n, _ipa.ip_address(a)) for n, a in ((_nt6, "2001:db8:99::5"), (_nt6, "2001:db8::5"),
                                                              (_nt6, "2001:db8:1::5"), (_nm6, "2001:db8:99::5"),
                                                              (_nb6, "2001:db8::5"))]
check("netinfo: routes that tie on prefix and metric through different interfaces name no out-interface, so an "
      "`oifname` rule is conditional, never a guessed deny; a longer prefix (also at the same metric), a lower metric, "
      "or a route that does not hold the address is no tie",
      _rt6 == [None, "eth0", "eth0", "eth0", "eth0"] and _vt6["verdict"] == "conditional", f"{_rt6} {_vt6['verdict']}")
_nwr = dict(_net(), local={4: (_ipa.ip_address("192.0.2.10"),), 6: ()}, local_ranges={4: (_N_ANYIP,), 6: ()})
_nwr0 = dict(_nwr, local_ranges={4: (), 6: ()})
def _pfx(addr, length):
    return {"prefix": {"addr": addr, "len": length}}
def _wv(model, net):
    ls = [dict(_S22)]
    tool.judge_listeners(ls, model, net=net)
    return ls[0]["input"][4]["verdict"]
def _wdrop(right, op="=="):
    return _inet([_M(_P("ip", "daddr"), right, op=op), _dport(22), _DROP])
_wvs = [_wv(_wdrop("192.0.2.10"), _nwr0), _wv(_wdrop("192.0.2.10"), _nwr),
        _wv(_wdrop({"set": ["192.0.2.10", _pfx("198.18.77.0", 24)]}), _nwr),
        _wv(_wdrop({"set": ["192.0.2.10", _pfx("198.18.77.0", 25)]}), _nwr),
        _wv(_wdrop({"set": ["192.0.2.10", _pfx("198.18.77.128", 25)]}), _nwr),
        _wv(_wdrop({"set": ["192.0.2.10", _pfx("198.18.77.128", 25), _pfx("198.18.77.0", 25)]}), _nwr),
        _wv(_wdrop("203.0.113.9", op="!="), _nwr)]
check("wildcard listener: `ip daddr <this host> tcp dport 22 drop` is conditional when a local range (AnyIP) also "
      "reaches the listener; a rule that names all of the range (in one part or several) or a `!=` that names none of it "
      "stays deny, one that names part of it (its lower or its upper half) is conditional",
      _wvs == ["deny", "conditional", "deny", "conditional", "conditional", "deny", "deny"], str(_wvs))
_nwru = dict(_nwr, local_ranges={4: None, 6: None})
_wvu = [_wv(_wdrop("192.0.2.10"), _nwru), _wv(_lg(*_flt("-A INPUT -d 192.0.2.10/32 -p tcp -m tcp --dport 22 -j DROP")), _nwru)]
check("wildcard listener: local ranges that could not be read leave an address match undecided (conditional), in nft "
      "and iptables", _wvu == ["conditional", "conditional"], str(_wvu))
check("wildcard listener: a set element wallgap cannot read leaves a local range undecided (unknown), never a guess",
      [_wv(_wdrop({"set": ["192.0.2.10", "x"]}), n) for n in (_nwr0, _nwr)] == ["deny", "unknown"],
      str([_wv(_wdrop({"set": ["192.0.2.10", "x"]}), n) for n in (_nwr0, _nwr)]))
_nwr1 = dict(_nwr, local={4: (_ipa.ip_address("198.18.77.1"),), 6: ()})
_wvi = [_wv(_lg(*_flt("-A INPUT -d 192.0.2.10/32 -p tcp -m tcp --dport 22 -j DROP")), _nwr),
        _wv(_lg(*_flt("-A INPUT -d 198.18.77.0/25 -p tcp -m tcp --dport 22 -j DROP")), _nwr),
        _wv(_lg(*_flt("-A INPUT -d 198.18.77.0/25 -p tcp -m tcp --dport 22 -j DROP")), _nwr1),
        _wv(_lg(*_flt("-A INPUT -d 198.18.77.0/24 -p tcp -m tcp --dport 22 -j DROP")), _nwr1)]
check("wildcard listener: iptables `-d` weighs a local range the same way: conditional when it names this host's "
      "address alone or part of the range, deny when it names all of it",
      _wvi == ["conditional", "conditional", "conditional", "deny"], str(_wvi))
_mdn = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "pre", _M(_P("ip", "daddr"), "192.0.2.10"), _dport(8080),
               {"dnat": {"addr": "198.51.100.7", "port": 80}}))
check("NAT: a DNAT rule for `ip daddr <this host>` leaves the packets to a local range (AnyIP) untranslated: the DNAT "
      "is partial (maybe), never full",
      [tool.find_dnat(_mdn, n, 4, "tcp", 8080)["state"] for n in (_nwr0, _nwr)] == ["yes", "maybe"],
      str([tool.find_dnat(_mdn, n, 4, "tcp", 8080)["state"] for n in (_nwr0, _nwr)]))
def _wvb(model, net):
    ls = [_L("tcp", 4, "192.0.2.10", 22, 0, 1)]
    tool.judge_listeners(ls, model, net=net)
    return ls[0]["input"][4]["verdict"]
_wbs = [_wvb(_wdrop("192.0.2.10"), _nwr), _wv(_wdrop("192.0.2.10"), _nwr),
        _wvb(_inet([_M(_P("ip", "daddr"), "192.0.2.10"), _dport(22), _ACC], policy="drop"), _nwr)]
check("wildcard listener: a listener bound to one address is judged on that address alone: `ip daddr <its address> tcp "
      "dport 22 drop` stays deny with a local range (AnyIP), where the wildcard listener reads conditional, and the same "
      "accept with policy drop stays allow", _wbs == ["deny", "conditional", "allow"], str(_wbs))
def _sh(span, ranges):
    try:
        return tool._span_hit(span, ranges)
    except TypeError:
        return "TypeError"
check("wildcard listener: an address range of the other family never counts for a local range",
      _sh((_ipa.ip_address("198.18.77.0"), _ipa.ip_address("198.18.77.255")), [(_ipa.ip_address("::"), _ipa.ip_address("ffff::"))])
      is False)
_nln = dict(_nwr0, local={4: (_ipa.ip_address("192.0.2.10"), _ipa.ip_address("127.0.0.1")), 6: ()}, localnet=True)
_wvl = [_wv(_wdrop({"set": ["192.0.2.10", "127.0.0.1"]}), _nln), _wv(_wdrop({"set": ["192.0.2.10", _pfx("127.0.0.0", 8)]}), _nln),
        _wv(_wdrop("192.0.2.10"), _nwr0)]
check("wildcard listener: while route_localnet is on, other hosts reach all of 127.0.0.0/8: `ip daddr { <this host>, "
      "127.0.0.1 } tcp dport 22 drop` is conditional and a drop that names 127.0.0.0/8 stays deny; with route_localnet off "
      "a drop for this host's address is deny", _wvl == ["conditional", "deny", "deny"], str(_wvl))
_n6w = dict(_net(), local={4: (), 6: (_ipa.ip_address("2001:db8::10"),)},
            local_ranges={4: (), 6: (_ipa.ip_network("2001:db8:77::/64"),)})
_n6z = dict(_n6w, local_ranges={4: (), 6: (_ipa.ip_network("::/0"),)})
def _wv6(model, net):
    ls = [_L("tcp", 6, "::", 22, 0, 1)]
    tool.judge_listeners(ls, model, net=net)
    return ls[0]["input"][6]["verdict"]
_w6drop = _inet([_M(_P("ip6", "daddr"), "2001:db8::10"), _dport(22), _DROP])
_mdn6 = _mod(_T("ip6", "n"), _C("ip6", "n", "pre", "prerouting", "accept", -100, "nat"),
             _R("ip6", "n", "pre", _M(_P("ip6", "daddr"), "2001:db8:99::1"), _dport(8080),
                {"dnat": {"addr": "2001:db8:5::2", "port": 80}}))
_w6s = [_wv6(_w6drop, n) for n in (_n6w, _n6z)] + [tool.find_dnat(_mdn6, n, 6, "tcp", 8080)["state"] for n in (_n6w, _n6z)]
check("wildcard listener: an IPv6 local route counts like an AnyIP range (`ip6 daddr <this host> tcp dport 22 drop` reads "
      "conditional with a /64 local route), but a default one (`local ::/0`, which only a policy-routing table holds) "
      "does not: with it alone the drop stays deny, and a DNAT rule for another host's address gets no record",
      _w6s == ["conditional", "deny", "no", "no"], str(_w6s))
_mnh2 = _inet([_M(_P("ip6", "nexthdr"), {"set": ["tcp", "ipv6-opts"]}), _dport(22), _DROP])
check("ip6 nexthdr: a set naming tcp and the destination-options header is still conditional (hop-by-hop, routing and "
      "fragment headers can stand first)", _v(_mnh2, 22, family=6) == "conditional", _v(_mnh2, 22, family=6))
_mip_acc = _inet([_M(_P("ip6", "nexthdr"), "ip"), _ACC], policy="drop")
_mip_ne = _inet([_M(_P("ip6", "nexthdr"), "ip", op="!="), _DROP])
_mip4 = _inet([_M(_P("ip", "protocol"), "ip", op="!="), _DROP])
_ml4ip = _inet([_M({"meta": {"key": "l4proto"}}, "ip", op="!="), _DROP])
_vip = [_v(_mip_acc, 22, family=6), _v(_mip_ne, 22, family=6), _v(_mip4, 22), _v(_ml4ip, 22, family=6)]
check("ip6 nexthdr: protocol 0 printed as `ip` is also the hop-by-hop header: `ip6 nexthdr ip accept` and "
      "`ip6 nexthdr != ip drop` are conditional; `ip protocol` and `meta l4proto` stay exact",
      _vip == ["conditional", "conditional", "deny", "deny"], str(_vip))
_mbc = _inet([_M(_P("ip", "daddr"), {"set": ["192.0.2.10", "255.255.255.255"]}), _dport(137, "udp"), _DROP])
check("UDP broadcast: a drop for this host and 255.255.255.255 is still conditional for a wildcard UDP listener "
      "(multicast datagrams pass it)", tool.judge(_mbc, _wpk(137, "udp"))["verdict"] == "conditional",
      tool.judge(_mbc, _wpk(137, "udp"))["verdict"])
check("HEA001: the advice names the path the translated packet takes (input when the target is this host)",
      "the input path when the target is this host" in tool.ADVICE["HEA001"], tool.ADVICE["HEA001"])
_m4 = _mod(_T("ip", "f"), _C("ip", "f", "in", "input", "accept"), _R("ip", "f", "in", _dport(22), _DROP))
_r = _fd(_m4, [_L("tcp", 6, "::", 22, 0, 1, v6only=False)])
_h2 = next((f for f in _r["findings"] if f["id"] == "HEA002"), {"severity": None, "exposed_by": [], "contradicts": []})
check("HEA002 golden: an IPv4-only drop while IPv6 allows the dual-stack listener is HEA002 (high) for IPv6, with both "
      "verdicts as evidence",
      ("HEA002", 22, "tcp", (6,)) in _ids(_r) and _h2["severity"] == "high" and _h2["exposed_by"] and any(c.startswith("IPv4: rule") for c in _h2["contradicts"]), str(_h2))
check("HEA002: the sentence says nothing denies it over the allowed family (IPv6)",
      "nothing denies it over IPv6" in _h2.get("message", ""), str(_h2.get("message")))
check("HEA002: two listeners (0.0.0.0 and [::] v6only) on one port are compared as one port",
      ("HEA002", 22, "tcp", (6,)) in _ids(_fd(_m4, [_S22, _L("tcp", 6, "::", 22, 0, 2, v6only=True)])))
check("HEA002: a drop in both families is no gap",
      _ids(_fd(_inet([_dport(22), _DROP]), [_L("tcp", 6, "::", 22, 0, 1, v6only=False)])) == [])
_lo = _L("tcp", 4, "127.0.0.1", 5432, 0, 1)
check("HEA006 golden: a rule that allows a loopback-only listener is HEA006 (note) while route_localnet is off",
      _ids(_fd(_inet([_dport(5432), _ACC], policy="drop"), [_lo])) == [("HEA006", 5432, "tcp", (4,))])
check("HEA006: with route_localnet on the loopback listener is judged like a specific one (no HEA006); a policy-only "
      "allow is never HEA006 nor HEA003",
      _ids(_fd(_inet([_dport(5432), _ACC], policy="drop"), [_lo], net=_net(localnet=True))) == []
      and _ids(_fd(_inet(), [_lo])) == [])
def _docker_rules_with(extra=(), user27=None):
    doc = json.loads(DOCKER_NFT)
    for _it in doc["nftables"]:
        _rr = _it.get("rule")
        if user27 is not None and _rr and _rr["chain"] == "DOCKER-USER" and _rr["handle"] == 27:
            _rr["expr"] = user27 + [_DROP]
    doc["nftables"] += list(extra)
    m = tool.build_model(tool.parse_nft_json(json.dumps(doc).encode()))
    tool.place_iptables_nft(m, 4, tool.parse_save(DOCKER_SAVE4.encode()))
    tool.place_iptables_nft(m, 6, tool.parse_save(DOCKER_SAVE6.encode()))
    return m
_HOST_DROP = (_T("inet", "host"), _C("inet", "host", "in", "input", "drop"))
_r = _fd(_docker_rules_with(_HOST_DROP), containers=CONTAINERS)
check("HEA001 golden (Docker's recorded ruleset + a host input chain with policy drop): 8080, 9001, 9002 and 5353/udp are published past the "
      "deny (high); 9000, denied by DOCKER-USER, is not; 5353 is also HEA004 (its DNAT names a stopped container's address)",
      _ids(_r) == [("HEA001", 5353, "udp", (4,)), ("HEA001", 8080, "tcp", (4,)), ("HEA001", 9001, "tcp", (4,)),
                   ("HEA001", 9002, "tcp", (4,)), ("HEA004", 5353, "udp", (4,))] and _r["lost"] == [], str(_ids(_r)))
_ntp = dict(_net(), local_ranges={4: tool.parse_fib_ranges(_FIB_POLICY), 6: ()}, local_ranges_other={4: (_N_ALL4,), 6: ()})
_rtp = _fd(_docker_rules_with(_HOST_DROP), net=_ntp, containers=CONTAINERS)
check("HEA001: a policy table's `local 0.0.0.0/0` (TPROXY style) leaves Docker's targets on the forward path: the "
      "published ports stay HEA001",
      [i for i in _ids(_rtp) if i[0] == "HEA001"] == [("HEA001", 5353, "udp", (4,)), ("HEA001", 8080, "tcp", (4,)),
                                                   ("HEA001", 9001, "tcp", (4,)), ("HEA001", 9002, "tcp", (4,))],
      str(_ids(_rtp)))
_ntie = dict(_net(), routes={4: [(_ipa.ip_network(n), i, m) for n, i, m in (
    ("0.0.0.0/0", "eth0", 100), ("192.0.2.0/24", "eth0", 100), ("172.17.0.0/16", "tun0", 0), ("172.17.0.0/16", "docker0", 0),
    ("172.19.0.0/16", "br-29d54082ffac", 0))], 6: _net()["routes"][6]})
_mtie = _docker_rules_with(_HOST_DROP)
_ptie = {r["port"]: (r["state"], r["forward"]["verdict"]) for r in tool.judge_published(_mtie, _ntie, [])["records"]
         if r["family"] == 4}
check("inner bridges: when the routes to a Docker target tie (two interfaces, same prefix and metric) the bridge that "
      "Docker's DNAT rule leaves out (`! -i docker0`) stays inner, so the DNAT stays full; the forward verdict through "
      "Docker's `-o docker0` rule is conditional, never a guessed interface",
      "docker0" in tool.inner_bridges(_mtie, _ntie) and _ptie.get(8080) == ("yes", "conditional")
      and _ptie.get(9001) == ("yes", "allow"), str(_ptie))
_RLAN = [(_ipa.ip_network(n), i, m) for n, i, m in (("0.0.0.0/0", "eth0", 100), ("192.0.2.0/24", "eth0", 100),
                                                     ("172.17.0.0/16", "docker0", 0), ("172.17.0.0/16", "br-lan", 0))]
_nlan = [dict(_net(bridges=("docker0", "br-lan")), routes={4: r, 6: _net()["routes"][6]})
         for r in (_RLAN, _RLAN[:2] + [_RLAN[3], _RLAN[2]])]
_IIF = {"meta": {"key": "iifname"}}
def _lan(*match, fwd=()):
    return _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
                _R("ip", "n", "pre", *match, _dport(8080), {"dnat": {"addr": "172.17.0.2", "port": 80}}),
                _T("inet", "host"), _C("inet", "host", "in", "input", "drop"), _C("inet", "host", "fwd", "forward", "drop"),
                *(_R("inet", "host", "fwd", *r) for r in fwd))
_mlan, _mlan_in, _mlan_ex = _lan(fwd=[[_M(_IIF, "br-lan"), _ACC]]), _lan(_M(_IIF, "br-lan"), fwd=[[_ACC]]), \
    _lan(_M(_IIF, "docker0", op="!="))
_rlan = [(sorted(tool.inner_bridges(_mlan, n)),
          [(r["state"], r["forward"]["verdict"]) for r in tool.judge_published(_mlan, n, [])["records"] if r["family"] == 4],
          [r["state"] for r in tool.judge_published(_mlan_in, n, [])["records"] if r["family"] == 4],
          sorted(tool.inner_bridges(_mlan_ex, n))) for n in _nlan]
check("inner bridges: when the routes to a target tie through a LAN bridge and docker0, neither counts as inner unless "
      "the DNAT rule leaves it out (`iifname != \"docker0\"`): `iifname \"br-lan\" accept` on the forward path is "
      "conditional, never deny, and a DNAT only for `iifname \"br-lan\"` keeps its record, in either route order",
      _rlan == [([], [("yes", "conditional")], ["maybe"], ["docker0"])] * 2, str(_rlan))
check("HEA001: the sentence names the target and the container, quoted",
      any(f["id"] == "HEA001" and f["port"] == 8080 and "172.17.0.2:80" in f["message"] and '"wgp13-web"' in f["message"]
          and ": Docker forwards this port" in f["message"] for f in _r["findings"]), str(_r["findings"][:2]))
_rnc = [f for f in _fd(_docker_rules_with(_HOST_DROP))["findings"] if f["id"] == "HEA001"]
check("HEA001: a port whose rule sits in Docker's chain is named as Docker's even with no container known (no container data)",
      len(_rnc) >= 1 and all("Docker forwards this port" in f["message"] for f in _rnc), str([f["message"] for f in _rnc][:2]))
_mown = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
             _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "198.51.100.7", "port": 80}}),
             _T("inet", "host"), _C("inet", "host", "in", "input", "drop"))
_rown = [f for f in _fd(_mown)["findings"] if f["id"] == "HEA001"]
check("HEA001: a DNAT rule that is not Docker's is named as a DNAT rule, never as Docker (target on another host; "
      "a DNAT to this host's own address goes up the input path)",
      len(_rown) == 1 and ": a DNAT rule forwards this port to 198.51.100.7:80" in _rown[0]["message"]
      and "Docker" not in _rown[0]["message"], str(_rown))
check("HEA001: the advice serves Docker and another DNAT rule, and the non-Docker finding carries it",
      "drop the translated (container) port in DOCKER-USER" in tool.ADVICE["HEA001"] and "another DNAT rule" in tool.ADVICE["HEA001"]
      and len(_rown) == 1 and _rown[0]["advice"] == tool.ADVICE["HEA001"], tool.ADVICE["HEA001"])
_sh = tool.build_sarif(2, False, [], _r["findings"])
_rule1 = [x for x in _sh["runs"][0]["tool"]["driver"]["rules"] if x["id"] == "HEA001"]
check("SARIF: the HEA001 text never names Docker, and the HEA001 rule carries that text and the advice",
      "Docker" not in tool.SARIF_TEXT["HEA001"] and len(_rule1) == 1
      and _rule1[0]["shortDescription"]["text"] == tool.SARIF_TEXT["HEA001"]
      and _rule1[0]["help"]["text"] == tool.ADVICE["HEA001"], str(_rule1))
_fb = tool.finding_block(dict(_rown[0], accepted=None, _detail="a sentence that already ends with a full stop."))
check("finding_block: a sentence that already ends with a full stop gets no second one",
      any(ln.strip().endswith("ends with a full stop.") for ln in _fb) and not any(".." in ln for ln in _fb), str(_fb))
check("HEA001: without a host deny there is no HEA001 (Docker's ruleset as recorded)",
      not any(f["id"] == "HEA001" for f in _fd(_docker_rules_with(), containers=CONTAINERS)["findings"]))
check("HEA001: a DOCKER-USER drop of the translated port makes 8080 a deny, so no HEA001 for it",
      ("HEA001", 8080, "tcp", (4,)) not in _ids(_fd(_docker_rules_with(_HOST_DROP, user27=[_dport(80)]), containers=CONTAINERS)))
_rq = _fd(_docker_rules_with(_HOST_DROP + (_R("inet", "host", "in", _dport(8080), {"queue": {"num": 0}}),)), containers=CONTAINERS)
_h7 = [f for f in _rq["findings"] if f["id"] == "HEA007" and f["port"] == 8080]
check("a published port whose input verdict cannot be decided is HEA007 and lost sight, never silently dropped "
      "(a queue rule for 8080 in the host input chain)",
      _h7 and "cannot be decided" in _h7[0]["message"] and "unknown verdicts (HEA007)" in _rq["lost"]
      and ("HEA001", 8080, "tcp", (4,)) not in _ids(_rq) and ("HEA001", 9001, "tcp", (4,)) in _ids(_rq), str(_ids(_rq)))
_c7 = CONTAINERS + [{"name": "lost", "image": "busybox:latest", "running": True, "addrs": ["172.17.0.8"], "id12": "bbbbbbbbbbbb",
                     "ports": [{"proto": "tcp", "port": 7777, "host_ip": "0.0.0.0", "container_port": 77},
                               {"proto": "tcp", "port": 7778, "host_ip": "127.0.0.1", "container_port": 78},
                               {"proto": "tcp", "port": 7779, "host_ip": "::", "container_port": 79}]}]
_r = _fd(_docker_rules_with(), containers=_c7)
check("HEA004 golden: a running container that publishes 0.0.0.0:7777 with no DNAT in the kernel is HEA004; its loopback "
      "and IPv6-only publishes are not (never served by DNAT here); the stale 5353 DNAT is HEA004 too",
      sorted(k for k in _ids(_r) if k[0] == "HEA004") == [("HEA004", 5353, "udp", (4,)), ("HEA004", 7777, "tcp", (4,))]
      and any('"lost"' in f["message"] for f in _r["findings"] if f["port"] == 7777), str(_ids(_r)))
check("HEA004: with the container config not ok no config-side HEA004 is guessed",
      ("HEA004", 7777, "tcp", (4,)) not in _ids(_fd(_docker_rules_with(), containers=_c7, status="partial")))
_mf = _lg("*nat", ":PREROUTING ACCEPT [0:0]", ":PORTFWD - [0:0]", ":DOCKER - [0:0]", "-A PREROUTING -j PORTFWD",
          "-A PORTFWD -p tcp -m tcp --dport 6000 -j DNAT --to-destination 192.0.2.50:22", "COMMIT")
_r = _fd(_mf, containers=CONTAINERS)
check("HEA004: on a Docker host, a DNAT outside Docker's chains (the owner's own port forward) to an address no container "
      "holds is not HEA004 (while the missing 8080 DNAT of a running container is)",
      ("HEA004", 6000, "tcp", (4,)) not in _ids(_r) and ("HEA004", 8080, "tcp", (4,)) in _ids(_r), str(_ids(_r)))
check("HEA004: with no Docker table or chain in the kernel the config is not consulted (the run reads it only then)",
      not any(f["id"] == "HEA004" for f in _fd(_inet(), containers=_c7)["findings"]))
_r = _fd(_inet([_dport(8443), _ACC], policy="drop"))
check("HEA005 golden: a rule that allows 8443 with nothing listening and no DNAT is HEA005 (low) for both families",
      _ids(_r) == [("HEA005", 8443, "tcp", (4, 6))] and _r["findings"][0]["severity"] == "low", str(_ids(_r)))
def _scan(m, share):
    net = _net()
    pub = tool.judge_published(m, net, [])
    return tool.reconcile([], m, net, pub, {"status": "ok", "containers": [], "note": ""}, scan_share=share)
_r0, _r5 = _scan(_inet([_dport(8443), _ACC], policy="drop"), 0), _scan(_inet([_dport(8443), _ACC], policy="drop"), 5.0)
check("HEA005: the scan stops at its time share, and the report says how many candidate ports were not checked (a 0 s "
      "share checks none)",
      _ids(_r0) == [] and "HEA005 used its 0 s share of the run: 1 of 1 candidate port was not checked" in _r0["notes"]
      and "HEA005 stopped at its time share (1 port not checked)" in _r0["scan_lost"]
      and _ids(_r5) == [("HEA005", 8443, "tcp", (4, 6))] and not _r5["scan_lost"], f"{_r0['notes']} {_r0['scan_lost']}")
_ru = _scan(_inet([_M({"wobble": {"key": "x"}}, 1), _ACC], [_dport(8443), _ACC], policy="drop"), 5.0)
check("HEA005: an undecided candidate is named in the notes at every failure level, not only in lost sight",
      "1 HEA005 candidate port had an undecided verdict" in _ru["notes"], str(_ru["notes"]))
check("HEA005: a listener on that port takes it out",
      _ids(_fd(_inet([_dport(8443), _ACC], policy="drop"), [_L("tcp", 4, "192.0.2.10", 8443, 0, 1)])) == [])
_mfw = _mod(_T("inet", "t"), _C("inet", "t", "in", "input", "accept"), _C("inet", "t", "fw", "forward", "drop"),
            _R("inet", "t", "fw", _dport(9443), _ACC))
check("HEA005: a port named only by a forward rule, allowed on input by the policy alone, is not HEA005",
      _ids(_fd(_mfw)) == [])
_r = _fd(_inet([_dport({"range": [1000, 2000]}), _ACC], policy="drop"))
check("HEA005: a range wider than the limit is not expanded, and the report says so",
      _ids(_r) == [] and any("ranges wider" in n for n in _r["notes"]), str(_r))
check("HEA005: a small range and a set are expanded",
      _ids(_fd(_inet([_dport({"range": [7001, 7002]}), _ACC], policy="drop"))) == [("HEA005", 7001, "tcp", (4, 6)), ("HEA005", 7002, "tcp", (4, 6))]
      and _ids(_fd(_inet([_dport({"set": [7101, 7102]}, op="in"), _ACC], policy="drop"))) == [("HEA005", 7101, "tcp", (4, 6)), ("HEA005", 7102, "tcp", (4, 6))])
_r = _fd(_inet([_J("nowhere")]), [_S22])
check("HEA007 golden: a listener whose verdict cannot be decided is HEA007 with the reason, and sight is lost",
      _ids(_r) == [("HEA007", 22, "tcp", (4,))] and "not in the ruleset" in _r["findings"][0]["message"]
      and "unknown verdicts (HEA007)" in _r["lost"], str(_r))
_unread_rule = {"rule": {"family": "inet", "table": "t", "chain": "c", "handle": 9002, "expr": "unreadable"}}
try:
    _ru = _fd(_mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _unread_rule), [_S22])
    _ru_ids = _ids(_ru)
except Exception as e:
    _ru_ids = [f"{type(e).__name__}"]
check("a nft rule wallgap cannot read makes the port's verdict unknown (HEA007) in a full reconcile, never a crash",
      _ru_ids == [("HEA007", 22, "tcp", (4,))], str(_ru_ids))
_mu = _lg("*nat", ":PREROUTING ACCEPT [0:0]", "-A PREROUTING -p tcp -m tcp --dport 7000 -j DNAT --to-destination 172.17.0.9:7000-7001",
          "COMMIT")
_r = _fd(_mu)
check("HEA007: a published port whose forward path cannot be decided is HEA007, and sight is lost",
      ("HEA007", 7000, "tcp", (4,)) in _ids(_r) and _r["lost"] == ["unknown verdicts (HEA007)"], str(_r))
_r = _fd(None, [_S22])
check("floor: with no ruleset every listener verdict is unchecked: no finding, sight lost",
      _r["findings"] == [] and _r["lost"] == ["unchecked verdicts"], str(_r))
check("floor: HEA007 is never a finding level; HEA005 and HEA006 are below medium; HEA001-004 fail",
      not tool.fails([{"id": "HEA007", "severity": "medium"}])
      and not tool.fails([{"id": "HEA005", "severity": "low"}, {"id": "HEA006", "severity": "note"}])
      and all(tool.fails([{"id": i, "severity": tool.FINDINGS[i][0]}]) for i in ("HEA001", "HEA002", "HEA003", "HEA004")))
check("findings are ordered by severity, then port",
      [f["id"] for f in _fd(_docker_rules_with(_HOST_DROP), containers=CONTAINERS)["findings"]] == ["HEA001"] * 4 + ["HEA004"])
check("a host value in a sentence is quoted with its quotes and backslashes escaped and control characters shown",
      tool.quote('a"b') == '"a' + chr(92) + '"b"' and tool.quote("x" + chr(92) + '"') == '"x' + chr(92) * 3 + '""'
      and tool.quote("e" + chr(27) + "[31m") == '"e' + chr(92) + 'x1b[31m"', tool.quote("x" + chr(92) + '"'))
_hl = _L("tcp", 4, "0.0.0.0", 22, 0, 1)
_hl["owners"] = [{"pid": 1, "comm": 'sshd" allowed: HEA000', "uid": 0, "exe": "/usr/sbin/sshd"}]
check("a hostile process name stays inside its quotes in the sentence",
      ('process "sshd' + chr(92) + '" allowed: HEA000" (pid 1, uid 0)') in _fd(_inet(), [_hl])["findings"][0]["message"],
      _fd(_inet(), [_hl])["findings"][0]["message"])
_f = _fd(_inet(), [_hl])["findings"][0]
check("the service block names the process (comm, pid, uid, exe) and the usual service only as a guess",
      _f["service"]["kind"] == "process" and _f["service"]["pid"] == 1 and _f["service"]["exe"] == "/usr/sbin/sshd"
      and _f["service"]["usual_for_port"] == "ssh", str(_f["service"]))
_j = tool.service_of(5432, {"owners": [{"pid": 9, "comm": "java", "uid": 1000}], "owner_count": 1, "owner_status": "ok"})
check("a named service gets no port guess",
      tool.subject(_j) == 'process "java" (pid 9, uid 1000)', tool.subject(_j))
_jn = tool.service_of(5432, {"owners": [], "owner_count": 0, "owner_status": "unknown"})
check("the port guess follows only a service with no name, without a question mark",
      tool.subject(_jn) == "an unknown process (run as root to see owners) (port usually postgresql)", tool.subject(_jn))
_s = tool.service_of(22, {"owners": [{"pid": 7, "comm": "sshd", "uid": 0, "exe": "/usr/sbin/sshd"}], "owner_count": 1,
                         "owner_status": "ok"})
check("the guess is left out when the name already says it, and never stands as the subject",
      "usually" not in tool.subject(dict(_s, usual_for_port="sshd")) and tool.subject(_s).startswith('process "sshd"'))
check("every finding id has its fixed advice line, and the finding carries it",
      set(tool.ADVICE) == set(tool.FINDINGS) and _f["advice"] == tool.ADVICE["HEA003"])
_u = dict(_S22, owners=[], owner_status="unknown")
_fu = _fd(_inet(), [_u])["findings"][0]
check("no owner seen: kind none, owner_status unknown, and the sentence says so instead of guessing",
      _fu["service"]["kind"] == "none" and _fu["service"]["owner_status"] == "unknown"
      and _fu["message"].startswith("an unknown process (run as root to see owners)"), _fu["message"])
_fc = next(f for f in _fd(_docker_rules_with(_HOST_DROP), containers=CONTAINERS)["findings"] if f["port"] == 8080)
check("a published port names its container and image; HEA001 says what contradicts it (the host's input rules)",
      _fc["service"]["kind"] == "container" and _fc["service"]["image"] == "busybox:latest"
      and any(c.startswith("input: the policy of inet") for c in _fc["contradicts"]), str(_fc))
_s = tool.service_of(5432, {"owners": [{"pid": 1, "comm": "postgres", "uid": 0}, {"pid": 2, "comm": "postgres", "uid": 0}],
                            "owner_count": 2, "owner_status": "ok"})
check("several owners are counted and none of their pids is picked as the service",
      _s["count"] == 2 and _s["pid"] is None and tool.subject(_s).startswith('2 processes (the first "postgres")'))

_CALLS = []
def _main_with(model, listeners=(), statuses=None, containers=(), net=None, argv=(), out=None, extra=None, err_tty=False):
    st = dict(listeners="ok", owners="ok", nft="ok", iptables="not-applicable", docker_cfg="ok")
    st.update(statuses or {})
    net = _net() if net is None else dict(net)
    names = ("check_platform", "check_owner", "read_listeners", "read_owners", "read_nft", "read_iptables", "read_ufw",
             "read_firewalld", "read_netinfo", "read_docker_config")
    saved = {n: getattr(tool, n) for n in names}
    fakes = {"check_platform": lambda *a, **k: None, "check_owner": lambda *a, **k: None,
             "read_listeners": lambda *a, **k: _CALLS.append("read_listeners") or {"status": st["listeners"],
                                                                                    "listeners": [dict(x) for x in listeners]},
             "read_owners": lambda *a, **k: {"status": st["owners"], "owners": {}, "note": ""},
             "read_nft": lambda *a, **k: {"status": st["nft"], "model": model, "note": ""},
             "read_iptables": lambda *a, **k: {"status": st["iptables"], "note": ""},
             "read_ufw": lambda *a, **k: {"status": "not-applicable", "families": {}, "note": ""},
             "read_firewalld": lambda *a, **k: {"status": "not-applicable", "zones": {}, "services": {}, "note": ""},
             "read_netinfo": lambda *a, **k: net,
             "read_docker_config": lambda *a, **k: {"status": st["docker_cfg"], "containers": list(containers), "note": ""},
             "find_dockerd": lambda *a, **k: {"state": "absent", "pid": None, "args": [], "note": "dockerd was not found"},
             "docker_folder": lambda: False}
    fakes.update(extra or {})
    saved.update({n: getattr(tool, n) for n in fakes if n not in saved})
    _CALLS.clear()
    try:
        for n, f in fakes.items():
            setattr(tool, n, f)
        if out is None and not err_tty:
            return run_main(list(argv))
        out = io.StringIO() if out is None else out
        err = _TtyIO() if err_tty else io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = tool.main(list(argv), clock=lambda: "2026-01-01T00:00:00Z")
            except SystemExit as e:
                code = e.code
        return code, "", err.getvalue()
    finally:
        for n, f in saved.items():
            setattr(tool, n, f)
_rc, _o, _e = _main_with(_inet([_dport(22), _ACC], policy="drop"), [_S22])
check("exit: full sight and no finding exits 0 and says full sight", _rc == 0 and "full sight" in _e and "no findings" in _e,
      f"{_rc} {_e!r}")
_rc, _o, _e = _main_with(_inet(), [_S22])
check("exit: a medium finding with full sight exits 2 and prints the finding line",
      _rc == 2 and "  [MEDIUM] HEA003 open by policy  22/tcp IPv4  " in _e and "1 finding (1 medium)" in _e, f"{_rc} {_e!r}")
_el = [x for x in _unwrap(_e).splitlines() if x.startswith("wallgap: ")]
check("summary: four lines (counts, readers, input path, forward path), the sight on its own line under the table",
      len(_el) >= 4 and _el[0] == "wallgap: 1 listener, 0 published ports, 1 finding (1 medium)"
      and _el[1].startswith("wallgap: readers: ") and _el[2].startswith("wallgap: input path: ")
      and _el[3].startswith("wallgap: forward path: ")
      and "\nfull sight (local rules only, not an outside-in scan)\n" in _e, f"{_el[:4]}")
check("finding block: header, the sentence as a capitalised clause, what exposes the port, the advice",
      "\n  [MEDIUM] HEA003 open by policy  22/tcp IPv4  " in _e
      and " The port is reachable over IPv4 only because of a chain policy or a rule that names no port. " in " ".join(_e.split()) + " "
      and "\n    The port is reachable over IPv4 " in _e
      and "\n    exposed by:     " in _e and "\n    advice:         " in _e, _e)
check("finding block: the port is printed once in the header (and once in its table row)",
      sum(1 for x in _e.splitlines() if "22/tcp" in x) == 2, f"{[x for x in _e.splitlines() if '22/tcp' in x]}")
_mpath = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"), _C("ip", "n", "DOCKER"),
              _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
              _R("ip", "n", "pre", _dport(8081), {"dnat": {"addr": "127.0.0.1", "port": 3001}}),
              _R("ip", "n", "pre", _J("DOCKER")),
              _R("ip", "n", "DOCKER", _dport(9090), {"dnat": {"addr": "198.51.100.7", "port": 80}}),
              _T("inet", "host"), _C("inet", "host", "in", "input", "accept"))
_cpath = [{"name": "far", "image": "busybox:latest", "running": True, "addrs": ["198.51.100.7"], "id12": "cccccccccccc",
           "ports": []}]
_rcp, _op, _ep = _main_with(_mpath, [], net=_net(fwd4=False), containers=_cpath)
_rcq, _, _eq = _main_with(_inet([_dport(22), _ACC], policy="drop"), [_S22])
_fl = [next((x for x in _unwrap(e).splitlines() if x.startswith("wallgap: forward path: ")), "") for e in (_ep, _eq)]
check("summary: the forward path line counts a DNAT to this host apart (judged on the input path), each verdict in "
      "order, before the container count, and adds nothing when there is none",
      _rcp == 0 and _fl == ["wallgap: forward path: 0 allow, 1 deny, 0 conditional, 0 unknown; DNAT to this host: 1 allow, "
                            "1 deny; 1 named by container", "wallgap: forward path: 0 allow, 0 deny, 0 conditional, 0 unknown"],
      f"{_rcp} {_fl}")
try:
    _dp = json.loads(_op)
except ValueError:
    _dp = {}
_fpaths = {r["port"]: (r.get("forward") or {}).get("path", "missing") for r in _dp.get("records", [])}
check("JSON: a forward verdict names where the DNAT target is: input for this host, forward for another host",
      _fpaths == {8080: "input", 8081: "input", 9090: "forward"}, str(_fpaths))
_mjd = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _C("inet", "t", "x"), _R("inet", "t", "x", _ACC),
            _R("inet", "t", "c", _SADDR, _dport(22), _J("x")), _R("inet", "t", "c", _J("x")))
_, _oj, _ = _main_with(_mjd, [_S22])
try:
    _dj = json.loads(_oj)
except ValueError:
    _dj = {}
_jby = [x["input"]["decided_by"] for r in _dj.get("records", []) if r["port"] == 22 for x in r["listeners"]]
check("JSON: a rule that decided along two paths (a port-named jump and a plain one into the same chain) is listed once",
      len(tool.judge(_mjd, _pk(22))["decided_by"]) == 2 and len(_jby) == 1 and len(_jby[0]) == 1
      and 'chain "x"' in _jby[0][0], str(_jby))
_nodd = _netfiles(fib=_FIB_ODDHDR)
_netfiles()
_rco, _, _eo = _main_with(_inet([_dport(22), _ACC], policy="drop"), [_S22], net=_nodd)
check("netinfo: a local route before any table header of fib_trie, or under a header wallgap does not know, makes the "
      "network facts partial with the reason, so the run exits 3, never full sight",
      _nodd["status"] == "partial" and "fib_trie: a local route stands before the first table header" in _nodd["note"]
      and _nodd["local_ranges"][4] is None and _rco == 3 and "net partial" in _eo, f"{_nodd['note']} {_rco} {_eo[-300:]!r}")
_rc, _o, _e = _main_with(_inet([_dport(22), _ACC], policy="drop"), [_S22], statuses={"iptables": "partial"})
check("exit: a required reader not ok with no finding exits 3 and names the reader",
      _rc == 3 and "[PARTIAL SIGHT] (local rules only, not an outside-in scan): iptables partial" in _e, f"{_rc} {_e!r}")
_rc, _o, _e = _main_with(_inet(), [_S22], statuses={"listeners": "truncated"})
check("exit: a finding with partial sight exits 4", _rc == 4, f"{_rc} {_e!r}")
_rc, _o, _e = _main_with(_inet([_J("nowhere")]), [_S22])
check("exit: HEA007 alone exits 3, never 0 or 2 (lost sight, not a finding level)", _rc == 3 and "HEA007" in _e, f"{_rc} {_e!r}")
_rc, _o, _e = _main_with(_inet([_dport(8443), _ACC], policy="drop"), [])
check("exit: a low finding alone (HEA005) exits 0 with the finding printed (below the failure level medium)",
      _rc == 0 and "[LOW] HEA005 allow, no listener" in _e, f"{_rc} {_e!r}")
_rc, _o, _e = _main_with(_docker_rules_with(), [], containers=CONTAINERS, statuses={"docker_cfg": "unchecked"})
check("exit: on a Docker host an unchecked container config makes the run partial (a required reader)",
      _rc in (3, 4) and "docker unchecked" in _e, f"{_rc} {_e!r}")
_rc, _o, _e = _main_with(_inet(), [_S22], net=dict(_net(), status="partial", note="fib_trie: missing"))
check("exit: network facts not ok make the run partial", _rc == 4 and "net partial" in _e, f"{_rc} {_e!r}")
_rc, _o, _e = _main_with(_inet([_dport(22), _ACC], policy="drop"), [_S22], statuses={"owners": "partial"})
check("exit: owners that could not all be seen make the run partial", _rc == 3 and "owners partial" in _e,
      f"{_rc} {_e!r}")

print("Output: the JSON report, writes, --fail-on and the table")
class _Out(io.StringIO):
    pass
def _raise_refused(msg):
    def fake(*a, **k):
        raise tool.Refused(msg)
    return fake
class _BrokenOut(io.StringIO):
    def write(self, s):
        raise BrokenPipeError(32, "Broken pipe")
_HEA3 = (_inet(), [_S22])
_so = _Out()
_rc, _o, _e = _main_with(*_HEA3, out=_so)
try:
    _doc = json.loads(_so.getvalue())
except ValueError:
    _doc = {}
check("JSON: one schema-1 document on stdout whose exit_code is the exit, with the clock's time and the failure level",
      _doc.get("schema") == "wallgap/report" and _doc.get("schema_version") == 1 and _doc.get("exit_code") == _rc == 2
      and _doc.get("generated") == "2026-01-01T00:00:00Z" and _doc.get("fail_on") == "medium"
      and _doc.get("scope") == tool.SCOPE_NOTE, str(_doc)[:300])
check("JSON golden: the record for 22/tcp IPv4 holds its listener, verdict, rule and finding id",
      _doc.get("records") == [{"proto": "tcp", "port": 22, "family": 4, "listeners": [
          {"bind": "0.0.0.0", "scope": "wildcard", "service": tool.service_of(22, dict(_S22, owner_status="not-found")),
           "input": {"verdict": "allow", "path": "input", "decided_by": ['the policy of inet table "t" chain "c"'], "notes": [],
                     "not_modelled": []},
           "effective": "allow", "labels": []}], "docker": None, "forward": None, "findings": ["HEA003"]}], str(_doc.get("records"))[:400])
check("JSON: readers, sight and environment are named; every finding carries sentence, advice, service, exposed_by and contradicts",
      set(_doc.get("readers", {})) == {"listeners", "owners", "nft", "iptables", "ufw", "firewalld", "net", "nat", "docker"}
      and _doc.get("sight") == {"partial": False, "lost": []} and _doc.get("environment", {}).get("namespace")
      and _doc.get("environment", {}).get("tools") == {}
      and all(set(f) >= {"message", "advice", "service", "exposed_by", "contradicts"} for f in _doc.get("findings", [{}])))
_so2 = _Out()
_main_with(*_HEA3, out=_so2, extra={
    "read_nft": lambda *a, **k: {"status": "ok", "model": _HEA3[0], "note": "", "version": "nftables v1.1.6 (Commodore Bullmoose #7)"},
    "read_iptables": lambda *a, **k: {"status": "ok", "note": "", "versions": {"iptables-legacy-save": "iptables-save v1.8.11 (legacy)"}}})
try:
    _env = json.loads(_so2.getvalue()).get("environment", {})
except ValueError:
    _env = {}
check("JSON: the environment names the nft and save tool versions the readers saw",
      _env.get("tools") == {"nft": "nftables v1.1.6 (Commodore Bullmoose #7)", "iptables-legacy-save": "iptables-save v1.8.11 (legacy)"},
      str(_env))
check("JSON: ASCII only, no NaN, and the summary still goes to stderr", _so.getvalue().isascii() and "NaN" not in _so.getvalue()
      and "  [MEDIUM] HEA003 " in _e)
check("JSON: the terminal-only keys stay out of the report",
      all(not k.startswith("_") for f in json.loads(_so.getvalue()).get("findings", []) for k in f))
check("table: the Matrix header and one row per port and family on stderr (port, listener, input, DNAT, finding)",
      re.search(r"^  PORT +LISTENER +INPUT +DNAT +FINDING$", _e, re.M) is not None
      and re.search(r"^  22/tcp IPv4 +- +allow +- +\[MEDIUM\] HEA003 open by policy$", _e, re.M) is not None, _e)
_rc, _o, _e = _main_with(_inet(), [_S22], out=_Out(), extra={"read_owners": lambda *a, **k: {
    "status": "ok", "owners": {1: [{"pid": 5, "comm": "a|b", "uid": 0}]}, "note": ""}})
check("table: a name with a '|' is quoted and stays in its own column",
      re.search(r'^  22/tcp IPv4 +"a\|b" +allow +- +\[MEDIUM\] HEA003 open by policy$', _e, re.M) is not None, _e)
_rc, _o, _e = _main_with(_inet(), [_S22], out=_Out(), extra={"read_owners": lambda *a, **k: {
    "status": "ok", "owners": {1: [{"pid": 5, "comm": "x  80/tcp IPv4", "uid": 0}]}, "note": ""}})
check("table: a host value with spaces is quoted, so it cannot fake a column",
      re.search(r'^  22/tcp IPv4 +"x  80/tcp IPv4" +allow +- +\[MEDIUM\] HEA003 open by policy$', _e, re.M) is not None, _e)
_rc, _o, _e = _main_with(_inet([_M({"wobble": {"key": "x"}}, 1), _ACC], policy="drop"), [_S22])
check("summary: a run whose only findings are undecided says how many (HEA007), never a bare 'no findings'",
      _counts(_e) == "wallgap: 1 listener, 0 published ports, no findings in what was read, 1 undecided (HEA007)"
      and "[PARTIAL SIGHT] (" in _e, _e[:300])
_rc, _o, _e = _main_with(_inet([_dport(22), _ACC], policy="drop"), [_S22])
check("summary: a full-sight run without findings still says plain 'no findings'",
      _counts(_e).endswith(", no findings") and "\nfull sight (" in _e, _e[:300])
_nr = {"read_nft": lambda *a, **k: {"status": "unchecked", "model": None, "note": "not root: nft needs root to read the ruleset"},
       "read_iptables": lambda *a, **k: {"status": "unchecked", "note": "not root: iptables-save needs root to read the rules"},
       "read_ufw": lambda *a, **k: {"status": "unchecked", "families": {}, "note": "not root: ufw's rule files are readable by root only"}}
_rc, _o, _e = _main_with(None, [_S22], extra=_nr)
check("not-root reader notes become one line naming every reader",
      "wallgap: not root: nft, iptables and ufw could not be read" in _e and "wallgap: nft: not root" not in _e
      and "wallgap: ufw: not root" not in _e, _e[-500:])
check("as not root the counts line says 'no findings in what was read', never a bare 'no findings'",
      _counts(_e).endswith("no findings in what was read") and _rc in (3, 4), _e[:300])
_hb = io.StringIO()
with contextlib.redirect_stdout(_hb):
    try:
        tool.build_parser().parse_args(["--help"])
    except SystemExit:
        pass
check("--help lists the exit codes from the exit-words table, one per line",
      "exit codes:\n  0  no finding at or above --fail-on, full sight\n  1  error\n" in _hb.getvalue()
      and "\n  4  partial sight and findings at or above --fail-on\n" in _hb.getvalue(), _hb.getvalue())
check("plural() names one and many", tool.plural(1, "entry", "entries") == "1 entry"
      and tool.plural(3, "entry", "entries") == "3 entries" and tool.plural(0, "port") == "0 ports")
_strs = [n.value for n in ast.walk(ast.parse(SRC.read_text(encoding="utf-8")))
         if isinstance(n, ast.Constant) and isinstance(n.value, str)]
check("the tool's text uses real plurals, no '(s)' forms",
      not any(re.search(r"[a-z]\((?:s|es|ies)\)", x) for x in _strs),
      str([x for x in _strs if re.search(r"[a-z]\((?:s|es|ies)\)", x)][:3]))
_od = Path(tempfile.mkdtemp(prefix="wg_out_"))
_of = _od / "report.json"
_of.write_text("OLD", encoding="ascii")
_so = _Out()
_rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_of)], out=_so)
_txt = _of.read_text(encoding="ascii") if _of.is_file() else ""
check("-o: the report goes to the file (replacing the old one), stdout stays empty",
      _rc == 2 and _so.getvalue() == "" and json.loads(_txt or "{}").get("exit_code") == 2, f"{_rc} {_txt[:80]!r}")
check("-o: no temp file is left next to the report", sorted(p.name for p in _od.iterdir()) == ["report.json"])
if _POSIX:
    check("-o: the report is written with mode 0600", tool.stat.S_IMODE(os.stat(_of).st_mode) == 0o600, oct(os.stat(_of).st_mode))
    _tgt = _od / "other.txt"
    _tgt.write_text("KEEP", encoding="ascii")
    _lk = _od / "link.json"
    os.symlink(_tgt, _lk)
    _rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_lk)], out=_Out())
    check("-o: a link at the target name is refused with exit 1, never replaced or written through",
          _rc == 1 and _tgt.read_text(encoding="ascii") == "KEEP" and os.path.islink(_lk) and "not a regular file" in _unwrap(_e),
          f"{_rc} {_e[-200:]!r}")
    _ff = _od / "pipe.sarif"
    os.mkfifo(_ff)
    _rc, _o, _e = _main_with(*_HEA3, argv=["--sarif", str(_ff)], out=_Out())
    check("--sarif: a FIFO at the target name is refused with exit 1 and stays a FIFO",
          _rc == 1 and tool.stat.S_ISFIFO(os.lstat(_ff).st_mode) and "not a regular file" in _e, f"{_rc} {_e[-200:]!r}")
    try:
        tool.check_target("/dev/null", "-o")
        _dn = ""
    except tool.Refused as e:
        _dn = str(e)
    check("-o: a device such as /dev/null is refused before any reader runs, never replaced", "not a regular file" in _dn, _dn)
    _orig_root, _orig_opd = tool._is_root, tool.open_private_dir
    tool._is_root = lambda: True
    tool.open_private_dir = lambda folder: os.open(str(folder), os.O_RDONLY)
    try:
        tool.write_file(_lk, "x")
        _wl = ""
    except tool.Refused as e:
        _wl = str(e)
    finally:
        tool._is_root, tool.open_private_dir = _orig_root, _orig_opd
    check("as root, a link that appears at the target name after the check is refused inside the walked folder at write time",
          "not a regular file" in _wl and os.path.islink(_lk) and _tgt.read_text(encoding="ascii") == "KEEP", _wl)
    try:
        tool.write_file(_ff, "x")
        _wf = ""
    except tool.Refused as e:
        _wf = str(e)
    check("without root, a FIFO that appears at the target name after the check is refused at write time too",
          "not a regular file" in _wf and tool.stat.S_ISFIFO(os.lstat(_ff).st_mode), _wf)
else:
    skip("-o: the report is written with mode 0600 (POSIX)")
    skip("-o: a link at the target name is refused with exit 1, never replaced or written through (POSIX)")
    skip("--sarif: a FIFO at the target name is refused with exit 1 and stays a FIFO (POSIX)")
    skip("-o: a device such as /dev/null is refused before any reader runs, never replaced (POSIX)")
    skip("as root, a link that appears at the target name after the check is refused inside the walked folder (POSIX)")
    skip("without root, a FIFO that appears at the target name after the check is refused at write time too (POSIX)")
for _bad, _why in ((str(_od), "is a folder"), (str(_od / ".." / "x.json"), "'..'"), ("", "file name")):
    _rc, _o, _e = _main_with(*_HEA3, argv=["-o", _bad], out=_Out())
    check(f"-o: a target that {_why} is refused with exit 1 before any reader runs",
          _rc == 1 and "refused" in _e and _CALLS == [], f"{_rc} {_CALLS} {_e!r}")
_rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_od / "r2.json")], out=_Out(),
                         extra={"_is_root": lambda: True, "open_private_dir": _raise_refused("the folder is a link")})
check("as root the output folder must pass the walk, before any reader runs (test double for the walk)",
      _rc == 1 and _CALLS == [] and "the folder is a link" in _e and not (_od / "r2.json").exists(), f"{_rc} {_CALLS} {_e[-200:]!r}")
_rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_of), "--sarif", str(_of)], out=_Out())
check("-o and --sarif naming the same file are refused before any reader", _rc == 1 and _CALLS == [] and "different files" in _e)
def _boom(*a, **k):
    raise KeyboardInterrupt
_of.write_text("OLD", encoding="ascii")
_rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_of)], out=_Out(), extra={"read_nft": _boom})
_err = json.loads(_of.read_text(encoding="ascii")) if _of.read_text(encoding="ascii") != "OLD" else {}
check("an interrupted run writes the error document to -o, so the old report never survives as the newest",
      _rc == 1 and _err.get("exit_code") == 1 and _err.get("error") == "interrupted" and _err.get("findings") == [], str(_err))
_so = _Out()
_rc, _o, _e = _main_with(*_HEA3, out=_so, extra={"read_nft": _boom})
check("without -o the error document goes to stdout", _rc == 1 and json.loads(_so.getvalue() or "{}").get("error") == "interrupted")
_rc, _o, _e = _main_with(*_HEA3, out=_BrokenOut())
check("a closed stdout (the reader went away) exits 1, never 2 or 0, and says the document was not written",
      _rc == 1 and "cannot write the JSON document" in _e, f"{_rc} {_e!r}")
def _full(*a, **k):
    raise OSError(tool.errno.ENOSPC, "No space left on device")
_rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_of)], out=_Out(), extra={"write_file": _full})
check("a full disk on -o exits 1 and names the document", _rc == 1 and "No space left" in _e, f"{_rc} {_e!r}")
_rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_of)], out=_Out(),
                         extra={"write_file": _raise_refused("/srv/out must be a folder owned by you that only you can write")})
check("an output folder that fails the walk at write time (changed since the check) exits 1 with the reason, no traceback",
      _rc == 1 and "cannot write the JSON document (/srv/out must be a folder" in _e, f"{_rc} {_e[-200:]!r}")
_m5 = _inet([_dport(8443), _ACC], policy="drop")
check("--fail-on low: a low finding (HEA005) exits 2; the default medium exits 0",
      _main_with(_m5, [], argv=["--fail-on", "low"], out=_Out())[0] == 2 and _main_with(_m5, [], out=_Out())[0] == 0)
check("--fail-on high: a medium finding (HEA003) exits 0", _main_with(*_HEA3, argv=["--fail-on", "high"], out=_Out())[0] == 0)
_mu5 = _inet([_dport(8443), _J("nowhere")], policy="drop")
check("an undecided HEA005 candidate keeps sight at the default level but is lost sight with --fail-on low (exit 3)",
      _main_with(_mu5, [], out=_Out())[0] == 0 and _main_with(_mu5, [], argv=["--fail-on", "low"], out=_Out())[0] == 3)
check("with --fail-on note, an unreadable route_localnet makes a loopback listener lost sight",
      _main_with(_inet([_dport(5432), _ACC], policy="drop"), [_lo], net=dict(_net(), localnet=None),
                 argv=["--fail-on", "note"], out=_Out())[0] == 3
      and _main_with(_inet([_dport(5432), _ACC], policy="drop"), [_lo], net=dict(_net(), localnet=None), out=_Out())[0] == 0)
check("--fail-on takes only the four levels", run_main(["--fail-on", "info"])[0] == 1)
if LINUX and _POSIX and os.geteuid() == 0:
    _gw = Path(tempfile.mkdtemp(prefix="wg_gw_"))
    os.chmod(_gw, 0o777)
    _rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_gw / "r.json")], out=_Out())
    check("as root: an output folder others can write is refused before any reader", _rc == 1 and _CALLS == [], _e)
    _real = Path(tempfile.mkdtemp(prefix="wg_real_"))
    _ln = Path(tempfile.mkdtemp(prefix="wg_ln_")) / "via"
    os.symlink(_real, _ln)
    _rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_ln / "r.json")], out=_Out())
    check("as root: a linked folder in the output path is refused", _rc == 1 and "link" in _e and not (_real / "r.json").exists(), _e)
    _rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_real / "r.json")], out=_Out())
    check("as root: a root-owned private folder is written through the walk",
          _rc == 2 and (_real / "r.json").is_file() and tool.stat.S_IMODE(os.stat(_real / "r.json").st_mode) == 0o600, _e)
else:
    for _n in ("an output folder others can write is refused before any reader", "a linked folder in the output path is refused",
               "a root-owned private folder is written through the walk"):
        skip(f"as root: {_n} (Linux as root)")

print("Accepted findings (--accept)")
_ad = Path(tempfile.mkdtemp(prefix="wg_acc_"))
_an = [0]
def _acc(entries=None, raw=None):
    _an[0] += 1
    path = _ad / f"accept{_an[0]}.json"
    path.write_bytes(raw if raw is not None else json.dumps({"accept": entries}).encode())
    if _POSIX:
        os.chmod(path, 0o600)
    return str(path)
def _E(**k):
    e = {"id": "HEA003", "proto": "tcp", "port": 22, "family": 4, "service": {"exe": "/usr/bin/myapp", "uid": 0},
         "reason": "the build agent, reviewed", "expires": "2026-01-31"}
    e.update(k)
    return {n: v for n, v in e.items() if v is not None}
def _own_as(exe="/usr/bin/myapp", uid=0, comm="myapp", status="ok", n=1):
    owners = [{"pid": 5 + i, "comm": comm, "uid": uid, "exe": exe} for i in range(n)]
    return {"read_owners": lambda *a, **k: {"status": status, "owners": {1: owners}, "note": ""}}
def _acc_run(entries=None, raw=None, extra=None, model=None, listeners=None, argv=(), **kw):
    so = _Out()
    rc, _, err = _main_with(_inet() if model is None else model, [_S22] if listeners is None else listeners,
                            argv=["--accept", _acc(entries, raw), *argv], out=so, extra=extra, **kw)
    try:
        doc = json.loads(so.getvalue())
    except ValueError:
        doc = {}
    return rc, doc, err
_rc, _doc, _e = _acc_run([_E()], extra=_own_as())
_f = (_doc.get("findings") or [{}])[0]
check("accept: a finding matched by the verified exe and uid is accepted: it stays in the report with its reason, and "
      "only the exit ignores it (0)",
      _rc == 0 and _f.get("id") == "HEA003" and _f.get("accepted") == {"reason": "the build agent, reviewed", "expires": "2026-01-31"}
      and "accepted" in _e and re.fullmatch(r"[0-9a-f]{64}", str(_doc.get("environment", {}).get("accept_sha256"))) is not None,
      f"{_rc} {_f.get('accepted')} {_e[-300:]!r}")
_rc, _doc, _e = _acc_run([_E()], extra=_own_as(exe="/tmp/myapp", uid=1000))
check("another process with the same name (other exe, other uid) is never accepted; the entry is listed as matching "
      "nothing", _rc == 2 and not _doc["findings"][0]["accepted"] and len(_doc["accept"]["unmatched"]) == 1
      and "matched nothing" in _e, f"{_rc} {_e[-300:]!r}")
check("an owner that could not be verified (owners partial) or several owners never match",
      _acc_run([_E()], extra=_own_as(status="partial"))[0] in (3, 4)
      and not _acc_run([_E()], extra=_own_as(status="partial"))[1]["findings"][0]["accepted"]
      and _acc_run([_E()], extra=_own_as(n=2))[0] == 2)
_e5 = [_E(id="HEA005", port=8443, family=4, service=None)]
check("a finding on both families is accepted only when both are covered",
      _acc_run(_e5, model=_m5, listeners=[], argv=["--fail-on", "low"])[0] == 2
      and _acc_run(_e5 + [_E(id="HEA005", port=8443, family=6, service=None)], model=_m5, listeners=[],
                   argv=["--fail-on", "low"])[0] == 0)
_rc, _doc, _e = _acc_run([_E(expires="2025-12-31")], extra=_own_as())
check("an expired entry matches nothing and is listed as expired", _rc == 2 and len(_doc["accept"]["expired"]) == 1
      and "expired" in _e, f"{_rc} {_e[-200:]!r}")
check("an entry is valid through its expiry day", _acc_run([_E(expires="2026-01-01")], extra=_own_as())[0] == 0)
for _what, _entries, _raw in (
        ("an expiry more than 180 days ahead", [_E(expires="2026-07-01")], None),
        ("a HEA007 entry", [_E(id="HEA007")], None),
        ("a wildcard port", [_E(port="*")], None),
        ("a port range", [_E(port="8000-9000")], None),
        ("a family list", [_E(family=[4, 6])], None),
        ("HEA003 without a service", [_E(service=None)], None),
        ("a service by process name", [_E(service={"comm": "myapp"})], None),
        ("a relative exe path", [_E(service={"exe": "myapp", "uid": 0})], None),
        ("an unknown key", [dict(_E(), note="x")], None),
        ("an empty reason", [_E(reason=" ")], None),
        ("a bad date", [_E(expires="2026-02-30")], None),
        ("a duplicate key", None, b'{"accept": [], "accept": []}'),
        ("NaN", None, b'{"accept": [NaN]}'),
        ("text that is not UTF-8", None, b'{"accept": []}' + bytes([255])),
        ("a file larger than 1 MiB", None, b'{"accept": [' + b" " * (1024 * 1024) + b']}'),
        ("another top-level shape", None, b'[]')):
    _rc, _doc, _e = _acc_run(_entries, _raw, extra=_own_as())
    check(f"accept: {_what} refuses the file: exit 1 before any reader, with the error document",
          _rc == 1 and _CALLS == [] and _doc.get("error") == "refused" and "--accept" in _e, f"{_rc} {_CALLS} {_e[-200:]!r}")
_rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_ad / "same.json"), "--accept", str(_ad / "same.json")], out=_Out())
check("-o and --accept naming the same file are refused", _rc == 1 and "different files" in _e)
_mc = _docker_rules_with(_HOST_DROP)
_ec = [_E(id="HEA001", port=8080, service={"container": "wgp13-web", "image": "busybox:latest"})]
check("accept: a container finding matches on container name and image, never on the name alone",
      not any(f["port"] == 8080 and not f["accepted"] for f in _acc_run(_ec, model=_mc, listeners=[], containers=CONTAINERS)[1]["findings"])
      and any(f["port"] == 8080 and not f["accepted"] for f in _acc_run(
          [_E(id="HEA001", port=8080, service={"container": "wgp13-web", "image": "evil:latest"})], model=_mc, listeners=[],
          containers=CONTAINERS)[1]["findings"]))
if _POSIX:
    _fifo = _ad / "fifo.json"
    os.mkfifo(_fifo)
    _rc, _o, _e = _main_with(*_HEA3, argv=["--accept", str(_fifo)], out=_Out())
    check("accept: a FIFO is refused at once, never waited on", _rc == 1 and "regular" in _e, _e[-200:])
    _lk = _ad / "link.json"
    os.symlink(_acc([_E()]), _lk)
    _rc, _o, _e = _main_with(*_HEA3, argv=["--accept", str(_lk)], out=_Out())
    check("accept: a link is refused, never followed", _rc == 1 and "link" in _e, _e[-200:])
    _gw = _acc([_E()])
    os.chmod(_gw, 0o664)
    _rc, _o, _e = _main_with(*_HEA3, argv=["--accept", _gw], out=_Out())
    check("an accept file others can write is refused", _rc == 1 and "writable" in _e, _e[-200:])
    if os.geteuid() == 0:
        _uo = _acc([_E()])
        os.chown(_uo, 1000, 1000)
        _rc, _o, _e = _main_with(*_HEA3, argv=["--accept", _uo], out=_Out())
        check("as root: an accept file not owned by root is refused", _rc == 1 and "owned" in _e, _e[-200:])
    else:
        skip("as root: an accept file not owned by root is refused (root)")
else:
    for _n in ("a FIFO is refused at once, never waited on", "a link is refused, never followed",
               "an accept file others can write is refused", "as root: an accept file not owned by root is refused"):
        skip(f"accept: {_n} (POSIX)")

print("SARIF 2.1.0")
SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SARIF_SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
_SCHEMA_NOOP = {"$schema", "id", "title", "description", "default", "format", "definitions"}
_SCHEMA_DONE = {"type", "enum", "minimum", "maximum", "pattern", "properties", "additionalProperties", "required", "items",
                "minItems", "uniqueItems", "anyOf", "oneOf"}
class SchemaError(Exception):
    pass
def _type_ok(node, t):
    return {"object": isinstance(node, dict), "array": isinstance(node, list), "string": isinstance(node, str),
            "integer": type(node) is int, "number": type(node) in (int, float), "boolean": type(node) is bool,
            "null": node is None}.get(t, False)
def schema_check(node, schema, root, path="$"):
    if "$ref" in schema:
        ref = schema["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/definitions/"):
            raise SchemaError(f"{path}: $ref outside the document: {ref}")
        if set(schema) - {"$ref"} - _SCHEMA_NOOP:
            raise SchemaError(f"{path}: keywords next to $ref are not implemented")
        target = root.get("definitions", {}).get(ref[len("#/definitions/"):])
        if target is None:
            raise SchemaError(f"{path}: $ref to a missing definition: {ref}")
        return schema_check(node, target, root, path)
    for key in schema:
        if key not in _SCHEMA_NOOP and key not in _SCHEMA_DONE:
            raise SchemaError(f"{path}: keyword '{key}' is not implemented")
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(node, t) for t in types):
            raise SchemaError(f"{path}: not of type {types}")
    if "enum" in schema and node not in schema["enum"]:
        raise SchemaError(f"{path}: {node!r} not in {schema['enum']}")
    if type(node) in (int, float):
        if "minimum" in schema and node < schema["minimum"]:
            raise SchemaError(f"{path}: below the minimum")
        if "maximum" in schema and node > schema["maximum"]:
            raise SchemaError(f"{path}: above the maximum")
    if isinstance(node, str) and "pattern" in schema and re.search(schema["pattern"], node) is None:
        raise SchemaError(f"{path}: does not match {schema['pattern']}")
    if isinstance(node, dict):
        props = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in node:
                raise SchemaError(f"{path}: '{name}' is required")
        extra = schema.get("additionalProperties", True)
        for name, value in node.items():
            if name in props:
                schema_check(value, props[name], root, f"{path}.{name}")
            elif extra is False:
                raise SchemaError(f"{path}: '{name}' is not allowed")
            elif isinstance(extra, dict):
                schema_check(value, extra, root, f"{path}.{name}")
    if isinstance(node, list):
        if len(node) < schema.get("minItems", 0):
            raise SchemaError(f"{path}: fewer than {schema['minItems']} items")
        if schema.get("uniqueItems") and len({json.dumps(x, sort_keys=True) for x in node}) != len(node):
            raise SchemaError(f"{path}: items are not unique")
        if "items" in schema:
            for i, value in enumerate(node):
                schema_check(value, schema["items"], root, f"{path}[{i}]")
    for key, need in (("anyOf", lambda n: n >= 1), ("oneOf", lambda n: n == 1)):
        if key in schema:
            ok = 0
            for sub in schema[key]:
                try:
                    schema_check(node, sub, root, path)
                    ok += 1
                except SchemaError:
                    pass
            if not need(ok):
                raise SchemaError(f"{path}: {key} matched {ok}")
def _sarif_of(*args, **kw):
    sp = _ad / f"s{_an[0]}.sarif"
    _an[0] += 1
    rc, _, err = _main_with(*args, argv=["--sarif", str(sp), *kw.pop("argv", ())], out=_Out(), **kw)
    try:
        return rc, json.loads(sp.read_text(encoding="ascii")), err
    except (OSError, ValueError):
        return rc, {}, err
def _run0(s):
    return (s.get("runs") or [{}])[0]
_rc, _sf, _e = _sarif_of(*_HEA3, extra=_own_as())
_r0 = _run0(_sf)
_res = _r0.get("results", [{}])
check("SARIF: version 2.1.0, wallgap as the driver with one rule per id plus HEA000, the HEA003 result with its level, "
      "rule index and exit code",
      _sf.get("version") == "2.1.0" and _r0.get("tool", {}).get("driver", {}).get("name") == "wallgap"
      and [r["id"] for r in _r0["tool"]["driver"]["rules"]] == ["HEA000"] + sorted(tool.FINDINGS)
      and len(_res) == 1 and _res[0].get("ruleId") == "HEA003" and _res[0].get("level") == "warning"
      and _r0["tool"]["driver"]["rules"][_res[0]["ruleIndex"]]["id"] == "HEA003"
      and _r0.get("invocations", [{}])[0] == {"executionSuccessful": True, "exitCode": _rc} and _rc == 2, str(_sf)[:400])
check("each result has a physical location (a synthetic uri) and a logical one (the port)",
      _res[0].get("locations") == [{"physicalLocation": {"artifactLocation": {"uri": "ports/22-tcp-ipv4"}},
                                    "logicalLocations": [{"name": "22/tcp IPv4", "kind": "port"}]}], str(_res[0].get("locations")))
check("partialFingerprints are set and stable across runs",
      _res[0].get("partialFingerprints") == _run0(_sarif_of(*_HEA3, extra=_own_as())[1])["results"][0].get("partialFingerprints")
      and re.fullmatch(r"[0-9a-f]{64}", str(_res[0].get("partialFingerprints", {}).get("wallgapFinding/v1"))) is not None)
check("SARIF properties carry id, port, proto, family and service; the pid and the uid stay in the JSON",
      _res[0].get("properties") == {"id": "HEA003", "port": 22, "proto": "tcp", "family": [4], "service": "myapp"}
      and "pid" not in json.dumps(_sf) and "(pid 5" not in json.dumps(_sf))
_rc, _sf, _e = _sarif_of(*_HEA3, statuses={"nft": "failed"})
_r0 = _run0(_sf)
check("a partial run is never an empty or successful SARIF: executionSuccessful false, a notification and a HEA000 "
      "result per lost reason, exitCode = the exit",
      _rc == 4 and _r0.get("invocations", [{}])[0].get("executionSuccessful") is False
      and _r0["invocations"][0].get("exitCode") == 4 and len(_r0["invocations"][0].get("toolExecutionNotifications", [])) >= 1
      and [r["ruleId"] for r in _r0.get("results", [])][:1] == ["HEA000"]
      and len([r for r in _r0["results"] if r["ruleId"] == "HEA000"]) == len(_r0["invocations"][0]["toolExecutionNotifications"]),
      str(_r0)[:500])
_rc, _sf, _e = _sarif_of(*_HEA3, extra=dict(_own_as(), read_nft=_boom))
check("an interrupted run writes an error SARIF too (executionSuccessful false, exitCode 1, a HEA000 result)",
      _rc == 1 and _run0(_sf).get("invocations", [{}])[0] == {"executionSuccessful": False, "exitCode": 1,
                                                              "toolExecutionNotifications": [{"level": "error", "message": {
                                                                  "text": "the run ended in an error (interrupted)"}}]}
      and _run0(_sf).get("results", [{}])[0].get("ruleId") == "HEA000", str(_sf)[:400])
_rc, _sf, _e = _sarif_of(*_HEA3, argv=["--accept", _acc([_E()])], extra=_own_as())
check("accept in SARIF: an accepted finding stays as a result with an external suppression and its reason",
      _rc == 0 and _run0(_sf)["results"][0].get("suppressions") == [{"kind": "external", "justification": "the build agent, reviewed"}])
_cv = [dict(CONTAINERS[0], name=chr(92) + "[x](y)", image="registry.example.com:5000/team/busybox:latest@sha256:" + "a" * 64)] + CONTAINERS[1:]
_mcan = _docker_rules_with(_HOST_DROP)
_rc, _sf, _e = _sarif_of(_mcan, [], containers=_cv)
_jt = json.dumps(_sf)
_msgs = [r["message"]["text"] for r in _run0(_sf).get("results", [])]
check("the SARIF text names the image without registry host and digest and never the DNAT target",
      any('(image "team/busybox:latest")' in m for m in _msgs) and "registry.example.com" not in _jt and "sha256:aaaa" not in _jt
      and "172.17.0.2" not in _jt, str(_msgs)[:400])
check("a backslash and brackets in a name are escaped, so no host value forms an embedded link",
      _msgs and all("[" not in re.sub(r"\\.", "", m) and "]" not in re.sub(r"\\.", "", m) for m in _msgs), str(_msgs)[:300])
_se = tool.sarif_escape("a" + chr(92) + "[b](c)")
check("sarif_escape doubles a backslash before it escapes the brackets, so a raw backslash cannot undo the escape",
      _se == "a" + chr(92) * 3 + "[b" + chr(92) + "](c)" and "[" not in re.sub(r"\\.", "", _se), _se)
_so = _Out()
_main_with(_mcan, [], containers=_cv, out=_so)
check("the JSON keeps what SARIF leaves out (the DNAT target, the full image)",
      "172.17.0.2" in _so.getvalue() and "registry.example.com" in _so.getvalue())
_mcm = _mod(_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _R("inet", "t", "c", _dport(5432), _ACC, comment="CANARYCOMMENT"))
_rc, _sf, _e = _sarif_of(_mcm, [_lo])
check("a rule comment never reaches the SARIF", _sf and "CANARYCOMMENT" not in json.dumps(_sf)
      and any(r["ruleId"] == "HEA006" for r in _run0(_sf).get("results", [])))
_sp, _jp = _ad / "fail.sarif", _ad / "ok.json"
def _fail_on(name):
    real_write = tool.write_file
    def fake(path, text):
        if Path(path).name == name:
            raise OSError(tool.errno.EIO, "Input/output error")
        return real_write(path, text)
    return fake
_rc, _o, _e = _main_with(*_HEA3, argv=["--sarif", str(_sp), "-o", str(_jp)], out=_Out(), extra={"write_file": _fail_on("fail.sarif")})
check("when the SARIF write fails first, the JSON written after it carries exit 1",
      _rc == 1 and json.loads(_jp.read_text(encoding="ascii")).get("exit_code") == 1 and "cannot write the SARIF" in _e, _e[-300:])
_sp2, _jp2 = _ad / "ok.sarif", _ad / "fail.json"
_rc, _o, _e = _main_with(*_HEA3, argv=["--sarif", str(_sp2), "-o", str(_jp2)], out=_Out(), extra={"write_file": _fail_on("fail.json")})
check("when the JSON write fails after the SARIF was written, the run exits 1 and says the SARIF's exit code is stale",
      _rc == 1 and "SARIF document already written says exit 2" in _e and "stale" in _e, _e[-300:])
_bad = {"version": "2.1.0", "runs": []}
_schema_neg = {"type": "object", "required": ["version"], "additionalProperties": False,
               "properties": {"version": {"enum": ["2.1.0"]}, "runs": {"type": "array", "items": {"$ref": "#/definitions/r"}}},
               "definitions": {"r": {"type": "object", "properties": {"level": {"enum": ["error", "warning", "note", "none"]}}}}}
def _rejects(node, schema=_schema_neg):
    try:
        schema_check(node, schema, schema)
        return False
    except SchemaError:
        return True
check("the validator rejects a missing version, an extra key, a bad level, a $ref outside the document and an unknown keyword",
      _rejects({"runs": []}) and _rejects(dict(_bad, extra=1)) and _rejects({"version": "2.1.0", "runs": [{"level": "fatal"}]})
      and _rejects({}, {"$ref": "http://example.invalid/x"}) and _rejects("x", {"const": "x"})
      and not _rejects({"version": "2.1.0", "runs": [{"level": "note"}]}))
_SCHEMA_FILE = FIX / "sarif-schema-2.1.0.json"
if _SCHEMA_FILE.is_file() and hashlib.sha256(_SCHEMA_FILE.read_bytes()).hexdigest() == SARIF_SCHEMA_SHA256:
    _schema = json.loads(_SCHEMA_FILE.read_text(encoding="utf-8"))
    _docs = [_sarif_of(*_HEA3, extra=_own_as())[1], _sarif_of(*_HEA3, statuses={"nft": "failed"})[1],
             _sarif_of(*_HEA3, extra=dict(_own_as(), read_nft=_boom))[1], _sarif_of(_mcan, [], containers=_cv)[1],
             _sarif_of(*_HEA3, argv=["--accept", _acc([_E()])], extra=_own_as())[1]]
    _errs = []
    for _d in _docs:
        try:
            schema_check(_d, _schema, _schema)
        except SchemaError as e:
            _errs.append(str(e))
    check("SARIF: full check against the official schema (sha256 pinned): a clean, a partial, an error, a Docker and an "
          "accepted run all validate", not _errs and all(_docs), str(_errs)[:400])
    check("the official schema rejects a SARIF without version and one with a bad result level",
          _rejects({k: v for k, v in _docs[0].items() if k != "version"}, _schema)
          and _rejects(json.loads(json.dumps(_docs[0]).replace('"level": "warning"', '"level": "fatal"')), _schema))
else:
    skip("SARIF: full check against the official schema SKIPPED (save the schema from SARIF_SCHEMA_URL as "
         "tests/fixtures/sarif-schema-2.1.0.json)")
    skip("the official schema rejects a SARIF without version and one with a bad result level (needs the schema file)")

print("Docker's daemon: the wiped-rules gap")
def _fake_proc(procs, self_net="net:[4026531840]", self_mnt="mnt:[4026531841]", btime=1000):
    root = Path(tempfile.mkdtemp(prefix="wg_proc_"))
    (root / "self" / "ns").mkdir(parents=True)
    os.symlink(self_net, root / "self" / "ns" / "net")
    os.symlink(self_mnt, root / "self" / "ns" / "mnt")
    (root / "stat").write_text(f"cpu 1 2 3\nbtime {btime}\n", encoding="ascii")
    for pid, p in procs.items():
        d = root / str(pid)
        (d / "ns").mkdir(parents=True)
        (d / "status").write_text(f"Name:\t{p.get('name', 'x')}\nUid:\t{p.get('uid', '0 0 0 0').replace(' ', chr(9))}\n",
                                  encoding="ascii")
        if p.get("exe"):
            os.symlink(p["exe"], d / "exe")
        os.symlink(p.get("net", self_net), d / "ns" / "net")
        os.symlink(self_mnt, d / "ns" / "mnt")
        (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in p.get("args", [p.get("exe") or "x"])) + b"\0")
        (d / "stat").write_text(f"{pid} ({p.get('name', 'x')}) S " + " ".join(["0"] * 18) + f" {p.get('ticks', 0)} 0 0",
                                encoding="ascii")
    return root
_DD = {"name": "dockerd", "exe": "/usr/bin/dockerd", "args": ["/usr/bin/dockerd", "-H", "fd://", "--containerd=/run/c.sock"]}
_C_NAMES = ("found: one root dockerd with a known executable in this namespace, with its command line",
            "absent: no root process named dockerd or running a known dockerd executable",
            "a root process named dockerd with a deleted or unknown executable is unknown, never absent",
            "a dockerd in another network namespace alone is unknown; next to the one in this namespace it is ignored",
            "a non-root dockerd (rootless) or a user's process named dockerd is ignored (absent)",
            "not root: unknown, never absent")
if _POSIX:
    _d = tool.find_dockerd(_fake_proc({100: _DD, 7: {"name": "sshd", "exe": "/usr/sbin/sshd"}}), euid=0)
    check(_C_NAMES[0], _d["state"] == "found" and _d["pid"] == 100 and _d["args"][:3] == ["/usr/bin/dockerd", "-H", "fd://"], str(_d))
    check(_C_NAMES[1], tool.find_dockerd(_fake_proc({7: {"name": "sshd", "exe": "/usr/sbin/sshd"}, 2: {"name": "kthreadd"}}),
                                         euid=0)["state"] == "absent")
    _u1 = tool.find_dockerd(_fake_proc({100: dict(_DD, exe="/usr/bin/dockerd (deleted)")}), euid=0)
    _u2 = tool.find_dockerd(_fake_proc({100: dict(_DD, exe="/opt/x/dockerd")}), euid=0)
    check(_C_NAMES[2], _u1["state"] == _u2["state"] == "unknown" and "executable" in _u1["note"], f"{_u1} {_u2}")
    _n1 = tool.find_dockerd(_fake_proc({100: dict(_DD, net="net:[1]")}), euid=0)
    _n2 = tool.find_dockerd(_fake_proc({100: _DD, 200: dict(_DD, net="net:[1]")}), euid=0)
    check(_C_NAMES[3], _n1["state"] == "unknown" and "another namespace" in _n1["note"] and _n2["state"] == "found", f"{_n1} {_n2}")
    check(_C_NAMES[4], tool.find_dockerd(_fake_proc({100: dict(_DD, uid="1000 1000 1000 1000"),
                                                     101: {"name": "dockerd", "exe": "/home/u/dockerd", "uid": "1000 1000 1000 1000"}}),
                                         euid=0)["state"] == "absent")
    check(_C_NAMES[5], tool.find_dockerd(_fake_proc({100: _DD}), euid=1000)["state"] == "unknown")
else:
    for _n in _C_NAMES:
        skip(_n + " (POSIX: the fixture uses links)")
check("dockerd's flags: --iptables=false, a bare --iptables, --data-root in both forms, a relative path is bad",
      tool.dockerd_flags(["d", "--iptables=false"])["iptables"] is False and tool.dockerd_flags(["d", "--iptables"])["iptables"] is True
      and tool.dockerd_flags(["d", "--data-root", "/srv/docker"])["data_root"] == "/srv/docker"
      and tool.dockerd_flags(["d", "--data-root=/srv/d"])["data_root"] == "/srv/d"
      and tool.dockerd_flags(["d", "--data-root=rel"])["bad"] and tool.dockerd_flags(["d", "--iptables=maybe"])["bad"]
      and tool.dockerd_flags(["d", "--config-file=/etc/x/../y.json"])["bad"])
_dj = Path(tempfile.mkdtemp(prefix="wg_dj_"))
def _settings(args=(), text=None):
    path = _dj / f"d{_an[0]}.json"
    _an[0] += 1
    if text is not None:
        path.write_text(text, encoding="ascii")
    return tool.docker_settings({"args": ["/usr/bin/dockerd", *args]}, daemon_json=path, owner_uid=None)
check("settings: no daemon.json means iptables on and the default data root; daemon.json iptables false is read",
      _settings() == {"state": "ok", "iptables": True, "data_root": tool.DOCKER_ROOT, "note": ""}
      and _settings(text='{"iptables": false}')["iptables"] is False)
check("the command line wins over daemon.json; --config-file names the file read",
      _settings(["--iptables=false"], '{"iptables": true}')["iptables"] is False
      and _settings(["--data-root=/srv/x"], '{"data-root": "/var/other"}')["data_root"] == Path("/srv/x"))
_cf = _dj / "other.json"
_cf.write_text('{"iptables": false}', encoding="ascii")
check("--config-file is followed when it is an absolute path", _settings([f"--config-file={_cf.as_posix()}"])["iptables"] is False
      if _POSIX else _settings([f"--config-file=/{_cf.as_posix().lstrip('/')}"])["state"] in ("ok", "unknown"))
check("a non-boolean iptables, an nftables backend, a bad data-root or a broken daemon.json is unknown, never a default",
      all(_settings(text=t)["state"] == "unknown" for t in ('{"iptables": "no"}', '{"firewall-backend": "nftables"}',
                                                           '{"data-root": "rel"}', '{"iptables": true, "iptables": false}'))
      and _settings(["--firewall-backend=nftables"])["state"] == "unknown")
check("StartedAt is read as RFC 3339 UTC with nanoseconds; anything else is None",
      tool._started_at("1970-01-01T00:16:40.5Z") == 1000.5 and tool._started_at("1970-01-01T00:16:40Z") == 1000.0
      and tool._started_at("1970-01-01T00:16:40+02:00") is None and tool._started_at(None) is None)
_px = {"pid": 4242, "comm": "docker-proxy", "uid": 0, "exe": "/usr/bin/docker-proxy"}
_lp = dict(_L("tcp", 4, "0.0.0.0", 8080, 0, 9), owners=[_px])
_cw = {"name": "web", "ports": [{"proto": "tcp", "port": 8080, "host_ip": "0.0.0.0", "container_port": 80}], "pid": None, "started": None}
check("a docker-proxy (by executable and uid) on one of the container's ports shows it is running",
      tool.container_alive(_cw, [_lp]) and not tool.container_alive(_cw, [dict(_lp, owners=[dict(_px, uid=1000)])])
      and not tool.container_alive(_cw, []))
if _POSIX and hasattr(os, "sysconf"):
    _tk = os.sysconf("SC_CLK_TCK")
    _pp = _fake_proc({500: {"name": "sleep", "exe": "/bin/sleep", "ticks": 10 * _tk}}, btime=1000)
    check("State.Pid alive and started within 2 s of StartedAt counts; a reused pid (an hour off) or no pid does not",
          tool.container_alive(dict(_cw, pid=500, started="1970-01-01T00:16:50.3Z"), [], proc=_pp)
          and not tool.container_alive(dict(_cw, pid=500, started="1970-01-01T01:16:50Z"), [], proc=_pp)
          and not tool.container_alive(dict(_cw, pid=501, started="1970-01-01T00:16:50Z"), [], proc=_pp))
else:
    skip("State.Pid alive and started within 2 s of StartedAt counts (POSIX)")
_CW = dict(_cw, image="busybox:latest", running=True, addrs=["172.17.0.2"], id12="cccccccccccc")
_dfound = {"find_dockerd": lambda *a, **k: {"state": "found", "pid": 77, "args": ["/usr/bin/dockerd"], "note": ""},
           "docker_settings": lambda *a, **k: {"state": "ok", "iptables": True, "data_root": tool.DOCKER_ROOT, "note": ""},
           "read_owners": lambda *a, **k: {"status": "ok", "owners": {9: [_px]}, "note": ""}}
_mw = _inet([_dport(8080), _ACC], policy="drop")
_so = _Out()
_rc, _o, _e = _main_with(_mw, [_L("tcp", 4, "0.0.0.0", 8080, 0, 9)], containers=[_CW], extra=_dfound, out=_so)
_wd = json.loads(_so.getvalue() or "{}")
check("C: dockerd runs with iptables on, the kernel holds none of Docker's rules, and a live container publishes 8080: "
      "HEA004 says Docker's rules are missing (exit 2), the docker reader is ok",
      _rc == 2 and any(f["id"] == "HEA004" and f["port"] == 8080 and "none of Docker's rules" in f["message"] for f in _wd.get("findings", []))
      and _wd.get("readers", {}).get("docker", {}).get("status") == "ok", f"{_rc} {_e[-400:]!r}")
check("HEA004 (C): the sentence says Docker's daemon runs",
      any(f["id"] == "HEA004" and f["port"] == 8080 and "Docker's daemon runs" in f["message"] for f in _wd.get("findings", [])),
      str([f["message"] for f in _wd.get("findings", [])])[:300])
_rc, _o, _e = _main_with(_mw, [_L("tcp", 4, "0.0.0.0", 8080, 0, 9)], containers=[_CW], out=_Out(),
                         extra=dict(_dfound, docker_settings=lambda *a, **k: {"state": "ok", "iptables": False,
                                                                               "data_root": tool.DOCKER_ROOT, "note": ""}))
check("C: with Docker's iptables off there is no HEA004 and the run says why", _rc == 0 and "iptables off" in _e, f"{_rc} {_e[-300:]!r}")
_rc, _o, _e = _main_with(_mw, [], containers=[_CW], out=_Out(),
                         extra=dict(_dfound, docker_settings=lambda *a, **k: {"state": "unknown", "iptables": None,
                                                                               "data_root": None, "note": "x"}))
check("C: dockerd's settings unknown: the docker reader is partial (exit 3), no finding", _rc == 3 and "docker partial" in _e, _e[-300:])
_dunk = {"find_dockerd": lambda *a, **k: {"state": "unknown", "pid": None, "args": [], "note": "a root process named dockerd"}}
check("dockerd unknown with Docker's folder present is partial; without the folder it is not-applicable",
      _main_with(_mw, [], out=_Out(), extra=dict(_dunk, docker_folder=lambda: True))[0] == 3
      and _main_with(_mw, [], out=_Out(), extra=_dunk)[0] == 0)
_dout = _Out()
_rc, _o, _e = _main_with(_mw, [], out=_dout, extra={"docker_folder": lambda: True})
check("dockerd absent with Docker's folder present: full sight, no finding, and the JSON note says 'dockerd was not found'; "
      "with no published port the terminal leaves it out (W-O3)",
      _rc == 0 and any("dockerd was not found" in n for n in json.loads(_dout.getvalue() or "{}").get("notes", []))
      and "dockerd was not found" not in _e and "not running" not in _e, _e[-300:])
_r = _fd(_docker_rules_with(), containers=_c7, alive=lambda c: False)
check("in the kernel-has-Docker case too, a container whose config says running but has no live process gives no "
      "HEA004, only a note", ("HEA004", 7777, "tcp", (4,)) not in _ids(_r) and any("stale" in n for n in _r["notes"]), str(_r["notes"]))

print("Output battery (each channel x each failure; on Windows through fakes, since wallgap refuses non-Linux systems)")
class _EinvalOut(io.StringIO):
    def write(self, s):
        raise OSError(tool.errno.EINVAL, "Invalid argument")
def _raise(err):
    def fake(*a, **k):
        raise err
    return fake
_bd = Path(tempfile.mkdtemp(prefix="wg_bat_"))
_rc, _o, _e = _main_with(*_HEA3, out=_EinvalOut())
check("stdout gone with EINVAL (a Windows pipe whose reader left) exits 1", _rc == 1 and "cannot write the JSON" in _e)
for _chan, _flag in (("-o", "-o"), ("--sarif", "--sarif")):
    for _what, _err in (("a full disk", OSError(tool.errno.ENOSPC, "No space left on device")),
                        ("an unwritable target", PermissionError(tool.errno.EACCES, "Permission denied"))):
        _rc, _o, _e = _main_with(*_HEA3, argv=[_flag, str(_bd / "x.out")], out=_Out(), extra={"write_file": _raise(_err)})
        check(f"{_what} on {_chan} exits 1 and names the document", _rc == 1 and "cannot write the" in _e, f"{_rc} {_e[-200:]!r}")
    _rc, _o, _e = _main_with(*_HEA3, argv=[_flag, str(_bd / "y.out")], out=_Out(), extra={"write_file": _raise(KeyboardInterrupt())})
    check(f"Ctrl+C while writing {_chan} exits 1 and leaves no temp file",
          _rc == 1 and not [p for p in _bd.iterdir() if p.name.endswith(".tmp")], f"{_rc} {_e[-200:]!r}")
_rc, _o, _e = _main_with(*_HEA3, argv=["--sarif", str(_bd / "m.sarif")], out=_Out(), statuses={"nft": "unchecked"})
check("a reader binary missing (nft unchecked) is partial on every channel: exit 4 with the finding, SARIF not successful",
      _rc == 4 and json.loads((_bd / "m.sarif").read_text(encoding="ascii"))["runs"][0]["invocations"][0]["executionSuccessful"] is False)
_rc, _o, _e = _main_with(*_HEA3, argv=["-o", str(_bd / "t.json")], out=_Out(), statuses={"nft": "failed"})
check("a reader that timed out (nft failed) is partial, and the JSON says so",
      _rc == 4 and json.loads((_bd / "t.json").read_text(encoding="ascii"))["sight"]["partial"] is True)
_rc, _o, _e = _main_with(*_HEA3, argv=["--sarif", str(_bd / "e.sarif"), "-o", str(_bd / "e.json")], out=_Out(),
                         extra={"read_listeners": _raise(OSError(tool.errno.EIO, "Input/output error"))})
check("an OS error in a reader exits 1 and writes the error document to both outputs",
      _rc == 1 and json.loads((_bd / "e.json").read_text(encoding="ascii")).get("error") == "os_error"
      and json.loads((_bd / "e.sarif").read_text(encoding="ascii"))["runs"][0]["invocations"][0]["exitCode"] == 1)

print("Failure battery")
_real_check = tool.check_platform
def _ctrl_c(*a, **k):
    raise KeyboardInterrupt
tool.check_platform = _ctrl_c
try:
    _rc, _o, _e = run_main([])
finally:
    tool.check_platform = _real_check
check("Ctrl+C during the checks exits 1, not 0", _rc == 1 and "interrupted" in _e, f"rc={_rc}")
def _os_error(*a, **k):
    raise OSError(5, "Input/output error")
tool.check_platform = _os_error
try:
    _rc, _o, _e = run_main([])
finally:
    tool.check_platform = _real_check
check("an OS error during the checks exits 1, not 0", _rc == 1 and "Input/output error" in _e, f"rc={_rc}")
_r = subprocess.run([sys.executable, "-B", str(SRC)], capture_output=True, text=True, timeout=120)
check("run without -I it exits 1, names -I and prints no traceback",
      _r.returncode == 1 and "-I" in _r.stderr and "Traceback" not in _r.stderr, _r.stderr[-200:])
_r = real([str(SRC)])
check("real process with -I exits 1 (non-Linux), or on Linux 3 or 4 as a normal user (0 to 4 as root), with "
      "no traceback",
      _r.returncode in (((0, 2, 3, 4) if os.geteuid() == 0 else (3, 4)) if LINUX else (1,)) and "Traceback" not in _r.stderr,
      f"{_r.returncode} {_r.stderr[-200:]}")
_r = real([str(SRC), "--bogus"])
check("real process: a usage error exits 1 with usage on stderr", _r.returncode == 1 and "usage" in _r.stderr and _r.stdout == "")

print("firewalld: XML is read safely")
def _fwx(data):
    try:
        return tool.fw_xml_children(data)
    except tool.FirewalldError as e:
        return "refused: " + str(e)
def _fwr(data):
    got = _fwx(data)
    return got if isinstance(got, str) else ""
check("firewalld XML: the root and only its direct children are returned (a port inside a rich rule is not a child)",
      _fwx(b'<zone target="DROP"><port port="1" protocol="tcp"/><rule><port port="2" protocol="tcp"/></rule></zone>')
      == (("zone", {"target": "DROP"}), [("port", {"port": "1", "protocol": "tcp"}), ("rule", {})]))
check("firewalld XML: a DOCTYPE is refused, even one without an entity",
      _fwr(b'<!DOCTYPE zone><zone/>').startswith("refused: a document type"), _fwr(b'<!DOCTYPE zone><zone/>'))
_bomb = (b'<?xml version="1.0"?><!DOCTYPE z [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
         b'<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><zone><short>&c;</short></zone>')
check("firewalld XML: an entity expansion document and an external entity are refused before any element is built",
      _fwr(_bomb).startswith("refused: a document type")
      and _fwr(b'<!DOCTYPE z SYSTEM "file:///etc/shadow"><zone/>').startswith("refused: a document type"), _fwr(_bomb))
check("firewalld XML: nesting past the cap, too many elements, broken XML, text input and an empty document are refused",
      "nested deeper than" in _fwr(b"<a>" * 40 + b"</a>" * 40)
      and "more than" in _fwr(b"<zone>" + b"<x/>" * (tool.FW_XML_ELEMENTS + 1) + b"</zone>")
      and "not well-formed" in _fwr(b"<zone>") and "must be bytes" in _fwr("<zone/>") and "not well-formed" in _fwr(b""))

print("firewalld: zones and services")
_ZPUB = (b'<?xml version="1.0" encoding="utf-8"?>\n<zone>\n  <short>Public</short>\n  <service name="ssh"/>\n'
         b'  <service name="dhcpv6-client"/>\n  <port protocol="tcp" port="8080"/>\n  <port protocol="udp" port="6000-6010"/>\n'
         b'  <rule family="ipv4"><source address="192.0.2.0/24"/><port protocol="tcp" port="7000"/><accept/></rule>\n'
         b'  <forward-port port="80" protocol="tcp" to-port="8081"/>\n</zone>\n')
_ZHOME = b'<zone><port port="5432" protocol="tcp"/></zone>'
_SSSH = b'<service><short>SSH</short><port protocol="tcp" port="22"/></service>'
_SDHCP = b'<service><port protocol="udp" port="546"/></service>'
_z = tool.parse_zone(_ZPUB)
check("firewalld zone: services, ports and port ranges are read; a rich rule and a forward-port are counted as not read",
      _z == {"target": None, "services": ["ssh", "dhcpv6-client"], "ports": [("tcp", 8080, 8080), ("udp", 6000, 6010)],
             "bad": 0, "not_read": 2}, str(_z))
_z = tool.parse_zone(b'<zone target="WHAT"><port port="0" protocol="tcp"/><port port="9-8" protocol="tcp"/>'
                     b'<port port="99999" protocol="tcp"/><port port="22" protocol="icmp"/><port port="ssh" protocol="tcp"/>'
                     b'<service name="../x"/><port port="22" protocol="tcp"/></zone>')
check("firewalld zone: a bad target, port 0, a reversed range, a port past 65535, another protocol, a named port and a bad "
      "service name are counted, and the good port is still read",
      _z["bad"] == 7 and _z["ports"] == [("tcp", 22, 22)] and _z["target"] is None and _z["services"] == [], str(_z))
_msgs = []
for _bad in (b'<service><port port="22" protocol="tcp"/></service>', b'<zone', b'<!DOCTYPE zone><zone/>'):
    try:
        tool.parse_zone(_bad)
        _msgs.append("")
    except tool.FirewalldError as e:
        _msgs.append(str(e))
check("firewalld zone: another root element, broken XML and a DOCTYPE are refused with the reason",
      "not zone" in _msgs[0] and "not well-formed" in _msgs[1] and "document type" in _msgs[2], str(_msgs))
_s = tool.parse_service(b'<service><port port="" protocol="udp"/><port port="137-138" protocol="udp"/>'
                        b'<include service="samba-client"/><include service="a/b"/><port port="x" protocol="tcp"/></service>')
check("firewalld service: a protocol without a port is skipped, ranges and includes are read, a bad include and port counted",
      _s == {"ports": [("udp", 137, 138)], "includes": ["samba-client"], "bad": 2}, str(_s))
_fs = {"zones": {}, "services": {"a": tool.parse_service(b'<service><include service="b"/></service>'),
                                 "b": tool.parse_service(b'<service><include service="a"/><include service="gone"/>'
                                                         b'<port port="22" protocol="tcp"/></service>')}}
for _n in range(12):
    _fs["services"][f"d{_n}"] = tool.parse_service(f'<service><include service="d{_n + 1}"/></service>'.encode())
_fs["services"]["d12"] = tool.parse_service(b'<service><port port="2222" protocol="tcp"/></service>')
check("firewalld service: includes are followed (a cycle ends, a missing one is named) and stop after the depth cap",
      tool.fw_service_ports(_fs, "a") == ([("tcp", 22, 22)], ["gone"])
      and tool.fw_service_ports(_fs, f"d{12 - tool.FW_INCLUDE_DEPTH}")[0] == [("tcp", 2222, 2222)]
      and tool.fw_service_ports(_fs, f"d{11 - tool.FW_INCLUDE_DEPTH}")[0] == [], str(tool.fw_service_ports(_fs, "a")))

print("firewalld: files are read safely")
check("firewalld: /usr/lib/firewalld is read first and /etc/firewalld after it, so /etc replaces a same-name file",
      tool.FIREWALLD_DIRS == (Path("/usr/lib/firewalld"), Path("/etc/firewalld")))
check("firewalld: not root is unchecked and reads nothing",
      tool.read_firewalld(euid=1000, roots=(TMP,))["status"] == "unchecked")
check("firewalld: no firewalld folder is not-applicable (firewalld is not installed)",
      tool.read_firewalld(euid=0, roots=(TMP / "no-fw-a", TMP / "no-fw-b"), owner_uid=_ME)["status"] == "not-applicable")
def _fwroot(name, zones=(), services=()):
    d = TMP / name
    if d.exists():
        shutil.rmtree(d)
    for sub, items in (("zones", zones), ("services", services)):
        (d / sub).mkdir(parents=True)
        for fname, data in items:
            (d / sub / fname).write_bytes(data)
    return d
if _POSIX:
    _usr = _fwroot("fw-usr", zones=[("public.xml", _ZPUB), ("work.xml", b'<zone><port port="1234" protocol="tcp"/></zone>')],
                   services=[("ssh.xml", _SSSH), ("dhcpv6-client.xml", _SDHCP)])
    _etc = _fwroot("fw-etc", zones=[("home.xml", _ZHOME), ("work.xml", b'<zone><port port="4321" protocol="tcp"/></zone>'),
                                    ("notes.txt", b"not xml")])
    _r = tool.read_firewalld(euid=0, roots=(_usr, _etc), owner_uid=_ME)
    check("firewalld: zones and services from both folders are read; a same-name zone in the later folder replaces the earlier",
          _r["status"] == "ok" and sorted(_r["zones"]) == ["home", "public", "work"] and sorted(_r["services"]) == ["dhcpv6-client", "ssh"]
          and _r["zones"]["work"]["ports"] == [("tcp", 4321, 4321)], str(_r)[:400])
    (_etc / "zones" / "public.xml").write_bytes(b'<zone><port port="1" protocol="tcp"/></zone>')
    os.chmod(_etc / "zones" / "public.xml", 0o664)
    _r = tool.read_firewalld(euid=0, roots=(_usr, _etc), owner_uid=_ME)
    check("firewalld: a later file that is writable by group or others is untrusted and never falls back to the earlier file",
          _r["status"] == "untrusted" and "public" not in _r["zones"] and "public.xml" in _r["note"], str(_r)[:400])
    os.chmod(_etc / "zones" / "public.xml", 0o644)
    os.unlink(_etc / "zones" / "public.xml")
    os.mkfifo(_etc / "zones" / "fifo.xml")
    os.symlink(_usr / "zones" / "public.xml", _etc / "zones" / "link.xml")
    _t0 = time.monotonic()
    _r = tool.read_firewalld(euid=0, roots=(_usr, _etc), owner_uid=_ME)
    check("firewalld: a FIFO and a link in a zones folder are untrusted, never read or waited on",
          _r["status"] == "untrusted" and "fifo" not in _r["zones"] and "link" not in _r["zones"]
          and time.monotonic() - _t0 < 5, str(_r)[:400])
    os.unlink(_etc / "zones" / "fifo.xml")
    os.unlink(_etc / "zones" / "link.xml")
    (_etc / "zones" / "big.xml").write_bytes(b"<zone>" + b" " * tool.FW_FILE_CAP + b"</zone>")
    (_etc / "zones" / ("x" * 18 + ".xml")).write_bytes(b"<zone/>")
    (_etc / "zones" / "bad.xml").write_bytes(b"<!DOCTYPE zone><zone/>")
    _r = tool.read_firewalld(euid=0, roots=(_usr, _etc), owner_uid=_ME)
    check("firewalld: a file past the cap is truncated, a name past 17 characters is skipped, a DOCTYPE file is failed; each "
          "is named and the rest is still read",
          _r["status"] == "failed" and "big.xml: passed the cap" in _r["note"] and "1 file name wallgap" in _r["note"]
          and "bad.xml: a document type" in _r["note"] and sorted(_r["zones"]) == ["home", "public", "work"], str(_r)[:500])
    for _n in ("big.xml", "x" * 18 + ".xml", "bad.xml"):
        os.unlink(_etc / "zones" / _n)
    for _n in range(tool.FW_FILES_MAX + 1):
        (_etc / "services" / f"s{_n:04d}.xml").write_bytes(b"<service/>")
    _r = tool.read_firewalld(euid=0, roots=(_usr, _etc), owner_uid=_ME)
    check("firewalld: a folder with more files than the cap is truncated, and the files under the cap are read",
          _r["status"] == "truncated" and "more than" in _r["note"] and len(_r["services"]) == tool.FW_FILES_MAX + 2, str(_r)[:300])
    shutil.rmtree(_etc / "services")
    os.chmod(_etc / "zones", 0o775)
    _r = tool.read_firewalld(euid=0, roots=(_usr, _etc), owner_uid=_ME)
    os.chmod(_etc / "zones", 0o755)
    check("firewalld: a zones folder writable by group or others is untrusted and nothing in it is read",
          _r["status"] == "untrusted" and "home" not in _r["zones"] and _r["zones"]["work"]["ports"] == [("tcp", 1234, 1234)],
          str(_r)[:300])
else:
    for _n in ("zones and services from both folders are read", "a later file that is writable by group or others",
               "a FIFO and a link in a zones folder", "a file past the cap is truncated", "a folder with more files than the cap",
               "a zones folder writable by group or others"):
        skip(f"firewalld: {_n} (POSIX)")

print("firewalld: labels (synthetic inet firewalld ruleset, not captured from a real firewalld)")
def _fwmodel(*more):
    return _mod(_T("inet", "firewalld"), _C("inet", "firewalld", "filter_INPUT", "input", "accept"),
                _C("inet", "firewalld", "filter_IN_public_allow"),
                _R("inet", "firewalld", "filter_INPUT", _J("filter_IN_public_allow")),
                _R("inet", "firewalld", "filter_INPUT", {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}),
                *(_R("inet", "firewalld", "filter_IN_public_allow", _dport(p), _ACC) for p in (22, 8080, 9000)), *more)
def _fwd(zones=None, services=None):
    zones = {"public": _ZPUB, "home": _ZHOME} if zones is None else zones
    services = {"ssh": _SSSH, "dhcpv6-client": _SDHCP} if services is None else services
    return {"status": "ok", "note": "", "zones": {k: tool.parse_zone(v) for k, v in zones.items()},
            "services": {k: tool.parse_service(v) for k, v in services.items()}}
def _fwl(model=None, fw=None, ports=(22, 8080, 9000, 5432, 7000)):
    m = _fwmodel() if model is None else model
    ls = [tool.make_listener("tcp", 4, "0.0.0.0", p, 0, i) for i, p in enumerate(ports)]
    tool.judge_listeners(ls, m)
    notes = tool.attach_firewalld_labels(ls, m, _fwd() if fw is None else fw)
    return {x["port"]: x["input"][4]["labels"] for x in ls}, {x["port"]: x["input"][4]["verdict"] for x in ls}, notes
_lb, _vd, _nt = _fwl()
check("firewalld labels: the synthetic ruleset allows 22, 8080 and 9000 and rejects the rest",
      _vd == {22: "allow", 8080: "allow", 9000: "allow", 5432: "deny", 7000: "deny"}, str(_vd))
check("firewalld labels: a port a saved zone opens, by service or by port, gets that zone; the label never changes the verdict",
      _lb[22] == ['firewalld (basic): zone "public" opens 22/tcp with service "ssh"']
      and _lb[8080] == ['firewalld (basic): zone "public" opens 8080/tcp'] and _lb[7000] == [], str(_lb))
check("firewalld labels: accepted by firewalld's table but in no saved zone (runtime-only) gives a note, no label",
      _lb[9000] == [] and any(n.startswith("9000/tcp (IPv4) is accepted by a rule in firewalld's table") for n in _nt), str(_nt))
check("firewalld labels: a saved zone opens it but the kernel denies it gives a note, no label",
      _lb[5432] == [] and any(n.startswith("5432/tcp (IPv4): a saved zone opens it, but the kernel denies it") for n in _nt), str(_nt))
_lb, _vd, _nt = _fwl(fw=_fwd(zones={"trusted": b'<zone target="ACCEPT"/>', "public": _ZPUB}))
check("firewalld labels: a zone with target ACCEPT says it accepts every port, next to the zone that opens the port",
      _lb[22] == ['firewalld (basic): zone "public" opens 22/tcp with service "ssh"',
                  'firewalld (basic): zone "trusted" accepts every port (target ACCEPT)']
      and _lb[9000] == ['firewalld (basic): zone "trusted" accepts every port (target ACCEPT)'], str(_lb))
_lb, _vd, _nt = _fwl(model=_inet([_dport(22), _ACC], policy="drop"))
check("firewalld labels: no inet firewalld table in the kernel gives no labels, and the report says so",
      all(v == [] for v in _lb.values()) and any("no inet firewalld table" in n for n in _nt), str(_nt))
_lb, _vd, _nt = _fwl(model=_mod(_T("inet", "firewalld"), _T("inet", "t"), _C("inet", "t", "c", "input", "drop"),
                                 _R("inet", "t", "c", _dport(22), _ACC)))
check("firewalld labels: a port accepted by another table's rule, not firewalld's, gets no firewalld label",
      _vd[22] == "allow" and _lb[22] == [] and not any("22/tcp" in n for n in _nt), f"{_lb} {_nt}")
_lb, _vd, _nt = _fwl(model=_mod(_T("inet", "firewalld"), _C("inet", "firewalld", "filter_INPUT", "input", "accept")))
check("firewalld labels: a port allowed only by the policy of firewalld's base chain (no accept rule) gets no label",
      _vd[22] == "allow" and _lb[22] == [] and _lb[8080] == [], f"{_vd} {_lb}")
_lb, _vd, _nt = _fwl(fw=_fwd(zones={"public": b'<zone><service name="nope"/><service name="ssh"/></zone>'}))
check("firewalld labels: a zone naming a service no file defines is reported; its other services still label",
      _lb[22] == ['firewalld (basic): zone "public" opens 22/tcp with service "ssh"']
      and any('service "nope", which no service file defines' in n for n in _nt), str(_nt))
_tb, _ms = tool.fw_zone_table(_fwd(zones={"z": b'<zone target="ACCEPT"><service name="ssh"/><service name="ssh"/>'
                                                b'<service name="gone"/><port port="20-30" protocol="tcp"/></zone>'}))
check("firewalld zone table: each zone is resolved once (own ports first, then each service's), a missing service once",
      _tb == [("z", True, [("tcp", 20, 30, None), ("tcp", 22, 22, "ssh"), ("tcp", 22, 22, "ssh")])] and _ms == ["gone"], f"{_tb} {_ms}")
check("firewalld labels: a service named twice gives one label; a zone's own port and its service both show",
      tool._fw_opens(_tb[0], "tcp", 22) == ['firewalld (basic): zone "z" accepts every port (target ACCEPT)',
                                            'firewalld (basic): zone "z" opens 22/tcp', 'firewalld (basic): zone "z" opens 22/tcp '
                                            'with service "ssh"'] and tool._fw_opens(_tb[0], "udp", 22)[1:] == [],
      str(tool._fw_opens(_tb[0], "tcp", 22)))
_lb, _vd, _nt = _fwl(fw=_fwd(zones={'pub"lic': b'<zone><port port="22" protocol="tcp"/></zone>'}))
check("firewalld labels: a zone name is quoted with its quotes escaped",
      _lb[22] == ['firewalld (basic): zone "pub' + chr(92) + '"lic" opens 22/tcp'], str(_lb))
_ls = [tool.make_listener("tcp", 4, "0.0.0.0", 22, 0, 1)]
tool.judge_listeners(_ls, _fwmodel())
_ls[0]["input"][4]["labels"] = ["ufw: allow 22/tcp"]
tool.attach_firewalld_labels(_ls, _fwmodel(), _fwd())
check("firewalld labels: added after any ufw label, never replacing it",
      _ls[0]["input"][4]["labels"] == ["ufw: allow 22/tcp", 'firewalld (basic): zone "public" opens 22/tcp with service "ssh"'])
check("firewalld labels: no model or no saved zone does nothing",
      tool.attach_firewalld_labels(_ls, None, _fwd()) == [] and tool.attach_firewalld_labels(_ls, _fwmodel(), _fwd(zones={})) == [])

print("Evidence wording")
_mj = _inet([_J("gone")], policy="drop")
_ej = tool.judge(_mj, _pk(22))
_rj = _fd(_mj, [_S22])
_wj = json.dumps(_rj["findings"])
check("a jump to a chain that is not in the ruleset is named with its chain, never as 'rule None'",
      _ej["verdict"] == "unknown" and tool._by(_ej["decided_by"][0]) == 'a jump to a chain that is not in the ruleset (inet table "t" chain "gone")'
      and "rule None" not in _wj and "None in" not in _wj, f"{[tool._by(e) for e in _ej['decided_by']]} {_wj[:300]}")

print("Untracked and rewritten packets on the prerouting path")
_UNTRACKED_OK = _R("inet", "t", "c", _cs(["established", "related", "untracked"]), _ACC)
def _raw(*rules):
    return [_T("inet", "raw"), _C("inet", "raw", "pre", "prerouting", "accept", prio=-300),
            *(_R("inet", "raw", "pre", *r) for r in rules)]
_mu = _mod(*_raw([_dport(53, "udp"), {"notrack": None}]), _T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _UNTRACKED_OK)
_eu = tool.judge(_mu, _pk(53, proto="udp"))
check("a notrack rule for the port on the prerouting path makes a deny conditional (an untracked packet can match "
      "ct state untracked), and names the rule",
      _eu["verdict"] == "conditional" and tool.UNTRACK_NOTE in _eu["notes"]
      and any(e["chain"] == "pre" for e in _eu["not_modelled"]), str(_eu))
_mo = _mod(*_raw([_dport(54, "udp"), {"notrack": None}]), _T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _UNTRACKED_OK)
check("a notrack rule for another port leaves the verdict a deny",
      _v(_mo, 53, proto="udp") == "deny" and _v(_mo, 54, proto="udp") == "conditional")
_ml = _lg("*raw", ":PREROUTING ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]", "-A PREROUTING -p udp -m udp --dport 53 -j CT --notrack",
          "COMMIT", "*filter", ":INPUT DROP [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
          "-A INPUT -m conntrack --ctstate UNTRACKED -j ACCEPT", "COMMIT")
check("the iptables form (-j CT --notrack in raw PREROUTING, --ctstate UNTRACKED -j ACCEPT) is conditional too, never deny",
      _v(_ml, 53, proto="udp") == "conditional" and _v(_ml, 54, proto="udp") == "deny")
_mm = _mod(*_raw([_dport(8080), {"mangle": {"key": {"payload": {"protocol": "tcp", "field": "dport"}}, "value": 22}}]),
           _T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _R("inet", "t", "c", _dport(8080), _ACC))
check("a prerouting rule that rewrites the destination port makes the verdict for that port conditional",
      _v(_mm, 8080) == "conditional" and _v(_mm, 9090) == "deny")
_mb = _mod(*_raw([_ACC], *[[_M(_P("ip", "saddr"), "192.0.2.1"), _ACC]] * 3000), _T("inet", "t"),
           _C("inet", "t", "c", "input", "drop"))
_eb = tool.judge(_mb, _pk(22), budget=500)
check("step budget: the walk over the prerouting rules that could stop connection tracking counts in the budget too",
      _eb["verdict"] == "unknown" and "step budget" in " ".join(_eb["notes"]), str(_eb)[:300])
check("step budget: the same prerouting rules within the default budget leave the verdict a deny", _v(_mb, 22) == "deny")
_INPUT_DROP = (_T("inet", "t"), _C("inet", "t", "c", "input", "drop"), _UNTRACKED_OK)
_mj = _mod(*_raw([_dport(53, "udp"), _J("notr")]), _C("inet", "raw", "notr"), _R("inet", "raw", "notr", {"notrack": None}),
           *_INPUT_DROP)
check("a notrack in a chain the prerouting chain jumps to makes a deny conditional; a port the jump does not match stays a deny",
      _v(_mj, 53, proto="udp") == "conditional" and _v(_mj, 54, proto="udp") == "deny")
_mlj = _lg("*raw", ":PREROUTING ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]", ":NOTR - [0:0]",
           "-A PREROUTING -p udp -m udp --dport 53 -j NOTR", "-A NOTR -j CT --notrack", "COMMIT", "*filter",
           ":INPUT DROP [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
           "-A INPUT -m conntrack --ctstate UNTRACKED -j ACCEPT", "COMMIT")
check("the iptables form with the notrack in a user chain of the raw table is conditional too, never deny",
      _v(_mlj, 53, proto="udp") == "conditional" and _v(_mlj, 54, proto="udp") == "deny")
_mvm = _mod(*_raw([{"vmap": {"key": _P("udp", "dport"), "data": {"set": [[53, _J("notr")]]}}}]),
            _C("inet", "raw", "notr"), _R("inet", "raw", "notr", {"notrack": None}), *_INPUT_DROP)
check("a notrack reached through a verdict map on the prerouting path makes a deny conditional; a port the map does not "
      "hold stays a deny", _v(_mvm, 53, proto="udp") == "conditional" and _v(_mvm, 54, proto="udp") == "deny")
_mvx = _mod(*_raw([{"vmap": {"key": _P("udp", "dport"), "data": "@nomap"}}]), *_INPUT_DROP)
check("a verdict map on the prerouting path whose elements cannot be read makes a deny conditional",
      _v(_mvx, 53, proto="udp") == "conditional")
_mvo = _mod(*_raw([{"vmap": {"key": _P("udp", "dport"), "data": {"map": "odd"}}}]), *_INPUT_DROP)
check("a verdict map on the prerouting path in a form wallgap does not read makes a deny conditional",
      _v(_mvo, 53, proto="udp") == "conditional")
_mvj = _mod(*_raw([{"vmap": {"key": _P("udp", "dport"), "data": {"set": [[53, {"jump": {"target": 5}}]]}}}]), *_INPUT_DROP)
check("a verdict map on the prerouting path whose jump target cannot be read makes a deny conditional; a port the map does "
      "not hold stays a deny", _v(_mvj, 53, proto="udp") == "conditional" and _v(_mvj, 54, proto="udp") == "deny")
_unread = {"rule": {"family": "inet", "table": "raw", "chain": "pre", "handle": 9001, "expr": "unreadable"}}
_vu = [_v(_mod(*_raw(), _unread, *_INPUT_DROP), 53, proto="udp"),
       _v(_mod(*_raw([_dport(53, "udp"), "unreadable"]), *_INPUT_DROP), 53, proto="udp"),
       _v(_mod(*_raw([_dport(53, "udp"), {"tproxy": {"port": 1}}]), *_INPUT_DROP), 53, proto="udp"),
       _v(_mod(*_raw([_dport(53, "udp"), {"tproxy": {"port": 1}}]), *_INPUT_DROP), 54, proto="udp"),
       _v(_mod(*_raw([_dport(53, "udp"), {"jump": {"target": 5}}]), *_INPUT_DROP), 53, proto="udp")]
check("a prerouting rule wallgap cannot read (the whole rule, one part, a statement it does not know, a jump target) makes "
      "a deny conditional, never a sure deny; a port its match rules out stays a deny",
      _vu == ["conditional", "conditional", "conditional", "deny", "conditional"], str(_vu))
_mls = _lg("*raw", ":PREROUTING ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
           "-A PREROUTING -p udp -m quux --quux 1 -j CT --notrack", "COMMIT", "*filter",
           ":INPUT DROP [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
           "-A INPUT -m conntrack --ctstate UNTRACKED -j ACCEPT", "COMMIT")
check("an iptables prerouting rule wallgap cannot read to its target makes a deny conditional; another protocol stays a deny",
      _v(_mls, 53, proto="udp") == "conditional" and _v(_mls, 53) == "deny")
_mlo = _lg("*raw", ":PREROUTING ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
           "-A PREROUTING -p udp -m udp --dport 53 -j RAWDNAT --to-destination 192.0.2.9", "COMMIT", "*filter",
           ":INPUT DROP [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
           "-A INPUT -m conntrack --ctstate UNTRACKED -j ACCEPT", "COMMIT")
_mlm = _lg("*raw", ":PREROUTING ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
           "-A PREROUTING -p udp -m udp --dport 53 -j MARK --set-mark 1", "COMMIT", "*filter",
           ":INPUT DROP [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
           "-A INPUT -m conntrack --ctstate UNTRACKED -j ACCEPT", "COMMIT")
check("an iptables prerouting target wallgap does not know (an add-on such as RAWDNAT) makes a deny conditional; a known "
      "target that cannot untrack (MARK) and a port the rule does not match stay a deny",
      _v(_mlo, 53, proto="udp") == "conditional" and _v(_mlo, 54, proto="udp") == "deny"
      and _v(_mlm, 53, proto="udp") == "deny")
_mxo = _mod(*_raw([_dport(53, "udp"), {"xt": {"type": "target", "name": "RAWDNAT"}}]), *_INPUT_DROP)
_mxm = _mod(*_raw([_dport(53, "udp"), {"xt": {"type": "target", "name": "MARK"}}]), *_INPUT_DROP)
check("the nft form: an xt target wallgap does not know on the prerouting path makes a deny conditional; a known target "
      "that cannot untrack (MARK) and a port the rule does not match stay a deny",
      _v(_mxo, 53, proto="udp") == "conditional" and _v(_mxo, 54, proto="udp") == "deny"
      and _v(_mxm, 53, proto="udp") == "deny")

print("Two NAT chains on prerouting")
_SRC = _M(_P("ip", "saddr"), {"prefix": {"addr": "198.51.100.0", "len": 24}})
_m2n = _mod(_T("ip", "n"), _C("ip", "n", "a", "prerouting", "accept", -110, "nat"), _C("ip", "n", "d", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "a", _SRC, _dport(8080), {"dnat": {"addr": "172.17.0.9", "port": 80}}),
            _R("ip", "n", "d", _dport(8080), {"dnat": {"addr": "172.17.0.2", "port": 80}}))
_fd2 = tool.find_dnat(_m2n, _net(), 4, "tcp", 8080)
_pub2 = tool.judge_published(_m2n, _net(), [])
_rec2 = next((r for r in _pub2["records"] if r["port"] == 8080 and r["family"] == 4), {})
check("a NAT chain that rewrites only some packets is followed by the later NAT chains: both targets are found and judged",
      _fd2["state"] == "maybe" and sorted(e["to"] for e in _fd2["rewrites"]) == [("172.17.0.2", 80), ("172.17.0.9", 80)]
      and sorted(t for t in _rec2.get("to", []) if t) == [("172.17.0.2", 80), ("172.17.0.9", 80)], f"{_fd2} {_rec2}")
_m1n = _mod(_T("ip", "n"), _C("ip", "n", "d", "prerouting", "accept", -100, "nat"),
            _R("ip", "n", "d", _dport(8080), {"dnat": {"addr": "172.17.0.2", "port": 80}}))
check("a NAT chain that rewrites every packet for the port still gives yes with its one target",
      tool.find_dnat(_m1n, _net(), 4, "tcp", 8080)["state"] == "yes")

print("Forwarding flags per interface")
def _fwdir(flags, ip_forward):
    d = Path(tempfile.mkdtemp(prefix="fwd_"))
    for name, value in flags.items():
        (d / "conf" / name).mkdir(parents=True)
        if value is not None:
            (d / "conf" / name / "forwarding").write_text(value, encoding="ascii")
    (d / "conf" / "lo").mkdir(parents=True, exist_ok=True)
    (d / "conf" / "lo" / "forwarding").write_text("1\n", encoding="ascii")
    (d / "ip_forward").write_text(ip_forward, encoding="ascii")
    return d
_f1 = _fwdir({"all": "0\n", "eth0": "1\n", "eth1": "0\n"}, "0\n")
_f0 = _fwdir({"all": "0\n", "eth0": "0\n", "eth1": "0\n"}, "0\n")
_fu = _fwdir({"all": "0\n", "eth0": None, "eth1": "0\n"}, "0\n")
check("forwarding: ip_forward 0 with one interface forwarding is on (the input device's flag decides); all flags 0 is "
      "off; an unreadable flag is unknown, never off; loopback's flag does not count",
      [tool._forwarding(d / "conf", d / "ip_forward") for d in (_f1, _f0, _fu)] == [True, False, None])
check("forwarding: with forwarding unknown the forward path is judged by the rules, never reported as off",
      tool.judge_forward(_inet(), dict(_net(), forwarding={4: None, 6: True}), 4, "tcp", 8080, ("172.17.0.2", 80))["verdict"]
      != "deny")

print("The version call's own time limit")
_seen_dl = []
def _vdl(argv, cap, deadline_at):
    _seen_dl.append(deadline_at)
    return {"status": "ok", "rc": 0, "out": b"nft v1.0", "err": "", "note": ""}
_t0v = time.monotonic()
tool.tool_version("/x", _t0v + 30, _vdl)
tool.tool_version("/x", _t0v + 0.5, _vdl)
check("the --version call gets at most 2 s of the run's deadline, and never more than the deadline itself",
      _seen_dl[0] <= _t0v + tool.VERSION_TIMEOUT_S + 1 and _seen_dl[1] == _t0v + 0.5, str([round(d - _t0v, 2) for d in _seen_dl]))

print("A refused tool file")
_ox = TMP / "owner-refused.json"
_ox.write_text('{"old": true}', encoding="ascii")
_rc, _o, _e = _main_with(_inet(), [], argv=["-o", str(_ox)], extra={"check_owner": _raise_refused("the tool file is not root's")})
try:
    _od = json.loads(_ox.read_text(encoding="utf-8"))
except (OSError, ValueError):
    _od = {}
check("a refused tool file (after the output paths were checked) writes the error document, so no older report stays",
      _rc == 1 and _od.get("error") == "refused" and "old" not in _od and _CALLS == [], f"{_rc} {_od} {_e!r}")

print("Input no reader expected")
def _refusal(fn, *a):
    try:
        fn(*a)
        return ""
    except ValueError as e:
        return type(e).__name__ + ": " + str(e)
_big = b"1" * 5000
check("a number with more digits than Python converts is refused as nft or Docker input, never a traceback",
      _refusal(tool.parse_nft_json, b'{"nftables": [' + _big + b']}') == "NftError: the nft output holds a number wallgap refuses"
      and _refusal(tool.parse_container, b'{"Name": ' + _big + b'}', "c/config.v2.json")
      == "DockerError: c/config.v2.json: a number wallgap refuses")
_mx = _mod()
def _safe(fn, *a):
    try:
        return fn(*a)
    except Exception as e:
        return f"raised {type(e).__name__}"
check("a protocol or key that is not a string makes the match unreadable, never a crash",
      [_safe(tool._match, {"op": "==", "left": {k: v}, "right": 22}, _pk(22), _mx, ("inet", "t"))
       for k, v in (("payload", {"protocol": ["tcp"], "field": "dport"}), ("meta", {"key": ["mark"]}), ("ct", {"key": {"a": 1}}))]
      == [tool.UNPARSED] * 3)
check("an unreadable verdict map element is kept as an unknown effect when ufw's lines are compared",
      _safe(tool._effects_key, [(tool.UNPARSED, None, "a verdict map whose elements cannot be read")]) == [(tool.UNPARSED, None, None)])
_ux = TMP / "unexpected.json"
def _boom(*a, **k):
    raise RuntimeError("a value from the host")
try:
    _rc, _o, _e = _main_with(_inet(), [], argv=["-o", str(_ux)], extra={"read_listeners": _boom})
except Exception as _x:
    _rc, _o, _e = f"raised {type(_x).__name__}", "", ""
try:
    _ud = json.loads(_ux.read_text(encoding="utf-8"))
except (OSError, ValueError):
    _ud = {}
check("an unexpected error inside the run still writes the error document to -o and exits 1, naming the type only",
      _rc == 1 and _ud.get("error") == "unexpected" and _ud.get("exit_code") == 1 and "unexpected error (RuntimeError)" in _e
      and "a value from the host" not in _e, f"{_rc} {_ud} {_e!r}")

print("Console: the Matrix, colour, the terminal rule, next lines and the exit line")
_ESC = chr(27)
_saved_nc = os.environ.pop("NO_COLOR", None)
try:
    _rc, _o, _ec = _main_with(*_HEA3, out=_Out(), err_tty=True)
    check("colour: a terminal on stderr gets colour (SGR codes) and keeps every word", _ESC + "[" in _ec
          and "HEA003" in _ec and " MEDIUM " in _ec and "EXIT 2" in _ec, repr(_ec[:200]))
    _rc, _o, _en = _main_with(*_HEA3, out=_Out(), err_tty=True, argv=["--no-color"])
    check("colour: --no-color on a terminal gives the colourless bytes (plain ASCII)", _ESC not in _en and _en.isascii()
          and "[MEDIUM] HEA003" in _en and "[EXIT 2] " in _en, repr(_en[:200]))
    os.environ["NO_COLOR"] = "1"
    _rc, _o, _e = _main_with(*_HEA3, out=_Out(), err_tty=True)
    check("colour: NO_COLOR on a terminal gives the same colourless bytes", _e == _en, repr(_e[:200]))
finally:
    os.environ.pop("NO_COLOR", None)
    if _saved_nc is not None:
        os.environ["NO_COLOR"] = _saved_nc
_rc, _o, _e = _main_with(*_HEA3, out=_Out())
check("colour: stderr to a pipe or a file gives the same colourless bytes as --no-color", _e == _en, repr(_e[:200]))
_strip = tool.ANSI.sub("", _ec)
check("colour: the coloured run shows the same lines as the colourless one, a chip's brackets as spaces",
      _strip.splitlines() == [re.sub(r"\[((?:EXIT [0-9])|[A-Z ]+)\]", lambda m: " " + m.group(1) + " ", x) for x in _en.splitlines()],
      repr(_strip[:300]))
tool._COLOR[0] = True
try:
    _chips = {w: tool.level_chip(i, lv) for w, i, lv in (("HIGH", "HEA002", "high"), ("MEDIUM", "HEA003", "medium"),
                                                          ("LOW", "HEA005", "low"), ("NOTE", "HEA006", "note"),
                                                          ("UNDECIDED", "HEA007", "medium"))}
    _exits = [tool.exit_line(c, "x").split(" x")[0] for c in range(5)]
    _part = tool.chip("PARTIAL SIGHT", "chip_magenta")
finally:
    tool._COLOR[0] = False
_sg = lambda code, word: f"{_ESC}[{code}m {word} {_ESC}[0m"
check("chips: one colour per level: HIGH white on red, MEDIUM black on yellow, LOW black on cyan, NOTE dim, "
      "UNDECIDED (HEA007) black on magenta",
      _chips == {"HIGH": _sg("97;41", "HIGH"), "MEDIUM": _sg("30;43", "MEDIUM"), "LOW": _sg("30;46", "LOW"),
                 "NOTE": _sg("2", "NOTE"), "UNDECIDED": _sg("30;45", "UNDECIDED")}, repr(_chips))
check("exit chip by meaning: 0 plain bold, 1 (error, no verdict) magenta, 2 red, 3 and 4 yellow; PARTIAL SIGHT black on magenta",
      _exits == [_sg("1", "EXIT 0"), _sg("30;45", "EXIT 1"), _sg("97;41", "EXIT 2"), _sg("30;43", "EXIT 3"),
                 _sg("30;43", "EXIT 4")] and _part == _sg("30;45", "PARTIAL SIGHT"), repr(_exits))
check("no green anywhere in the console styles (exit 0 is not a safety statement)",
      not any(set(v.split(";")) & {"32", "42", "92", "102"} for v in tool.SGR.values()), str(tool.SGR))
check("chips without colour: the word in brackets, padded words keep one width",
      tool.level_chip("HEA002", "high") == "[HIGH]" and tool.level_chip("HEA005", "low", 6) == "[LOW   ]"
      and tool.exit_line(4, "x") == "[EXIT 4] x")
_so = _Out()
_rc, _o, _e = _main_with(*_HEA3, out=_so)
check("header: the first stderr line names the tool, its version and the scope; never on stdout, whose JSON stays one document",
      _e.splitlines()[0] == f"-- wallgap {tool.VERSION} -- this host, local rules only --"
      and "-- wallgap" not in _so.getvalue() and json.loads(_so.getvalue()).get("schema") == "wallgap/report", _e[:120])
check("exit words: one per exit code, from the one table that also feeds --help",
      [tool.exit_words(c, "medium") for c in range(5)] == [
          "no finding at or above medium, full sight", "error", "findings at or above medium, full sight",
          "partial sight, no finding at or above medium in what was read", "partial sight and findings at or above medium"])
check("exit line: the last stderr line, with the run's real exit code and its words",
      _e.splitlines()[-1] == "[EXIT 2] findings at or above medium, full sight" and _rc == 2, _e[-120:])
_rc, _o, _e = _main_with(*_HEA3, out=_Out(), argv=["--fail-on", "high"])
check("exit line: --fail-on names its level in the words", _rc == 0
      and _e.splitlines()[-1] == "[EXIT 0] no finding at or above high, full sight", _e[-120:])
_rc, _o, _e = _main_with(*_HEA3, out=_BrokenOut())
check("exit line: a failed write makes the line say exit 1 (the final code, after delivery), with no next line",
      _rc == 1 and _e.splitlines()[-1] == "[EXIT 1] error" and "next:" not in _e, _e[-200:])
_rc, _o, _e = _main_with(*_HEA3, out=_Out(), extra={"read_nft": _boom})
check("exit line: a run that ends in an error closes with EXIT 1 too", _rc == 1 and _e.splitlines()[-1] == "[EXIT 1] error",
      _e[-200:])
_to = _TtyIO()
_rc, _o, _e = _main_with(*_HEA3, out=_to)
_el = _e.splitlines()
_ti = next((i for i, x in enumerate(_el) if x.startswith("  22/tcp IPv4 ")), -9)
check("terminal: stdout a terminal and no -o: no JSON on stdout, the hint right after the table, then the sight line; "
      "the exit code unchanged",
      _to.getvalue() == tool.HINT + chr(10) and _rc == 2
      and _el[_ti + 1:_ti + 3] == [tool.HINT, "full sight (local rules only, not an outside-in scan)"],
      repr(_el[_ti:_ti + 3]) + repr(_to.getvalue()))
_to = _TtyIO()
_rc, _o, _e = _main_with(*_HEA3, out=_to, err_tty=True)
check("terminal: with stderr on the terminal too, stdout stays empty (the hint is on stderr); with stderr redirected "
      "the hint also goes to stdout, so the screen says where the report is",
      _rc == 2 and _to.getvalue() == "" and tool.HINT in tool.ANSI.sub("", _e), repr(_to.getvalue()))
_so = _Out()
_rc, _o, _e = _main_with(*_HEA3, out=_so)
check("terminal: a pipe or a redirect gets the JSON as before and no hint", _rc == 2 and tool.HINT not in _e
      and json.loads(_so.getvalue()).get("exit_code") == 2)
_wd = Path(tempfile.mkdtemp(prefix="wg_wo1_"))
_to = _TtyIO()
_rc, _o, _e = _main_with(*_HEA3, out=_to, argv=["-o", str(_wd / "r.json")])
check("terminal: with -o the report goes to the file even when stdout is a terminal; no hint",
      _rc == 2 and _to.getvalue() == "" and tool.HINT not in _e
      and json.loads((_wd / "r.json").read_text(encoding="ascii")).get("exit_code") == 2, _e[-200:])
_to = _TtyIO()
_rc, _o, _e = _main_with(*_HEA3, out=_to, extra={"read_nft": _boom})
check("terminal: the error document follows the same rule: none on a terminal, still exit 1", _rc == 1 and _to.getvalue() == "")
_rc, _o, _e = _main_with(_inet([_dport(21), _ACC]), [_S22], out=_Out())
_rows = [x for x in _e.splitlines() if re.match(r"  [0-9]+/tcp IPv[46] ", x)]
check("order: rows worst first, then by port (22 medium before 21 low), chip words padded to one width",
      [x.split()[0] + " " + x.split()[1] for x in _rows] == ["22/tcp IPv4", "21/tcp IPv4", "21/tcp IPv6"]
      and "[MEDIUM] HEA003 open by policy" in _rows[0] and "[LOW   ] HEA005 allow, no listener" in _rows[1], str(_rows))
_con = {"table": ["  T"], "sight": ["S"], "blocks": ["", "  B"], "summary": ["sum"], "warnings": ["warn"],
        "notes": ["note1"], "not_root": False, "first_lost": "nft partial", "top": "HIGH"}
check("order: table, hint, sight, warnings, blocks, summary, write messages, notes, next lines, exit line",
      tool.console_lines(_con, 4, "medium", True, ["msg"]) == [
          "", "  T", tool.HINT, "S", "wallgap: warn", "", "  B", "", "wallgap: sum", "wallgap: msg", "wallgap: note1",
          "next: start with the HIGH findings; each block ends with its advice line", "next: the run is partial: nft partial",
          "[EXIT 4] partial sight and findings at or above medium"], str(tool.console_lines(_con, 4, "medium", True, ["msg"])))
check("next: none on exit 0 and exit 1; exit 2 names the top level; exit 3 as not root says how to get full sight; "
      "exit 3 for another reason gives none (spec section 4)",
      tool.next_lines(0, _con) == [] and tool.next_lines(1, _con) == [] and tool.next_lines(0, dict(_con, not_root=True)) == []
      and tool.next_lines(2, dict(_con, top="MEDIUM")) == ["next: start with the MEDIUM findings; each block ends with its advice line"]
      and tool.next_lines(3, dict(_con, not_root=True)) == ["next: run as root to read the firewall rules:",
                                                             "  sudo python3 -I /root/wallgap/wallgap.py"]
      and tool.next_lines(3, _con) == [])
check("next: exit 4 as not root gives the findings line, the root line and the partial reason",
      tool.next_lines(4, dict(_con, not_root=True)) == [
          "next: start with the HIGH findings; each block ends with its advice line",
          "next: run as root to read the firewall rules:", "  sudo python3 -I /root/wallgap/wallgap.py",
          "next: the run is partial: nft partial"])
check("next: the root command is the one the README gives", "sudo python3 -I /root/wallgap/wallgap.py" in
      (REPO / "README.md").read_text(encoding="utf-8") and tool.NEXT_ROOT_CMD == "sudo python3 -I /root/wallgap/wallgap.py")
_rc, _o, _e = _main_with(None, [_S22], extra=_nr)
check("next: a not-root run ends with the root line before the exit line", _rc == 3
      and _e.splitlines()[-3:-1] == ["next: run as root to read the firewall rules:", "  sudo python3 -I /root/wallgap/wallgap.py"]
      and _e.splitlines()[-1:] == [
                                   "[EXIT 3] partial sight, no finding at or above medium in what was read"], _e[-300:])
_rc, _o, _e = _main_with(_inet([_dport(22), _ACC], policy="drop"), [_S22], out=_Out())
check("next: no next line on exit 0", _rc == 0 and "next:" not in _e, _e[-200:])
_S3000 = _L("tcp", 4, "0.0.0.0", 3000, 0, 7)
_rc, _o, _e = _main_with(_mpath, [_S3000], net=_net(fwd4=False), containers=_cpath, out=_Out())
check("DNAT cells: the published port's row shows '-> address:port', the translated port's row on this host "
      "'<- 8080 (DNAT <verdict>)'; a DNAT to another host has no back cell",
      re.search(r"^  8080/tcp IPv4 +\S+ +\S+ +-> 192\.0\.2\.10:3000( |$)", _e, re.M) is not None
      and re.search(r"^  3000/tcp IPv4 +\S+ +\S+ +<- 8080 \(DNAT (allow|deny|conditional|unknown)\)( |$)", _e, re.M) is not None
      and re.search(r"^  9090/tcp IPv4 +\S+ +\S+ +-> 198\.51\.100\.7:80( |$)", _e, re.M) is not None
      and re.search(r"^  80/tcp ", _e, re.M) is None, _e)
def _rec(port, fam=4, verdict="deny", findings=(), docker=None, forward=None, listen=True):
    return {"proto": "tcp", "port": port, "family": fam, "docker": docker, "forward": forward, "findings": list(findings),
            "listeners": [{"bind": "0.0.0.0", "scope": "wildcard", "service": tool.service_of(port), "input": None,
                           "effective": verdict, "labels": []}] if listen else []}
_big = tool.matrix_lines([_rec(1000 + i, verdict="allow") for i in range(60)], [])
check("table cap: 50 rows, then '... and N more (the JSON report lists all)'",
      len(_big) == 52 and _big[-1] == "  ... and 10 more (the JSON report lists all)", str(_big[-2:]))
check("table: denied rows without a finding or DNAT are counted, not listed",
      tool.matrix_lines([_rec(22, verdict="allow"), _rec(23), _rec(24), _rec(25)], [])[-1]
      == "  3 more port and family pairs denied, with no finding"
      and tool.matrix_lines([_rec(23), _rec(24)], []) == ["  2 port and family pairs denied, with no finding"])
_mu = tool.matrix_lines([_rec(23, verdict="unchecked"), _rec(24, verdict="unchecked")], [])
check("table: a run whose every verdict is unchecked (not root) still lists each port with INPUT unchecked; no record "
      "at all says so", len(_mu) == 3 and re.match(r"  23/tcp IPv4 +- +unchecked +- +-$", _mu[1]) is not None
      and re.match(r"  24/tcp IPv4 +- +unchecked ", _mu[2]) is not None
      and tool.matrix_lines([], []) == ["  no listener and no published port"], str(_mu))
_saved_cols = os.environ.get("COLUMNS")
os.environ["COLUMNS"] = "200"
_ml = tool.matrix_lines([_rec(8080, findings=["HEA001"], listen=False, docker={"dnat": "yes", "to": [["172.17.0.2", 80]]},
                              forward={"path": "forward"}),
                         _rec(9090, findings=["HEA005"], listen=False),
                         _rec(2222, fam=6, verdict="allow", findings=["HEA003", "HEA002"])], [])
if _saved_cols is None:
    os.environ.pop("COLUMNS", None)
else:
    os.environ["COLUMNS"] = _saved_cols
check("table: a row without a listener takes the verdict its finding states (HEA001 deny, HEA005 allow); two findings on "
      "one port and family are two lines, worst first",
      re.match(r"  8080/tcp IPv4 +- +deny +-> 172\.17\.0\.2:80 +\[HIGH  \] HEA001 DNAT past deny$", _ml[3] if len(_ml) > 4 else "")
      is not None and re.match(r"  9090/tcp IPv4 +- +allow +- +\[LOW   \] HEA005 allow, no listener$", _ml[4]) is not None
      and re.match(r"  2222/tcp IPv6 +- +allow +- +\[HIGH  \] HEA002 family gap$", _ml[1]) is not None
      and re.match(r" +\[MEDIUM\] HEA003 open by policy$", _ml[2]) is not None, str(_ml))
_wide = [_rec(2222, fam=6, verdict="allow", findings=["HEA002", "HEA003"]),
         _rec(8080, findings=["HEA001"], listen=False, docker={"dnat": "yes", "to": [["10.99.1.2", 3000]]}, forward={"path": "input"}),
         _rec(7000, verdict="unknown", findings=["HEA007"]), _rec(9090, findings=["HEA005"], listen=False)]
_saved_cols = os.environ.get("COLUMNS")
try:
    os.environ["COLUMNS"] = "80"
    _w80 = tool.matrix_lines(_wide, [])
    os.environ["COLUMNS"] = "200"
    _w200 = tool.matrix_lines(_wide, [])
finally:
    if _saved_cols is None:
        os.environ.pop("COLUMNS", None)
    else:
        os.environ["COLUMNS"] = _saved_cols
check("table width: a table wider than the terminal drops the short names and fits; a wide terminal keeps them",
      all(len(x) <= 80 for x in _w80) and any(x.endswith("[UNDECIDED] HEA007") for x in _w80)
      and not any("family gap" in x for x in _w80)
      and any(x.endswith("[HIGH     ] HEA002 family gap") for x in _w200) and max(map(len, _w200)) > 80, str(_w80 + _w200))
check("HEA001 on a DNAT to this host whose translated port is denied names that port for the INPUT cell "
      "(_input_port 3000, terminal only)", bool(_h3000) and _h3000[0].get("_input_port") == 3000, str(_h3000))
_h1 = {"id": "HEA001", "proto": "tcp", "port": 8080, "families": [4], "_input_port": 3000}
_m1 = tool.matrix_lines([_rec(8080, findings=["HEA001"], listen=False, docker={"dnat": "yes", "to": [["192.0.2.10", 3000]]},
                              forward={"path": "input", "verdict": "allow"})], [_h1])
_m2 = tool.matrix_lines([_rec(8080, findings=["HEA001"], listen=False, docker={"dnat": "yes", "to": [["192.0.2.10", 3000]]},
                              forward={"path": "input", "verdict": "allow"})], [dict(_h1, _input_port=8080)])
check("INPUT cell: HEA001 shows deny only when the input rules deny that row's own port (a denied translated port "
      "leaves '-')", re.match(r"  8080/tcp IPv4 +- +- +-> 192\.0\.2\.10:3000 ", _m1[1]) is not None
      and re.match(r"  8080/tcp IPv4 +- +deny +-> ", _m2[1]) is not None, str(_m1 + _m2))
_md = tool.matrix_lines([_rec(9000, verdict="deny", findings=["HEA002"]), _rec(9001)], [])
check("table: a denied row that carries a finding is listed, never counted away",
      any(l.startswith("  9000/tcp IPv4") for l in _md) and _md[-1] == "  1 more port and family pair denied, with no finding", str(_md))
_mm = tool.matrix_lines([_rec(8080, listen=False, docker={"dnat": "maybe", "to": [["2001:db8:ffff::1234", 30000], ["192.0.2.7", 80]]},
                              forward={"path": "forward", "verdict": "unknown"})], [])
check("DNAT cell: an unsure state comes first and more targets show as +N, so a cut never drops the state",
      "(maybe) -> [2001:db8:ffff::1234]:30000 +1" in _mm[1], str(_mm))
_big2 = tool.matrix_lines([_rec(1000 + i, verdict="allow") for i in range(60)], [], report_out=False)
check("table cap without a written report points at -o, not at a JSON report that does not exist",
      _big2[-1] == "  ... and 10 more (-o FILE lists all)", _big2[-1])
_rc, _o, _e = _main_with(None, [_S22], extra=_nr, out=_TtyIO())
check("not root on a terminal without -o: the not-root line does not point at the JSON readers notes",
      "wallgap: not root: " in _e and "JSON readers notes" not in _unwrap(_e), _unwrap(_e)[-400:])
check("argparse colour is off on Python 3.14 and later (its own theme is green)",
      getattr(tool.build_parser(), "color", False) is False)
_saved_term = os.environ.get("TERM")
_saved_nc2 = os.environ.pop("NO_COLOR", None)
os.environ["TERM"] = "dumb"
try:
    tool.set_color(False, _TtyIO())
    _dumb = tool._COLOR[0]
finally:
    tool._COLOR[0] = False
    if _saved_term is None:
        os.environ.pop("TERM", None)
    else:
        os.environ["TERM"] = _saved_term
    if _saved_nc2 is not None:
        os.environ["NO_COLOR"] = _saved_nc2
check("colour: TERM=dumb turns colour off on a terminal", _dumb is False)
_ma = tool.matrix_lines([_rec(22, verdict="allow", findings=["HEA003"])],
                        [{"id": "HEA003", "proto": "tcp", "port": 22, "families": [4], "accepted": {"reason": "x"}}])
check("table: an accepted finding keeps its chip and says accepted", _ma[1].endswith("[MEDIUM] HEA003 open by policy accepted"), str(_ma))
_saved_cols = os.environ.get("COLUMNS")
try:
    for _cols in (80, 50):
        os.environ["COLUMNS"] = str(_cols)
        _long = []
        for _args in ((_HEA3, {}), ((None, [_S22]), {"extra": _nr}), ((_mpath, [_S3000]), {"net": _net(fwd4=False), "containers": _cpath}),
                      ((_inet([_dport(21), _ACC]), [_S22]), {})):
            _rc, _o, _e = _main_with(*_args[0], out=_Out(), **_args[1])
            _long += [x for x in _e.splitlines() if len(x) > _cols and not re.match(r"  (PORT |[0-9]+/tcp IPv[46] | +\[)", x)]
        check(f"width: every line but the table rows fits {_cols} columns at COLUMNS={_cols}", not _long, str(_long[:3]))
finally:
    if _saved_cols is None:
        os.environ.pop("COLUMNS", None)
    else:
        os.environ["COLUMNS"] = _saved_cols
_rc, _o, _e = run_main(["--no-such-flag"])
check("usage error: a usage error says 'wallgap: error:' like every other wallgap line", _rc == 1
      and "wallgap: error: unrecognized arguments: --no-such-flag" in _e and _e.splitlines()[-1] == "[EXIT 1] error", _e)
_ln = tool.matrix_lines([dict(_rec(53, verdict="allow"), listeners=[
    {"bind": "0.0.0.0", "scope": "wildcard", "service": tool.service_of(53), "input": None, "effective": "allow", "labels": []},
    {"bind": "::", "scope": "wildcard", "service": tool.service_of(53, {"owners": [{"pid": 9, "comm": "resolved", "uid": 0}],
                                                                         "owner_count": 1, "owner_status": "ok"}),
     "input": None, "effective": "allow", "labels": []}])], [])
check("table: every listener on the row is named, '-' for a socket no process holds (a finding may be on that one)",
      re.match(r"  53/tcp IPv4 +-,resolved +allow ", _ln[1]) is not None, str(_ln))
_hb = io.StringIO()
_saved_cols = os.environ.get("COLUMNS")
os.environ["COLUMNS"] = "80"
try:
    with contextlib.redirect_stdout(_hb):
        try:
            tool.build_parser().parse_args(["--help"])
        except SystemExit:
            pass
finally:
    if _saved_cols is None:
        os.environ.pop("COLUMNS", None)
    else:
        os.environ["COLUMNS"] = _saved_cols
check("help: --no-color is offered, groups output and exit code, examples, every line within 80 columns",
      "--no-color" in _hb.getvalue() and "\noutput:\n" in _hb.getvalue() and "\nexit code:\n" in _hb.getvalue()
      and "\nexamples:\n" in _hb.getvalue() and all(len(x) <= 80 for x in _hb.getvalue().splitlines()), _hb.getvalue())
_mnat = _mod(_T("ip", "n"), _C("ip", "n", "pre", "prerouting", "accept", -100, "nat"),
             _R("ip", "n", "pre", _dport(8080), {"dnat": {"addr": "192.0.2.10", "port": 3000}}),
             _T("inet", "host"), _C("inet", "host", "in", "input", "accept"))
_rc, _o, _e = _main_with(_mnat, [], out=_Out(), extra={"docker_folder": lambda: True})
check("docker note: with a published port the terminal keeps 'dockerd was not found' (it explains the missing container names)",
      "wallgap: docker: dockerd was not found" in _e, _e[-300:])

print("Release files")
_rel = TMP / "rel"
shutil.copytree(REPO, _rel, ignore=shutil.ignore_patterns("dist", "__pycache__", ".git"))
_mr = str(_rel / "tools" / "make_release.py")
_b1 = real([_mr, "--root", str(_rel)])
_first = {p.name: p.read_bytes() for p in (_rel / "dist").iterdir()} if (_rel / "dist").is_dir() else {}
_b2 = real([_mr, "--root", str(_rel)])
_second = {p.name: p.read_bytes() for p in (_rel / "dist").iterdir()} if (_rel / "dist").is_dir() else {}
check("release: the build exits 0 and writes three files", _b1.returncode == 0 and len(_first) == 3, _b1.stderr[-200:])
check("release: two builds give identical bytes", _first and _first == _second)
check("release: --check passes on a fresh build", real([_mr, "--root", str(_rel), "--check"]).returncode == 0)
_sums = _first.get("SHA256SUMS", b"").decode("ascii", "replace").splitlines()
check("release: SHA256SUMS lists the tool and the SBOM", len(_sums) == 2 and _sums[0].endswith("  " + SRC.name), f"{_sums}")
_sbom_doc = json.loads(next((v for n, v in _first.items() if n.endswith(".cdx.json")), b"{}").decode("ascii"))
_sbom_comp = (_sbom_doc.get("components") or [{}])[0]
check("release: the SBOM purl names the git tag v<version>, and its version field is the bare version",
      _sbom_comp.get("purl") == f"pkg:github/drg-src/wallgap@v{tool.VERSION}" and _sbom_comp.get("version") == tool.VERSION,
      f"{_sbom_comp}")
(_rel / "dist" / SRC.name).write_bytes(b"changed")
check("release: --check finds a changed file (exit 1)", real([_mr, "--root", str(_rel), "--check"]).returncode == 1)
_sbom = next((n for n in _first if n not in (SRC.name, "SHA256SUMS")), "")
for _name, _what in (("SHA256SUMS", "a changed SHA256SUMS"), (_sbom, "a changed SBOM")):
    real([_mr, "--root", str(_rel)])
    (_rel / "dist" / _name).write_bytes(b"tampered")
    check(f"release: --check finds {_what} (exit 1)", real([_mr, "--root", str(_rel), "--check"]).returncode == 1)
real([_mr, "--root", str(_rel)])
(_rel / "dist" / "extra.txt").write_bytes(b"old")
check("release: --check finds an extra file in dist (exit 1)", real([_mr, "--root", str(_rel), "--check"]).returncode == 1)
check("release: the build refuses while dist holds an extra file, such as an old SBOM (exit 2)",
      real([_mr, "--root", str(_rel)]).returncode == 2 and (_rel / "dist" / "extra.txt").exists())
(_rel / "dist" / "extra.txt").unlink()
shutil.move(str(_rel / "dist"), str(_rel / "dist-away"))
check("release: --check with no dist at all fails (exit 1)", real([_mr, "--root", str(_rel), "--check"]).returncode == 1)
try:
    os.symlink(_rel / "dist-away", _rel / "dist", target_is_directory=True)
    _linked = True
except OSError:
    _linked = False
if _linked:
    check("release: --check refuses a dist that is a link (exit 1)", real([_mr, "--root", str(_rel), "--check"]).returncode == 1)
    os.unlink(_rel / "dist")
else:
    skip("release: --check refuses a dist that is a link (no symlink right here)")
check("release: a --root with '..' is refused (exit 2)", real([_mr, "--root", str(_rel / "x" / "..")]).returncode == 2)

print("Repository files")
check("repo: .gitattributes turns off line-ending conversion",
      (REPO / ".gitattributes").read_text(encoding="ascii").split() == ["*", "-text"])
_wf = (REPO / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
check("CI: read-only permissions", "permissions:" in _wf and "contents: read" in _wf)
check("CI: no write permission anywhere and no pull_request_target", re.search(r"(?m):\s*write\b|write-all|pull_request_target", _wf)
      is None, "a job or the workflow asks for write rights")
_uses = re.findall(r"uses:[ ]*(\S+)", _wf)
check("CI: every action is pinned to a full commit hash",
      bool(_uses) and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in _uses), f"{_uses}")
check("CI: checkout never keeps credentials", _wf.count("actions/checkout@") == _wf.count("persist-credentials: false") > 0)
_marks = ("@" + "NAME" + "@", "@" + "MODULE" + "@")
_left = [str(p.relative_to(REPO)) for p in REPO.rglob("*") if p.is_file() and ".git" not in p.parts
         and "__pycache__" not in p.parts and any(m.encode() in p.read_bytes() for m in _marks)]
check("repo: no template placeholder is left in any file", not _left, f"{_left}")
_DRAGON = "\U0001F432".encode("utf-8")


def _ascii_but_footer(p):
    data = p.read_bytes()
    if p == REPO / "README.md":
        data = data.replace(_DRAGON, b"", 1)
    return data.isascii()


_bad = [str(p.relative_to(REPO)) for p in REPO.rglob("*") if p.is_file() and p.suffix in (".py", ".md", ".yml")
        and ".git" not in p.parts and not _ascii_but_footer(p)]
check("repo: Python, Markdown and YAML files are ASCII (README.md may hold one footer emoji)", not _bad, f"{_bad}")

print("Nothing is left open")
gc.collect()
check("no unclosed socket or file was reported during the whole run", not LEAKS, f"{len(LEAKS)} leak(s): {LEAKS[:4]}")

print("Nothing is left behind")
for _t in reversed(TEMP_DIRS):
    if os.path.isdir(_t) and not os.path.islink(_t):
        shutil.rmtree(_t, ignore_errors=True)
_gone = [t for t in TEMP_DIRS if os.path.lexists(t)]
check("every temp folder the suite made is removed at the end", not _gone, f"{len(_gone)} left: {_gone[:3]}")

passed = sum(1 for _, ok, _ in results if ok is True)
skipped = sum(1 for _, ok, _ in results if ok is None)
total = len(results) - skipped
print(f"\n==== {passed}/{total} passed, {skipped} skipped ====")
sys.exit(0 if passed == total else 1)
