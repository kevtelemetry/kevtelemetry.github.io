#!/usr/bin/env python3
# Copyright (c) 2026 kevtelemetry. MIT License.
"""Turn one raw kevrun result into a small, publishable telemetry set.

  clean_telemetry.py RUN_DIR CVE HTTP_PORT OUT_DIR --app NAME [--secrets lab.env] [--hide-patch-body]
      [--hide FILE] [--show-response REGEX] [--extra-port N] [--drop-root START END]
      [--telnet] [--callback PORT] [--only REGEX] [--log FILE] [--openwire PORT] [--process REGEX]
      [--ws] [--ssh] [--journal NAMES] [--also NAME] [--show-logins]

Keeps: osquery events, application logs, and HTTP decoded from the host pcap to JSON.
Leaves out: raw pcaps, journals, state snapshots and exploit output (SSH keys, cookies, exploit code).
--hide FILE lists one regex per line; whatever its groups match is removed from logs and requests.
--drop-root removes root process events in a time window (our own checks, in UTC epoch seconds).
--telnet decodes HTTP_PORT as Telnet (telnet.jsonl) and exports login records (logins.jsonl) and the login
program's journal lines (auth.jsonl) in place of web and application logs. Typed passwords are removed.
--callback writes a text transcript of connections the server opened to PORT (callback.jsonl).
--only keeps just the application logs whose name matches.
--log keeps one plain application log, with or without --app. --openwire decodes ActiveMQ's own protocol on PORT
to one line per connection (openwire.jsonl). --process keeps matching lines of the list of processes that
were already running when the recording started (processes.jsonl).
--ws writes WebSocket sessions as text (websocket.jsonl), with whether the client sent a Cookie header.
--ssh decodes the readable start of every SSH connection on HTTP_PORT to ssh.jsonl, in place of web requests.
--also keeps the logs of a second application folder, such as a database.
--journal keeps the system log lines of these programs (journal.jsonl), such as sshd,sudo, and decodes no traffic. For
local attacks, where the network shows only encrypted SSH. SSH key fingerprints are removed.
--show-logins keeps passwords, cookies and tokens readable. Use it when they only work on lab machines that are deleted
after the run. Patterns in the --hide file are still removed.
Fails if any known lab secret, or its Base64 login form, survives in the output.
"""
import argparse, base64, collections, datetime, gzip, hashlib, io, json, os, re, struct, sys, tarfile
HIDE = "[removed]"
SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "proxy-authorization", "x-mt-authorization", "marimo-server-token"}
SECRET_FIELDS = re.compile(r'(?i)(?<!\.)\b(password|passwd|retype|_csrf|token|access_token|secret|dbpass|smtp_auth_password|magic_token|admin_password_confirm|admin_password|config)=([^&\s"]+)')
SECRET_JSON = re.compile(r'(?i)("(?:password|token|sha1|access_token|secret|accessToken|sessionId|salt|pubKey|proof)"\s*:\s*")([^"]+)(")')
URL_LOGIN = re.compile(r'(\w+://)[^\s/:@]+:[^\s/@]+@')
KEEP = {"process_events": ["pid", "parent", "uid", "euid", "path", "cmdline", "cwd"],
        "socket_events": ["action", "pid", "path", "family", "local_address", "local_port", "remote_address", "remote_port"],
        "file_events": ["action", "category", "target_path", "uid", "size", "mode"]}
utc = lambda t: datetime.datetime.fromtimestamp(float(t), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
HIDES, GONE, SHOW = [], set(), []
def cut(s):
    for rx in HIDES:
        for m in reversed(list(rx.finditer(s))):
            for g in range(rx.groups, 0, -1):
                if m[g]: GONE.add(m[g]); s = s[:m.start(g)] + "[exploit code removed]" + s[m.end(g):]
    return s
def scrub(s): return cut(s if SHOW else scrub0(s))
LOGVAL = re.compile(r'((?:Session ID|CSRF Token): )\S+')
def scrub0(s): return LOGVAL.sub(r"\1" + HIDE, scrub1(s))
def scrub1(s): return URL_LOGIN.sub(r"\1" + HIDE + "@", SECRET_JSON.sub(r"\1" + HIDE + r"\3", SECRET_FIELDS.sub(r"\1=" + HIDE, s)))

def packets(path):
    b = open(path, "rb").read(); magic = b[:4]
    e = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}[magic]
    div = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    assert struct.unpack(e + "I", b[20:24])[0] == 1, "expected an Ethernet capture"
    i = 24
    while i + 16 <= len(b):
        s, u, n, _ = struct.unpack(e + "IIII", b[i:i + 16]); f = b[i + 16:i + 16 + n]; i += 16 + n
        if len(f) < 54 or f[12:14] != b"\x08\x00" or f[23] != 6: continue
        h = (f[14] & 15) * 4; total = struct.unpack("!H", f[16:18])[0]; t = f[14 + h:14 + total]
        sp, dp, seq = struct.unpack("!HHI", t[:8]); off = (t[12] >> 4) * 4
        yield s + u / div, ".".join(map(str, f[26:30])), sp, ".".join(map(str, f[30:34])), dp, seq, t[13], t[off:]

class Stream:
    def __init__(s): s.base = None; s.seg = {}
    def add(s, ts, seq, flags, data):
        if flags & 2: s.base = (seq + 1) & 0xffffffff
        if data: s.seg.setdefault(seq, (ts, data))
    def build(s):
        out, marks = bytearray(), []
        if not s.seg: return bytes(out), marks
        base = s.base if s.base is not None else min(s.seg)
        for seq, (ts, d) in sorted(s.seg.items(), key=lambda x: (x[0] - base) & 0xffffffff):
            rel = (seq - base) & 0xffffffff
            if rel < len(out): d = d[len(out) - rel:]
            elif rel > len(out): break
            if d: marks.append((len(out), ts)); out += d
        return bytes(out), marks

def messages(buf, marks, response):
    i = 0
    while i < len(buf):
        j = buf.find(b"\r\n\r\n", i)
        if j < 0: break
        lines = buf[i:j].decode("latin1").split("\r\n"); hd = [tuple(x.split(": ", 1)) for x in lines[1:] if ": " in x]
        low = {k.lower(): v for k, v in hd}; p = j + 4; body = b""
        if low.get("transfer-encoding", "").lower() == "chunked":
            while True:
                k = buf.find(b"\r\n", p)
                if k < 0: break
                n = int(buf[p:k].split(b";")[0] or b"0", 16); body += buf[k + 2:k + 2 + n]; p = k + 4 + n
                if n == 0: break
        elif "content-length" in low: n = int(low["content-length"]); body = buf[p:p + n]; p += n
        elif response and not re.match(r"HTTP/1\.\d (1\d\d|204|304)", lines[0]): body = buf[p:]; p = len(buf)
        ts = next((t for o, t in reversed(marks) if o <= i), 0)
        yield ts, lines[0], hd, low, body; i = p
        if low.get("upgrade", "").lower() == "websocket": break  # what follows is not HTTP

def patch_view(content, hide):
    if not hide: return content
    ls = content.split("\n"); head = [l for l in ls if re.match(r"(diff --git|new file mode|index |--- |\+\+\+ |@@ )", l)]
    return "\n".join(head + [f"[{len(ls) - len(head)} lines of exploit code removed]"])

def http_rows(pcap, port, hide, show=None):
    c2s, s2c = collections.defaultdict(Stream), collections.defaultdict(Stream); order = []; gen = collections.Counter(); last = {}
    for ts, sa, sp, da, dp, seq, fl, data in packets(pcap):
        if dp == port:
            q = (sa, sp, da, dp)
            if fl & 2 and last.get(q, seq) != seq: gen[q] += 1  # same port, new connection
            if fl & 2: last[q] = seq
            k = q + (gen[q],)
            if k not in order: order.append(k)
            c2s[k].add(ts, seq, fl, data)
        elif sp == port: s2c[(da, dp, sa, sp, gen[(da, dp, sa, sp)])].add(ts, seq, fl, data)
    rows = []
    for k in order:
        rq, rs = list(messages(*c2s[k].build(), False)), list(messages(*s2c[k].build(), True))
        rs = [r for r in rs if not r[1].startswith("HTTP/1.1 100")]
        for n, (ts, line, hd, low, body) in enumerate(rq):
            m, uri, _ = line.split(" ", 2); txt = body.decode("utf-8", "replace") if body else ""
            r = {"time": utc(ts), "src_ip": k[0], "src_port": k[1], "dest_ip": k[2], "dest_port": k[3], "method": m, "uri": scrub(uri),
                 "request_headers": {a: HIDE if a.lower() in SECRET_HEADERS and not SHOW else b for a, b in hd}, "request_bytes": len(body)}
            if uri.endswith("/diffpatch") and txt[:1] == "{":
                d = json.loads(txt); d["content"] = patch_view(d["content"], hide); r["request_body"] = d
            elif body[:4] == b"\xac\xed\x00\x05": r["request_body"] = {"format": "Java serialized object", "java_strings": list(dict.fromkeys(s.decode() for s in java_strings(body, 5)))}
            elif txt and ("json" in low.get("content-type", "") or "form" in low.get("content-type", "")): r["request_body"] = scrub(txt)[:1500]
            if n < len(rs):
                _, sl, sh, slow, sb = rs[n]
                if slow.get("content-encoding") == "gzip": sb = gzip.decompress(sb)
                r["status"] = int(sl.split(" ")[1]); r["response_type"] = slow.get("content-type", ""); r["response_bytes"] = len(sb)
                if "/raw/proof" in uri or (show and re.search(show, uri)) or r["status"] >= 500: r["response_body"] = scrub(sb.decode("utf-8", "replace"))[:1500]
            rows.append(r)
    return sorted(rows, key=lambda r: r["time"])

def streams(pcap, want):
    """Rebuild both directions of every TCP connection where want(client port, server port) is true."""
    con, cur = {}, {}
    for ts, sa, sp, da, dp, seq, fl, data in packets(pcap):
        fwd = want(sa, sp, da, dp); k = (sa, sp, da, dp) if fwd else (da, dp, sa, sp)
        if not fwd and not want(da, dp, sa, sp): continue
        if fwd and fl & 2 and not fl & 16 and cur.get(k, (0, seq))[1] != seq: cur[k] = (cur[k][0] + 1, seq)
        n = cur.setdefault(k, (0, seq))[0]; c = con.setdefault(k + (n,), [ts, ts, Stream(), Stream(), []]); c[1] = ts
        c[2 if fwd else 3].add(ts, seq, fl, data)
        if fl & 4: c[4].append("reset")
    return con

def telnet_split(b):
    """Return the plain text and the variables a Telnet peer sent (RFC 854, 1091, 1572)."""
    txt, env, i = bytearray(), {}, 0
    while i < len(b):
        if b[i] != 255: txt.append(b[i]); i += 1; continue
        c = b[i + 1] if i + 1 < len(b) else 0
        if c == 250:
            j = b.find(b"\xff\xf0", i); s = b[i + 2:j]; i = j + 2
            if s[:2] == b"\x18\x00": env["TERMINAL-TYPE"] = s[2:].decode("latin1")
            if s[:2] == b"\x27\x00":
                for v in re.split(rb"[\x00\x03]", s[2:]):
                    if v: a, _, z = v.partition(b"\x01"); env[a.decode("latin1")] = z.decode("latin1")
        else: i += 3 if 251 <= c <= 254 else 2
    return bytes(txt).decode("utf-8", "replace"), env

ANSI = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x00")
def telnet_rows(pcap, port, secrets):
    rows = []
    for (sa, sp, da, dp, _), (a, z, cs, ss, _) in streams(pcap, lambda s, x, d, y: y == port).items():
        ct, env = telnet_split(cs.build()[0]); st, _ = telnet_split(ss.build()[0]); st = ANSI.sub("", st).replace("\r", "")
        for s in secrets: ct = ct.replace(s, HIDE)
        pw = re.search(r"[Pp]assword:", st)
        rows.append({"time": utc(a), "end": utc(z), "src_ip": sa, "src_port": sp, "dest_ip": da, "dest_port": dp, "client_variables": env,
                     "server_asked_for_password": bool(pw), "client_text": ct.replace("\x00", "").replace("\r", "\n")[:2000], "server_text": st[:6000]})
    return sorted(rows, key=lambda r: r["time"])

def callback_rows(pcap, port):
    return [{"time": utc(a), "end": utc(z), "src_ip": k[0], "src_port": k[1], "dest_ip": k[2], "dest_port": k[3],
             "accepted": bool(ss.seg) or not rst, "sent_by_server": ANSI.sub("", cs.build()[0].decode("utf-8", "replace")).replace("\r", "")[:3000],
             "sent_by_attacker": ss.build()[0].decode("utf-8", "replace")[:3000]}
            for k, (a, z, cs, ss, rst) in streams(pcap, lambda s, x, d, y: y == port).items()]

OW = {1: "WireFormatInfo", 2: "BrokerInfo", 3: "ConnectionInfo", 4: "SessionInfo", 5: "ConsumerInfo", 6: "ProducerInfo", 7: "TransactionInfo", 8: "DestinationInfo", 9: "RemoveSubscriptionInfo", 10: "KeepAliveInfo",
      11: "ShutdownInfo", 12: "RemoveInfo", 14: "ControlCommand", 15: "FlushCommand", 16: "ConnectionError", 17: "ConsumerControl", 18: "ConnectionControl", 20: "MessagePull", 21: "MessageDispatch", 22: "MessageAck",
      23: "ActiveMQMessage", 24: "ActiveMQBytesMessage", 25: "ActiveMQMapMessage", 26: "ActiveMQObjectMessage", 27: "ActiveMQStreamMessage", 28: "ActiveMQTextMessage", 29: "ActiveMQBlobMessage", 30: "Response", 31: "ExceptionResponse"}
def java_strings(b, least=8):
    """Readable strings that carry a two-byte length in front, as Java writes them."""
    for m in re.finditer(b"(?=\\x00([\\x%02x-\\xff])([ -~]{%d,}))|(?=\\x01([\\x00-\\xff])([ -~]{%d,}))" % (least, least, least), b, re.S):
        n, s = (m[1][0], m[2]) if m[2] else (256 + m[3][0], m[4])
        if len(s) >= n: yield s[:n]
def ws_text(b):
    """Text of all WebSocket frames in one direction (RFC 6455)."""
    out, i, note = [], 0, []
    while i + 2 <= len(b):
        op, n, masked, j = b[i] & 15, b[i + 1] & 127, b[i + 1] & 128, i + 2
        if n == 126: n = struct.unpack("!H", b[j:j + 2])[0]; j += 2
        elif n == 127: n = struct.unpack("!Q", b[j:j + 8])[0]; j += 8
        key = b[j:j + 4] if masked else b""; j += len(key); d = b[j:j + n]
        if masked: d = bytes(x ^ key[k % 4] for k, x in enumerate(d))
        if op in (0, 1, 2): out.append(d.decode("utf-8", "replace"))
        i = j + n
    return out
def ws_rows(pcap, port):
    rows = []
    for (sa, sp, da, dp, _), (a, z, cs, ss, _) in streams(pcap, lambda s, x, d, y: y == port).items():
        cb, sb = cs.build()[0], ss.build()[0]; at = 0
        for m in messages(cb, cs.build()[1], False):
            if m[3].get("upgrade", "").lower() != "websocket": continue
            i, k = cb.rfind(b"\r\n\r\n", 0, cb.find(b"\r\n\r\n", cb.find(b"pgrade: ")) + 4) + 4, sb.rfind(b"HTTP/1.1 101"); acc = k >= 0
            c = ws_text(cb[i:]); s = ws_text(sb[sb.find(b"\r\n\r\n", k) + 4:]) if acc else []
            rows.append({"time": utc(m[0]), "end": utc(z), "src_ip": sa, "src_port": sp, "dest_ip": da, "dest_port": dp, "path": m[1].split(" ")[1], "accepted": acc,
                         "cookie_header_sent": "cookie" in m[3], "client_messages": len(c), "server_messages": len(s),
                         "client_text": scrub("".join(c))[:3000], "server_text": scrub(ANSI.sub("", "".join(s)).replace("\r", ""))[:3000 if "terminal" in m[1] else 300]})
    return sorted(rows, key=lambda r: r["time"])

def openwire_rows(pcap, port):
    """One row per connection: which OpenWire commands each side sent, and the text in any exception."""
    def cmds(b):
        out, i = [], 0
        while i + 5 <= len(b):
            n = struct.unpack("!I", b[i:i + 4])[0]
            if n > 1 << 24: break
            out.append(OW.get(b[i + 4], str(b[i + 4]))); i += 4 + n
            if out[-1] == "ExceptionResponse": break  # its stated length can't be trusted
        return out
    rows = []
    for (sa, sp, da, dp, _), (a, z, cs, ss, _) in streams(pcap, lambda s, x, d, y: y == port).items():
        cb, sb = cs.build()[0], ss.build()[0]; c, s = cmds(cb), cmds(sb)
        r = {"time": utc(a), "end": utc(z), "src_ip": sa, "src_port": sp, "dest_ip": da, "dest_port": dp, "client_first_command": c[0] if c else None,
             "client_commands": dict(collections.Counter(c)), "server_commands": dict(collections.Counter(s)), "client_bytes": len(cb), "server_bytes": len(sb)}
        if "ExceptionResponse" in c: r["client_exception_text"] = [x.decode() for x in java_strings(cb)]
        rows.append(r)
    return sorted(rows, key=lambda r: r["time"])

SSHMSG = {1: "DISCONNECT", 2: "IGNORE", 3: "UNIMPLEMENTED", 4: "DEBUG", 5: "SERVICE_REQUEST", 20: "KEXINIT", 21: "NEWKEYS", 30: "KEX_INIT", 31: "KEX_REPLY", 32: "KEX_32", 33: "KEX_33", 34: "KEX_34", 50: "USERAUTH_REQUEST", 80: "GLOBAL_REQUEST", 90: "CHANNEL_OPEN", 94: "CHANNEL_DATA", 98: "CHANNEL_REQUEST"}
def ssh_plain(b):
    """Everything one side of an SSH connection sent before it turned on encryption (RFC 4253, 4254)."""
    out, j = [], b.find(b"\n"); r = {"banner": b[:j].decode("latin1").strip()}; i = j + 1
    while j >= 0 and i + 6 <= len(b):
        n, pad = struct.unpack("!IB", b[i:i + 5])
        if not 2 <= n <= 35000 or i + 4 + n > len(b): out.append("unreadable"); break
        m = b[i + 5:i + 4 + n - pad]; i += 4 + n; out.append(SSHMSG.get(m[0], str(m[0])))
        st = lambda k: (m[k + 4:k + 4 + struct.unpack("!I", m[k:k + 4])[0]], k + 4 + struct.unpack("!I", m[k:k + 4])[0])
        if m[0] == 20:
            k, L = 17, []
            for _ in range(10): v, k = st(k); L.append(v.decode("latin1"))
            r["random_bytes_all_zero"] = m[1:17] == bytes(16); r["hassh"] = hashlib.md5(";".join((L[0], L[2], L[4], L[6])).encode()).hexdigest()
        if m[0] == 90: r["opens_channel"] = st(1)[0].decode("latin1")
        if m[0] == 98:
            v, k = st(5); r["asks_for"] = v.decode("latin1")
            if v == b"exec": r["command"] = scrub(st(k + 1)[0].decode("utf-8", "replace"))
        if m[0] == 21: break
    return r, out, len(b) - i if "NEWKEYS" in out else 0
def ssh_rows(pcap, port):
    rows = []
    for (sa, sp, da, dp, _), (a, z, cs, ss, _) in streams(pcap, lambda s, x, d, y: y == port).items():
        if not cs.seg: continue
        (c, cm, ce), (s, sm, se) = ssh_plain(cs.build()[0]), ssh_plain(ss.build()[0])
        rows.append({"time": utc(a), "end": utc(z), "src_ip": sa, "src_port": sp, "dest_ip": da, "dest_port": dp, "client_banner": c.pop("banner"), "server_banner": s["banner"],
                     "client_readable_messages": cm, "server_readable_messages": sm, "client_turned_on_encryption": "NEWKEYS" in cm, **{"client_" + k: v for k, v in c.items()}, "client_encrypted_bytes": ce, "server_encrypted_bytes": se})
    return sorted(rows, key=lambda r: r["time"])

def logins(b, kind):
    names = {1: "runlevel", 2: "boot", 5: "init", 6: "login_prompt", 7: "session_start", 8: "session_end"}; z = lambda q: q.split(b"\0")[0].decode("utf-8", "replace")
    for i in range(0, len(b) - 383, 384):
        ty, pid, line, _, user, host = struct.unpack("<hxxi32s4s32s256s", b[i:i + 332]); s, u = struct.unpack("<ii", b[i + 340:i + 348])
        yield s + u / 1e6, {"time": utc(s + u / 1e6), "source": kind, "type": "failed_login" if kind == "btmp" else names.get(ty, str(ty)), "user": z(user), "line": z(line), "pid": pid, "from": z(host)}

def dump(path, rows):
    with open(path, "w") as f:
        for r in rows: f.write(json.dumps(r, ensure_ascii=False) + "\n")

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("run"); ap.add_argument("cve"); ap.add_argument("port", type=int); ap.add_argument("out")
    ap.add_argument("--app"); ap.add_argument("--log"); ap.add_argument("--openwire", type=int); ap.add_argument("--process"); ap.add_argument("--ws", action="store_true"); ap.add_argument("--ssh", action="store_true"); ap.add_argument("--journal"); ap.add_argument("--also"); ap.add_argument("--show-logins", action="store_true"); ap.add_argument("--secrets"); ap.add_argument("--hide-patch-body", action="store_true"); ap.add_argument("--hide"); ap.add_argument("--show-response")
    ap.add_argument("--extra-port", type=int); ap.add_argument("--telnet", action="store_true"); ap.add_argument("--callback", type=int); ap.add_argument("--only", default="."); ap.add_argument("--drop-root", nargs=2, type=float); a = ap.parse_args()
    if a.hide: HIDES.extend(re.compile(l.rstrip("\n"), re.S) for l in open(a.hide) if l.strip() and l[0] != "#")
    if a.show_logins: SHOW.append(1)
    sec = dict(l.strip().split("=", 1) for l in open(a.secrets) if "=" in l) if a.secrets and not SHOW else {}
    typed = sorted({x for k, v in sec.items() if k.endswith(("PW", "PASS")) for x in (v, v[:-1])}, key=len, reverse=True)
    for ph in ("idle", "benign", "attack"):
        d = os.path.join(a.out, ph); os.makedirs(d, exist_ok=True)
        with tarfile.open(os.path.join(a.run, f"{a.cve}_{ph}.tar.gz")) as t:
            raw = t.extractfile(f"{ph}/osquery/{a.cve}_{ph}_osquery-results.jsonl").read().decode("utf-8", "replace")
            with open(os.path.join(d, "osquery_events.jsonl"), "w") as f:
                ev = []
                for l in raw.splitlines():
                    x = json.loads(l); n, c = x["name"], x["columns"]
                    if a.drop_root and n == "process_events" and c.get("uid") == "0" and a.drop_root[0] <= float(c["time"]) <= a.drop_root[1]: continue
                    if n in KEEP: ev.append((float(c.get("time") or x["unixTime"]), {"time": utc(c.get("time") or x["unixTime"]), "event": n, **{k: scrub(" ".join(c[k].split()) if k == "cmdline" else c[k].strip('"')) for k in KEEP[n] if c.get(k) not in (None, "")}}))
                for _, r in sorted(ev, key=lambda z: z[0]): f.write(json.dumps(r, ensure_ascii=False) + "\n")
            if a.telnet:
                meta = json.load(t.extractfile(f"{ph}/{a.cve}_{ph}_meta.json")); lo, hi = [datetime.datetime.fromisoformat(meta[k].replace("Z", "+00:00")).timestamp() for k in ("start_utc", "end_utc")]
                L = sorted((r for k in ("wtmp", "btmp") for r in logins(t.extractfile(f"{ph}/app/{a.cve}_{ph}_{k}").read(), k) if lo - 5 <= r[0] <= hi), key=lambda r: r[0]); dump(os.path.join(d, "logins.jsonl"), [r for _, r in L])
                J = [json.loads(l) for l in t.extractfile(f"{ph}/system/{a.cve}_{ph}_journal.jsonl").read().decode("utf-8", "replace").splitlines() if l[:1] == "{"]
                dump(os.path.join(d, "auth.jsonl"), [{"time": utc(int(x["__REALTIME_TIMESTAMP"]) / 1e6), "program": x["SYSLOG_IDENTIFIER"], "pid": x.get("_PID", ""), "message": str(x["MESSAGE"])} for x in J if x.get("SYSLOG_IDENTIFIER") in ("login", "telnetd", "inetd")])
            if a.journal:
                W = set(a.journal.split(",")); J = [json.loads(l) for l in t.extractfile(f"{ph}/system/{a.cve}_{ph}_journal.jsonl").read().decode("utf-8", "replace").splitlines() if l[:1] == "{"]
                dump(os.path.join(d, "journal.jsonl"), [{"time": utc(int(x["__REALTIME_TIMESTAMP"]) / 1e6), "program": x["SYSLOG_IDENTIFIER"], "pid": x.get("_PID", ""), "message": re.sub(r"SHA256:\S+", HIDE, str(x["MESSAGE"]))} for x in J if x.get("SYSLOG_IDENTIFIER") in W])
            if a.process:
                R = json.load(t.extractfile(f"{ph}/state/{a.cve}_{ph}_processes-start.json"))
                dump(os.path.join(d, "processes.jsonl"), [{k: scrub(x[k]).strip('"') for k in ("pid", "parent", "uid", "path", "cmdline")} for x in R if re.search(a.process, x["cmdline"])])
            if a.log: open(os.path.join(d, a.log), "w").write(scrub(t.extractfile(f"{ph}/app/{a.cve}_{ph}_{a.log}").read().decode("utf-8", "replace")))
            if a.app and not a.telnet and not a.journal:
             for nm in (x for x in (a.app, a.also) if x):
              with tarfile.open(fileobj=io.BytesIO(t.extractfile(f"{ph}/app/{a.cve}_{ph}_{nm}.tar.gz").read())) as g:
                for m in g.getmembers():
                    if m.isfile() and re.search(a.only, m.name): open(os.path.join(d, os.path.basename(m.name)), "w").write(scrub(ANSI.sub("", g.extractfile(m).read().decode("utf-8", "replace"))))
        if a.journal: print(ph, "osquery", len(ev)); continue
        cap = os.path.join(a.run, f"host_{a.cve}_{ph}.pcap")
        if a.callback and ph == "attack": dump(os.path.join(d, "callback.jsonl"), callback_rows(cap, a.callback))
        if a.ws: dump(os.path.join(d, "websocket.jsonl"), ws_rows(cap, a.port))
        if a.openwire: dump(os.path.join(d, "openwire.jsonl"), openwire_rows(cap, a.openwire))
        if a.telnet:
            rows = telnet_rows(cap, a.port, typed); dump(os.path.join(d, "telnet.jsonl"), rows); print(ph, "osquery", len(ev), "telnet", len(rows)); continue
        if a.ssh: rows = ssh_rows(cap, a.port); dump(os.path.join(d, "ssh.jsonl"), rows); print(ph, "osquery", len(ev), "ssh", len(rows)); continue
        rows = http_rows(os.path.join(a.run, f"host_{a.cve}_{ph}.pcap"), a.port, a.hide_patch_body and ph == "attack", a.show_response)
        if a.extra_port and ph == "attack": rows = sorted(rows + http_rows(os.path.join(a.run, f"host_{a.cve}_{ph}.pcap"), a.extra_port, False), key=lambda r: r["time"])
        with open(os.path.join(d, "http.jsonl"), "w") as f:
            for r in rows: f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(ph, "osquery", len(ev), "http", len(rows))
    bad = []
    needles = set(typed)
    for u in sec.values():
        for p in list(needles): needles.add(base64.b64encode(f"{u}:{p}".encode()).decode())
    for r, _, fs in os.walk(a.out):
        for f in (x for x in fs if not x.endswith(".pcap")):
            s = open(os.path.join(r, f), encoding="utf-8").read()
            bad += [f"{r}/{f}: lab secret" for n in needles if n in s] + [f"{r}/{f}: exploit code" for n in GONE if len(n) > 11 and n in s and "attack" in r]
            for n, p in {"login header": r"Basic [A-Za-z0-9+/=]{8,}", "private key": r"BEGIN [A-Z ]*PRIVATE KEY", "ssh key": r"ssh-(rsa|ed25519) AAAA", "session cookie": r"i_like_gitea=\w+", "email": r"[\w.+-]+@(?!lab\.invalid|attacker\.com|fake\.local|test\.local|x\b|example\.com|noreply\.)[\w-]+\.[a-z]{2,}"}.items():
                for m in [re.search(p, s).group(0)] if re.search(p, s) and not (SHOW and n in ("login header", "session cookie")) else []: bad.append(f"{r}/{f}: {n}: {m[:30]}")
    print("\n".join(bad) or ("DONE: lab logins shown on purpose" if SHOW else "CLEAN: no known secrets found")); sys.exit(1 if bad else 0)
if __name__ == "__main__": main()
