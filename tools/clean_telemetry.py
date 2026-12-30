#!/usr/bin/env python3
# Copyright (c) 2026 kevtelemetry. MIT License.
"""Turn one raw kevrun result into a small, publishable telemetry set.

  clean_telemetry.py RUN_DIR CVE HTTP_PORT OUT_DIR --app NAME [--secrets lab.env] [--hide-patch-body]
      [--hide FILE] [--show-response REGEX] [--extra-port N] [--drop-root START END]

Keeps: osquery events, application logs, and HTTP decoded from the host pcap to JSON.
Leaves out: raw pcaps, journals, state snapshots and exploit output (SSH keys, cookies, exploit code).
--hide FILE lists one regex per line; whatever its groups match is removed from logs and requests.
--drop-root removes root process events in a time window (our own checks, in UTC epoch seconds).
Fails if any known lab secret, or its Base64 login form, survives in the output.
"""
import argparse, base64, collections, datetime, io, json, os, re, struct, sys, tarfile
HIDE = "[removed]"
SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "proxy-authorization", "x-mt-authorization"}
SECRET_FIELDS = re.compile(r'(?i)\b(password|passwd|retype|_csrf|token|access_token|secret|dbpass|smtp_auth_password|magic_token|admin_password_confirm|admin_password|config)=([^&\s"]+)')
SECRET_JSON = re.compile(r'(?i)("(?:password|token|sha1|access_token|secret|accessToken|sessionId|salt|pubKey|proof)"\s*:\s*")([^"]+)(")')
URL_LOGIN = re.compile(r'(\w+://)[^\s/:@]+:[^\s/@]+@')
KEEP = {"process_events": ["pid", "parent", "uid", "euid", "path", "cmdline", "cwd"],
        "socket_events": ["action", "pid", "path", "family", "local_address", "local_port", "remote_address", "remote_port"],
        "file_events": ["action", "category", "target_path", "uid", "size", "mode"]}
utc = lambda t: datetime.datetime.fromtimestamp(float(t), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
HIDES, GONE = [], set()
def cut(s):
    for rx in HIDES:
        for m in reversed(list(rx.finditer(s))):
            for g in range(rx.groups, 0, -1):
                if m[g]: GONE.add(m[g]); s = s[:m.start(g)] + "[exploit code removed]" + s[m.end(g):]
    return s
def scrub(s): return cut(scrub0(s))
def scrub0(s): return URL_LOGIN.sub(r"\1" + HIDE + "@", SECRET_JSON.sub(r"\1" + HIDE + r"\3", SECRET_FIELDS.sub(r"\1=" + HIDE, s)))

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
                 "request_headers": {a: HIDE if a.lower() in SECRET_HEADERS else b for a, b in hd}, "request_bytes": len(body)}
            if uri.endswith("/diffpatch") and txt[:1] == "{":
                d = json.loads(txt); d["content"] = patch_view(d["content"], hide); r["request_body"] = d
            elif txt and ("json" in low.get("content-type", "") or "form" in low.get("content-type", "")): r["request_body"] = scrub(txt)[:1500]
            if n < len(rs):
                _, sl, sh, slow, sb = rs[n]; r["status"] = int(sl.split(" ")[1]); r["response_type"] = slow.get("content-type", ""); r["response_bytes"] = len(sb)
                if "/raw/proof" in uri or (show and re.search(show, uri)): r["response_body"] = scrub(sb.decode("utf-8", "replace"))[:1500]
            rows.append(r)
    return sorted(rows, key=lambda r: r["time"])

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("run"); ap.add_argument("cve"); ap.add_argument("port", type=int); ap.add_argument("out")
    ap.add_argument("--app", required=True); ap.add_argument("--secrets"); ap.add_argument("--hide-patch-body", action="store_true"); ap.add_argument("--hide"); ap.add_argument("--show-response")
    ap.add_argument("--extra-port", type=int); ap.add_argument("--drop-root", nargs=2, type=float); a = ap.parse_args()
    if a.hide: HIDES.extend(re.compile(l.rstrip("\n"), re.S) for l in open(a.hide) if l.strip() and l[0] != "#")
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
            with tarfile.open(fileobj=io.BytesIO(t.extractfile(f"{ph}/app/{a.cve}_{ph}_{a.app}.tar.gz").read())) as g:
                for m in g.getmembers():
                    if m.isfile(): open(os.path.join(d, os.path.basename(m.name)), "w").write(scrub(g.extractfile(m).read().decode("utf-8", "replace")))
        rows = http_rows(os.path.join(a.run, f"host_{a.cve}_{ph}.pcap"), a.port, a.hide_patch_body and ph == "attack", a.show_response)
        if a.extra_port and ph == "attack": rows = sorted(rows + http_rows(os.path.join(a.run, f"host_{a.cve}_{ph}.pcap"), a.extra_port, False), key=lambda r: r["time"])
        with open(os.path.join(d, "http.jsonl"), "w") as f:
            for r in rows: f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(ph, "osquery", len(ev), "http", len(rows))
    bad = []; sec = dict(l.strip().split("=", 1) for l in open(a.secrets) if "=" in l) if a.secrets else {}
    needles = {v for k, v in sec.items() if k.endswith(("PW", "PASS"))}
    for u in sec.values():
        for p in list(needles): needles.add(base64.b64encode(f"{u}:{p}".encode()).decode())
    for r, _, fs in os.walk(a.out):
        for f in fs:
            s = open(os.path.join(r, f), encoding="utf-8").read()
            bad += [f"{r}/{f}: lab secret" for n in needles if n in s] + [f"{r}/{f}: exploit code" for n in GONE if len(n) > 11 and n in s]
            for n, p in {"login header": r"Basic [A-Za-z0-9+/=]{8,}", "private key": r"BEGIN [A-Z ]*PRIVATE KEY", "ssh key": r"ssh-(rsa|ed25519) AAAA", "session cookie": r"i_like_gitea=\w+", "email": r"[\w.+-]+@(?!lab\.invalid|test\.local|x\b|example\.com|noreply\.)[\w-]+\.[a-z]{2,}"}.items():
                for m in set(re.findall(p, s)) and [re.search(p, s).group(0)]: bad.append(f"{r}/{f}: {n}: {m[:30]}")
    print("\n".join(bad) or "CLEAN: no known secrets found"); sys.exit(1 if bad else 0)
if __name__ == "__main__": main()
