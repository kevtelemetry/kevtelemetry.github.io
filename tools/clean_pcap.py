#!/usr/bin/env python3
# Copyright (c) 2026 kevtelemetry. MIT License.
"""Make a publishable copy of a raw lab capture. Times, sizes, order and TCP numbers stay real.

  clean_pcap.py IN.pcap OUT.pcap --target IP --port N [--secrets lab.env] [--hide-patch-body] [--hide FILE] [--show-logins]

Keeps packets to or from the target, except SSH (the lab's own control channel) and non-IPv4.
Overwrites secrets and exploit code with X, same length, then recomputes TCP checksums.
--show-logins keeps passwords, cookies and tokens, for lab machines that are deleted after the run. --hide still applies.
Fails, and deletes the output, if a secret or exploit line survives.
"""
import argparse, base64, os, re, struct, sys, urllib.parse, zlib
from clean_telemetry import Stream
HDR = re.compile(rb'(?im)^(?:authorization|cookie|set-cookie|x-csrf-token|proxy-authorization|x-mt-authorization|marimo-server-token):[ ]*([^\r\n]+)')
FIELD = re.compile(rb'(?i)(?<![\w-])(?:password|passwd|retype|_csrf|token|access_token|secret|dbpass|smtp_auth_password|magic_token|admin_password_confirm|admin_password|config)=([^&\s"\'<>]+)')
JSONF = re.compile(rb'(?i)"(?:password|token|sha1|access_token|secret|accessToken|sessionId|salt|pubKey|proof)"\s*:\s*"([^"]+)"')
HTML = re.compile(rb'(?i)(?:csrf_?|server)token["\']?\s*[:=]\s*["\']([^"\']{8,})["\']|data-token="([^"]{8,})"|name="(?:_csrf|magic_token|config|dbpass|smtp_auth_password)"[^>]*?(?:value|content)="([^"]{4,})"')
CONTENT = re.compile(rb'"content"\s*:\s*"((?:[^"\\]|\\.)*)"', re.S)
TOK = re.compile(rb'\\u[0-9a-fA-F]{4}|\\.|[^\\]', re.S)

def patch_ranges(buf, code):
    """Every added line in a JSON patch, as byte ranges. The +++ header stays."""
    for m in CONTENT.finditer(buf):
        if b"diff --git" not in m[1]: continue
        line, start = b"", m.start(1)
        for t in list(TOK.finditer(m[1])) + [None]:
            if t is None or t[0] == b"\\n":
                if line.startswith(b"+") and not line.startswith(b"+++ "):
                    yield start + 1, start + len(line); code.add(line[1:].strip())
                if t is None: break
                start, line = m.start(1) + t.end(), b""
            else: line += t[0]

def packed_ranges(buf, hides):
    """Compressed replies can't be edited in place. If one holds something to hide, overwrite the whole compressed body."""
    for m in re.finditer(rb"HTTP/1\.[01] \d{3} [^\r\n]*\r\n(.*?)\r\n\r\n", buf, re.S):
        h = m[1].lower(); i = m.end(); parts = []
        if b"content-encoding: gzip" not in h: continue
        if b"transfer-encoding: chunked" in h:
            while (c := re.compile(rb"([0-9a-fA-F]+)[^\r\n]*\r\n").match(buf, i)) and int(c[1], 16): parts.append((c.end(), c.end() + int(c[1], 16))); i = parts[-1][1] + 2
        elif n := re.search(rb"content-length: (\d+)", h): parts = [(i, i + int(n[1]))]
        try: body = zlib.decompressobj(31).decompress(b"".join(buf[x:y] for x, y in parts))
        except zlib.error: raise SystemExit("a compressed reply could not be read")
        if any(rx.search(body) for rx in hides): print("overwrote a compressed reply of", sum(y - x for x, y in parts), "bytes"); yield from parts

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("src"); ap.add_argument("dst"); ap.add_argument("--target", required=True)
    ap.add_argument("--port", type=int, required=True); ap.add_argument("--secrets"); ap.add_argument("--hide-patch-body", action="store_true"); ap.add_argument("--hide"); ap.add_argument("--show-logins", action="store_true"); a = ap.parse_args()
    hides = [re.compile(l.rstrip("\n").encode(), re.S) for l in open(a.hide) if l.strip() and l[0] != "#"] if a.hide else []
    login_rx = () if a.show_logins else (HDR, FIELD, JSONF, HTML)
    b = open(a.src, "rb").read(); e = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}[b[:4]]
    assert struct.unpack(e + "I", b[20:24])[0] == 1, "expected an Ethernet capture"
    tgt = bytes(map(int, a.target.split("."))); pk, st, i, seen = [], {}, 24, 0
    while i + 16 <= len(b):
        rec = b[i:i + 16]; n, full = struct.unpack(e + "II", rec[8:]); f = bytearray(b[i + 16:i + 16 + n]); i += 16 + n; seen += 1
        if f[12:14] != b"\x08\x00" or tgt not in (bytes(f[26:30]), bytes(f[30:34])): continue
        assert n == full, "cut packet: capture with full packet size"
        if f[23] != 6: pk.append((rec, f, None)); continue
        o = 14 + (f[14] & 15) * 4; end = 14 + struct.unpack("!H", f[16:18])[0]; sp, dp, seq = struct.unpack("!HHI", f[o:o + 8])
        if 22 in (sp, dp): continue
        p = o + (f[o + 12] >> 4) * 4; del f[end:]; f += bytes(n - len(f)); k = (bytes(f[26:34]), sp, dp)
        # a new SYN on the same ports starts a new stream
        if f[o + 13] & 2 and k in st and st[k][-1].seg: st[k].append(Stream())
        s = st.setdefault(k, [Stream()])[-1]; s.add(0, seq, f[o + 13], bytes(f[p:end])); pk.append((rec, f, (s, seq, o, p, end)))
    vals, code, cut = set(), set(), {}
    env = dict(l.strip().split("=", 1) for l in open(a.secrets) if "=" in l) if a.secrets and not a.show_logins else {}
    pw = {v.strip("'\"") for k, v in env.items() if k.endswith(("PW", "PASS")) and v}
    vals |= {v[:-1].encode() for v in pw}  # typed with a mistake at the end
    for v in pw: vals |= {v.encode(), urllib.parse.quote_plus(v).encode()} | {base64.b64encode(f"{u}:{v}".encode()) for u in env.values()}
    built = {}
    for s in {id(x): x for l in st.values() for x in l}.values():
        buf, _ = s.build(); z = s.base if s.base is not None else min(s.seg, default=0)
        assert len(buf) >= max((((q - z) & 0xffffffff) + len(d) for q, (_, d) in s.seg.items() if (q - z) & 0xffffffff < 1 << 31), default=0) * .98, "gap in a stream"; built[id(s)] = buf; r = cut[id(s)] = []
        for rx in login_rx:
            for m in rx.finditer(buf):
                g = next(x for x in range(1, rx.groups + 1) if m[x]); r.append(m.span(g))
                if rx is HDR:
                    for c in re.findall(rb'=([^;\s]{12,})|(?:Basic|[Tt]oken) (\S+)', m[1]): vals.add(c[0] or c[1])
                elif len(m[g]) >= 8 and m[g] != b"password": vals.add(m[g])
        for rx in hides:
            for m in rx.finditer(buf):
                for g in range(1, rx.groups + 1):
                    if m[g]: r.append(m.span(g)); code.add(m[g])
        if a.hide_patch_body: r += list(patch_ranges(buf, code))
        if hides: r += list(packed_ranges(buf, hides))
    short = {c for c in code if len(c) < 12}; code -= short; vals = {v for v in vals if len(v) >= 6}; clean = {}
    for s, buf in built.items():
        out = bytearray(buf)
        for v in vals | code:
            x = buf.find(v)
            while x >= 0: cut[s].append((x, x + len(v))); x = buf.find(v, x + 1)
        for x, y in cut[s]: out[x:y] = b"X" * (y - x)
        clean[s] = bytes(out)
    with open(a.dst, "wb") as w:
        w.write(b[:24])
        for rec, f, t in pk:
            if t:
                s, seq, o, p, end = t; rel = (seq - (s.base if s.base is not None else min(s.seg, default=seq))) & 0xffffffff
                if end > p and rel < len(clean[id(s)]):
                    d = clean[id(s)][rel:rel + end - p]; f[p:p + len(d)] = d
                f[o + 16:o + 18] = b"\0\0"; seg = bytes(f[o:end]); x = bytes(f[26:34]) + struct.pack("!BBH", 0, 6, len(seg)) + seg + (b"\0" if len(seg) & 1 else b"")
                c = sum(struct.unpack(f"!{len(x) // 2}H", x))
                while c >> 16: c = (c & 0xffff) + (c >> 16)
                f[o + 16:o + 18] = struct.pack("!H", ~c & 0xffff)
            w.write(rec + f)
    z = open(a.dst, "rb").read() + b"\n" + b"\n".join(clean.values()); joined = re.sub(rb'\r\n[0-9a-fA-F]+\r\n', b'', z)
    bad = sum(v in q for v in vals | code for q in (z, joined)); gz = sum(b"\x1f\x8b\x08" in c for c in clean.values())
    for rx in login_rx: bad += sum(1 for q in clean.values() for m in rx.finditer(q) if set(next(x for x in m.groups() if x)) != {88})
    print(f"{os.path.basename(a.dst)}: kept {len(pk)} of {seen} packets, {len(vals)} secret values, {len(code)} exploit lines, {len(short)} short exploit parts, {gz} compressed streams, survivors {bad}")
    if bad: os.remove(a.dst); sys.exit(1)
if __name__ == "__main__": main()
