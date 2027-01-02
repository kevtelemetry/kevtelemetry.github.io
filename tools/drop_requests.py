#!/usr/bin/env python3
# Copyright (c) 2027 kevtelemetry. MIT License.
"""Make a cleaned capture smaller: leave out TCP connections whose first request line matches a pattern.

  drop_requests.py FILE.pcap --port N --match REGEX

Only for clients that open one connection per request. All other packets are kept unchanged. Rewrites FILE.pcap.
"""
import argparse, re, struct
ap = argparse.ArgumentParser(); ap.add_argument("file"); ap.add_argument("--port", type=int, required=True); ap.add_argument("--match", required=True); a = ap.parse_args()
b = open(a.file, "rb").read(); assert b[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"); rx = re.compile(a.match.encode()); P = []; i = 24; gen, first = {}, {}
while i < len(b):
    n, = struct.unpack("<I", b[i + 8:i + 12]); f = b[i + 16:i + 16 + n]; k = None
    if f[12:14] == b"\x08\x00" and f[23] == 6:
        o = 14 + (f[14] & 15) * 4; sp, dp = struct.unpack("!HH", f[o:o + 4]); d = f[o + (f[o + 12] >> 4) * 4:14 + struct.unpack("!H", f[16:18])[0]]
        if a.port in (sp, dp):
            c = dp == a.port; q = (f[26:30], sp) if c else (f[30:34], dp)
            if c and f[o + 13] & 18 == 2: gen[q] = gen.get(q, 0) + 1
            k = q + (gen.get(q, 0),)
            if c and d: first.setdefault(k, d.split(b"\r\n")[0])
    P.append((k, b[i:i + 16 + n])); i += 16 + n
drop = {k for k, v in first.items() if rx.search(v)}; keep = [p for k, p in P if k not in drop]
open(a.file, "wb").write(b[:24] + b"".join(keep)); print(f"left out {len(drop)} of {len(first)} connections, kept {len(keep)} of {len(P)} packets")
