#!/usr/bin/env python3
"""Build the synthetic trace for the tests. Standard library only; no TCP checksums
(run zeek with -C).

    python3 make-trace.py [output-file]

Clients are private addresses, servers are documentation addresses. The tests declare
192.0.2.10 to be a known update server (Files/test-servers.zeek). The two file bodies
start with the magic bytes Zeek's file signatures look for (KLD2, KLZF) and are
otherwise zero bytes: no vendor data is included.

  1. 10.1.0.8  -> 192.0.2.10  GET /updaters/updater.xml.dif, body KLD2...  -> Mime + UserAgent
  2. 10.1.0.8  -> 192.0.2.10  GET /updaters/updater.xml.klz, body KLZF...  -> Mime + UserAgent
  3. 10.1.0.9  -> 192.0.2.10  GET /updaters/updater.xml.test (URL not on the list,
                              known server)                               -> URL
  4. 10.1.0.10 -> 192.0.2.80  GET /updaters/updater.xml.dif (URL on the list,
                              unknown server)                             -> IP
  5. 10.1.0.11 -> 192.0.2.80  GET /index.html                             -> nothing
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "kaspersky-updates.pcap")
BASE_TIME = 1798761600      # fixed, so that the trace is the same on every run
KNOWN, OTHER = "192.0.2.10", "192.0.2.80"


def ip(a):
    return bytes(int(x) for x in a.split("."))


def pkt(src, sport, dst, dport, seq, ack, flags, payload=b""):
    eth = bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + b"\x08\x00"
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, ip(src), ip(dst))
    return eth + iph + tcp


def get(host, uri):
    return ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: zeek-test/1.0\r\nAccept: */*\r\n\r\n"
            % (uri, host)).encode()


def response(body, ctype="application/octet-stream"):
    return ("HTTP/1.1 200 OK\r\nServer: test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n"
            % (ctype, len(body))).encode() + body


flows = [
    ("10.1.0.8", KNOWN, "/updaters/updater.xml.dif", response(b"KLD2" + bytes(60))),
    ("10.1.0.8", KNOWN, "/updaters/updater.xml.klz", response(b"KLZF" + bytes(60))),
    ("10.1.0.9", KNOWN, "/updaters/updater.xml.test", response(b"not found\n", "text/plain")),
    ("10.1.0.10", OTHER, "/updaters/updater.xml.dif", response(b"plain text\n", "text/plain")),
    ("10.1.0.11", OTHER, "/index.html", response(b"<html>ok</html>\n", "text/html")),
]

frames = []
for i, (cli, srv, uri, resp) in enumerate(flows):
    sport, cs, ss = 40000 + i, 1000, 5000
    req = get(srv, uri)
    frames.append(pkt(cli, sport, srv, 80, cs, 0, 0x02)); cs += 1            # SYN
    frames.append(pkt(srv, 80, cli, sport, ss, cs, 0x12)); ss += 1           # SYN/ACK
    frames.append(pkt(cli, sport, srv, 80, cs, ss, 0x10))                    # ACK
    frames.append(pkt(cli, sport, srv, 80, cs, ss, 0x18, req)); cs += len(req)
    frames.append(pkt(srv, 80, cli, sport, ss, cs, 0x18, resp)); ss += len(resp)
    frames.append(pkt(cli, sport, srv, 80, cs, ss, 0x11)); cs += 1           # FIN
    frames.append(pkt(srv, 80, cli, sport, ss, cs, 0x11)); ss += 1
    frames.append(pkt(cli, sport, srv, 80, cs, ss, 0x10))

with open(OUT, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for n, fr in enumerate(frames):
        f.write(struct.pack("<IIII", BASE_TIME + n // 100, (n % 100) * 10000, len(fr), len(fr)) + fr)
print(OUT, len(frames), "frames")
