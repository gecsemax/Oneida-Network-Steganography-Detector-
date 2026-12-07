#!/usr/bin/env python3
# builds a small test pcap for stegdetect: a few normal flows and a few
# covert channel / tunnel patterns. no deps, checksums are left at 0.
#
#   python3 gen_test_pcap.py test.pcap
#
# expected: alerts for beacon, ipid, tcp-rsvd, icmp tunnel, dns tunnel;
# nothing for normal https, ping, normal dns, vlan flow.

import random
import struct
import sys

random.seed(7)
pkts = []   # (ts, bytes)


def ip2b(s):
    return bytes(int(x) for x in s.split("."))


def eth(payload, vlan=None):
    hdr = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb"
    if vlan is not None:
        hdr += struct.pack("!HH", 0x8100, vlan)
    return hdr + struct.pack("!H", 0x0800) + payload


def ipv4(src, dst, proto, l4, ttl=64, ipid=0, frag=0x4000):
    tot = 20 + len(l4)
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, ipid & 0xFFFF, frag,
                    ttl, proto, 0, ip2b(src), ip2b(dst))
    return h + l4


def tcp(sp, dp, seq, ack, flags, data=b"", win=64240, rsvd=0, urg=0):
    off = (5 << 4) | (rsvd & 0x0E)
    return struct.pack("!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                       off, flags, win, 0, urg) + data


def udp(sp, dp, data):
    return struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data


def icmp_echo(typ, ident, seq, data):
    return struct.pack("!BBHHH", typ, 0, 0, ident, seq) + data


def add(ts, frame):
    pkts.append((ts, frame))


ACK, PSH, SYN = 0x10, 0x08, 0x02


class TcpConv:
    """minimal two-sided TCP conversation with sane seq/ack/ipid"""

    def __init__(self, cli, srv, sport, dport, ttl_c=64, ttl_s=52, vlan=None):
        self.cli, self.srv, self.sport, self.dport = cli, srv, sport, dport
        self.cseq, self.sseq = random.getrandbits(32), random.getrandbits(32)
        self.cid, self.sid = random.randrange(65536), random.randrange(65536)
        self.ttl_c, self.ttl_s, self.vlan = ttl_c, ttl_s, vlan

    def c2s(self, ts, data, ipid=None, rsvd=0, ttl=None):
        self.cid += 1
        l4 = tcp(self.sport, self.dport, self.cseq, self.sseq, ACK | PSH, data, rsvd=rsvd)
        add(ts, eth(ipv4(self.cli, self.srv, 6, l4, ttl or self.ttl_c,
                         self.cid if ipid is None else ipid), self.vlan))
        self.cseq += len(data)

    def s2c(self, ts, data):
        self.sid += 1
        flags = ACK | (PSH if data else 0)
        l4 = tcp(self.dport, self.sport, self.sseq, self.cseq, flags, data)
        add(ts, eth(ipv4(self.srv, self.cli, 6, l4, self.ttl_s, self.sid), self.vlan))
        self.sseq += len(data)


def rnd(n):
    return bytes(random.getrandbits(8) for _ in range(n))


def text(n):
    s = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n"
    return (s * (n // len(s) + 1))[:n]


T0 = 1700000000.0

# 1. normal https browsing: bursty, variable sizes, encrypted
c = TcpConv("10.0.0.1", "93.184.216.34", 50000, 443)
t = T0
for _ in range(150):
    t += random.expovariate(2.0)
    c.c2s(t, rnd(random.randint(80, 900)))
    for _ in range(random.randint(1, 4)):
        t += random.uniform(0.001, 0.05)
        c.s2c(t, rnd(random.randint(200, 1400)))

# 2. C2 beacon: every 5 s +-20 ms, fixed size, encrypted
c = TcpConv("10.0.0.2", "45.33.32.156", 50001, 443)
t = T0
for _ in range(80):
    t += 5.0 + random.uniform(-0.02, 0.02)
    c.c2s(t, rnd(180))
    c.s2c(t + 0.08, rnd(random.randint(60, 300)))

# 3. IP-ID storage channel: plain HTTP, but the client's IP-ID carries data
c = TcpConv("10.0.0.3", "198.51.100.7", 50002, 80)
t = T0
for _ in range(120):
    t += random.expovariate(1.0)
    c.c2s(t, text(random.randint(100, 600)), ipid=random.randrange(65536))
    t += random.uniform(0.01, 0.1)
    c.s2c(t, text(random.randint(300, 1400)))

# 4. TCP reserved bits channel
c = TcpConv("10.0.0.4", "198.51.100.8", 50003, 8080)
t = T0
for _ in range(120):
    t += random.expovariate(1.0)
    c.c2s(t, text(random.randint(100, 600)), rsvd=random.choice([0, 2, 4, 8, 0]))
    t += random.uniform(0.01, 0.1)
    c.s2c(t, text(random.randint(300, 1400)))

# 5. ICMP tunnel: big random echo payloads
t = T0
for i in range(100):
    t += random.uniform(0.05, 0.5)
    add(t, eth(ipv4("10.0.0.5", "203.0.113.9", 1, icmp_echo(8, 4242, i, rnd(random.randint(200, 1000))), ipid=i)))
    add(t + 0.03, eth(ipv4("203.0.113.9", "10.0.0.5", 1, icmp_echo(0, 4242, i, rnd(random.randint(200, 1000))), ttl=50, ipid=i)))

# 6. normal linux ping, 1 s interval (must NOT alert)
pat = struct.pack("!Q", 0) + bytes(range(0x10, 0x38))
t = T0
for i in range(100):
    t += 1.0
    add(t, eth(ipv4("10.0.0.6", "8.8.8.8", 1, icmp_echo(8, 777, i, pat), ipid=1000 + i)))
    add(t + 0.012, eth(ipv4("8.8.8.8", "10.0.0.6", 1, icmp_echo(0, 777, i, pat), ttl=117, ipid=0)))


def dns_query(name, qtype, txid):
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


B32 = "abcdefghijklmnopqrstuvwxyz234567"

# 7. DNS tunnel: base32 labels, TXT, new source port per query
t = T0
for i in range(150):
    t += random.uniform(0.02, 0.1)
    lab1 = "".join(random.choice(B32) for _ in range(52))
    lab2 = "".join(random.choice(B32) for _ in range(30))
    add(t, eth(ipv4("10.0.0.7", "8.8.4.4", 17,
                    udp(random.randint(20000, 60000), 53, dns_query(f"{lab1}.{lab2}.t.evil-example.net", 16, i)))))

# 8. normal DNS client
names = ["www.google.com", "mail.example.org", "googleusercontent.com", "api.github.com",
         "my-elb-1234567890.us-east-1.elb.amazonaws.com", "cdn.jsdelivr.net", "example.com"]
t = T0
for i in range(60):
    t += random.uniform(0.5, 3.0)
    add(t, eth(ipv4("10.0.0.8", "8.8.8.8", 17,
                    udp(random.randint(20000, 60000), 53, dns_query(random.choice(names), random.choice([1, 28]), i)))))

# 9. normal flow over VLAN 100 (parser check)
c = TcpConv("10.0.1.9", "93.184.216.35", 50009, 443, vlan=100)
t = T0
for _ in range(80):
    t += random.expovariate(1.5)
    c.c2s(t, rnd(random.randint(80, 900)))
    t += random.uniform(0.01, 0.08)
    c.s2c(t, rnd(random.randint(200, 1400)))

# 10. a non-first fragment, must not create a junk flow
add(T0 + 1.0, eth(ipv4("10.0.0.10", "10.0.0.11", 17, rnd(100), frag=185)))

pkts.sort(key=lambda p: p[0])

with open(sys.argv[1] if len(sys.argv) > 1 else "test.pcap", "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, frame in pkts:
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        if usec >= 1000000:
            sec, usec = sec + 1, usec - 1000000
        f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        f.write(frame)

print(f"{len(pkts)} packets", file=sys.stderr)
