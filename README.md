![Oneida Banner](assets/oneida-banner.png)

# stegdetect

**Heuristic Covert Channel & Network Steganography Detector**

`stegdetect` is a high-performance, zero-lock network inspection tool written in C using `libpcap`. It monitors live network interfaces or offline `.pcap` captures, maintaining per-flow and cross-flow state to detect storage-based and timing-based covert channels across both IPv4 and IPv6 traffic.

---

## Features

* **Dual-Stack Protocol Support:** Full IPv4 and IPv6 parsing, including VLAN tags (`802.1Q` / `802.1ad`), `LINUX_SLL` / `LINUX_SLL2`, BSD loopback, and IPv6 extension headers.
* **11 Per-Flow Detection Channels:** Combines independent anomaly indicators using a **Noisy-OR** probabilistic model so strong storage-channel anomalies can alert independently while subtle behavioral indicators require corroboration.
* **Cross-Flow Intelligence:**
  * **Client-Based DNS Tunneling Tracker:** Tracks DNS queries (UDP & TCP) per client IP rather than per flow—catching tunnel clients that randomize source ports—by analyzing query rates, `TXT`/`NULL` record ratios, label lengths, and Base32/Base64 symbol entropy.
  * **Reconnect Beacon Series Tracker:** Identifies C2 beacons that open a brand-new connection per check-in by tracking inter-connection intervals and payload sizes across `(client, server, port, proto)` tuples.
  * **Per-Host IP-ID Profiling:** Learns each sender's baseline IP-ID behavior (sequential counter vs. OS-level randomization such as macOS/iOS/OpenBSD) in a 4-way set-associative cache to eliminate false positives.
* **False-Positive Mitigation:** Automatically filters out legitimate periodic or anomalous-looking traffic, including NTP synchronization, `traceroute`/`mtr` hop walks, TCP keepalives, ICMP error message quotes, and RFC 6864 `DF`-bit IP-ID behavior.
* **Outlier-Resistant Statistics:** Uses 10% trimmed mean and standard deviation (`TRIM_FRAC = 0.10`) for inter-packet delays and packet sizes so occasional jitter or missed beats do not mask clockwork C2 beaconing.
* **High-Throughput Architecture:**
  * **Live Mode:** Lock-free Single-Producer Single-Consumer (SPSC) ring buffer with lazy memory pool allocation (`MAX_FLOWS = 32768`) and optional CPU core pinning.
  * **Offline Mode:** Zero-copy direct processing from the `pcap_loop` callback for fast, deterministic `.pcap` analysis.

---

## Detection Channels

Each flow is scored across 11 channels and combined via $P_{\text{composite}} = 1 - \prod_{i} (1 - w_i \cdot s_i)$:

| Channel | Weight | Category | Description |
| :--- | :---: | :--- | :--- |
| `icmp` | `0.90` | Storage | ICMP / ICMPv6 Echo requests/replies carrying oversized or high-entropy payloads |
| `tcphdr` | `0.90` | Storage | Abuse of reserved TCP header bits (`0x0E`) or non-zero Urgent Pointer without `URG` flag |
| `ipid` | `0.80` | Storage | Unidirectional random-looking IPv4 IP-ID jumps relative to the sender's host profile |
| `ttl` | `0.80` | Storage | Rapid TTL / Hop Limit modulation within a single direction (excluding `traceroute`) |
| `ip6hdr` | `0.80` | Storage | Per-packet IPv6 Flow Label modulation or non-zero/oversized extension header padding & unknown options |
| `timing` | `0.55` | Behavioral | Low coefficient of variation in inter-packet delays for slow flows ($\ge 0.5\text{s}$ IPD) |
| `length` | `0.50` | Behavioral | Near-constant initiator payload sizes |
| `flags` | `0.50` | Behavioral | High Shannon entropy across TCP flag combinations |
| `payload` | `0.40` | Behavioral | Length-normalized byte and byte-delta randomness (detects encrypted/encoded payloads while ignoring sequential counters) |
| `retrans` | `0.40` | Storage / Behav. | Elevated TCP retransmission rates indicative of sequence-number reuse channels |
| `asym` | `0.20` | Behavioral | Extreme unidirectional byte asymmetry ($>95\%$) |

---

## Build

### Dependencies
* GCC or Clang (C11 with `_GNU_SOURCE`)
* `libpcap` development headers (`libpcap-dev` on Debian/Ubuntu, `libpcap-devel` on RHEL/Fedora)
* POSIX threads (`pthread`) and math library (`libm`)

### Compilation
```bash
cc -O2 -Wall -Wextra -pthread stegdetect.c -o stegdetect -lpcap -lm


