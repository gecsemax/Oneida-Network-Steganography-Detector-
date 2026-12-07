![Oneida Banner](assets/oneida-banner.png)

# Oneida — Heuristic Covert Channel & Network Steganography Detector

**Oneida** is a high-performance, multi-threaded C network intrusion and covert channel detector powered by `libpcap`. It analyzes live network interfaces or offline `.pcap` captures in real time, maintaining per-flow state and per-client DNS telemetry to detect subtle timing, storage, and tunneling anomalies across 10 independent heuristic channels.

---

## Key Features

* **10-Channel Heuristic Detection Engine:** Evaluates behavioral and protocol-level anomalies across inter-packet timing, payload length variance, ICMP payloads, TCP flags, TCP header anomalies (reserved bits & urgent pointer misuse), per-direction IP-ID randomness, TTL modulation, normalized Shannon payload entropy, traffic asymmetry, and sequence-reuse retransmissions[cite: 1].
* **Client-Centric DNS Tunnel Tracking:** Tracks DNS queries per client IP rather than per 5-tuple flow (handling clients that randomize source ports per query), scoring high-entropy encoded labels (Base32/Base64/Hex), unusually long labels, `TXT`/`NULL` record bursts, and query uniqueness via FNV-1a deduplication[cite: 1].
* **Noisy-OR Risk Scoring:** Combines channel indicators using a probabilistic noisy-OR model so high-confidence storage channels (`tcphdr`, `ipid`, `ttl`, `icmp`) can trigger alerts independently, while weaker behavioral indicators (`timing`, `length`, `payload`) reinforce one another[cite: 1].
* **Lock-Free Ingestion & Slab Allocation:** Decouples packet capture from analysis via a lock-free SPSC ring buffer (`32,768` slots), pre-allocated flow slab pool (`32,768` flows), per-bucket read-write locks, and optional Linux CPU core pinning (`--worker-core`, `--cleanup-core`)[cite: 1].
* **Multi-Link-Layer Support:** Parses Ethernet (`DLT_EN10MB`, including single and stacked `802.1Q`/`802.1ad` VLAN tags), Linux cooked capture (`DLT_LINUX_SLL`), BSD loopback (`DLT_NULL`/`DLT_LOOP`), and raw IP (`DLT_RAW`)[cite: 1].
* **Deterministic Offline Replay:** Expires stale flows using packet capture timestamps rather than wall-clock time and applies backpressure when reading `.pcap` files so detection results remain independent of CPU speed[cite: 1].

---

## Detection Channels

| Channel | Weight | Target Pattern |
| :--- | :---: | :--- |
| `timing` | `0.55` | Low inter-packet delay CoV in the initiator direction (C2 beaconing) |
| `length` | `0.50` | Near-constant payload lengths across data packets |
| `icmp` | `0.90` | Large, variable-size, or high-entropy ICMP Echo payloads |
| `flags` | `0.50` | Abnormal TCP flag distribution entropy |
| `tcphdr` | `0.90` | Non-zero TCP reserved bits (excluding `AE/NS`) or `urg_ptr` without `URG` |
| `ipid` | `0.80` | Large, random-looking IP-ID jumps within a single traffic direction |
| `ttl` | `0.80` | Per-direction TTL variance (TTL modulation channels) |
| `payload` | `0.40` | Normalized byte entropy approaching theoretical maximum |
| `asym` | `0.20` | Extreme unidirectional byte asymmetry |
| `retrans` | `0.40` | Elevated TCP retransmission rate indicative of sequence-number reuse[cite: 1] |

---

## Building

Requires a C11-compatible compiler (`gcc` or `clang`) and `libpcap` development headers (`libpcap-dev` on Debian/Ubuntu, `libpcap-devel` on RHEL/Fedora).

```bash
cc -O2 -Wall -Wextra -pthread stegdetect.c -o oneida -lpcap -lm
