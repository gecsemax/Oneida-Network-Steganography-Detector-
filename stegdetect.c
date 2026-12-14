/*
 * stegdetect.c - heuristic covert channel / network steganography detector
 *
 * Reads live traffic or a pcap, keeps per-flow state and scores each flow
 * on a handful of indicators (timing regularity, IP-ID / TTL / TCP header
 * field abuse, IPv6 flow label / extension header abuse, ICMP tunnels,
 * payload randomness, ...). Some things are tracked across flows:
 *
 *   - DNS tunnels, per client, because tunnel clients often use a new
 *     source port per query;
 *   - beacons that open a new connection for every check-in, per
 *     (client, server, port), from the start times and sizes of the
 *     connections;
 *   - the IP-ID habit of each sender, so a host that randomises the IP-ID
 *     everywhere (macOS, iOS, OpenBSD) is told apart from a counter host
 *     whose one flow suddenly carries random IDs.
 *
 *   cc -O2 -Wall -Wextra -pthread stegdetect.c -o stegdetect -lpcap -lm
 *   ./stegdetect -r capture.pcap [--json] [--verbose]
 *   ./stegdetect -i eth0 -t 0.7 -f "not port 22"
 *
 * Threading: in live capture the capture thread only copies packets into
 * a ring and a single worker thread owns all detector state (flows, hosts,
 * series, DNS clients, expiry), so the detector needs no locks. A pcap
 * file is processed straight from the pcap_loop callback: no copy, no
 * ring, and results are deterministic.
 *
 * IPv4 and IPv6.
 */
#define _GNU_SOURCE

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <stdint.h>
#include <stdatomic.h>
#include <semaphore.h>
#include <unistd.h>
#include <getopt.h>
#include <sched.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#ifndef MAX_FLOWS
#  define MAX_FLOWS         32768
#endif
#ifndef FLOW_HASH_SIZE
#  define FLOW_HASH_SIZE    8192    /* power of two */
#endif
#ifndef WINDOW_SIZE
#  define WINDOW_SIZE       256
#endif
#ifndef SNAPLEN
#  define SNAPLEN           2048    /* headers + enough payload for entropy */
#endif

#define RING_CAPACITY       32768   /* power of two */
#define RING_MASK           (RING_CAPACITY - 1)
#define KERNEL_RING_BYTES   (64 * 1024 * 1024)

#define DEFAULT_THRESH      0.60
#define DEFAULT_IDLE        300
#define DEFAULT_MAXLIFE     3600
#define DEFAULT_COOLDOWN    300.0   /* re-alert a known flow at most this often */
#define REALERT_DELTA       0.10    /* ...unless its score went up this much */
#define SWEEP_INTERVAL      30.0    /* seconds of capture time */

/* table full: evict idle flows early, at most once per second */
#define EVICT_IDLE          30.0
#define EVICT_TINY_IDLE     2.0     /* flows with < EVICT_TINY_PKTS packets */
#define EVICT_TINY_PKTS     4

#define MIN_SCORE_PKTS      32
#define RESCORE_INTERVAL    32
#define MIN_ENTROPY_BYTES   64      /* below this entropy says nothing */

/*
 * Regular timing / size is what beacons look like, but also what voice,
 * video and games look like. Those send many packets per second, beacons
 * don't, so the regularity indicators only count in full for slow flows.
 */
#define BEACON_MIN_IPD      0.5     /* seconds */
#define MIN_GAPS            16      /* inter-packet gaps needed to judge timing */

/*
 * Timing and size statistics drop this fraction of the values at each
 * end first. One missed beat (laptop asleep, C2 busy) or one late check-in
 * would otherwise swamp the variance of an otherwise clockwork series.
 */
#define TRIM_FRAC           0.10

/*
 * IP-ID steps are only compared between packets of one direction that are
 * less than this far apart. Counters move with time: Linux adds a random
 * step below the elapsed jiffies, a busy Windows host's global counter
 * races ahead. Over long gaps any counter looks random.
 */
#define IPID_MAX_GAP        0.5     /* seconds */

#define HOST_SETS           4096    /* power of two, HOST_WAYS entries each */
#define HOST_WAYS           4
#define HOST_STALE          3600.0  /* forget an IP-ID profile after this long */

#define SERIES_SETS         4096    /* power of two, SERIES_WAYS entries each */
#define SERIES_WAYS         4
#define SERIES_HIST         32      /* connections remembered per series */
#define SERIES_MIN_GAPS     12      /* intervals before a series is scored */
#define SERIES_MIN_PERIOD   1.0     /* seconds; faster repeats are app behaviour */
#define SERIES_MIN_SIZES    8
#define SIZE_UNKNOWN        UINT32_MAX

#define DNS_CLIENTS         4096    /* power of two */
#define DNS_RATE_WINDOW     10.0
#define DNS_RATE_THRESH     15
#define DNS_LONG_LABEL_LEN  48
#define DNS_RECENT          8

#define TCPF_FIN            0x01
#define TCPF_SYN            0x02
#define TCPF_ACK            0x10
#define TCPF_URG            0x20

#define DIR_FWD             0x01    /* bits of flow_t.dirs[] */
#define DIR_DF              0x02
#define DIR_STALE           0x04    /* TCP segment without new data */

enum {
    CH_TIMING,      /* very regular inter-packet delay (beaconing) */
    CH_LENGTH,      /* near-constant payload size */
    CH_ICMP,        /* ICMP echo carrying large / random payloads */
    CH_FLAGS,       /* unusual TCP flag combinations */
    CH_TCPHDR,      /* reserved bits / urgent pointer abuse */
    CH_IPID,        /* random-looking IP-ID within one direction */
    CH_TTL,         /* TTL / hop limit modulation within one direction */
    CH_IP6HDR,      /* IPv6 flow label modulation, options used as storage */
    CH_PAYLOAD,     /* random-looking payload */
    CH_ASYM,        /* one-sided traffic */
    CH_RETRANS,     /* retransmission rate (seq reuse channels) */
    NUM_CHANNELS
};

static const char *const ch_names[NUM_CHANNELS] = {
    "timing", "length", "icmp", "flags", "tcphdr",
    "ipid", "ttl", "ip6hdr", "payload", "asym", "retrans"
};

/*
 * How much a channel alone can contribute. Combined as noisy-OR, so the
 * strong storage-channel indicators (tcphdr, ipid, ttl, ip6hdr, icmp) can
 * alert on their own, the behavioural ones (timing, length, entropy) only
 * together.
 */
static const double ch_weight[NUM_CHANNELS] = {
    0.55, 0.50, 0.90, 0.50, 0.90,
    0.80, 0.80, 0.80, 0.40, 0.20, 0.40
};

/* ---- config ---- */

typedef struct {
    const char *source;
    const char *filter;
    double      thresh;
    double      alert_cooldown;
    int         idle_timeout;
    int         max_life;
    int         json_output;
    int         promiscuous;
    int         worker_core;
    int         verbose;
    int         offline;
} config_t;

static config_t g_cfg = {
    .thresh         = DEFAULT_THRESH,
    .alert_cooldown = DEFAULT_COOLDOWN,
    .idle_timeout   = DEFAULT_IDLE,
    .max_life       = DEFAULT_MAXLIFE,
    .promiscuous    = 1,
    .worker_core    = -1,
};

static int g_linktype;

/* ---- stats (detector thread only, read after it is done) ---- */

static uint64_t g_alerts, g_dns_alerts, g_beacon_alerts;
static uint64_t g_nonfirst_frags, g_flow_table_full, g_evicted;
static int      g_flow_count;

/* ---- small helpers ---- */

static inline uint64_t
mix64(uint64_t x)
{
    x ^= x >> 33;
    x *= UINT64_C(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x *= UINT64_C(0xc4ceb9fe1a85ec53);
    x ^= x >> 33;
    return x;
}

/* c * log2(c) for every count our histograms can hold (filled in init_tables) */
#define CLOG_MAX            (SNAPLEN > WINDOW_SIZE ? SNAPLEN : WINDOW_SIZE)
static double g_clog[CLOG_MAX + 1];

/* H = log2(N) - sum(c log2 c) / N: one log2 per histogram, not one per bin */
static double
entropy_hist(const int *h, int bins, int tot)
{
    if (tot <= 0)
        return 0.0;

    double s = 0.0;
    for (int i = 0; i < bins; i++) {
        int c = h[i];
        if (c > 1)
            s += c <= CLOG_MAX ? g_clog[c] : c * log2(c);
    }
    return log2(tot) - s / tot;
}

static double
mean_std(const double *v, int n, double *std)
{
    double m = 0.0, var = 0.0;
    for (int i = 0; i < n; i++)
        m += v[i];
    m /= n;
    for (int i = 0; i < n; i++)
        var += (v[i] - m) * (v[i] - m);
    *std = sqrt(var / n);
    return m;
}

static int
cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* mean and std without the TRIM_FRAC tails; sorts v */
static double
trimmed_stats(double *v, int n, double *std)
{
    qsort(v, (size_t)n, sizeof(*v), cmp_double);
    int cut = (int)(n * TRIM_FRAC);
    return mean_std(v + cut, n - 2 * cut, std);
}

/* copy for printing: printable ASCII only, so a hostile name can't drive
 * the analyst's terminal or break the JSON */
static void
sanitize(char *dst, size_t n, const char *src)
{
    size_t w = 0;
    for (; *src && w + 1 < n; src++) {
        unsigned char c = (unsigned char)*src;
        dst[w++] = (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') ? (char)c : '?';
    }
    dst[w] = '\0';
}

/* ---- addresses ---- */

/* IPv4 is kept as an IPv4-mapped IPv6 address, so one key type fits both */
typedef struct {
    uint8_t b[16];
} addr_t;

static const uint8_t v4_prefix[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

static inline void
addr_set_v4(addr_t *a, const u_char *p)
{
    memcpy(a->b, v4_prefix, 12);
    memcpy(a->b + 12, p, 4);
}

static inline int
addr_eq(const addr_t *x, const addr_t *y)
{
    return memcmp(x->b, y->b, 16) == 0;
}

static inline int
addr_is_v4(const addr_t *a)
{
    return memcmp(a->b, v4_prefix, 12) == 0;
}

/* multicast or limited broadcast: never a server anyone connects to */
static inline int
addr_is_group(const addr_t *a)
{
    if (addr_is_v4(a))
        return (a->b[12] & 0xF0) == 0xE0 ||
               (a->b[12] == 255 && a->b[13] == 255 && a->b[14] == 255 && a->b[15] == 255);
    return a->b[0] == 0xFF;
}

static inline uint64_t
addr_hash(const addr_t *a)
{
    uint64_t hi, lo;
    memcpy(&hi, a->b, 8);
    memcpy(&lo, a->b + 8, 8);
    return mix64(hi ^ mix64(lo));
}

static void
addr_str(const addr_t *a, char *buf)    /* buf: INET6_ADDRSTRLEN */
{
    if (addr_is_v4(a))
        inet_ntop(AF_INET, a->b + 12, buf, INET6_ADDRSTRLEN);
    else
        inet_ntop(AF_INET6, a->b, buf, INET6_ADDRSTRLEN);
}

/* "192.0.2.1:80" or "[2001:db8::1]:80" */
static void
endpoint_str(const addr_t *a, uint16_t port, char *buf, size_t n)
{
    char s[INET6_ADDRSTRLEN];
    addr_str(a, s);
    if (addr_is_v4(a))
        snprintf(buf, n, "%s:%u", s, (unsigned)port);
    else
        snprintf(buf, n, "[%s]:%u", s, (unsigned)port);
}

/*
 * Payload randomness.
 *
 * Plain byte entropy has two problems. Its expected value for random data
 * depends on the length (64 random bytes give ~5.7 bits, not 6 or 8), so
 * one threshold can't fit all packet sizes. And structured filler such as
 * Linux ping's 00 01 02 ... ff pattern has a perfectly flat histogram, so
 * it looks random. So: normalise by the exact expectation for uniform
 * random bytes of that length, and also look at the entropy of the byte
 * differences, which is ~0 for counters and patterns. The result is ~1.0
 * for random / encrypted data at any length.
 */
static double g_rand_H[SNAPLEN + 1];

static void
init_tables(void)
{
    for (int c = 2; c <= CLOG_MAX; c++)
        g_clog[c] = c * log2(c);

    /* E[H] = -256 * sum_k P(X=k) (k/n) log2(k/n),  X ~ Bin(n, 1/256) */
    for (int n = 1; n <= SNAPLEN; n++) {
        double pk = pow(255.0 / 256.0, n), H = 0.0;
        for (int k = 1; k <= n; k++) {
            pk *= (double)(n - k + 1) / k / 255.0;
            double q = (double)k / n;
            H -= 256.0 * pk * q * log2(q);
            if (k > 16 + n / 128 && pk < 1e-15)
                break;
        }
        g_rand_H[n] = H;
    }
}

static double
payload_randomness(const u_char *d, int len)
{
    if (len > SNAPLEN)
        len = SNAPLEN;

    int hb[256] = {0}, hd[256] = {0};
    hb[d[0]]++;
    for (int i = 1; i < len; i++) {
        hb[d[i]]++;
        hd[(uint8_t)(d[i] - d[i - 1])]++;
    }
    double rb = entropy_hist(hb, 256, len) / g_rand_H[len];
    double rd = entropy_hist(hd, 256, len - 1) / g_rand_H[len - 1];
    return rb < rd ? rb : rd;
}

/* ---- DNS tunnel tracking (per client IP) ---- */

typedef struct {
    double   window_start;
    uint32_t queries;
    uint32_t txt_null;
    uint32_t encoded;
    uint32_t long_labels;
    uint32_t recent[DNS_RECENT];
    uint32_t recent_idx;
    double   score;
} dns_state_t;

typedef struct {
    addr_t      ip;
    int         used;
    uint64_t    total_queries;
    double      last_alerted, alerted_score;
    dns_state_t st;
} dns_client_t;

static dns_client_t g_dns[DNS_CLIENTS];

static uint32_t
fnv1a(const char *s)
{
    uint32_t h = 2166136261u;
    while (*s)
        h = (h ^ (uint8_t)*s++) * 16777619u;
    return h;
}

/*
 * Base32/hex/base64 labels have high symbol entropy and usually digits.
 * Plain hostnames like "googleusercontent" sit around 3.2 bits.
 */
static int
looks_encoded(const char *s, int len)
{
    if (len < 16)
        return 0;

    int hist[256] = {0}, digits = 0;
    for (int i = 0; i < len; i++) {
        hist[(uint8_t)s[i]]++;
        if (s[i] >= '0' && s[i] <= '9')
            digits++;
    }
    return entropy_hist(hist, 256, len) > 3.5 && (digits >= 2 || len >= 32);
}

static double
dns_update(dns_state_t *ds, double now, const char *qname, uint16_t qtype)
{
    if (now - ds->window_start > DNS_RATE_WINDOW) {
        ds->window_start = now;
        ds->queries = ds->txt_null = ds->encoded = ds->long_labels = 0;
    }

    ds->queries++;
    if (qtype == 16 || qtype == 10)     /* TXT, NULL */
        ds->txt_null++;

    /* tunnels send a unique name every time, normal clients repeat */
    uint32_t h = fnv1a(qname);
    int dup = 0;
    for (int i = 0; i < DNS_RECENT; i++)
        if (ds->recent[i] == h)
            dup = 1;

    if (!dup) {
        ds->recent[ds->recent_idx++ % DNS_RECENT] = h;

        /* counted per query, not per label */
        const char *lab = qname;
        int enc = 0, lng = 0;
        for (const char *c = qname; ; c++) {
            if (*c == '.' || *c == '\0') {
                int len = (int)(c - lab);
                lng |= len > DNS_LONG_LABEL_LEN;
                enc |= looks_encoded(lab, len);
                if (*c == '\0')
                    break;
                lab = c + 1;
            }
        }
        ds->encoded += enc;
        ds->long_labels += lng;
    }

    /* rate and TXT alone are normal for busy resolvers / mail servers */
    double s = 0.0;
    if (ds->encoded > 3 || ds->long_labels > 2) {
        s = 0.55;
        if (ds->encoded > 3 && ds->long_labels > 2)
            s += 0.15;
    }
    if (ds->queries > DNS_RATE_THRESH)
        s += 0.15;
    if (ds->txt_null > 3)
        s += 0.15;
    if (s > 0.95)
        s = 0.95;

    ds->score = s;
    return s;
}

/* ---- packet parsing ---- */

typedef struct {
    uint64_t flow_hash;
    addr_t   src, dst;
    uint32_t pkt_len;       /* IP packet length incl. header (or from the wire for TSO) */
    uint32_t flow_label;    /* IPv6 */
    uint32_t seq;
    uint16_t src_port, dst_port;
    uint16_t ip_id, urg_ptr;
    uint8_t  l4_proto, ttl, tcp_flags, tcp_rsvd;
    uint8_t  df, is_v6;
    uint8_t  ext_anomaly;   /* IPv6 options header used as a container */
    uint8_t  icmp_type;
    uint8_t  icmp_quote;    /* ICMP error quoting the datagram that caused it */
    uint8_t  ntp_like;      /* UDP payload is a plausible NTP header */
    int      payload_off;
    int      payload_len;   /* on the wire */
    int      payload_cap;   /* actually captured */
    int      is_fragment;
    int      has_dns;
    uint16_t dns_qtype;
    char     dns_qname[256];
} parsed_pkt_t;

static int
ip_ethertype(int et)
{
    return et == 0x0800 || et == 0x86DD;
}

static int
l3_offset(const u_char *pkt, int caplen)
{
    switch (g_linktype) {
    case DLT_EN10MB: {
        if (caplen < 14)
            return -1;
        int off = 14;
        uint16_t et = (uint16_t)((pkt[12] << 8) | pkt[13]);
        while ((et == 0x8100 || et == 0x88A8) && caplen >= off + 4) {
            et = (uint16_t)((pkt[off + 2] << 8) | pkt[off + 3]);
            off += 4;
        }
        return ip_ethertype(et) ? off : -1;
    }
    case DLT_LINUX_SLL:
        if (caplen < 16)
            return -1;
        return ip_ethertype((pkt[14] << 8) | pkt[15]) ? 16 : -1;
#ifdef DLT_LINUX_SLL2
    case DLT_LINUX_SLL2:    /* what tcpdump -i any writes since 4.99 */
        if (caplen < 20)
            return -1;
        return ip_ethertype((pkt[0] << 8) | pkt[1]) ? 20 : -1;
#endif
    case DLT_NULL:
    case DLT_LOOP: {
        /* address family in host (NULL) or network (LOOP) byte order:
         * 2 = AF_INET, 24 / 28 / 30 = AF_INET6 on the BSDs / macOS */
        if (caplen < 4)
            return -1;
        uint8_t af = pkt[0] ? pkt[0] : pkt[3];
        return (af == 2 || af == 24 || af == 28 || af == 30) ? 4 : -1;
    }
    case DLT_RAW:
#ifdef DLT_IPV4
    case DLT_IPV4:
#endif
#ifdef DLT_IPV6
    case DLT_IPV6:
#endif
        return 0;
    }
    return -1;
}

static int
link_supported(int lt)
{
    return lt == DLT_EN10MB || lt == DLT_LINUX_SLL || lt == DLT_NULL ||
           lt == DLT_LOOP || lt == DLT_RAW
#ifdef DLT_LINUX_SLL2
           || lt == DLT_LINUX_SLL2
#endif
#ifdef DLT_IPV4
           || lt == DLT_IPV4
#endif
#ifdef DLT_IPV6
           || lt == DLT_IPV6
#endif
           ;
}

/* returns offset after the name in the original record, -1 on junk */
static int
dns_decode_name(const u_char *buf, int len, int off, char *out, int outlen)
{
    int pos = off, end = -1, w = 0, jumps = 0, done = 0;

    while (pos < len) {
        uint8_t l = buf[pos];

        if (l == 0) {
            pos++;
            done = 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= len || ++jumps > 10)
                return -1;
            if (end < 0)
                end = pos + 2;
            pos = ((l & 0x3F) << 8) | buf[pos + 1];
            continue;
        }
        if (l > 63 || pos + 1 + l > len)
            return -1;
        pos++;

        if (w > 0 && w < outlen - 1)
            out[w++] = '.';
        for (int i = 0; i < l && w < outlen - 1; i++) {
            char c = (char)buf[pos + i];
            out[w++] = (c == '\0' || c == '.') ? '_' : c;
        }
        pos += l;
    }

    out[w] = '\0';
    if (!done)
        return -1;
    return end >= 0 ? end : pos;
}

/* DNS query (QR = 0) with at least one question */
static void
parse_dns_query(const u_char *d, int len, parsed_pkt_t *out)
{
    int qd = (d[4] << 8) | d[5];
    if ((d[2] & 0x80) || qd == 0)
        return;

    int end = dns_decode_name(d, len, 12, out->dns_qname, (int)sizeof(out->dns_qname));
    if (end > 0 && end + 2 <= len) {
        out->dns_qtype = (uint16_t)((d[end] << 8) | d[end + 1]);
        out->has_dns = 1;
    }
}

/* NTPv3/v4 header: mode 1..5, stratum <= 16, 48 bytes plus extensions / MAC */
static int
looks_ntp(const u_char *d, int cap, int len)
{
    if (cap < 2 || len < 48)
        return 0;
    int vn = (d[0] >> 3) & 7, mode = d[0] & 7;
    return (vn == 3 || vn == 4) && mode >= 1 && mode <= 5 && d[1] <= 16;
}

static inline int
icmp_is_echo(uint8_t proto, uint8_t type)
{
    return proto == IPPROTO_ICMP ? (type == 0 || type == 8) : (type == 128 || type == 129);
}

/* errors quote the head of the datagram that caused them */
static inline int
icmp_is_error(uint8_t proto, uint8_t type)
{
    if (proto == IPPROTO_ICMP)
        return type == 3 || type == 4 || type == 5 || type == 11 || type == 12;
    return type >= 1 && type <= 4;
}

static int
ip6_known_option(uint8_t t)
{
    switch (t) {
    case 0x04:  /* tunnel encapsulation limit */
    case 0x05:  /* router alert */
    case 0x07:  /* CALIPSO */
    case 0x08:  /* SMF_DPD */
    case 0x26:  /* quick-start */
    case 0x31:  /* IOAM */
    case 0x63:  /* RPL */
    case 0x6D:  /* MPL */
    case 0x8B:  /* ILNP nonce */
    case 0x8C:  /* line identification */
    case 0xC2:  /* jumbo payload */
    case 0xC9:  /* home address */
        return 1;
    }
    return 0;
}

/*
 * Hop-by-Hop / Destination Options used as a container: padding must be
 * zeros and is never needed for more than 7 bytes in a row (RFC 4942,
 * Linux drops both), and an unknown option that the receiver silently
 * skips (action bits 00) is free storage.
 */
static int
ip6_opts_anomaly(const u_char *h, int len)
{
    int run = 0;
    for (int i = 2; i < len; ) {
        uint8_t t = h[i];
        if (t == 0) {                       /* Pad1 */
            i++;
            if (++run > 7)
                return 1;
            continue;
        }
        if (i + 2 > len || i + 2 + h[i + 1] > len)
            return 1;
        int ol = h[i + 1];
        if (t == 1) {                       /* PadN */
            run += 2 + ol;
            if (run > 7)
                return 1;
            for (int j = 0; j < ol; j++)
                if (h[i + 2 + j])
                    return 1;
        } else {
            run = 0;
            if (!ip6_known_option(t) && (t & 0xC0) == 0)
                return 1;
        }
        i += 2 + ol;
    }
    return 0;
}

static int
parse_ipv4(const u_char *ip, int cap, int wire, parsed_pkt_t *out, int *hlen, int *l4_wire)
{
    if (cap < 20)
        return -1;
    int ihl = (ip[0] & 0xF) * 4;
    if (ihl < 20 || cap < ihl)
        return -1;

    out->l4_proto = ip[9];
    out->pkt_len  = (uint32_t)((ip[2] << 8) | ip[3]);
    out->ip_id    = (uint16_t)((ip[4] << 8) | ip[5]);
    out->ttl      = ip[8];
    addr_set_v4(&out->src, ip + 12);
    addr_set_v4(&out->dst, ip + 16);

    /* TSO/GSO on the capturing host: total length 0, take it from the wire */
    if (out->pkt_len == 0 && wire > ihl)
        out->pkt_len = (uint32_t)wire;
    if ((int)out->pkt_len < ihl)
        return -1;

    uint16_t frag = (uint16_t)((ip[6] << 8) | ip[7]);
    out->df = (frag >> 14) & 1;
    if (frag & 0x1FFF)
        return 1;
    out->is_fragment = (frag >> 13) & 1;    /* first fragment, MF set */

    *hlen = ihl;
    *l4_wire = (int)out->pkt_len - ihl;
    return 0;
}

static int
parse_ipv6(const u_char *ip, int cap, int wire, parsed_pkt_t *out, int *hlen, int *l4_wire)
{
    if (cap < 40)
        return -1;

    out->is_v6      = 1;
    out->flow_label = ((uint32_t)(ip[1] & 0x0F) << 16) | (uint32_t)(ip[2] << 8) | ip[3];
    out->ttl        = ip[7];    /* hop limit */
    memcpy(out->src.b, ip + 8, 16);
    memcpy(out->dst.b, ip + 24, 16);

    int plen = (ip[4] << 8) | ip[5];
    if (plen == 0 && wire > 40)     /* jumbogram, or TSO/GSO on the capturing host */
        plen = wire - 40;
    int end = 40 + plen;
    out->pkt_len = (uint32_t)end;

    /* walk the extension headers; every one of them is at least 8 bytes */
    uint8_t nh = ip[6];
    int off = 40;
    for (int n = 0; n < 8; n++) {
        if (nh != 0 && nh != 43 && nh != 44 && nh != 51 && nh != 60)
            break;
        if (cap < off + 8 || end < off + 8)
            return -1;

        const u_char *h = ip + off;
        int len;
        if (nh == 44) {                     /* fragment */
            if (((h[2] << 8) | h[3]) & 0xFFF8)
                return 1;                   /* non-first fragment */
            out->is_fragment = h[3] & 1;
            len = 8;
        } else if (nh == 51) {              /* AH */
            len = (h[1] + 2) * 4;
        } else {                            /* hop-by-hop, routing, destination options */
            len = (h[1] + 1) * 8;
            if ((nh == 0 || nh == 60) && cap >= off + len)
                out->ext_anomaly |= (uint8_t)ip6_opts_anomaly(h, len);
        }
        nh = h[0];
        off += len;
    }
    if (off > end)
        return -1;

    out->l4_proto = nh;
    *hlen = off;
    *l4_wire = end - off;
    return 0;
}

static uint64_t
flow_key_hash(const addr_t *x, const addr_t *y, uint16_t px, uint16_t py, uint8_t proto)
{
    /* direction independent: order the endpoints first */
    int c = memcmp(x->b, y->b, 16);
    if (c > 0 || (c == 0 && px > py)) {
        const addr_t *t = x;
        x = y;
        y = t;
        uint16_t tp = px;
        px = py;
        py = tp;
    }
    return mix64(addr_hash(x) ^
                 mix64(addr_hash(y) + ((uint64_t)px << 24 | (uint64_t)py << 8 | proto)));
}

static int
parse_l4(const u_char *pkt, int l4off, int caplen, int l4_wire, parsed_pkt_t *out)
{
    const u_char *l4 = pkt + l4off;
    int l4_len = caplen - l4off;
    if (l4_len > l4_wire)
        l4_len = l4_wire;   /* ethernet padding */

    int hdr;

    switch (out->l4_proto) {
    case IPPROTO_TCP:
        if (l4_len < 20)
            return -1;
        hdr = (l4[12] >> 4) * 4;
        if (hdr < 20 || l4_wire < hdr)
            return -1;
        /* a short snaplen may cut the options off: the fixed header is enough */
        out->src_port  = (uint16_t)((l4[0] << 8) | l4[1]);
        out->dst_port  = (uint16_t)((l4[2] << 8) | l4[3]);
        out->seq       = ((uint32_t)l4[4] << 24) | ((uint32_t)l4[5] << 16) |
                         ((uint32_t)l4[6] << 8) | l4[7];
        out->tcp_rsvd  = l4[12] & 0x0E;     /* 0x01 is AE/NS, legit */
        out->tcp_flags = l4[13];
        out->urg_ptr   = (uint16_t)((l4[18] << 8) | l4[19]);
        break;

    case IPPROTO_UDP:
        if (l4_len < 8 || l4_wire < 8)
            return -1;
        hdr = 8;
        out->src_port = (uint16_t)((l4[0] << 8) | l4[1]);
        out->dst_port = (uint16_t)((l4[2] << 8) | l4[3]);
        break;

    case IPPROTO_ICMP:
    case IPPROTO_ICMPV6:
        if (l4_len < 8 || l4_wire < 8)
            return -1;
        hdr = 8;
        out->icmp_type = l4[0];
        if (icmp_is_echo(out->l4_proto, l4[0])) {
            /* key echo on the identifier so request and reply share a flow */
            out->src_port = out->dst_port = (uint16_t)((l4[4] << 8) | l4[5]);
        } else {
            out->src_port = l4[0];
            out->dst_port = l4[1];
        }
        break;

    default:
        return -1;
    }

    out->payload_off = l4off + hdr;
    out->payload_len = l4_wire - hdr;
    out->payload_cap = l4_len - hdr;
    if (out->payload_cap < 0)
        out->payload_cap = 0;
    const u_char *pl = pkt + out->payload_off;

    /* not a tunnel: an error quoting a real IP header of our own version */
    if ((out->l4_proto == IPPROTO_ICMP || out->l4_proto == IPPROTO_ICMPV6) &&
        icmp_is_error(out->l4_proto, out->icmp_type) && out->payload_cap > 0 &&
        (pl[0] >> 4) == (out->is_v6 ? 6 : 4))
        out->icmp_quote = 1;

    if (out->l4_proto == IPPROTO_UDP && (out->src_port == 123 || out->dst_port == 123))
        out->ntp_like = (uint8_t)looks_ntp(pl, out->payload_cap, out->payload_len);

    /* DNS queries; over TCP behind a 2-byte length */
    if (out->dst_port == 53) {
        if (out->l4_proto == IPPROTO_UDP && out->payload_cap > 12)
            parse_dns_query(pl, out->payload_cap, out);
        else if (out->l4_proto == IPPROTO_TCP && out->payload_cap > 14 &&
                 ((pl[0] << 8) | pl[1]) >= 12)
            parse_dns_query(pl + 2, out->payload_cap - 2, out);
    }

    out->flow_hash = flow_key_hash(&out->src, &out->dst, out->src_port, out->dst_port,
                                   out->l4_proto);
    return 0;
}

/* 0 = ok, 1 = non-first fragment (no L4 header), -1 = skip */
static int
parse_packet(const u_char *pkt, int caplen, int wirelen, parsed_pkt_t *out)
{
    int l3 = l3_offset(pkt, caplen);
    if (l3 < 0 || caplen <= l3)
        return -1;

    memset(out, 0, offsetof(parsed_pkt_t, dns_qname));
    out->dns_qname[0] = '\0';

    int hlen = 0, l4_wire = 0, rc;
    switch (pkt[l3] >> 4) {
    case 4:
        rc = parse_ipv4(pkt + l3, caplen - l3, wirelen - l3, out, &hlen, &l4_wire);
        break;
    case 6:
        rc = parse_ipv6(pkt + l3, caplen - l3, wirelen - l3, out, &hlen, &l4_wire);
        break;
    default:
        return -1;
    }
    return rc ? rc : parse_l4(pkt, l3 + hlen, caplen, l4_wire, out);
}

/* ---- flows, hosts, connection series ---- */

typedef struct {
    double ipd_mean, ipd_cvar, len_std;
    double flag_entropy;
    double ipid_big_frac, ipid_back_frac;
    double ttl_var, ttl_flip;
    double label_flip, ext_frac;
    double payload_H;
    double asymmetry, retrans_rate;
    int    ipid_host;           /* HOST_*: what the sender usually does */
    int    ttl_trace;           /* TTL steps look like traceroute / mtr */
} features_t;

typedef struct flow_t flow_t;
typedef struct series_t series_t;

struct flow_t {
    uint64_t flow_hash;
    addr_t   src, dst;              /* direction of the first packet */
    uint16_t src_port, dst_port;
    uint8_t  l4_proto, is_v6;
    uint8_t  snd_valid[2];          /* TCP, per direction, [1] = forward */
    uint8_t  ipid_cls[2];           /* IPID_*: what each direction told the host profile */
    uint32_t snd_nxt[2];            /* TCP: highest seq + len seen */
    uint32_t gen;                   /* allocation number, guards stale pointers */

    /* last WINDOW_SIZE packets, oldest at win_at(f, 0) */
    double   times[WINDOW_SIZE];
    uint32_t ids[WINDOW_SIZE];      /* IPv4 IP-ID, IPv6 flow label */
    uint16_t paylens[WINDOW_SIZE];
    uint8_t  flags[WINDOW_SIZE];
    uint8_t  ttls[WINDOW_SIZE];
    uint8_t  dirs[WINDOW_SIZE];     /* DIR_FWD | DIR_DF | DIR_STALE */
    uint64_t win_count;
    uint64_t scored_at;             /* win_count at the last compute_scores */

    uint64_t bytes_fwd, bytes_rev;  /* IP bytes */
    uint64_t payload_bytes;         /* new payload, both directions */
    uint64_t pkt_count;
    uint32_t data_pkts, retrans_count, keepalives;
    uint32_t fragment_count;
    uint32_t hdr_anomalies, ext_anomalies;
    uint32_t icmp_quotes;
    uint32_t ntp_like, ntp_unlike;
    double   payload_H;             /* running mean of payload_randomness */
    uint32_t payload_samples;

    series_t *series;               /* connection series this flow started */
    uint32_t  series_gen, series_idx;

    double     channel_scores[NUM_CHANNELS];
    double     composite_score;
    features_t features;

    double first_seen, last_seen, last_alerted, alerted_score;

    flow_t *next;                   /* hash chain, or free list */
};

static inline int
win_at(const flow_t *f, int k)
{
    uint64_t start = f->win_count > WINDOW_SIZE ? f->win_count % WINDOW_SIZE : 0;
    return (int)((start + (uint64_t)k) % WINDOW_SIZE);
}

static flow_t   g_pool[MAX_FLOWS];
static int      g_pool_used;        /* g_pool[g_pool_used..] never handed out yet */
static flow_t  *g_free;
static flow_t  *g_table[FLOW_HASH_SIZE];
static uint32_t g_flow_gen;

/* the untouched tail is handed out lazily: unused capacity costs no memory */
static flow_t *
pool_alloc(void)
{
    flow_t *f = g_free;
    if (f)
        g_free = f->next;
    else if (g_pool_used < MAX_FLOWS)
        f = &g_pool[g_pool_used++];
    else
        return NULL;
    memset(f, 0, sizeof(*f));
    f->gen = ++g_flow_gen;
    return f;
}

static void
pool_free(flow_t *f)
{
    f->gen = 0;
    f->next = g_free;
    g_free = f;
}

static int
same_flow(const flow_t *f, const parsed_pkt_t *p)
{
    if (f->flow_hash != p->flow_hash || f->l4_proto != p->l4_proto)
        return 0;
    if (f->src_port == p->src_port && f->dst_port == p->dst_port &&
        addr_eq(&f->src, &p->src) && addr_eq(&f->dst, &p->dst))
        return 1;
    return f->src_port == p->dst_port && f->dst_port == p->src_port &&
           addr_eq(&f->src, &p->dst) && addr_eq(&f->dst, &p->src);
}

/*
 * Per-sender IP-ID habit. Each flow direction with enough packets reports
 * once whether its IDs counted up or looked random.
 */
enum { IPID_NONE, IPID_SEQ, IPID_RAND };
enum { HOST_NA, HOST_UNKNOWN, HOST_MIXED, HOST_COUNTER, HOST_RANDOM };

static const char *const host_kind_name[] = { "-", "unknown", "mixed", "counter", "random" };

typedef struct {
    addr_t   ip;
    double   last;
    uint16_t ipid_seq, ipid_rand;   /* flow directions seen counting / random */
    uint8_t  used;
} host_t;

static host_t g_hosts[HOST_SETS * HOST_WAYS];

static host_t *
host_get(const addr_t *ip, double now)
{
    host_t *set = &g_hosts[(addr_hash(ip) & (HOST_SETS - 1)) * HOST_WAYS];
    host_t *victim = &set[0];

    for (int w = 0; w < HOST_WAYS; w++) {
        host_t *h = &set[w];
        if (h->used && addr_eq(&h->ip, ip)) {
            if (now - h->last > HOST_STALE)     /* address may have changed hands */
                h->ipid_seq = h->ipid_rand = 0;
            if (now > h->last)
                h->last = now;
            return h;
        }
        if (!h->used || (victim->used && h->last < victim->last))
            victim = h;
    }
    memset(victim, 0, sizeof(*victim));
    victim->used = 1;
    victim->ip = *ip;
    victim->last = now;
    return victim;
}

/* what the host does in its other flows (own_cls: this direction's report) */
static int
host_ipid_kind(const host_t *h, int own_cls)
{
    int seq = h->ipid_seq - (own_cls == IPID_SEQ);
    int rnd = h->ipid_rand - (own_cls == IPID_RAND);
    if (seq >= 2 && seq >= 4 * rnd)
        return HOST_COUNTER;
    if (rnd >= 2 && rnd >= seq)
        return HOST_RANDOM;
    return seq + rnd > 0 ? HOST_MIXED : HOST_UNKNOWN;
}

/*
 * Score of a direction whose IP-IDs look random (or half random). Random
 * IDs are normal for a host that randomises everywhere, so the strong
 * score needs a host whose other flows count. With DF the ID has no
 * meaning (RFC 6864), so there it is weak unless the host is known to
 * count even then.
 */
static double
ipid_score(int random_like, int host_kind, int df_mostly)
{
    double s;
    switch (host_kind) {
    case HOST_COUNTER: s = random_like ? 0.80 : 0.40; break;
    case HOST_RANDOM:  s = random_like ? 0.10 : 0.05; break;
    default:           s = random_like ? 0.50 : 0.25; break;
    }
    if (df_mostly && host_kind != HOST_COUNTER && s > 0.25)
        s = 0.25;
    return s;
}

/*
 * Connection series: the connections one client opens to one server port.
 * A beacon that reconnects for every check-in never makes a long flow, but
 * its connections start like clockwork and have the same size.
 */
struct series_t {
    addr_t   client, server;
    uint16_t port;
    uint8_t  proto, used;
    uint32_t gen;                   /* new value whenever the slot changes owner */
    uint32_t count;                 /* connections seen */
    double   starts[SERIES_HIST];
    uint32_t sizes[SERIES_HIST];    /* payload bytes per connection, or SIZE_UNKNOWN */
    flow_t  *last_flow;             /* newest connection, while it is in the table */
    uint32_t last_flow_gen;
    double   score, period, period_cv, size_mean, size_cv;
    double   last_alerted, alerted_score;
};

static series_t g_series[SERIES_SETS * SERIES_WAYS];
static uint32_t g_series_gen;

/* ---- output ---- */

static const char *
proto_name(uint8_t p)
{
    return p == IPPROTO_TCP ? "TCP" : p == IPPROTO_UDP ? "UDP" :
           p == IPPROTO_ICMP ? "ICMP" : p == IPPROTO_ICMPV6 ? "ICMPv6" : "?";
}

static void
emit_alert(const flow_t *f, int final)
{
    char ss[INET6_ADDRSTRLEN], ds[INET6_ADDRSTRLEN];
    const features_t *ft = &f->features;
    addr_str(&f->src, ss);
    addr_str(&f->dst, ds);
    g_alerts++;

    if (g_cfg.json_output) {
        printf("{\"type\":\"flow\",\"ts\":%.6f,\"final\":%s,\"score\":%.4f,"
               "\"src\":\"%s\",\"dst\":\"%s\",\"sport\":%u,\"dport\":%u,\"proto\":\"%s\","
               "\"pkts\":%llu,\"bytes_fwd\":%llu,\"bytes_rev\":%llu,\"frags\":%u,"
               "\"duration\":%.3f,\"ch\":{",
               f->last_seen, final ? "true" : "false", f->composite_score, ss, ds,
               (unsigned)f->src_port, (unsigned)f->dst_port, proto_name(f->l4_proto),
               (unsigned long long)f->pkt_count,
               (unsigned long long)f->bytes_fwd, (unsigned long long)f->bytes_rev,
               f->fragment_count, f->last_seen - f->first_seen);
        for (int i = 0; i < NUM_CHANNELS; i++)
            printf("%s\"%s\":%.3f", i ? "," : "", ch_names[i], f->channel_scores[i]);
        printf("}");
        if (g_cfg.verbose)
            printf(",\"features\":{\"ipd_mean\":%.3f,\"ipd_cvar\":%.4f,\"len_std\":%.2f,"
                   "\"flag_H\":%.3f,\"ipid_big\":%.3f,\"ipid_back\":%.3f,\"ipid_host\":\"%s\","
                   "\"ttl_var\":%.2f,\"ttl_flip\":%.3f,\"ttl_trace\":%s,\"label_flip\":%.3f,"
                   "\"ext\":%.3f,\"payload\":%.4f,\"asym\":%.3f,\"retrans\":%.3f,"
                   "\"keepalives\":%u}",
                   ft->ipd_mean, ft->ipd_cvar, ft->len_std, ft->flag_entropy,
                   ft->ipid_big_frac, ft->ipid_back_frac, host_kind_name[ft->ipid_host],
                   ft->ttl_var, ft->ttl_flip, ft->ttl_trace ? "true" : "false",
                   ft->label_flip, ft->ext_frac, ft->payload_H, ft->asymmetry,
                   ft->retrans_rate, f->keepalives);
        printf("}\n");
    } else {
        char se[64], de[64];
        endpoint_str(&f->src, f->src_port, se, sizeof(se));
        endpoint_str(&f->dst, f->dst_port, de, sizeof(de));
        printf("[ALERT%s] score=%.3f %s %s -> %s pkts=%llu dur=%.0fs\n       ",
               final ? " final" : "", f->composite_score, proto_name(f->l4_proto),
               se, de, (unsigned long long)f->pkt_count, f->last_seen - f->first_seen);
        for (int i = 0; i < NUM_CHANNELS; i++)
            if (f->channel_scores[i] > 0.0)
                printf(" %s=%.2f", ch_names[i], f->channel_scores[i]);
        printf("\n");

        if (g_cfg.verbose) {
            printf("        ipd_mean=%.3f ipd_cvar=%.3f len_std=%.1f flag_H=%.2f "
                   "ipid_big=%.2f ipid_back=%.2f ipid_host=%s ttl_var=%.1f ttl_flip=%.2f%s "
                   "label_flip=%.2f ext=%.2f payload=%.3f asym=%.2f retrans=%.2f "
                   "keepalives=%u\n",
                   ft->ipd_mean, ft->ipd_cvar, ft->len_std, ft->flag_entropy,
                   ft->ipid_big_frac, ft->ipid_back_frac, host_kind_name[ft->ipid_host],
                   ft->ttl_var, ft->ttl_flip, ft->ttl_trace ? "(trace)" : "",
                   ft->label_flip, ft->ext_frac, ft->payload_H, ft->asymmetry,
                   ft->retrans_rate, f->keepalives);
        }
    }
    fflush(stdout);
}

static void
emit_dns_alert(const dns_client_t *c, const parsed_pkt_t *p, double ts)
{
    char cs[INET6_ADDRSTRLEN], rs[INET6_ADDRSTRLEN], q[128];
    addr_str(&c->ip, cs);
    addr_str(&p->dst, rs);
    sanitize(q, sizeof(q), p->dns_qname);   /* qname is attacker controlled */
    g_alerts++;
    g_dns_alerts++;

    if (g_cfg.json_output) {
        printf("{\"type\":\"dns\",\"ts\":%.6f,\"score\":%.4f,\"client\":\"%s\","
               "\"resolver\":\"%s\",\"transport\":\"%s\",\"queries\":%u,\"txt_null\":%u,"
               "\"encoded\":%u,\"long_labels\":%u,\"total_queries\":%llu,\"sample\":\"%s\"}\n",
               ts, c->st.score, cs, rs, p->l4_proto == IPPROTO_TCP ? "tcp" : "udp",
               c->st.queries, c->st.txt_null, c->st.encoded, c->st.long_labels,
               (unsigned long long)c->total_queries, q);
    } else {
        printf("[DNS ALERT] score=%.3f client=%s resolver=%s%s q/%.0fs=%u txt/null=%u "
               "encoded=%u long=%u\n            e.g. %.80s\n",
               c->st.score, cs, rs, p->l4_proto == IPPROTO_TCP ? " (tcp)" : "",
               DNS_RATE_WINDOW, c->st.queries, c->st.txt_null, c->st.encoded,
               c->st.long_labels, q);
    }
    fflush(stdout);
}

static void
emit_beacon_alert(const series_t *s, double ts)
{
    char cs[INET6_ADDRSTRLEN], ss[INET6_ADDRSTRLEN];
    addr_str(&s->client, cs);
    addr_str(&s->server, ss);
    g_alerts++;
    g_beacon_alerts++;

    if (g_cfg.json_output) {
        printf("{\"type\":\"beacon\",\"ts\":%.6f,\"score\":%.4f,\"client\":\"%s\","
               "\"server\":\"%s\",\"dport\":%u,\"proto\":\"%s\",\"conns\":%u,"
               "\"period\":%.3f,\"period_cv\":%.4f",
               ts, s->score, cs, ss, (unsigned)s->port, proto_name(s->proto), s->count,
               s->period, s->period_cv);
        if (s->size_cv >= 0.0)
            printf(",\"size\":%.1f,\"size_cv\":%.4f", s->size_mean, s->size_cv);
        printf("}\n");
    } else {
        char se[64];
        endpoint_str(&s->server, s->port, se, sizeof(se));
        printf("[BEACON] score=%.3f %s %s -> %s conns=%u every %.1fs (cv %.3f)",
               s->score, proto_name(s->proto), cs, se, s->count, s->period, s->period_cv);
        if (s->size_cv >= 0.0)
            printf(" size %.0fB (cv %.3f)", s->size_mean, s->size_cv);
        printf("\n");
    }
    fflush(stdout);
}

/* ---- connection series ---- */

static void
series_set_size(series_t *s, uint32_t idx, uint64_t bytes)
{
    if (s->count - idx > SERIES_HIST)       /* slot reused since */
        return;
    s->sizes[idx % SERIES_HIST] = bytes < SIZE_UNKNOWN ? (uint32_t)bytes : SIZE_UNKNOWN - 1;
}

/* eviction order: empty slots, then one-off connections, then the stalest */
static double
series_keep(const series_t *s)
{
    if (!s->used)
        return -1.0;
    double last = s->starts[(s->count - 1) % SERIES_HIST];
    return (s->count >= 4 ? 1e12 : 0.0) + last;
}

static series_t *
series_get(const flow_t *f)
{
    uint64_t h = mix64(addr_hash(&f->src) ^
                       mix64(addr_hash(&f->dst) + ((uint64_t)f->dst_port << 8 | f->l4_proto)));
    series_t *set = &g_series[(h & (SERIES_SETS - 1)) * SERIES_WAYS];
    series_t *victim = &set[0];

    for (int w = 0; w < SERIES_WAYS; w++) {
        series_t *s = &set[w];
        if (s->used && s->port == f->dst_port && s->proto == f->l4_proto &&
            addr_eq(&s->client, &f->src) && addr_eq(&s->server, &f->dst))
            return s;
        if (series_keep(s) < series_keep(victim))
            victim = s;
    }
    memset(victim, 0, sizeof(*victim));
    victim->used = 1;
    victim->client = f->src;
    victim->server = f->dst;
    victim->port = f->dst_port;
    victim->proto = f->l4_proto;
    victim->gen = ++g_series_gen;
    victim->last_alerted = -1e18;
    return victim;
}

static void
series_score(series_t *s, double now)
{
    int n = s->count < SERIES_HIST ? (int)s->count : SERIES_HIST;
    uint32_t first = s->count - (uint32_t)n;
    double ivl[SERIES_HIST], sz[SERIES_HIST], sd;
    int ni = 0, ns = 0;

    for (int k = 1; k < n; k++) {
        double a = s->starts[(first + (uint32_t)k - 1) % SERIES_HIST];
        double b = s->starts[(first + (uint32_t)k) % SERIES_HIST];
        if (b > a)
            ivl[ni++] = b - a;
    }
    /* finished connections only, the newest one has just started */
    for (int k = 0; k + 1 < n; k++) {
        uint32_t v = s->sizes[(first + (uint32_t)k) % SERIES_HIST];
        if (v != SIZE_UNKNOWN)
            sz[ns++] = v;
    }

    s->score = 0.0;
    if (ni < SERIES_MIN_GAPS)
        return;
    s->period = trimmed_stats(ivl, ni, &sd);
    s->period_cv = s->period > 1e-9 ? sd / s->period : 0.0;
    if (s->period < SERIES_MIN_PERIOD)
        return;

    double st = 0.0, sl = 0.0;
    if      (s->period_cv < 0.05) st = 0.90;
    else if (s->period_cv < 0.15) st = 0.60;
    else if (s->period_cv < 0.30) st = 0.25;

    s->size_mean = 0.0;
    s->size_cv = -1.0;
    if (ns >= SERIES_MIN_SIZES) {
        s->size_mean = trimmed_stats(sz, ns, &sd);
        s->size_cv = s->size_mean > 0.0 ? sd / s->size_mean : 0.0;
        if      (sd < 2.0 || s->size_cv < 0.01) sl = 0.85;
        else if (sd < 8.0 || s->size_cv < 0.05) sl = 0.45;
    }

    /* same scale as a single flow's timing and length channels */
    s->score = 1.0 - (1.0 - ch_weight[CH_TIMING] * st) * (1.0 - ch_weight[CH_LENGTH] * sl);

    if (s->score > g_cfg.thresh &&
        (now - s->last_alerted >= g_cfg.alert_cooldown ||
         s->score >= s->alerted_score + REALERT_DELTA)) {
        emit_beacon_alert(s, now);
        s->last_alerted = now;
        s->alerted_score = s->score;
    }
}

/* a new flow: if it starts a connection, add it to its series */
static void
series_track(flow_t *f, const parsed_pkt_t *p, double now)
{
    if (p->l4_proto == IPPROTO_TCP) {
        if ((p->tcp_flags & (TCPF_SYN | TCPF_ACK)) != TCPF_SYN)
            return;     /* joined mid-connection: client and server unknown */
    } else if (p->l4_proto != IPPROTO_UDP) {
        return;
    }
    /* DNS has its own tracker; NTP polls on a fixed schedule by design;
     * discovery protocols (SSDP, mDNS, ...) announce to groups */
    if (p->dst_port == 53 || p->ntp_like || addr_is_group(&p->dst))
        return;

    series_t *s = series_get(f);

    /* by now the previous connection is usually over: take its size */
    if (s->count > 0 && s->last_flow && s->last_flow->gen == s->last_flow_gen)
        series_set_size(s, s->count - 1, s->last_flow->payload_bytes);

    uint32_t k = s->count % SERIES_HIST;
    s->starts[k] = now;
    s->sizes[k] = SIZE_UNKNOWN;
    f->series = s;
    f->series_gen = s->gen;
    f->series_idx = s->count;
    s->last_flow = f;
    s->last_flow_gen = f->gen;
    s->count++;

    series_score(s, now);
}

/* a flow goes away: its final size goes to its series */
static void
series_flow_done(flow_t *f)
{
    series_t *s = f->series;
    if (!s || s->gen != f->series_gen)
        return;
    series_set_size(s, f->series_idx, f->payload_bytes);
    if (s->last_flow == f)
        s->last_flow = NULL;
}

/* ---- scoring ---- */

static void
compute_scores(flow_t *f)
{
    features_t *ft = &f->features;
    double *sc = f->channel_scores;
    int n = f->win_count < WINDOW_SIZE ? (int)f->win_count : WINDOW_SIZE;
    int is_tcp = f->l4_proto == IPPROTO_TCP;
    int is_icmp = f->l4_proto == IPPROTO_ICMP || f->l4_proto == IPPROTO_ICMPV6;
    int is_ntp = f->ntp_like >= 4 && f->ntp_unlike == 0;

    memset(sc, 0, sizeof(f->channel_scores));
    memset(ft, 0, sizeof(*ft));
    f->scored_at = f->win_count;

    /*
     * Timing and size in the initiator direction only; mixing both
     * directions turns every request/response pattern into noise.
     * Pure ACKs, retransmissions and keepalives are skipped: they carry no
     * new data, and keepalives are periodic by design. ICMP is handled by
     * its own channel, a normal ping is perfectly regular; NTP polls on a
     * fixed schedule with fixed-size packets.
     */
    if (!is_icmp && !is_ntp) {
        double ipd[WINDOW_SIZE], len[WINDOW_SIZE];
        int ni = 0, nl = 0;
        double prev = -1.0;

        for (int k = 0; k < n; k++) {
            int i = win_at(f, k);
            if (!(f->dirs[i] & DIR_FWD) || (f->dirs[i] & DIR_STALE) || f->paylens[i] == 0)
                continue;
            if (prev >= 0.0 && f->times[i] > prev)
                ipd[ni++] = f->times[i] - prev;
            prev = f->times[i];
            len[nl++] = f->paylens[i];
        }

        /* slow is decided from the gaps there are; too few to tell is not slow */
        int slow = 0;
        if (ni >= 4) {
            double sd, m = trimmed_stats(ipd, ni, &sd);
            slow = m >= BEACON_MIN_IPD;
            if (ni >= MIN_GAPS) {
                ft->ipd_mean = m;
                ft->ipd_cvar = m > 1e-9 ? sd / m : 0.0;
                if (slow) {
                    if      (ft->ipd_cvar < 0.05) sc[CH_TIMING] = 0.90;
                    else if (ft->ipd_cvar < 0.15) sc[CH_TIMING] = 0.60;
                    else if (ft->ipd_cvar < 0.30) sc[CH_TIMING] = 0.25;
                }
            }
        }
        if (nl >= 16) {
            trimmed_stats(len, nl, &ft->len_std);
            if      (ft->len_std < 2.0) sc[CH_LENGTH] = slow ? 0.85 : 0.45;
            else if (ft->len_std < 8.0) sc[CH_LENGTH] = 0.45;
        }
    }

    /* ICMP errors quoting real headers are not a tunnel, whatever they quote */
    if (is_icmp && (uint64_t)f->icmp_quotes * 2 <= f->pkt_count) {
        double len[WINDOW_SIZE], sd;
        for (int k = 0; k < n; k++)
            len[k] = f->paylens[win_at(f, k)];
        double m = mean_std(len, n, &sd);
        ft->len_std = sd;

        double s = 0.0;
        if (f->payload_samples > 0 && f->payload_H > 0.90)
            s += 0.50;
        if (m > 128.0)
            s += 0.30;
        if (sd > 16.0)
            s += 0.20;
        sc[CH_ICMP] = s > 0.95 ? 0.95 : s;
    }

    if (is_tcp) {
        int fh[256] = {0};
        for (int k = 0; k < n; k++)
            fh[f->flags[win_at(f, k)]]++;
        ft->flag_entropy = entropy_hist(fh, 256, n);
        if      (ft->flag_entropy > 2.0) sc[CH_FLAGS] = 0.60;
        else if (ft->flag_entropy > 1.6) sc[CH_FLAGS] = 0.30;

        double frac = (double)f->hdr_anomalies / (double)f->pkt_count;
        if      (frac > 0.10) sc[CH_TCPHDR] = 0.95;
        else if (frac > 0.0)  sc[CH_TCPHDR] = 0.50;
    }

    /*
     * IP-ID, TTL and flow label per direction - the two ends are different
     * hosts with different counters, hop counts and labels.
     *
     * IP-ID (IPv4): a normal stack produces small forward steps (or 0 with
     * DF); a field carrying data jumps back and forth at random. Only
     * packets close together in time are compared (IPID_MAX_GAP), and the
     * score depends on what the same sender does in its other flows.
     *
     * TTL / hop limit: a route change moves it once; modulation flips it
     * often. traceroute and mtr also flip it often, but walk it up one hop
     * at a time.
     *
     * Flow label (IPv6): set once per flow by the source (RFC 6437); Linux
     * may re-pick it after a timeout, which is rare. Changing per packet
     * means it carries something.
     */
    for (int d = 0; d <= 1; d++) {
        int have = 0, big = 0, back = 0, tot = 0, df = 0;
        int tn = 0, flips = 0, inc1 = 0, lflips = 0;
        uint32_t last_id = 0;
        uint8_t last_ttl = 0;
        double last_t = 0.0, tsum = 0.0, tsq = 0.0;

        for (int k = 0; k < n; k++) {
            int i = win_at(f, k);
            if ((f->dirs[i] & DIR_FWD) != (d ? DIR_FWD : 0))
                continue;
            if (have) {
                if (!f->is_v6 && f->times[i] - last_t < IPID_MAX_GAP) {
                    int16_t delta = (int16_t)(uint16_t)(f->ids[i] - last_id);
                    tot++;
                    big  += delta > 1024 || delta < -1024;
                    back += delta < 0;
                }
                if (f->ttls[i] != last_ttl) {
                    flips++;
                    inc1 += f->ttls[i] == (uint8_t)(last_ttl + 1);
                }
                lflips += f->is_v6 && f->ids[i] != last_id;
            }
            last_id  = f->ids[i];
            last_ttl = f->ttls[i];
            last_t   = f->times[i];
            have = 1;
            df += (f->dirs[i] & DIR_DF) != 0;
            tsum += f->ttls[i];
            tsq  += (double)f->ttls[i] * f->ttls[i];
            tn++;
        }

        if (tot >= 16) {
            double bf = (double)big / tot, kf = (double)back / tot;
            int cls = (bf > 0.6 && kf > 0.25) ? IPID_RAND :
                      (bf < 0.05 && kf < 0.05) ? IPID_SEQ : IPID_NONE;
            int semi = cls == IPID_NONE && bf > 0.3 && kf > 0.15;
            host_t *h = NULL;

            if (cls != IPID_NONE && !f->ipid_cls[d]) {
                h = host_get(d ? &f->src : &f->dst, f->last_seen);
                if (cls == IPID_SEQ && h->ipid_seq < UINT16_MAX)
                    h->ipid_seq++;
                if (cls == IPID_RAND && h->ipid_rand < UINT16_MAX)
                    h->ipid_rand++;
                f->ipid_cls[d] = (uint8_t)cls;
            }
            if (cls == IPID_RAND || semi) {
                if (!h)
                    h = host_get(d ? &f->src : &f->dst, f->last_seen);
                int kind = host_ipid_kind(h, f->ipid_cls[d]);
                double s = ipid_score(cls == IPID_RAND, kind, (double)df / tn > 0.9);
                if (s > sc[CH_IPID]) {
                    sc[CH_IPID] = s;
                    ft->ipid_big_frac = bf;
                    ft->ipid_back_frac = kf;
                    ft->ipid_host = kind;
                }
            }
        }
        if (tn >= 16) {
            double m = tsum / tn, v = tsq / tn - m * m;
            double ff = (double)flips / (tn - 1);
            if (flips >= 4 && inc1 * 10 >= flips * 7) {
                ft->ttl_trace = 1;
                ff = 0.0;
            }
            if (v > ft->ttl_var)
                ft->ttl_var = v;
            if (ff > ft->ttl_flip)
                ft->ttl_flip = ff;
            if (f->is_v6 && (double)lflips / (tn - 1) > ft->label_flip)
                ft->label_flip = (double)lflips / (tn - 1);
        }
    }

    if      (ft->ttl_flip > 0.20)                       sc[CH_TTL] = 0.80;
    else if (ft->ttl_flip > 0.05 && ft->ttl_var > 0.5)  sc[CH_TTL] = 0.40;

    if (f->is_v6) {
        double s = 0.0;
        if      (ft->label_flip > 0.20) s = 0.80;
        else if (ft->label_flip > 0.05) s = 0.40;
        ft->ext_frac = (double)f->ext_anomalies / (double)f->pkt_count;
        if      (ft->ext_frac > 0.10) s = 0.95;
        else if (ft->ext_frac > 0.0 && s < 0.50) s = 0.50;
        sc[CH_IP6HDR] = s;
    }

    /* almost everything is encrypted these days, so this is weak alone */
    ft->payload_H = f->payload_H;
    if (!is_icmp && f->payload_samples >= 8) {
        if      (f->payload_H > 0.97) sc[CH_PAYLOAD] = 0.50;
        else if (f->payload_H > 0.93) sc[CH_PAYLOAD] = 0.25;
    }

    {
        uint64_t tot = f->bytes_fwd + f->bytes_rev;
        if (tot > 0) {
            double r = (double)f->bytes_fwd / (double)tot;
            ft->asymmetry = fabs(r - 0.5) * 2.0;
            if (ft->asymmetry > 0.95)
                sc[CH_ASYM] = 0.40;
        }
    }

    if (is_tcp && f->data_pkts >= 20) {
        ft->retrans_rate = (double)f->retrans_count / f->data_pkts;
        if      (ft->retrans_rate > 0.20) sc[CH_RETRANS] = 0.60;
        else if (ft->retrans_rate > 0.08) sc[CH_RETRANS] = 0.30;
    }

    double clean = 1.0;
    for (int i = 0; i < NUM_CHANNELS; i++)
        clean *= 1.0 - ch_weight[i] * sc[i];
    f->composite_score = 1.0 - clean;
}

static void
maybe_alert(flow_t *f, double ts, int final)
{
    if (f->composite_score > g_cfg.thresh &&
        (ts - f->last_alerted >= g_cfg.alert_cooldown ||
         f->composite_score >= f->alerted_score + REALERT_DELTA)) {
        emit_alert(f, final);
        f->last_alerted = ts;
        f->alerted_score = f->composite_score;
    }
}

/* score whatever arrived since the last rescore before a flow goes away */
static void
finalize_flow(flow_t *f)
{
    if (f->win_count >= MIN_SCORE_PKTS && f->scored_at != f->win_count) {
        compute_scores(f);
        maybe_alert(f, f->last_seen, 1);
    }
}

/* ---- flow table ---- */

/* the flow is already unlinked from its hash chain */
static void
flow_release(flow_t *f)
{
    finalize_flow(f);
    series_flow_done(f);
    pool_free(f);
    g_flow_count--;
}

static int
expire_flows(double now, int emergency)
{
    int freed = 0;

    for (int i = 0; i < FLOW_HASH_SIZE; i++) {
        flow_t **pp = &g_table[i];
        while (*pp) {
            flow_t *f = *pp;
            double idle = now - f->last_seen;
            int dead = idle > g_cfg.idle_timeout ||
                       now - f->first_seen > g_cfg.max_life;
            if (!dead && emergency)
                dead = idle > EVICT_IDLE ||
                       (f->pkt_count < EVICT_TINY_PKTS && idle > EVICT_TINY_IDLE);
            if (!dead) {
                pp = &f->next;
                continue;
            }
            *pp = f->next;
            flow_release(f);
            freed++;
        }
    }
    return freed;
}

static flow_t *
flow_get(const parsed_pkt_t *p, double now)
{
    static double last_evict = -1e18;
    flow_t **b = &g_table[p->flow_hash & (FLOW_HASH_SIZE - 1)];

    for (flow_t *f = *b; f; f = f->next)
        if (same_flow(f, p))
            return f;

    /*
     * Table full. Without eviction a flood of short flows (a scan) would
     * blind the detector for a whole idle timeout, so drop idle and tiny
     * flows first.
     */
    flow_t *nf = pool_alloc();
    if (!nf && now - last_evict >= 1.0) {
        last_evict = now;
        int n = expire_flows(now, 1);
        g_evicted += (uint64_t)n;
        if (g_cfg.verbose)
            fprintf(stderr, "[evict] table full, dropped %d idle flows\n", n);
        nf = pool_alloc();
    }
    if (!nf) {
        g_flow_table_full++;
        return NULL;
    }

    nf->flow_hash    = p->flow_hash;
    nf->src          = p->src;
    nf->dst          = p->dst;
    nf->src_port     = p->src_port;
    nf->dst_port     = p->dst_port;
    nf->l4_proto     = p->l4_proto;
    nf->is_v6        = p->is_v6;
    nf->first_seen   = now;
    nf->last_seen    = now;
    nf->last_alerted = -1e18;
    nf->next         = *b;
    *b = nf;
    g_flow_count++;
    return nf;
}

/*
 * Expiry runs on capture time, not wall clock, so that reading an old
 * pcap doesn't throw every flow away at the first sweep. Live capture
 * also advances it from the wall clock while the link is quiet.
 */
static void
maybe_sweep(double now)
{
    static double last_sweep;

    if (last_sweep == 0.0)
        last_sweep = now;
    if (now - last_sweep < SWEEP_INTERVAL)
        return;
    last_sweep = now;

    int freed = expire_flows(now, 0);
    if (g_cfg.verbose && freed > 0)
        fprintf(stderr, "[cleanup] freed %d flows, %d active\n", freed, g_flow_count);
}

/* ---- per packet ---- */

static void
dns_track(const parsed_pkt_t *p, double ts)
{
    /* direct mapped; a collision just resets the other client's window */
    dns_client_t *c = &g_dns[addr_hash(&p->src) & (DNS_CLIENTS - 1)];

    if (!c->used || !addr_eq(&c->ip, &p->src)) {
        memset(c, 0, sizeof(*c));
        c->used = 1;
        c->ip = p->src;
        c->last_alerted = -1e18;
    }
    c->total_queries++;

    double s = dns_update(&c->st, ts, p->dns_qname, p->dns_qtype);
    if (s > g_cfg.thresh && (ts - c->last_alerted >= g_cfg.alert_cooldown ||
                             s >= c->alerted_score + REALERT_DELTA)) {
        emit_dns_alert(c, p, ts);
        c->last_alerted = ts;
        c->alerted_score = s;
    }
}

/*
 * Per direction, the highest sequence number seen. A segment that brings
 * nothing beyond it is a retransmission - or a keepalive, if it sits
 * exactly one byte below (Windows sends one garbage byte, Linux none).
 * Repeated sequence space with different content, the seq reuse covert
 * channel, counts as retransmission too.
 * Returns 1 for a segment without new data.
 */
static int
tcp_track_seq(flow_t *f, const parsed_pkt_t *p, int d)
{
    uint32_t syn = (p->tcp_flags & TCPF_SYN) != 0;
    uint32_t fin = (p->tcp_flags & TCPF_FIN) != 0;
    uint32_t len = (uint32_t)p->payload_len;

    if (len == 0 && !syn && !fin)
        return 0;                           /* pure ACK */

    uint32_t end = p->seq + syn + len + fin;
    int32_t ahead = (int32_t)(end - f->snd_nxt[d]);

    if (!f->snd_valid[d] || (syn && end != f->snd_nxt[d]) || ahead > 0) {
        /* new data, or a SYN with a new ISN */
        uint32_t fresh = len;
        if (f->snd_valid[d] && !syn && (uint32_t)ahead < len)
            fresh = (uint32_t)ahead;        /* partly retransmitted */
        f->snd_nxt[d] = end;
        f->snd_valid[d] = 1;
        f->data_pkts++;
        f->payload_bytes += fresh;
        return 0;
    }
    if (len <= 1 && !syn && !fin && p->seq == f->snd_nxt[d] - 1) {
        f->keepalives++;
        return 1;
    }
    f->data_pkts++;
    f->retrans_count++;
    return 1;
}

static double g_now;    /* newest capture timestamp seen */

static void
process_one(const struct pcap_pkthdr *hdr, const u_char *data)
{
    parsed_pkt_t p;
    int caplen = hdr->caplen < SNAPLEN ? (int)hdr->caplen : SNAPLEN;
    int rc = parse_packet(data, caplen, (int)hdr->len, &p);

    if (rc == 1)
        g_nonfirst_frags++;
    if (rc != 0)
        return;

    double ts = (double)hdr->ts.tv_sec + (double)hdr->ts.tv_usec * 1e-6;
    if (ts > g_now)
        g_now = ts;
    maybe_sweep(g_now);

    if (p.has_dns)
        dns_track(&p, ts);

    flow_t *f = flow_get(&p, ts);
    if (!f)
        return;
    if (f->pkt_count == 0)
        series_track(f, &p, ts);

    int fwd = p.src_port == f->src_port && addr_eq(&p.src, &f->src);

    f->pkt_count++;
    if (ts > f->last_seen)
        f->last_seen = ts;
    if (p.is_fragment)
        f->fragment_count++;
    if (fwd)
        f->bytes_fwd += p.pkt_len;
    else
        f->bytes_rev += p.pkt_len;
    if (p.ext_anomaly)
        f->ext_anomalies++;

    int stale = 0;
    if (p.l4_proto == IPPROTO_TCP) {
        if (p.tcp_rsvd || (p.urg_ptr && !(p.tcp_flags & TCPF_URG)))
            f->hdr_anomalies++;
        stale = tcp_track_seq(f, &p, fwd);
    } else {
        f->payload_bytes += (uint64_t)p.payload_len;
        if (p.l4_proto == IPPROTO_UDP && p.payload_len > 0 &&
            (p.src_port == 123 || p.dst_port == 123)) {
            if (p.ntp_like)
                f->ntp_like++;
            else
                f->ntp_unlike++;
        }
    }

    if (p.icmp_quote) {
        f->icmp_quotes++;
    } else if (p.payload_cap >= MIN_ENTROPY_BYTES) {
        double h = payload_randomness(data + p.payload_off, p.payload_cap);
        uint32_t k = ++f->payload_samples;
        f->payload_H += (h - f->payload_H) / (k < 32 ? k : 32);
    }

    int i = (int)(f->win_count % WINDOW_SIZE);
    f->times[i]   = ts;
    f->ids[i]     = p.is_v6 ? p.flow_label : p.ip_id;
    f->paylens[i] = (uint16_t)(p.payload_len > 0xFFFF ? 0xFFFF : p.payload_len);
    f->flags[i]   = p.tcp_flags;
    f->ttls[i]    = p.ttl;
    f->dirs[i]    = (uint8_t)((fwd ? DIR_FWD : 0) | (p.df ? DIR_DF : 0) |
                              (stale ? DIR_STALE : 0));
    f->win_count++;

    if (f->win_count >= MIN_SCORE_PKTS && f->win_count % RESCORE_INTERVAL == 0)
        compute_scores(f);

    maybe_alert(f, ts, 0);
}

/* ---- threads (live capture) ---- */

typedef struct {
    struct pcap_pkthdr hdr;
    u_char             data[SNAPLEN];
} ring_pkt_t;

typedef struct {
    ring_pkt_t            slots[RING_CAPACITY];
    atomic_uint_least64_t head;
    atomic_uint_least64_t tail;
    atomic_uint_least64_t dropped;
} ring_t;

static ring_t     g_ring;
static sem_t      g_ring_sem;
static atomic_int g_running = 1;

static void
pin_to_core(int core)
{
#ifdef __linux__
    if (core < 0)
        return;
    cpu_set_t cs;
    CPU_ZERO(&cs);
    CPU_SET(core, &cs);
    if (pthread_setaffinity_np(pthread_self(), sizeof(cs), &cs) != 0)
        fprintf(stderr, "warning: could not pin thread to core %d\n", core);
#else
    (void)core;
#endif
}

static void
drain_ring(void)
{
    for (;;) {
        uint64_t h = atomic_load_explicit(&g_ring.head, memory_order_acquire);
        uint64_t t = atomic_load_explicit(&g_ring.tail, memory_order_relaxed);
        if (t == h)
            return;
        const ring_pkt_t *rp = &g_ring.slots[t & RING_MASK];
        process_one(&rp->hdr, rp->data);
        atomic_store_explicit(&g_ring.tail, t + 1, memory_order_release);
    }
}

static void *
worker_thread(void *arg)
{
    (void)arg;
    pin_to_core(g_cfg.worker_core);

    while (atomic_load(&g_running)) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 10 * 1000 * 1000;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000L;
        }
        sem_timedwait(&g_ring_sem, &ts);
        drain_ring();

        /* quiet link: let idle flows still expire */
        if (g_now > 0.0) {
            clock_gettime(CLOCK_REALTIME, &ts);
            double wall = (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
            maybe_sweep(wall > g_now ? wall : g_now);
        }
    }
    drain_ring();
    return NULL;
}

/* live: copy into the ring, never block the capture */
static void
capture_callback(u_char *user, const struct pcap_pkthdr *hdr, const u_char *data)
{
    (void)user;

    uint64_t h = atomic_load_explicit(&g_ring.head, memory_order_relaxed);
    if (h - atomic_load_explicit(&g_ring.tail, memory_order_acquire) >= RING_CAPACITY) {
        atomic_fetch_add_explicit(&g_ring.dropped, 1, memory_order_relaxed);
        return;
    }

    ring_pkt_t *slot = &g_ring.slots[h & RING_MASK];
    slot->hdr = *hdr;
    slot->hdr.caplen = hdr->caplen < SNAPLEN ? hdr->caplen : SNAPLEN;
    memcpy(slot->data, data, slot->hdr.caplen);

    atomic_store_explicit(&g_ring.head, h + 1, memory_order_release);

    int val = 0;
    sem_getvalue(&g_ring_sem, &val);
    if (val == 0)
        sem_post(&g_ring_sem);
}

/* file: no reason for a second thread or a copy */
static void
offline_callback(u_char *user, const struct pcap_pkthdr *hdr, const u_char *data)
{
    (void)user;
    process_one(hdr, data);
}

/* ---- main ---- */

static pcap_t *g_pcap;

static void
handle_signal(int sig)
{
    (void)sig;
    atomic_store(&g_running, 0);
    if (g_pcap)
        pcap_breakloop(g_pcap);
}

static void
usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s (-i iface | -r file.pcap) [options]\n"
        "  -t thresh          alert threshold 0..1 (default %.2f)\n"
        "  -c seconds         alert cooldown per flow / client / series (default %.0f)\n"
        "  -f 'bpf filter'    only look at matching packets\n"
        "  --idle N           flow idle timeout, s (default %d)\n"
        "  --maxlife N        split flows older than this, s (default %d)\n"
        "  --json             one JSON object per alert\n"
        "  --no-promisc\n"
        "  --worker-core N    pin the detector thread\n"
        "  --verbose          features with every alert, flow table events\n",
        prog, DEFAULT_THRESH, DEFAULT_COOLDOWN, DEFAULT_IDLE, DEFAULT_MAXLIFE);
}

static int
parse_num(const char *s, double lo, double hi, double *out)
{
    char *end;
    double v = strtod(s, &end);
    if (end == s || *end || v < lo || v > hi)
        return -1;
    *out = v;
    return 0;
}

int
main(int argc, char **argv)
{
    const char *iface = NULL, *pcap_file = NULL;
    char errbuf[PCAP_ERRBUF_SIZE] = "";
    double v;

    static struct option long_opts[] = {
        { "json",         no_argument,       0, 1 },
        { "no-promisc",   no_argument,       0, 2 },
        { "worker-core",  required_argument, 0, 3 },
        { "verbose",      no_argument,       0, 5 },
        { "idle",         required_argument, 0, 6 },
        { "maxlife",      required_argument, 0, 7 },
        { "help",         no_argument,       0, 'h' },
        { 0, 0, 0, 0 }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:r:t:c:f:h", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'i': iface = optarg; break;
        case 'r': pcap_file = optarg; break;
        case 'f': g_cfg.filter = optarg; break;
        case 't':
            if (parse_num(optarg, 0.0, 1.0, &v) < 0) {
                fprintf(stderr, "bad threshold: %s\n", optarg);
                return 1;
            }
            g_cfg.thresh = v;
            break;
        case 'c':
            if (parse_num(optarg, 0.0, 86400.0, &v) < 0) {
                fprintf(stderr, "bad cooldown: %s\n", optarg);
                return 1;
            }
            g_cfg.alert_cooldown = v;
            break;
        case 1: g_cfg.json_output = 1; break;
        case 2: g_cfg.promiscuous = 0; break;
        case 3:
            if (parse_num(optarg, 0.0, 4095.0, &v) < 0) {
                fprintf(stderr, "bad core: %s\n", optarg);
                return 1;
            }
            g_cfg.worker_core = (int)v;
            break;
        case 5: g_cfg.verbose = 1; break;
        case 6:
            if (parse_num(optarg, 1.0, 86400.0, &v) < 0) {
                fprintf(stderr, "bad idle timeout: %s\n", optarg);
                return 1;
            }
            g_cfg.idle_timeout = (int)v;
            break;
        case 7:
            if (parse_num(optarg, 1.0, 7 * 86400.0, &v) < 0) {
                fprintf(stderr, "bad max life: %s\n", optarg);
                return 1;
            }
            g_cfg.max_life = (int)v;
            break;
        case 'h':
        default:
            usage(argv[0]);
            return opt == 'h' ? 0 : 1;
        }
    }

    if (!iface == !pcap_file || optind != argc) {
        usage(argv[0]);
        return 1;
    }

    init_tables();

    if (pcap_file) {
        g_pcap = pcap_open_offline(pcap_file, errbuf);
        if (!g_pcap) {
            fprintf(stderr, "pcap_open_offline: %s\n", errbuf);
            return 1;
        }
        g_cfg.source = pcap_file;
        g_cfg.offline = 1;
    } else {
        g_pcap = pcap_create(iface, errbuf);
        if (!g_pcap) {
            fprintf(stderr, "pcap_create: %s\n", errbuf);
            return 1;
        }
        pcap_set_snaplen(g_pcap, SNAPLEN);
        pcap_set_promisc(g_pcap, g_cfg.promiscuous);
        pcap_set_timeout(g_pcap, 1000);
        pcap_set_buffer_size(g_pcap, KERNEL_RING_BYTES);

        int rc = pcap_activate(g_pcap);
        if (rc < 0) {
            fprintf(stderr, "pcap_activate: %s\n", pcap_geterr(g_pcap));
            pcap_close(g_pcap);
            return 1;
        }
        if (rc > 0)
            fprintf(stderr, "pcap_activate warning: %s\n", pcap_geterr(g_pcap));
        g_cfg.source = iface;
    }

    g_linktype = pcap_datalink(g_pcap);
    if (!link_supported(g_linktype)) {
        fprintf(stderr, "unsupported link type %s\n",
                pcap_datalink_val_to_name(g_linktype));
        pcap_close(g_pcap);
        return 1;
    }

    if (g_cfg.filter) {
        struct bpf_program prog;
        if (pcap_compile(g_pcap, &prog, g_cfg.filter, 1, PCAP_NETMASK_UNKNOWN) < 0 ||
            pcap_setfilter(g_pcap, &prog) < 0) {
            fprintf(stderr, "filter '%s': %s\n", g_cfg.filter, pcap_geterr(g_pcap));
            pcap_close(g_pcap);
            return 1;
        }
        pcap_freecode(&prog);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    fprintf(stderr, "stegdetect: source=%s link=%s thresh=%.2f idle=%d maxlife=%d%s%s\n",
            g_cfg.source, pcap_datalink_val_to_name(g_linktype),
            g_cfg.thresh, g_cfg.idle_timeout, g_cfg.max_life,
            g_cfg.filter ? " filter=" : "", g_cfg.filter ? g_cfg.filter : "");

    if (g_cfg.offline) {
        pin_to_core(g_cfg.worker_core);
        if (pcap_loop(g_pcap, -1, offline_callback, NULL) == -1)
            fprintf(stderr, "pcap_loop: %s\n", pcap_geterr(g_pcap));
    } else {
        sem_init(&g_ring_sem, 0, 0);
        pthread_t worker_tid;
        if (pthread_create(&worker_tid, NULL, worker_thread, NULL) != 0) {
            perror("pthread_create worker");
            pcap_close(g_pcap);
            return 1;
        }
        if (pcap_loop(g_pcap, -1, capture_callback, NULL) == -1)
            fprintf(stderr, "pcap_loop: %s\n", pcap_geterr(g_pcap));

        atomic_store(&g_running, 0);
        sem_post(&g_ring_sem);
        pthread_join(worker_tid, NULL);
        sem_destroy(&g_ring_sem);
    }

    /* detector is idle now: last chance for flows that never hit a rescore */
    int active = g_flow_count;
    for (int i = 0; i < FLOW_HASH_SIZE; i++)
        for (flow_t *f = g_table[i]; f; f = f->next)
            finalize_flow(f);

    struct pcap_stat ps;
    int have_ps = !g_cfg.offline && pcap_stats(g_pcap, &ps) == 0;

    pcap_close(g_pcap);

    fprintf(stderr, "done. alerts=%llu (dns %llu, beacon %llu) flows=%d ring_drops=%llu "
            "table_full=%llu evicted=%llu nonfirst_frags=%llu",
            (unsigned long long)g_alerts,
            (unsigned long long)g_dns_alerts,
            (unsigned long long)g_beacon_alerts,
            active,
            (unsigned long long)atomic_load(&g_ring.dropped),
            (unsigned long long)g_flow_table_full,
            (unsigned long long)g_evicted,
            (unsigned long long)g_nonfirst_frags);
    if (have_ps)
        fprintf(stderr, " kernel_drops=%u", ps.ps_drop);
    fprintf(stderr, "\n");

    return 0;
}
