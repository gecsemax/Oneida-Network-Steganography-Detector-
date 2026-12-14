/*
 * stegdetect.c - heuristic covert channel / network steganography detector
 *
 * Reads live traffic or a pcap, keeps per-flow state and scores each flow
 * on a handful of indicators (timing regularity, IP-ID / TTL / TCP header
 * field abuse, ICMP tunnels, payload randomness, ...). DNS tunnels are
 * tracked per client, not per flow, because tunnel clients often use a new
 * source port per query.
 *
 *   cc -O2 -Wall -Wextra -pthread stegdetect.c -o stegdetect -lpcap -lm
 *   ./stegdetect -r capture.pcap [--json] [--verbose]
 *   ./stegdetect -i eth0 -t 0.7 -f "not port 22"
 *
 * Threading: the capture thread only copies packets into a ring. A single
 * worker thread owns all detector state (flows, DNS clients, expiry), so
 * the detector needs no locks and offline results are deterministic.
 *
 * Only IPv4 for now.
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

#define SEQ_SET_BITS        9
#define SEQ_SET_SIZE        (1u << SEQ_SET_BITS)
#define SEQ_SET_MASK        (SEQ_SET_SIZE - 1)

#define DNS_CLIENTS         4096    /* power of two */
#define DNS_RATE_WINDOW     10.0
#define DNS_RATE_THRESH     15
#define DNS_LONG_LABEL_LEN  48
#define DNS_RECENT          8

#define TCPF_FIN            0x01
#define TCPF_SYN            0x02
#define TCPF_URG            0x20

#define DIR_FWD             0x01    /* bits of flow_t.dirs[] */
#define DIR_DF              0x02

enum {
    CH_TIMING,      /* very regular inter-packet delay (beaconing) */
    CH_LENGTH,      /* near-constant payload size */
    CH_ICMP,        /* ICMP echo carrying large / random payloads */
    CH_FLAGS,       /* unusual TCP flag combinations */
    CH_TCPHDR,      /* reserved bits / urgent pointer abuse */
    CH_IPID,        /* random-looking IP-ID within one direction */
    CH_TTL,         /* TTL modulation within one direction */
    CH_PAYLOAD,     /* random-looking payload */
    CH_ASYM,        /* one-sided traffic */
    CH_RETRANS,     /* retransmission rate (seq reuse channels) */
    NUM_CHANNELS
};

static const char *const ch_names[NUM_CHANNELS] = {
    "timing", "length", "icmp", "flags", "tcphdr",
    "ipid", "ttl", "payload", "asym", "retrans"
};

/*
 * How much a channel alone can contribute. Combined as noisy-OR, so the
 * strong storage-channel indicators (tcphdr, ipid, ttl, icmp) can alert on
 * their own, the behavioural ones (timing, length, entropy) only together.
 */
static const double ch_weight[NUM_CHANNELS] = {
    0.55, 0.50, 0.90, 0.50, 0.90,
    0.80, 0.80, 0.40, 0.20, 0.40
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

/* ---- stats (worker thread only, read after join) ---- */

static uint64_t g_alerts, g_dns_alerts;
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

static double
entropy_hist(const int *h, int bins, int tot)
{
    if (tot <= 0)
        return 0.0;

    double H = 0.0;
    for (int i = 0; i < bins; i++) {
        if (!h[i])
            continue;
        double p = (double)h[i] / tot;
        H -= p * log2(p);
    }
    return H;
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
init_rand_entropy(void)
{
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

/* ---- seq set (retransmission detection) ---- */

/* direct mapped, a collision just evicts the old entry */
typedef struct {
    uint32_t keys[SEQ_SET_SIZE];
    uint8_t  used[SEQ_SET_SIZE];
} seq_set_t;

static inline int
seq_set_test_and_set(seq_set_t *s, uint32_t key)
{
    uint32_t slot = (uint32_t)mix64(key) & SEQ_SET_MASK;
    if (s->used[slot] && s->keys[slot] == key)
        return 1;
    s->keys[slot] = key;
    s->used[slot] = 1;
    return 0;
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
    uint32_t    ip;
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
    uint32_t src_ip, dst_ip;
    uint32_t pkt_len;       /* IP total length (or wire length for TSO) */
    uint16_t src_port, dst_port;
    uint16_t ip_id, win, urg_ptr;
    uint8_t  l4_proto, ttl, tcp_flags, tcp_rsvd;
    uint8_t  df;
    uint32_t seq, ack;
    int      payload_off;
    int      payload_len;   /* on the wire */
    int      payload_cap;   /* actually captured */
    int      is_fragment;
    int      has_dns;
    uint16_t dns_qtype;
    char     dns_qname[256];
} parsed_pkt_t;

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
        return et == 0x0800 ? off : -1;
    }
    case DLT_LINUX_SLL:
        if (caplen < 16)
            return -1;
        return ((pkt[14] << 8) | pkt[15]) == 0x0800 ? 16 : -1;
    case DLT_NULL:
    case DLT_LOOP:
        /* AF_INET in either byte order */
        if (caplen < 4)
            return -1;
        return (pkt[0] == 2 || pkt[3] == 2) ? 4 : -1;
    case DLT_RAW:
#ifdef DLT_IPV4
    case DLT_IPV4:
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
#ifdef DLT_IPV4
           || lt == DLT_IPV4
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

/* 0 = ok, 1 = non-first fragment (no L4 header), -1 = skip */
static int
parse_packet(const u_char *pkt, int caplen, int wirelen, parsed_pkt_t *out)
{
    int l3 = l3_offset(pkt, caplen);
    if (l3 < 0 || caplen < l3 + 20)
        return -1;

    const u_char *ip = pkt + l3;
    if ((ip[0] >> 4) != 4)
        return -1;

    int ihl = (ip[0] & 0xF) * 4;
    if (ihl < 20 || caplen < l3 + ihl)
        return -1;

    memset(out, 0, offsetof(parsed_pkt_t, dns_qname));
    out->dns_qname[0] = '\0';

    out->l4_proto = ip[9];
    out->pkt_len  = (uint32_t)((ip[2] << 8) | ip[3]);
    out->ip_id    = (uint16_t)((ip[4] << 8) | ip[5]);
    out->ttl      = ip[8];
    out->src_ip   = ((uint32_t)ip[12] << 24) | (ip[13] << 16) | (ip[14] << 8) | ip[15];
    out->dst_ip   = ((uint32_t)ip[16] << 24) | (ip[17] << 16) | (ip[18] << 8) | ip[19];

    /* TSO/GSO on the capturing host: total length 0, take it from the wire */
    if (out->pkt_len == 0 && wirelen > l3 + ihl)
        out->pkt_len = (uint32_t)(wirelen - l3);
    if ((int)out->pkt_len < ihl)
        return -1;

    uint16_t frag = (uint16_t)((ip[6] << 8) | ip[7]);
    out->df = (frag >> 14) & 1;
    if (frag & 0x1FFF)
        return 1;
    out->is_fragment = (frag >> 13) & 1;    /* first fragment, MF set */

    const u_char *l4 = ip + ihl;
    int l4_wire = (int)out->pkt_len - ihl;
    int l4_len  = caplen - l3 - ihl;
    if (l4_len > l4_wire)
        l4_len = l4_wire;   /* ethernet padding */

    int hdr;

    switch (out->l4_proto) {
    case IPPROTO_TCP:
        if (l4_len < 20)
            return -1;
        hdr = (l4[12] >> 4) * 4;
        if (hdr < 20 || l4_len < hdr)
            return -1;
        out->src_port  = (uint16_t)((l4[0] << 8) | l4[1]);
        out->dst_port  = (uint16_t)((l4[2] << 8) | l4[3]);
        out->seq       = ((uint32_t)l4[4] << 24) | (l4[5] << 16) | (l4[6] << 8) | l4[7];
        out->ack       = ((uint32_t)l4[8] << 24) | (l4[9] << 16) | (l4[10] << 8) | l4[11];
        out->tcp_rsvd  = l4[12] & 0x0E;     /* 0x01 is AE/NS, legit */
        out->tcp_flags = l4[13];
        out->win       = (uint16_t)((l4[14] << 8) | l4[15]);
        out->urg_ptr   = (uint16_t)((l4[18] << 8) | l4[19]);
        break;

    case IPPROTO_UDP:
        if (l4_len < 8)
            return -1;
        hdr = 8;
        out->src_port = (uint16_t)((l4[0] << 8) | l4[1]);
        out->dst_port = (uint16_t)((l4[2] << 8) | l4[3]);
        break;

    case IPPROTO_ICMP:
        if (l4_len < 8)
            return -1;
        hdr = 8;
        if (l4[0] == 0 || l4[0] == 8) {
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

    out->payload_off = l3 + ihl + hdr;
    out->payload_len = l4_wire - hdr;
    out->payload_cap = l4_len - hdr;
    if (out->payload_len < 0)
        out->payload_len = 0;
    if (out->payload_cap < 0)
        out->payload_cap = 0;

    /* DNS queries only (QR = 0), at least one question */
    if (out->l4_proto == IPPROTO_UDP && out->dst_port == 53 && out->payload_cap > 12) {
        const u_char *d = pkt + out->payload_off;
        int qd = (d[4] << 8) | d[5];

        if (!(d[2] & 0x80) && qd > 0) {
            int end = dns_decode_name(d, out->payload_cap, 12, out->dns_qname,
                                      (int)sizeof(out->dns_qname));
            if (end > 0 && end + 2 <= out->payload_cap) {
                out->dns_qtype = (uint16_t)((d[end] << 8) | d[end + 1]);
                out->has_dns = 1;
            }
        }
    }

    /* direction independent hash */
    uint32_t a = out->src_ip, b = out->dst_ip;
    uint16_t pa = out->src_port, pb = out->dst_port;
    if (a > b || (a == b && pa > pb)) {
        uint32_t t = a; a = b; b = t;
        uint16_t tp = pa; pa = pb; pb = tp;
    }
    out->flow_hash = mix64(((uint64_t)a << 32 | b) ^
                           mix64((uint64_t)pa << 24 | (uint64_t)pb << 8 | out->l4_proto));
    return 0;
}

/* ---- flows ---- */

typedef struct {
    double ipd_mean, ipd_cvar, len_std;
    double flag_entropy;
    double ipid_big_frac, ipid_back_frac;
    double ttl_var, ttl_flip;
    double payload_H;
    double asymmetry, retrans_rate;
} features_t;

typedef struct flow_t flow_t;

struct flow_t {
    uint64_t flow_hash;
    uint32_t src_ip, dst_ip;        /* direction of the first packet */
    uint16_t src_port, dst_port;
    uint8_t  l4_proto;

    /* last WINDOW_SIZE packets, oldest at win_at(f, 0) */
    double   times[WINDOW_SIZE];
    uint16_t paylens[WINDOW_SIZE];
    uint16_t ip_ids[WINDOW_SIZE];
    uint8_t  flags[WINDOW_SIZE];
    uint8_t  ttls[WINDOW_SIZE];
    uint8_t  dirs[WINDOW_SIZE];     /* DIR_FWD | DIR_DF */
    uint32_t win_count;
    uint32_t scored_at;             /* win_count at the last compute_scores */

    seq_set_t seen_seqs;

    uint64_t bytes_fwd, bytes_rev;
    uint64_t pkt_count;
    uint32_t data_pkts, retrans_count;
    uint32_t fragment_count;
    uint32_t hdr_anomalies;
    double   payload_H;             /* running mean of payload_randomness */
    uint32_t payload_samples;

    double     channel_scores[NUM_CHANNELS];
    double     composite_score;
    features_t features;

    double first_seen, last_seen, last_alerted, alerted_score;

    flow_t *next;                   /* hash chain, or free list */
};

static inline int
win_at(const flow_t *f, int k)
{
    uint32_t start = f->win_count > WINDOW_SIZE ? f->win_count % WINDOW_SIZE : 0;
    return (int)((start + (uint32_t)k) % WINDOW_SIZE);
}

static flow_t  g_pool[MAX_FLOWS];
static flow_t *g_free;
static flow_t *g_table[FLOW_HASH_SIZE];

static void
pool_init(void)
{
    for (int i = MAX_FLOWS - 1; i >= 0; i--) {
        g_pool[i].next = g_free;
        g_free = &g_pool[i];
    }
}

static flow_t *
pool_alloc(void)
{
    flow_t *f = g_free;
    if (f) {
        g_free = f->next;
        memset(f, 0, sizeof(*f));
    }
    return f;
}

static void
pool_free(flow_t *f)
{
    f->next = g_free;
    g_free = f;
}

static int
same_flow(const flow_t *f, const parsed_pkt_t *p)
{
    if (f->flow_hash != p->flow_hash || f->l4_proto != p->l4_proto)
        return 0;
    if (f->src_ip == p->src_ip && f->dst_ip == p->dst_ip &&
        f->src_port == p->src_port && f->dst_port == p->dst_port)
        return 1;
    return f->src_ip == p->dst_ip && f->dst_ip == p->src_ip &&
           f->src_port == p->dst_port && f->dst_port == p->src_port;
}

/* ---- scoring ---- */

static void
compute_scores(flow_t *f)
{
    features_t *ft = &f->features;
    double *sc = f->channel_scores;
    int n = f->win_count < WINDOW_SIZE ? (int)f->win_count : WINDOW_SIZE;
    int is_tcp = f->l4_proto == IPPROTO_TCP;
    int is_icmp = f->l4_proto == IPPROTO_ICMP;

    memset(sc, 0, sizeof(f->channel_scores));
    memset(ft, 0, sizeof(*ft));
    f->scored_at = f->win_count;

    /*
     * Timing and size in the initiator direction only; mixing both
     * directions turns every request/response pattern into noise.
     * Pure ACKs are skipped. ICMP is handled by its own channel, a normal
     * ping is perfectly regular.
     */
    if (!is_icmp) {
        double ipd[WINDOW_SIZE], len[WINDOW_SIZE];
        int ni = 0, nl = 0;
        double prev = -1.0;

        for (int k = 0; k < n; k++) {
            int i = win_at(f, k);
            if (!(f->dirs[i] & DIR_FWD) || f->paylens[i] == 0)
                continue;
            if (prev >= 0.0 && f->times[i] > prev)
                ipd[ni++] = f->times[i] - prev;
            prev = f->times[i];
            len[nl++] = f->paylens[i];
        }

        int slow = 1;
        if (ni >= 16) {
            double sd;
            ft->ipd_mean = mean_std(ipd, ni, &sd);
            ft->ipd_cvar = ft->ipd_mean > 1e-9 ? sd / ft->ipd_mean : 0.0;
            slow = ft->ipd_mean >= BEACON_MIN_IPD;
            if (slow) {
                if      (ft->ipd_cvar < 0.05) sc[CH_TIMING] = 0.90;
                else if (ft->ipd_cvar < 0.15) sc[CH_TIMING] = 0.60;
                else if (ft->ipd_cvar < 0.30) sc[CH_TIMING] = 0.25;
            }
        }
        if (nl >= 16) {
            mean_std(len, nl, &ft->len_std);
            if      (ft->len_std < 2.0) sc[CH_LENGTH] = slow ? 0.85 : 0.45;
            else if (ft->len_std < 8.0) sc[CH_LENGTH] = 0.45;
        }
    }

    if (is_icmp) {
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
     * IP-ID and TTL per direction - the two ends are different hosts with
     * different counters and hop counts.
     *
     * IP-ID: a normal stack produces small forward steps (or 0 with DF). A
     * busy host with one global counter makes big steps too, but always
     * forwards; a field carrying data jumps back and forth at random.
     * With DF set the ID has no meaning (RFC 6864) and macOS / OpenBSD
     * randomise it, so there it only counts as a weak indicator.
     *
     * TTL: a route change moves the TTL once; modulation flips it often.
     */
    {
        for (int d = 0; d <= 1; d++) {
            int have = 0, big = 0, back = 0, tot = 0, df = 0;
            int tn = 0, flips = 0;
            uint16_t last_id = 0;
            uint8_t last_ttl = 0;
            double tsum = 0.0, tsq = 0.0;

            for (int k = 0; k < n; k++) {
                int i = win_at(f, k);
                if ((f->dirs[i] & DIR_FWD) != (d ? DIR_FWD : 0))
                    continue;
                if (have) {
                    int16_t delta = (int16_t)(uint16_t)(f->ip_ids[i] - last_id);
                    tot++;
                    big  += delta > 1024 || delta < -1024;
                    back += delta < 0;
                    flips += f->ttls[i] != last_ttl;
                }
                last_id  = f->ip_ids[i];
                last_ttl = f->ttls[i];
                have = 1;
                df += (f->dirs[i] & DIR_DF) != 0;
                tsum += f->ttls[i];
                tsq  += (double)f->ttls[i] * f->ttls[i];
                tn++;
            }

            if (tot >= 16) {
                double bf = (double)big / tot, kf = (double)back / tot;
                double s = 0.0;
                if      (bf > 0.6 && kf > 0.25) s = 0.80;
                else if (bf > 0.3 && kf > 0.15) s = 0.40;
                if ((double)df / tn > 0.9 && s > 0.40)
                    s = 0.40;
                if (s > sc[CH_IPID]) {
                    sc[CH_IPID] = s;
                    ft->ipid_big_frac = bf;
                    ft->ipid_back_frac = kf;
                }
            }
            if (tn >= 16) {
                double m = tsum / tn, v = tsq / tn - m * m;
                double ff = (double)flips / (tn - 1);
                if (v > ft->ttl_var)
                    ft->ttl_var = v;
                if (ff > ft->ttl_flip)
                    ft->ttl_flip = ff;
            }
        }

        if      (ft->ttl_flip > 0.20)                       sc[CH_TTL] = 0.80;
        else if (ft->ttl_flip > 0.05 && ft->ttl_var > 0.5)  sc[CH_TTL] = 0.40;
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

/* ---- output ---- */

static const char *
proto_name(uint8_t p)
{
    return p == IPPROTO_TCP ? "TCP" : p == IPPROTO_UDP ? "UDP" :
           p == IPPROTO_ICMP ? "ICMP" : "?";
}

static void
ip_str(uint32_t ip, char *buf)
{
    struct in_addr a = { .s_addr = htonl(ip) };
    inet_ntop(AF_INET, &a, buf, INET_ADDRSTRLEN);
}

static void
emit_alert(const flow_t *f, int final)
{
    char ss[INET_ADDRSTRLEN], ds[INET_ADDRSTRLEN];
    ip_str(f->src_ip, ss);
    ip_str(f->dst_ip, ds);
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
        printf("}}\n");
    } else {
        printf("[ALERT%s] score=%.3f %s %s:%u -> %s:%u pkts=%llu dur=%.0fs\n       ",
               final ? " final" : "", f->composite_score, proto_name(f->l4_proto),
               ss, (unsigned)f->src_port, ds, (unsigned)f->dst_port,
               (unsigned long long)f->pkt_count, f->last_seen - f->first_seen);
        for (int i = 0; i < NUM_CHANNELS; i++)
            if (f->channel_scores[i] > 0.0)
                printf(" %s=%.2f", ch_names[i], f->channel_scores[i]);
        printf("\n");

        if (g_cfg.verbose) {
            const features_t *ft = &f->features;
            printf("        ipd_mean=%.3f ipd_cvar=%.3f len_std=%.1f flag_H=%.2f "
                   "ipid_big=%.2f ipid_back=%.2f ttl_var=%.1f ttl_flip=%.2f "
                   "payload=%.3f asym=%.2f retrans=%.2f\n",
                   ft->ipd_mean, ft->ipd_cvar, ft->len_std, ft->flag_entropy,
                   ft->ipid_big_frac, ft->ipid_back_frac, ft->ttl_var, ft->ttl_flip,
                   ft->payload_H, ft->asymmetry, ft->retrans_rate);
        }
    }
    fflush(stdout);
}

static void
emit_dns_alert(const dns_client_t *c, const parsed_pkt_t *p, double ts)
{
    char cs[INET_ADDRSTRLEN], rs[INET_ADDRSTRLEN], q[128];
    ip_str(c->ip, cs);
    ip_str(p->dst_ip, rs);
    sanitize(q, sizeof(q), p->dns_qname);   /* qname is attacker controlled */
    g_alerts++;
    g_dns_alerts++;

    if (g_cfg.json_output) {
        printf("{\"type\":\"dns\",\"ts\":%.6f,\"score\":%.4f,\"client\":\"%s\","
               "\"resolver\":\"%s\",\"queries\":%u,\"txt_null\":%u,\"encoded\":%u,"
               "\"long_labels\":%u,\"total_queries\":%llu,\"sample\":\"%s\"}\n",
               ts, c->st.score, cs, rs, c->st.queries, c->st.txt_null,
               c->st.encoded, c->st.long_labels,
               (unsigned long long)c->total_queries, q);
    } else {
        printf("[DNS ALERT] score=%.3f client=%s resolver=%s q/%.0fs=%u txt/null=%u "
               "encoded=%u long=%u\n            e.g. %.80s\n",
               c->st.score, cs, rs, DNS_RATE_WINDOW, c->st.queries,
               c->st.txt_null, c->st.encoded, c->st.long_labels, q);
    }
    fflush(stdout);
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
            finalize_flow(f);
            *pp = f->next;
            pool_free(f);
            g_flow_count--;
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
    nf->src_ip       = p->src_ip;
    nf->dst_ip       = p->dst_ip;
    nf->src_port     = p->src_port;
    nf->dst_port     = p->dst_port;
    nf->l4_proto     = p->l4_proto;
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
    dns_client_t *c = &g_dns[mix64(p->src_ip) & (DNS_CLIENTS - 1)];

    if (!c->used || c->ip != p->src_ip) {
        memset(c, 0, sizeof(*c));
        c->used = 1;
        c->ip = p->src_ip;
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

typedef struct {
    struct pcap_pkthdr hdr;
    u_char             data[SNAPLEN];
} ring_pkt_t;

static double g_now;    /* newest capture timestamp seen */

static void
process_one(const ring_pkt_t *rp)
{
    parsed_pkt_t p;
    int rc = parse_packet(rp->data, (int)rp->hdr.caplen, (int)rp->hdr.len, &p);

    if (rc == 1)
        g_nonfirst_frags++;
    if (rc != 0)
        return;

    double ts = (double)rp->hdr.ts.tv_sec + (double)rp->hdr.ts.tv_usec * 1e-6;
    if (ts > g_now)
        g_now = ts;
    maybe_sweep(g_now);

    if (p.has_dns)
        dns_track(&p, ts);

    flow_t *f = flow_get(&p, ts);
    if (!f)
        return;

    int fwd = p.src_ip == f->src_ip && p.src_port == f->src_port;

    f->pkt_count++;
    if (ts > f->last_seen)
        f->last_seen = ts;
    if (p.is_fragment)
        f->fragment_count++;
    if (fwd)
        f->bytes_fwd += p.pkt_len;
    else
        f->bytes_rev += p.pkt_len;

    if (p.l4_proto == IPPROTO_TCP) {
        if (p.tcp_rsvd || (p.urg_ptr && !(p.tcp_flags & TCPF_URG)))
            f->hdr_anomalies++;

        /* pure ACKs repeat the same seq all the time, ignore them */
        if (p.payload_len > 0 || (p.tcp_flags & (TCPF_SYN | TCPF_FIN))) {
            f->data_pkts++;
            if (seq_set_test_and_set(&f->seen_seqs, p.seq ^ (fwd ? 0u : 0x9e3779b9u)))
                f->retrans_count++;
        }
    }

    if (p.payload_cap >= MIN_ENTROPY_BYTES) {
        double h = payload_randomness(rp->data + p.payload_off, p.payload_cap);
        uint32_t k = ++f->payload_samples;
        f->payload_H += (h - f->payload_H) / (k < 32 ? k : 32);
    }

    int i = (int)(f->win_count % WINDOW_SIZE);
    f->times[i]   = ts;
    f->paylens[i] = (uint16_t)(p.payload_len > 0xFFFF ? 0xFFFF : p.payload_len);
    f->flags[i]   = p.tcp_flags;
    f->ttls[i]    = p.ttl;
    f->dirs[i]    = (uint8_t)((fwd ? DIR_FWD : 0) | (p.df ? DIR_DF : 0));
    f->ip_ids[i]  = p.ip_id;
    f->win_count++;

    if (f->win_count >= MIN_SCORE_PKTS && f->win_count % RESCORE_INTERVAL == 0)
        compute_scores(f);

    maybe_alert(f, ts, 0);
}

/* ---- threads ---- */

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
        process_one(&g_ring.slots[t & RING_MASK]);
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

        /* quiet live link: let idle flows still expire */
        if (!g_cfg.offline && g_now > 0.0) {
            clock_gettime(CLOCK_REALTIME, &ts);
            double wall = (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
            maybe_sweep(wall > g_now ? wall : g_now);
        }
    }
    drain_ring();
    return NULL;
}

static void
capture_callback(u_char *user, const struct pcap_pkthdr *hdr, const u_char *data)
{
    (void)user;

    uint64_t h = atomic_load_explicit(&g_ring.head, memory_order_relaxed);

    while (h - atomic_load_explicit(&g_ring.tail, memory_order_acquire) >= RING_CAPACITY) {
        /* live: drop. file: wait, otherwise results depend on CPU speed */
        if (!g_cfg.offline || !atomic_load(&g_running)) {
            atomic_fetch_add(&g_ring.dropped, 1);
            return;
        }
        sem_post(&g_ring_sem);
        sched_yield();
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
        "  -c seconds         per flow alert cooldown (default %.0f)\n"
        "  -f 'bpf filter'    only look at matching packets\n"
        "  --idle N           flow idle timeout, s (default %d)\n"
        "  --maxlife N        split flows older than this, s (default %d)\n"
        "  --json             one JSON object per alert\n"
        "  --no-promisc\n"
        "  --worker-core N    pin worker thread\n"
        "  --verbose\n",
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

    pool_init();
    init_rand_entropy();
    sem_init(&g_ring_sem, 0, 0);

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

    pthread_t worker_tid;
    if (pthread_create(&worker_tid, NULL, worker_thread, NULL) != 0) {
        perror("pthread_create worker");
        pcap_close(g_pcap);
        return 1;
    }

    fprintf(stderr, "stegdetect: source=%s link=%s thresh=%.2f idle=%d maxlife=%d%s%s\n",
            g_cfg.source, pcap_datalink_val_to_name(g_linktype),
            g_cfg.thresh, g_cfg.idle_timeout, g_cfg.max_life,
            g_cfg.filter ? " filter=" : "", g_cfg.filter ? g_cfg.filter : "");

    if (pcap_loop(g_pcap, -1, capture_callback, NULL) == -1)
        fprintf(stderr, "pcap_loop: %s\n", pcap_geterr(g_pcap));

    atomic_store(&g_running, 0);
    sem_post(&g_ring_sem);
    pthread_join(worker_tid, NULL);

    /* worker is gone: last chance for flows that never hit a rescore */
    int active = g_flow_count;
    for (int i = 0; i < FLOW_HASH_SIZE; i++)
        for (flow_t *f = g_table[i]; f; f = f->next)
            finalize_flow(f);

    struct pcap_stat ps;
    int have_ps = !g_cfg.offline && pcap_stats(g_pcap, &ps) == 0;

    pcap_close(g_pcap);
    sem_destroy(&g_ring_sem);

    fprintf(stderr, "done. alerts=%llu (dns %llu) flows=%d ring_drops=%llu "
            "table_full=%llu evicted=%llu nonfirst_frags=%llu",
            (unsigned long long)g_alerts,
            (unsigned long long)g_dns_alerts,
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
