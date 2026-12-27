#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "parse_helpers.h"

struct queue {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 64);
    __type(key, __u32);
    __array(values, struct queue);
} queues SEC(".maps");

const volatile __u32 broker_ip;
// 0 = broker, 1 = count/drop, 2 = same-interface echo.
const volatile __u32 mode;
struct counters {
    __u64 requests, full, cached, unresolved, overflow, redirects;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, struct counters);
} stats SEC(".maps");

struct cpu_target {
    __u32 qsize, prog_fd;
};
struct {
    __uint(type, BPF_MAP_TYPE_CPUMAP);
    __uint(max_entries, 64); // resized to possible CPU count by loader
    __type(key, __u32);
    __type(value, struct cpu_target);
} targets SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} owners SEC(".maps");

struct cursor {
    __u64 next;
    __u32 slots, rotation;
    __u64 padding[6];
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, struct cursor);
} offsets SEC(".maps");

// Each topic owns VPIDs [base .. base + count).
struct topic_range {
    __u32 base, count;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, struct topic_range);
} topics SEC(".maps");

struct mq_request {
    __u8 op, partition;
    __be16 wait_ms;
    __be32 id;
    __be64 offset;
    __u8 topic;
    __u8 payload[64];
} __attribute__((packed));

#ifdef BROADCAST
struct recipient {
    __be32 ip;
    __be16 port;
    __be32 id;
} __attribute__((packed));
#endif

struct event {
    __be32 ip;
    __be16 port;
    struct mq_request req;
#ifdef BROADCAST
    struct recipient sent[FANOUT];
#else
    __be32 sent_ip;
    __be16 sent_port;
    __be32 sent_id;
#endif
} __attribute__((packed));

#ifdef LATENCY
#include "latency.h"
#else
#include "live.h"
#endif

static __always_inline __u32 flow_hash(struct iphdr *ip, struct udphdr *udp)
{
    __u32 h = 2166136261u;
#define MIX(x) h = (h ^ (x)) * 16777619u
    MIX(bpf_ntohl(ip->saddr));
    MIX(bpf_ntohl(ip->daddr));
    MIX(bpf_ntohs(udp->source));
    MIX(bpf_ntohs(udp->dest));
    MIX(ip->protocol);
#undef MIX
    return h ^ (h >> 16);
}

static __always_inline int process(struct xdp_md *ctx, int on_owner)
{
#ifdef LATENCY
    __u64 start = on_owner ? 0 : bpf_ktime_get_ns();
#endif
    void *end = (void *)(long)ctx->data_end;
    struct hdr_cursor cur = { .pos = (void *)(long)ctx->data };
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    if (parse_ethhdr(&cur, end, &eth) != bpf_htons(ETH_P_IP) ||
        parse_iphdr(&cur, end, &ip) != IPPROTO_UDP ||
        ip->version != 4 || bpf_ntohl(ip->daddr) != broker_ip ||
        (ip->frag_off & bpf_htons(0x3fff)))
        return XDP_PASS;
    int len = parse_udphdr(&cur, end, &udp);
    if (len < 0 || udp->dest != bpf_htons(9092))
        return XDP_PASS;
    struct mq_request *req = cur.pos;
    if (len != sizeof(*req) || (void *)(req + 1) > end ||
        bpf_ntohs(ip->tot_len) != ip->ihl * 4 + 8 + sizeof(*req) ||
        !udp->source)
        return XDP_DROP;

    __u32 id = req->topic;
#ifdef LATENCY
    // Dedicated read-only workload. Never enqueue a publish into the fixture.
    if (id || req->partition || req->op != 2 || req->wait_ms ||
        bpf_be64_to_cpu(req->offset) >= RECORDS || ip->ihl != 5 ||
        (eth->h_dest[0] & 1) || (eth->h_source[0] & 1))
        return XDP_DROP;
    struct sample_key key = sample_key(req, ip->saddr, udp->source);
#endif
    struct topic_range *topic = bpf_map_lookup_elem(&topics, &id);
    if (!topic || !topic->count)
        return XDP_DROP;
    __u32 p = req->partition;
    int publish = req->op == 1;
#ifdef BROADCAST
    publish |= req->op == 9;
#endif
    if (mode ? req->op == 8 : publish)
        p = flow_hash(ip, udp) % topic->count;
    else if (mode || req->op != 2 || p >= topic->count)
        return XDP_DROP;

    __u8 local = p;
    p += topic->base;
    struct counters *c = bpf_map_lookup_elem(&stats, &p);
    if (!c)
        return XDP_DROP;
#ifdef BROADCAST
    __u32 zero = 0;
    struct totals *trace = bpf_map_lookup_elem(&fanout_stats, &zero);
    if (trace && publish) {
        if (on_owner)
            trace->owner++;
        else
            trace->publishes++;
    }
#endif
    if (!on_owner)
        c->requests++;
    if (mode == 1)
        return XDP_DROP;
    if (mode == 2) {
        // Swapping endpoints preserves both checksums. Only echo plain IPv4.
        if (ip->ihl != 5 || udp->source == udp->dest ||
            (eth->h_dest[0] & 1) || (eth->h_source[0] & 1))
            return XDP_DROP;
        __u8 mac[6];
        __builtin_memcpy(mac, eth->h_dest, 6);
        __builtin_memcpy(eth->h_dest, eth->h_source, 6);
        __builtin_memcpy(eth->h_source, mac, 6);
        __be32 addr = ip->saddr;
        ip->saddr = ip->daddr;
        ip->daddr = addr;
        __be16 port = udp->source;
        udp->source = udp->dest;
        udp->dest = port;
        return XDP_TX;
    }
    __u32 *owner = bpf_map_lookup_elem(&owners, &p);
    if (!owner)
        return XDP_DROP;
    if (!on_owner) {
#ifdef LATENCY
        struct timing t = { .start = start };
        if (bpf_map_update_elem(&samples, &key, &t, BPF_NOEXIST))
            return XDP_DROP;
#endif
        return bpf_redirect_map(&targets, *owner, XDP_DROP);
    }

    __u32 cpu = bpf_get_smp_processor_id();
    if (*owner != cpu)
        return XDP_DROP;
#ifdef LATENCY
    if (direct)
        return forward_record(eth, ip, udp, req, &key);
#endif
    struct cursor *cursor = bpf_map_lookup_elem(&offsets, &p);
    if (!cursor)
        return XDP_DROP;
    void *ring = bpf_map_lookup_elem(&queues, &cpu);
    if (!ring)
        return XDP_DROP;
    struct event *e = bpf_ringbuf_reserve(ring, sizeof(*e), 0);
    if (!e) {
        c->full++;
        return XDP_DROP;
    }
    int action = XDP_DROP;
#ifdef BROADCAST
    __builtin_memset(e->sent, 0, sizeof(e->sent));
#else
    e->sent_ip = 0;
    e->sent_port = 0;
    e->sent_id = 0;
#endif
    e->ip = ip->saddr;
    e->port = udp->source;
    __builtin_memcpy(&e->req, req, sizeof(*req));
    e->req.partition = local;
    // Only this CPU's CPUMAP thread writes the cursor. Reserve first.
    if (publish) {
#ifdef BROADCAST
        if (req->op == 9) {
            int result = admit(e,p,cursor->next);
            if (result <= 0) {
                if (result == 0) {
                    if (trace)
                        trace->duplicates++;
                    bpf_ringbuf_submit(e,0);
                }
                else
                    bpf_ringbuf_discard(e,0);
                return XDP_DROP;
            }
        }
#endif
#ifdef BROADCAST
        if (trace)
            trace->queued++;
#endif
        __u64 next = cursor->next++;
        e->req.offset = bpf_cpu_to_be64(next);
#ifndef LATENCY
        if (delivery && cursor->slots)
            action = forward_live(eth, ip, udp, req, e, p, next, c, cursor);
    } else if (delivery) {
        register_fetch(ctx, req, e, p, cursor, c);
#endif
    }
    bpf_ringbuf_submit(e, 0);
    return action;
}

SEC("xdp")
int ingest(struct xdp_md *ctx)
{
    return process(ctx, 0);
}

SEC("xdp/cpumap")
int dispatch(struct xdp_md *ctx)
{
    return process(ctx, 1);
}

char LICENSE[] SEC("license") = "GPL";
