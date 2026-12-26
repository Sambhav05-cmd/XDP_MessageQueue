// Only the VPID's CPUMAP owner writes its slots. The ring orders the Go mirror.
#define SLOTS 256
#define POLLING 1
#define REGISTRY 2
const volatile __u32 delivery;
const volatile __u32 broker_ifindex;
#ifdef BROADCAST
const volatile __u32 lan_mask;
#endif

struct consumer {
    __u64 first, limit, deadline;
    __be32 addr, id, next_hop;
    __u32 ifindex;
    __be16 port;
    __u8 smac[6], dmac[6];
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64 * SLOTS);
    __type(key, __u32);
    __type(value, struct consumer);
} consumers SEC(".maps");

struct scan {
    __u64 now, offset;
    __u32 base, slot, slots, rotation, used;
    __be32 addr;
    __be16 port;
    struct consumer chosen;
};

// A FETCH replaces the previous range for this endpoint on this VPID.
static long find_slot(__u32 i, struct scan *s)
{
    __u32 index = s->base + i;
    struct consumer *w = bpf_map_lookup_elem(&consumers, &index);
    if (!w)
        return 0;
    if (delivery == POLLING && w->port && w->deadline <= s->now)
        w->port = 0;
    if (w->port == s->port && w->addr == s->addr) {
        s->slot = index;
        return 1;
    }
    if (!w->port && s->slot == ~0U)
        s->slot = index;
    return 0;
}

static __always_inline void register_fetch(struct xdp_md *ctx, struct mq_request *r, struct event *e,
                                          __u32 vpid, struct cursor *cursor, struct counters *c)
{
    __u64 tail = cursor->next;
    __be32 count;
    __builtin_memcpy(&count, r->payload, 4);
    __u32 n = bpf_ntohl(count);
    if (!n)
        n = 1;
    __u64 first = bpf_be64_to_cpu(r->offset);
    __u64 limit = first + n;
    struct scan s = { .now = bpf_ktime_get_ns(), .base = vpid * SLOTS,
                      .slot = ~0U, .addr = e->ip, .port = e->port };
    __u32 slots = cursor->slots;
    if (slots > SLOTS)
        return;
    if (slots)
        bpf_loop(slots, find_slot, &s, 0);
    if (s.slot == ~0U && slots < SLOTS)
        s.slot = s.base + slots;
    struct consumer *w = bpf_map_lookup_elem(&consumers, &s.slot);
    if (!w) {
        c->overflow++;
        return;
    }
    w->port = 0;
    if (n > 1024 || limit <= first || (delivery == POLLING && first > tail))
        return;
    if (delivery == POLLING && (!r->wait_ms || limit <= tail))
        return;
    struct consumer next = {
        .addr = s.addr, .port = s.port, .id = r->id,
        .first = first, .limit = limit,
        .deadline = s.now + (__u64)bpf_ntohs(r->wait_ms) * 1000000,
    };
    struct bpf_fib_lookup fib = {
        .family = 2, .l4_protocol = IPPROTO_UDP,
        .ipv4_src = bpf_htonl(broker_ip), .ipv4_dst = s.addr,
        .sport = bpf_htons(9092), .dport = s.port,
        .tot_len = 28 + sizeof(*r), .ifindex = broker_ifindex,
    };
    if (!bpf_fib_lookup(ctx, &fib, sizeof(fib), BPF_FIB_LOOKUP_OUTPUT) &&
        !fib.h_vlan_proto && fib.ifindex) {
        next.ifindex = fib.ifindex;
        next.next_hop = fib.ipv4_dst;
        __builtin_memcpy(next.smac, fib.smac, 6);
        __builtin_memcpy(next.dmac, fib.dmac, 6);
        c->cached++;
    } else {
#ifdef BROADCAST
        // On-link unicast FETCH: the ingress Ethernet source is the return hop.
        struct ethhdr *eth = (void *)(long)ctx->data;
        void *end = (void *)(long)ctx->data_end;
        if (lan_mask && ((bpf_ntohl(s.addr) ^ broker_ip) & lan_mask) == 0 &&
            (void *)(eth + 1) <= end && eth->h_proto == bpf_htons(ETH_P_IP) &&
            !(eth->h_source[0] & 1) && !(eth->h_dest[0] & 1)) {
            next.ifindex = broker_ifindex;
            next.next_hop = s.addr;
            __builtin_memcpy(next.smac, eth->h_dest, 6);
            __builtin_memcpy(next.dmac, eth->h_source, 6);
        }
#endif
        // Keep the range for tracking. Go supplies replies on a route miss.
        c->unresolved++;
    }
    *w = next;
    if (s.slot == s.base + slots)
        cursor->slots = slots + 1;
}

#ifdef BROADCAST
#include "fanout.h"
#else
// Rotate the first candidate. One original frame can serve one endpoint.
// The Go mirror serves other matching ranges and failed route lookups.
static long select_waiter(__u32 i, struct scan *s)
{
    __u32 pos = i + s->rotation;
    if (pos >= s->slots)
        pos -= s->slots;
    __u32 index = s->base + pos;
    struct consumer *w = bpf_map_lookup_elem(&consumers, &index);
    if (!w || !w->port)
        return 0;
    if (delivery == POLLING && w->deadline <= s->now) {
        w->port = 0;
        return 0;
    }
    if (s->offset >= w->first && s->offset < w->limit &&
        w->ifindex && !s->chosen.port) {
        s->chosen = *w;
        s->slot = pos;
    }
    if (delivery == POLLING && s->offset + 1 >= w->limit)
        w->port = 0;
    else if (pos + 1 > s->used)
        s->used = pos + 1;
    return 0;
}

static __always_inline int forward_live(struct ethhdr *eth, struct iphdr *ip,
        struct udphdr *udp, struct mq_request *req, struct event *e,
        __u32 vpid, __u64 offset, struct counters *c, struct cursor *cursor)
{
    struct scan s = { .base = vpid * SLOTS, .offset = offset, .now = bpf_ktime_get_ns(),
                      .slots = cursor->slots, .rotation = cursor->rotation };
    if (s.slots > SLOTS)
        return XDP_DROP;
    if (s.rotation >= s.slots)
        s.rotation = 0;
    bpf_loop(s.slots, select_waiter, &s, 0);
    cursor->slots = s.used;
    cursor->rotation = s.slot + 1;
    struct consumer *w = &s.chosen;
    if (!w->port || ip->ihl != 5 || eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_DROP;

    __builtin_memcpy(eth->h_source, w->smac, 6);
    __builtin_memcpy(eth->h_dest, w->dmac, 6);
    ip->saddr = bpf_htonl(broker_ip);
    ip->daddr = w->addr;
    ip->ttl = 64;
    ip->tos = 0;
    ip->id = 0;
    ip->frag_off = bpf_htons(0x4000);
    ip->check = 0;
    __u32 sum = 0;
#pragma unroll
    for (int i = 0; i < 10; i++)
        sum += ((__u16 *)ip)[i];
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    ip->check = ~sum;
    udp->source = bpf_htons(9092);
    udp->dest = w->port;
    udp->check = 0; // optional for IPv4
    req->op = 4;
    req->partition = e->req.partition;
    req->wait_ms = 0;
    req->id = w->id;
    req->offset = e->req.offset;
    int action = bpf_redirect(w->ifindex, 0);
    if (action == XDP_REDIRECT) {
        e->sent_ip = w->addr;
        e->sent_port = w->port;
        e->sent_id = w->id;
        c->redirects++;
    }
    return action;
}
#endif
