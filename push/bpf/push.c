#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "parse_helpers.h"

#define MAGIC 0x58505131 // XPQ1
#define PUBLISH 1
#define REGISTER 2
#define DATA 4
#define ACK 5

const volatile __u32 broker_ip, broker_ifindex;
const volatile __u64 stride, ceiling;

struct wire {
    __be32 magic;
    __u8 op, pad[3];
    __be32 serial, consumer; // producer correlation ID or delivery attempt
    __be64 offset;
    __u8 payload[64];
} __attribute__((packed));

struct event {
    __be32 ip;
    __be16 port;
    __u8 direct, pad;
    struct wire msg;
    __be32 selected_ip;
    __be16 selected_port;
    __u8 smac[6], dmac[6];
} __attribute__((packed));

struct route {
    __u64 expires;
    __u32 consumer, ifindex;
    __be32 ip;
    __be16 port;
    __u8 smac[6], dmac[6];
    __u8 pad[6];
};
_Static_assert(sizeof(struct route)==40 && sizeof(struct event)==114, "push ABI");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 23);
} events SEC(".maps");

#define ARRAY(name, kind, value_type) struct { \
    __uint(type, kind); __uint(max_entries, 1); \
    __type(key, __u32); __type(value, value_type); \
} name SEC(".maps")
ARRAY(sequence, BPF_MAP_TYPE_PERCPU_ARRAY, __u64);
ARRAY(peer_count, BPF_MAP_TYPE_ARRAY, __u32);
ARRAY(turn, BPF_MAP_TYPE_ARRAY, __u64);
ARRAY(dropped, BPF_MAP_TYPE_ARRAY, __u64);

// Hash replacement publishes a complete immutable route to readers.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct route);
} peers SEC(".maps");

static __always_inline int deliver(struct ethhdr *eth, struct iphdr *ip,
        struct udphdr *udp, struct wire *msg, struct event *e, struct route *r)
{
    __builtin_memcpy(eth->h_source, r->smac, 6);
    __builtin_memcpy(eth->h_dest, r->dmac, 6);
    ip->saddr = bpf_htonl(broker_ip);
    ip->daddr = r->ip;
    ip->ttl = 64;
    ip->tos = 0;
    ip->id = 0;
    ip->frag_off = bpf_htons(0x4000);
    ip->check = 0;
    __u32 sum = 0;
#pragma unroll
    for (int i = 0; i < 10; i++)
        sum += ((__u16 *)ip)[i];
    sum = (sum & 65535) + (sum >> 16);
    sum = (sum & 65535) + (sum >> 16);
    ip->check = ~sum;
    udp->source = bpf_htons(9093);
    udp->dest = r->port;
    udp->check = 0; // IPv4
    msg->op = DATA;
    msg->serial = bpf_htonl(1);
    msg->consumer = e->msg.consumer;
    msg->offset = e->msg.offset;
    return bpf_redirect(r->ifindex, 0);
}

SEC("xdp")
int push_ingress(struct xdp_md *ctx)
{
    void *end = (void *)(long)ctx->data_end;
    struct hdr_cursor cur = { .pos = (void *)(long)ctx->data };
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    if (parse_ethhdr(&cur,end,&eth) != bpf_htons(ETH_P_IP) ||
        parse_iphdr(&cur,end,&ip) != IPPROTO_UDP || ip->version != 4 ||
        ip->daddr != bpf_htonl(broker_ip) || (ip->frag_off & bpf_htons(0x3fff)) ||
        parse_udphdr(&cur,end,&udp) != sizeof(struct wire) ||
        udp->dest != bpf_htons(9093))
        return XDP_PASS;
    struct wire *msg = cur.pos;
    if ((void *)(msg+1)>end || msg->magic != bpf_htonl(MAGIC) || !udp->source ||
        bpf_ntohs(ip->tot_len) != ip->ihl*4 + 8 + sizeof(*msg))
        return XDP_DROP;
    if (msg->op != PUBLISH && !((msg->op == REGISTER || msg->op == ACK) && msg->consumer))
        return XDP_DROP;
    __u32 zero = 0;
    struct event *e = bpf_ringbuf_reserve(&events,sizeof(*e),0);
    if (!e) {
        __u64 *loss = bpf_map_lookup_elem(&dropped,&zero);
        if (loss) __sync_fetch_and_add(loss,1);
        return XDP_DROP;
    }
    __builtin_memset(e,0,sizeof(*e));
    e->ip = ip->saddr;
    e->port = udp->source;
    __builtin_memcpy(&e->msg,msg,sizeof(*msg));
    int action = XDP_DROP;
    if (msg->op == REGISTER) {
        struct bpf_fib_lookup f = {
            .family=2, .l4_protocol=IPPROTO_UDP, .ifindex=broker_ifindex,
            .ipv4_src=ip->daddr, .ipv4_dst=ip->saddr,
            .sport=udp->dest, .dport=udp->source, .tot_len=28+sizeof(*msg),
        };
        if (!bpf_fib_lookup(ctx,&f,sizeof(f),BPF_FIB_LOOKUP_OUTPUT) &&
            f.ifindex == broker_ifindex && !f.h_vlan_proto) {
            __builtin_memcpy(e->smac,f.smac,6);
            __builtin_memcpy(e->dmac,f.dmac,6);
        }
    } else if (msg->op == PUBLISH) {
        __u64 *local = bpf_map_lookup_elem(&sequence,&zero);
        if (!local || *local >= ceiling) {
            bpf_ringbuf_discard(e,0);
            return XDP_DROP;
        }
        // CPU-local sequence is the only per-CPU state. The reserved range
        // and stride prevent CPUs 0 and 10 from issuing the same offset.
        __u64 n = *local;
        *local = n + stride;
        e->msg.offset = bpf_cpu_to_be64(n*10 + bpf_get_smp_processor_id());
        e->msg.consumer = 0;
        __u32 *size = bpf_map_lookup_elem(&peer_count,&zero);
        __u64 *rr = bpf_map_lookup_elem(&turn,&zero);
        __u32 count = size ? *size : 0;
        if (count && count <= 256 && rr) {
            __u32 index = __sync_fetch_and_add(rr,1) % count;
            struct route *r = bpf_map_lookup_elem(&peers,&index);
            if (r && r->expires > bpf_ktime_get_ns()) {
                e->msg.consumer = bpf_htonl(r->consumer);
                e->selected_ip = r->ip;
                e->selected_port = r->port;
                if (r->ifindex && ip->ihl == 5 && eth->h_proto == bpf_htons(ETH_P_IP)) {
                    action = deliver(eth,ip,udp,msg,e,r);
                    e->direct = action == XDP_REDIRECT;
                }
            }
        }
    }
    // Reserve before assigning the ID. A returning ACK follows this record.
    bpf_ringbuf_submit(e,0);
    return action;
}
char LICENSE[] SEC("license") = "GPL";
