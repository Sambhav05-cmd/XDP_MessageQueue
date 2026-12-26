// Exercise the actual stage-2 functions without privileged kernel helpers.
#define BPF_NO_PRESERVE_ACCESS_INDEX
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
static void *lookup(void *, const __u32 *);
static int route(struct bpf_fib_lookup *);
static __u64 now;
#define bpf_map_lookup_elem(m, k) lookup(m, k)
#define bpf_loop(n, cb, arg, flags) do { for (__u32 j = 0; j < (n); j++) if (cb(j, arg)) break; } while (0)
#define bpf_fib_lookup(ctx, f, size, flags) route(f)
#define bpf_ktime_get_ns() now
#define bpf_redirect(index, flags) ((index) == 7 ? XDP_REDIRECT : XDP_DROP)
#include "../bpf/mq.c"
const volatile __u32 delivery = TEST_POLICY;
const volatile __u32 broker_ip = 0x0a000002;
const volatile __u32 broker_ifindex = 7;
static struct consumer slots[2*SLOTS];
static int calls, route_error;
static void *lookup(void *map, const __u32 *i)
{
    if (map == &consumers && *i < 2*SLOTS)
        return slots + *i;
    return 0;
}
static int route(struct bpf_fib_lookup *f)
{
    calls++;
    f->smac[0] = 2;
    f->dmac[0] = 4;
    f->ipv4_dst = bpf_htonl(0x0a0000fe);
    return route_error;
}
#define CHECK(cond) do { if (!(cond)) return __LINE__; } while (0)
int main(void)
{
    struct cursor cursor = { .next = 10 };
    struct counters stats = {};
    struct event fetch = { .ip = bpf_htonl(0x0a000003), .port = bpf_htons(4000) };
    struct mq_request r = { .op = 2, .offset = bpf_cpu_to_be64(8), .wait_ms = bpf_htons(1000),
                            .id = bpf_htonl(90), .payload = {0,0,0,4} };
    register_fetch(0, &r, &fetch, 1, &cursor, &stats);
    CHECK(cursor.slots == 1 && slots[SLOTS].limit == 12 && !slots[0].port);
    CHECK(slots[SLOTS].next_hop == bpf_htonl(0x0a0000fe));
    struct ethhdr eth = { .h_proto = bpf_htons(ETH_P_IP) };
    struct iphdr ip = { .version=4, .ihl=5, .protocol=17, .tot_len=bpf_htons(109) };
    struct udphdr udp = {};
    struct mq_request pub = { .op = 1, .payload = {42} };
    for (int i=10; i<12; i++) {
        struct event event = { .req = { .op=1, .partition=3, .offset=bpf_cpu_to_be64(i) } };
        CHECK(forward_live(&eth,&ip,&udp,&pub,&event,1,i,&stats,&cursor)==XDP_REDIRECT);
        CHECK(eth.h_dest[0]==4 && eth.h_source[0]==2 && ip.daddr==fetch.ip && udp.dest==fetch.port);
        CHECK(pub.id==r.id && pub.partition==3 && pub.op==4 && pub.payload[0]==42);
        CHECK(event.req.op==1 && event.sent_id==r.id && pub.offset==event.req.offset);
        __u32 sum=0;
        for (int j=0; j<10; j++) sum+=((__u16 *)&ip)[j];
        CHECK(((sum & 65535)+(sum>>16))==65535);
    }
    CHECK(calls==1 && stats.redirects==2);
    CHECK(cursor.slots==(TEST_POLICY==REGISTRY));
    cursor.next=12;
    r.offset=bpf_cpu_to_be64(12);
    r.wait_ms=0;
    register_fetch(0,&r,&fetch,1,&cursor,&stats);
    CHECK(cursor.slots==(TEST_POLICY==REGISTRY));
    CHECK(forward_live(&eth,&ip,&udp,&pub,&fetch,1,12,&stats,&cursor)==
          (TEST_POLICY==REGISTRY ? XDP_REDIRECT : XDP_DROP));
    r.wait_ms=bpf_htons(1);
    register_fetch(0,&r,&fetch,1,&cursor,&stats);
    now=2000000;
    CHECK(forward_live(&eth,&ip,&udp,&pub,&fetch,1,13,&stats,&cursor)==
          (TEST_POLICY==REGISTRY ? XDP_REDIRECT : XDP_DROP));
    route_error=1;
    register_fetch(0,&r,&fetch,1,&cursor,&stats);
    CHECK(forward_live(&eth,&ip,&udp,&pub,&fetch,1,14,&stats,&cursor)==XDP_DROP);
    CHECK(stats.unresolved==1);
    return 0;
}
