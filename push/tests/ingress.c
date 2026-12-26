// Run the actual XDP entry point on a host packet, replacing kernel helpers only.
#define BPF_NO_PRESERVE_ACCESS_INDEX
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
static void *lookup(void *,const __u32 *);
static void *reserve_event(void);
static unsigned int cpu, submitted, full;
#define bpf_map_lookup_elem(m,k) lookup(m,k)
#define bpf_ringbuf_reserve(m,n,f) reserve_event()
#define bpf_ringbuf_submit(e,f) submitted++
#define bpf_ringbuf_discard(e,f) ((void)0)
#define bpf_get_smp_processor_id() cpu
#define bpf_ktime_get_ns() 1
#define bpf_redirect(index,flags) ((index)==2 ? XDP_REDIRECT : XDP_DROP)
#define bpf_fib_lookup(ctx,params,size,flags) 1
#include "../bpf/push.c"
const volatile __u32 broker_ip=0x0a000002, broker_ifindex=2;
const volatile __u64 stride=2, ceiling=100;
static struct event last;
static struct route routes[2];
static __u64 counters[16], rr, losses;
static __u32 size;
static void *reserve_event(void){ return full ? 0 : &last; }
static void *lookup(void *m,const __u32 *k)
{
    if(m==&sequence) return counters+cpu;
    if(m==&turn) return &rr;
    if(m==&peer_count) return &size;
    if(m==&dropped) return &losses;
    if(m==&peers && *k<2) return routes+*k;
    return 0;
}

static __u8 pkt[130];
static int run(__u8 op)
{
    __builtin_memset(pkt,0,sizeof(pkt));
    pkt[12]=8; pkt[14]=0x45; pkt[17]=116; pkt[23]=17;
    pkt[26]=10; pkt[29]=1; pkt[30]=10; pkt[33]=2;
    pkt[34]=0x0b; pkt[35]=0xb8; pkt[36]=0x23; pkt[37]=0x85; pkt[39]=96;
    __builtin_memcpy(pkt+42,"XPQ1",4);
    pkt[46]=op; pkt[53]=91; pkt[57]=7; pkt[66]=42;
    struct xdp_md ctx={.data=(unsigned long)pkt,.data_end=(unsigned long)(pkt+sizeof(pkt))};
    return push_ingress(&ctx);
}
#define CHECK(x) do { if(!(x)) return __LINE__; } while(0)
int main(void)
{
    CHECK(run(REGISTER)==XDP_DROP && last.msg.op==REGISTER);
    CHECK(run(PUBLISH)==XDP_DROP && last.msg.consumer==0 && !last.direct);
    size=2;
    for (int i=0;i<2;i++) {
        routes[i]=(struct route){.expires=5,.consumer=7+i,.ifindex=2,
            .ip=bpf_htonl(0x0a000003+i),.port=bpf_htons(4000+i),.smac={2},.dmac={4}};
    }
    for (int i=0;i<4;i++){
        cpu=i%2 ? 10 : 0;
        CHECK(run(PUBLISH)==XDP_REDIRECT && last.direct);
        CHECK(pkt[46]==DATA && pkt[53]==1 && pkt[57]==7+i%2 && pkt[66]==42);
        CHECK(pkt[33]==3+i%2 && pkt[29]==2 && pkt[0]==4 && pkt[6]==2);
        CHECK(last.msg.op==PUBLISH && bpf_ntohl(last.msg.serial)==91 && last.msg.payload[0]==42);
        CHECK(last.ip==bpf_htonl(0x0a000001) && last.selected_ip==routes[i%2].ip);
        CHECK(bpf_be64_to_cpu(last.msg.offset)==(i%2 ? 10+20*(i/2) : 20+20*(i/2)));
        __u32 sum=0;
        for(int k=14;k<34;k+=2)sum+=pkt[k]*256+pkt[k+1];
        CHECK((sum&65535)+(sum>>16)==65535);
    }
    CHECK(run(ACK)==XDP_DROP && last.msg.op==ACK && submitted==7);
    full=1;
    CHECK(run(PUBLISH)==XDP_DROP && losses==1 && submitted==7 && counters[10]==4);
    return 0;
}
