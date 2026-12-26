// Test both BPF stages with packet bytes, regular memory and mock skb helpers.
#define BPF_NO_PRESERVE_ACCESS_INDEX
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
static void *lookup(void *,const void *);
static int put(void *,const void *,const void *);
static int clone_packet(void);
static __u8 packet[123], copies[8][123];
static int ncopy, present;
#define bpf_map_lookup_elem(m,k) lookup(m,k)
#define bpf_map_update_elem(m,k,v,f) put(m,k,v)
#define bpf_map_delete_elem(m,k) (present=0)
#define bpf_loop(n,cb,arg,flags) do {for (__u32 j=0;j<(n);j++) if(cb(j,arg))break;}while(0)
#define bpf_ktime_get_ns() 5
#define bpf_get_prandom_u32() 123
#define bpf_skb_load_bytes(s,o,p,n) (__builtin_memcpy(p,packet,n),0)
#define bpf_skb_store_bytes(s,o,p,n,f) (__builtin_memcpy(packet,p,n),0)
#define bpf_clone_redirect(s,i,f) clone_packet()
#include "../bpf/broadcast.c"
const volatile __u32 delivery = POLLING;
const volatile __u32 broker_ip = 0x0a000002;
const volatile __u32 broker_ifindex = 7;
static struct consumer slots[SLOTS];
static struct totals total;
static struct batch saved;
static struct ticket token;
static void *lookup(void *m,const void *k){
    if(m==&consumers && *(__u32 *)k<SLOTS)return &slots[*(__u32 *)k];
    if(m==&fanout_stats)return &total;
    if(m==&handoffs && present && !__builtin_memcmp(&token,k,sizeof(token)))return &saved;
    return 0;
}
static int put(void *m,const void *k,const void *v){
    if(m!=&handoffs||present)return -1;
    __builtin_memcpy(&token,k,sizeof(token));
    __builtin_memcpy(&saved,v,sizeof(saved));
    present=1;
    return 0;
}
static int clone_packet(void){
    if(ncopy>=8)return -1;
    __builtin_memcpy(copies[ncopy++],packet,sizeof(packet));
    return 0;
}
#define CHECK(x) do {if(!(x))return __LINE__;}while(0)
int main(void){
    struct __sk_buff skb={.len=sizeof(packet)};
    CHECK(replicate(&skb)==-1);
    for(int n=2;n<=10;n++){
        ncopy=0;
        for(int i=0;i<n+3;i++)
            slots[i]=(struct consumer){.first=7,.limit=8,.deadline=10,.addr=bpf_htonl(0x0a000003),
              .id=bpf_htonl(100+i),.port=bpf_htons(4000+i),.ifindex=7,.smac={2},.dmac={4}};
        slots[n].deadline=1;
        slots[n+1].first=8;
        slots[n+2].ifindex=0;
        struct cursor cursor={.slots=n+3};
        struct event e={.req={.op=1,.offset=bpf_cpu_to_be64(7)}};
        struct headers *h=(void *)packet;
        *h=(struct headers){.eth.h_proto=bpf_htons(ETH_P_IP),.ip={.version=4,.ihl=5,.tot_len=bpf_htons(109),
          .protocol=17,.daddr=bpf_htonl(broker_ip)},.udp={.dest=bpf_htons(9092),.len=bpf_htons(89)},.op=1};
        packet[59]=42;
        CHECK(forward_live((void *)packet,(void *)(packet+14),(void *)(packet+34),
            (void *)(packet+42),&e,0,7,0,&cursor)==XDP_PASS);
        CHECK(present && e.req.op==1 && h->op==HANDOFF);
        __builtin_memset(slots,0,sizeof(slots)); // TC reads the saved snapshot
        CHECK(replicate(&skb)==2 && !present && ncopy==(n<8?n:8));
        for(int i=0;i<ncopy;i++){
            struct headers *out=(void *)copies[i];
            CHECK(out->op==4 && out->offset==e.req.offset && copies[i][59]==42);
            CHECK(out->udp.dest==bpf_htons(4000+i) && out->id==bpf_htonl(100+i));
            CHECK(out->udp.dest==e.sent[i].port && out->id==e.sent[i].id);
            __u32 sum=0;
            for(int j=14;j<34;j+=2)sum+=copies[i][j]*256+copies[i][j+1];
            CHECK((sum&65535)+(sum>>16)==65535);
        }
    }
    CHECK(total.batches==9 && total.copies==51 && !total.failed);
    return 0;
}
