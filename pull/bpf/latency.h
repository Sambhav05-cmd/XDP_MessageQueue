// Included only in latency.o. One bounded run per load.
#define RECORDS 1024
const volatile __u32 direct;
struct sample_key {
    __u64 offset;
    __u32 id, addr;
    __u16 port;
    __u8 topic, partition;
    __u32 reserved;
};
struct timing {
    __u64 start, elapsed;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct sample_key);
    __type(value, struct timing);
} samples SEC(".maps");

struct record_data { __u8 payload[64]; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RECORDS);
    __type(key, __u32);
    __type(value, struct record_data);
} records SEC(".maps");
const volatile __u32 output_ifindex;

static __always_inline struct sample_key sample_key(struct mq_request *r, __be32 addr, __be16 port)
{
    return (struct sample_key){
        .offset = bpf_be64_to_cpu(r->offset), .id = bpf_ntohl(r->id),
        .addr = bpf_ntohl(addr), .port = bpf_ntohs(port),
        .topic = r->topic, .partition = r->partition,
    };
}

static __always_inline int forward_record(struct ethhdr *eth, struct iphdr *ip,
        struct udphdr *udp, struct mq_request *req, struct sample_key *key)
{
    __u32 index = key->offset;
    struct record_data *row = bpf_map_lookup_elem(&records, &index);
    if (!row)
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
    // IPv4 header checksum survives the swap. Disable optional IPv4 UDP checksum.
    udp->check = 0;
    req->op = 4;
    __builtin_memcpy(req->payload, row->payload, sizeof(req->payload));
    // CPUMAP stage 2 redirects to the same interface.
    int action = bpf_redirect(output_ifindex, 0);
    __u64 end = bpf_ktime_get_ns();
    struct timing *t = bpf_map_lookup_elem(&samples, key);
    if (action == XDP_REDIRECT && t && !t->elapsed)
        t->elapsed = end - t->start;
    return action;
}

SEC("tcx/egress")
int reply_time(struct __sk_buff *skb)
{
    __u64 end = bpf_ktime_get_ns();
    void *limit = (void *)(long)skb->data_end;
    struct hdr_cursor cur = { .pos = (void *)(long)skb->data };
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    if (parse_ethhdr(&cur, limit, &eth) != bpf_htons(ETH_P_IP) ||
        parse_iphdr(&cur, limit, &ip) != IPPROTO_UDP ||
        ip->version != 4 || bpf_ntohl(ip->saddr) != broker_ip ||
        (ip->frag_off & bpf_htons(0x3fff)) ||
        parse_udphdr(&cur, limit, &udp) != sizeof(struct mq_request) ||
        udp->source != bpf_htons(9092))
        return -1;
    struct mq_request *req = cur.pos;
    if ((void *)(req + 1) <= limit && req->op == 4) {
        struct sample_key key = sample_key(req, ip->daddr, udp->dest);
        struct timing *t = bpf_map_lookup_elem(&samples, &key);
        if (t && !t->elapsed)
            t->elapsed = end - t->start;
    }
    return -1; // TCX_NEXT
}
