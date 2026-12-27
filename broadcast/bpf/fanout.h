// Opcode 9 carries a fresh random token in the unused publish offset.
// The owner serializes admission before advancing the partition cursor.
struct publish_key {
    __be64 token;
    __be32 ip, id;
    __be16 port;
    __u16 vpid;
    __u32 reserved;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct publish_key);
    __type(value, __u64);
} admitted SEC(".maps");

static __always_inline int admit(struct event *e, __u32 vpid, __u64 next)
{
    struct publish_key k = { .token=e->req.offset, .ip=e->ip, .id=e->req.id,
                             .port=e->port, .vpid=vpid };
    if (!k.token)
        return -1;
    __u64 *prior = bpf_map_lookup_elem(&admitted,&k);
    if (prior) {
        e->req.offset = bpf_cpu_to_be64(*prior);
        return 0;
    }
    if (bpf_map_update_elem(&admitted,&k,&next,BPF_NOEXIST))
        return -1;
    e->req.op = 1;
    return 1;
}

// One immutable handoff per live publish. TC must not re-read consumer
// slots: another FETCH could replace them before this packet reaches TC.
struct ticket {
    __be64 offset;
    __be32 nonce;
    __u8 topic, partition;
    __u16 pad;
};
struct destination {
    struct recipient peer;
    __u8 smac[6], dmac[6];
};
struct batch {
    __u32 count;
    struct destination to[FANOUT];
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct ticket);
    __type(value, struct batch);
} handoffs SEC(".maps");

struct totals {
    __u64 batches, copies, failed, missing;
    __u64 publishes, owner, queued, duplicates;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct totals);
} fanout_stats SEC(".maps");

struct matching {
    __u64 now, offset;
    __u32 base, slots, rotation, used, next;
    struct batch batch;
};

static long find_receivers(__u32 i, struct matching *m)
{
    __u32 pos = i + m->rotation;
    if (pos >= m->slots)
        pos -= m->slots;
    __u32 index = m->base + pos;
    struct consumer *w = bpf_map_lookup_elem(&consumers, &index);
    if (!w || !w->port)
        return 0;
    if (delivery == POLLING && w->deadline <= m->now) {
        w->port = 0;
        return 0;
    }
    __u32 n = m->batch.count;
    if (m->offset >= w->first && m->offset < w->limit &&
        w->ifindex && w->ifindex == broker_ifindex && n < FANOUT) {
        struct destination *d = &m->batch.to[n];
        d->peer.ip = w->addr;
        d->peer.port = w->port;
        d->peer.id = w->id;
        __builtin_memcpy(d->smac, w->smac, 6);
        __builtin_memcpy(d->dmac, w->dmac, 6);
        m->batch.count = n + 1;
        m->next = pos + 1;
    }
    if (delivery == POLLING && m->offset + 1 >= w->limit)
        w->port = 0;
    else if (pos + 1 > m->used)
        m->used = pos + 1;
    return 0;
}

#define HANDOFF 0xfe
static __always_inline int forward_live(struct ethhdr *eth, struct iphdr *ip,
        struct udphdr *udp, struct mq_request *req, struct event *e,
        __u32 vpid, __u64 offset, struct counters *c, struct cursor *cursor)
{
    struct matching m = { .base = vpid*SLOTS, .now = bpf_ktime_get_ns(),
        .offset = offset, .slots = cursor->slots, .rotation = cursor->rotation };
    if (m.slots > SLOTS)
        return XDP_DROP;
    if (m.rotation >= m.slots)
        m.rotation = 0;
    bpf_loop(m.slots, find_receivers, &m, 0);
    cursor->slots = m.used;
    cursor->rotation = m.next;
    if (!m.batch.count || ip->ihl != 5 || eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_DROP; // Go handles every recipient.
    struct ticket k = { .offset = e->req.offset, .nonce = bpf_get_prandom_u32(),
                        .topic = req->topic, .partition = e->req.partition };
    if (bpf_map_update_elem(&handoffs, &k, &m.batch, BPF_NOEXIST))
        return XDP_DROP;
#pragma unroll
    for (int i = 0; i < FANOUT; i++)
        e->sent[i] = m.batch.to[i].peer;
    req->op = HANDOFF;
    req->id = k.nonce;
    req->offset = k.offset;
    req->partition = k.partition;
    return XDP_PASS;
}

// Ethernet + plain IPv4 + UDP + the 17-byte MQ prefix. Payload stays in skb.
struct headers {
    struct ethhdr eth;
    struct iphdr ip;
    struct udphdr udp;
    __u8 op, partition;
    __be16 wait;
    __be32 id;
    __be64 offset;
    __u8 topic;
} __attribute__((packed));
_Static_assert(sizeof(struct headers)==59 && sizeof(struct event)==167, "broadcast ABI");

static __always_inline void address_copy(struct headers *h, struct destination *d)
{
    __builtin_memcpy(h->eth.h_source, d->smac, 6);
    __builtin_memcpy(h->eth.h_dest, d->dmac, 6);
    h->ip.saddr = bpf_htonl(broker_ip);
    h->ip.daddr = d->peer.ip;
    h->ip.ttl = 64;
    h->ip.tos = 0;
    h->ip.id = 0;
    h->ip.frag_off = bpf_htons(0x4000);
    h->ip.check = 0;
    __u32 sum = 0;
#pragma unroll
    for (int i = 0; i < 20; i += 2) {
        __u16 word;
        __builtin_memcpy(&word, (char *)h + 14 + i, 2);
        sum += word;
    }
    sum = (sum & 65535) + (sum >> 16);
    sum = (sum & 65535) + (sum >> 16);
    h->ip.check = ~sum;
    h->udp.source = bpf_htons(9092);
    h->udp.dest = d->peer.port;
    h->udp.check = 0;
    h->op = 4;
    h->id = d->peer.id;
    h->wait = 0;
}

SEC("tcx/ingress")
int replicate(struct __sk_buff *skb)
{
    struct headers h;
    if (skb->len != 123 || bpf_skb_load_bytes(skb,0,&h,sizeof(h)) ||
        h.eth.h_proto != bpf_htons(ETH_P_IP) || h.ip.ihl != 5 || h.ip.version != 4 ||
        h.ip.protocol != IPPROTO_UDP || h.ip.daddr != bpf_htonl(broker_ip) ||
        h.udp.dest != bpf_htons(9092) || h.op != HANDOFF)
        return -1; // TCX_NEXT
    struct ticket k = { .offset=h.offset, .nonce=h.id, .topic=h.topic, .partition=h.partition };
    __u32 zero = 0;
    struct totals *stats = bpf_map_lookup_elem(&fanout_stats,&zero);
    if (!stats)
        return 2;
    struct batch *b = bpf_map_lookup_elem(&handoffs,&k);
    if (!b) {
        stats->missing++;
        return 2;
    }
    stats->batches++;
#pragma unroll
    for (int i = 0; i < FANOUT; i++) {
        if (i >= b->count)
            break;
        address_copy(&h,&b->to[i]);
        if (bpf_skb_store_bytes(skb,0,&h,sizeof(h),BPF_F_INVALIDATE_HASH) ||
            bpf_clone_redirect(skb,broker_ifindex,0))
            stats->failed++;
        else
            stats->copies++;
    }
    bpf_map_delete_elem(&handoffs,&k);
    return 2; // TCX_DROP: consume the original after cloning.
}
