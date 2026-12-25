# XDP-MQ implementation and durable ACKs

Yes, your concern is correct. If XDP sends an ACK immediately after inserting a message into the ring buffer, a broker crash could destroy an event that the producer believes was successfully stored.

**I've implemented the revised architecture with durable userspace ACKs, two-stage XDP, CPU ownership, and one ring buffer per owner CPU.**

The code builds and passes both userspace and kernel tests.

# 1. Implemented architecture

```
                     PRODUCER
                         │
                         ▼
                        NIC
                         │
            ┌────────────┼────────────┐
            ▼            ▼            ▼
          RX CPU 0     RX CPU 1     RX CPU 2
            │            │            │
            └────────────┼────────────┘
                         ▼
             ┌───────────────────────┐
             │     XDP STAGE 1       │
             │                       │
             │ Parse packet          │
             │ Identify VPID         │
             │ Lookup owner CPU      │
             │ CPUMAP redirect       │
             └───────────┬───────────┘
                         │
           ┌─────────────┼─────────────┐
           ▼             ▼             ▼
         CPU 0         CPU 1         CPU 2
      ┌─────────┐   ┌─────────┐   ┌─────────┐
      │ XDP S2  │   │ XDP S2  │   │ XDP S2  │
      │         │   │         │   │         │
      │Reserve  │   │Reserve  │   │Reserve  │
      │Offset++ │   │Offset++ │   │Offset++ │
      │Submit   │   │Submit   │   │Submit   │
      └────┬────┘   └────┬────┘   └────┬────┘
           ▼             ▼             ▼
        Ring 0        Ring 1        Ring 2
           │             │             │
═══════════╪═════════════╪═════════════╪══════════
 KERNEL    │             │             │
 USERSPACE │             │             │
═══════════╪═════════════╪═════════════╪══════════
           ▼             ▼             ▼
       Worker 0      Worker 1      Worker 2
           │             │             │
           └─────────────┼─────────────┘
                         ▼
                  Append to disk
                         │
                         ▼
                      fsync()
                         │
                  Successful sync
                         │
             ┌───────────┴───────────┐
             ▼                       ▼
        Producer ACK           Consumer DATA
```

Both producer acknowledgment and consumer visibility happen after successful disk synchronization.

# 2. Code structure

These are the files I changed or added.

```
XDP_MQ/
│
├── bpf/
│   └── mq.c                 Two-stage XDP
│
├── cmd/mqd/
│   ├── main.go              Startup, CPU ownership, workers
│   ├── control.go           Configuration and monitoring
│   ├── partition.go         Publish, fetch and ACK handling
│   ├── storage.go           NEW — Disk persistence and recovery
│   │
│   ├── partition_test.go    XDP and partition tests
│   ├── control_test.go      Client integration tests
│   └── storage_test.go      NEW — Durability and recovery tests
│
├── docs/
│   └── xdp-mq-architecture.md
│
├── mq.json                  Broker configuration
├── mq.py                    Existing Python client
├── README.md                Updated documentation
│
└── data/                    Created at runtime
    ├── topic-0-part-0.log
    ├── topic-0-part-1.log
    ├── topic-0-part-2.log
    └── ...
```

## 3. Kernel implementation

### [bpf/mq.c](../bpf/mq.c)

There are now two XDP entry points.

```c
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
```

They share packet parsing and validation logic.

### Stage 1 — `ingest()`

Runs on whichever CPU receives the packet.

```c
__u32 *owner = bpf_map_lookup_elem(&owners, &p);

if (!owner)
    return XDP_DROP;

if (!on_owner)
    return bpf_redirect_map(&targets, *owner, XDP_DROP);
```

It determines the VPID and redirects the packet to its designated owner CPU.

### Stage 2 — `dispatch()`

Runs on the owner CPU.

```c
struct event *e =
    bpf_ringbuf_reserve(ring, sizeof(*e), 0);

if (!e) {
    c->full++;
    return XDP_DROP;
}
```

Once reservation succeeds, it assigns the offset.

```c
if (req->op == 1) {
    __u64 next = cursor->next++;
    e->req.offset = bpf_cpu_to_be64(next);
}

bpf_ringbuf_submit(e, 0);
return XDP_DROP;
```

There is no atomic increment and no producer ACK in XDP.

`XDP_DROP` here means that the original network packet has been consumed after its contents were copied into the ring.

### BPF maps implemented

| Map | Type | Purpose |
|---|---|---|
| `topics` | ARRAY | Topic to VPID range |
| `owners` | ARRAY | VPID to CPU |
| `targets` | CPUMAP | CPU redirection |
| `offsets` | ARRAY | Next offset per VPID |
| `queues` | ARRAY_OF_MAPS | CPU to ring buffer |
| `stats` | PERCPU_ARRAY | Traffic and failure counters |

I also implemented 64-byte spacing between partition offset counters to reduce false sharing.

```c
struct cursor {
    __u64 next, padding[7];
};
```

# 4. Userspace implementation

### [main.go](../cmd/mqd/main.go)

This handles initialization and worker creation.

During startup, the broker performs these steps:

1. Read configuration.
2. Discover available CPUs.
3. Load the BPF maps and programs.
4. Assign VPIDs to CPUs.
5. Open and recover partition logs.
6. Initialize XDP offsets from recovered records.
7. Create one ring buffer per owner CPU.
8. Start one pinned worker per owner CPU.
9. Attach XDP to the interface.

For example, with eight partitions and two configured CPUs:

```json
{
  "partitions": [4, 4],
  "cpus": [2, 3]
}
```

Ownership becomes:

| VPID | Topic | Partition | CPU | Ring |
|---:|---:|---:|---:|---|
| 0 | 0 | 0 | 2 | Ring 2 |
| 1 | 0 | 1 | 3 | Ring 3 |
| 2 | 0 | 2 | 2 | Ring 2 |
| 3 | 0 | 3 | 3 | Ring 3 |
| 4 | 1 | 0 | 2 | Ring 2 |
| 5 | 1 | 1 | 3 | Ring 3 |
| 6 | 1 | 2 | 2 | Ring 2 |
| 7 | 1 | 3 | 3 | Ring 3 |

Each worker maintains a map of the partitions it owns.

```go
type partitionID struct {
    topic, number byte
}

type shard map[partitionID]*partition
```

This allows multiple logical partitions to share one physical ingestion ring.

# 5. Disk persistence and ACK handling

### [storage.go](../cmd/mqd/storage.go)

This is a new file implementing persistent append-only logs.

Each partition has a separate disk file.

Each record occupies 76 bytes.

```
┌────────────┬───────────────────────┬──────────┐
│   Offset   │        Payload        │  CRC32   │
│  8 bytes   │       64 bytes        │ 4 bytes  │
└────────────┴───────────────────────┴──────────┘
```

The checksum helps detect incomplete or corrupted records during recovery.

The critical persistence logic is:

```go
n, err := p.disk.Write(r[:])
if err != nil {
    return err
}

if n != len(r) {
    return io.ErrShortWrite
}

return p.disk.Sync()
```

Calling `Write()` alone is insufficient because the data could still be sitting in the operating system's page cache.

`Sync()` requests that the filesystem commit it to persistent storage.

### [partition.go](../cmd/mqd/partition.go)

The publish path now follows this ordering:

```go
if err := p.persist(f); err != nil {
    return err
}

p.log = append(p.log, message(f[17:]))
p.reply(k, 3, tail)
```

The broker checks the assigned offset, persists the record, synchronizes it, updates its in-memory replay cache and sends the ACK.

Pending consumers are then served.

If persistence fails, the broker stops processing without acknowledging that publish. This prevents subsequent records from creating an offset gap.

# 6. What happens during a crash?

Suppose the partition currently contains 100 durable messages.

```
Disk: [0][1][2] ... [98][99]

XDP next_offset = 100
```

A new message arrives.

| Crash point | ACK sent? | Recovery |
|---|---|---|
| Before ring reservation | No | Producer can retry |
| After offset assignment | No | Recover from disk |
| While waiting in ring | No | Producer can retry |
| During disk write | No | Incomplete trailing record is removed |
| After successful sync, before ACK | No | Message survives, retry may duplicate |
| After ACK | Yes | Message survives a process crash |

On restart, the broker scans each partition log, verifies checksums and reconstructs its offset sequence.

```
Recovered disk log:

[0][1][2] ... [98][99][100]
                         │
                         ▼
              XDP next_offset = 101
```

It also refuses to start if it encounters a corrupt complete record, instead of silently discarding potentially acknowledged messages.

**The remaining delivery issue is duplicate handling.** A crash after disk synchronization but before the producer receives its ACK can cause the producer to retry an already stored message. Producer deduplication is still needed for idempotent publishing.

# 7. What I tested

I compiled the code and ran the kernel tests inside a two-CPU Linux 6.8 virtual machine because the host restricted BPF map creation.

| Test | Result |
|---|---|
| BPF compilation | Passed |
| Go broker compilation | Passed |
| BPF kernel verifier | Passed |
| Cross-CPU CPUMAP redirection | Passed |
| Secondary XDP execution | Passed |
| Multiple partitions sharing one ring | Passed |
| Independent offset assignment | Passed |
| Disk persistence and recovery | Passed |
| Failed sync prevents ACK | Passed |
| Short write prevents ACK | Passed |
| Partial record recovery | Passed |
| Corrupt record detection | Passed |
| Python client integration | Passed |
| Go race detector | Passed |
| Go vet | Passed |

I haven't benchmarked it against a physical NIC or performed a physical power-loss test.

# 8. Have I completed all the coding?

**The revised ingestion architecture and durable ACK implementation are complete.** Some additional features from our broader MQ design remain.

| Feature | Status |
|---|---|
| Two-stage XDP | ✅ Implemented |
| VPID-to-CPU mapping | ✅ Implemented |
| Single-owner offset assignment | ✅ Implemented |
| One ring per owner CPU | ✅ Implemented |
| CPU-pinned workers | ✅ Implemented |
| Persistent partition logs | ✅ Implemented |
| Userspace durable ACK | ✅ Implemented |
| Crash recovery | ✅ Implemented |
| Consumer fetch and long polling | ✅ Implemented |
| Hot partition detection | ✅ Implemented |
| Live partition migration | Pending |
| Direct XDP consumer forwarding | Deferred |
| Batched disk synchronization | Pending |
| Producer deduplication | Pending |
| Log segmentation and retention | Pending |
| Replication | Pending |

I deliberately kept ownership static during execution. The previous load balancer now reports recommended placements because moving a worker independently could violate the new ownership guarantees.

I also deferred direct XDP consumer forwarding because that would let consumers observe messages before persistence completes.

# 9. How to run

Configure your actual interface and IP address in [mq.json](../mq.json).

```bash
make
make test
sudo ./mqd -config mq.json
```

Publish from another machine:

```bash
python3 mq.py produce 192.0.2.10 \
    --topic 0 --message hello --count 3
```

Consume using the partition returned by the producer:

```bash
python3 mq.py consume 192.0.2.10 \
    --topic 0 --partition 2 --offset 0 --count 3
```

Restarting the broker with the same data directory preserves the messages.

---

**My recommendation for the next optimization is group commit.** Currently, every publish performs an individual `fsync()`. This is a straightforward durability implementation, but it could become our biggest throughput bottleneck.

We could instead accumulate a batch of messages, perform one synchronization per affected log, and acknowledge every successfully synchronized message together. That would preserve the durability guarantee while amortizing disk synchronization costs.

# Appendix — Custom MQ header

Each UDP datagram carries an 81-byte application frame. Requests and replies use the same 17-byte header and fixed 64-byte payload. Multi-byte integers use network byte order.

| Byte range | Field | Meaning |
|---|---|---|
| 0 | op or status | Publish 1, fetch 2, ACK 3, DATA 4, empty 5, beyond tail 6, busy 7, benchmark probe 8 |
| 1 | partition | Topic-local partition for fetches and replies |
| 2–3 | wait_ms | Fetch wait time in milliseconds |
| 4–7 | id | Request ID echoed in the reply |
| 8–15 | offset | Requested fetch offset or broker-assigned publish offset in the ACK |
| 16 | topic | Topic ID |
| 17–80 | payload | Fixed 64-byte message area |

For publishes, XDP selects the partition from the UDP flow. The broker derives the VPID from the topic base and local partition. The VPID and owner CPU stay internal.

See [C layout](../bpf/mq.c#L68), [Python packing](../mq.py#L9), and [Go frame and reply handling](../cmd/mqd/partition.go#L9).
