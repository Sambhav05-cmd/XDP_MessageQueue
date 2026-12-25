# XDP-MQ architecture

Proposed design for the range-fetch broker. The current implementation is described in the [README](../README.md). The [push-based broker idea](push-mq-idea.md) is a separate future project.

## 1. Overall structure

Optimize live delivery for latency and historical delivery for throughput. XDP retains only metadata. Every admitted publish also sends a temporary copy of the message to userspace for logging, even when XDP forwards the original frame.

```text
                 Producers and consumers
                            |
                       NIC RX queues
                            |
                Stage 1 • parse and route
                            |
                         CPUMAP
               +------------+------------+
               |            |            |
             CPU 0        CPU 1        CPU 2
             Stage 2      Stage 2      Stage 2
               |            |            |
             Ring 0       Ring 1       Ring 2
               |            |            |
             Worker 0     Worker 1     Worker 2
               +------------+------------+
                            |
           Logs, poll management, replay and fanout

Optional future path: Stage 2 sends speculative live DATA via DEVMAP.
Only userspace sends producer ACKs, after successful disk sync.
Fetch requests go to userspace for range handling.
```

## 2. Virtual partitions and physical queues

A globally unique virtual partition ID (VPID) identifies an ordered log, offset sequence, retention bounds and subscriptions. Userspace maps topics to VPIDs and each VPID to an owner CPU and physical ingestion ring. A physical queue carries events for many VPIDs.

For example, 65,536 VPIDs can share eight owner CPUs, eight rings and eight ingestion workers. Start with owner index `vpid % worker_count` and translate the index to an available CPU ID. Store the actual placement in a BPF array. CPUs 0–7 would initially own VPIDs 0–7 respectively, with VPIDs 8 and 9 returning to CPUs 0 and 1.

Size the outer ring map at load time. This removes the existing coupling between virtual partition count, the 64-ring configuration and available CPUs. Physical resources remain bounded.

## 3. Two XDP stages

**Stage 1** runs on the NIC receive CPU. Validate Ethernet, IP, UDP and XMQ headers, extract the VPID, look up its owner and redirect through CPUMAP. Pass unrelated traffic to the normal stack.

**Stage 2** runs in the [CPUMAP program](https://docs.kernel.org/bpf/map_cpumap.html) on the owner CPU. All publishes for a VPID pass through the same processing queue. With exclusive ownership, only this program increments that partition's counter. No atomic increment is needed while that invariant holds. Broker order follows owner processing order. UDP can reorder or lose packets.

## 4. XMQ wire protocol

UDP carries a 32-byte header followed by a variable-length payload. Multibyte fields use network byte order.

```c
struct xmq_header {
    __u8   version;
    __u8   opcode;
    __be16 flags;
    __be32 vpid;
    __be32 client_id;
    __be32 request_id;
    __be64 offset;
    __be32 count;
    __be16 payload_len;
    __be16 timeout_ms;
} __attribute__((packed));
```

| Opcode | Operation | Sender |
|---|---|---|
| 1 | PUBLISH | Producer |
| 2 | FETCH | Consumer |
| 3 | ACK | Broker |
| 4 | DATA | Broker |
| 5 | BATCH | Broker |
| 6 | TIMEOUT | Broker |
| 7 | CANCEL | Consumer |
| 8 | ERROR | Broker |

Producers specify VPID, client ID and request ID. The broker assigns offsets. A producer retry sequence can be added independently. Consumers specify the starting offset, count and timeout. Validate range arithmetic and payload lengths before processing.

## 5. Publish path

1. Reserve an event on the owner's ring before assigning an offset. A full ring must not create an offset hole.
2. Allocate the next offset for the VPID.
3. Submit the payload, topic, partition, assigned offset, sender and request ID to the owner ring.
4. Userspace checks the offset and appends a checksummed record to the partition log.
5. After successful file sync, expose the message for replay, acknowledge the producer and serve pending consumers. Stop on storage or offset errors.

The current broker delivers only synced records. Direct XDP delivery would expose speculative messages that might disappear on restart. It remains a separate experiment and must never generate a producer ACK.

## 6. Range fetch and long polling

Userspace alone installs, replaces and removes subscription snapshots. XDP only reads them. Keep a bounded set per active VPID and handle overflow in userspace.

```c
struct subscriber {
    __u64 start;
    __u64 end_exclusive;
    __u64 deadline_ns;
    __u32 consumer_id;
    __u32 request_id;
    __be32 ip;
    __be16 port;
    __u8 mac[6];
};
```

A publish qualifies when `start <= offset && offset < end_exclusive && now < deadline_ns`. Use the same monotonic clock for deadlines. No per-message subscription cursor update is needed.

| Request | Next log offset | Delivery |
|---|---:|---|
| 102–106 | 102 | Forward 102–106 live and log every record. Offset 107 falls outside this request. |
| 500–599 | 1000 | Userspace reads consecutive records and sends MTU-sized batches. |
| 102–106 | 105 | Userspace sends 102–104 and registers 105–106 for live delivery. |

Reconcile records arriving during registration. Ensure the consumer can reorder and deduplicate overlapping batch and live responses and request missing offsets.

## 7. Storage

Use lazily allocated segmented circular logs in userspace. For 1,024 fixed-size records per segment, use `segment = offset >> 10` and `index = offset & 1023`. An indexed segment table gives constant-time access. Check retention bounds and segment identity before returning reused slots.

Track the oldest retained offset, the next contiguous unappended offset and the next offset to allocate. Records between the append and allocation frontiers are in flight. Live delivery may precede replay availability.

## 8. CPU affinity

Partition ownership controls offset allocation, matching and ingestion order. Pin ingestion workers to allowed logical CPUs. Affinity does not reserve cores. Benchmark shared versus separate CPUs for CPUMAP and ingestion workers.

Optional userspace delivery workers can use `hash(consumer_id) % worker_count` for batch replay, retransmission, rate limiting and fanout. One consumer can receive live data from multiple owner CPUs. Ordering is per VPID.

## 9. BPF maps

| Map | Type | Purpose |
|---|---|---|
| vp_routing | ARRAY | VPID to owner CPU, ring and generation |
| cpu_map | CPUMAP | Dispatch to the partition processor |
| vp_offsets | ARRAY | Single-writer next offset per VPID |
| active_polls | HASH | Active subscription snapshots |
| ingest_rings | ARRAY_OF_MAPS | Physical BPF ring buffers |
| tx_devices | DEVMAP | Egress devices |
| stats | PERCPU_ARRAY | Counters |

## 10. Caveats

1. **Egress.** The [secondary CPUMAP path](https://codebrowser.dev/linux/linux/kernel/bpf/cpumap.c.html) supports PASS, DROP and REDIRECT. Use DEVMAP redirect for transmission. Verify driver and kernel support on the target machine first.
2. **Fanout.** One ordinary redirect reuses one incoming frame. Independent consumer packets and a separate producer ACK require additional transmission work.
3. **Poll registration.** Replace complete snapshots, track request generations and reconcile the log and pending events after installation. Guard against stale cancellations and duplicate delivery.
4. **Overflow.** Monitor CPUMAP enqueue failures, ring reservation failures, redirect errors, dropped publishes and replay backlog. Define retry and deduplication behavior.
5. **ACK semantics.** Only userspace acknowledges a publish after successful disk sync.
6. **Migration.** Begin with static ownership. Before changing owners, gate arrivals, drain old work, transfer state, update the routing generation and resume. Prevent two writers during handoff.
7. **CPU cost.** CPUMAP adds cross-CPU transfers, queueing and kernel-thread work. Compare with direct XDP and atomic offset allocation.
8. **Line rate.** Measure sustained ingestion and delivery separately. Every message still reaches userspace. RX, CPUMAP, ring transport, log appends and TX capacity can each limit throughput. Replay must outpace incoming traffic for lagging consumers to catch up.

## 11. Implementation order

1. Define XMQ headers and protocol tests.
2. Implement VPID routing and two-stage CPUMAP processing.
3. Prove CPUMAP → DEVMAP transmission while submitting the same publish to a ring. Verify speculative DATA rewrites separately from durable userspace ACKs.
4. Add owner rings, offset allocation and segmented logs.
5. Implement range fetches and batch replay.
6. Add read-only XDP subscription matching, multi-consumer fallback and registration race tests.
7. Benchmark throughput, tail latency, loss and scaling under live, replay and mixed workloads.
