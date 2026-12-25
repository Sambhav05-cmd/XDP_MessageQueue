# XDP-MQ

Multi-topic, disk-backed partitioned log with UDP publish and long-poll fetch.
The protocol is custom and does not implement Kafka wire compatibility.
The build uses the lab's vmlinux.h and parse_helpers.h directly.

## Run on an isolated Linux test network

Use Linux with secondary CPUMAP XDP support (tested on 6.8) and a native XDP interface.
Install Go 1.24, Clang with a BPF backend, libbpf headers, make and Python 3.
Run from the project root. Edit `mq.json` to use the broker's ingress interface
and its local IPv4 address. Use a test interface without an existing XDP program.

```sh
make
make test
sudo ./mqd -config mq.json
```

Wait for `ready mode=broker`. Stop with Ctrl-C. The positional invocation
`sudo ./mqd eth0 192.0.2.10 2 3` still works with static placement.
The loopback client test exercises the Go partition logic. Kernel tests use synthetic live XDP frames and skip on EPERM. Require the kernel tests without attaching to a NIC with

```sh
go test -c -o ./mqd.test ./cmd/mqd
(cd cmd/mqd && sudo env REQUIRE_BPF=1 ../../mqd.test -test.v -test.run 'TestRun|TestBenchmarkPackets')
```

On a **second host**, send traffic through the ingress NIC. Local traffic
to the broker's own IP usually travels over loopback.

```sh
python3 mq.py produce 192.0.2.10 --topic 0 --message hello --count 3
# Substitute the partition and first offset printed by produce.
python3 mq.py consume 192.0.2.10 --topic 0 --partition 2 --offset 0 --count 3
```

For a consumer-first demo set `"partitions": [1]` before starting a fresh
broker. Run the following in separate client terminals within 30 seconds.

```sh
python3 mq.py consume 192.0.2.10 --wait-ms 30000
python3 mq.py produce 192.0.2.10 --message hello
```

Consume stops at the first empty poll or after the requested record count.
A publish timeout is ambiguous. Check the log before retrying.

## Partition configuration

- `partitions` lists positive counts in topic ID order, up to 64 total.
  The sample [4, 4] gives topic 0 VPIDs 0–3 and topic 1 VPIDs 4–7.
- Optional `"cpus": [2, 3]` restricts reader placement to two allowed
  logical CPUs. Omit it to use the process affinity mask. More VPIDs
  than CPUs are supported. Initial placement is round robin.
- `interval_ms` sets the sampling period (100–3600000, default 2000).
  XDP counts valid requests per VPID across RX CPUs, including requests
  lost to ring reservation failures. Logs report interval rates and
  `ring_full` counts.
- `hot_pps` reports hot partitions and suggested placements. Owners stay
  fixed until restart. Moving just a reader would violate CPU ownership.
- `data_dir` defaults to `data` under the working directory. Use a stable
  path on persistent storage with an existing parent. Keep topic IDs
  and partition numbering stable when reusing logs.

## Benchmarks

Change `mode` in mq.json and restart the daemon for each XDP variant.
Use a fresh data directory for a clean run. Use the same client host for these commands.

| Broker mode | Client command | Measurement |
| --- | --- | --- |
| broker | `python3 mq.py poll 192.0.2.10 --count 1000 --gap-ms 2` | Publish send to consumer DATA receipt, in microseconds |
| echo | `python3 mq.py echo 192.0.2.10 --count 1000` | XDP_TX round trip, in microseconds |
| drop | `python3 mq.py drop 192.0.2.10 --count 100000` | Sender rate and broker ingress counters |

Poll runs on a quiet topic with separate producer and consumer sockets.
A warmup append discovers the partition. Each iteration sends a tail
fetch, waits the gap outside the timer, then publishes and verifies DATA
and ACK. There is no poll registration handshake, so a delayed fetch
can measure replay. Failures abort the run. Both latency tests include
client overhead and report p50/p95/p99. Echo swaps MAC addresses, IPv4
addresses and UDP ports on the same interface. It requires XDP_TX support.
It measures a network baseline, not one-way forwarding to a third host.

Drop and echo only accept probe opcode 8. Both run the parser, topic lookup,
flow hash and per-CPU counters in bpf/mq.c and bypass the rings and Go log.
Use the Python sender for smoke tests. For a line-rate test use a calibrated
packet generator with untagged Ethernet, plain IPv4, UDP destination 9092,
a nonzero source port other than 9092 and payload hex 08 followed by 80
zero bytes (topic 0). Vary source ports for multiple flows. Compare
steady-state `ingress_pps` with generator TX and NIC drop counters over the
same interval. For echo also count returned probes at the generator.
A 123-byte frame plus 4 bytes FCS, 8 preamble/SFD and 12 interframe gap
uses 147 wire bytes. At 10 Gb/s the ceiling is about 8.50 Mpps.
Report loss and mode alongside throughput. Drop throughput excludes
storage, replies and consumer delivery.

## Ownership and ordering

In broker mode [ingest](bpf/mq.c) selects a topic-local partition by
hashing the IPv4 UDP flow for publishes or reading the requested partition
for fetches. The topic base plus that partition gives a VPID. The owners
map selects an allowed CPU. All requests pass through CPUMAP, including
arrivals on the owner CPU.

The secondary XDP program (`dispatch`) validates the owner and reserves
space in its 1 MiB ring before advancing the VPID's next publish offset.
Fetch offsets come from the client. Order follows owner processing order.
CPUMAP overflow and ring exhaustion can drop requests before admission.
One [pinned worker](cmd/mqd/main.go) drains each active CPU ring and
dispatches events by topic and local partition. It serves all replies via UDP.

## Persistence and ACKs

[Storage](cmd/mqd/storage.go) locks each topic-N-part-M.log file. Each
76-byte record holds an 8-byte offset, 64-byte payload and 4-byte CRC32.
On startup the broker verifies offsets and checksums, truncates a partial
final record, and fails on a corrupt full record. It rebuilds the in-memory
replay cache and seeds XDP offsets before attaching. It also syncs directory
entries so newly created logs can be found after a crash.

[Publish handling](cmd/mqd/partition.go) verifies the assigned offset,
appends the record and calls File.Sync before serving the record or sending
status 3. A gap, write failure or sync failure stops the broker without an
ACK for that publish. Syncing every record limits throughput and can delay
other partitions on that CPU. A crash or lost reply can leave a durable
record without an observed ACK. Retrying can duplicate it.

## Protocol

Send exactly 81 bytes to UDP port 9092 in network byte order.

| Bytes | Field |
| --- | --- |
| 0 | Publish 1 or fetch 2 |
| 1 | Partition for fetch |
| 2–3 | Fetch wait in milliseconds, starting at worker processing |
| 4–7 | Request ID |
| 8–15 | Zero-based fetch offset |
| 16 | Topic ID for publish and fetch, echoed in replies |
| 17–80 | Fixed 64-byte payload, zero-pad unused bytes |

Replies use the same layout and echo the request ID. Status 3 acknowledges
a disk-synced append with its partition and offset. Status 4 returns a record.
At the tail, fetch waits for an append or returns 5 on timeout. Zero wait
returns immediately. Beyond the tail, status 6 reports the current tail.
Status 7 means all 256 poll slots are busy. Reusing a pending fetch ID
from the same endpoint on that partition replaces the poll. Consumers
track their own offsets and can replay by fetching an earlier offset.

## Limits

Use only trusted, bounded test traffic. XDP consumes matching unfragmented
IPv4 UDP requests before normal socket validation. There is no checksum
verification, authentication, retention limit or replication. The entire log must fit
in memory and on disk. Restarting clears pending polls. Full rings and invalid requests can cause silent loss.
Retrying a publish can append a duplicate. Group coordination, committed
offsets, retransmission and dead-letter queues are outside this first version.
