# Server-side fetch latency

Measure a successful FETCH of an already available event on two physical hosts.
Both variants use the same stage-1 parser, CPUMAP handoff and owner CPU.
Each uses topic 0, partition 0 and 1,024 deterministic 64-byte records in memory.
Only the interface, local IP and optional CPU list come from the broker configuration.
The benchmark does not open the broker log or accept publishes.

| Path | Work after CPUMAP | Stop timestamp |
|---|---|---|
| xdp | Stage 2 looks up the payload in an array, builds a DATA reply in place, swaps endpoints and requests same-interface redirection | Immediately after the redirect helper returns in stage 2 |
| go | Stage 2 submits a ring event, the pinned Go worker serves its in-memory log and sends UDP | Entry to the TCX egress hook on the broker interface |

Stage 1 reads the monotonic clock before parsing. It saves the timestamp in a
shared hash keyed by client IPv4 address, UDP port, topic, partition, request ID
and offset. Repeated reads of the same offset have different IDs. Both paths
store the elapsed nanoseconds in that entry. CSV order is arbitrary.

These measurements include CPUMAP queueing, scheduling and instrumentation.
They exclude final NIC transmission and network transit. The XDP timestamp
records the decision to redirect. The driver can still drop the packet.
The direct path uses a zero IPv4 UDP checksum. Go uses the normal UDP stack.
The separate client RTT includes network and Python overhead. Neither server
measurement is a CPU-only profiler or a measurement of publish durability.

## Run

Use a trusted, quiet test LAN with a second machine and no other broker or XDP
program on the test interface. Ensure UDP replies route out through that same
interface. Stop the normal broker before starting. The examples use generic
XDP for Wi-Fi. For a native XDP device with redirect and transmit support,
omit `-generic` from **both** runs. The Go path needs TCX egress support.

1. Build on the broker and start the first path from the `pull/` directory.

   ```sh
   make bench
   sudo ./mqd -bench xdp -generic -config mq.json > xdp.csv
   ```

2. Wait for the ready message. On the other host, run from the `pull/`
   directory with Python 3. Only `mq.py` and `benchmarks/fetch.py` are needed.

   ```sh
   python3 benchmarks/fetch.py 192.168.1.13
   ```

3. After the client finishes, press Ctrl+C on the broker to detach and
   export samples. Start the second path.

   ```sh
   sudo ./mqd -bench go -generic -config mq.json > go.csv
   ```

4. Repeat the same client command once. Stop the broker with Ctrl+C.
   Only compare runs with all replies verified on the client.

   ```sh
   python3 benchmarks/compare.py xdp.csv go.csv
   ```

The client sends one request at a time, checks the returned ID, topic,
partition, offset and payload, and reports timeouts without retrying.
Use the same `--warmup 100 --count 10000` defaults or pass matching values
to both client runs and the comparison. The sum cannot exceed 65,536.
Use a fresh broker process per run. Entries remain until exit, and a duplicate
key or a full map drops the request. An elapsed time of zero marks an
unfinished request. Comparison rejects missing, duplicate and incomplete
samples, mixed attachment modes and mismatched clients. A ratio above one
means the Go median was higher. Repeat in alternating order to check variance.

## Verification

`make test` includes object layout checks, client and analysis tests, and
kernel tests that skip when BPF permissions are unavailable. To require the
kernel checks without attaching to a live interface, run from the `pull/` directory.

```sh
make bench
go test -c -o ./mqd.test ./cmd/mqd
(cd cmd/mqd && sudo env REQUIRE_BPF=1 ../../mqd.test -test.v -test.run TestLatency)
```
