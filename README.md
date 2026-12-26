# XDP message queues

Three Linux broker variants share the Go module and the kernel headers under
`lab/bpf/`. Run each broker from its own directory. Use a trusted test LAN,
a dedicated ingress interface and a second machine for traffic. Run one XDP
broker at a time on the interface.

| Implementation | Directory | How work reaches the consumer |
| --- | --- | --- |
| Partitioned pull | [pull](pull/README.md) | FETCH by topic, partition and offset. Select `polling`, `registry` or `userspace` in [mq.json](pull/mq.json). |
| Broadcast pull | [broadcast](broadcast/README.md) | XDP selects matching consumers and TCX clones up to eight live replies on one interface. |
| Fetch latency comparison | [pull/benchmarks](pull/benchmarks/README.md) | Direct XDP replies and Go replies timed at TC egress |
| Competing-consumer push | [push](push/README.md) | One unpartitioned queue. XDP selects a consumer. The broker retries unacknowledged offsets with `sticky` or `rebalance`. |

## Build and test

Requires Linux, Go 1.24+, Clang with a BPF backend, libbpf headers, Make,
Python 3 and the existing `lab/bpf/vmlinux.h` and `lab/bpf/parse_helpers.h`.
Check that the nested lab checkout is present.

```sh
make           # build all three variants
make test      # C packet tests, Go race tests, Python tests
make bench     # build the pull latency benchmark
```

Use `make pull`, `make broadcast` or `make push` to build just one. Kernel tests skip when
BPF permissions are unavailable. See each implementation's README for
privileged tests.

The former root-level broker is now in `pull/`. Its config uses `../data`
so existing logs stay in place. Start it with `cd pull` followed by
`sudo ./mqd -config mq.json`. Push uses UDP 9093 and a separate journal in
`push/data/`. The two clients and storage formats are independent.
