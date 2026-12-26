# Broadcast pull experiment

One publish can satisfy several outstanding FETCHes on the same interface,
including different UDP ports on one client machine. This version shares the
pull broker's storage, range matching, replay, ACKs and commit protocol.
It uses its own `broadcast/data/` directory. Push behavior is unchanged.

## Build and run

Use a trusted, quiet LAN with a Linux broker and a second host. Stop other
XDP-MQ processes on the broker interface. Check the IPv4 address with
`ip -br -4 addr` and edit `mq.json` if the supplied `wlo1` or
`192.168.1.13` has changed. Keep one topic and one partition for the test.

From the checkout root on the broker:

```sh
cd broadcast
make test
sudo ./broadcastd -config mq.json
```

Wait for `ready mode=broker`. On the second host, run the following from
the checkout root. Only the standard-library script `broadcast/check.py`
is needed there.

```sh
python3 broadcast/check.py 192.168.1.13 --consumers 3
```

The script publishes one warm-up record to find the next offset and warm
the neighbour cache. It starts three independent UDP sockets, sends a
separate FETCH from each, waits 400 ms and publishes one random 64-byte
record. It checks request IDs, identical offsets, payloads and a short
duplicate-detection window. Each run appends two records. Ctrl+C stops the broker.

**Check the broker counters too.** For three resolved routes, expect
`batches` to increase by 1 and `kernel_copies` by 3. The cumulative
`clone_errors` and `missing` should stay at zero. The ordinary pull
`xdp_redirects` counter measures a different path. A successful client test
alone can include Go fallback or historical replay. If the kernel counters
stay flat, inspect the FETCH logs and `fib_cached` and `fib_miss` counts.
Run a second test to exercise the eight-copy limit:

```sh
python3 broadcast/check.py 192.168.1.13 --consumers 10
```

With all routes resolved, eight copies go through TC and two through Go.
Use the existing `pull/mq.py` for normal reads and commits. Named consumers
need distinct IDs and access to both TCP and UDP 9092. The checker uses UDP only.

## How the copies work

Linux [DEVMAP broadcast](https://docs.kernel.org/bpf/map_devmap.html)
selects interfaces. Each consumer here needs its own request ID and UDP
destination, even on the same interface. The stage-2 XDP program selects up
to eight eligible endpoints in rotating order, snapshots their cached routes,
and gives Go the list of selected recipients in the original publish event.
A marked XDP_PASS frame hands the snapshot key to TCX ingress.
[The TC program](bpf/fanout.h) rewrites each Ethernet, IPv4, UDP and DATA
header and calls [bpf_clone_redirect](https://docs.ebpf.io/linux/helper-function/bpf_clone_redirect/)
for each recipient. It removes the snapshot and consumes the original frame.
This is application-level broadcast via separate unicast packets. No LAN-wide
broadcast or multicast group is required.

This version uses generic XDP, CPUMAP and TCX ingress. The fast path handles
plain Ethernet and unfragmented IPv4 with no options. Go covers unresolved
routes, additional consumers and historical reads. Like the pull fast path,
live data may arrive before log sync. A missing handoff, failed clone or UDP
loss after selection requires consumer retry. The bounded handoff map holds
8,192 snapshots. The test script intentionally avoids retries.

## Optional kernel load test

`make test` runs packet simulations, a TCP-independent UDP checker test,
and Go fallback tests. To require kernel program loading without attaching
to any interface, run from `broadcast/`:

```sh
go test -c -o broadcast.test ../pull/cmd/mqd
sudo env BROADCAST_OBJECT="$PWD/broadcast.o" REQUIRE_BPF=1 ./broadcast.test -test.v -test.run '^TestBroadcast'
```
