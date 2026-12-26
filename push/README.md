# Push queue

One queue, competing consumers, one chosen recipient per publish. There are
no topics, partitions, FETCH requests or ordering guarantees. XDP assigns
the offset on the receiving CPU. Go owns the journal and pending list.

## Try a lost ACK

On the broker, change the device and address to match the test interface.
Use a separate consumer and producer terminal on another host on the LAN.
Only the standard-library [client](client.py) is needed there.

```sh
cd push
make
sudo ./pushd -interface wlo1 -ip 192.168.1.13 -generic -retry sticky -interval 2s
```

On the client host, run from `push/` and wait for the registration message.

```sh
python3 client.py consume 192.168.1.13 --id 1 --skip-first-ack
```

In the producer terminal run:

```sh
python3 client.py produce 192.168.1.13 --message hello --count 3
```

The consumer commits each new offset to SQLite and deliberately withholds
the ACK for attempt 1. On retry it recognizes the same offset and ACKs the
current attempt. Look for `duplicate` in the consumer terminal and
`unacked=0` at the broker. Omit `--skip-first-ack` for normal use.

For reassignment, stop the broker with Ctrl+C, start it with
`-retry rebalance`, keep consumer 1 running, and add consumer 2.

```sh
python3 client.py consume 192.168.1.13 --id 2
```

Publish again after both consumers register. UDP 9093 must be reachable.
The broker defaults to native XDP. Use `-generic` on devices without native
support. Do not attach over another running broker. The sample has no
authentication. Use only trusted bounded traffic.

## Delivery and recovery

* Registration uses a stable positive 32-bit consumer ID. The Python client
  refreshes every four seconds. The broker retains up to 256 active IDs for
  15 seconds after their last heartbeat. Allow the old endpoint to expire
  before reusing its ID from another port. Routes refresh at registration.
* The [XDP handler](bpf/push.c) reserves a shared ring event before assigning
  an ID. A shared round-robin cursor selects an active consumer. For a usable
  cached FIB route, XDP rewrites the IPv4 UDP packet and redirects it. The
  original payload, chosen ID, endpoint and producer correlation ID go to Go.
  A missing route uses UDP from Go. With no consumer, the record waits in
  the pending list. Consumer ACKs enter through the same ring.
* The offset is `local_counter * 10 + CPU_ID`. Only this counter is CPU-local.
  Each counter advances by `ceil(possible_CPUs / 10)`. On 16 CPUs the stride
  is 2, so CPU 0 produces 10, 30, 50 and CPU 10 produces 20, 40, 60 on a
  fresh queue. The journal reserves 2^32 steps per CPU before attaching.
  Restarting skips unused IDs. Restart before exhausting the reservation.
  Gaps are expected. The last digit alone does not identify CPUs above 9.
* [Queue storage](cmd/pushd/queue.go) uses an append-only, checksummed journal
  (`-queue data/queue.wal`). Enqueue records contain payload, policy, initial
  consumer and attempt. Assignments and ACKs are durable transitions.
  Completion leaves the permanent history intact. On restart the broker
  reconstructs only outstanding work in a doubly linked list and an offset
  index. It truncates an incomplete final write and rejects checksum errors.
  A single writer serializes ACK removal and periodic scans. A valid ACK
  matches offset, consumer ID, endpoint and current attempt. Removal is O(1).
  A late ACK for a superseded attempt is ignored. Scans are O(pending).
* `sticky` waits for the original consumer ID, even across restarts. Keep
  that consumer's SQLite file with it. The inbox primary key makes its
  insertion idempotent. This gives at-most-once insertion in that database.
  Delivery can repeat. External side effects need their own idempotency.
* `rebalance` rotates outstanding work among active consumers, preferring a
  different one when possible. It retries until acknowledged and permits
  duplicate processing across consumers. The policy is stored per message.
  Changing the CLI policy affects newly enqueued messages.
* The producer receives acceptance only after journal sync. Direct XDP
  delivery can precede that sync. A crash in that window can leave a
  delivered but unaccepted event. A producer timeout is ambiguous and
  republishing creates a new ID. A full ring drops ingress and increments
  `ring_drops`. UDP delivery and consumer availability are not guaranteed.
  No journal compaction or retention limit is implemented. Keep the queue
  and consumer inboxes paired when resetting an experiment.

All packets are 88 bytes in network byte order (`!4sB3xIIQ64s`). The fields
are magic XPQ1, operation, serial, consumer ID, offset and 64 payload bytes.
Serial correlates publishes and acceptance, or identifies the delivery attempt
on DATA and ACK. Operations 1–6 are PUBLISH, REGISTER, ACCEPTED, DATA, ACK and
REGISTERED.

## Verification

`make test` from this folder includes a host-side XDP harness with simulated
kernel helpers. To require the kernel verifier and non-live packet test:

```sh
make
go test -c -o pushd.test ./cmd/pushd
(cd cmd/pushd && sudo env REQUIRE_BPF=1 ../../pushd.test -test.v -test.run TestPushKernel)
```
