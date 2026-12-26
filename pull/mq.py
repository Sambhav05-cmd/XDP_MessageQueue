"""UDP client and bounded probes for XDP-MQ on an isolated test network."""
import argparse
import http.client
import json
import math
import secrets
import socket
import struct
import sys
import time

WIRE = struct.Struct("!BBHIQB64s")


def connect(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((host, port))
    return sock


def receive(sock, expected, topic, timeout=2):
    end = time.monotonic() + timeout
    while True:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("reply deadline exceeded")
        sock.settimeout(remaining)
        data = sock.recv(2048)
        if len(data) != WIRE.size:
            continue
        status, part, _, ident, offset, actual, payload = WIRE.unpack(data)
        if ident == expected and actual == topic:
            return status, part, offset, payload


def ack(sock, ident, topic):
    status, part, offset, _ = receive(sock, ident, topic)
    if status != 3:
        raise ValueError(f"unexpected publish status {status}")
    return part, offset


def benchmark(args, sock):
    samples = []
    if args.action == "drop":
        data = WIRE.pack(8, 0, 0, 1, 0, args.topic, b"")
        start = time.perf_counter()
        for _ in range(args.count):
            sock.send(data)
        print(f"sent={args.count} sender_pps={args.count/(time.perf_counter()-start):.0f}")
        return
    with connect(args.host, args.port) as consumer:
        if args.action == "poll":
            sock.send(WIRE.pack(1, 0, 0, 0, 0, args.topic, b"warmup"))
            part, offset = ack(sock, 0, args.topic)
        for i in range(1, args.count + 1):
            if args.action == "poll":
                consumer.send(WIRE.pack(2, part, 1000, i, offset+1, args.topic, b""))
                time.sleep(args.gap_ms / 1000)
                pub = WIRE.pack(1, 0, 0, i, 0, args.topic, str(i).encode())
                start = time.perf_counter_ns()
                sock.send(pub)
                reply = receive(consumer, i, args.topic)
                elapsed = time.perf_counter_ns() - start
                if reply != (4, part, offset+1, pub[17:]) or ack(sock, i, args.topic) != (part, offset+1):
                    raise ValueError(f"poll sample {i} failed, use a quiet topic")
                offset += 1
            else:
                probe = WIRE.pack(8, 0, 0, i, 0, args.topic, b"")
                start = time.perf_counter_ns()
                sock.send(probe)
                try:
                    reply = receive(sock, i, args.topic)
                except TimeoutError:
                    continue
                elapsed = time.perf_counter_ns() - start
                if reply != (8, 0, 0, probe[17:]):
                    raise ValueError("invalid echo")
            samples.append(elapsed / 1000)
    if not samples:
        raise TimeoutError("no completed samples")
    samples.sort()
    print(f"received={len(samples)}/{args.count}", *(
        f"p{p}_us={samples[math.ceil(len(samples)*p/100)-1]:.2f}" for p in (50, 95, 99)
    ))


def position(a, next_offset=None):
    path = f"/position?topic={a.topic}&partition={a.partition}&consumer={a.consumer_id}"
    if next_offset is not None:
        path += f"&next={next_offset}"
    # Direct XDP DATA can beat the journal sync. Retry a temporarily ahead commit.
    deadline = time.monotonic() + 5
    while True:
        conn = http.client.HTTPConnection(a.host, a.port, timeout=6)
        try:
            conn.request("GET" if next_offset is None else "POST", path)
            response = conn.getresponse()
            body = response.read()
        finally:
            conn.close()
        if response.status == 200:
            return json.loads(body)
        if response.status != 425 or not a.auto_commit or time.monotonic() >= deadline:
            raise ValueError(body.decode(errors="replace").strip())
        time.sleep(.05)


def consume(a, sock):
    offset = a.offset
    ident = 0
    retries = 0
    size = a.batch_size or (1 if a.follow else min(a.count, 1024))
    while a.follow or offset - a.offset < a.count:
        ident = (ident + 1) % 2**32
        count = size if a.follow else min(size, a.count - (offset - a.offset))
        first, limit = offset, offset + count
        if limit >= 2**64:
            raise ValueError("fetch range overflows offset")
        buffered = {}
        timeout = 30 if a.subscribe else 2 + a.wait_ms / 1000
        deadline = time.monotonic() + timeout
        try:
            sock.send(WIRE.pack(2, a.partition, a.wait_ms, ident, first, a.topic,
                                struct.pack("!II", count if count > 1 else 0, a.consumer_id or 0)))
            while offset < limit:
                status, part, actual, payload = receive(sock, ident, a.topic,
                                                        deadline - time.monotonic())
                if status not in (4, 5) or part != a.partition or not first <= actual < limit:
                    raise ValueError(f"fetch status={status} partition={part} offset={actual}")
                if actual < offset or (a.subscribe and status == 5):
                    continue
                # A live XDP reply can overtake replay from Go. Commit only a
                # contiguous prefix, and never advance on a duplicate or gap.
                if status == 4:
                    buffered[actual] = payload
                else:
                    buffered.setdefault(actual, None)
                while offset in buffered and buffered[offset] is not None:
                    data = buffered.pop(offset)
                    print(f"topic={a.topic} partition={part} offset={offset}", data.rstrip(bytes(1)), flush=True)
                    offset += 1
                    retries = 0
                    deadline = time.monotonic() + timeout
                if offset in buffered:
                    break
        except (TimeoutError, socket.timeout):
            if not (a.follow or a.subscribe) and retries >= 3:
                raise
            retries += 1
            print(f"mq: timeout, retrying offset={offset}", file=sys.stderr, flush=True)
        if a.auto_commit and offset > first:
            position(a, offset)
        if offset in buffered and not a.follow:
            print(f"empty offset={offset}")
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["produce", "consume", "commit", "position", "poll", "echo", "drop"])
    parser.add_argument("host")
    parser.add_argument("--port", type=int, default=9092)
    parser.add_argument("--topic", type=int, default=0)
    parser.add_argument("--partition", type=int, default=0)
    parser.add_argument("--offset", type=int, help="first record to fetch, or next record for commit")
    parser.add_argument("--consumer-id", type=int, help="stable positive uint32 for durable pull progress")
    parser.add_argument("--auto-commit", action="store_true", help="commit after printing contiguous records")
    parser.add_argument("--wait-ms", type=int, default=1000)
    parser.add_argument("--gap-ms", type=float, default=2)
    parser.add_argument("--subscribe", action="store_true",
                        help="registry only: send zero-wait FETCH and keep listening for pushes")
    parser.add_argument("--batch-size", type=int,
                        help="records per FETCH (1..1024, defaults to count capped at 1024 or 1 for follow)")
    limit = parser.add_mutually_exclusive_group()
    limit.add_argument("--count", type=int, default=1)
    limit.add_argument("--follow", action="store_true",
                       help="consume continuously, retrying empty polls and timeouts until Ctrl+C")
    parser.add_argument("--retries", type=int, default=0,
                        help="broadcast producer only: retry with the same publish token (0..5)")
    parser.add_argument("--message", default="hello")
    a = parser.parse_args()
    if not 0 <= a.retries <= 5 or (a.retries and a.action != "produce"):
        parser.error("--retries requires produce and a value from 0 to 5")
    if a.consumer_id is not None and (not 0 < a.consumer_id < 2**32 or
                                      a.action not in ("consume", "commit", "position")):
        parser.error("--consumer-id requires consume, commit or position and a positive uint32")
    if a.action in ("commit", "position") and not a.consumer_id:
        parser.error("supply --consumer-id")
    if a.action == "commit" and a.offset is None:
        parser.error("commit requires --offset NEXT")
    if a.auto_commit and (a.action != "consume" or not a.consumer_id):
        parser.error("--auto-commit requires consume with --consumer-id")
    resume = a.action == "consume" and a.consumer_id and a.offset is None
    if a.offset is None:
        a.offset = 0
    if a.subscribe:
        if a.action != "consume":
            parser.error("--subscribe requires consume")
        a.wait_ms = 0
    if a.batch_size is not None and (a.action != "consume" or not 1 <= a.batch_size <= 1024):
        parser.error("--batch-size requires consume and a value from 1 to 1024")
    if a.follow and (a.action != "consume" or (a.wait_ms <= 0 and not a.subscribe)):
        parser.error("--follow requires consume and a positive --wait-ms")
    if not (0 <= a.topic < 64 and 0 <= a.partition < 64 and
            0 <= a.offset < 2**64 and 0 <= a.wait_ms <= 65535 and
            0 < a.count < 2**32 and 0 <= a.gap_ms < 1000 and len(a.message.encode()) <= 64):
        parser.error("invalid field range or message exceeds 64 bytes")
    if a.action in ("commit", "position"):
        pos = position(a, a.offset if a.action == "commit" else None)
        print(f"requested_next={pos['requested_next']} committed_next={pos['committed_next']}")
        return
    if resume:
        a.offset = position(a)["committed_next"]
    with connect(a.host, a.port) as sock:
        if a.action == "consume":
            try:
                return consume(a, sock)
            except KeyboardInterrupt:
                if not (a.follow or a.subscribe):
                    raise
                return
        if a.action != "produce":
            return benchmark(a, sock)
        for i in range(1, a.count + 1):
            token = (secrets.randbits(64) or 1) if a.retries else 0
            packet = WIRE.pack(9 if a.retries else 1, 0, 0, i, token, a.topic, a.message.encode())
            for attempt in range(a.retries + 1):
                sock.send(packet)
                try:
                    part, offset = ack(sock, i, a.topic)
                    break
                except (TimeoutError, socket.timeout):
                    if attempt == a.retries:
                        raise TimeoutError(f"publish {i}/{a.count}: ACK timed out, acceptance unknown")
                    print(f"retrying publish {i}/{a.count}", file=sys.stderr)
            print(f"topic={a.topic} partition={part} offset={offset}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, struct.error, http.client.HTTPException) as exc:
        sys.exit(f"mq: {exc}")
