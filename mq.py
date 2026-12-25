"""UDP client and bounded probes for XDP-MQ on an isolated test network."""
import argparse
import math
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["produce", "consume", "poll", "echo", "drop"])
    parser.add_argument("host")
    parser.add_argument("--port", type=int, default=9092)
    parser.add_argument("--topic", type=int, default=0)
    parser.add_argument("--partition", type=int, default=0)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--wait-ms", type=int, default=1000)
    parser.add_argument("--gap-ms", type=float, default=2)
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--message", default="hello")
    a = parser.parse_args()
    if not (0 <= a.topic < 64 and 0 <= a.partition < 64 and
            0 <= a.offset < 2**64 and 0 <= a.wait_ms <= 65535 and
            0 < a.count < 2**32 and 0 <= a.gap_ms < 1000 and len(a.message.encode()) <= 64):
        parser.error("invalid field range or message exceeds 64 bytes")
    with connect(a.host, a.port) as sock:
        if a.action not in ("produce", "consume"):
            return benchmark(a, sock)
        for i in range(1, a.count + 1):
            if a.action == "produce":
                sock.send(WIRE.pack(1, 0, 0, i, 0, a.topic, a.message.encode()))
                part, offset = ack(sock, i, a.topic)
                print(f"topic={a.topic} partition={part} offset={offset}", flush=True)
            else:
                sock.send(WIRE.pack(2, a.partition, a.wait_ms, i, a.offset, a.topic, b""))
                status, part, offset, payload = receive(sock, i, a.topic, 2+a.wait_ms/1000)
                if status == 5:
                    print(f"empty offset={offset}")
                    return
                if status != 4 or part != a.partition or offset != a.offset:
                    raise ValueError(f"fetch status={status} partition={part} offset={offset}")
                print(f"topic={a.topic} partition={part} offset={offset}", payload.rstrip(bytes(1)), flush=True)
                a.offset += 1


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, struct.error) as exc:
        sys.exit(f"mq: {exc}")
