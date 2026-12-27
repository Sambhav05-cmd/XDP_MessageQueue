"""Exercise live fan-out from one remote host. Use a quiet single-partition broker."""
import argparse
import contextlib
import os
import select
import socket
import struct
import time

WIRE = struct.Struct("!BBHIQB64s")


def endpoint(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    sock.connect((host, port))
    return sock


def publish(sock, ident, payload):
    token = int.from_bytes(os.urandom(8), "big") or 1
    packet = WIRE.pack(9, 0, 0, ident, token, 0, payload)
    for attempt in range(4):
        sock.send(packet)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            sock.settimeout(max(.001, deadline - time.monotonic()))
            try:
                status, part, _, rid, offset, topic, _ = WIRE.unpack(sock.recv(2048))
            except socket.timeout:
                break
            if rid != ident:
                continue
            if (status, part, topic) != (3, 0, 0):
                raise ValueError("unexpected ACK or wrong partition")
            return offset
        if attempt < 3:
            print(f"retrying publish id={ident}", flush=True)
    raise TimeoutError(f"publish id={ident} ACK timeout after four attempts")


def check(host, n, port=9092):
    with contextlib.ExitStack() as stack:
        producer = stack.enter_context(endpoint(host, port))
        # Discover a fresh tail and warm the neighbour cache before the FETCHes.
        offset = publish(producer, 1, b"broadcast-warmup") + 1
        consumers = [stack.enter_context(endpoint(host, port)) for _ in range(n)]
        for i, sock in enumerate(consumers):
            sock.send(WIRE.pack(2, 0, 10000, 100+i, offset, 0, b""))
        early, _, _ = select.select(consumers, [], [], .4)
        if early:
            raise ValueError("unexpected reply before publish, use a quiet single-partition queue")
        payload = os.urandom(64)
        if publish(producer, 2, payload) != offset:
            raise ValueError("another producer changed the tail")
        deadline = time.monotonic() + 5
        for i, sock in enumerate(consumers):
            sock.settimeout(max(.01, deadline-time.monotonic()))
            reply = WIRE.unpack(sock.recv(2048))
            if reply != (4, 0, 0, 100+i, offset, 0, payload):
                raise ValueError(f"consumer {i} received incorrect DATA")
            print(f"consumer={i+1} port={sock.getsockname()[1]} offset={offset} verified")
        if select.select(consumers, [], [], .3)[0]:
            raise ValueError("duplicate or unexpected response")
        print(f"PASS {n} consumers received the same payload. Check broker kernel_copies delta.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("--consumers", type=int, default=3)
    args = parser.parse_args()
    if not 2 <= args.consumers <= 32:
        parser.error("use 2 to 32 consumers")
    try:
        check(args.host, args.consumers)
    except (ValueError, OSError, struct.error) as exc:
        raise SystemExit(f"broadcast check failed: {exc}")
