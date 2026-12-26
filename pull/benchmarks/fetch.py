"""Run on the remote client alongside mq.py (or from the checkout)."""
import argparse
from pathlib import Path
import socket
import statistics
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mq import WIRE, connect, receive


def run(sock, count, warmup):
    timings = []
    lost = consecutive = 0
    for ident in range(1, warmup + count + 1):
        offset = (ident - 1) % 1024
        packet = WIRE.pack(2, 0, 0, ident, offset, 0, b"")
        start = time.monotonic_ns()
        sock.send(packet)
        try:
            result = receive(sock, ident, 0)
        except (TimeoutError, socket.timeout):
            lost += 1
            consecutive += 1
            print(f"timeout id={ident} offset={offset}", file=sys.stderr)
            if consecutive >= 3:
                raise TimeoutError("three consecutive misses, check native XDP redirect and broker logs")
            continue
        elapsed = time.monotonic_ns() - start
        consecutive = 0
        if result != (4, 0, offset, f"record-{offset}".encode().ljust(64, b"\0")):
            raise ValueError(f"invalid DATA for request {ident}")
        if ident > warmup:
            timings.append(elapsed)
    return timings, lost


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("--count", type=int, default=10000)
    parser.add_argument("--warmup", type=int, default=100)
    args = parser.parse_args()
    if args.count < 1 or args.warmup < 0 or args.count + args.warmup > 65536:
        parser.error("need positive count, nonnegative warmup and at most 65536 requests")
    with connect(args.host, 9092) as sock:
        timings, lost = run(sock, args.count, args.warmup)
    print(f"verified={len(timings)}/{args.count} timeouts_including_warmup={lost}")
    if timings:
        print(f"client_rtt_median_us={statistics.median(timings)/1000:.3f}")
    if lost:
        sys.exit("incomplete delivery, repeat with a fresh broker run")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
