"""Compare one complete server CSV per path, excluding warmup requests."""
import argparse
import csv
import math
import statistics
import sys


def read_run(stream, path, count, warmup):
    seen = set()
    clients = set()
    values = []
    pending = 0
    for row in csv.DictReader(stream):
        ident, offset, ns = (int(row[k]) for k in ("id", "offset", "elapsed_ns"))
        clients.add((row["client_ip"], row["port"], row["attach"]))
        if (row["path"] != path or row["topic"] != "0" or row["partition"] != "0"
                or ident in seen or not 1 <= ident <= count + warmup
                or offset != (ident - 1) % 1024 or len(clients) > 1):
            raise ValueError(f"{path}: unexpected request {ident}, use one fresh run per file")
        seen.add(ident)
        if ns <= 0:
            pending += 1
        elif ident > warmup:
            values.append(ns)
    missing = count + warmup - len(seen)
    if pending or missing:
        raise ValueError(f"{path}: missing={missing} incomplete={pending}, check count and warmup")
    client, _, attach = clients.pop()
    return sorted(values), (client, attach)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xdp")
    parser.add_argument("go")
    parser.add_argument("--count", type=int, default=10000)
    parser.add_argument("--warmup", type=int, default=100)
    args = parser.parse_args()
    if args.count < 1 or args.warmup < 0 or args.count + args.warmup > 65536:
        parser.error("invalid count or warmup")
    runs, setups = {}, {}
    for path in ("xdp", "go"):
        with open(getattr(args, path), newline="") as stream:
            runs[path], setups[path] = read_run(stream, path, args.count, args.warmup)
    if setups["xdp"] != setups["go"]:
        raise ValueError("client address or XDP attachment mode differs")
    print("path samples mean_us p50_us p95_us p99_us max_us")
    for path, values in runs.items():
        stats = [statistics.mean(values), statistics.median(values),
                 values[math.ceil(.95 * len(values))-1], values[math.ceil(.99 * len(values))-1], values[-1]]
        print(path, len(values), *(f"{x/1000:.3f}" for x in stats))
    print(f"go_to_xdp_median_ratio={statistics.median(runs['go']) / statistics.median(runs['xdp']):.3f}")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError) as exc:
        sys.exit(str(exc))
