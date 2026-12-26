"""XPQ1 UDP producer and competing consumer. Python standard library only."""
import argparse
import socket
import sqlite3
import struct
import sys
import time

WIRE = struct.Struct("!4sB3xIIQ64s")
MAGIC = b"XPQ1"
PUBLISH, REGISTER, ACCEPTED, DATA, ACK, REGISTERED = range(1, 7)


def packet(op, serial=0, consumer=0, offset=0, payload=b""):
    return WIRE.pack(MAGIC, op, serial, consumer, offset, payload)


def receive(sock):
    buf = sock.recv(2048)
    if len(buf) == WIRE.size:
        magic, *fields = WIRE.unpack(buf)
        if magic == MAGIC:
            return fields
    return None


def produce(sock, message, count):
    for serial in range(1, count + 1):
        sock.send(packet(PUBLISH, serial, payload=message))
        deadline = time.monotonic() + 5
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("acceptance unknown")
            sock.settimeout(remaining)
            row = receive(sock)
            if row and row[:2] == [ACCEPTED, serial]:
                print(f"accepted offset={row[3]} consumer={row[2] or 'pending'}", flush=True)
                break


def inbox(path):
    db = sqlite3.connect(path)
    db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE IF NOT EXISTS inbox (consumer INTEGER, offset TEXT, "
               "payload BLOB, PRIMARY KEY(consumer, offset))")
    return db


def deliver(db, row):
    op, attempt, consumer, offset, payload = row
    if op != DATA or not attempt:
        raise ValueError("invalid delivery")
    # The durable insert is the sample work. Repeat ACKs even for duplicate IDs.
    with db:
        cursor = db.execute("INSERT OR IGNORE INTO inbox VALUES (?,?,?)",
                            (consumer, str(offset), payload))
        fresh = bool(cursor.rowcount)
        if not fresh:
            prior = db.execute("SELECT payload FROM inbox WHERE consumer=? AND offset=?",
                               (consumer, str(offset))).fetchone()[0]
            if prior != payload:
                raise ValueError("offset reused for another payload, check queue and inbox pairing")
    return fresh, packet(ACK, attempt, consumer, offset)


def consume(sock, args):
    db = inbox(args.db or f"consumer-{args.id}.sqlite")
    heartbeat = 0
    joined = False
    try:
        while True:
            now = time.monotonic()
            if now >= heartbeat:
                sock.send(packet(REGISTER, consumer=args.id))
                heartbeat = now + 4
            sock.settimeout(max(.001, heartbeat - now))
            try:
                row = receive(sock)
            except socket.timeout:
                continue
            if not row or row[2] != args.id:
                continue
            if row[0] == REGISTERED:
                if not joined:
                    print(f"registered consumer={args.id}", flush=True)
                    joined = True
                continue
            if row[0] != DATA:
                continue
            fresh, ack = deliver(db, row)
            if fresh:
                print(f"offset={row[3]} attempt={row[1]}", row[4].rstrip(bytes(1)), flush=True)
            else:
                print(f"duplicate offset={row[3]} attempt={row[1]}", file=sys.stderr)
            if args.skip_first_ack and row[1] == 1:
                continue
            sock.send(ack)
    finally:
        db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    producer = sub.add_parser("produce")
    producer.add_argument("host")
    producer.add_argument("--message", default="hello")
    producer.add_argument("--count", type=int, default=1)
    consumer = sub.add_parser("consume")
    consumer.add_argument("host")
    consumer.add_argument("--id", required=True, type=int)
    consumer.add_argument("--db")
    consumer.add_argument("--skip-first-ack", action="store_true", help="exercise redelivery")
    args = parser.parse_args()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((args.host, 9093))
        if args.action == "consume":
            if not 0 < args.id < 2**32:
                parser.error("id must be a positive uint32")
            consume(sock, args)
        else:
            if len(args.message.encode()) > 64 or not 0 < args.count < 2**32:
                parser.error("need at most 64 message bytes and positive uint32 count")
            produce(sock, args.message.encode(), args.count)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, sqlite3.Error) as exc:
        sys.exit(f"push: {exc}")
