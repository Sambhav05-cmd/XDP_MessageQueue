import signal
import socket
import subprocess
import sys
import unittest
from pathlib import Path

from mq import WIRE


class ConsumerTest(unittest.TestCase):
    def start_client(self, *args):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(self.server.close)
        self.server.bind(("127.0.0.1", 0))
        self.server.settimeout(5)
        cmd = [sys.executable, str(Path(__file__).with_name("mq.py")), "consume",
               "127.0.0.1", "--port", str(self.server.getsockname()[1]),
               "--offset", "7", "--wait-ms", "10", *args]
        client = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(client.communicate)
        self.addCleanup(client.kill)
        return client

    def fetch(self, expected, status=None):
        data, peer = self.server.recvfrom(2048)
        op, part, wait, ident, offset, topic, _ = WIRE.unpack(data)
        self.assertEqual((op, part, wait, offset, topic), (2, 0, 10, expected, 0))
        if status:
            self.server.sendto(WIRE.pack(status, part, 0, ident, offset, topic, b"hello"), peer)
        return ident

    def test_follow(self):
        client = self.start_client("--follow")
        self.fetch(7, 5)
        dropped = self.fetch(7)
        self.assertNotEqual(dropped, self.fetch(7, 4))
        self.fetch(8, 4)
        self.fetch(9)
        client.send_signal(signal.SIGINT)
        out, err = client.communicate(timeout=3)
        self.assertEqual(client.returncode, 0, err)
        self.assertIn("retrying offset=7", err)
        self.assertEqual(out.splitlines(), [
            "topic=0 partition=0 offset=7 b'hello'",
            "topic=0 partition=0 offset=8 b'hello'",
        ])

    def test_finite_empty(self):
        client = self.start_client("--count", "3")
        self.fetch(7, 5)
        self.assertEqual(client.communicate(timeout=3), ("empty offset=7\n", ""))

    def test_default_count(self):
        client = self.start_client()
        self.fetch(7, 4)
        self.assertEqual(client.communicate(timeout=3), ("topic=0 partition=0 offset=7 b'hello'\n", ""))

    def test_range_reorders_and_deduplicates(self):
        client = self.start_client("--count", "3")
        data, peer = self.server.recvfrom(2048)
        _, _, _, ident, first, _, payload = WIRE.unpack(data)
        self.assertEqual((first, int.from_bytes(payload[:4], "big")), (7, 3))
        for index in (9, 7, 7, 8):
            self.server.sendto(WIRE.pack(4, 0, 0, ident, index, 0, b"hello"), peer)
        out, err = client.communicate(timeout=3)
        self.assertEqual(client.returncode, 0, err)
        self.assertEqual(out.splitlines(), [f"topic=0 partition=0 offset={i} b'hello'" for i in range(7,10)])

    def test_zero_wait_subscription(self):
        client = self.start_client("--subscribe")
        data, peer = self.server.recvfrom(2048)
        _, _, wait, ident, offset, _, _ = WIRE.unpack(data)
        self.assertEqual(wait, 0)
        for status in (5, 4):
            self.server.sendto(WIRE.pack(status, 0, 0, ident, offset, 0, b"live"), peer)
        out, err = client.communicate(timeout=3)
        self.assertEqual(client.returncode, 0, err)
        self.assertEqual(out, "topic=0 partition=0 offset=7 b'live'\n")

    def test_producer_reuses_token_after_lost_ack(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(4)
            cmd = [sys.executable, str(Path(__file__).with_name("mq.py")), "produce",
                   "127.0.0.1", "--port", str(server.getsockname()[1]), "--retries", "1"]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as client:
                packet, peer = server.recvfrom(2048)
                self.assertEqual(server.recvfrom(2048), (packet, peer))
                op, _, _, ident, token, _, _ = WIRE.unpack(packet)
                self.assertEqual(op, 9)
                self.assertGreater(token, 0)
                server.sendto(WIRE.pack(3, 0, 0, ident, 137, 0, b""), peer)
                out, err = client.communicate(timeout=3)
                self.assertEqual(client.returncode, 0, err)
                self.assertIn("offset=137", out)
