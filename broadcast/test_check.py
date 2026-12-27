import concurrent.futures
import socket
import unittest
from check import WIRE, check


class BroadcastCheck(unittest.TestCase):
    def test_check(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(3)
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                run = pool.submit(check, "127.0.0.1", 3, sock.getsockname()[1])
                consumers = {}
                for _ in range(5):
                    buf, peer = sock.recvfrom(2048)
                    op, _, _, ident, offset, _, payload = WIRE.unpack(buf)
                    if op == 9:
                        self.assertGreater(offset, 0)
                        sock.sendto(WIRE.pack(3, 0, 0, ident, 15+ident, 0, b""), peer)
                        if ident == 2:
                            for dst, rid in consumers.items():
                                sock.sendto(WIRE.pack(4, 0, 0, rid, 17, 0, payload), dst)
                    else:
                        self.assertEqual((op, offset), (2, 17))
                        consumers[peer] = ident
                run.result()
                self.assertEqual(len(consumers), 3)
