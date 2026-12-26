import io
import unittest
from unittest.mock import patch

from compare import read_run
from fetch import run, WIRE


class Fixture:
    def send(self, data):
        op, part, wait, self.ident, self.offset, topic, _ = WIRE.unpack(data)
        assert (op, part, wait, topic) == (2, 0, 0, 0)


class LatencyTest(unittest.TestCase):
    def test_client(self):
        def reply(sock, ident, topic):
            self.assertEqual(sock.ident, ident)
            self.assertEqual(sock.offset, (ident - 1) % 1024)
            return 4, 0, sock.offset, f"record-{sock.offset}".encode().ljust(64, b"\0")
        with patch("fetch.receive", reply):
            samples, lost = run(Fixture(), 1025, 2)
        self.assertEqual((len(samples), lost), (1025, 0))
        with patch("fetch.receive", return_value=(4, 0, 0, b"wrong")):
            with self.assertRaises(ValueError):
                run(Fixture(), 1, 0)

    def test_csv(self):
        header = "path,attach,client_ip,port,topic,partition,id,offset,start_ns,elapsed_ns\n"
        rows = [f"xdp,generic,10.0.0.1,1234,0,0,{i},{i-1},123,{i*100}\n" for i in (3, 1, 2)]
        def read(records):
            return read_run(io.StringIO(header + "".join(records)), "xdp", 2, 1)
        self.assertEqual(read(rows)[0], [200, 300])
        for bad in (rows[:2], rows + rows, [rows[0].replace(",300", ",0"), *rows[1:]]):
            with self.assertRaises(ValueError):
                read(bad)
