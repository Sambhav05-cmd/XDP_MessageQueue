import tempfile
import unittest
from pathlib import Path

from client import ACK, DATA, MAGIC, WIRE, deliver, inbox


class DeliveryTest(unittest.TestCase):
    def test_durable_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inbox"
            key = 2**64 - 3
            for attempt in (1, 2):
                db = inbox(path)
                fresh, ack = deliver(db, (DATA, attempt, 7, key, b"work"))
                self.assertEqual(fresh, attempt == 1)
                self.assertEqual(WIRE.unpack(ack)[:5], (MAGIC, ACK, attempt, 7, key))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM inbox").fetchone()[0], 1)
                with self.assertRaises(ValueError):
                    deliver(db, (DATA, attempt, 7, key, b"different"))
                db.close()
