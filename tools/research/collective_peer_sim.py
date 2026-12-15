"""Offline synthetic model of bounded peer exchange; not a wire protocol."""

from dataclasses import dataclass
import hashlib
import json
import unittest

# Synthetic actors and a synthetic single measurement class only.
TTL = 3
MAX_COUNT = 32
MAX_RECORDS = 64


@dataclass(frozen=True)
class Batch:
    origin: int
    epoch: int
    success: int
    failure: int

    @property
    def digest(self):
        data = json.dumps([self.origin, self.epoch, self.success, self.failure])
        return hashlib.sha256(data.encode("ascii")).hexdigest()

    def valid(self, now):
        return (
            all(type(value) is int for value in (self.origin, self.epoch, self.success, self.failure))
            and 0 <= self.origin < 1000
            and 0 <= self.epoch <= now < self.epoch + TTL
            and self.success >= 0 and self.failure >= 0
            and 0 < self.success + self.failure <= MAX_COUNT
        )


class Peer:
    def __init__(self, now):
        self.now = now
        self.records = {}
        self.conflicts = set()
        self.enabled = False

    def advance(self, now):
        if now < self.now:
            raise ValueError("clock rollback")
        self.now = now
        self.records = {key: value for key, value in self.records.items() if value.valid(now)}
        self.conflicts = {key for key in self.conflicts if now < key[1] + TTL}

    def receive(self, batch):
        if not self.enabled or not isinstance(batch, Batch) or not batch.valid(self.now):
            return False
        key = (batch.origin, batch.epoch)
        if key in self.conflicts:
            return False
        previous = self.records.get(key)
        if previous is not None:
            if previous != batch:
                del self.records[key]
                self.conflicts.add(key)
            return False
        if len(self.records) + len(self.conflicts) >= MAX_RECORDS:
            return False
        self.records[key] = batch
        return True

    def exchange(self, other):
        if not self.enabled or not other.enabled:
            return 0
        known = {value.digest for value in other.records.values()}
        return sum(other.receive(value) for value in self.records.values() if value.digest not in known)

    def counts(self):
        return (sum(value.success for value in self.records.values()),
                sum(value.failure for value in self.records.values()))


class PeerTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = (Peer(10) for _ in range(3))
        for peer in (self.a, self.b, self.c):
            peer.enabled = True
        self.batch = Batch(1, 10, 4, 2)

    def test_default_off(self):
        peer = Peer(10)
        self.assertFalse(peer.receive(self.batch))
        self.assertEqual(peer.counts(), (0, 0))

    def test_valid(self):
        self.assertTrue(self.a.receive(self.batch))
        self.assertEqual(self.a.counts(), (4, 2))

    def test_duplicate(self):
        self.a.receive(self.batch)
        self.assertFalse(self.a.receive(self.batch))
        self.assertEqual(self.a.counts(), (4, 2))

    def test_cycle(self):
        self.a.receive(self.batch)
        self.assertEqual(self.a.exchange(self.b), 1)
        self.assertEqual(self.b.exchange(self.c), 1)
        self.assertEqual(self.c.exchange(self.a), 0)
        self.assertEqual([p.counts() for p in (self.a, self.b, self.c)], [(4, 2)] * 3)

    def test_partition(self):
        self.a.receive(self.batch)
        self.c.receive(Batch(2, 10, 1, 3))
        self.a.exchange(self.b)
        self.c.exchange(self.b)
        self.b.exchange(self.a)
        self.b.exchange(self.c)
        self.assertEqual([p.counts() for p in (self.a, self.b, self.c)], [(5, 5)] * 3)

    def test_conflict_quarantine(self):
        self.a.receive(self.batch)
        self.assertFalse(self.a.receive(Batch(1, 10, 5, 2)))
        self.assertFalse(self.a.receive(self.batch))
        self.assertEqual(self.a.counts(), (0, 0))

    def test_expiry(self):
        self.a.receive(self.batch)
        self.a.advance(13)
        self.assertFalse(self.a.receive(self.batch))
        self.assertEqual(self.a.counts(), (0, 0))

    def test_future_and_invalid(self):
        for batch in (Batch(1, 11, 1, 0), Batch(1, 10, -1, 2), Batch(1, 10, 33, 0),
                      Batch(1, 10, 0, 0), Batch(True, 10, 2, 0), Batch(1, 10, 1.0, 0)):
            with self.subTest(batch=batch):
                self.assertFalse(self.a.receive(batch))

    def test_capacity_includes_quarantine(self):
        for origin in range(MAX_RECORDS):
            self.assertTrue(self.a.receive(Batch(origin, 10, 1, 0)))
        self.assertFalse(self.a.receive(Batch(0, 10, 2, 0)))
        self.assertFalse(self.a.receive(Batch(MAX_RECORDS, 10, 1, 0)))
        self.assertEqual(len(self.a.records) + len(self.a.conflicts), MAX_RECORDS)
        self.a.advance(13)
        self.assertTrue(self.a.receive(Batch(MAX_RECORDS, 13, 1, 0)))

    def test_disable_blocks_both_directions(self):
        self.a.receive(self.batch)
        self.b.enabled = False
        self.assertEqual(self.a.exchange(self.b), 0)
        self.assertEqual(self.b.exchange(self.a), 0)
        self.assertEqual(self.b.counts(), (0, 0))

    def test_clock_rollback(self):
        with self.assertRaises(ValueError):
            self.a.advance(9)

    def test_digest_stable(self):
        self.assertEqual(self.batch.digest, Batch(1, 10, 4, 2).digest)
        self.assertNotEqual(self.batch.digest, Batch(1, 10, 4, 3).digest)


if __name__ == "__main__":
    unittest.main()
