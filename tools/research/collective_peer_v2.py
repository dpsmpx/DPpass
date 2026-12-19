"""Synthetic offline exchange experiment; no sockets or production authentication."""

from dataclasses import dataclass
import hashlib
import struct
import unittest

from collective_peer_sim import Batch, MAX_RECORDS, TTL

VERSION = 1
BATCH = struct.Struct('>HIBB')
HEADER = struct.Struct('>BB')
MAX_INVENTORY = MAX_RECORDS
EPOCH_BUDGET = 4096


def key(batch):
    return batch.origin, batch.epoch


@dataclass(frozen=True)
class Record:
    batches: tuple

    @classmethod
    def of(cls, *batches):
        return cls(tuple(sorted(set(batches), key=lambda b: (b.success, b.failure))))

    @property
    def conflict(self):
        return len(self.batches) == 2

    @property
    def key(self):
        return key(self.batches[0])

    def encode(self):
        return HEADER.pack(VERSION, len(self.batches)) + b''.join(
            BATCH.pack(b.origin, b.epoch, b.success, b.failure) for b in self.batches
        )

    @property
    def digest(self):
        return hashlib.sha256(self.encode()).digest()


def decode(raw, now, allowed):
    if not isinstance(raw, bytes) or len(raw) not in (HEADER.size + BATCH.size, HEADER.size + 2 * BATCH.size):
        return None
    version, count = HEADER.unpack_from(raw)
    if version != VERSION or count not in (1, 2) or len(raw) != HEADER.size + count * BATCH.size:
        return None
    batches = tuple(Batch(*BATCH.unpack_from(raw, HEADER.size + i * BATCH.size)) for i in range(count))
    if any(not b.valid(now) or b.origin not in allowed for b in batches):
        return None
    if any(key(b) != key(batches[0]) for b in batches):
        return None
    record = Record.of(*batches)
    return record if len(record.batches) == count and record.encode() == raw else None


class Peer:
    def __init__(self, now, allowed, budget=EPOCH_BUDGET):
        self.now = now
        self.allowed = frozenset(allowed)  # Test roster, NOT cryptographic proof of origin.
        self.budget = budget
        self.spent = 0
        self.enabled = False
        self.records = {}

    def advance(self, now):
        if now < self.now:
            raise ValueError('clock rollback')
        if now > self.now:
            self.spent = 0
        self.now = now
        self.records = {k: r for k, r in self.records.items() if now < k[1] + TTL}

    def receive(self, raw):
        if not self.enabled:
            return False
        incoming = decode(raw, self.now, self.allowed)
        if incoming is None:
            return False
        previous = self.records.get(incoming.key)
        if previous is None and len(self.records) >= MAX_RECORDS:
            return False
        merged = incoming if previous is None else Record.of(*previous.batches, *incoming.batches)
        # Two distinct canonical examples are enough to exclude this origin/epoch.
        merged = Record(merged.batches[:2])
        if merged == previous:
            return False
        self.records[merged.key] = merged
        return True

    def counts(self):
        batches = [r.batches[0] for r in self.records.values() if not r.conflict]
        return sum(b.success for b in batches), sum(b.failure for b in batches)

    def inventory(self):
        digests = sorted(r.digest for r in self.records.values())
        return HEADER.pack(VERSION, len(digests)) + b''.join(digests)

    def exchange(self, other):
        if self is other or not self.enabled or not other.enabled:
            return 0
        inventory = other.inventory()
        if not charge(self, other, len(inventory)):
            return 0
        known = {inventory[i:i + 32] for i in range(HEADER.size, len(inventory), 32)}
        changed = 0
        # Conflicts first, then stable key order; no promise of fairness at saturation.
        for record in sorted(self.records.values(), key=lambda r: (not r.conflict, r.key)):
            if record.digest in known:
                continue
            raw = record.encode()
            if not charge(self, other, len(raw)):
                break
            changed += other.receive(raw)
        return changed


def charge(sender, receiver, size):
    if sender.spent + size > sender.budget or receiver.spent + size > receiver.budget:
        return False
    sender.spent += size
    receiver.spent += size
    return True


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = (Peer(10, range(100)) for _ in range(3))
        for peer in (self.a, self.b, self.c):
            peer.enabled = True
        self.one = Record.of(Batch(1, 10, 4, 2))
        self.two = Record.of(Batch(1, 10, 5, 2))
        self.proof = Record.of(*self.one.batches, *self.two.batches)

    def test_roundtrip(self):
        for r in (self.one, self.proof):
            self.assertEqual(decode(r.encode(), 10, {1}), r)

    def test_bad_length_version_count(self):
        raw = self.one.encode()
        for bad in (raw[:-1], raw + b'X', b'\x02' + raw[1:], raw[:1] + b'\x02' + raw[2:], bytearray(raw)):
            self.assertIsNone(decode(bad, 10, {1}))

    def test_noncanonical_proof(self):
        reversed_raw = Record(tuple(reversed(self.proof.batches))).encode()
        duplicate = Record((self.one.batches[0],) * 2).encode()
        for raw in (reversed_raw, duplicate):
            self.assertIsNone(decode(raw, 10, {1}))

    def test_mixed_origin_proof(self):
        raw = Record.of(self.one.batches[0], Batch(2, 10, 5, 2)).encode()
        self.assertIsNone(decode(raw, 10, {1, 2}))

    def test_mixed_epoch_proof(self):
        raw = Record.of(self.one.batches[0], Batch(1, 9, 5, 2)).encode()
        self.assertIsNone(decode(raw, 10, {1}))

    def test_invalid_and_unlisted(self):
        for batch in (Batch(1, 11, 1, 0), Batch(1, 7, 1, 0), Batch(1, 10, 33, 0), Batch(2, 10, 1, 0)):
            self.assertIsNone(decode(Record.of(batch).encode(), 10, {1}))

    def test_conflict_propagation(self):
        self.a.receive(self.one.encode())
        self.b.receive(self.two.encode())
        self.c.receive(self.one.encode())
        self.a.exchange(self.b)
        self.b.exchange(self.c)
        self.c.exchange(self.a)
        self.assertEqual([p.counts() for p in (self.a, self.b, self.c)], [(0, 0)] * 3)
        self.assertTrue(all(p.records[(1, 10)].conflict for p in (self.a, self.b, self.c)))

    def test_conflict_before_record(self):
        self.assertTrue(self.a.receive(self.proof.encode()))
        self.assertFalse(self.a.receive(self.one.encode()))
        self.assertEqual(self.a.counts(), (0, 0))

    def test_three_variants_order_independent(self):
        from itertools import permutations
        third = Record.of(Batch(1, 10, 2, 3))
        for order in permutations((self.one, self.two, third)):
            p = Peer(10, {1})
            p.enabled = True
            for r in order:
                p.receive(r.encode())
            self.assertEqual(p.records[(1, 10)], Record.of(*third.batches, *self.one.batches))

    def test_duplicate_cycle(self):
        self.a.receive(self.one.encode())
        self.a.exchange(self.b)
        self.b.exchange(self.c)
        self.assertEqual(self.c.exchange(self.a), 0)
        self.assertEqual(self.a.counts(), (4, 2))

    def test_budget_across_contacts(self):
        self.a.budget = HEADER.size + len(self.one.encode())
        self.a.receive(self.one.encode())
        self.assertEqual(self.a.exchange(self.b), 1)
        self.assertEqual(self.a.exchange(self.c), 0)
        self.assertEqual(self.a.spent, self.a.budget)
        self.assertEqual(self.c.spent, 0)
        self.assertEqual(self.b.spent, self.a.spent)

    def test_receiver_budget(self):
        self.a.receive(self.one.encode())
        self.b.budget = HEADER.size
        self.assertEqual(self.a.exchange(self.b), 0)
        self.assertEqual(self.b.spent, HEADER.size)
        self.assertEqual(self.b.counts(), (0, 0))

    def test_budget_reset_only_on_new_epoch(self):
        self.a.spent = 100
        self.a.advance(10)
        self.assertEqual(self.a.spent, 100)
        with self.assertRaises(ValueError):
            self.a.advance(9)
        self.a.advance(11)
        self.assertEqual(self.a.spent, 0)

    def test_capacity_including_proof(self):
        for origin in range(MAX_RECORDS):
            self.assertTrue(self.a.receive(Record.of(Batch(origin, 10, 1, 0)).encode()))
        self.assertTrue(self.a.receive(self.proof.encode()))
        self.assertFalse(self.a.receive(Record.of(Batch(MAX_RECORDS, 10, 1, 0)).encode()))
        self.assertEqual(len(self.a.records), MAX_RECORDS)
        self.assertEqual(len(self.a.inventory()), HEADER.size + 32 * MAX_INVENTORY)

    def test_expiry_and_replay(self):
        self.a.receive(self.proof.encode())
        self.a.advance(13)
        self.assertFalse(self.a.records)
        self.assertFalse(self.a.receive(self.proof.encode()))

    def test_disabled_no_charge(self):
        self.a.receive(self.one.encode())
        self.b.enabled = False
        self.assertEqual(self.a.exchange(self.b), 0)
        self.assertEqual(self.b.exchange(self.a), 0)
        self.assertEqual(self.a.spent + self.b.spent, 0)

    def test_conflicts_first(self):
        self.a.receive(Record.of(Batch(0, 10, 1, 0)).encode())
        self.a.receive(self.proof.encode())
        self.a.budget = HEADER.size + len(self.proof.encode())
        self.assertEqual(self.a.exchange(self.b), 1)
        self.assertEqual(self.b.records, {self.proof.key: self.proof})

    def test_self_exchange(self):
        self.assertEqual(self.a.exchange(self.a), 0)
        self.assertEqual(self.a.spent, 0)


if __name__ == '__main__':
    unittest.main()
