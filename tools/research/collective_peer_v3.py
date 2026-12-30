"""Offline synthetic Ed25519 experiment, not a production protocol or network."""

import hashlib
import random
import unittest
from itertools import permutations
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from collective_peer_sim import Batch, MAX_RECORDS, TTL
from collective_peer_v2 import BATCH

DOMAIN = b'DPpass offline synthetic v3\x00'
RECORD = b'DPR3'
INVENTORY = b'DPI3'
SIGNED_SIZE = BATCH.size + 64
BUDGET = 4096


def sign(batch, private, group, now):
    if len(group) != 16 or not batch.valid(now):
        raise ValueError('invalid synthetic batch or group')
    body = BATCH.pack(batch.origin, batch.epoch, batch.success, batch.failure)
    return body + private.sign(DOMAIN + group + body)


def batch_of(entry):
    return Batch(*BATCH.unpack(entry[:BATCH.size]))


def record(*entries):
    return RECORD + bytes([len(entries)]) + b''.join(entries)


def digest(raw):
    return hashlib.sha256(raw).digest()


def verify_record(raw, now, group, roster):
    if type(raw) is not bytes or len(raw) not in (5 + SIGNED_SIZE, 5 + 2 * SIGNED_SIZE):
        return None
    if raw[:4] != RECORD or raw[4] not in (1, 2) or len(raw) != 5 + raw[4] * SIGNED_SIZE:
        return None
    entries = tuple(raw[i:i + SIGNED_SIZE] for i in range(5, len(raw), SIGNED_SIZE))
    batches = [batch_of(entry) for entry in entries]
    first = batches[0]
    if any(not b.valid(now) or (b.origin, b.epoch) != (first.origin, first.epoch) for b in batches):
        return None
    if len(entries) == 2 and entries[0][:BATCH.size] >= entries[1][:BATCH.size]:
        return None
    public = roster.get(first.origin)
    if public is None:
        return None
    try:
        for entry in entries:
            public.verify(entry[BATCH.size:], DOMAIN + group + entry[:BATCH.size])
    except InvalidSignature:
        return None
    return entries


def inventory(records):
    hashes = sorted(digest(raw) for raw in records)
    return INVENTORY + bytes([len(hashes)]) + b''.join(hashes)


def decode_inventory(raw):
    if type(raw) is not bytes or not 5 <= len(raw) <= 5 + 32 * MAX_RECORDS:
        return None
    if raw[:4] != INVENTORY or raw[4] > MAX_RECORDS or len(raw) != 5 + 32 * raw[4]:
        return None
    hashes = tuple(raw[i:i + 32] for i in range(5, len(raw), 32))
    if any(a >= b for a, b in zip(hashes, hashes[1:])):
        return None
    return frozenset(hashes)


class Peer:
    def __init__(self, now, group, roster, budget=BUDGET):
        if type(group) is not bytes or len(group) != 16 or len(roster) > MAX_RECORDS:
            raise ValueError('invalid group or roster')
        if any(type(origin) is not int or not 0 <= origin < 1000 for origin in roster):
            raise ValueError('invalid origin')
        if len({public.public_bytes_raw() for public in roster.values()}) != len(roster):
            raise ValueError('duplicate key')
        self.group = group
        self.roster = MappingProxyType(dict(roster))
        self.now = now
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
        self.records = {k: v for k, v in self.records.items() if now < k[1] + TTL}

    def accept(self, raw):
        if not self.enabled:
            return False
        entries = verify_record(raw, self.now, self.group, self.roster)
        if entries is None:
            return False
        batch = batch_of(entries[0])
        key = (batch.origin, batch.epoch)
        old = self.records.get(key, ())
        if not old and len(self.records) >= MAX_RECORDS:
            return False
        unique = {}
        for entry in sorted(old + entries):
            unique.setdefault(entry[:BATCH.size], entry)
        merged = tuple(list(unique.values())[:2])
        if merged == old:
            return False
        self.records[key] = merged
        return True

    def counts(self):
        batches = [batch_of(v[0]) for v in self.records.values() if len(v) == 1]
        return sum(b.success for b in batches), sum(b.failure for b in batches)

    def offer(self):
        return inventory(record(*v) for v in self.records.values())

    def charge(self, other, size):
        if size > self.budget - self.spent or size > other.budget - other.spent:
            return False
        self.spent += size
        other.spent += size
        return True

    def exchange(self, other, offered=None):
        # In-memory fixture only; offered permits adversarial inventory tests.
        if self is other or not self.enabled or not other.enabled or self.group != other.group:
            return 0
        raw = other.offer() if offered is None else offered
        if type(raw) is not bytes or not self.charge(other, len(raw)):
            return 0
        known = decode_inventory(raw)
        if known is None:
            return 0
        changed = 0
        for _, entries in sorted(self.records.items(), key=lambda item: (-len(item[1]), item[0])):
            frame = record(*entries)
            if digest(frame) in known:
                continue
            if not self.charge(other, len(frame)):
                break
            changed += other.accept(frame)
        return changed


class SignedTests(unittest.TestCase):
    def setUp(self):
        self.group = b'lab-group-000001'
        self.keys = {i: Ed25519PrivateKey.generate() for i in (1, 2, 3)}
        self.roster = {i: k.public_key() for i, k in self.keys.items()}
        self.a, self.b, self.c = (self.peer() for _ in range(3))
        self.one = self.entry(1, 4, 2)
        self.two = self.entry(1, 5, 2)

    def peer(self, **kwargs):
        p = Peer(10, kwargs.get('group', self.group), kwargs.get('roster', self.roster))
        p.enabled = True
        return p

    def entry(self, origin, success, failure, epoch=10, signer=None, group=None):
        return sign(Batch(origin, epoch, success, failure), self.keys[origin if signer is None else signer],
                    self.group if group is None else group, epoch)

    def test_roundtrip(self):
        self.assertTrue(self.a.accept(record(self.one)))
        self.assertEqual(self.a.counts(), (4, 2))

    def test_forged_origin(self):
        self.assertFalse(self.a.accept(record(self.entry(1, 4, 2, signer=2))))

    def test_unknown_origin(self):
        self.assertFalse(self.peer(roster={2: self.roster[2]}).accept(record(self.one)))

    def test_group_binding(self):
        self.assertFalse(self.a.accept(record(self.entry(1, 4, 2, group=b'lab-group-000002'))))

    def test_body_tamper(self):
        raw = bytearray(record(self.one))
        raw[11] ^= 1
        self.assertFalse(self.a.accept(bytes(raw)))

    def test_signature_tamper(self):
        raw = record(self.one)
        self.assertFalse(self.a.accept(raw[:-1] + bytes([raw[-1] ^ 1])))

    def test_forged_conflict_preserves_honest(self):
        self.a.accept(record(self.one))
        fake = self.entry(1, 5, 2, signer=2)
        self.assertFalse(self.a.accept(record(self.one, fake)))
        self.assertEqual(self.a.counts(), (4, 2))

    def test_signed_conflict_propagates(self):
        self.a.accept(record(self.one))
        self.b.accept(record(self.two))
        self.a.exchange(self.b)
        self.b.exchange(self.c)
        self.c.exchange(self.a)
        self.assertEqual([p.counts() for p in (self.a, self.b, self.c)], [(0, 0)] * 3)

    def test_mixed_origin_and_epoch(self):
        for other in (self.entry(2, 5, 2), self.entry(1, 5, 2, epoch=9)):
            self.assertFalse(self.a.accept(record(self.one, other)))

    def test_canonical_pair(self):
        self.assertFalse(self.a.accept(record(self.two, self.one)))
        self.assertFalse(self.a.accept(record(self.one, self.one)))
        self.assertTrue(self.a.accept(record(self.one, self.two)))

    def test_merge_order(self):
        third = self.entry(1, 2, 3)
        for order in permutations((self.one, self.two, third)):
            p = self.peer()
            for entry in order:
                p.accept(record(entry))
            self.assertEqual(p.records[(1, 10)], (third, self.one))

    def test_duplicate_and_expiry(self):
        self.a.accept(record(self.one))
        self.assertFalse(self.a.accept(record(self.one)))
        self.a.advance(13)
        self.assertFalse(self.a.accept(record(self.one)))
        self.assertEqual(self.a.counts(), (0, 0))

    def test_future_and_rollback(self):
        self.assertFalse(self.a.accept(record(self.entry(1, 4, 2, epoch=11))))
        with self.assertRaises(ValueError):
            self.a.advance(9)

    def test_inventory_roundtrip(self):
        self.a.accept(record(self.one))
        self.assertEqual(decode_inventory(self.a.offer()), {digest(record(self.one))})

    def test_inventory_malformed(self):
        x, y = sorted([digest(b'x'), digest(b'y')])
        for raw in (b'', b'DPI2\x00', INVENTORY + b'\x41', INVENTORY + b'\x00x',
                    INVENTORY + b'\x02' + y + x, INVENTORY + b'\x02' + x + x):
            self.assertIsNone(decode_inventory(raw))

    def test_bad_inventory_stops_exchange(self):
        self.a.accept(record(self.one))
        self.assertEqual(self.a.exchange(self.b, offered=b'invalid'), 0)
        self.assertEqual(self.a.spent, 7)
        self.assertEqual(self.b.counts(), (0, 0))

    def test_total_budget(self):
        self.a.accept(record(self.one))
        self.a.budget = 5 + len(record(self.one))
        self.assertEqual(self.a.exchange(self.b), 1)
        self.assertEqual(self.a.exchange(self.c), 0)
        self.assertEqual(self.a.spent, self.a.budget)
        self.a.advance(11)
        self.assertEqual(self.a.spent, 0)

    def test_disabled_and_cross_group(self):
        self.a.accept(record(self.one))
        self.b.enabled = False
        self.assertEqual(self.a.exchange(self.b), 0)
        self.assertEqual(self.a.exchange(self.peer(group=b'lab-group-000002')), 0)
        self.assertEqual(self.a.spent, 0)

    def test_duplicate_roster_key(self):
        with self.assertRaises(ValueError):
            self.peer(roster={1: self.roster[1], 2: self.roster[1]})

    def test_fuzz_decoders(self):
        rng = random.Random(391)
        for _ in range(2000):
            raw = rng.randbytes(rng.randrange(0, 2200))
            self.assertIsNone(verify_record(raw, 10, self.group, self.roster))
            self.assertIsNone(decode_inventory(raw))
        valid = record(self.one)
        for index in range(len(valid)):
            raw = valid[:index] + bytes([valid[index] ^ 1]) + valid[index + 1:]
            self.assertIsNone(verify_record(raw, 10, self.group, self.roster))


if __name__ == '__main__':
    unittest.main()
