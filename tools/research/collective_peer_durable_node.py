"""Offline integration of durable quota, signed observations and timed admission."""

import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from collective_peer_admission import Node, TimedGate, PENDING_TICKS, SESSION_TICKS
from collective_peer_budget import Budget
from collective_peer_durable_gate import DurableGate
from collective_peer_sim import Batch
from collective_peer_v3 import Peer, record, sign, decode_inventory, digest


class DurableTimedGate(TimedGate, DurableGate):
    def __init__(self, *args, **kwargs):
        # DurableGate can invalidate before TimedGate finishes initialization.
        self.deadlines = {}
        super().__init__(*args, **kwargs)


class DurableNode(Node):
    """Single-owner model; prepared frames are NOT transport permits."""

    def __init__(self, group, owner, roster, epoch, ledger):
        self._gate = DurableTimedGate(group, owner, roster, epoch, ledger)
        self._store = Peer(epoch, group, roster)
        self._enabled = False

    @property
    def fault(self):
        return self._gate.fault

    def _sync_fault(self):
        if self.fault is not None:
            self._enabled = self._store.enabled = False

    def _available(self):
        if not self._enabled:
            return False
        ready = self._gate._refresh()
        self._sync_fault()
        return ready

    def set_enabled(self, enabled):
        accepted = self._gate.set_enabled(enabled)
        self._enabled = self._store.enabled = bool(enabled and accepted)
        return accepted

    def advance(self, epoch):
        if not self._gate.advance(epoch):
            self._sync_fault()
            return False
        self._store.advance(epoch)
        return True

    def issue(self, origin):
        result = super().issue(origin)
        self._sync_fault()
        return result

    def complete(self, origin, signature):
        result = super().complete(origin, signature)
        self._sync_fault()
        return result

    def receive(self, origin, handle, raw):
        result = super().receive(origin, handle, raw)
        self._sync_fault()
        return result

    def counts(self):
        return super().counts() if self._available() else (0, 0)

    def inventory(self):
        # Local diagnostic; not an outbound API.
        return super().inventory() if self._available() else None

    def _prepare(self, origin, handle, raw):
        if not self._gate.reserve_outbound(origin, handle, raw):
            self._sync_fault()
            return None
        return raw

    def prepare_inventory(self, origin, handle):
        if not self._available():
            return None
        return self._prepare(origin, handle, self._store.offer())

    def prepare_record(self, origin, handle, key):
        if (type(key) is not tuple or len(key) != 2 or not self._gate.valid_id(key[0])
                or not self._gate.valid_epoch(key[1]) or not self._available()):
            return None
        entries = self._store.records.get(key)
        if entries is None:
            return None
        return self._prepare(origin, handle, record(*entries))


class DurableNodeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'quota.db'
        self.ledger = Budget.create(self.path, 4096, 10)
        self.group = b'lab-group-000001'
        self.keys = {i: Ed25519PrivateKey.generate() for i in (1, 2, 3)}
        self.roster = {i: k.public_key() for i, k in self.keys.items()}
        self.node = self.make()
        self.assertTrue(self.node.set_enabled(True))
        self.one = self.entry(1, 4, 2)
        self.two = self.entry(2, 1, 3)

    def make(self, epoch=10):
        return DurableNode(self.group, 0, self.roster, epoch, Budget(self.path, 4096))

    def entry(self, origin, success, failure, signer=None):
        return sign(Batch(origin, 10, success, failure),
                    self.keys[origin if signer is None else signer], self.group, 10)

    def connect(self, origin=1):
        challenge = self.node.issue(origin)
        self.assertIsNotNone(challenge)
        handle = self.node.complete(origin, self.keys[origin].sign(challenge))
        self.assertIsNotNone(handle)
        return handle

    def test_signed_receive_and_prepared_frames(self):
        handle = self.connect(2)
        raw = record(self.one)
        self.assertTrue(self.node.receive(2, handle, raw))
        before = self.ledger.state()
        offered = self.node.prepare_inventory(2, handle)
        self.assertEqual(decode_inventory(offered), {digest(raw)})
        self.assertEqual(self.node.prepare_record(2, handle, (1, 10)), raw)
        self.assertEqual(self.ledger.state(), (10, before[1], before[2] + len(offered) + len(raw)))
        self.assertEqual(self.node.counts(), (4, 2))

    def test_default_off(self):
        node = self.make()
        self.assertIsNone(node.issue(1))
        self.assertIsNone(node.prepare_inventory(1, object()))
        self.assertEqual(node.counts(), (0, 0))
        self.assertEqual(self.ledger.state(), (10, 0, 0))

    def test_forgery_and_duplicate_charged_once(self):
        handle = self.connect(2)
        raw = record(self.one)
        fake = record(self.entry(1, 4, 2, signer=2))
        self.assertTrue(self.node.receive(2, handle, raw))
        self.assertFalse(self.node.receive(2, handle, raw))
        self.assertFalse(self.node.receive(2, handle, fake))
        self.assertEqual(self.node.counts(), (4, 2))
        self.assertEqual(self.ledger.state()[1], 64 + 3 * len(raw))

    def test_conflict_prepared_but_not_counted(self):
        handle = self.connect(2)
        proof = record(self.one, self.entry(1, 5, 2))
        self.assertTrue(self.node.receive(2, handle, proof))
        self.assertEqual(self.node.counts(), (0, 0))
        self.assertEqual(self.node.prepare_record(2, handle, (1, 10)), proof)

    def test_revocation_removes_records_and_handles(self):
        handle = self.connect(2)
        self.node.receive(2, handle, record(self.one))
        self.node.receive(2, handle, record(self.two))
        before = self.ledger.state()
        self.assertTrue(self.node.revoke(1))
        self.assertEqual(self.node.counts(), (1, 3))
        self.assertIsNone(self.node.prepare_inventory(2, handle))
        self.assertEqual(self.ledger.state(), before)
        new = self.connect(2)
        self.assertIsNone(self.node.prepare_record(2, new, (1, 10)))
        self.assertFalse(self.node.receive(2, new, record(self.one)))
        self.assertEqual(self.node.prepare_record(2, new, (2, 10)), record(self.two))

    def test_pending_timeout_releases_slot_without_refund(self):
        challenge = self.node.issue(1)
        before = self.ledger.state()
        self.node.advance_tick(PENDING_TICKS)
        self.assertIsNone(self.node.complete(1, self.keys[1].sign(challenge)))
        self.assertEqual(self.ledger.state(), before)
        self.assertNotEqual(self.node.issue(1), challenge)

    def test_cancel_pending(self):
        challenge = self.node.issue(1)
        self.assertTrue(self.node.cancel(1))
        self.assertIsNone(self.node.complete(1, self.keys[1].sign(challenge)))
        self.assertIsNotNone(self.node.issue(1))

    def test_session_timeout_blocks_both_directions(self):
        handle = self.connect()
        self.node.advance_tick(SESSION_TICKS)
        before = self.ledger.state()
        self.assertFalse(self.node.receive(1, handle, record(self.one)))
        self.assertIsNone(self.node.prepare_inventory(1, handle))
        self.assertEqual(self.ledger.state(), before)
        self.assertIsNotNone(self.connect())

    def test_off_retains_quota_and_records_but_no_output(self):
        handle = self.connect()
        self.node.receive(1, handle, record(self.one))
        before = self.ledger.state()
        self.node.set_enabled(False)
        self.assertIsNone(self.node.inventory())
        self.assertEqual(self.node.counts(), (0, 0))
        self.assertIsNone(self.node.prepare_inventory(1, handle))
        self.assertEqual(self.ledger.state(), before)
        self.node.set_enabled(True)
        self.assertEqual(self.node.counts(), (4, 2))
        self.assertIsNone(self.node.prepare_inventory(1, handle))

    def test_epoch_expiry_and_budget_reset(self):
        handle = self.connect()
        self.node.receive(1, handle, record(self.one))
        self.assertTrue(self.node.advance(13))
        self.assertEqual(self.node.counts(), (0, 0))
        self.assertEqual(self.ledger.state(), (13, 0, 0))
        self.assertIsNone(self.node.prepare_inventory(1, handle))
        self.assertIsNone(self.node.prepare_record(1, self.connect(), (1, 10)))

    def test_quota_exhausted_does_not_expose_frame(self):
        handle = self.connect()
        self.node.receive(1, handle, record(self.one))
        _, rx, tx = self.ledger.state()
        self.ledger.reserve(10, tx=4096 - rx - tx)
        self.assertIsNone(self.node.prepare_record(1, handle, (1, 10)))
        self.assertIsNone(self.node.prepare_inventory(1, handle))
        self.assertEqual(self.node.counts(), (4, 2))
        self.assertIsNone(self.node.fault)

    def test_corruption_hides_aggregate_and_invalidates_deadlines(self):
        handle = self.connect()
        self.node.receive(1, handle, record(self.one))
        self.node.issue(2)
        with self.ledger.transaction() as db:
            db.execute('UPDATE quota SET rx=-1')
        self.assertEqual(self.node.counts(), (0, 0))
        self.assertEqual(self.node.fault, 'quota_unavailable')
        self.assertFalse(self.node._gate.deadlines)
        self.assertIsNone(self.node.prepare_inventory(1, handle))
        self.assertFalse(self.node.set_enabled(True))

    def test_fault_during_receive_hides_existing_records(self):
        handle = self.connect()
        self.node.receive(1, handle, record(self.one))
        self.path.unlink()
        self.assertFalse(self.node.receive(1, handle, record(self.two)))
        self.assertIsNone(self.node.inventory())
        self.assertEqual(self.node.counts(), (0, 0))
        self.assertFalse(self.path.exists())

    def test_external_epoch_mismatch_does_not_advance_store(self):
        self.ledger.advance(11)
        self.assertFalse(self.node.advance(11))
        self.assertEqual(self.node.fault, 'quota_epoch_mismatch')
        self.assertEqual(self.node._store.now, 10)
        self.assertFalse(self.node.set_enabled(True))

    def test_constructor_bad_epoch_or_missing_ledger(self):
        with self.assertRaises(ValueError):
            self.make(11)
        self.path.unlink()
        with self.assertRaises(ValueError):
            self.make()

    def test_reopening_preserves_quota_not_records_or_sessions(self):
        handle = self.connect()
        self.node.receive(1, handle, record(self.one))
        before = self.ledger.state()
        new = self.make()
        new.set_enabled(True)
        self.assertEqual(new.counts(), (0, 0))
        self.assertIsNone(new.prepare_inventory(1, handle))
        self.assertEqual(self.ledger.state(), before)

    def test_invalid_key_or_handle_does_not_charge(self):
        handle = self.connect()
        self.node.receive(1, handle, record(self.one))
        before = self.ledger.state()
        for key in ([], (True, 10), (1, -1), (2, 10), (1,)):
            self.assertIsNone(self.node.prepare_record(1, handle, key))
        self.assertIsNone(self.node.prepare_record(2, handle, (1, 10)))
        self.assertEqual(self.ledger.state(), before)


if __name__ == '__main__':
    unittest.main()
