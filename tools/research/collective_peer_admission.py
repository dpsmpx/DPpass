"""Join the offline signed store and session gate; not a network protocol."""

import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from collective_peer_sim import Batch
from collective_peer_v3 import Peer, record, sign, decode_inventory, digest
from collective_peer_sessions import Gate, MAX_ACTIVE

PENDING_TICKS = 5
SESSION_TICKS = 20


class TimedGate(Gate):
    """Single-threaded simulation clock, independent from observation epochs."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.tick = 0
        self.deadlines = {}

    def _invalidate(self):
        super()._invalidate()
        self.deadlines.clear()

    def advance_tick(self, tick):
        if type(tick) is not int or tick < self.tick:
            raise ValueError('tick')
        self.tick = tick
        for origin, deadline in list(self.deadlines.items()):
            if tick >= deadline:
                self._pending.pop(origin, None)
                self._sessions.pop(origin, None)
                del self.deadlines[origin]

    def issue(self, origin):
        challenge = super().issue(origin)
        if challenge is not None:
            self.deadlines[origin] = self.tick + PENDING_TICKS
        return challenge

    def cancel(self, origin):
        if not self.valid_id(origin) or origin not in self._pending:
            return False
        del self._pending[origin]
        del self.deadlines[origin]
        return True

    def complete(self, origin, signature):
        handle = super().complete(origin, signature)
        if self.valid_id(origin):
            if handle is not None:
                self.deadlines[origin] = self.tick + SESSION_TICKS
            elif origin not in self._pending and origin not in self._sessions:
                self.deadlines.pop(origin, None)
        return handle

    def close(self, origin, handle):
        if not super().close(origin, handle):
            return False
        del self.deadlines[origin]
        return True


class Node:
    """In-process composition. No data leaves this object via a real network."""

    def __init__(self, group, owner, roster, epoch, budget=4096):
        self._gate = TimedGate(group, owner, roster, epoch, budget)
        self._store = Peer(epoch, group, roster)
        self._enabled = False

    @property
    def spent(self):
        return self._gate.spent

    def set_enabled(self, enabled):
        self._gate.set_enabled(enabled)
        self._store.enabled = enabled
        self._enabled = enabled

    def advance(self, epoch):
        self._gate.advance(epoch)
        self._store.advance(epoch)

    def advance_tick(self, tick):
        self._gate.advance_tick(tick)

    def issue(self, origin):
        return self._gate.issue(origin)

    def cancel(self, origin):
        return self._gate.cancel(origin)

    def complete(self, origin, signature):
        return self._gate.complete(origin, signature)

    def close(self, origin, handle):
        return self._gate.close(origin, handle)

    def receive(self, origin, handle, raw):
        return self._gate.admit(origin, handle, raw, self._store.accept)

    def revoke(self, origin):
        if not self._gate.revoke(origin):
            return False
        old = self._store
        roster = {key: value for key, value in old.roster.items() if key != origin}
        replacement = Peer(old.now, old.group, roster)
        replacement.enabled = self._enabled
        replacement.records = {key: value for key, value in old.records.items() if key[0] != origin}
        self._store = replacement
        return True

    def counts(self):
        return self._store.counts() if self._enabled else (0, 0)

    def inventory(self):
        # Local diagnostic only; not a send API and no outgoing quota.
        return self._store.offer() if self._enabled else None


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.group = b'lab-group-000001'
        self.keys = {i: Ed25519PrivateKey.generate() for i in (1, 2, 3)}
        self.roster = {i: key.public_key() for i, key in self.keys.items()}
        self.node = Node(self.group, 0, self.roster, 10)
        self.node.set_enabled(True)
        self.one = self.entry(1, 4, 2)
        self.two = self.entry(2, 1, 3)

    def entry(self, origin, s, f, epoch=10):
        return sign(Batch(origin, epoch, s, f), self.keys[origin], self.group, epoch)

    def connect(self, origin):
        challenge = self.node.issue(origin)
        self.assertIsNotNone(challenge)
        handle = self.node.complete(origin, self.keys[origin].sign(challenge))
        self.assertIsNotNone(handle)
        return handle

    def test_signed_receive(self):
        handle = self.connect(1)
        self.assertTrue(self.node.receive(1, handle, record(self.one)))
        self.assertEqual(self.node.counts(), (4, 2))
        self.assertEqual(self.node.spent, 141)

    def test_no_session(self):
        self.assertFalse(self.node.receive(1, object(), record(self.one)))
        self.assertEqual(self.node.counts(), (0, 0))

    def test_relay_signed_origin(self):
        handle = self.connect(2)
        self.assertTrue(self.node.receive(2, handle, record(self.one)))
        self.assertEqual(self.node.counts(), (4, 2))

    def test_forgery_charged(self):
        handle = self.connect(2)
        fake = sign(Batch(1, 10, 4, 2), self.keys[2], self.group, 10)
        self.assertFalse(self.node.receive(2, handle, record(fake)))
        self.assertEqual(self.node.spent, 141)
        self.assertEqual(self.node.counts(), (0, 0))

    def test_revoke_removes_contribution_and_inventory(self):
        handle = self.connect(2)
        self.node.receive(2, handle, record(self.one))
        self.node.receive(2, handle, record(self.two))
        self.assertTrue(self.node.revoke(1))
        self.assertEqual(self.node.counts(), (1, 3))
        self.assertEqual(decode_inventory(self.node.inventory()), {digest(record(self.two))})

    def test_revoked_relay_rejected(self):
        self.node.revoke(1)
        handle = self.connect(2)
        self.assertFalse(self.node.receive(2, handle, record(self.one)))
        self.assertIsNone(self.node.issue(1))

    def test_revoke_invalidates_other_session(self):
        handle = self.connect(2)
        self.node.revoke(1)
        self.assertFalse(self.node.receive(2, handle, record(self.two)))
        self.assertTrue(self.node.receive(2, self.connect(2), record(self.two)))

    def test_revoke_conflict(self):
        handle = self.connect(2)
        other = self.entry(1, 5, 2)
        self.assertTrue(self.node.receive(2, handle, record(self.one, other)))
        self.node.revoke(1)
        self.assertEqual(decode_inventory(self.node.inventory()), set())

    def test_off_neutral_and_no_receive(self):
        handle = self.connect(1)
        self.node.receive(1, handle, record(self.one))
        self.node.set_enabled(False)
        self.assertEqual(self.node.counts(), (0, 0))
        self.assertIsNone(self.node.inventory())
        self.assertFalse(self.node.receive(1, handle, record(self.two)))
        self.node.set_enabled(True)
        self.assertEqual(self.node.counts(), (4, 2))
        self.assertFalse(self.node.receive(1, handle, record(self.two)))

    def test_revoke_off(self):
        handle = self.connect(1)
        self.node.receive(1, handle, record(self.one))
        self.node.set_enabled(False)
        self.node.revoke(1)
        self.node.set_enabled(True)
        self.assertEqual(self.node.counts(), (0, 0))

    def test_timeout_and_retry(self):
        first = self.node.issue(1)
        self.node.advance_tick(PENDING_TICKS)
        second = self.node.issue(1)
        self.assertNotEqual(first, second)
        self.assertIsNone(self.node.complete(1, self.keys[1].sign(first)))
        self.assertIsNotNone(self.connect(1))

    def test_pending_boundary(self):
        challenge = self.node.issue(1)
        self.node.advance_tick(PENDING_TICKS - 1)
        self.assertIsNotNone(self.node.complete(1, self.keys[1].sign(challenge)))

    def test_cancel_releases_slot(self):
        challenge = self.node.issue(1)
        self.assertTrue(self.node.cancel(1))
        self.assertFalse(self.node.cancel(1))
        self.assertIsNone(self.node.complete(1, self.keys[1].sign(challenge)))
        self.assertIsNotNone(self.connect(1))

    def test_session_timeout(self):
        handle = self.connect(1)
        self.node.advance_tick(SESSION_TICKS - 1)
        self.assertTrue(self.node.receive(1, handle, record(self.one)))
        self.node.advance_tick(SESSION_TICKS)
        self.assertFalse(self.node.receive(1, handle, record(self.two)))
        self.assertIsNotNone(self.connect(1))

    def test_clock_rollback(self):
        self.node.advance_tick(4)
        for value in (3, True, 4.0):
            with self.assertRaises(ValueError):
                self.node.advance_tick(value)

    def test_epoch_expiry_and_budget(self):
        handle = self.connect(1)
        self.node.receive(1, handle, record(self.one))
        self.node.advance(13)
        self.assertEqual(self.node.counts(), (0, 0))
        self.assertEqual(self.node.spent, 0)
        self.assertFalse(self.node.receive(1, handle, record(self.one)))
        self.assertFalse(self.node.receive(1, self.connect(1), record(self.one)))

    def test_lost_delivery_and_duplicate_retry(self):
        handle = self.connect(1)
        # Drop first attempted delivery; retry, then simulate lost acknowledgement.
        self.assertTrue(self.node.close(1, handle))
        retry = self.connect(1)
        self.assertTrue(self.node.receive(1, retry, record(self.one)))
        self.assertFalse(self.node.receive(1, retry, record(self.one)))
        self.assertEqual(self.node.counts(), (4, 2))
        self.assertEqual(self.node.spent, 282)

    def test_global_budget_no_double_accounting(self):
        self.node = Node(self.group, 0, self.roster, 10, budget=205)
        self.node.set_enabled(True)
        a, b = self.connect(1), self.connect(2)
        self.assertTrue(self.node.receive(1, a, record(self.one)))
        self.assertFalse(self.node.receive(2, b, record(self.two)))
        self.assertEqual(self.node.spent, 205)

    def test_timeout_releases_capacity(self):
        roster = {i: Ed25519PrivateKey.generate().public_key() for i in range(1, MAX_ACTIVE + 2)}
        node = Node(self.group, 0, roster, 10)
        node.set_enabled(True)
        for i in range(1, MAX_ACTIVE + 1):
            self.assertIsNotNone(node.issue(i))
        self.assertIsNone(node.issue(MAX_ACTIVE + 1))
        node.advance_tick(PENDING_TICKS)
        self.assertIsNotNone(node.issue(MAX_ACTIVE + 1))

    def test_epoch_and_off_clear_deadlines(self):
        self.node.issue(1)
        self.node.set_enabled(False)
        self.node.set_enabled(True)
        self.node.advance_tick(4)
        self.node.issue(1)
        self.node.advance(11)
        self.node.advance_tick(5)
        self.assertIsNotNone(self.connect(1))


if __name__ == '__main__':
    unittest.main()
