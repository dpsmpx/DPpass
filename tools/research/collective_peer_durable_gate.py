"""Offline composition of session admission and durable bidirectional quota.

No network I/O, wire framing, application data or persistent trust roster.
One serialized session owner; the SQLite ledger is the quota authority.
"""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from collective_peer_budget import Budget
from collective_peer_sessions import Gate, MAX_FRAME


class DurableGate(Gate):
    def __init__(self, group, owner, roster, epoch, ledger):
        super().__init__(group, owner, roster, epoch, ledger.limit)
        self.ledger = ledger
        self.fault = None
        if not self._refresh():
            raise ValueError('quota unavailable or epoch mismatch')

    def _stop(self, reason):
        self.fault = reason
        super().set_enabled(False)
        return False

    def _refresh(self):
        if self.fault is not None:
            return False
        try:
            epoch, rx, tx = self.ledger.state()
        except (sqlite3.Error, OSError, ValueError):
            return self._stop('quota_unavailable')
        if epoch != self.epoch:
            return self._stop('quota_epoch_mismatch')
        self.spent = rx + tx  # Diagnostic snapshot only, not a reservation.
        return True

    def set_enabled(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('enabled')
        if enabled and not self._refresh():
            return False
        super().set_enabled(enabled)
        return True

    def _reserve(self, *, rx=0, tx=0):
        if not self._enabled or not self._refresh():
            return False
        try:
            accepted = self.ledger.reserve(self.epoch, rx=rx, tx=tx)
        except (sqlite3.Error, OSError, ValueError):
            return self._stop('quota_unavailable')
        # If the ledger changed epochs meanwhile, never release a payload.
        return self._refresh() and accepted

    def _charge(self, size):
        return self._reserve(rx=size)

    def issue(self, origin):
        challenge = super().issue(origin)
        if challenge is None:
            return None
        if not self._reserve(tx=len(challenge)):
            self._pending.pop(origin, None)
            return None
        return challenge

    def reserve_outbound(self, origin, handle, raw):
        """Reserve modeled bytes only. No sending or reusable transport permit."""
        if (not self._enabled or not self.valid_id(origin) or handle is None
                or self._sessions.get(origin) is not handle or type(raw) is not bytes
                or not 1 <= len(raw) <= MAX_FRAME):
            return False
        return self._reserve(tx=len(raw))

    def advance(self, epoch):
        if not self.valid_epoch(epoch) or epoch < self.epoch:
            raise ValueError('epoch')
        if not self._refresh():
            return False
        try:
            self.ledger.advance(epoch)
        except (sqlite3.Error, OSError, ValueError):
            return self._stop('quota_unavailable')
        super().advance(epoch)
        return self._refresh()


class DurableGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'quota.db'
        self.keys = {i: Ed25519PrivateKey.generate() for i in (1, 2)}
        self.roster = {i: k.public_key() for i, k in self.keys.items()}
        self.group = b'lab-group-000001'
        self.ledger = Budget.create(self.path, 4096, 10)
        self.gate = self.make()
        self.assertTrue(self.gate.set_enabled(True))

    def make(self, epoch=10):
        return DurableGate(self.group, 0, self.roster, epoch, Budget(self.path, 4096))

    def connect(self, origin=1):
        challenge = self.gate.issue(origin)
        self.assertIsNotNone(challenge)
        handle = self.gate.complete(origin, self.keys[origin].sign(challenge))
        self.assertIsNotNone(handle)
        return handle, len(challenge)

    def test_default_off(self):
        gate = self.make()
        self.assertIsNone(gate.issue(1))
        self.assertEqual(self.ledger.state(), (10, 0, 0))

    def test_handshake_and_bidirectional_frames(self):
        handle, size = self.connect()
        self.assertTrue(self.gate.admit(1, handle, b'ab', lambda raw: raw == b'ab'))
        self.assertTrue(self.gate.reserve_outbound(1, handle, b'xyz'))
        self.assertEqual(self.ledger.state(), (10, 66, size + 3))

    def test_reopen_preserves_quota_not_handle(self):
        handle, size = self.connect()
        gate = self.make()
        gate.set_enabled(True)
        self.assertFalse(gate.reserve_outbound(1, handle, b'x'))
        self.assertEqual(gate.spent, 64 + size)
        self.assertIsNotNone(gate.issue(1))
        self.assertEqual(self.ledger.state(), (10, 64, 2 * size))

    def test_challenge_budget_rejection_clears_pending(self):
        self.ledger.reserve(10, tx=4096)
        self.assertIsNone(self.gate.issue(1))
        self.assertFalse(self.gate._pending)
        self.assertIsNone(self.gate.issue(1))
        self.assertIsNone(self.gate.fault)

    def test_signature_budget_rejection_consumes_challenge(self):
        challenge = self.gate.issue(1)
        self.ledger.reserve(10, tx=4096 - len(challenge))
        signature = self.keys[1].sign(challenge)
        self.assertIsNone(self.gate.complete(1, signature))
        self.assertIsNone(self.gate.complete(1, signature))
        self.assertEqual(self.ledger.state(), (10, 0, 4096))

    def test_invalid_signature_charged(self):
        challenge = self.gate.issue(1)
        self.assertIsNone(self.gate.complete(1, self.keys[2].sign(challenge)))
        self.assertEqual(self.ledger.state(), (10, 64, len(challenge)))

    def test_invalid_application_frame_charged(self):
        handle, size = self.connect()
        self.assertFalse(self.gate.admit(1, handle, b'bad', lambda _: False))
        self.assertEqual(self.ledger.state(), (10, 67, size))

    def test_shared_budget_across_contacts(self):
        a, size = self.connect(1)
        b, size_b = self.connect(2)
        used = 128 + size + size_b
        self.assertTrue(self.ledger.reserve(10, tx=4096 - used - 2))
        self.assertTrue(self.gate.reserve_outbound(1, a, b'xx'))
        self.assertFalse(self.gate.admit(2, b, b'x', lambda _: self.fail('consume')))
        self.assertEqual(sum(self.ledger.state()[1:]), 4096)

    def test_off_preserves_budget_and_invalidates(self):
        handle, size = self.connect()
        self.gate.set_enabled(False)
        self.assertIsNone(self.gate.issue(2))
        self.gate.set_enabled(True)
        self.assertFalse(self.gate.reserve_outbound(1, handle, b'x'))
        self.assertEqual(self.ledger.state(), (10, 64, size))

    def test_revoke_preserves_budget_and_invalidates(self):
        handle, size = self.connect()
        self.assertTrue(self.gate.revoke(1))
        self.assertFalse(self.gate.reserve_outbound(1, handle, b'x'))
        self.assertIsNone(self.gate.issue(1))
        self.assertEqual(self.ledger.state(), (10, 64, size))

    def test_epoch_advance_invalidates_and_resets(self):
        handle, size = self.connect()
        self.assertTrue(self.gate.advance(10))
        self.assertEqual(self.ledger.state(), (10, 64, size))
        self.assertTrue(self.gate.advance(11))
        self.assertEqual(self.ledger.state(), (11, 0, 0))
        self.assertFalse(self.gate.reserve_outbound(1, handle, b'x'))
        with self.assertRaises(ValueError):
            self.gate.advance(10)

    def test_external_epoch_change_latches_fault(self):
        handle, _ = self.connect()
        self.ledger.advance(11)
        self.assertFalse(self.gate.reserve_outbound(1, handle, b'x'))
        self.assertEqual(self.gate.fault, 'quota_epoch_mismatch')
        self.assertFalse(self.gate.set_enabled(True))
        self.assertIsNone(self.gate.issue(2))
        self.assertFalse(self.gate.advance(11))
        self.assertEqual(self.ledger.state(), (11, 0, 0))

    def test_corrupt_state_stops_all_sessions(self):
        a, _ = self.connect(1)
        b, _ = self.connect(2)
        with self.ledger.transaction() as db:
            db.execute('UPDATE quota SET rx=-1')
        self.assertFalse(self.gate.admit(1, a, b'x', lambda _: self.fail('consume')))
        self.assertFalse(self.gate.reserve_outbound(2, b, b'x'))
        self.assertFalse(self.gate.set_enabled(True))
        self.assertEqual(self.gate.fault, 'quota_unavailable')
        self.assertFalse(self.gate._sessions)

    def test_missing_ledger_does_not_recreate(self):
        handle, _ = self.connect()
        self.path.unlink()
        self.assertFalse(self.gate.reserve_outbound(1, handle, b'x'))
        self.assertFalse(self.path.exists())
        self.assertFalse(self.gate.set_enabled(True))

    def test_invalid_outbound_frame_or_handle_not_reserved(self):
        handle, size = self.connect()
        for origin, token, raw in ((2, handle, b'x'), (1, object(), b'x'),
                                  (1, handle, b''), (1, handle, b'x' * (MAX_FRAME + 1)),
                                  (1, handle, bytearray(b'x'))):
            self.assertFalse(self.gate.reserve_outbound(origin, token, raw))
        self.assertEqual(self.ledger.state(), (10, 64, size))

    def test_wrong_epoch_constructor_refuses(self):
        with self.assertRaises(ValueError):
            self.make(epoch=11)
        self.assertEqual(self.ledger.state(), (10, 0, 0))

    def test_failed_delivery_does_not_refund(self):
        handle, size = self.connect()
        self.assertTrue(self.gate.reserve_outbound(1, handle, b'abc'))
        self.gate.close(1, handle)
        self.assertEqual(self.ledger.state(), (10, 64, size + 3))
        self.assertEqual(self.make().spent, 64 + size + 3)


if __name__ == '__main__':
    unittest.main()
