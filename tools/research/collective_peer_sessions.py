"""Offline session admission experiment. No network, persistence or channel encryption."""

import secrets
import struct
import unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOMAIN = b'DPpass synthetic session v1\x00'
BODY = struct.Struct('>16sHHII32s')
MAX_PEERS = 64
MAX_ACTIVE = 16
MAX_FRAME = 2053
MAX_EPOCH_BYTES = 4096


class Gate:
    def __init__(self, group, owner, roster, epoch, budget=MAX_EPOCH_BYTES):
        if type(group) is not bytes or len(group) != 16:
            raise ValueError('group')
        if not self.valid_id(owner) or not self.valid_epoch(epoch) or owner in roster:
            raise ValueError('owner or epoch')
        if len(roster) > MAX_PEERS or any(not self.valid_id(k) or not isinstance(v, Ed25519PublicKey)
                                         for k, v in roster.items()):
            raise ValueError('roster')
        if len({v.public_bytes_raw() for v in roster.values()}) != len(roster):
            raise ValueError('duplicate key')
        if type(budget) is not int or not 1 <= budget <= MAX_EPOCH_BYTES:
            raise ValueError('budget')
        self.group, self.owner, self.epoch, self.budget = group, owner, epoch, budget
        self._roster = dict(roster)
        self._generation = 0
        self._enabled = False
        self._pending = {}
        self._sessions = {}
        self.spent = 0

    @staticmethod
    def valid_id(value):
        return type(value) is int and 0 <= value < 1000

    @staticmethod
    def valid_epoch(value):
        return type(value) is int and 0 <= value <= 0xffffffff

    def _invalidate(self):
        self._pending.clear()
        self._sessions.clear()

    def set_enabled(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('enabled')
        self._enabled = enabled
        if not enabled:
            self._invalidate()

    def advance(self, epoch):
        if not self.valid_epoch(epoch) or epoch < self.epoch:
            raise ValueError('epoch')
        if epoch != self.epoch:
            self.epoch = epoch
            self.spent = 0
            self._invalidate()

    def revoke(self, origin):
        if not self.valid_id(origin) or origin not in self._roster:
            return False
        if self._generation == 0xffffffff:
            raise OverflowError('generation')
        del self._roster[origin]
        self._generation += 1
        self._invalidate()
        return True

    def issue(self, origin):
        if not self._enabled or not self.valid_id(origin) or origin not in self._roster:
            return None
        if origin in self._pending or origin in self._sessions:
            return None
        if len(self._pending) + len(self._sessions) >= MAX_ACTIVE:
            return None
        challenge = DOMAIN + BODY.pack(self.group, self.owner, origin, self.epoch,
                                       self._generation, secrets.token_bytes(32))
        self._pending[origin] = challenge
        return challenge

    def _charge(self, size):
        if size > self.budget - self.spent:
            return False
        self.spent += size
        return True

    def complete(self, origin, signature):
        if not self._enabled or not self.valid_id(origin):
            return None
        challenge = self._pending.pop(origin, None)
        if challenge is None or type(signature) is not bytes:
            return None
        if not self._charge(len(signature)) or len(signature) != 64:
            return None
        try:
            self._roster[origin].verify(signature, challenge)
        except InvalidSignature:
            return None
        # Opaque in-process handle; never transmit as a bearer token.
        handle = object()
        self._sessions[origin] = handle
        return handle

    def close(self, origin, handle):
        if self.valid_id(origin) and handle is not None and self._sessions.get(origin) is handle:
            del self._sessions[origin]
            return True
        return False

    def admit(self, origin, handle, raw, consume):
        # The caller already owns raw bytes; real framing must bound allocation earlier.
        if (not self._enabled or not self.valid_id(origin) or handle is None
                or self._sessions.get(origin) is not handle or type(raw) is not bytes):
            return False
        if not self._charge(len(raw)) or not 1 <= len(raw) <= MAX_FRAME:
            return False
        return bool(consume(raw))


class GateTests(unittest.TestCase):
    def setUp(self):
        self.keys = {i: Ed25519PrivateKey.generate() for i in (1, 2)}
        self.roster = {i: k.public_key() for i, k in self.keys.items()}
        self.group = b'lab-group-000001'
        self.gate = self.make()
        self.gate.set_enabled(True)

    def make(self, group=None, owner=0, budget=MAX_EPOCH_BYTES):
        return Gate(self.group if group is None else group, owner, self.roster, 10, budget)

    def open(self, origin=1):
        return self.gate.complete(origin, self.keys[origin].sign(self.gate.issue(origin)))

    def test_default_off(self):
        self.assertIsNone(self.make().issue(1))

    def test_unknown_origin(self):
        for origin in (3, True, [], -1):
            self.assertIsNone(self.gate.issue(origin))

    def test_admit(self):
        handle = self.open()
        self.assertIsNotNone(handle)
        self.assertTrue(self.gate.admit(1, handle, b'x', lambda raw: raw == b'x'))
        self.assertEqual(self.gate.spent, 65)

    def test_wrong_signer_and_consumption(self):
        challenge = self.gate.issue(1)
        self.assertIsNone(self.gate.complete(1, self.keys[2].sign(challenge)))
        self.assertIsNone(self.gate.complete(1, self.keys[1].sign(challenge)))
        self.assertIsNotNone(self.open())

    def test_replay_new_challenge(self):
        old = self.gate.issue(1)
        proof = self.keys[1].sign(old)
        handle = self.gate.complete(1, proof)
        self.assertTrue(self.gate.close(1, handle))
        self.assertNotEqual(old, self.gate.issue(1))
        self.assertIsNone(self.gate.complete(1, proof))

    def test_group_and_receiver_binding(self):
        for other in (self.make(group=b'lab-group-000002'), self.make(owner=3)):
            other.set_enabled(True)
            foreign = other.issue(1)
            self.gate.issue(1)
            self.assertIsNone(self.gate.complete(1, self.keys[1].sign(foreign)))

    def test_revoke_invalidates_all(self):
        handle = self.open()
        challenge = self.gate.issue(2)
        self.assertTrue(self.gate.revoke(1))
        self.assertFalse(self.gate.revoke(1))
        self.assertIsNone(self.gate.issue(1))
        self.assertIsNone(self.gate.complete(2, self.keys[2].sign(challenge)))
        self.assertFalse(self.gate.admit(1, handle, b'x', lambda _: True))
        self.assertIsNotNone(self.open(2))

    def test_off_invalidates_and_preserves_budget(self):
        handle = self.open()
        self.gate.set_enabled(False)
        self.gate.set_enabled(True)
        self.assertFalse(self.gate.admit(1, handle, b'x', lambda _: True))
        self.assertEqual(self.gate.spent, 64)

    def test_epoch_invalidates(self):
        handle = self.open()
        self.gate.advance(10)
        self.assertTrue(self.gate.admit(1, handle, b'x', lambda _: True))
        self.gate.advance(11)
        self.assertFalse(self.gate.admit(1, handle, b'x', lambda _: True))
        self.assertEqual(self.gate.spent, 0)
        with self.assertRaises(ValueError):
            self.gate.advance(10)

    def test_reject_foreign_and_null_handle(self):
        handle = self.open()
        for origin, token in ((2, handle), (2, None), (1, object())):
            self.assertFalse(self.gate.admit(origin, token, b'x', lambda _: True))
        self.assertEqual(self.gate.spent, 64)

    def test_invalid_frame_charged_before_consume(self):
        handle = self.open()
        for raw in (b'', b'x' * (MAX_FRAME + 1)):
            self.assertFalse(self.gate.admit(1, handle, raw, lambda _: self.fail('consume')))
        self.assertEqual(self.gate.spent, 64 + MAX_FRAME + 1)

    def test_global_budget(self):
        self.gate = self.make(budget=130)
        self.gate.set_enabled(True)
        a, b = self.open(), self.open(2)
        self.assertTrue(self.gate.admit(1, a, b'xx', lambda _: True))
        self.assertFalse(self.gate.admit(2, b, b'x', lambda _: self.fail('consume')))
        self.assertEqual(self.gate.spent, 130)

    def test_invalid_signature_charged(self):
        self.gate.issue(1)
        self.assertIsNone(self.gate.complete(1, b'bad'))
        self.assertEqual(self.gate.spent, 3)

    def test_no_pending_overwrite(self):
        challenge = self.gate.issue(1)
        self.assertIsNone(self.gate.issue(1))
        self.assertIsNotNone(self.gate.complete(1, self.keys[1].sign(challenge)))
        self.assertIsNone(self.gate.issue(1))

    def test_capacity(self):
        roster = {i: Ed25519PrivateKey.generate().public_key() for i in range(1, MAX_ACTIVE + 2)}
        gate = Gate(self.group, 0, roster, 10)
        gate.set_enabled(True)
        for origin in range(1, MAX_ACTIVE + 1):
            self.assertIsNotNone(gate.issue(origin))
        self.assertIsNone(gate.issue(MAX_ACTIVE + 1))
        gate.advance(11)
        self.assertIsNotNone(gate.issue(MAX_ACTIVE + 1))

    def test_roster_copy_and_duplicate_key(self):
        self.roster.clear()
        self.assertIsNotNone(self.open())
        public = self.keys[1].public_key()
        with self.assertRaises(ValueError):
            Gate(self.group, 0, {1: public, 2: public}, 10)

    def test_close_releases_handle(self):
        handle = self.open()
        self.assertFalse(self.gate.close(1, object()))
        self.assertTrue(self.gate.close(1, handle))
        self.assertFalse(self.gate.admit(1, handle, b'x', lambda _: True))
        self.assertIsNotNone(self.open())

    def test_rejected_application_frame_still_charged(self):
        handle = self.open()
        self.assertFalse(self.gate.admit(1, handle, b'bad', lambda _: False))
        self.assertEqual(self.gate.spent, 67)


if __name__ == '__main__':
    unittest.main()
