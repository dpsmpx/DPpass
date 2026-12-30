"""Offline SQLite quota experiment; no network, application data or peer identities."""

from contextlib import closing, contextmanager
from pathlib import Path
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

MAX_EPOCH = 0xffffffff
MAX_LIMIT = 1024 * 1024


def uint(value, maximum):
    return type(value) is int and 0 <= value <= maximum


class Budget:
    """One shared inbound/outbound ledger. Reserve before I/O, never refund on failure."""

    def __init__(self, path, limit):
        if not uint(limit, MAX_LIMIT) or limit == 0:
            raise ValueError('limit')
        self.path = Path(path).absolute()
        self.limit = limit

    @classmethod
    def create(cls, path, limit, epoch):
        if not uint(epoch, MAX_EPOCH):
            raise ValueError('epoch')
        ledger = cls(path, limit)
        # Explicit first provisioning only; never recreate a missing ledger on open.
        fd = os.open(ledger.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with ledger.transaction() as db:
            db.execute('CREATE TABLE quota (id INTEGER PRIMARY KEY CHECK(id=1), '
                       'epoch INTEGER NOT NULL, cap INTEGER NOT NULL, '
                       'rx INTEGER NOT NULL, tx INTEGER NOT NULL)')
            db.execute('INSERT INTO quota VALUES (1, ?, ?, 0, 0)', (epoch, limit))
        return ledger

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            with db:
                yield db

    def _state(self, db):
        rows = db.execute('SELECT id, epoch, cap, rx, tx FROM quota').fetchall()
        if len(rows) != 1:
            raise ValueError('missing or ambiguous quota')
        identity, epoch, cap, rx, tx = rows[0]
        if (identity != 1 or not uint(epoch, MAX_EPOCH) or cap != self.limit
                or not uint(cap, MAX_LIMIT) or not uint(rx, cap) or not uint(tx, cap)
                or rx + tx > cap):
            raise ValueError('invalid persisted quota')
        return epoch, rx, tx

    def state(self):
        with self.transaction() as db:
            return self._state(db)

    def advance(self, epoch):
        if not uint(epoch, MAX_EPOCH):
            raise ValueError('epoch')
        with self.transaction() as db:
            old, _, _ = self._state(db)
            if epoch < old:
                raise ValueError('clock rollback')
            if epoch > old:
                db.execute('UPDATE quota SET epoch=?, rx=0, tx=0 WHERE id=1', (epoch,))

    def reserve(self, epoch, *, rx=0, tx=0):
        if (not uint(epoch, MAX_EPOCH) or not uint(rx, self.limit)
                or not uint(tx, self.limit) or rx + tx == 0):
            return False
        with self.transaction() as db:
            old, used_rx, used_tx = self._state(db)
            if old != epoch or rx + tx > self.limit - used_rx - used_tx:
                return False
            db.execute('UPDATE quota SET rx=?, tx=? WHERE id=1', (used_rx + rx, used_tx + tx))
            return True


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'quota.db'
        self.ledger = Budget.create(self.path, 100, 10)

    def test_initial(self):
        self.assertEqual(self.ledger.state(), (10, 0, 0))

    def test_combined(self):
        self.assertTrue(self.ledger.reserve(10, rx=30, tx=70))
        self.assertEqual(self.ledger.state(), (10, 30, 70))
        self.assertFalse(self.ledger.reserve(10, tx=1))

    def test_reopen(self):
        self.ledger.reserve(10, rx=80)
        reopened = Budget(self.path, 100)
        self.assertFalse(reopened.reserve(10, tx=21))
        self.assertTrue(reopened.reserve(10, tx=20))

    def test_no_reset_same_epoch(self):
        self.ledger.reserve(10, tx=40)
        self.ledger.advance(10)
        self.assertEqual(self.ledger.state(), (10, 0, 40))

    def test_new_epoch(self):
        self.ledger.reserve(10, tx=100)
        self.ledger.advance(11)
        self.assertEqual(Budget(self.path, 100).state(), (11, 0, 0))

    def test_stale_and_future_reservations(self):
        for epoch in (9, 11):
            self.assertFalse(self.ledger.reserve(epoch, rx=1))
        self.assertEqual(self.ledger.state(), (10, 0, 0))

    def test_rollback(self):
        self.ledger.advance(12)
        with self.assertRaises(ValueError):
            self.ledger.advance(11)
        self.assertEqual(self.ledger.state(), (12, 0, 0))

    def test_invalid_values(self):
        for n in (-1, True, 1.0, '1', 101):
            self.assertFalse(self.ledger.reserve(10, rx=n))
            self.assertFalse(self.ledger.reserve(10, tx=n))
        self.assertFalse(self.ledger.reserve(10))
        self.assertFalse(self.ledger.reserve(True, tx=1))
        self.assertEqual(self.ledger.state(), (10, 0, 0))

    def test_no_partial_reservation(self):
        self.assertTrue(self.ledger.reserve(10, rx=90))
        self.assertFalse(self.ledger.reserve(10, rx=5, tx=6))
        self.assertEqual(self.ledger.state(), (10, 90, 0))

    def test_existing_create_rejected(self):
        self.ledger.reserve(10, rx=99)
        with self.assertRaises(FileExistsError):
            Budget.create(self.path, 100, 10)
        self.assertEqual(self.ledger.state(), (10, 99, 0))

    def test_missing_not_created(self):
        path = self.path.with_name('missing.db')
        with self.assertRaises(sqlite3.Error):
            Budget(path, 100).reserve(10, rx=1)
        self.assertFalse(path.exists())

    def test_limit_mismatch(self):
        with self.assertRaises(ValueError):
            Budget(self.path, 200).reserve(10, tx=1)
        self.assertEqual(self.ledger.state(), (10, 0, 0))

    def test_corrupt_state(self):
        with self.ledger.transaction() as db:
            db.execute('UPDATE quota SET rx=101')
        with self.assertRaises(ValueError):
            self.ledger.reserve(10, tx=1)

    def test_missing_row(self):
        with self.ledger.transaction() as db:
            db.execute('DELETE FROM quota')
        with self.assertRaises(ValueError):
            self.ledger.advance(11)

    def test_transaction_rollback(self):
        with self.assertRaises(RuntimeError):
            with self.ledger.transaction() as db:
                db.execute('UPDATE quota SET rx=90')
                raise RuntimeError('simulated failure before commit')
        self.assertEqual(self.ledger.state(), (10, 0, 0))

    def test_concurrent_reservations(self):
        def attempt(i):
            ledger = Budget(self.path, 100)
            return ledger.reserve(10, rx=7) if i % 2 else ledger.reserve(10, tx=7)
        with ThreadPoolExecutor(max_workers=8) as pool:
            accepted = sum(pool.map(attempt, range(40)))
        epoch, rx, tx = self.ledger.state()
        self.assertEqual((epoch, accepted, rx + tx), (10, 14, 98))

    def test_reservation_survives_failed_delivery(self):
        self.assertTrue(self.ledger.reserve(10, tx=70))
        # Failure after reservation: reopening does not refund the attempted send.
        self.assertFalse(Budget(self.path, 100).reserve(10, tx=70))
        self.assertEqual(self.ledger.state(), (10, 0, 70))


if __name__ == '__main__':
    unittest.main()
