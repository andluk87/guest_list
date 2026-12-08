import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from guestapp.sources import parse_addresses
from guestapp.web import create_app


class AclHistoryTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = str(Path(directory.name) / 'data')
        self.config = {'TESTING': True, 'ADMIN_PASSWORD': 'fixture',
                       'DATA_KEY': Fernet.generate_key().decode(), 'DATABASE': self.database}
        with sqlite3.connect(self.database) as db:
            db.execute('CREATE TABLE acl_state (ip TEXT PRIMARY KEY, present INTEGER, first_seen TEXT, changed TEXT, reason TEXT)')
            db.execute('INSERT INTO acl_state VALUES (?,?,?,?,?)',
                       ('192.0.2.9', 0, '2026-12-01T10:00:00+00:00', '2026-12-02T10:00:00+00:00', 'historical'))
        self.app = create_app(self.config)
        self.operations = self.app.extensions['operations']
        self.history = self.operations.acl_history
        self.client = self.app.test_client()
        self.client.get('/login')
        with self.client.session_transaction() as session:
            token = session['csrf']
        self.client.post('/login', data={'csrf': token, 'username': 'admin', 'password': 'fixture'})

    def test_arrival_departure_return_and_failed_check(self):
        payloads = [b'[{"ip":"192.0.2.1","reason":"billing"}]', b'[]', b'["192.0.2.1"]']
        feeds = [parse_addresses(payload) for payload in payloads]
        stamps = ['2026-12-09T10:00:00+00:00', '2026-12-09T10:05:00+00:00',
                  '2026-12-09T10:10:00+00:00', '2026-12-09T10:15:00+00:00']
        with patch.object(self.operations, 'fetch_acl', side_effect=[feeds[0], TimeoutError('timeout'), *feeds[1:]]), \
                patch('guestapp.operations.now', side_effect=stamps):
            self.operations.fresh_acl()
            with self.assertRaises(TimeoutError):
                self.operations.fresh_acl()
            self.assertEqual(self.history.summaries()[0]['present'], 1)
            self.operations.fresh_acl()
            self.operations.fresh_acl()
        rows, counts = self.history.events(0, '192.0.2.1', '', None, None)
        self.assertEqual(counts, {'added': 2, 'removed': 1})
        self.assertEqual([(row['action'], row['observed']) for row in rows],
                         [('added', stamps[3]), ('removed', stamps[2]), ('added', stamps[0])])
        self.assertEqual(rows[1]['reason'], 'billing')
        checks, total = self.history.checks(0)
        self.assertEqual(total, 4)
        self.assertIsNone(checks[2]['total'])
        self.assertEqual(checks[2]['error'], 'timeout')
        response = self.client.get('/sources/0/history?ip=192.0.2.1&action=removed&start=2026-12-09&end=2026-12-09')
        self.assertEqual(response.status_code, 200)
        self.assertIn('192.0.2.1', response.get_data(as_text=True))
        export = self.client.get('/sources/0/history?ip=192.0.2.1&format=csv')
        self.assertEqual(export.get_data(as_text=True).count('192.0.2.1'), 3)

    def test_legacy_migration_and_source_isolation(self):
        self.history.snapshot(1, {'192.0.2.9'}, '2026-12-09T10:00:00+00:00')
        self.history.snapshot(1, set(), '2026-12-09T10:01:00+00:00')
        restarted = create_app(self.config).extensions['operations'].acl_history
        rows, counts = restarted.events(0, '192.0.2.9', '', None, None)
        self.assertEqual(counts, {'added': 1, 'removed': 1})
        self.assertTrue(all(row['check_id'] is None for row in rows))
        new_rows, _ = restarted.events(1, '192.0.2.9', '', None, None)
        self.assertTrue(all(row['check_id'] is not None for row in new_rows))
        self.assertEqual(restarted.summaries()[1]['present'], 0)
