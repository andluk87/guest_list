import io
import sqlite3
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from guestapp.routeros import RouterError
from guestapp.web import create_app, fetch_acl


class FakeRouter:
    def __init__(self):
        self.rows = [{'.id': '*1', 'address': '192.0.2.1', 'comment': 'b_l_2026'},
                     {'.id': '*2', 'address': '192.0.2.2', 'comment': 'other'},
                     {'.id': '*3', 'address': '192.0.2.3', 'comment': 'b_l_2026', 'dynamic': 'true'}]
        self.writes = []
        self.next_id = 10
        self.fail_remove = False

    def command(self, *words):
        path = words[0]
        if path == '/ppp/active/print':
            return [{'name': 'subscriber', 'address': '192.0.2.4'}]
        if path == '/system/resource/print':
            return [{'version': '7.20'}]
        if path.endswith('/print'):
            return [dict(row) for row in self.rows]
        self.writes.append(words)
        fields = dict(tuple(word[1:].split('=', 1)) for word in words[1:])
        if path.endswith('/add'):
            self.next_id += 1
            self.rows.append({'.id': '*' + str(self.next_id), **fields})
        elif path.endswith('/remove'):
            if self.fail_remove:
                raise TimeoutError('operation outcome unknown')
            self.rows = [row for row in self.rows if row['.id'] != fields['.id']]
        else:
            raise RouterError('unexpected command')


class GuestListTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = str(Path(directory.name) / 'data')
        self.key = Fernet.generate_key()
        self.source = {'192.0.2.4'}
        self.api = FakeRouter()
        self.config = {'TESTING': True, 'ADMIN_PASSWORD': 'fixture', 'DATA_KEY': self.key.decode(),
                       'DATABASE': self.database, 'SYNC_INTERVAL': '0'}
        with sqlite3.connect(self.database) as db:
            db.execute('''CREATE TABLE routers (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL,
                port INTEGER NOT NULL, version INTEGER NOT NULL, username TEXT NOT NULL,
                password BLOB NOT NULL, tls INTEGER NOT NULL, UNIQUE(host,port))''')
            db.execute('INSERT INTO routers VALUES (1,?,?,?,?,?,?,0)',
                       ('Original', '192.0.2.254', 8728, 7, 'user', Fernet(self.key).encrypt(b'pass')))
        self.addCleanup(patch.stopall)
        mock_fetch = patch('guestapp.web.fetch_acl', side_effect=self.fetch)
        mock_connect = patch('guestapp.web.connect', side_effect=self.connect)
        mock_fetch.start()
        mock_connect.start()
        self.app = create_app(self.config)
        self.ops = self.app.extensions['operations']
        self.client = self.app.test_client()
        self.client.get('/login')
        self.assertEqual(self.post('/login', username='admin', password='fixture').status_code, 302)
        self.client.get('/')

    def fetch(self, *_):
        if self.source is None:
            raise OSError('ACL unavailable')
        return self.source

    @contextmanager
    def connect(self, router, password):
        self.assertEqual(password, 'pass')
        if router['host'] == '192.0.2.253':
            raise TimeoutError('unreachable')
        yield self.api

    def post(self, url, **fields):
        with self.client.session_transaction() as session:
            fields['csrf'] = session['csrf']
        return self.client.post(url, data=fields)

    def complete(self):
        for _ in range(500):
            if not self.ops.lock.locked():
                break
            time.sleep(.01)
        self.assertFalse(self.ops.lock.locked())
        with sqlite3.connect(self.database) as db:
            import json
            row = db.execute('SELECT id,body FROM operations ORDER BY id DESC LIMIT 1').fetchone()
        return row[0], json.loads(row[1])

    def preview(self):
        *_, digest, _ = self.ops.make_preview()
        return digest

    def test_existing_database_and_sections(self):
        for route in ['/', '/status', '/routers', '/routers/1/edit', '/routers/1/entries',
                      '/preview', '/blocks', '/blocks?format=csv', '/differences', '/history', '/settings']:
            self.assertEqual(self.client.get(route).status_code, 200, route)
        self.assertIn('Original', self.client.get('/routers').get_data(as_text=True))
        self.assertIn('192.0.2.4', self.post('/lookup', query='subscriber', router_id='all').get_data(as_text=True))
        restarted = create_app(self.config)
        self.assertEqual(restarted.extensions['operations'].settings()['interval'], 0)

    def test_dry_run_and_confirmed_apply_and_restore(self):
        self.assertEqual(self.client.get('/preview').status_code, 200)
        self.assertEqual(self.api.writes, [])
        self.assertEqual(self.post('/sync', confirmation=self.preview()).status_code, 302)
        operation_id, result = self.complete()
        self.assertEqual(result['stage'], 'Успешно')
        self.assertEqual({row['address'] for row in self.api.rows}, {'192.0.2.2', '192.0.2.3', '192.0.2.4'})
        self.assertIn('192.0.2.1', self.client.get(f'/history/{operation_id}').get_data(as_text=True))
        self.assertIn(f'/history/{operation_id}', self.client.get('/history?ip=192.0.2.1').get_data(as_text=True))
        self.api.writes.clear()
        self.assertTrue(self.ops.start(confirmation=self.preview()))
        _, result = self.complete()
        self.assertEqual(result['stage'], 'Успешно')
        self.assertFalse(self.api.writes)
        *_, token, _ = self.ops.restore_preview(operation_id)
        self.assertTrue(self.ops.start(confirmation=token, restore_id=operation_id))
        _, result = self.complete()
        self.assertEqual(result['stage'], 'Успешно')
        self.assertEqual({row['address'] for row in self.api.rows}, {'192.0.2.1', '192.0.2.2', '192.0.2.3'})

    def test_empty_failed_and_stale_acl(self):
        token = self.preview()
        for source, status in [(set(), 'Заблокировано защитой'), (None, 'Ошибка'),
                               ({'192.0.2.4', '192.0.2.5'}, 'Заблокировано защитой')]:
            self.source = source
            self.assertTrue(self.ops.start(automatic=not source, confirmation=token if source else None))
            self.assertEqual(self.complete()[1]['stage'], status)
            self.assertFalse(self.api.writes)

    def test_offline_subscriber_in_acl_keeps_entry(self):
        self.source = {'192.0.2.1'}
        self.assertTrue(self.ops.start(confirmation=self.preview()))
        self.assertEqual(self.complete()[1]['stage'], 'Успешно')
        self.assertFalse(self.api.writes)

    def test_concurrent_launch_rejected_and_partial_write_recorded(self):
        self.api.fail_remove = True
        token = self.preview()
        with self.ops.lock:
            self.assertFalse(self.ops.start(confirmation=token))
        self.assertTrue(self.ops.start(confirmation=token))
        _, result = self.complete()
        self.assertEqual(result['stage'], 'Частично выполнено')
        self.assertEqual(result['results'][0]['added'], ['192.0.2.4'])
        self.assertEqual(result['results'][0]['pending'], '192.0.2.1')
        self.assertFalse(result['results'][0]['verified'])

    def test_unreachable_router_does_not_prevent_other_processing(self):
        with sqlite3.connect(self.database) as db:
            password = db.execute('SELECT password FROM routers WHERE id=1').fetchone()[0]
            db.execute('INSERT INTO routers (name,host,port,version,username,password,tls) '
                       'VALUES (?,?,?,?,?,?,0)', ('Offline', '192.0.2.253', 8728, 7, 'user', password))
        self.assertTrue(self.ops.start(confirmation=self.preview()))
        result = self.complete()[1]
        self.assertEqual(result['stage'], 'Частично выполнено')
        self.assertTrue(any(row.get('verified') for row in result['results']))
        self.assertTrue(any(row.get('error') for row in result['results']))

    def test_empty_acl_explicitly_confirmed(self):
        self.source = set()
        self.assertTrue(self.ops.start(confirmation=self.preview()))
        _, result = self.complete()
        self.assertEqual(result['stage'], 'Успешно')
        self.assertEqual({row['address'] for row in self.api.rows}, {'192.0.2.2', '192.0.2.3'})

    def test_acl_payload_validation_and_reasons(self):
        with patch('guestapp.web.build_opener') as build:
            opener = build.return_value
            opener.open.return_value = io.BytesIO(
                b'["192.0.2.4", {"ip":"192.0.2.4","reason":"billing"}]')
            acl = fetch_acl('http://acl.example', 'http://proxy.example:8080')
            self.assertEqual(acl, {'192.0.2.4'})
            self.assertEqual(acl.reasons, {'192.0.2.4': 'billing'})
            self.ops.remember_acl(acl)
            self.assertIn('billing', self.client.get('/blocks').get_data(as_text=True))
            for invalid in [b'["192.0.2.4", "bad"]', b'["192.0.2.4"', b'{}']:
                opener.open.return_value = io.BytesIO(invalid)
                with self.assertRaises(ValueError):
                    fetch_acl('http://acl.example', '')

    def test_telegram_deduplication_and_recovery(self):
        self.app.config.update(TELEGRAM_TOKEN='fixture', TELEGRAM_CHAT_ID='1')
        incident = {'error': 'ACL unavailable', 'results': [], 'stage': 'Ошибка'}
        recovered = {'results': [], 'stage': 'Успешно'}
        with patch('guestapp.operations.urlopen', side_effect=lambda *a, **k: io.BytesIO(b'{"ok":true}')) as send:
            for result in (recovered, incident, incident, recovered, recovered):
                self.ops.notify(result)
            self.assertEqual(send.call_count, 2)

    def test_mass_threshold_requires_plan(self):
        values = self.ops.settings()
        values['max_add'] = 0
        self.assertEqual(self.post('/settings', **values).status_code, 302)
        self.assertTrue(self.ops.start(automatic=True))
        _, result = self.complete()
        self.assertEqual(result['stage'], 'Заблокировано защитой')
        self.assertFalse(self.api.writes)
        self.assertTrue(self.ops.start(confirmation=self.preview()))
        self.assertEqual(self.complete()[1]['stage'], 'Успешно')


if __name__ == '__main__':
    unittest.main()
