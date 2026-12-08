import sqlite3
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from guestapp.sources import parse_addresses
from guestapp.web import create_app


class Router:
    def __init__(self):
        self.commands = []
        self.rows = []

    def command(self, *words):
        self.commands.append(words)
        path = words[0]
        if path == '/ppp/active/print':
            return [{'name': 'subscriber', 'address': '192.0.2.31'}]
        if path.endswith('/print'):
            target = words[1].removeprefix('?list=')
            return [row.copy() for row in self.rows if row['list'] == target]
        if path.endswith('/add'):
            self.rows.append({'.id': str(len(self.rows) + 1),
                              **dict(word[1:].split('=', 1) for word in words[1:])})
            return []
        raise AssertionError(words)


class ConfigurationTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = str(Path(directory.name) / 'data')
        self.app = create_app({'TESTING': True, 'ADMIN_PASSWORD': 'fixture',
                               'DATA_KEY': Fernet.generate_key().decode(), 'DATABASE': self.database})
        self.ops = self.app.extensions['operations']
        self.client = self.app.test_client()
        self.client.get('/login')
        self.assertEqual(self.post('/login', username='admin', password='fixture').status_code, 302)
        self.client.get('/')

    def post(self, path, **fields):
        with self.client.session_transaction() as session:
            fields['csrf'] = session['csrf']
        return self.client.post(path, data=fields)

    def test_parser_formats_and_malformed_input(self):
        source = b'{"data":{"items":[{"address":"192.0.2.3","why":"unpaid"}]}}'
        result = parse_addresses(source, {'path': 'data.items', 'ip_field': 'address', 'reason_field': 'why'})
        self.assertEqual(result.reasons, {'192.0.2.3': 'unpaid'})
        self.assertEqual(parse_addresses(b'192.0.2.3\n192.0.2.3\n', {'format': 'text'}), {'192.0.2.3'})
        self.assertEqual(parse_addresses(b'addr;note\n192.0.2.3;unpaid\n', {
            'format': 'csv', 'ip_field': 'addr', 'reason_field': 'note', 'delimiter': ';'}).reasons,
            {'192.0.2.3': 'unpaid'})
        for payload, config in [(source, {'path': 'missing'}),
                                (b'ip,reason\n192.0.2.3\n', {'format': 'csv'}),
                                (b'192.0.2.3\ninvalid\n', {'format': 'text'})]:
            with self.assertRaises(ValueError):
                parse_addresses(payload, config)

    def test_create_api_profile_during_sync(self):
        with self.ops.lock:
            self.assertEqual(self.post('/profiles/new', name='Remote', username='apiuser',
                                       password='fixture-router').status_code, 302)
            duplicate = self.post('/profiles/new', name='Remote', username='apiuser', password='fixture-router')
            self.assertEqual(duplicate.status_code, 400)
            edit = self.post('/profiles/1', name='Changed', username='apiuser', password='fixture-router')
            self.assertEqual(edit.status_code, 409)
            self.assertIn('после завершения синхронизации', edit.get_data(as_text=True))
            self.assertTrue(self.ops.lock.locked())
        self.assertIn('Remote', self.client.get('/profiles').get_data(as_text=True))

    def test_profiles_bulk_and_source_assignment(self):
        for route in ['/profiles', '/profiles/new', '/sources', '/sources/0', '/sources/new', '/routers/bulk']:
            self.assertEqual(self.client.get(route).status_code, 200, route)
        self.assertEqual(self.post('/profiles/new', name='Remote', username='apiuser', password='fixture-router').status_code, 302)
        self.assertNotIn('fixture-router', self.client.get('/profiles/1').get_data(as_text=True))
        self.assertEqual(self.post('/sources/new', name='Secondary', url='http://feed.example/custom',
                                   format='text', proxy='').status_code, 302)
        self.assertEqual(self.post('/sources/0', name='Primary', url='http://feed.example/default',
                                   format='json', proxy='').status_code, 302)
        options = dict(profile_id='1', source_id='1', list_name='custom_targets', version='7', port='8729',
                       active='on', auto_sync='on', tls='on', connect_timeout='10', distribution='all')
        self.assertEqual(self.post('/routers/bulk', devices='Alpha;192.0.2.10\nBeta;192.0.2.11', **options).status_code, 302)
        self.assertEqual(self.post('/routers/bulk', devices='Gamma;192.0.2.12\nAlpha;192.0.2.10', **options).status_code, 400)
        with sqlite3.connect(self.database) as db:
            rows = db.execute('SELECT name,profile_id,source_id,list_name FROM routers ORDER BY name').fetchall()
            self.assertEqual(rows, [('Alpha', 1, 1, 'custom_targets'), ('Beta', 1, 1, 'custom_targets')])
            self.assertNotEqual(db.execute('SELECT password FROM api_profiles').fetchone()[0], b'fixture-router')
        self.assertEqual(self.post('/routers/new', name='Default', host='192.0.2.13',
                                   **(options | {'source_id': '0', 'distribution': 'ppp',
                                                'list_name': 'guest_list'})).status_code, 302)
        devices = {ip: Router() for ip in ('192.0.2.10', '192.0.2.11', '192.0.2.13')}

        @contextmanager
        def connection(router, password):
            self.assertEqual(router['username'], 'apiuser')
            self.assertEqual(password, 'fixture-router')
            yield devices[router['host']]

        def feed(url, proxy, parser=None):
            if url.endswith('/custom'):
                return {'192.0.2.21'}
            return {'192.0.2.31', '192.0.2.32'}

        with patch('guestapp.web.fetch_acl', side_effect=feed), patch('guestapp.web.connect', side_effect=connection):
            *_, digest, _ = self.ops.make_preview()
            self.assertTrue(self.ops.start(confirmation=digest))
            for _ in range(300):
                if not self.ops.lock.locked():
                    break
                time.sleep(.01)
            self.assertFalse(self.ops.lock.locked())
            self.assertEqual(self.client.get('/blocks?source_id=1').status_code, 200)
            result = self.post('/lookup', query='192.0.2.21', router_id='1').get_data(as_text=True)
            self.assertIn('Блокировка синхронизирована', result)
        self.assertEqual([(row['list'], row['address']) for row in devices['192.0.2.10'].rows],
                         [('custom_targets', '192.0.2.21')])
        self.assertEqual([(row['list'], row['address']) for row in devices['192.0.2.13'].rows],
                         [('guest_list', '192.0.2.31')])
        self.assertTrue(all(call[0] != '/ppp/active/print' for call in devices['192.0.2.11'].commands))
