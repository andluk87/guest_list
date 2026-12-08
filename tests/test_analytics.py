import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

from cryptography.fernet import Fernet

from guestapp.analytics import acl_activity, day_ranges, operations_activity
from guestapp.web import create_app


class AnalyticsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = str(Path(directory.name) / 'data')
        self.app = create_app({'TESTING': True, 'ADMIN_PASSWORD': 'fixture',
                               'DATA_KEY': Fernet.generate_key().decode(), 'DATABASE': self.database})
        self.ops = self.app.extensions['operations']
        self.client = self.app.test_client()
        self.client.get('/login')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        self.client.post('/login', data={'csrf': csrf, 'username': 'admin', 'password': 'fixture'})
        self.instant = datetime(2026, 12, 9, 14, tzinfo=timezone.utc)
        self.ranges = list(day_ranges(self.instant, 7, ZoneInfo('Asia/Anadyr')))

    def test_timezone_source_filter_and_failed_fetch(self):
        history = self.ops.acl_history
        history.snapshot(0, {'192.0.2.1'}, '2026-12-09T11:59:59+00:00')
        history.snapshot(0, {'192.0.2.2'}, '2026-12-09T12:00:00+00:00')
        history.snapshot(1, {'192.0.2.1'}, '2026-12-09T12:00:01+00:00')
        history.snapshot(0, None, '2026-12-09T12:00:02+00:00', 'timeout')
        with closing(sqlite3.connect(self.database)) as db:
            stats = acl_activity(db, self.ranges, 0)
            self.assertEqual(stats['series'][-2]['added'], 1)
            self.assertEqual(stats['series'][-1]['day'].isoformat(), '2026-12-10')
            self.assertEqual(stats['series'][-1]['removed'], 1)
            self.assertEqual(stats['totals'], {'added': 2, 'removed': 1, 'checks': 3, 'failed': 1})
            self.assertEqual(acl_activity(db, self.ranges, None)['totals']['added'], 3)
        with patch('guestapp.web.datetime') as clock:
            clock.now.return_value = self.instant
            page = self.client.get('/analytics?days=7&source_id=0')
        self.assertEqual(page.status_code, 200)
        self.assertIn('Оборот IPv4 по дням', page.get_data(as_text=True))

    def test_operation_outcomes_and_permissions(self):
        start = '2026-12-09T12:00:00+00:00'
        partial = {'stage': 'Частично выполнено', 'results': [{'router_id': 2, 'name': 'Node A',
                    'added': ['192.0.2.1'], 'removed': [], 'pending': '192.0.2.2', 'error': 'timeout'}]}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.executemany('INSERT INTO operations (started,finished,mode,actor,body) VALUES (?,?,?,?,?)', [
                (start, start, 'Вручную', 'admin', json.dumps(partial)),
                (start, start, 'Автоматически', 'app', json.dumps({'stage': 'Заблокировано защитой'})),
                (start, None, 'Вручную', 'admin', '{}'),
                (start, start, 'Настройки учётной записи', 'admin', '{}'),
            ])
            stats = operations_activity(db, self.ranges)
        self.assertEqual(stats['total'], 3)
        self.assertEqual(stats['totals'], {'added': 1, 'removed': 0, 'commands_unknown': 1})
        self.assertEqual(stats['affected'][0]['name'], 'Node A')

        service = self.app.extensions['accounts']
        service.save(None, 'reader', 'temporary-reader', ['routers'], True)
        account = service.authenticate('reader', 'temporary-reader')
        account = service.change_password(account, 'temporary-reader', 'permanent-reader')
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['session_id'] = service.open_session(account, None, self.app.permanent_session_lifetime)
        response = client.get('/analytics')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('Доступность MikroTik', html)
        self.assertNotIn('Результаты синхронизаций', html)
        self.assertNotIn('Оборот IPv4 по дням', html)

    def test_dashboard_cards_open_matching_records(self):
        stamp = '2026-12-09T12:00:00+00:00'
        history = self.ops.acl_history
        history.snapshot(0, {'192.0.2.10'}, stamp)
        history.snapshot(0, set(), '2026-12-09T12:01:00+00:00')
        history.snapshot(0, None, '2026-12-09T12:02:00+00:00', 'ACL timeout')
        history.snapshot(1, {'192.0.2.20'}, stamp)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute('INSERT INTO operations (started,finished,mode,actor,body) VALUES (?,?,?,?,?)',
                       (stamp, stamp, 'Вручную', 'admin', '{"stage":"Успешно"}'))
        with patch('guestapp.web.datetime', wraps=datetime) as clock:
            clock.now.return_value = self.instant
            dashboard = self.client.get('/analytics?days=7&source_id=0').get_data(as_text=True)
            for detail in ('added', 'removed', 'checks', 'operations'):
                self.assertIn(f'/analytics/{detail}?days=7&amp;source_id=0', dashboard)
            for detail in ('added', 'removed'):
                response = self.client.get(f'/analytics/{detail}?days=7&source_id=0')
                self.assertEqual(response.status_code, 200)
                page = response.get_data(as_text=True)
                self.assertIn('192.0.2.10', page)
                self.assertNotIn('192.0.2.20', page)
                self.assertIn('Всего: 1', page)
            checks = self.client.get('/analytics/checks?days=7&source_id=0').get_data(as_text=True)
            self.assertIn('ACL timeout', checks)
            self.assertIn('Всего: 3', checks)
            operations = self.client.get('/analytics/operations?days=7&source_id=0').get_data(as_text=True)
            self.assertIn('/history/1', operations)
            self.assertIn('Успешно', operations)

        service = self.app.extensions['accounts']
        service.save(None, 'reader', 'temporary-reader', ['routers'], True)
        account = service.authenticate('reader', 'temporary-reader')
        account = service.change_password(account, 'temporary-reader', 'permanent-reader')
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['session_id'] = service.open_session(account, None, self.app.permanent_session_lifetime)
        for detail in ('added', 'removed', 'checks', 'operations'):
            self.assertEqual(client.get('/analytics/' + detail).status_code, 403)

    def test_home_metrics_link_to_corresponding_records(self):
        stamp = '2026-12-09T12:00:00+00:00'
        with closing(sqlite3.connect(self.database)) as db, db:
            db.executemany('INSERT INTO routers (name,host,port,version,username,password,tls) VALUES (?,?,8728,7,?,X\'\',0)', [
                ('Online', '192.0.2.1', 'api'), ('Offline', '192.0.2.2', 'api'),
                ('Unchecked', '192.0.2.3', 'api'),
            ])
            db.executemany('INSERT INTO observations VALUES (?,?,?)',
                           [(1, stamp, '{}'), (2, stamp, json.dumps({'error': 'timeout'}))])
            db.executemany('INSERT INTO operations (started,finished,mode,actor,body) VALUES (?,?,?,?,?)', [
                (stamp, stamp, 'Вручную', 'admin', '{"stage":"Успешно"}'),
                (stamp, stamp, 'Автоматически', 'app', '{"stage":"Ошибка"}'),
            ])
        links = self.client.get('/status').json['links']
        self.assertEqual(links, {'acl': '/blocks', 'routers': '/routers',
                                 'available': '/routers?availability=available',
                                 'unreachable': '/routers?availability=unreachable',
                                 'differences': '/differences', 'last': '/history/2',
                                 'success': '/history/1', 'next': '/schedule'})
        home = self.client.get('/').get_data(as_text=True)
        for key, url in links.items():
            self.assertIn(f'data-metric-link="{key}" href="{url}"', home)
        available = self.client.get(links['available']).get_data(as_text=True)
        unreachable = self.client.get(links['unreachable']).get_data(as_text=True)
        self.assertIn('Online', available)
        self.assertNotIn('Offline', available)
        self.assertIn('Offline', unreachable)
        self.assertNotIn('Unchecked', unreachable)
        self.assertIn('Расписание синхронизации', self.client.get(links['next']).get_data(as_text=True))
