import re
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import Fernet

from guestapp.web import create_app


class AccountsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = str(Path(directory.name) / 'data')
        self.config = {'TESTING': True, 'ADMIN_PASSWORD': 'existing-password',
                       'DATA_KEY': Fernet.generate_key().decode(), 'DATABASE': self.database}
        self.app = create_app(self.config)
        self.admin = self.app.test_client()
        self.assertEqual(self.login(self.admin, 'admin', 'existing-password').status_code, 302)

    def post(self, client, url, fields):
        with client.session_transaction() as session:
            fields = dict(fields, csrf=session['csrf'])
        return client.post(url, data=fields)

    def login(self, client, username, password):
        client.get('/login')
        return self.post(client, '/login', {'username': username, 'password': password})

    def add_user(self, permissions, change_first=True):
        self.admin.get('/users/new')
        self.assertEqual(self.post(self.admin, '/users/new', {
            'username': 'tech', 'password': 'temporary-password', 'active': 'on',
            'permissions': permissions,
        }).status_code, 302)
        if change_first:
            client = self.app.test_client()
            self.assertTrue(self.login(client, 'tech', 'temporary-password').location.endswith('/password/change'))
            client.get('/password/change')
            result = self.post(client, '/password/change', {
                'current_password': 'temporary-password', 'password': 'operator-password',
                'repeat_password': 'operator-password',
            })
            self.assertEqual(result.status_code, 302)
            self.post_after_get(client, '/logout')
        return next(row for row in self.app.extensions['accounts'].all() if row['username'] == 'tech')

    def post_after_get(self, client, url):
        client.get('/')
        return self.post(client, url, {})

    def issue_token(self, user_id):
        page = self.post(self.admin, f'/users/{user_id}/tokens', {'label': 'workstation', 'days': '1'})
        self.assertEqual(page.status_code, 200)
        return re.search(r'gl_[A-Za-z0-9_-]{43}', page.get_data(as_text=True))[0]

    def test_password_login_and_service_isolation(self):
        self.add_user(['blocks'])
        client = self.app.test_client()
        self.assertEqual(self.login(client, 'tech', 'wrong').status_code, 401)
        self.assertEqual(self.login(client, 'tech', 'operator-password').status_code, 302)
        page = client.get('/').get_data(as_text=True)
        self.assertIn('Список блокировок', page)
        self.assertNotIn('Предварительный просмотр', page)
        self.assertIn('acl', client.get('/status').json)
        self.assertNotIn('routers', client.get('/status').json)
        self.assertEqual(client.get('/blocks?format=csv').status_code, 200)
        for route in ['/routers', '/routers/new', '/history', '/settings', '/users', '/preview']:
            self.assertEqual(client.get(route).status_code, 403, route)
        self.assertEqual(self.post(client, '/sync', {'confirmation': 'ignored'}).status_code, 403)

    def test_token_login_expiry_and_revocation(self):
        account = self.add_user(['history'])
        token = self.issue_token(account['id'])
        client = self.app.test_client()
        self.assertEqual(client.get('/login/token').status_code, 200)
        self.assertEqual(self.post(client, '/login/token', {'token': token}).status_code, 302)
        self.assertEqual(client.get('/history').status_code, 200)
        self.assertEqual(client.get('/settings').status_code, 403)
        with sqlite3.connect(self.database) as db:
            token_id, digest = db.execute('SELECT id,digest FROM login_tokens').fetchone()
            self.assertNotIn(token, digest)
        page = self.admin.get(f'/users/{account["id"]}').get_data(as_text=True)
        self.assertNotIn(token, page)
        self.assertEqual(self.post(self.admin, f'/users/{account["id"]}/tokens/{token_id}/revoke', {}).status_code, 302)
        self.assertEqual(client.get('/history').status_code, 302)
        second = self.issue_token(account['id'])
        with sqlite3.connect(self.database) as db:
            db.execute("UPDATE login_tokens SET expires='2000-01-01T00:00:00+00:00' WHERE revoked IS NULL")
        client.get('/login/token')
        self.assertEqual(self.post(client, '/login/token', {'token': second}).status_code, 401)

    def test_permissions_change_and_disabled_account(self):
        account = self.add_user(['sync'])
        self.assertIn('history', account['permissions'])
        client = self.app.test_client()
        self.login(client, 'tech', 'operator-password')
        self.assertEqual(client.get('/preview?restore_id=1').status_code, 403)
        self.assertEqual(self.post(self.admin, f'/users/{account["id"]}', {
            'username': 'tech', 'password': '', 'permissions': ['blocks'],
        }).status_code, 302)
        self.assertEqual(client.get('/history').status_code, 302)
        restarted = create_app(self.config)
        saved = restarted.extensions['accounts'].get(account['id'])
        self.assertFalse(saved['active'])
        self.assertEqual(saved['permissions'], {'blocks'})

    def test_theme_and_bootstrap_protection(self):
        self.admin.get('/')
        for theme in ('light', 'dark', 'compact'):
            self.assertEqual(self.post(self.admin, '/appearance', {'theme': theme}).status_code, 302)
            self.assertIn(f'data-theme="{theme}"', self.admin.get('/').get_data(as_text=True))
        with self.admin.get('/static/panel.css') as stylesheet:
            self.assertEqual(stylesheet.status_code, 200)
        self.assertEqual(self.post(self.admin, '/users/1', {
            'username': 'changed', 'password': 'another-password', 'active': 'on',
        }).status_code, 400)
        self.assertEqual(self.admin.get('/users').status_code, 200)

    def test_account_manager_cannot_grant_higher_privileges(self):
        self.add_user(['users'])
        manager = self.app.test_client()
        self.login(manager, 'tech', 'operator-password')
        self.assertEqual(manager.get('/users').status_code, 200)
        self.assertEqual(manager.get('/users/1').status_code, 403)
        self.assertEqual(self.post(manager, '/users/1/tokens', {'label': 'blocked', 'days': '1'}).status_code, 403)
        self.assertEqual(self.post(manager, '/users/new', {
            'username': 'escalation', 'password': 'operator-password', 'active': 'on',
            'permissions': ['settings'],
        }).status_code, 403)

    def test_temporary_password_and_admin_recovery(self):
        account = self.add_user(['history'], change_first=False)
        user_id = account['id']
        service = self.app.extensions['accounts']
        client = self.app.test_client()
        self.assertTrue(self.login(client, 'tech', 'temporary-password').location.endswith('/password/change'))
        self.assertTrue(client.get('/history').location.endswith('/password/change'))
        self.assertTrue(client.get('/status').location.endswith('/password/change'))
        client.get('/password/change')
        self.assertEqual(self.post(self.admin, f'/users/{user_id}/tokens',
                                   {'label': 'before change', 'days': '1'}).status_code, 400)
        self.assertEqual(self.post(client, '/password/change', {
            'current_password': 'temporary-password', 'password': 'temporary-password',
            'repeat_password': 'temporary-password',
        }).status_code, 400)
        self.assertEqual(self.post(client, '/password/change', {
            'current_password': 'temporary-password', 'password': 'personal-password',
            'repeat_password': 'personal-password',
        }).status_code, 302)
        self.assertEqual(client.get('/history').status_code, 200)
        second = self.app.test_client()
        self.assertEqual(self.login(second, 'tech', 'personal-password').status_code, 302)
        token = self.issue_token(user_id)
        token_client = self.app.test_client()
        token_client.get('/login/token')
        self.assertEqual(self.post(token_client, '/login/token', {'token': token}).status_code, 302)
        self.assertEqual(service.active_sessions(user_id), 3)
        self.assertEqual(self.post(self.admin, f'/users/{user_id}/password-reset',
                                   {'password': 'recovery-password'}).status_code, 302)
        self.assertEqual(service.active_sessions(user_id), 0)
        for previous in client, second, token_client:
            self.assertTrue(previous.get('/history').location.endswith('/login'))
        self.assertEqual(self.login(second, 'tech', 'personal-password').status_code, 401)
        token_client.get('/login/token')
        self.assertEqual(self.post(token_client, '/login/token', {'token': token}).status_code, 401)
        self.assertTrue(self.login(second, 'tech', 'recovery-password').location.endswith('/password/change'))
        second.get('/password/change')
        self.assertEqual(self.post(second, '/password/change', {
            'current_password': 'recovery-password', 'password': 'my-recovered-password',
            'repeat_password': 'my-recovered-password',
        }).status_code, 302)
        self.assertEqual(second.get('/history').status_code, 200)
        self.assertEqual(self.login(client, 'tech', 'recovery-password').status_code, 401)
