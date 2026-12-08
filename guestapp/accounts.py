"""Local accounts, service permissions and revocable sign-in tokens."""

import hashlib
import json
import re
import secrets
from contextlib import closing
from datetime import datetime, timedelta, timezone

from werkzeug.security import check_password_hash, generate_password_hash


SERVICES = {
    'lookup': 'Проверка абонента',
    'routers': 'Просмотр и диагностика MikroTik',
    'router_write': 'Настройка MikroTik',
    'api_profiles': 'Учётные записи API MikroTik',
    'sources': 'Источники и разбор ACL',
    'blocks': 'Список блокировок и CSV',
    'differences': 'Расхождения',
    'history': 'История операций',
    'sync': 'Dry Run и запуск синхронизации',
    'restore': 'Восстановление из снимка',
    'settings': 'Настройки приложения',
    'users': 'Учётные записи и права',
}
# Permissions needed by the UI and by direct requests to related endpoints.
DEPENDENCIES = {'router_write': {'routers'}, 'sync': {'history'},
                'restore': {'sync', 'history'}}


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def public_account(row):
    return {'id': row['id'], 'username': row['username'], 'active': bool(row['active']),
            'bootstrap': bool(row['bootstrap']), 'revision': row['revision'],
            'permissions': frozenset(SERVICES if row['bootstrap'] else json.loads(row['permissions']))}


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Accounts:
    def __init__(self, database, admin_username, admin_password):
        self.database = database
        self.dummy_hash = generate_password_hash(secrets.token_urlsafe(24))
        self.validate_name(admin_username)
        with closing(database()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    password_hash TEXT NOT NULL, permissions TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1, bootstrap INTEGER NOT NULL DEFAULT 0,
                    revision INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS login_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
                    label TEXT NOT NULL, digest TEXT NOT NULL UNIQUE,
                    created TEXT NOT NULL, expires TEXT NOT NULL, revoked TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS bootstrap_account ON accounts(bootstrap)
                    WHERE bootstrap=1;
            """)
            saved = db.execute('SELECT id,username,password_hash FROM accounts WHERE bootstrap=1').fetchone()
            if not saved:
                db.execute('INSERT INTO accounts (username,password_hash,permissions,bootstrap) VALUES (?,?,?,1)',
                           (admin_username, generate_password_hash(admin_password), '[]'))
            elif saved['username'] != admin_username or not check_password_hash(saved['password_hash'], admin_password):
                db.execute('UPDATE accounts SET username=?,password_hash=?,revision=revision+1 WHERE id=?',
                           (admin_username, generate_password_hash(admin_password), saved['id']))
                db.execute('UPDATE login_tokens SET revoked=? WHERE account_id=? AND revoked IS NULL',
                           (timestamp(), saved['id']))

    @staticmethod
    def validate_name(name):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}', name):
            raise ValueError('Логин: от 1 до 64 латинских букв, цифр или символов _ . @ -')

    def get(self, account_id):
        with closing(self.database()) as db:
            row = db.execute('SELECT * FROM accounts WHERE id=?', (account_id,)).fetchone()
        return public_account(row) if row else None

    def all(self):
        with closing(self.database()) as db:
            return [public_account(row) for row in
                    db.execute('SELECT * FROM accounts ORDER BY bootstrap DESC, username')]

    def authenticate(self, username, password):
        if len(username) > 64 or len(password) > 512:
            return None
        with closing(self.database()) as db:
            row = db.execute('SELECT * FROM accounts WHERE username=?', (username,)).fetchone()
        if check_password_hash(row['password_hash'] if row else self.dummy_hash, password) and row and row['active']:
            return public_account(row)
        return None

    def authenticate_token(self, token):
        if not re.fullmatch(r'gl_[A-Za-z0-9_-]{43}', token):
            return None, None
        with closing(self.database()) as db:
            row = db.execute("""
                SELECT a.*, t.id AS token_id FROM login_tokens t JOIN accounts a ON a.id=t.account_id
                WHERE t.digest=? AND t.revoked IS NULL AND t.expires>? AND a.active=1
            """, (token_digest(token), timestamp())).fetchone()
        return (public_account(row), row['token_id']) if row else (None, None)

    def valid_session(self, account_id, revision, token_id):
        account = self.get(account_id)
        if not account or not account['active'] or account['revision'] != revision:
            return None
        if token_id is not None:
            with closing(self.database()) as db:
                row = db.execute('SELECT 1 FROM login_tokens WHERE id=? AND account_id=? AND revoked IS NULL AND expires>?',
                                 (token_id, account_id, timestamp())).fetchone()
            if not row:
                return None
        return account

    def save(self, account_id, username, password, permissions, active):
        self.validate_name(username)
        grants = set(permissions)
        if grants - SERVICES.keys():
            raise ValueError('Неизвестное право доступа')
        for permission in tuple(grants):
            grants.update(DEPENDENCIES.get(permission, ()))
        if (account_id is None or password) and not 12 <= len(password) <= 512:
            raise ValueError('Пароль должен содержать от 12 до 512 символов')
        values = (username, json.dumps(sorted(grants)), int(active))
        with closing(self.database()) as db, db:
            if account_id is None:
                db.execute('INSERT INTO accounts (username,permissions,active,password_hash) VALUES (?,?,?,?)',
                           (*values, generate_password_hash(password)))
            else:
                saved = db.execute('SELECT bootstrap FROM accounts WHERE id=?', (account_id,)).fetchone()
                if not saved or saved['bootstrap']:
                    raise ValueError('Настройки основного администратора задаются через .env')
                db.execute('UPDATE accounts SET username=?,permissions=?,active=?,revision=revision+1 WHERE id=?',
                           (*values, account_id))
                if password:
                    db.execute('UPDATE accounts SET password_hash=? WHERE id=?',
                               (generate_password_hash(password), account_id))
                    db.execute('UPDATE login_tokens SET revoked=? WHERE account_id=? AND revoked IS NULL',
                               (timestamp(), account_id))

    def tokens(self, account_id):
        with closing(self.database()) as db:
            return db.execute('SELECT id,label,created,expires,revoked FROM login_tokens WHERE account_id=? ORDER BY id DESC',
                              (account_id,)).fetchall()

    def issue_token(self, account_id, label, days):
        if not 1 <= days <= 90 or not 1 <= len(label) <= 80:
            raise ValueError('Укажите название и срок от 1 до 90 дней')
        token = 'gl_' + secrets.token_urlsafe(32)
        expiry = datetime.now(timezone.utc) + timedelta(days=days)
        with closing(self.database()) as db, db:
            account = db.execute('SELECT active FROM accounts WHERE id=?', (account_id,)).fetchone()
            if not account or not account['active']:
                raise ValueError('Учётная запись отключена')
            db.execute('INSERT INTO login_tokens (account_id,label,digest,created,expires) VALUES (?,?,?,?,?)',
                       (account_id, label, token_digest(token), timestamp(), expiry.isoformat(timespec='seconds')))
        return token

    def revoke_token(self, account_id, token_id):
        with closing(self.database()) as db, db:
            return bool(db.execute('UPDATE login_tokens SET revoked=? WHERE account_id=? AND id=? AND revoked IS NULL',
                                   (timestamp(), account_id, token_id)).rowcount)
