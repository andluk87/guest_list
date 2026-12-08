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
            'must_change_password': bool(row['must_change_password']),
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
                CREATE TABLE IF NOT EXISTS account_sessions (
                    digest TEXT PRIMARY KEY, account_id INTEGER NOT NULL,
                    revision INTEGER NOT NULL, token_id INTEGER, expires TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS account_sessions_user ON account_sessions(account_id);
                CREATE UNIQUE INDEX IF NOT EXISTS bootstrap_account ON accounts(bootstrap)
                    WHERE bootstrap=1;
            """)
            columns = {row['name'] for row in db.execute('PRAGMA table_info(accounts)')}
            if 'must_change_password' not in columns:
                db.execute('ALTER TABLE accounts ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0')
            saved = db.execute('SELECT id,username,password_hash FROM accounts WHERE bootstrap=1').fetchone()
            if not saved:
                db.execute('INSERT INTO accounts (username,password_hash,permissions,bootstrap) VALUES (?,?,?,1)',
                           (admin_username, generate_password_hash(admin_password), '[]'))
            elif saved['username'] != admin_username or not check_password_hash(saved['password_hash'], admin_password):
                db.execute('UPDATE accounts SET username=?,password_hash=?,revision=revision+1 WHERE id=?',
                           (admin_username, generate_password_hash(admin_password), saved['id']))
                self.invalidate(db, saved['id'], revoke_tokens=True)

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
                WHERE t.digest=? AND t.revoked IS NULL AND t.expires>? AND a.active=1 AND a.must_change_password=0
            """, (token_digest(token), timestamp())).fetchone()
        return (public_account(row), row['token_id']) if row else (None, None)

    def open_session(self, account, token_id, lifetime):
        session_id = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + lifetime).isoformat(timespec='seconds')
        with closing(self.database()) as db, db:
            db.execute('DELETE FROM account_sessions WHERE expires<=?', (timestamp(),))
            db.execute('INSERT INTO account_sessions VALUES (?,?,?,?,?)',
                       (token_digest(session_id), account['id'], account['revision'], token_id, expires))
        return session_id

    def valid_session(self, session_id):
        if not session_id:
            return None
        with closing(self.database()) as db:
            row = db.execute("""
                SELECT a.* FROM account_sessions s JOIN accounts a ON a.id=s.account_id
                LEFT JOIN login_tokens t ON t.id=s.token_id AND t.account_id=a.id
                WHERE s.digest=? AND s.expires>? AND s.revision=a.revision AND a.active=1
                  AND (s.token_id IS NULL OR (a.must_change_password=0 AND t.revoked IS NULL AND t.expires>?))
            """, (token_digest(session_id), timestamp(), timestamp())).fetchone()
        return public_account(row) if row else None

    def close_session(self, session_id):
        if session_id:
            with closing(self.database()) as db, db:
                db.execute('DELETE FROM account_sessions WHERE digest=?', (token_digest(session_id),))

    def active_sessions(self, account_id):
        with closing(self.database()) as db:
            return db.execute("""
                SELECT COUNT(*) FROM account_sessions s JOIN accounts a ON a.id=s.account_id
                LEFT JOIN login_tokens t ON t.id=s.token_id AND t.account_id=a.id
                WHERE s.account_id=? AND s.expires>? AND s.revision=a.revision AND a.active=1
                  AND (s.token_id IS NULL OR (a.must_change_password=0 AND t.revoked IS NULL AND t.expires>?))
            """, (account_id, timestamp(), timestamp())).fetchone()[0]

    @staticmethod
    def invalidate(db, account_id, revoke_tokens=False):
        db.execute('DELETE FROM account_sessions WHERE account_id=?', (account_id,))
        if revoke_tokens:
            db.execute('UPDATE login_tokens SET revoked=? WHERE account_id=? AND revoked IS NULL',
                       (timestamp(), account_id))

    def reset_password(self, account_id, password):
        self.validate_password(password)
        password_hash = generate_password_hash(password)
        with closing(self.database()) as db, db:
            changed = db.execute("""UPDATE accounts SET password_hash=?,must_change_password=1,revision=revision+1
                                    WHERE id=? AND bootstrap=0""", (password_hash, account_id))
            if not changed.rowcount:
                raise ValueError('Пароль основного администратора задаётся через .env')
            self.invalidate(db, account_id, revoke_tokens=True)

    def change_password(self, account, current, password):
        self.validate_password(password)
        if not current or len(current) > 512:
            raise ValueError('Укажите временный пароль')
        with closing(self.database()) as db:
            saved = db.execute('SELECT password_hash FROM accounts WHERE id=? AND revision=? AND active=1',
                               (account['id'], account['revision'])).fetchone()
        if not saved or not check_password_hash(saved['password_hash'], current):
            raise ValueError('Неверный временный пароль')
        if current == password:
            raise ValueError('Новый пароль должен отличаться от временного')
        password_hash = generate_password_hash(password)
        with closing(self.database()) as db, db:
            changed = db.execute("""UPDATE accounts SET password_hash=?,must_change_password=0,revision=revision+1
                                    WHERE id=? AND revision=? AND must_change_password=1 AND active=1""",
                                 (password_hash, account['id'], account['revision']))
            if not changed.rowcount:
                raise ValueError('Сессия устарела. Войдите снова.')
            self.invalidate(db, account['id'], revoke_tokens=True)
        return self.get(account['id'])

    @staticmethod
    def validate_password(password):
        if not 12 <= len(password) <= 512:
            raise ValueError('Пароль должен содержать от 12 до 512 символов')

    def save(self, account_id, username, password, permissions, active):
        self.validate_name(username)
        grants = set(permissions)
        if grants - SERVICES.keys():
            raise ValueError('Неизвестное право доступа')
        for permission in tuple(grants):
            grants.update(DEPENDENCIES.get(permission, ()))
        if account_id is None or password:
            self.validate_password(password)
        values = (username, json.dumps(sorted(grants)), int(active))
        with closing(self.database()) as db, db:
            if account_id is None:
                db.execute('INSERT INTO accounts (username,permissions,active,password_hash,must_change_password) VALUES (?,?,?,?,1)',
                           (*values, generate_password_hash(password)))
            else:
                saved = db.execute('SELECT bootstrap FROM accounts WHERE id=?', (account_id,)).fetchone()
                if not saved or saved['bootstrap']:
                    raise ValueError('Настройки основного администратора задаются через .env')
                db.execute('UPDATE accounts SET username=?,permissions=?,active=?,revision=revision+1 WHERE id=?',
                           (*values, account_id))
                if password:
                    db.execute('UPDATE accounts SET password_hash=?,must_change_password=1 WHERE id=?',
                               (generate_password_hash(password), account_id))
                self.invalidate(db, account_id, revoke_tokens=bool(password) or not active)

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
            account = db.execute('SELECT active,must_change_password FROM accounts WHERE id=?', (account_id,)).fetchone()
            if not account or not account['active']:
                raise ValueError('Учётная запись отключена')
            if account['must_change_password']:
                raise ValueError('Пользователь должен сначала сменить временный пароль')
            db.execute('INSERT INTO login_tokens (account_id,label,digest,created,expires) VALUES (?,?,?,?,?)',
                       (account_id, label, token_digest(token), timestamp(), expiry.isoformat(timespec='seconds')))
        return token

    def revoke_token(self, account_id, token_id):
        with closing(self.database()) as db, db:
            return bool(db.execute('UPDATE login_tokens SET revoked=? WHERE account_id=? AND id=? AND revoked IS NULL',
                                   (timestamp(), account_id, token_id)).rowcount)
