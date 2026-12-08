import csv
import hashlib
import io
import hmac
import ipaddress
import json
import os
import secrets
import sqlite3
import time
import threading
from contextlib import closing
from datetime import date, datetime, time as wall_time, timedelta, timezone
from zoneinfo import ZoneInfo
from urllib.request import ProxyHandler, build_opener

from cryptography.fernet import Fernet
from flask import Flask, Response, abort, g, redirect, render_template, request, session, url_for

from .analytics import acl_activity, activity_details, day_ranges, operations_activity
from .accounts import Accounts, SERVICES, timestamp
from .routeros import RouterError, connect
from .operations import LABELS, LIMITS, Operations, now
from .sources import DEFAULT_PARSER, FORMATS, MODES, parse_addresses, validate_url
from .sync import enabled, entries_for, exact_ip

MAX_RESPONSE = 4 * 1024 * 1024


def fetch_acl(url, proxy, parser=None):
    opener = build_opener(ProxyHandler({'http': proxy, 'https': proxy} if proxy else {}))
    with opener.open(url, timeout=12) as response:
        payload = response.read(MAX_RESPONSE + 1)
        expected = getattr(response, 'headers', {}).get('Content-Length')
        if expected is not None and len(payload) != int(expected):
            raise ValueError('Получен неполный ответ ACL')
    if len(payload) > MAX_RESPONSE:
        raise ValueError('Ответ ACL слишком большой')
    return parse_addresses(payload, parser)


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        ADMIN_PASSWORD=os.environ.get('ADMIN_PASSWORD'),
        ADMIN_USERNAME=os.environ.get('ADMIN_USERNAME', 'admin'),
        SESSION_COOKIE_SECURE=os.environ.get('SESSION_COOKIE_SECURE') == '1',
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        DATA_KEY=os.environ.get('DATA_KEY'),
        DATABASE=os.environ.get('DATABASE', '/data/guest-list.sqlite3'),
        ACL_URL=os.environ.get('ACL_URL', 'http://10.200.131.253/chukotka2/api/acl_list'),
        ACL_PROXY=os.environ.get('ACL_PROXY', 'http://10.198.130.6:8080'),
        SESSION_COOKIE_SAMESITE='Strict',
        MAX_CONTENT_LENGTH=64 * 1024,
        SYNC_INTERVAL=os.environ.get('SYNC_INTERVAL'),
        TELEGRAM_TOKEN=os.environ.get('TELEGRAM_TOKEN'),
        TELEGRAM_CHAT_ID=os.environ.get('TELEGRAM_CHAT_ID'),
    )
    if config:
        app.config.update(config)
    admin_password, key = app.config['ADMIN_PASSWORD'], app.config['DATA_KEY']
    if not admin_password or not key:
        raise RuntimeError('Set ADMIN_PASSWORD and DATA_KEY before starting')
    cipher = Fernet(key.ljust((len(key) + 3) // 4 * 4, '=').encode('ascii'))
    app.secret_key = hmac.digest(key.encode('ascii'), admin_password.encode(), hashlib.sha256)

    def database():
        connection = sqlite3.connect(app.config['DATABASE'], timeout=5)
        connection.row_factory = sqlite3.Row
        return connection

    with closing(database()) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS routers (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL,
            port INTEGER NOT NULL, version INTEGER NOT NULL, username TEXT NOT NULL,
            password BLOB NOT NULL, tls INTEGER NOT NULL, UNIQUE(host, port)
        )""")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS api_profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
                username TEXT NOT NULL, password BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS acl_sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
                url TEXT NOT NULL, proxy TEXT NOT NULL, parser TEXT NOT NULL);
        """)
        columns = {row['name'] for row in db.execute('PRAGMA table_info(routers)')}
        for name, definition in (
            ('list_name', "TEXT NOT NULL DEFAULT 'guest_list'"),
            ('connect_timeout', 'INTEGER'),
            ('active', 'INTEGER NOT NULL DEFAULT 1'),
            ('auto_sync', 'INTEGER NOT NULL DEFAULT 1'),
            ('profile_id', 'INTEGER'),
            ('source_id', 'INTEGER'),
            ('distribution', "TEXT NOT NULL DEFAULT 'ppp'"),
        ):
            if name not in columns:
                db.execute(f'ALTER TABLE routers ADD COLUMN {name} {definition}')

    def get_routers():
        with closing(database()) as db:
            return db.execute('''SELECT r.*, p.name AS profile_name, s.name AS source_name
                                 FROM routers r LEFT JOIN api_profiles p ON p.id=r.profile_id
                                 LEFT JOIN acl_sources s ON s.id=COALESCE(r.source_id,0)
                                 ORDER BY r.name,r.host''').fetchall()

    def get_router(router_id):
        with closing(database()) as db:
            row = db.execute('SELECT * FROM routers WHERE id=?', (router_id,)).fetchone()
        if row is None:
            abort(404)
        return row

    def source_list():
        with closing(database()) as db:
            rows = db.execute('SELECT id,name FROM acl_sources ORDER BY (id<>0), name').fetchall()
        return rows if any(row['id'] == 0 for row in rows) else [{'id': 0, 'name': 'По умолчанию'}, *rows]

    def read_source(source_id):
        with closing(database()) as db:
            row = db.execute('SELECT * FROM acl_sources WHERE id=?', (source_id,)).fetchone()
        if row:
            return dict(row) | {'parser': json.loads(row['parser'])}
        if source_id == 0:
            return {'id': 0, 'name': 'По умолчанию', 'url': app.config['ACL_URL'],
                    'proxy': app.config['ACL_PROXY'], 'parser': DEFAULT_PARSER}
        return None

    def acl(source_id=0):
        source = read_source(source_id)
        if not source:
            raise ValueError('Источник не найден')
        if source['parser'] == DEFAULT_PARSER:
            return fetch_acl(source['url'], source['proxy'])
        return fetch_acl(source['url'], source['proxy'], source['parser'])

    def profile_list():
        with closing(database()) as db:
            return db.execute('SELECT id,name,username FROM api_profiles ORDER BY name').fetchall()

    def router_connection(router):
        profile_id = router['profile_id']
        if not profile_id:
            return connect(router, cipher.decrypt(router['password']).decode())
        with closing(database()) as db:
            profile = db.execute('SELECT username,password FROM api_profiles WHERE id=?', (profile_id,)).fetchone()
        if not profile:
            raise ValueError('Профиль API не найден')
        return connect(dict(router) | {'username': profile['username']}, cipher.decrypt(profile['password']).decode())

    operations = Operations(database, acl, get_routers, router_connection, app.config)
    app.extensions['operations'] = operations

    accounts = Accounts(database, app.config['ADMIN_USERNAME'], admin_password)
    app.extensions['accounts'] = accounts
    required = {
        'lookup': 'lookup', 'routers': 'routers', 'router_entries': 'routers',
        'edit_router': 'router_write', 'delete_router': 'router_write',
        'blocks': 'blocks', 'differences': 'differences', 'history': 'history',
        'history_detail': 'history', 'sync_schedule': 'history', 'preview': 'sync', 'sync': 'sync',
        'settings': 'settings', 'users': 'users', 'user_edit': 'users',
        'token_issue': 'users', 'token_revoke': 'users', 'password_reset': 'users',
        'bulk_routers': 'router_write', 'profiles': 'api_profiles', 'profile_edit': 'api_profiles',
        'sources': 'sources', 'source_edit': 'sources', 'source_history': 'sources',
        'source_refresh': 'sources',
    }
    public = {'login', 'login_token', 'health', 'static'}
    authenticated = {'index', 'status', 'logout', 'set_theme', 'password_change', 'analytics'}

    def can(permission):
        return bool(g.get('account') and not g.account['must_change_password']
                    and permission in g.account['permissions'])

    @app.context_processor
    def viewer():
        return {'can': can, 'account': g.get('account'), 'theme': g.get('theme', 'light'),
                'services': SERVICES}

    @app.before_request
    def authorize():
        endpoint = request.endpoint
        if endpoint in {'health', 'static'} or endpoint is None:
            return
        chosen = request.cookies.get('guest_theme')
        g.theme = chosen if chosen in {'light', 'dark', 'compact'} else 'light'
        if session.get('session_id'):
            g.account = accounts.valid_session(session['session_id'])
            if not g.account:
                session.clear()
        if endpoint not in public and not g.get('account'):
            return redirect(url_for('login'))
        if g.get('account') and g.account['must_change_password'] and endpoint not in {'password_change', 'logout'}:
            return redirect(url_for('password_change'))
        if endpoint not in public | authenticated and not can(required.get(endpoint)):
            abort(403)
        if endpoint in {'preview', 'sync'} and (
            request.form.get('restore_id') or request.args.get('restore_id')
        ) and not can('restore'):
            abort(403)
        if request.method == 'POST':
            token = session.get('csrf')
            supplied = request.form.get('csrf', '')
            if not token or not hmac.compare_digest(token.encode(), supplied.encode()):
                abort(400, 'Недействительный запрос')
        session.setdefault('csrf', secrets.token_urlsafe(24))

    @app.after_request
    def private(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        return response

    attempts = {}
    attempt_lock = threading.Lock()

    def login_allowed():
        address = request.remote_addr or 'local'
        now_monotonic = time.monotonic()
        with attempt_lock:
            for key, (start, _) in list(attempts.items()):
                if now_monotonic - start >= 60:
                    attempts.pop(key)
            if address not in attempts and len(attempts) >= 10000:
                return False
            start, count = attempts.get(address, (now_monotonic, 0))
            if count >= 12:
                return False
            attempts[address] = (start, count + 1)
        return True

    def sign_in(account, token_id=None):
        with attempt_lock:
            attempts.pop(request.remote_addr or 'local', None)
        accounts.close_session(session.get('session_id'))
        session.clear()
        session.permanent = True
        session['session_id'] = accounts.open_session(account, token_id, app.permanent_session_lifetime)
        return redirect(url_for('password_change' if account['must_change_password'] else 'index'))

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'GET':
            return render_template('login.html')
        if not login_allowed():
            return render_template('login.html', error='Слишком много попыток. Повторите через минуту.'), 429
        username = request.form.get('username', '').strip()
        account = accounts.authenticate(username, request.form.get('password', ''))
        if account:
            return sign_in(account)
        return render_template('login.html', username=username, error='Неверный логин или пароль'), 401

    @app.route('/login/token', methods=['GET', 'POST'])
    def login_token():
        if request.method == 'GET':
            return render_template('login.html', token_mode=True)
        if not login_allowed():
            return render_template('login.html', token_mode=True, error='Слишком много попыток. Повторите через минуту.'), 429
        account, token_id = accounts.authenticate_token(request.form.get('token', '').strip())
        if account:
            return sign_in(account, token_id)
        return render_template('login.html', token_mode=True, error='Токен недействителен, истёк или отозван'), 401

    @app.post('/appearance')
    def set_theme():
        theme = request.form.get('theme')
        if theme not in {'light', 'dark', 'compact'}:
            abort(400)
        response = redirect(url_for('index'))
        response.set_cookie('guest_theme', theme, max_age=31536000, samesite='Strict', httponly=True,
                            secure=app.config['SESSION_COOKIE_SECURE'])
        return response

    @app.errorhandler(403)
    def forbidden(error):
        return render_template('forbidden.html'), 403

    @app.post('/logout')
    def logout():
        accounts.close_session(session.get('session_id'))
        session.clear()
        return redirect(url_for('login'))

    @app.route('/password/change', methods=['GET', 'POST'])
    def password_change():
        if not g.account['must_change_password']:
            return redirect(url_for('index'))
        if request.method == 'GET':
            return render_template('password_change.html')
        new_password = request.form.get('password', '')
        if new_password != request.form.get('repeat_password'):
            return render_template('password_change.html', error='Новые пароли не совпадают'), 400
        try:
            account = accounts.change_password(g.account, request.form.get('current_password', ''), new_password)
        except ValueError as error:
            return render_template('password_change.html', error=str(error)), 400
        operations.audit('Смена временного пароля', {'username': account['username']}, actor=account['username'])
        return sign_in(account)

    @app.get('/health')
    def health():
        return {'status': 'ok'}

    @app.template_filter('localtime')
    def localtime(value):
        if not value:
            return '—'
        return datetime.fromisoformat(value).astimezone(
            ZoneInfo(operations.settings()['timezone'])).strftime('%d.%m.%Y %H:%M:%S')

    def op_history(operation_id=None, limit=None):
        with closing(database()) as db:
            if operation_id is None:
                rows = db.execute('SELECT * FROM operations ORDER BY id DESC LIMIT ?',
                                  (-1 if limit is None else limit,)).fetchall()
            else:
                rows = db.execute('SELECT * FROM operations WHERE id=?', (operation_id,)).fetchall()
        return [dict(row) | {'body': json.loads(row['body'])} for row in rows]

    def metrics():
        stats = full_metrics()
        allowed = {}
        for permission, fields in {
            'routers': ('routers', 'available', 'active_routers', 'unreachable', 'unchecked'),
            'blocks': ('acl', 'acl_checked', 'acl_error'),
            'differences': ('differences',),
            'history': ('last', 'success', 'next', 'progress', 'recent'),
        }.items():
            if can(permission):
                allowed.update({name: stats[name] for name in fields})
        links = {}
        for key, endpoint, arguments in (
            ('acl', 'blocks', {}), ('routers', 'routers', {}),
            ('available', 'routers', {'availability': 'available'}),
            ('unreachable', 'routers', {'availability': 'unreachable'}),
            ('differences', 'differences', {}), ('next', 'sync_schedule', {}),
        ):
            if key in allowed:
                links[key] = url_for(endpoint, **arguments)
        if 'last' in allowed:
            for key, operation_id in (('last', stats['last_id']), ('success', stats['success_id'])):
                links[key] = (url_for('history_detail', operation_id=operation_id)
                              if operation_id is not None else url_for('history'))
        return allowed | {'links': links} if allowed else {}

    def full_metrics():
        routers = get_routers()
        observed = operations.observations()
        views = [observed[row['id']] for row in routers if row['active'] and row['id'] in observed]
        with closing(database()) as db:
            count = db.execute('''SELECT count(*) FROM (SELECT ip FROM acl_state WHERE present=1
                                UNION SELECT ip FROM source_acl_state WHERE present=1)''').fetchone()[0]
            latest = db.execute("SELECT id,body FROM operations WHERE mode IN ('Вручную','Автоматически','Восстановление') ORDER BY id DESC LIMIT 1").fetchone()
            success = db.execute("""SELECT id,finished FROM operations
                WHERE mode IN ('Вручную','Автоматически') AND finished IS NOT NULL
                  AND json_extract(body, '$.stage')='Успешно' ORDER BY id DESC LIMIT 1""").fetchone()
        ids = {row['source_id'] or 0 for row in routers if row['active']} or {0}
        suffixes = [f':{i}' if i else '' for i in ids]
        source_errors = [operations.metadata('acl_error' + suffix) for suffix in suffixes]
        source_times = [operations.metadata('acl_checked' + suffix) for suffix in suffixes]
        source_known = not any(source_errors) and all(source_times)
        progress = dict(operations.progress)
        if 'started' in progress:
            progress['elapsed'] = int(time.monotonic() - progress.pop('started'))
        active = sum(row['active'] for row in routers)
        return {'routers': len(routers), 'available': sum('error' not in row for row in views),
                'active_routers': active, 'unreachable': sum('error' in row for row in views),
                'unchecked': active - len(views),
                'acl_checked': localtime(max(filter(None, source_times), default=None)),
                'acl_error': '; '.join(dict.fromkeys(error for error in source_errors if error)),
                'recent': [{**{key: row[key] for key in ('id', 'mode', 'actor')},
                            'started': localtime(row['started']),
                            'stage': row['body'].get('stage', 'Записано' if row['finished'] else 'Выполняется')}
                           for row in op_history(limit=5)],
                'acl': count if source_known else 'Неизвестно',
                'differences': (sum(len(row.get('issues', [])) for row in views)
                                if source_known and len(views) == sum(row['active'] for row in routers)
                                and all('issues' in row for row in views) else 'Неизвестно'),
                'last': (json.loads(latest['body']).get('stage', 'Выполняется') if latest else '—'),
                'last_id': latest['id'] if latest else None,
                'success_id': success['id'] if success else None,
                'success': localtime(success['finished'] if success else operations.metadata('last_success')),
                'next': localtime(operations.next_run),
                'progress': progress}

    def dashboard(**kwargs):
        return render_template('index.html', routers=get_routers() if can('routers') else [],
                               stats=metrics(), sources=source_list() if can('lookup') else [], **kwargs)

    @app.get('/')
    def index():
        return dashboard()

    @app.get('/analytics', defaults={'detail': None})
    @app.get('/analytics/<detail>')
    def analytics(detail):
        acl_visible, history_visible, routers_visible = (can(permission) for permission in ('sources', 'history', 'routers'))
        if not (acl_visible or history_visible or routers_visible):
            abort(403)
        days = request.args.get('days', 30, type=int)
        if days not in (7, 30, 90):
            days = 30
        source_id = request.args.get('source_id', type=int) if acl_visible else None
        sources = source_list() if acl_visible else []
        if source_id is not None and not any(source['id'] == source_id for source in sources):
            abort(404)
        zone = ZoneInfo(operations.settings()['timezone'])
        ranges = list(day_ranges(datetime.now(timezone.utc), days, zone))
        if detail is not None:
            labels = {'added': 'Пришли в ACL', 'removed': 'Ушли из ACL',
                      'checks': 'Проверки источников', 'operations': 'Синхронизации'}
            if detail not in labels:
                abort(404)
            if (detail == 'operations' and not history_visible) or (detail != 'operations' and not acl_visible):
                abort(403)
            page = request.args.get('page', 1, type=int)
            with closing(database()) as db:
                rows, count, page, page_size = activity_details(
                    db, detail, ranges[0][1], ranges[-1][2], source_id, page)
            return render_template('analytics_detail.html', detail=detail, title=labels[detail],
                                   rows=rows, count=count, page=page, page_size=page_size, days=days,
                                   source_id=source_id, source_names={source['id']: source['name'] for source in sources},
                                   first_day=ranges[0][0], last_day=ranges[-1][0], zone=zone)
        with closing(database()) as db:
            acl_stats = acl_activity(db, ranges, source_id) if acl_visible else None
            operation_stats = operations_activity(db, ranges) if history_visible else None
        summaries = operations.acl_history.summaries() if acl_visible else {}
        observed = operations.observations() if routers_visible else {}
        routers = [row for row in get_routers() if row['active']] if routers_visible else []
        fleet = {'available': 0, 'failed': 0, 'unknown': 0, 'issues': []}
        for router in routers:
            info = observed.get(router['id'])
            if not info:
                fleet['unknown'] += 1
            elif info.get('error'):
                fleet['failed'] += 1
                fleet['issues'].append({'name': router['name'], 'error': info['error'], 'checked': info['checked']})
            else:
                fleet['available'] += 1
        source_rows = [dict(source) | summaries.get(source['id'], {}) for source in sources
                       if source_id is None or source['id'] == source_id]
        return render_template('analytics.html', days=days, selected_source=source_id, sources=sources,
                               source_rows=source_rows, acl_stats=acl_stats, operation_stats=operation_stats,
                               fleet=fleet if routers_visible else None, zone=zone)

    @app.get('/status')
    def status():
        return metrics()

    @app.get('/schedule')
    def sync_schedule():
        settings = operations.settings()
        eligible = [row for row in get_routers() if row['active'] and row['auto_sync']]
        return render_template('schedule.html', interval=settings['interval'], next_run=operations.next_run,
                               running=operations.lock.locked(), eligible=eligible if can('routers') else None)

    @app.get('/routers')
    def routers():
        availability = request.args.get('availability', '')
        if availability not in ('', 'available', 'unreachable'):
            abort(400)
        rows = get_routers()
        observed = operations.observations()
        if availability:
            rows = [row for row in rows if row['active'] and row['id'] in observed
                    and ('error' in observed[row['id']]) == (availability == 'unreachable')]
        return render_template('routers.html', routers=rows, observed=observed, modes=MODES,
                               availability=availability)

    def router_form(template, **context):
        return render_template(template, profiles=profile_list() if can('api_profiles') else [],
                               sources=source_list(), modes=MODES, **context)

    def router_options(form, router=None):
        version, port = int(form.get('version', '')), int(form.get('port', ''))
        if not 1 <= port <= 65535 or version not in (5, 6, 7):
            raise ValueError('Проверьте порт и версию RouterOS')
        list_name = form.get('list_name', 'guest_list').strip()
        timeout = form.get('connect_timeout', '').strip()
        timeout = int(timeout) if timeout else None
        if not list_name or len(list_name) > 160 or (timeout is not None and not 1 <= timeout <= 120):
            raise ValueError('Проверьте название Address List и таймаут')
        profile_id = int(form.get('profile_id') or 0) or None
        source_id = int(form.get('source_id') or 0) or None
        distribution = form.get('distribution', 'ppp')
        if distribution not in MODES or (source_id and not read_source(source_id)):
            raise ValueError('Проверьте источник и правило распределения')
        if profile_id:
            if not can('api_profiles'):
                abort(403)
            if not any(row['id'] == profile_id for row in profile_list()):
                raise ValueError('Профиль API не найден')
            username, stored = '', b''
        else:
            username = form.get('username', '').strip()
            password = form.get('password', '')
            if not username or (not password and (router is None or router['profile_id'])):
                raise ValueError('Укажите логин и пароль API или выберите профиль')
            stored = cipher.encrypt(password.encode()) if password else router['password']
        return (port, version, username, stored, int('tls' in form), list_name, timeout,
                int('active' in form), int('auto_sync' in form), profile_id, source_id, distribution)

    def endpoint(name, host):
        name, host = name.strip(), host.strip()
        if not name or len(name) > 160 or not host or len(host) > 253:
            raise ValueError('Укажите название и IP или DNS-имя')
        if any(char in '/?#@[];' or char.isspace() for char in host):
            raise ValueError('Укажите IP или DNS-имя без схемы URL и порта')
        if ':' in host:
            ipaddress.IPv6Address(host)
        return name, host.lower().rstrip('.')

    router_fields = ('name,host,port,version,username,password,tls,list_name,connect_timeout,'
                     'active,auto_sync,profile_id,source_id,distribution')
    insert_router = f'INSERT INTO routers ({router_fields}) VALUES ({",".join("?" for _ in range(14))})'

    @app.route('/routers/new', methods=['GET', 'POST'], defaults={'router_id': None})
    @app.route('/routers/<int:router_id>/edit', methods=['GET', 'POST'])
    def edit_router(router_id):
        router = get_router(router_id) if router_id is not None else None
        if router is not None and router['profile_id'] and not can('api_profiles'):
            abort(403)
        if request.method == 'GET':
            return router_form('router.html', router=router)
        form = request.form
        try:
            values = (*endpoint(form.get('name', ''), form.get('host', '')), *router_options(form, router))
            if not operations.lock.acquire(blocking=False):
                abort(409, 'Идёт синхронизация')
            try:
                with closing(database()) as db, db:
                    if router is None:
                        db.execute(insert_router, values)
                    else:
                        fields = ','.join(field + '=?' for field in router_fields.split(','))
                        db.execute(f'UPDATE routers SET {fields} WHERE id=?', (*values, router_id))
                        db.execute('DELETE FROM observations WHERE router_id=?', (router_id,))
                operations.audit('Настройки маршрутизатора', {'name': values[0], 'host': values[1]},
                                 actor=g.account['username'])
            finally:
                operations.lock.release()
        except (ValueError, sqlite3.IntegrityError) as error:
            message = 'Устройство с таким адресом и портом уже есть' if isinstance(
                error, sqlite3.IntegrityError) else str(error)
            return router_form('router.html', router=form, editing=router is not None, error=message), 400
        return redirect(url_for('routers'))

    @app.route('/routers/bulk', methods=['GET', 'POST'])
    def bulk_routers():
        if request.method == 'GET':
            return router_form('router_bulk.html', router=None)
        form = request.form
        try:
            options = router_options(form)
            rows = []
            for number, line in enumerate(form.get('devices', '').splitlines(), 1):
                line = line.strip()
                if not line:
                    continue
                name, separator, host = line.partition(';')
                try:
                    rows.append((*endpoint(name, host if separator else name), *options))
                except ValueError as error:
                    raise ValueError(f'Строка {number}: {error}') from error
            if not 1 <= len(rows) <= 200:
                raise ValueError('Укажите от 1 до 200 маршрутизаторов')
            if not operations.lock.acquire(blocking=False):
                abort(409, 'Идёт синхронизация')
            try:
                with closing(database()) as db, db:
                    for row in rows:
                        try:
                            db.execute(insert_router, row)
                        except sqlite3.IntegrityError as error:
                            raise ValueError(f'Адрес {row[1]}:{row[2]} уже указан. Пакет не сохранён.') from error
                operations.audit('Пакетное добавление маршрутизаторов', {'count': len(rows)},
                                 actor=g.account['username'])
            finally:
                operations.lock.release()
        except ValueError as error:
            return router_form('router_bulk.html', router=form, devices=form.get('devices', ''), error=str(error)), 400
        return redirect(url_for('routers'))

    @app.post('/routers/<int:router_id>/delete')
    def delete_router(router_id):
        router = get_router(router_id)
        if not operations.lock.acquire(blocking=False):
            abort(409, 'Идёт синхронизация')
        try:
            with closing(database()) as db, db:
                db.execute('DELETE FROM routers WHERE id=?', (router_id,))
                db.execute('DELETE FROM observations WHERE router_id=?', (router_id,))
                db.execute('DELETE FROM snapshots WHERE router_id=?', (router_id,))
            operations.audit('Удаление маршрутизатора из панели', {'name': router['name'], 'host': router['host']}, actor=g.account['username'])
        finally:
            operations.lock.release()
        return redirect(url_for('routers'))

    @app.route('/routers/<int:router_id>/entries', methods=['GET', 'POST'])
    def router_entries(router_id):
        router = get_router(router_id)
        try:
            with router_connection(operations.configured(router, operations.settings())) as api:
                version = api.command('/system/resource/print', '=.proplist=version')
                entries = entries_for(api, router)
            observed = operations.observations().get(router_id, {})
            observed.pop('error', None)
            observed.update(entries=len(entries))
            if not operations.lock.locked():
                operations.remember_router(router, observed)
            return render_template('entries.html', router=router, entries=entries, version=version)
        except Exception as error:
            message = str(error) or type(error).__name__
            if not operations.lock.locked():
                operations.remember_router(router, {'error': message})
            return render_template('entries.html', router=router, error=message), 502

    @app.route('/preview', methods=['GET', 'POST'])
    def preview():
        source = request.form if request.method == 'POST' else request.args
        router_id = source.get('router_id', type=int)
        restore_id = source.get('restore_id', type=int)
        if operations.lock.locked():
            return dashboard(message='Операция уже выполняется'), 409
        try:
            if restore_id is None:
                data = operations.make_preview([router_id] if router_id is not None else None)
            else:
                data = operations.restore_preview(restore_id)
            addresses, _, plans, errors, warnings, digest, _ = data
            return render_template('preview.html', plans=plans, errors=errors, warnings=warnings,
                                   digest=digest, total=len(addresses), router_id=router_id, restore_id=restore_id)
        except Exception as error:
            return render_template('preview.html', errors=[{'error': str(error) or type(error).__name__}]), 502

    @app.post('/sync')
    def sync():
        router_id = request.form.get('router_id', type=int)
        restore_id = request.form.get('restore_id', type=int)
        confirmation = request.form.get('confirmation')
        if not confirmation:
            abort(400, 'Сначала откройте Dry Run')
        if not operations.start([router_id] if router_id is not None else None,
                                confirmation=confirmation, restore_id=restore_id, actor=g.account['username']):
            return dashboard(message='Операция уже выполняется'), 409
        return redirect(url_for('history'))

    @app.post('/lookup')
    def lookup():
        query = request.form.get('query', '').strip()
        scope = request.form.get('router_id', '')
        if not query:
            return dashboard(lookup_error='Введите IP или PPP-логин'), 400
        if scope and not can('routers'):
            abort(403)
        try:
            scope_id = int(scope) if scope and scope != 'all' else None
        except ValueError:
            abort(400)
        routers = (get_routers() if scope == 'all' else [get_router(scope_id)] if scope_id is not None else [])
        routers = [row for row in routers if row['active']]
        try:
            input_ip = str(ipaddress.IPv4Address(query))
        except ValueError:
            input_ip = None
        if not routers and not input_ip:
            return dashboard(lookup_error='Для PPP-логина выберите MikroTik', query=query), 400
        chosen_source = request.form.get('source_id', 0, type=int)
        source_addresses, source_errors = {}, {}
        wanted_sources = {row['source_id'] or 0 for row in routers} if scope else {chosen_source}
        for source_id in wanted_sources:
            try:
                source_addresses[source_id] = operations.fresh_acl(source_id)
            except Exception as error:
                source = read_source(source_id)
                source_errors[source_id] = f'{source["name"] if source else source_id}: {str(error) or type(error).__name__}'
        found, endpoint_errors, per_router = [], [], []
        ips = {input_ip} if input_ip else set()
        for router in routers:
            try:
                with router_connection(operations.configured(router, operations.settings())) as api:
                    if not input_ip:
                        ips.update(ip for row in api.command('/ppp/active/print', '?name=' + query)
                                   if (ip := exact_ip(row.get('address', ''))))
                    entries = entries_for(api, router)
                networks = []
                for entry in entries:
                    if enabled(entry):
                        try:
                            networks.append(ipaddress.IPv4Network(entry.get('address', ''), strict=False))
                        except ValueError:
                            continue
                per_router.append((router['name'], networks, router['source_id'] or 0))
            except Exception as error:
                endpoint_errors.append(f"{router['name']}: {str(error) or type(error).__name__}")
                per_router.append((router['name'], None, router['source_id'] or 0))
        for name, networks, source_id in per_router:
            for ip in sorted(ips):
                listed = None if networks is None else any(ipaddress.IPv4Address(ip) in net for net in networks)
                found.append((name, ip, listed, source_id))
        if not scope and input_ip:
            found.append(('Только ACL', input_ip, None, chosen_source))
        results = []
        for router_name, ip, present, source_id in found:
            addresses = source_addresses.get(source_id)
            expected = ip in addresses if addresses is not None else None
            if expected is None:
                state = 'Ошибка получения ACL'
            elif present is None:
                state = 'Только ACL' if not scope else 'Ошибка подключения к MikroTik'
            else:
                state = {(True, True): 'Блокировка синхронизирована', (True, False): 'Ожидает блокировки',
                         (False, True): 'Ожидает разблокировки', (False, False): 'Отсутствует в списках'}[expected, present]
            results.append({'router': router_name, 'ip': ip, 'acl': expected, 'listed': present, 'state': state})
        return dashboard(found=results, query=query, scope=scope, login_name=None if input_ip else query,
                         check_time=now(), lookup_error='; '.join(source_errors.values()),
                         endpoint_errors=endpoint_errors, selected_source=chosen_source)

    @app.get('/blocks')
    def blocks():
        query = request.args.get('q', '').strip().casefold()
        state = request.args.get('state', '')
        router_id = request.args.get('router_id', type=int)
        source_id = request.args.get('source_id', type=int)
        if router_id is not None:
            source_id = get_router(router_id)['source_id'] or 0
        current_routers = [row for row in get_routers() if row['active']
                           and (router_id is None or row['id'] == router_id)
                           and (source_id is None or (row['source_id'] or 0) == source_id)]
        observed = operations.observations()
        router_views = [(router, observed.get(router['id'], {})) for router in current_routers]
        address_sets = {router['id']: set(view.get('addresses', [])) for router, view in router_views}
        with closing(database()) as db:
            defaults = ('SELECT ip,first_seen,changed,reason FROM acl_state WHERE present=1')
            sources_query = ('SELECT ip,first_seen,changed,reason FROM source_acl_state WHERE present=1')
            if source_id is None:
                raw = db.execute(f'''SELECT ip,min(first_seen) AS first_seen,max(changed) AS changed,
                                     max(reason) AS reason FROM ({defaults} UNION ALL {sources_query}) GROUP BY ip''').fetchall()
            elif source_id == 0:
                raw = db.execute(defaults).fetchall()
            else:
                raw = db.execute(sources_query + ' AND source_id=?', (source_id,)).fetchall()
        data = []
        for row in raw:
            ip = row['ip']
            hits = [router['name'] for router, _ in router_views if ip in address_sets[router['id']]]
            login_names = sorted({name for _, view in router_views for name in view.get('sessions', {}).get(ip, []) if name})
            known = bool(router_views) and all('addresses' in view and not view.get('error') for _, view in router_views)
            relevant = any(ip in view.get('sessions', {}) for _, view in router_views)
            if router_id is not None and known and not (hits or relevant):
                continue
            classification = 'Есть в guest_list' if hits else 'Ожидает синхронизации' if known and relevant else 'Неизвестно'
            if (query and query not in ip and not any(query in name.casefold() for name in login_names)) or (state and state != classification):
                continue
            data.append(dict(row) | {'logins': ', '.join(login_names), 'routers': ', '.join(hits),
                                      'state': classification})
        sorting = request.args.get('sort', 'ip')
        if sorting in ('changed', 'first_seen'):
            data.sort(key=lambda row: row[sorting], reverse=True)
        else:
            data.sort(key=lambda row: ipaddress.IPv4Address(row['ip']))
        if request.args.get('format') == 'csv':
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(('IPv4', 'PPP', 'ACL', 'Причина', 'MikroTik', 'Статус', 'Первое обнаружение', 'Изменение'))
            for row in data:
                values = [row['ip'], row['logins'], 'Да', row['reason'] or '', row['routers'], row['state'],
                          localtime(row['first_seen']), localtime(row['changed'])]
                writer.writerow(["'" + val if val.startswith(('=', '+', '-', '@', chr(9), chr(13))) else val
                                 for val in values])
            return Response(output.getvalue(), content_type='text/csv; charset=utf-8',
                            headers={'Content-Disposition': 'attachment; filename=guest-list.csv'})
        page = max(1, request.args.get('page', 1, type=int))
        return render_template('blocks.html', rows=data[(page-1)*50:page*50], total=len(data), page=page,
                               routers=get_routers(), sources=source_list(),
                               acl_error=metrics().get('acl_error') if source_id is None
                               else operations.metadata('acl_error' + (f':{source_id}' if source_id else '')))

    @app.get('/differences')
    def differences():
        return render_template('differences.html', routers=get_routers(), observations=operations.observations(),
                               acl_error=operations.metadata('acl_error'))

    @app.get('/history')
    def history():
        ip = request.args.get('ip', '').strip()
        rows = op_history()
        if ip:
            rows = [row for row in rows if any(ip in item.get('added', []) or ip in item.get('removed', [])
                    or ip in item.get('disabled', []) or ip == item.get('pending')
                    for item in row['body'].get('results', []))]
        return render_template('history.html', records=rows[:200], ip=ip)

    @app.get('/history/<int:operation_id>')
    def history_detail(operation_id):
        rows = op_history(operation_id)
        if not rows:
            abort(404)
        with closing(database()) as db:
            snapshot_count = db.execute('SELECT count(*) FROM snapshots WHERE operation_id=?',
                                        (operation_id,)).fetchone()[0]
        return render_template('history_detail.html', record=rows[0], snapshots=snapshot_count)

    @app.route('/settings', methods=['GET', 'POST'])
    def settings():
        error = None
        if request.method == 'POST':
            try:
                operations.save_settings(request.form, actor=g.account['username'])
                return redirect(url_for('settings'))
            except ValueError as exc:
                error = str(exc)
        return render_template('settings.html', values=operations.settings(), labels=LABELS,
                               limits=LIMITS, error=error,
                               telegram=bool(app.config['TELEGRAM_TOKEN'] and app.config['TELEGRAM_CHAT_ID']))

    def can_manage(account):
        actor = g.account
        return actor['bootstrap'] or (not account['bootstrap'] and
                                      account['permissions'] <= actor['permissions'])

    @app.get('/users')
    def users():
        return render_template('users.html', users=[row for row in accounts.all() if can_manage(row)])

    def user_page(account, **context):
        return render_template('user.html', user=account,
                               tokens=accounts.tokens(account['id']) if account and account.get('id') else [],
                               token_now=timestamp(), grantable=g.account['permissions'],
                               active_sessions=accounts.active_sessions(account['id']) if account and account.get('id') else 0,
                               **context)

    @app.route('/users/new', methods=['GET', 'POST'], defaults={'account_id': None})
    @app.route('/users/<int:account_id>', methods=['GET', 'POST'])
    def user_edit(account_id):
        account = accounts.get(account_id) if account_id is not None else None
        if account_id is not None and not account:
            abort(404)
        if account and not can_manage(account):
            abort(403)
        if request.method == 'GET':
            return user_page(account)
        form = request.form
        username = form.get('username', '').strip()
        permissions = form.getlist('permissions')
        if not set(permissions) <= g.account['permissions']:
            abort(403)
        try:
            accounts.save(account_id, username, form.get('password', ''), permissions, 'active' in form)
        except (ValueError, sqlite3.IntegrityError) as error:
            message = 'Этот логин уже занят' if isinstance(error, sqlite3.IntegrityError) else str(error)
            return user_page({'id': account_id, 'username': username, 'permissions': permissions,
                              'active': 'active' in form, 'bootstrap': account and account['bootstrap']},
                             error=message), 400
        operations.audit('Настройки учётной записи', {'username': username}, actor=g.account['username'])
        return redirect(url_for('users'))

    @app.post('/users/<int:account_id>/password-reset')
    def password_reset(account_id):
        account = accounts.get(account_id)
        if not account:
            abort(404)
        if not can_manage(account):
            abort(403)
        if account['bootstrap']:
            abort(400, 'Пароль основного администратора задаётся через .env')
        try:
            accounts.reset_password(account_id, request.form.get('password', ''))
        except ValueError as error:
            return user_page(account, error=str(error)), 400
        operations.audit('Сброс пароля и сессий', {'username': account['username']}, actor=g.account['username'])
        return redirect(url_for('user_edit', account_id=account_id))

    @app.post('/users/<int:account_id>/tokens')
    def token_issue(account_id):
        account = accounts.get(account_id)
        if not account:
            abort(404)
        if not can_manage(account):
            abort(403)
        try:
            token = accounts.issue_token(account_id, request.form.get('label', '').strip(),
                                         int(request.form.get('days', '')))
        except ValueError as error:
            return user_page(account, error=str(error)), 400
        operations.audit('Создание токена входа', {'username': account['username']}, actor=g.account['username'])
        return user_page(account, issued_token=token)

    @app.post('/users/<int:account_id>/tokens/<int:token_id>/revoke')
    def token_revoke(account_id, token_id):
        account = accounts.get(account_id)
        if not account:
            abort(404)
        if not can_manage(account):
            abort(403)
        if not accounts.revoke_token(account_id, token_id):
            abort(404)
        operations.audit('Отзыв токена входа', {'username': account['username'], 'token_id': token_id},
                         actor=g.account['username'])
        return redirect(url_for('user_edit', account_id=account_id))

    @app.get('/profiles')
    def profiles():
        return render_template('profiles.html', profiles=profile_list())

    @app.route('/profiles/new', methods=['GET', 'POST'], defaults={'profile_id': None})
    @app.route('/profiles/<int:profile_id>', methods=['GET', 'POST'])
    def profile_edit(profile_id):
        profile = next((row for row in profile_list() if row['id'] == profile_id), None)
        if profile_id is not None and not profile:
            abort(404)
        if request.method == 'GET':
            return render_template('profile.html', profile=profile)
        form = request.form
        name, username, password = form.get('name', '').strip(), form.get('username', '').strip(), form.get('password', '')
        try:
            if not name or not username or (profile is None and not password):
                raise ValueError('Укажите название, логин и пароль API')
            editing = profile is not None
            if editing and not operations.lock.acquire(blocking=False):
                return render_template('profile.html', profile={'id': profile_id, 'name': name, 'username': username},
                                       error='Профиль можно изменить после завершения синхронизации.'), 409
            try:
                with closing(database()) as db, db:
                    if profile is None:
                        db.execute('INSERT INTO api_profiles (name,username,password) VALUES (?,?,?)',
                                   (name, username, cipher.encrypt(password.encode())))
                    elif password:
                        db.execute('UPDATE api_profiles SET name=?,username=?,password=? WHERE id=?',
                                   (name, username, cipher.encrypt(password.encode()), profile_id))
                    else:
                        db.execute('UPDATE api_profiles SET name=?,username=? WHERE id=?', (name, username, profile_id))
                    if editing:
                        db.execute('DELETE FROM observations WHERE router_id IN (SELECT id FROM routers WHERE profile_id=?)',
                                   (profile_id,))
                operations.audit('Настройки профиля API', {'name': name}, actor=g.account['username'])
            finally:
                if editing:
                    operations.lock.release()
        except (ValueError, sqlite3.IntegrityError) as error:
            return render_template('profile.html', profile={'id': profile_id, 'name': name, 'username': username},
                                   error='Название профиля уже занято' if isinstance(error, sqlite3.IntegrityError)
                                   else str(error)), 400
        return redirect(url_for('profiles'))

    @app.get('/sources')
    def sources():
        return render_template('sources.html', sources=[read_source(row['id']) for row in source_list()],
                               formats=FORMATS, summaries=operations.acl_history.summaries())

    @app.get('/sources/<int:source_id>/history')
    def source_history(source_id):
        source = read_source(source_id)
        if not source:
            abort(404)
        ip = request.args.get('ip', '').strip()
        action = request.args.get('action', '')
        start = request.args.get('start', '')
        end = request.args.get('end', '')
        page = max(1, min(100000000, request.args.get('page', 1, type=int)))
        check_page = max(1, min(100000000, request.args.get('checks', 1, type=int)))
        error = None
        events, counts = [], {}
        zone = ZoneInfo(operations.settings()['timezone'])

        def utc_boundary(value, offset=0):
            if value:
                day = date.fromisoformat(value) + timedelta(days=offset)
                return datetime.combine(day, wall_time.min, zone).astimezone(timezone.utc).isoformat()

        try:
            if ip:
                ip = str(ipaddress.IPv4Address(ip))
            if action not in ('', 'added', 'removed'):
                raise ValueError
            after, before = utc_boundary(start), utc_boundary(end, 1)
            if after and before and after >= before:
                raise ValueError
            downloading = request.args.get('format') == 'csv'
            events, counts = operations.acl_history.events(
                source_id, ip, action, after, before, None if downloading else page)
            if downloading:
                output = io.StringIO()
                writer = csv.writer(output)
                writer.writerow(('IPv4', 'Событие', 'Время', 'Часовой пояс', 'Причина', 'Проверка'))
                for row in events:
                    reason = row['reason'] or ''
                    if reason.startswith(('=', '+', '-', '@', chr(9), chr(13))):
                        reason = "'" + reason
                    writer.writerow((row['ip'], 'Пришёл' if row['action'] == 'added' else 'Ушёл',
                                     localtime(row['observed']), str(zone), reason, row['check_id']))
                return Response(output.getvalue(), content_type='text/csv; charset=utf-8',
                                headers={'Content-Disposition': 'attachment; filename=acl-events.csv'})
        except (ValueError, OverflowError):
            error = 'Проверьте IPv4, тип события и диапазон дат'
        checks, check_total = operations.acl_history.checks(source_id, check_page)
        summary = operations.acl_history.summaries().get(source_id, {})
        return render_template('source_history.html', source=source, events=events, counts=counts,
                               checks=checks, check_total=check_total, page=page, check_page=check_page,
                               summary=summary, zone=zone, error=error), 400 if error else 200

    @app.post('/sources/<int:source_id>/refresh')
    def source_refresh(source_id):
        if not read_source(source_id):
            abort(404)
        try:
            operations.fresh_acl(source_id)
        except Exception:
            # Failed fetches are recorded with their details in the source history.
            pass
        return redirect(url_for('source_history', source_id=source_id))

    def source_values(form):
        name, url, proxy = (form.get(field, '').strip() for field in ('name', 'url', 'proxy'))
        validate_url(url)
        validate_url(proxy, proxy=True)
        parser = {key: form.get(key, default).strip() for key, default in DEFAULT_PARSER.items()}
        if not name or parser['format'] not in FORMATS:
            raise ValueError('Укажите название и формат')
        if parser['format'] == 'csv' and (not parser['ip_field'] or parser['delimiter'] not in {',', ';', '|'}):
            raise ValueError('Для CSV укажите имя колонки IPv4 и разделитель')
        return name, url, proxy, parser

    @app.route('/sources/new', methods=['GET', 'POST'], defaults={'source_id': None})
    @app.route('/sources/<int:source_id>', methods=['GET', 'POST'])
    def source_edit(source_id):
        source = read_source(source_id) if source_id is not None else None
        if source_id is not None and not source:
            abort(404)
        if request.method == 'GET':
            return render_template('source.html', source=source, formats=FORMATS, defaults=DEFAULT_PARSER)
        form = request.form
        try:
            name, url, proxy, parser = source_values(form)
            if form.get('action') == 'test':
                entries = fetch_acl(url, proxy, parser)
                return render_template('source.html', source={'id': source_id, 'name': name, 'url': url,
                                       'proxy': proxy, 'parser': parser}, formats=FORMATS, defaults=DEFAULT_PARSER,
                                       sample=sorted(entries)[:12], count=len(entries))
            if not operations.lock.acquire(blocking=False):
                abort(409, 'Идёт синхронизация')
            try:
                values = (name, url, proxy, json.dumps(parser))
                with closing(database()) as db, db:
                    if source_id is None:
                        db.execute('INSERT INTO acl_sources (name,url,proxy,parser) VALUES (?,?,?,?)', values)
                    elif source_id == 0:
                        db.execute('''INSERT INTO acl_sources (id,name,url,proxy,parser) VALUES (0,?,?,?,?)
                                      ON CONFLICT(id) DO UPDATE SET name=excluded.name,url=excluded.url,
                                      proxy=excluded.proxy,parser=excluded.parser''', values)
                    else:
                        db.execute('UPDATE acl_sources SET name=?,url=?,proxy=?,parser=? WHERE id=?', (*values, source_id))
                    db.execute('DELETE FROM observations WHERE router_id IN (SELECT id FROM routers WHERE COALESCE(source_id,0)=?)',
                               (source_id,))
                operations.audit('Настройки источника ACL', {'name': name}, actor=g.account['username'])
            finally:
                operations.lock.release()
        except (ValueError, OSError, UnicodeError, csv.Error, sqlite3.IntegrityError) as error:
            return render_template('source.html', source={'id': source_id, 'name': form.get('name', ''),
                                   'url': form.get('url', ''), 'proxy': form.get('proxy', ''),
                                   'parser': {key: form.get(key, value) for key, value in DEFAULT_PARSER.items()}},
                                   formats=FORMATS, defaults=DEFAULT_PARSER,
                                   error='Название источника уже занято' if isinstance(error, sqlite3.IntegrityError)
                                   else str(error)), 400
        return redirect(url_for('sources'))

    return app
