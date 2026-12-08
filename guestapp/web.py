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
from datetime import datetime, timedelta
from urllib.request import ProxyHandler, build_opener

from cryptography.fernet import Fernet
from flask import Flask, Response, abort, g, redirect, render_template, request, session, url_for

from .accounts import Accounts, SERVICES, timestamp
from .routeros import RouterError, connect
from .operations import LABELS, LIMITS, Operations, now
from .sync import enabled, entries_for, exact_ip

MAX_RESPONSE = 4 * 1024 * 1024


class AclAddresses(set):
    def __init__(self):
        super().__init__()
        self.reasons = {}


def fetch_acl(url, proxy):
    opener = build_opener(ProxyHandler({'http': proxy, 'https': proxy} if proxy else {}))
    with opener.open(url, timeout=12) as response:
        payload = response.read(MAX_RESPONSE + 1)
    if len(payload) > MAX_RESPONSE:
        raise ValueError('Ответ ACL слишком большой')
    items = json.loads(payload)
    if not isinstance(items, list):
        raise ValueError('ACL должен содержать JSON-массив')
    addresses = AclAddresses()
    for item in items:
        reason = None
        if isinstance(item, dict):
            reason = item.get('reason')
            item = item.get('ip')
        if not isinstance(item, str) or (reason is not None and not isinstance(reason, str)):
            raise ValueError('ACL должен содержать IPv4 или объекты с полями ip и reason')
        ip = str(ipaddress.IPv4Address(item))
        if ip == '0.0.0.0':
            continue
        addresses.add(ip)
        if reason:
            addresses.reasons[ip] = reason
    return addresses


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
        columns = {row['name'] for row in db.execute('PRAGMA table_info(routers)')}
        for name, definition in (
            ('list_name', "TEXT NOT NULL DEFAULT 'guest_list'"),
            ('connect_timeout', 'INTEGER'),
            ('active', 'INTEGER NOT NULL DEFAULT 1'),
            ('auto_sync', 'INTEGER NOT NULL DEFAULT 1'),
        ):
            if name not in columns:
                db.execute(f'ALTER TABLE routers ADD COLUMN {name} {definition}')

    def get_routers():
        with closing(database()) as db:
            return db.execute('SELECT * FROM routers ORDER BY name, host').fetchall()

    def get_router(router_id):
        with closing(database()) as db:
            row = db.execute('SELECT * FROM routers WHERE id=?', (router_id,)).fetchone()
        if row is None:
            abort(404)
        return row

    def acl():
        return fetch_acl(app.config['ACL_URL'], app.config['ACL_PROXY'])

    def router_connection(router):
        return connect(router, cipher.decrypt(router['password']).decode())

    operations = Operations(database, acl, get_routers, router_connection, app.config)
    app.extensions['operations'] = operations

    accounts = Accounts(database, app.config['ADMIN_USERNAME'], admin_password)
    app.extensions['accounts'] = accounts
    required = {
        'lookup': 'lookup', 'routers': 'routers', 'router_entries': 'routers',
        'edit_router': 'router_write', 'delete_router': 'router_write',
        'blocks': 'blocks', 'differences': 'differences', 'history': 'history',
        'history_detail': 'history', 'preview': 'sync', 'sync': 'sync',
        'settings': 'settings', 'users': 'users', 'user_edit': 'users',
        'token_issue': 'users', 'token_revoke': 'users',
    }
    public = {'login', 'login_token', 'health', 'static'}
    authenticated = {'index', 'status', 'logout', 'set_theme'}

    def can(permission):
        return bool(g.get('account') and permission in g.account['permissions'])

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
        if session.get('account_id') is not None:
            g.account = accounts.valid_session(session['account_id'], session.get('revision'),
                                               session.get('token_id'))
            if not g.account:
                session.clear()
        if endpoint not in public and not g.get('account'):
            return redirect(url_for('login'))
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
        session.clear()
        session.permanent = True
        session['account_id'] = account['id']
        session['revision'] = account['revision']
        if token_id is not None:
            session['token_id'] = token_id
        return redirect(url_for('index'))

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
        session.clear()
        return redirect(url_for('login'))

    @app.get('/health')
    def health():
        return {'status': 'ok'}

    @app.template_filter('localtime')
    def localtime(value):
        if not value:
            return '—'
        from zoneinfo import ZoneInfo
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
        return allowed

    def full_metrics():
        routers = get_routers()
        observed = operations.observations()
        views = [observed[row['id']] for row in routers if row['active'] and row['id'] in observed]
        with closing(database()) as db:
            count = db.execute('SELECT count(*) FROM acl_state WHERE present=1').fetchone()[0]
            latest = db.execute("SELECT body FROM operations WHERE mode IN ('Вручную','Автоматически','Восстановление') ORDER BY id DESC LIMIT 1").fetchone()
        source_known = not operations.metadata('acl_error') and operations.metadata('acl_checked')
        progress = dict(operations.progress)
        if 'started' in progress:
            progress['elapsed'] = int(time.monotonic() - progress.pop('started'))
        active = sum(row['active'] for row in routers)
        return {'routers': len(routers), 'available': sum('error' not in row for row in views),
                'active_routers': active, 'unreachable': sum('error' in row for row in views),
                'unchecked': active - len(views),
                'acl_checked': localtime(operations.metadata('acl_checked')),
                'acl_error': operations.metadata('acl_error'),
                'recent': [{**{key: row[key] for key in ('id', 'mode', 'actor')},
                            'started': localtime(row['started']),
                            'stage': row['body'].get('stage', 'Записано' if row['finished'] else 'Выполняется')}
                           for row in op_history(limit=5)],
                'acl': count if source_known else 'Неизвестно',
                'differences': (sum(len(row.get('issues', [])) for row in views)
                                if source_known and len(views) == sum(row['active'] for row in routers)
                                and all('issues' in row for row in views) else 'Неизвестно'),
                'last': (json.loads(latest[0]).get('stage', 'Выполняется') if latest else '—'),
                'success': localtime(operations.metadata('last_success')),
                'next': localtime(operations.next_run),
                'progress': progress}

    def dashboard(**kwargs):
        return render_template('index.html', routers=get_routers() if can('routers') else [],
                               stats=metrics(), **kwargs)

    @app.get('/')
    def index():
        return dashboard()

    @app.get('/status')
    def status():
        return metrics()

    @app.get('/routers')
    def routers():
        return render_template('routers.html', routers=get_routers(), observed=operations.observations())

    @app.route('/routers/new', methods=['GET', 'POST'], defaults={'router_id': None})
    @app.route('/routers/<int:router_id>/edit', methods=['GET', 'POST'])
    def edit_router(router_id):
        router = get_router(router_id) if router_id is not None else None
        if request.method == 'GET':
            return render_template('router.html', router=router)
        form = request.form
        name, host, username = (form.get(field, '').strip() for field in ('name', 'host', 'username'))
        password = form.get('password', '')
        try:
            version, port = int(form.get('version', '')), int(form.get('port', ''))
            if not name or not host or not username or (router is None and not password):
                raise ValueError('Заполните имя, адрес, логин и пароль')
            if not 1 <= port <= 65535 or version not in (5, 6, 7):
                raise ValueError('Проверьте порт и версию RouterOS')
            if '/' in host or any(char.isspace() for char in host):
                raise ValueError('Укажите IP или DNS-имя без схемы URL')
            list_name = form.get('list_name', 'guest_list').strip()
            timeout = form.get('connect_timeout', '').strip()
            timeout = int(timeout) if timeout else None
            if not list_name or (timeout is not None and not 1 <= timeout <= 120):
                raise ValueError('Проверьте название Address List и таймаут')
            stored = cipher.encrypt(password.encode()) if password else router['password']
            values = (name, host, port, version, username, stored, int('tls' in form),
                      list_name, timeout, int('active' in form), int('auto_sync' in form))
            if not operations.lock.acquire(blocking=False):
                return render_template('router.html', router=router, error='Идёт синхронизация'), 409
            try:
                with closing(database()) as db, db:
                    if router is None:
                        db.execute('INSERT INTO routers (name,host,port,version,username,password,tls,list_name,'
                                   'connect_timeout,active,auto_sync) VALUES (?,?,?,?,?,?,?,?,?,?,?)', values)
                    else:
                        db.execute('UPDATE routers SET name=?,host=?,port=?,version=?,username=?,password=?,'
                                   'tls=?,list_name=?,connect_timeout=?,active=?,auto_sync=? WHERE id=?',
                                   (*values, router_id))
                        db.execute('DELETE FROM observations WHERE router_id=?', (router_id,))
                operations.audit('Настройки маршрутизатора', {'name': name, 'host': host}, actor=g.account['username'])
            finally:
                operations.lock.release()
        except (ValueError, sqlite3.IntegrityError) as error:
            message = 'Устройство с таким адресом и портом уже есть' if isinstance(
                error, sqlite3.IntegrityError) else str(error)
            return render_template('router.html', router=form, editing=router is not None, error=message), 400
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
        try:
            addresses = operations.fresh_acl()
            acl_error = None
        except Exception as error:
            addresses = None
            acl_error = str(error) or type(error).__name__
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
                per_router.append((router['name'], networks))
            except Exception as error:
                endpoint_errors.append(f"{router['name']}: {str(error) or type(error).__name__}")
                per_router.append((router['name'], None))
        for name, networks in per_router:
            for ip in sorted(ips):
                listed = None if networks is None else any(ipaddress.IPv4Address(ip) in net for net in networks)
                found.append((name, ip, listed))
        if not scope and input_ip:
            found.append(('Только ACL', input_ip, None))
        results = []
        for router_name, ip, present in found:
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
                         check_time=now(), lookup_error=acl_error, endpoint_errors=endpoint_errors)

    @app.get('/blocks')
    def blocks():
        query = request.args.get('q', '').strip().casefold()
        state = request.args.get('state', '')
        router_id = request.args.get('router_id', type=int)
        current_routers = [row for row in get_routers() if row['active']
                           and (router_id is None or row['id'] == router_id)]
        observed = operations.observations()
        router_views = [(router, observed.get(router['id'], {})) for router in current_routers]
        address_sets = {router['id']: set(view.get('addresses', [])) for router, view in router_views}
        with closing(database()) as db:
            raw = db.execute('SELECT * FROM acl_state WHERE present=1').fetchall()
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
                               routers=get_routers(), acl_error=operations.metadata('acl_error'))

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
                               token_now=timestamp(), grantable=g.account['permissions'], **context)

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

    return app
