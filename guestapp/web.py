import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from urllib.request import ProxyHandler, build_opener

from cryptography.fernet import Fernet
from flask import Flask, abort, redirect, render_template, request, session, url_for

from .routeros import RouterError, connect

LIST_NAME = 'guest_list'
COMMENT = 'b_l_2026'
ADDRESS_LIST = '/ip/firewall/address-list'
MAX_RESPONSE = 4 * 1024 * 1024


def fetch_acl(url, proxy):
    opener = build_opener(ProxyHandler({'http': proxy, 'https': proxy} if proxy else {}))
    with opener.open(url, timeout=12) as response:
        payload = response.read(MAX_RESPONSE + 1)
    if len(payload) > MAX_RESPONSE:
        raise ValueError('Ответ ACL слишком большой')
    items = json.loads(payload)
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        raise ValueError('ACL должен содержать JSON-массив строк')
    return {str(ipaddress.IPv4Address(item)) for item in items} - {'0.0.0.0'}


def list_entries(api):
    return api.command(ADDRESS_LIST + '/print', '?list=' + LIST_NAME)


def exact_ip(value):
    try:
        interface = ipaddress.IPv4Interface(value)
        if interface.network.prefixlen == 32:
            return str(interface.ip)
    except ValueError:
        pass
    return None


def enabled(entry):
    return entry.get('disabled') != 'true'


def synchronize(api, acl):
    active = api.command('/ppp/active/print')
    desired = acl.intersection(exact_ip(row.get('address', '')) for row in active)
    entries = list_entries(api)
    existing = {exact_ip(row.get('address', '')) for row in entries if enabled(row)}
    additions = desired - existing
    for ip in sorted(additions):
        api.command(ADDRESS_LIST + '/add', '=list=' + LIST_NAME, '=address=' + ip,
                    '=comment=' + COMMENT)
    obsolete = [row['.id'] for row in entries
                if row.get('comment') == COMMENT and row.get('dynamic') != 'true'
                and exact_ip(row.get('address', '')) not in desired]
    for entry_id in obsolete:
        api.command(ADDRESS_LIST + '/remove', '=.id=' + entry_id)
    return len(additions), len(obsolete)


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        ADMIN_PASSWORD=os.environ.get('ADMIN_PASSWORD'),
        DATA_KEY=os.environ.get('DATA_KEY'),
        DATABASE=os.environ.get('DATABASE', '/data/guest-list.sqlite3'),
        ACL_URL=os.environ.get('ACL_URL', 'http://10.200.131.253/chukotka2/api/acl_list'),
        ACL_PROXY=os.environ.get('ACL_PROXY', 'http://10.198.130.6:8080'),
        SESSION_COOKIE_SAMESITE='Strict',
        MAX_CONTENT_LENGTH=64 * 1024,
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
        db.execute("""CREATE TABLE IF NOT EXISTS status (
            id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL
        )""")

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

    sync_lock = threading.Lock()

    def save_status(summary):
        with closing(database()) as db, db:
            db.execute('INSERT OR REPLACE INTO status VALUES (1, ?)', (json.dumps(summary),))

    def sync_one(router, addresses):
        result = {'name': router['name'], 'host': router['host']}
        try:
            with router_connection(router) as api:
                added, removed = synchronize(api, addresses)
            result.update(added=added, removed=removed)
        except Exception as error:
            result['error'] = str(error) or type(error).__name__
        return result

    def sync_job():
        try:
            addresses = acl()
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda router: sync_one(router, addresses), get_routers()))
            save_status({'updated': datetime.now(timezone.utc).isoformat(timespec='seconds'),
                         'size': len(addresses), 'results': results})
        except Exception as error:
            save_status({'error': 'Цикл не завершён: ' + (str(error) or type(error).__name__)})
        finally:
            sync_lock.release()

    def start_sync():
        if not sync_lock.acquire(blocking=False):
            return False
        worker = threading.Thread(target=sync_job, daemon=True)
        try:
            worker.start()
        except Exception:
            sync_lock.release()
            raise
        return True

    app.extensions['start_sync'] = start_sync

    @app.before_request
    def authorize():
        if request.endpoint == 'health':
            return
        if request.endpoint != 'login' and not session.get('admin'):
            return redirect(url_for('login'))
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
        return response

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            supplied = request.form.get('password', '')
            if hmac.compare_digest(supplied.encode(), admin_password.encode()):
                session.clear()
                session['admin'] = True
                return redirect(url_for('index'))
            return render_template('login.html', error='Неверный пароль'), 401
        return render_template('login.html')

    @app.post('/logout')
    def logout():
        session.clear()
        return redirect(url_for('login'))

    @app.get('/health')
    def health():
        return {'status': 'ok'}

    def dashboard(**kwargs):
        with closing(database()) as db:
            status = db.execute('SELECT body FROM status WHERE id=1').fetchone()
        return render_template('index.html', routers=get_routers(), running=sync_lock.locked(),
                               status=json.loads(status[0]) if status else None, **kwargs)

    @app.get('/')
    def index():
        return dashboard()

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
            stored = cipher.encrypt(password.encode()) if password else router['password']
            values = (name, host, port, version, username, stored, int('tls' in form))
            with closing(database()) as db, db:
                if router is None:
                    db.execute('INSERT INTO routers (name,host,port,version,username,password,tls) '
                               'VALUES (?,?,?,?,?,?,?)', values)
                else:
                    db.execute('UPDATE routers SET name=?,host=?,port=?,version=?,username=?,'
                               'password=?,tls=? WHERE id=?', (*values, router_id))
        except (ValueError, sqlite3.IntegrityError) as error:
            message = 'Устройство с таким адресом и портом уже есть' if isinstance(
                error, sqlite3.IntegrityError) else str(error)
            return render_template('router.html', router=form, editing=router is not None, error=message), 400
        return redirect(url_for('index'))

    @app.post('/sync')
    def sync():
        start_sync()
        return redirect(url_for('index'))

    @app.post('/lookup')
    def lookup():
        query = request.form.get('query', '').strip()
        router_id = request.form.get('router_id', type=int)
        try:
            if not query:
                raise ValueError('Введите IP или логин активного PPP-пользователя')
            try:
                ips = {str(ipaddress.IPv4Address(query))}
            except ValueError:
                ips = set()
            addresses = acl()
            if router_id is None and not ips:
                raise ValueError('Для поиска по PPP-логину выберите MikroTik')
            entries, name = [], None
            if router_id is not None:
                router = get_router(router_id)
                name = router['name']
                with router_connection(router) as api:
                    if not ips:
                        ips = {ip for row in api.command('/ppp/active/print', '?name=' + query)
                               if (ip := exact_ip(row.get('address', '')))}
                    entries = list_entries(api)
            found = []
            for ip in sorted(ips):
                comments = []
                for entry in entries:
                    try:
                        network = ipaddress.IPv4Network(entry.get('address', ''), strict=False)
                    except ValueError:
                        continue
                    if enabled(entry) and ipaddress.IPv4Address(ip) in network:
                        comments.append(entry.get('comment') or 'Без комментария')
                found.append({'ip': ip, 'blocked': ip in addresses, 'comments': comments})
            return dashboard(found=found, selected_router=name, query=query)
        except (ValueError, OSError, RouterError) as error:
            return dashboard(lookup_error=str(error) or type(error).__name__, query=query), 400

    return app
