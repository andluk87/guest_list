"""Persistent settings, operation journal and synchronization scheduling."""
import json
import logging
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from urllib.parse import urlencode
from urllib.request import urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import sync

LOG = logging.getLogger(__name__)
DEFAULTS = {
    'interval': 300, 'connect_timeout': 5, 'api_timeout': 10, 'attempts': 3,
    'parallel': 3, 'history_days': 90, 'snapshot_days': 30, 'timezone': 'Asia/Anadyr',
    'max_add': 50, 'max_remove': 30, 'max_change_pct': 35, 'acl_drop_pct': 25,
}
LABELS = {
    'interval': 'Интервал, секунд (0 — вручную)', 'connect_timeout': 'Таймаут подключения, с',
    'api_timeout': 'Таймаут API, с', 'attempts': 'Попыток подключения',
    'parallel': 'Параллельных подключений', 'history_days': 'Хранение истории, дней',
    'snapshot_days': 'Хранение снимков, дней', 'timezone': 'Часовой пояс',
    'max_add': 'Максимум добавлений за цикл', 'max_remove': 'Максимум удалений за цикл',
    'max_change_pct': 'Максимум изменений, %', 'acl_drop_pct': 'Максимум сокращения ACL, %',
}
LIMITS = {
    'interval': (0, 86400), 'connect_timeout': (1, 120), 'api_timeout': (1, 180),
    'attempts': (1, 8), 'parallel': (1, 16), 'history_days': (1, 3650),
    'snapshot_days': (1, 3650), 'max_add': (0, 100000), 'max_remove': (0, 100000),
    'max_change_pct': (0, 100), 'acl_drop_pct': (0, 100),
}


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def public_issues(plan):
    return {'router_id': plan['router_id'], 'name': plan['name'], 'host': plan['host'],
            'entries': len(plan['entries']), 'issues': plan['issues'],
            'sessions': plan['sessions'],
            'addresses': sorted({ip for row in plan['entries'] if sync.enabled(row)
                                 and (ip := sync.exact_ip(row.get('address', '')))})}


class SourceBatch(set):
    def __init__(self, by_source):
        super().__init__(ip for values in by_source.values() for ip in values)
        self.by_source = by_source

    def for_router(self, router):
        return self.by_source[router['source_id'] or 0]


class Operations:
    def __init__(self, database, fetch_acl, get_routers, open_router, config):
        self.database = database
        self.fetch_acl = fetch_acl
        self.get_routers = get_routers
        self.open_router = open_router
        self.config = config
        self.lock = threading.Lock()
        self.progress = {'stage': 'Ожидание'}
        self.next_run = None
        self.last_schedule = time.monotonic()
        with closing(database()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS operations (
                    id INTEGER PRIMARY KEY, started TEXT NOT NULL, finished TEXT,
                    mode TEXT NOT NULL, actor TEXT NOT NULL, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS snapshots (
                    operation_id INTEGER NOT NULL, router_id INTEGER NOT NULL,
                    created TEXT NOT NULL, body TEXT NOT NULL,
                    PRIMARY KEY (operation_id, router_id));
                CREATE TABLE IF NOT EXISTS observations (
                    router_id INTEGER PRIMARY KEY, checked TEXT NOT NULL, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS acl_state (
                    ip TEXT PRIMARY KEY, present INTEGER NOT NULL, first_seen TEXT NOT NULL,
                    changed TEXT NOT NULL, reason TEXT);
                CREATE TABLE IF NOT EXISTS source_acl_state (
                    source_id INTEGER NOT NULL, ip TEXT NOT NULL, present INTEGER NOT NULL,
                    first_seen TEXT NOT NULL, changed TEXT NOT NULL, reason TEXT,
                    PRIMARY KEY (source_id, ip));
                CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """)
            if 'reason' not in {row['name'] for row in db.execute('PRAGMA table_info(acl_state)')}:
                db.execute('ALTER TABLE acl_state ADD COLUMN reason TEXT')
            for row in db.execute('SELECT id,body FROM operations WHERE finished IS NULL').fetchall():
                body = json.loads(row['body'])
                body.update(stage='Частично выполнено' if body.get('results') else 'Ошибка',
                            error='Процесс перезапущен во время операции')
                db.execute('UPDATE operations SET finished=?,body=? WHERE id=?',
                           (now(), json.dumps(body), row['id']))
            values = dict(DEFAULTS)
            if config.get('SYNC_INTERVAL') is not None:
                values['interval'] = int(config['SYNC_INTERVAL'])
            db.execute('INSERT OR IGNORE INTO settings VALUES (1, ?)', (json.dumps(values),))

    def settings(self):
        with closing(self.database()) as db:
            row = db.execute('SELECT body FROM settings WHERE id=1').fetchone()
        return dict(DEFAULTS, **json.loads(row[0]))

    def save_settings(self, form, actor='Администратор'):
        values = {}
        for key, (low, high) in LIMITS.items():
            value = int(form.get(key, ''))
            if not low <= value <= high:
                raise ValueError(f'{LABELS[key]}: допустимо {low}–{high}')
            values[key] = value
        values['timezone'] = form.get('timezone', '')
        try:
            ZoneInfo(values['timezone'])
        except (ValueError, ZoneInfoNotFoundError) as error:
            raise ValueError('Укажите часовой пояс IANA') from error
        with closing(self.database()) as db, db:
            db.execute('UPDATE settings SET body=? WHERE id=1', (json.dumps(values),))
        self.audit('Изменение настроек', {'settings': values}, actor=actor)

    def audit(self, mode, body, actor='Администратор'):
        with closing(self.database()) as db, db:
            return db.execute('INSERT INTO operations (started,finished,mode,actor,body) VALUES (?,?,?,?,?)',
                              (now(), now(), mode, actor, json.dumps(body))).lastrowid

    def metadata(self, key, default=None):
        with closing(self.database()) as db:
            row = db.execute('SELECT value FROM metadata WHERE key=?', (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def put_metadata(self, key, value):
        with closing(self.database()) as db, db:
            db.execute('INSERT OR REPLACE INTO metadata VALUES (?,?)', (key, json.dumps(value)))

    def remember_acl(self, acl):
        stamp = now()
        reasons = getattr(acl, 'reasons', {})
        with closing(self.database()) as db, db:
            current = {row[0] for row in db.execute('SELECT ip FROM acl_state WHERE present=1')}
            db.executemany('UPDATE acl_state SET present=0, changed=? WHERE ip=?',
                           ((stamp, ip) for ip in current - acl))
            db.executemany("""
                INSERT INTO acl_state (ip,present,first_seen,changed,reason) VALUES (?,1,?,?,?)
                ON CONFLICT(ip) DO UPDATE SET present=1, changed=excluded.changed, reason=excluded.reason
            """, ((ip, stamp, stamp, reasons.get(ip)) for ip in acl - current))
            db.executemany('UPDATE acl_state SET reason=?, changed=? WHERE ip=? AND reason IS NOT ?',
                           ((reasons.get(ip), stamp, ip, reasons.get(ip)) for ip in acl & current))
        self.put_metadata('acl_checked', stamp)
        self.put_metadata('acl_error', None)

    def fresh_acl(self, source_id=0):
        suffix = f':{source_id}' if source_id else ''
        try:
            acl = self.fetch_acl(source_id) if source_id else self.fetch_acl()
        except Exception as error:
            self.put_metadata('acl_error' + suffix, str(error) or type(error).__name__)
            raise
        if not source_id:
            self.remember_acl(acl)
        else:
            stamp = now()
            reasons = getattr(acl, 'reasons', {})
            with closing(self.database()) as db, db:
                current = {row[0] for row in db.execute(
                    'SELECT ip FROM source_acl_state WHERE source_id=? AND present=1', (source_id,))}
                db.executemany('UPDATE source_acl_state SET present=0,changed=? WHERE source_id=? AND ip=?',
                               ((stamp, source_id, ip) for ip in current - acl))
                db.executemany("""
                    INSERT INTO source_acl_state VALUES (?,?,1,?,?,?)
                    ON CONFLICT(source_id,ip) DO UPDATE SET present=1,changed=excluded.changed,
                    reason=excluded.reason WHERE present=0 OR reason IS NOT excluded.reason
                """, ((source_id, ip, stamp, stamp, reasons.get(ip)) for ip in acl))
            self.put_metadata('acl_checked' + suffix, stamp)
            self.put_metadata('acl_error' + suffix, None)
        return acl

    def collect_sources(self, routers):
        sources = {}
        errors = {}
        for source_id in sorted({router['source_id'] or 0 for router in routers} or {0}):
            try:
                sources[source_id] = self.fresh_acl(source_id)
            except Exception as error:
                errors[source_id] = str(error) or type(error).__name__
        if not sources:
            raise ValueError('; '.join(errors.values()))
        issues = [{'router_id': row['id'], 'name': row['name'], 'stage': 'Получение ACL',
                   'error': errors[row['source_id'] or 0]} for row in routers if (row['source_id'] or 0) in errors]
        return SourceBatch(sources), issues

    def plan_digest(self, acl, plans, warnings, settings):
        source_data = {key: sorted(value) for key, value in acl.by_source.items()}
        return sync.fingerprint(acl, plans, warnings, {**settings, 'sources': source_data})

    def remember_router(self, router, body):
        with closing(self.database()) as db, db:
            saved = db.execute('SELECT body FROM observations WHERE router_id=?', (router['id'],)).fetchone()
            if saved:
                old = json.loads(saved[0])
                for key in ('synced', 'sync_state'):
                    if key in old:
                        body.setdefault(key, old[key])
            db.execute('INSERT OR REPLACE INTO observations VALUES (?,?,?)',
                       (router['id'], now(), json.dumps(body)))

    def observations(self):
        with closing(self.database()) as db:
            return {row['router_id']: {'checked': row['checked'], **json.loads(row['body'])}
                    for row in db.execute('SELECT * FROM observations')}

    def configured(self, router, settings):
        row = dict(router)
        row['connect_timeout'] = row['connect_timeout'] or settings['connect_timeout']
        row['api_timeout'] = settings['api_timeout']
        return row

    def read_plan(self, router, settings, acl):
        router = self.configured(router, settings)
        for attempt in range(settings['attempts']):
            try:
                with self.open_router(router) as api:
                    plan = sync.current_state(api, router, acl)
                self.remember_router(router, public_issues(plan))
                return plan, None
            except OSError as error:
                if attempt + 1 < settings['attempts']:
                    continue
                message = f'Подключение или чтение {router["host"]}:{router["port"]}: {error}'
            except Exception as error:
                message = str(error) or type(error).__name__
            self.remember_router(router, {'error': message})
            return None, {'router_id': router['id'], 'name': router['name'],
                          'stage': 'Сравнение', 'error': message}

    def make_preview(self, ids=None, automatic=False, progress=None):
        settings = self.settings()
        routers = [router for router in self.get_routers() if router['active']
                   and (ids is None or router['id'] in ids)
                   and (not automatic or router['auto_sync'])]
        acl, errors = self.collect_sources(routers)
        if progress is not None:
            progress.update(stage='Сравнение списков', size=len(acl))
        ready = [row for row in routers if (row['source_id'] or 0) in acl.by_source]
        with ThreadPoolExecutor(max_workers=settings['parallel']) as pool:
            reads = list(pool.map(lambda row: self.read_plan(row, settings, acl.for_router(row)), ready))
        plans = [plan for plan, _ in reads if plan is not None]
        errors.extend(error for _, error in reads if error is not None)
        warnings = sync.warnings_for(acl, plans, settings, None)
        for source_id, addresses in acl.by_source.items():
            suffix = f':{source_id}' if source_id else ''
            previous = self.metadata('successful_acl_size' + suffix)
            specific = sync.warnings_for(addresses, [], settings, previous)
            warnings.extend(f'Источник {source_id or "по умолчанию"}: {item}' for item in specific
                            if not (item == 'Получен пустой ACL' and not acl))
        digest = self.plan_digest(acl, plans, warnings, settings)
        return acl, routers, plans, errors, warnings, digest, settings

    def update_router(self, router, plan, acl, settings, operation_id, restore=False):
        router = self.configured(router, settings)
        result = {'router_id': router['id'], 'name': router['name'], 'added': [],
                  'removed': [], 'stage': 'Повторная проверка', 'verified': False}
        try:
            with self.open_router(router) as api:
                if restore:
                    actual = sync.entries_for(api, router)
                    if sync.entry_signature(actual) != sync.entry_signature(plan['entries']):
                        raise ValueError('Список изменился после предпросмотра')
                else:
                    fresh = sync.current_state(api, router, acl)
                    if sync.fingerprint(acl, [plan], [], {}) != sync.fingerprint(acl, [fresh], [], {}):
                        raise ValueError('План изменился после сравнения. Обновите план.')
                with closing(self.database()) as db, db:
                    db.execute('INSERT INTO snapshots VALUES (?,?,?,?)',
                               (operation_id, router['id'], now(), json.dumps(
                                   {'host': router['host'], 'port': router['port'],
                                    'list_name': router['list_name'], 'source_id': router['source_id'] or 0,
                                    'distribution': router['distribution'], 'entries': [row for row in plan['entries'] if sync.managed(row)]})))
                sync.apply_plan(api, router, plan, result,
                                lambda stage: self.progress.update(stage=stage))
        except Exception as error:
            result['error'] = str(error) or type(error).__name__
            if 'pending' in result:
                try:
                    with self.open_router(router) as api:
                        sync.verify_plan(api, router, plan, result)
                except Exception as verification_error:
                    result['verification_error'] = str(verification_error) or type(verification_error).__name__
        actual = result.pop('actual', None)
        if actual is not None:
            rows = [{'address': ip, 'name': name} for ip, names in plan['sessions'].items() for name in names]
            observed = public_issues(sync.make_plan(router, acl, rows, actual))
            if result['verified'] and not result.get('error'):
                observed.update(synced=now(), sync_state='Успешно')
            else:
                observed['sync_state'] = 'Требуется проверка'
            self.remember_router(router, observed)
        elif result.get('error'):
            self.remember_router(router, {'error': result['error'], 'sync_state': 'Ошибка'})
        return result

    def start(self, ids=None, automatic=False, confirmation=None, restore_id=None, actor='Администратор'):
        if not self.lock.acquire(blocking=False):
            return False
        mode = 'Восстановление' if restore_id is not None else 'Автоматически' if automatic else 'Вручную'
        actor = 'Планировщик' if automatic else actor
        started = time.monotonic()
        try:
            with closing(self.database()) as db, db:
                operation = db.execute('INSERT INTO operations (started,mode,actor,body) VALUES (?,?,?,?)',
                                       (now(), mode, actor, '{}')).lastrowid
            self.progress = {'stage': 'Получение ACL', 'operation': operation, 'started': started}
            threading.Thread(target=self.run, args=(operation, ids, automatic, confirmation,
                                                    restore_id, started), daemon=True).start()
        except Exception:
            self.lock.release()
            raise
        return True

    def run(self, operation, ids, automatic, confirmation, restore_id, started):
        result = {'stage': 'Ошибка', 'results': []}
        try:
            if restore_id is None:
                acl, routers, plans, errors, warnings, digest, settings = self.make_preview(ids, automatic, self.progress)
            else:
                acl, routers, plans, errors, warnings, digest, settings = self.restore_preview(restore_id)
            result.update(size=len(acl), results=errors, warnings=warnings,
                          confirmation=bool(confirmation))
            self.progress.update(size=len(acl), stage='Сравнение списков')
            if (confirmation and confirmation != digest) or (warnings and not confirmation):
                result.update(stage='Заблокировано защитой',
                              error='Обновите план и подтвердите изменения' if confirmation
                              else 'Откройте Dry Run для подтверждения')
                return
            if not plans:
                result.update(stage='Ошибка', error='Нет доступных маршрутизаторов')
                return
            routers_by_id = {router['id']: router for router in routers}
            # Serialize writes and publish progress after each router. Reads are parallel.
            for plan in plans:
                self.progress.update(stage='Синхронизация', router=plan['name'],
                                     unchanged=max(0, len(plan['entries']) - len(plan['remove']) - len(plan['enable'])))
                summary = self.update_router(routers_by_id[plan['router_id']], plan,
                                             acl.for_router(routers_by_id[plan['router_id']]), settings,
                                             operation, restore_id is not None)
                result['results'].append(summary)
                with closing(self.database()) as db, db:
                    db.execute('UPDATE operations SET body=? WHERE id=?', (json.dumps(result), operation))
                self.progress.update(added=sum(len(row.get('added', [])) for row in result['results']),
                                     removed=sum(len(row.get('removed', [])) for row in result['results']),
                                     errors=sum(bool(row.get('error') or not row.get('verified')) for row in result['results']))
            observed = self.observations()
            critical = {'Сторонняя отключённая запись', 'Дубликаты'}
            result['critical'] = [
                f'{plan["name"]}: {issue["ip"]} — {issue["kind"]}'
                for plan in plans
                for issue in observed.get(plan['router_id'], {}).get('issues', [])
                if issue['kind'] in critical
            ]
            ok = [row for row in result['results'] if row.get('verified') and not row.get('error')]
            result['stage'] = 'Успешно' if len(ok) == len(result['results']) else (
                'Частично выполнено' if ok or any(row.get('added') or row.get('removed') for row in result['results'])
                else 'Ошибка')
            if result['stage'] == 'Успешно' and restore_id is None:
                for source_id, values in acl.by_source.items():
                    suffix = f':{source_id}' if source_id else ''
                    self.put_metadata('successful_acl_size' + suffix, len(values))
                self.put_metadata('last_success', now())
        except Exception as error:
            result['error'] = str(error) or type(error).__name__
        finally:
            result['duration'] = round(time.monotonic() - started, 2)
            try:
                with closing(self.database()) as db, db:
                    db.execute('UPDATE operations SET finished=?,body=? WHERE id=?',
                               (now(), json.dumps(result), operation))
                self.prune()
            finally:
                self.progress = {'stage': 'Ожидание'}
                self.lock.release()
            self.notify(result)

    def restore_preview(self, operation):
        settings = self.settings()
        with closing(self.database()) as db:
            rows = db.execute('SELECT router_id,body FROM snapshots WHERE operation_id=?',
                              (operation,)).fetchall()
        saved = {row['router_id']: json.loads(row['body']) for row in rows}
        routers = [row for row in self.get_routers() if row['id'] in saved and row['active']]
        acl, errors = self.collect_sources(routers)
        plans = []
        for router in routers:
            if (router['source_id'] or 0) not in acl.by_source:
                continue
            plan, error = self.read_plan(router, settings, acl.for_router(router))
            if error:
                errors.append(error)
            else:
                snapshot = saved[router['id']]
                identity = ('host', 'port', 'list_name')
                if (any(snapshot[key] != router[key] for key in identity)
                        or snapshot.get('source_id', 0) != (router['source_id'] or 0)
                        or snapshot.get('distribution', 'ppp') != router['distribution']):
                    errors.append({'name': router['name'], 'router_id': router['id'],
                                   'error': 'Настройки назначения изменились со времени снимка'})
                    continue
                plans.append(sync.restore_plan(plan, snapshot['entries']))
        warnings = ['Восстановление управляемых записей из снимка']
        return acl, routers, plans, errors, warnings, self.plan_digest(acl, plans, warnings, settings), settings

    def prune(self):
        values = self.settings()
        with closing(self.database()) as db, db:
            db.execute("DELETE FROM operations WHERE datetime(started) < datetime('now', ?)",
                       (f'-{values["history_days"]} days',))
            db.execute("DELETE FROM snapshots WHERE datetime(created) < datetime('now', ?)",
                       (f'-{values["snapshot_days"]} days',))

    def notify(self, result):
        token, chat = self.config.get('TELEGRAM_TOKEN'), self.config.get('TELEGRAM_CHAT_ID')
        if not token or not chat:
            return
        issues = ([result.get('error', '')] + result.get('warnings', []) + result.get('critical', []) +
                  [f'{row["name"]}: {row.get("error") or row.get("verification_error")}'
                   for row in result['results'] if row.get('error') or row.get('verification_error')])
        issues = sorted({item for item in issues if item})
        previous = self.metadata('telegram_last', [])
        if issues == previous or (not issues and result['stage'] != 'Успешно'):
            return
        text = 'Guest List: ' + ('\n'.join(issues) if issues else 'работа восстановлена')
        try:
            with urlopen(f'https://api.telegram.org/bot{token}/sendMessage',
                         urlencode({'chat_id': chat, 'text': text[:3500]}).encode(), timeout=10) as response:
                if json.load(response).get('ok'):
                    self.put_metadata('telegram_last', issues)
        except Exception:
            LOG.warning('Не удалось отправить уведомление Telegram')

    def schedule(self):
        while True:
            interval = self.settings()['interval']
            if interval:
                remaining = max(0, interval - (time.monotonic() - self.last_schedule))
                self.next_run = datetime.fromtimestamp(time.time() + remaining, timezone.utc).isoformat()
                if remaining == 0:
                    if any(row['active'] and row['auto_sync'] for row in self.get_routers()):
                        self.start(automatic=True)
                    self.last_schedule = time.monotonic()
            else:
                self.next_run = None
                self.last_schedule = time.monotonic()
            time.sleep(2)
