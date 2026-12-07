#!/usr/bin/env python2
# -*- coding: utf-8 -*-
import errno
import fcntl
import json
import logging
import os
import signal
import socket
import stat
import threading
import time
import urllib2
from contextlib import closing

import psycopg2
from RosAPI import Core


LOG = logging.getLogger(__name__)
SOCKET_PATH = './uds_socket'
LIST_NAME = 'guest_list'
EXCLUDED = {'0.0.0.0'}
ACL_URL = os.environ.get('GUEST_ACL_URL', 'http://10.200.131.253/chukotka2/api/acl_list')
ACL_PROXY = os.environ.get('GUEST_ACL_PROXY', 'http://10.198.130.6:8080')
BACKUP_DIR = os.environ.get('GUEST_BACKUP_DIR', '/home/backups/inet_json_n')
ROUTER_USER = os.environ.get('GUEST_ROUTER_USER')


def connect_db():
    return psycopg2.connect(
        dbname=os.environ.get('PGDATABASE', 'bil'),
        user=os.environ.get('PGUSER', 'bil'),
        host=os.environ.get('PGHOST', 'localhost'),
        connect_timeout=10,
        options="-c statement_timeout=15000 -c lock_timeout=5000",
    )


def load_routers():
    with closing(connect_db()) as connection, closing(connection.cursor()) as cursor:
        cursor.execute("""
            SELECT DISTINCT host(m.ip), m.ss FROM mikrotik m
            JOIN bras_rtk b ON m.ip = b.ip
            WHERE b.ports LIKE '%8291%' ORDER BY 1
        """)
        return cursor.fetchall()


def load_acl():
    proxies = {'http': ACL_PROXY} if ACL_PROXY else {}
    opener = urllib2.build_opener(urllib2.ProxyHandler(proxies))
    with closing(opener.open(ACL_URL, timeout=15)) as response:
        addresses = json.load(response)
    if not isinstance(addresses, list):
        raise ValueError('ACL response must be an array')
    for address in addresses:
        if not isinstance(address, basestring):
            raise ValueError('ACL entries must be IPv4 address strings')
        socket.inet_pton(socket.AF_INET, str(address))
    return sorted(set(addresses) - EXCLUDED)


def backup_acl(addresses):
    now = time.localtime()
    directory = os.path.join(BACKUP_DIR, '%d.%d.%d' % (now.tm_year, now.tm_mon, now.tm_mday))
    try:
        os.makedirs(directory)
    except OSError as error:
        if error.errno != errno.EEXIST or not os.path.isdir(directory):
            raise
    with open(os.path.join(directory, time.strftime('%H-%M-%S.inet.json', now)), 'w') as stream:
        json.dump(addresses, stream)


def log_acl(addresses):
    with closing(connect_db()) as connection, connection, closing(connection.cursor()) as cursor:
        cursor.execute('INSERT INTO log_block_list (add_time, list) VALUES (now(), %s)',
                       (json.dumps(addresses),))


def log_router(ip, sessions, entries):
    with closing(connect_db()) as connection, connection, closing(connection.cursor()) as cursor:
        for session in sessions:
            keys = (session['session-id'], session['caller-id'], session['name'], ip)
            cursor.execute("""
                SELECT id FROM log_active_session
                WHERE session_id=%s AND mac=%s AND login=%s AND nas_ip=%s
                ORDER BY id LIMIT 1
            """, keys)
            row = cursor.fetchone()
            if row:
                cursor.execute('UPDATE log_active_session SET time_end=now(), up_time=%s WHERE id=%s',
                               (session['uptime'], row[0]))
            else:
                cursor.execute("""
                    INSERT INTO log_active_session
                    (add_time, time_end, session_id, mac, login, nas_ip, ip, up_time)
                    VALUES (now(), now(), %s, %s, %s, %s, %s, %s)
                """, keys + (session['address'], session['uptime']))
        for entry in entries:
            keys = (ip, entry['address'], entry['dynamic'], entry['.id'])
            cursor.execute("""
                SELECT id FROM log_guest_list
                WHERE nas_ip=%s AND ip=%s AND dynamic=%s AND address_id=%s
                ORDER BY id LIMIT 1
            """, keys)
            row = cursor.fetchone()
            if row:
                cursor.execute('UPDATE log_guest_list SET time_end=now() WHERE id=%s', (row[0],))
            else:
                cursor.execute("""
                    INSERT INTO log_guest_list (add_time, nas_ip, ip, dynamic, address_id)
                    VALUES (now(), %s, %s, %s, %s)
                """, keys)


def log_commands(ip, commands):
    with closing(connect_db()) as connection, connection, closing(connection.cursor()) as cursor:
        cursor.execute('INSERT INTO log_put_command (add_time, nas_ip, list) VALUES (now(), %s, %s)',
                       (ip, json.dumps(commands)))


def guest_commands(active, entries, acl):
    desired = set(active).intersection(acl)
    existing = {entry['address'] for entry in entries}
    commands = [
        ['/ip/firewall/address-list/add', '=address=' + address,
         '=list=' + LIST_NAME, '=comment=blok_balans_d']
        for address in sorted(desired - existing)
    ]
    stale = [entry['.id'] for entry in entries if entry['address'] not in desired]
    if stale:
        commands.append(['/ip/firewall/address-list/remove', '=numbers=' + ','.join(stale)])
    return commands


def sync_router(ip, password, acl):
    router = Core(ip, timeout=10)
    with closing(router.sk):
        router.login(ROUTER_USER, password)
        sessions = router.response_handler(router.talk(['/ppp/active/print']))
        entries = router.response_handler(
            router.talk(['/ip/firewall/address-list/print', '?list=' + LIST_NAME]))
        active = [session['address'] for session in sessions]
        try:
            log_router(ip, sessions, entries)
        except Exception:
            LOG.exception('Could not log router snapshot for %s', ip)
        if acl is not None:
            commands = guest_commands(active, entries, acl)
            for command in commands:
                router.response_handler(router.talk(command))
                try:
                    log_commands(ip, [command])
                except Exception:
                    LOG.exception('Could not log router command for %s', ip)
            if commands:
                entries = router.response_handler(
                    router.talk(['/ip/firewall/address-list/print', '?list=' + LIST_NAME]))
        return active, {entry['address']: entry['.id'] for entry in entries}


class GuestListService(object):
    def __init__(self):
        self.snapshot = {'nas': [], 'status': {}, 'active': {}, 'guest': {}, 'block': []}
        self.refresh_requested = threading.Event()

    def refresh(self):
        routers = load_routers()
        acl = None
        try:
            acl = load_acl()
        except Exception:
            LOG.exception('Could not load ACL. Guest lists will be left unchanged.')
        if acl is not None:
            for action in (backup_acl, log_acl):
                try:
                    action(acl)
                except Exception:
                    LOG.exception('Could not record ACL with %s', action.__name__)
        snapshot = {'nas': [], 'status': {}, 'active': {}, 'guest': {},
                    'block': self.snapshot['block'] if acl is None else acl}
        for ip, password in routers:
            snapshot['nas'].append(ip)
            try:
                active, guest = sync_router(ip, password, acl)
            except Exception:
                LOG.exception('Could not synchronize router %s', ip)
                snapshot['status'][ip] = '0'
                snapshot['active'][ip] = []
                snapshot['guest'][ip] = {}
            else:
                snapshot['status'][ip] = '1'
                snapshot['active'][ip] = active
                snapshot['guest'][ip] = guest
        self.snapshot = snapshot

    def run(self):
        while True:
            try:
                self.refresh()
            except Exception:
                LOG.exception('Could not refresh guest lists')
            self.refresh_requested.wait(60)
            self.refresh_requested.clear()

    def handle(self, connection):
        connection.settimeout(3)
        data = b''
        while len(data) < 65536:
            chunk = connection.recv(4096)
            if not chunk:
                return
            data += chunk
            if data.strip() == b'90':
                self.refresh_requested.set()
                return
            try:
                request = json.loads(data)
            except ValueError:
                continue
            if isinstance(request, list) and request and request[0] == 'get_nas':
                connection.sendall(json.dumps(self.snapshot).encode('ascii'))
            else:
                connection.sendall(b'asdsd')
            return


def bind_socket(server, path):
    try:
        server.bind(path)
        return
    except socket.error as error:
        if error.errno != errno.EADDRINUSE:
            raise

    if not stat.S_ISSOCK(os.lstat(path).st_mode):
        raise SystemExit('Socket path exists and is not a Unix socket: %s' % path)

    with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as probe:
        probe.settimeout(1)
        try:
            probe.connect(path)
        except socket.error as error:
            if error.errno != errno.ECONNREFUSED:
                raise
        else:
            raise SystemExit('Another process is already listening on %s' % path)

    os.unlink(path)
    server.bind(path)
    LOG.info('Replaced stale Unix socket %s', path)


def serve():
    # Keep the lock file in place so overlapping launches use the same inode.
    with open(SOCKET_PATH + '.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except IOError as error:
            if error.errno in (errno.EACCES, errno.EAGAIN):
                raise SystemExit('Another guest list service is already running on %s' % SOCKET_PATH)
            raise
        serve_locked()


def serve_locked():
    service = GuestListService()
    with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as server:
        bind_socket(server, SOCKET_PATH)
        try:
            server.listen(16)
            worker = threading.Thread(target=service.run)
            worker.daemon = True
            worker.start()
            while True:
                connection, _ = server.accept()
                with closing(connection):
                    try:
                        service.handle(connection)
                    except (socket.error, ValueError):
                        LOG.warning('Could not handle Unix socket request', exc_info=True)
        finally:
            os.unlink(SOCKET_PATH)


def stop_service(signum, frame):
    raise SystemExit(0)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, stop_service)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    if not ROUTER_USER:
        raise SystemExit('Set GUEST_ROUTER_USER before starting the service')
    serve()
