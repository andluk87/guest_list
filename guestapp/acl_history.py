"""Append-only observations of ACL membership, independent of RouterOS changes."""

import json
from contextlib import closing


class AclHistory:
    def __init__(self, database):
        self.database = database
        with closing(database()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS acl_checks (
                    id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL, observed TEXT NOT NULL,
                    total INTEGER, added INTEGER NOT NULL DEFAULT 0, removed INTEGER NOT NULL DEFAULT 0,
                    error TEXT);
                CREATE TABLE IF NOT EXISTS acl_events (
                    id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL, check_id INTEGER,
                    ip TEXT NOT NULL, observed TEXT NOT NULL, action TEXT NOT NULL, reason TEXT);
                CREATE INDEX IF NOT EXISTS acl_events_time ON acl_events(observed);
                CREATE INDEX IF NOT EXISTS acl_checks_time ON acl_checks(observed);
                CREATE INDEX IF NOT EXISTS acl_events_source_time ON acl_events(source_id, observed DESC, id DESC);
                CREATE INDEX IF NOT EXISTS acl_events_source_ip ON acl_events(source_id, ip, observed DESC);
                CREATE INDEX IF NOT EXISTS acl_checks_source_time ON acl_checks(source_id, id DESC);
            """)
            db.execute('BEGIN IMMEDIATE')
            if not db.execute("SELECT 1 FROM metadata WHERE key='acl_events_v1'").fetchone():
                legacy = """SELECT 0 AS source_id,ip,present,first_seen,changed,reason FROM acl_state
                            UNION ALL SELECT source_id,ip,present,first_seen,changed,reason FROM source_acl_state"""
                db.execute(f"""INSERT INTO acl_events (source_id,ip,observed,action)
                               SELECT source_id,ip,first_seen,'added' FROM ({legacy})""")
                db.execute(f"""INSERT INTO acl_events (source_id,ip,observed,action,reason)
                               SELECT source_id,ip,changed,'removed',reason FROM ({legacy}) WHERE present=0""")
                db.execute("INSERT INTO metadata VALUES ('acl_events_v1','true')")

    def snapshot(self, source_id, addresses, stamp, error=None):
        suffix = f':{source_id}' if source_id else ''
        with closing(self.database()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            if error is not None:
                db.execute('INSERT INTO acl_checks (source_id,observed,error) VALUES (?,?,?)',
                           (source_id, stamp, error))
                db.execute('INSERT OR REPLACE INTO metadata VALUES (?,?)',
                           ('acl_error' + suffix, json.dumps(error)))
                return

            table = 'source_acl_state' if source_id else 'acl_state'
            condition = 'source_id=? AND ' if source_id else ''
            scope = (source_id,) if source_id else ()
            current = {row['ip']: row['reason'] for row in db.execute(
                f'SELECT ip,reason FROM {table} WHERE {condition}present=1', scope)}
            added, removed = addresses - current.keys(), current.keys() - addresses
            reasons = getattr(addresses, 'reasons', {})
            check = db.execute("""INSERT INTO acl_checks (source_id,observed,total,added,removed)
                                  VALUES (?,?,?,?,?)""",
                               (source_id, stamp, len(addresses), len(added), len(removed))).lastrowid
            db.executemany(
                'INSERT INTO acl_events (source_id,check_id,ip,observed,action,reason) VALUES (?,?,?,?,?,?)',
                ((source_id, check, ip, stamp, action, values.get(ip))
                 for group, action, values in ((added, 'added', reasons), (removed, 'removed', current))
                 for ip in sorted(group)))
            db.executemany(f'UPDATE {table} SET present=0,changed=? WHERE {condition}ip=?',
                           ((stamp, *scope, ip) for ip in removed))
            columns = 'source_id,ip' if source_id else 'ip'
            placeholders = '?,?' if source_id else '?'
            db.executemany(f"""INSERT INTO {table} ({columns},present,first_seen,changed,reason)
                              VALUES ({placeholders},1,?,?,?)
                              ON CONFLICT({columns}) DO UPDATE SET present=1,changed=excluded.changed,
                              reason=excluded.reason WHERE present=0 OR reason IS NOT excluded.reason""",
                           ((*scope, ip, stamp, stamp, reasons.get(ip)) for ip in sorted(addresses)))
            db.executemany('INSERT OR REPLACE INTO metadata VALUES (?,?)',
                           [('acl_checked' + suffix, json.dumps(stamp)), ('acl_error' + suffix, 'null')])

    def summaries(self):
        with closing(self.database()) as db:
            result = {}
            rows = db.execute("""SELECT 0 AS source_id, sum(present) AS total FROM acl_state HAVING count(*)>0
                                 UNION ALL SELECT source_id,sum(present) FROM source_acl_state GROUP BY source_id""")
            for row in rows:
                result[row['source_id']] = {'present': row['total']}
            for row in db.execute("""SELECT source_id, count(CASE WHEN action='added' THEN 1 END) AS arrivals,
                                     count(CASE WHEN action='removed' THEN 1 END) AS departures
                                     FROM acl_events GROUP BY source_id"""):
                result.setdefault(row['source_id'], {}).update(arrivals=row['arrivals'], departures=row['departures'])
            for row in db.execute("""SELECT * FROM acl_checks WHERE id IN
                                     (SELECT max(id) FROM acl_checks GROUP BY source_id)"""):
                result.setdefault(row['source_id'], {})['last'] = dict(row)
        return result

    def events(self, source_id, ip, action, start, end, page=None):
        restrictions = ['source_id=?']
        values = [source_id]
        for field, operator, value in (('ip', '=', ip), ('action', '=', action),
                                        ('observed', '>=', start), ('observed', '<', end)):
            if value:
                restrictions.append(f'{field}{operator}?')
                values.append(value)
        where = ' AND '.join(restrictions)
        query = f'SELECT * FROM acl_events WHERE {where} ORDER BY observed DESC,id DESC'
        with closing(self.database()) as db:
            counts = dict(db.execute(f'SELECT action,count(*) FROM acl_events WHERE {where} GROUP BY action',
                                     values).fetchall())
            if page is not None:
                query += ' LIMIT 50 OFFSET ?'
                values.append((page - 1) * 50)
            return db.execute(query, values).fetchall(), counts

    def checks(self, source_id, page=1):
        with closing(self.database()) as db:
            total = db.execute('SELECT count(*) FROM acl_checks WHERE source_id=?', (source_id,)).fetchone()[0]
            rows = db.execute('SELECT * FROM acl_checks WHERE source_id=? ORDER BY id DESC LIMIT 25 OFFSET ?',
                              (source_id, (page - 1) * 25)).fetchall()
        return rows, total
