"""Read-only operational analytics for Guest List."""

import json
from datetime import datetime, time, timedelta, timezone


STAGES = ('Успешно', 'Частично выполнено', 'Ошибка', 'Заблокировано защитой', 'Выполняется')
OPERATION_MODES = ('Вручную', 'Автоматически', 'Восстановление')


def day_ranges(now, days, zone):
    today = now.astimezone(zone).date()
    for offset in range(days - 1, -1, -1):
        day = today - timedelta(days=offset)
        start = datetime.combine(day, time.min, zone).astimezone(timezone.utc)
        stop = datetime.combine(day + timedelta(days=1), time.min, zone).astimezone(timezone.utc)
        yield day, start.isoformat(timespec='seconds'), stop.isoformat(timespec='seconds')


def acl_activity(db, ranges, source_id):
    clause = ' AND source_id=?' if source_id is not None else ''
    filters = (source_id,) if source_id is not None else ()
    totals = {'added': 0, 'removed': 0, 'checks': 0, 'failed': 0}
    series = []
    for day, start, stop in ranges:
        values = (start, stop, *filters)
        events = dict(db.execute('SELECT action, count(*) FROM acl_events '
                                 'WHERE observed>=? AND observed<?' + clause + ' GROUP BY action', values))
        checked, failed = db.execute('SELECT count(*), count(error) FROM acl_checks '
                                     'WHERE observed>=? AND observed<?' + clause, values).fetchone()
        row = {'day': day, 'added': events.get('added', 0), 'removed': events.get('removed', 0),
               'checks': checked, 'failed': failed}
        for key in totals:
            totals[key] += row[key]
        series.append(row)
    peak = max(1, *(max(row['added'], row['removed']) for row in series))
    for row in series:
        row['added_pct'] = row['added'] / peak * 100
        row['removed_pct'] = row['removed'] / peak * 100
    return {'totals': totals, 'series': series, 'peak': peak}


def operations_activity(db, ranges):
    stages = dict.fromkeys(STAGES, 0)
    series = {day: dict.fromkeys(STAGES, 0) for day, _, _ in ranges}
    starts = [(start, stop, day) for day, start, stop in ranges]
    totals = {'added': 0, 'removed': 0, 'commands_unknown': 0}
    affected = {}
    records = db.execute("""
        SELECT id,started,finished,body FROM operations
        WHERE started>=? AND started<? AND mode IN (?,?,?) ORDER BY started,id
    """, (ranges[0][1], ranges[-1][2], *OPERATION_MODES))
    range_index = 0
    for operation_id, started, finished, raw in records:
        while range_index < len(starts) - 1 and started >= starts[range_index][1]:
            range_index += 1
        day = starts[range_index][2]
        body = json.loads(raw)
        stage = body.get('stage') if finished else 'Выполняется'
        stage = stage if stage in stages else 'Ошибка'
        stages[stage] += 1
        series[day][stage] += 1
        for result in body.get('results', []):
            totals['added'] += len(result.get('added', []))
            totals['removed'] += len(result.get('removed', []))
            totals['commands_unknown'] += int(bool(result.get('pending')))
            error = result.get('error') or result.get('verification_error')
            if error:
                key = result.get('router_id') or result.get('name') or '—'
                item = affected.setdefault(key, {'name': result.get('name') or '—', 'count': 0})
                item.update(name=result.get('name') or item['name'], error=error,
                            operation=operation_id, when=started)
                item['count'] += 1
    total = sum(stages.values())
    shares = [{'label': label, 'count': count}
              for label, count in stages.items()]
    return {'total': total, 'stages': shares, 'totals': totals, 'daily': series,
            'affected': sorted(affected.values(), key=lambda row: (-row['count'], row['name']))[:10]}
