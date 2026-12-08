"""Plan changes from live RouterOS data and verify the applied result."""
import hashlib
import ipaddress
import json

COMMENT = 'b_l_2026'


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


def managed(entry):
    return entry.get('comment') == COMMENT and entry.get('dynamic') != 'true'


def address_list(router):
    return '/ip/firewall/address-list', router['list_name']


def entries_for(api, router):
    path, name = address_list(router)
    return api.command(path + '/print', '?list=' + name)


def current_state(api, router, acl):
    active = [] if router.get('distribution') == 'all' else api.command('/ppp/active/print')
    entries = entries_for(api, router)
    return make_plan(router, acl, active, entries)


def make_plan(router, acl, active, entries):
    sessions = {}
    for row in active:
        ip = exact_ip(row.get('address', ''))
        if ip:
            sessions.setdefault(ip, []).append(row.get('name', ''))
    desired = set(acl) if router.get('distribution') == 'all' else acl.intersection(sessions)
    grouped = {}
    for row in entries:
        ip = exact_ip(row.get('address', ''))
        grouped.setdefault(ip or row.get('address', '?'), []).append(row)
    existing = {exact_ip(row.get('address', '')) for row in entries if enabled(row)}
    additions = sorted(desired - existing)
    removable = [row for row in entries if managed(row)
                 and (ip := exact_ip(row.get('address', ''))) and ip not in acl]
    removable_ids = {row['.id'] for row in removable}
    # A disabled owned entry is re-enabled in place, avoiding a duplicate.
    enable, add, issues = [], [], []
    for ip in sorted(set(grouped) | desired):
        rows = grouped.get(ip, [])
        live = any(enabled(row) for row in rows)
        def issue(kind, action):
            issues.append({'ip': ip, 'acl': ip in acl, 'live': live,
                           'kind': kind, 'action': action})
        if ip in additions:
            disabled_owned = next((row for row in rows if managed(row)), None)
            if disabled_owned:
                enable.append(disabled_owned)
                issue('Отключена', 'Включить')
            elif not rows:
                add.append(ip)
                issue('Отсутствует', 'Добавить')
            else:
                issue('Сторонняя отключённая запись', 'Проверить')
        if len(rows) > 1:
            issue('Дубликаты', 'Проверить')
        if rows and ip not in acl:
            issue('Вне ACL', 'Удалить управляемые' if any(row.get('.id') in removable_ids for row in rows) else 'Оставить')
        if any(not managed(row) for row in rows):
            issue('Неуправляемая запись', 'Оставить')
        if rows and ip not in additions and any(not enabled(row) for row in rows):
            issue('Отключена', 'Оставить')
    return {'router_id': router['id'], 'host': router['host'], 'name': router['name'],
            'list_name': router['list_name'], 'port': router['port'], 'source_id': router.get('source_id') or 0,
            'distribution': router.get('distribution', 'ppp'), 'entries': entries, 'sessions': sessions,
            'add': add, 'enable': enable, 'remove': removable, 'issues': issues,
            'expected_count': len(entries) + len(add) - len(removable)}


def warnings_for(acl, plans, settings, previous_size):
    warnings = []
    if not acl:
        warnings.append('Получен пустой ACL')
    if previous_size and (previous_size - len(acl)) * 100 > settings['acl_drop_pct'] * previous_size:
        warnings.append('ACL сократился больше допустимого порога')
    total_add = total_remove = total_entries = 0
    for plan in plans:
        added, removed = len(plan['add']) + len(plan['enable']), len(plan['remove'])
        total_add += added
        total_remove += removed
        total_entries += len(plan['entries'])
        prefix = plan['name'] + ': '
        if added > settings['max_add']:
            warnings.append(prefix + 'превышен порог добавления')
        if removed > settings['max_remove']:
            warnings.append(prefix + 'превышен порог удаления')
        if plan['entries'] and (added + removed) * 100 > settings['max_change_pct'] * len(plan['entries']):
            warnings.append(prefix + 'превышен процент изменений')
    if len(plans) > 1:
        if total_add > settings['max_add'] or total_remove > settings['max_remove']:
            warnings.append('Превышен суммарный порог по маршрутизаторам')
        if total_entries and (total_add + total_remove) * 100 > settings['max_change_pct'] * total_entries:
            warnings.append('Превышен суммарный процент изменений')
    return warnings


def entry_signature(entries):
    return sorted((row.get('.id', ''), row.get('address', ''), row.get('comment', ''),
                   row.get('disabled', ''), row.get('dynamic', '')) for row in entries)


def restore_plan(plan, saved):
    saved = {exact_ip(row['address']): row for row in saved if exact_ip(row.get('address', ''))}
    entries = {exact_ip(row['address']): row for row in plan['entries']
               if exact_ip(row.get('address', ''))}
    plan.update(add=[], enable=[], remove=[], disable=[], add_disabled=[])
    for ip, row in saved.items():
        current = entries.get(ip)
        if current is None:
            plan['add'].append(ip)
            if not enabled(row):
                plan['add_disabled'].append(ip)
        elif managed(current) and enabled(current) != enabled(row):
            plan['enable' if enabled(row) else 'disable'].append(current)
    plan['remove'] = [row for ip, row in entries.items() if managed(row) and ip not in saved]
    plan['expected_count'] = len(plan['entries']) + len(plan['add']) - len(plan['remove'])
    return plan


def fingerprint(acl, plans, warnings, settings):
    details = []
    for plan in sorted(plans, key=lambda row: row['router_id']):
        details.append([plan['router_id'], plan['host'], plan['port'], plan['list_name'], plan.get('source_id'), plan.get('distribution'),
                        sorted(plan['add']), sorted(plan.get('add_disabled', [])),
                        *[sorted(row['.id'] for row in plan.get(action, []))
                          for action in ('enable', 'disable', 'remove')],
                        entry_signature(plan['entries'])])
    payload = json.dumps([sorted(acl), details, warnings, settings], sort_keys=True).encode()
    return hashlib.sha256(payload).hexdigest()


def apply_plan(api, router, plan, result, on_stage=lambda stage: None):
    path, name = address_list(router)
    result['stage'] = 'Запись'
    on_stage('Синхронизация')
    for ip in plan['add']:
        result['pending'] = ip
        options = ['=disabled=yes'] if ip in plan.get('add_disabled', []) else []
        api.command(path + '/add', '=list=' + name, '=address=' + ip, '=comment=' + COMMENT, *options)
        result['added'].append(ip)
    for row in plan['enable']:
        ip = exact_ip(row['address'])
        result['pending'] = ip
        api.command(path + '/set', '=.id=' + row['.id'], '=disabled=no')
        result['added'].append(ip)
    for row in plan.get('disable', []):
        result['pending'] = exact_ip(row['address'])
        api.command(path + '/set', '=.id=' + row['.id'], '=disabled=yes')
        result.setdefault('disabled', []).append(result['pending'])
    for row in plan['remove']:
        ip = exact_ip(row['address'])
        result['pending'] = ip
        api.command(path + '/remove', '=.id=' + row['.id'])
        result['removed'].append(ip)
    result.pop('pending', None)
    result['stage'] = 'Проверка результата'
    on_stage(result['stage'])
    verify_plan(api, router, plan, result)


def verify_plan(api, router, plan, result):
    actual = entries_for(api, router)
    result['actual'] = actual
    live = {exact_ip(row.get('address', '')) for row in actual if enabled(row)}
    ids = {row.get('.id') for row in actual}
    wanted = set(plan['add']) | {exact_ip(row['address']) for row in plan['enable']}
    disabled = {exact_ip(row.get('address', '')) for row in actual
                if managed(row) and not enabled(row)}
    want_disabled = set(plan.get('add_disabled', [])) | {
        exact_ip(row['address']) for row in plan.get('disable', [])}
    missing = (wanted - want_disabled - live) | (want_disabled - disabled)
    remaining = {row['.id'] for row in plan['remove']} & ids
    result['verified'] = not (missing or remaining)
    if not result['verified']:
        result['verification_error'] = 'Часть записей не соответствует плану'
