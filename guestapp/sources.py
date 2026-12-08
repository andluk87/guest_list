"""Parse explicitly configured address feed formats."""
import csv
import io
import ipaddress
import json
from urllib.parse import urlsplit


FORMATS = {'json': 'JSON', 'text': 'IPv4, по одному в строке', 'csv': 'CSV с заголовками'}
MODES = {'ppp': 'Только активные PPP-адреса', 'all': 'Все IPv4 из источника'}
DEFAULT_PARSER = {'format': 'json', 'path': '', 'ip_field': 'ip', 'reason_field': 'reason', 'delimiter': ','}


class AclAddresses(set):
    def __init__(self):
        super().__init__()
        self.reasons = {}


def validate_url(value, proxy=False):
    if not value and proxy:
        return
    url = urlsplit(value)
    if (url.scheme not in ('http', 'https') or not url.hostname or url.username
            or url.password or url.fragment or any(char.isspace() for char in value)):
        raise ValueError('Укажите URL HTTP или HTTPS без логина, пароля и фрагмента')
    if proxy and (url.path not in ('', '/') or url.query):
        raise ValueError('Укажите прокси в формате http://адрес:порт')
    if url.port is not None and not 1 <= url.port <= 65535:
        raise ValueError('Неверный порт')


def parse_addresses(payload, parser=None):
    config = DEFAULT_PARSER | (parser or {})
    kind, ip_field, reason_field = config['format'], config['ip_field'], config['reason_field']
    text = payload.decode('utf-8-sig')
    if kind == 'json':
        items = json.loads(text)
        for key in filter(None, config['path'].split('.')):
            if not isinstance(items, dict) or key not in items:
                raise ValueError('Указанный путь к массиву JSON не найден')
            items = items[key]
        if not isinstance(items, list):
            raise ValueError('ACL должен содержать JSON-массив')
    elif kind == 'text':
        items = [line.strip() for line in text.splitlines() if line.strip()]
    elif kind == 'csv':
        reader = csv.DictReader(io.StringIO(text, newline=''), delimiter=config['delimiter'], strict=True)
        if not ip_field or ip_field not in (reader.fieldnames or []):
            raise ValueError('В CSV отсутствует колонка IPv4')
        items = list(reader)
        if any(None in row or None in row.values() for row in items):
            raise ValueError('Число полей в строке CSV не совпадает с заголовком')
    else:
        raise ValueError('Неизвестный формат источника')
    addresses = AclAddresses()
    for index, item in enumerate(items, 1):
        reason = None
        if isinstance(item, dict):
            reason = item.get(reason_field) if reason_field else None
            item = item.get(ip_field)
        if not isinstance(item, str) or (reason is not None and not isinstance(reason, str)):
            raise ValueError(f'Некорректная запись источника №{index}')
        try:
            ip = str(ipaddress.IPv4Address(item.strip()))
        except ValueError as error:
            raise ValueError(f'Некорректный IPv4 в записи источника №{index}') from error
        if ip == '0.0.0.0':
            continue
        addresses.add(ip)
        if reason:
            addresses.reasons[ip] = reason
    return addresses
