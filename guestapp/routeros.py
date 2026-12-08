"""RouterOS binary API, including the login protocol used by older releases."""

import hashlib
import socket
import ssl
from contextlib import contextmanager


class RouterError(Exception):
    pass


def encode_length(length):
    if length < 0x80:
        return bytes([length])
    for width, prefix in ((2, 0x8000), (3, 0xC00000), (4, 0xE0000000)):
        if length < 1 << (7 * width):
            return (length | prefix).to_bytes(width, 'big')
    return b'\xf0' + length.to_bytes(4, 'big')


class RouterOS:
    def __init__(self, connection):
        self.connection = connection

    def read_exact(self, length):
        result = bytearray()
        while len(result) < length:
            chunk = self.connection.recv(length - len(result))
            if not chunk:
                raise RouterError('RouterOS закрыл соединение')
            result.extend(chunk)
        return bytes(result)

    def read_word(self):
        first = self.read_exact(1)[0]
        if first < 0x80:
            length = first
        elif first < 0xC0:
            length = ((first & 0x3F) << 8) | int.from_bytes(self.read_exact(1), 'big')
        elif first < 0xE0:
            length = ((first & 0x1F) << 16) | int.from_bytes(self.read_exact(2), 'big')
        elif first < 0xF0:
            length = ((first & 0x0F) << 24) | int.from_bytes(self.read_exact(3), 'big')
        elif first == 0xF0:
            length = int.from_bytes(self.read_exact(4), 'big')
        else:
            raise RouterError('Неизвестный формат ответа RouterOS')
        if length > 1024 * 1024:
            raise RouterError('Слишком длинное слово RouterOS')
        return self.read_exact(length)

    def exchange(self, words):
        packet = bytearray()
        for word in words:
            data = word.encode('utf-8')
            packet.extend(encode_length(len(data)))
            packet.extend(data)
        self.connection.sendall(packet + b'\x00')
        replies = []
        while True:
            kind = self.read_word()
            if not kind:
                raise RouterError('Пустой ответ RouterOS')
            fields = {}
            while word := self.read_word():
                key, sep, value = word[1:].partition(b'=')
                if word.startswith(b'=') and sep:
                    fields[key.decode('ascii')] = value.decode('utf-8', errors='replace')
            replies.append((kind, fields))
            if kind in (b'!done', b'!fatal'):
                return replies

    @staticmethod
    def records(replies):
        for kind, fields in replies:
            if kind in (b'!trap', b'!fatal'):
                raise RouterError(fields.get('message', 'Команда отклонена RouterOS'))
        return [fields for kind, fields in replies if kind == b'!re']

    def command(self, *words):
        return self.records(self.exchange(words))

    def login(self, version, username, password):
        # RouterOS 5 through 6.42 use a challenge, 7 uses password login.
        password_words = ('/login', '=name=' + username, '=password=' + password)
        if version == 7:
            self.command(*password_words)
            return
        probe = self.exchange(('/login',))
        challenge = next((fields['ret'] for _, fields in probe if 'ret' in fields), None)
        if challenge is None:
            if version == 6:
                self.command(*password_words)
                return
            self.records(probe)
            raise RouterError('RouterOS 5 не вернул challenge для входа')
        digest = hashlib.md5(b'\x00' + password.encode('utf-8') + bytes.fromhex(challenge)).hexdigest()
        reply = self.exchange(('/login', '=name=' + username, '=response=00' + digest))
        if version == 6 and any(
            kind == b'!trap' and fields.get('message') in
            ('invalid user name or password', 'invalid user name or password (6)')
            for kind, fields in reply
        ):
            self.command(*password_words)
        else:
            self.records(reply)


@contextmanager
def connect(router, password):
    host, port = router['host'], router['port']
    with socket.create_connection((host, port), timeout=router.get('connect_timeout', 5)) as tcp:
        tcp.settimeout(router.get('api_timeout', 10))
        if router['tls']:
            with ssl.create_default_context().wrap_socket(tcp, server_hostname=host) as connection:
                api = RouterOS(connection)
                api.login(router['version'], router['username'], password)
                yield api
        else:
            api = RouterOS(tcp)
            api.login(router['version'], router['username'], password)
            yield api
