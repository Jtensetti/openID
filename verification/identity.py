"""Authenticated passport fields and encrypted credential profiles."""
import base64
from dataclasses import dataclass
from datetime import date
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
from ipc_support import request as ipc_request
from passport_policy import policy_revision

FIELDS = {'givenNames', 'familyName', 'birthDateMrz', 'nationality', 'issuingState', 'documentNumber', 'documentExpires'}


def sqlite_key_history(db):
    """Retained HMAC links and sealed values require the original pilot key."""
    names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    return any(db.execute('SELECT 1 FROM '+name+' LIMIT 1').fetchone() for name in
        ('profiles', 'persons', 'document_links', 'retired_documents', 'biometric_failures',
         'security_codes', 'revocation_codes') if name in names)


def current_passport_policy():
    return policy_revision(os.environ.get('TJIPP_PASSPORT_POLICY', 'ec-rsa'))


def passport_evidence(value):
    keys = {'policy', 'signerKey', 'anchorKey'}
    oids = {'cmsDigest', 'cmsSignature', 'signerSignature', 'anchorSignature'}
    if (not isinstance(value, dict) or set(value) != keys | oids
            or any(not isinstance(value[k], str) or not re.fullmatch('[a-f0-9]{64}', value[k]) for k in keys)
            or any(not isinstance(value[k], str) or not re.fullmatch(r'[0-2](?:\.[0-9]{1,10}){1,15}', value[k]) for k in oids)
            or value['policy'] != current_passport_policy()):
        raise ValueError('current passport verification evidence required')
    return dict(value)


@dataclass(frozen=True)
class VerifiedDocument:
    portrait: bytes
    identity: dict
    revocation: str = 'NOT_CHECKED'
    revocation_valid_until: int = 0
    evidence: dict | None = None

    def require_current_revocation(self, now):
        if (self.revocation != 'CHECKED_CRL' or type(self.revocation_valid_until) is not int
                or self.revocation_valid_until <= now):
            raise ValueError('current document signer revocation check required')

    @classmethod
    def from_verifier(cls, value):
        if value.get('passiveAuthentication') is not True or set(value.get('identity', {})) not in (FIELDS, FIELDS | {'passportPersonalNumber'}):
            raise ValueError('passport identity missing')
        identity = value['identity']
        if any(not isinstance(identity[k], str) for k in FIELDS): raise ValueError('identity fields')
        for field in ('givenNames', 'familyName'):
            if not re.fullmatch('[A-Z ]{0,44}', identity[field]): raise ValueError('name')
        if not (identity['givenNames'] or identity['familyName']): raise ValueError('name')
        if not re.fullmatch('[0-9]{6}', identity['birthDateMrz']): raise ValueError('birth date')
        date(2000+int(identity['birthDateMrz'][:2]), int(identity['birthDateMrz'][2:4]), int(identity['birthDateMrz'][4:6]))
        for field in ('nationality', 'issuingState'):
            if not re.fullmatch('[A-Z<]{3}', identity[field]): raise ValueError('country')
        if not re.fullmatch('[A-Z0-9]{1,9}', identity['documentNumber']): raise ValueError('document number')
        if not re.fullmatch('[0-9]{4}-[0-9]{2}-[0-9]{2}', identity['documentExpires']): raise ValueError('expiry')
        date.fromisoformat(identity['documentExpires'])
        number = identity.get('passportPersonalNumber')
        if number is not None:
            if identity['issuingState'] != 'SWE' or not isinstance(number, str) or not re.fullmatch(r'(?:[0-9]{10}|[0-9]{12})', number):
                raise ValueError('passport personal number')
            short = number[-10:]
            day = int(short[4:6]); day = day-60 if day > 60 else day
            date(int(number[:4]) if len(number) == 12 else 2000+int(short[:2]), int(short[2:4]), day)
            products = [int(c)*(2 if i % 2 == 0 else 1) for i,c in enumerate(short)]
            if sum(n//10+n%10 for n in products) % 10: raise ValueError('passport personal number')
        portrait = base64.b64decode(value['portrait'], validate=True)
        if not 0 < len(portrait) <= 2_000_000: raise ValueError('portrait size')
        status = value.get('revocation', 'NOT_CHECKED')
        valid_until = value.get('revocationValidUntil', 0)
        if (status not in ('NOT_CHECKED', 'CHECKED_CRL') or type(valid_until) is not int
                or (status == 'NOT_CHECKED' and valid_until != 0)
                or (status == 'CHECKED_CRL' and valid_until <= 0)):
            raise ValueError('invalid document signer revocation result')
        return cls(portrait, dict(identity), status, valid_until, passport_evidence(value.get('passportEvidence')))

    def profile(self):
        from profile_worker import thumbnail
        encoded = thumbnail(self.portrait)
        return {k: v for k, v in self.identity.items() if k != 'documentNumber'} | {
            'displayName': ' '.join(filter(None, (self.identity['givenNames'], self.identity['familyName']))),
            'portraitJpeg': base64.b64encode(encoded).decode()}

class IdentityVault:
    def __init__(self, path, runner=None, remote_socket=None):
        self.path = Path(path)
        self.runner = runner
        self.remote_socket = os.environ.get('OPENID_IDENTITY_VAULT_SOCKET') if remote_socket is None else remote_socket

    def key(self, create=False):
        if self.remote_socket:
            if ipc_request(self.remote_socket, {'operation': 'check'}) != {'ready': True}:
                raise ValueError('profile key service unavailable')
            return True
        if create:
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(secrets.token_bytes(64)); stream.flush(); os.fsync(stream.fileno())
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            metadata = os.fstat(stream.fileno())
            # Validate the opened object; nonblocking open prevents a FIFO from
            # hanging the verifier before its type can be checked.
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise ValueError('identity key must be a single regular file')
            if metadata.st_mode & 0o177: raise ValueError('identity key must be private (0600)')
            key = stream.read(65)
        if len(key) != 64: raise ValueError('identity key unavailable')
        return key

    def reference(self, domain, value):
        if self.remote_socket:
            return ipc_request(self.remote_socket, {'operation': 'reference', 'domain': domain, 'value': value})
        return hmac.new(self.key()[32:], (domain+'\0'+value).encode(), hashlib.sha256).hexdigest()

    def document_tag(self, document):
        identity = document.identity
        return self.reference('document-v1', json.dumps([identity[k] for k in
            ('issuingState', 'documentNumber', 'birthDateMrz')], separators=(',', ':')))

    def crypt(self, operation, credential, person, value):
        if self.remote_socket:
            return ipc_request(self.remote_socket, {'operation': 'crypt', 'mode': operation,
                'credential': credential, 'person': person, 'value': value})
        request = {'operation': operation, 'key': base64.b64encode(self.key()[:32]).decode(),
            'aad': f'openid-profile-v1:{credential}:{person}', 'value': value}
        if self.runner is not None: return self.runner(request)['value']
        result = subprocess.run(['node', str(Path(__file__).parent/'profile-crypto.mjs')],
            input=json.dumps(request).encode(),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False)
        if result.returncode: raise ValueError('identity profile unavailable')
        return json.loads(result.stdout)['value']
