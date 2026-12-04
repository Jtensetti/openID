"""Shared registry. Schema installation and activation use separate database roles."""
from contextlib import contextmanager, nullcontext
import json
import logging
import secrets
import threading
import time
import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg_pool import ConnectionPool, PoolTimeout, TooManyRequests
from wallet import (Wallet, device_crypto, identifier, BiometricAttemptLimit,
    SecurityCodeError, security_code, weak_security_code, EnrollmentQuarantine)
from identity import VerifiedDocument


class RegistryUnavailable(RuntimeError):
    pass


class Row(dict):
    def __getitem__(self, key):
        return list(self.values())[key] if isinstance(key, int) else super().__getitem__(key)


def row_factory(cursor):
    names = [column.name for column in cursor.description] if cursor.description else []
    return lambda values: Row(zip(names, values))


class Database:
    def __init__(self, connection):
        self.connection = connection

    def execute(self, query, parameters=()):
        # Only application-owned SQL reaches this adapter, never request text.
        return self.connection.execute(query.replace('?', '%s'), parameters)


def connection_options(dsn, local_test=False):
    options = conninfo_to_dict(dsn)
    if options.get('sslmode') != 'verify-full' and not (local_test and options.get('host') in ('127.0.0.1', 'localhost')):
        raise ValueError('PostgreSQL requires sslmode=verify-full')
    if not options.get('host') or not options.get('user') or not options.get('dbname'):
        raise ValueError('Explicit database host, user and name required')
    # Caller-supplied options must not override the schema, deadlines or primary requirement.
    # Do not let GSS negotiate instead of verified TLS, or a server select
    # a different authentication stack than the reviewed SCRAM flow.
    options.update(connect_timeout=3, target_session_attrs='read-write', application_name='openid',
        gssencmode='disable', require_auth='scram-sha-256',
        options='-c search_path=pg_catalog,openid,pg_temp -c statement_timeout=5000 -c lock_timeout=2000 -c idle_in_transaction_session_timeout=10000')
    return options


class PostgresWallet(Wallet):

    def __init__(self, dsn, origin, vault, crypto=device_crypto, *, local_test=False, pool_size=8, revocation=None):
        if type(pool_size) is not int or not 1 <= pool_size <= 16: raise ValueError('pool size')
        self.origin, self.vault, self.crypto = origin, vault, crypto
        self.revocation, self.notifications = revocation, True
        self.test_beta = self.test_beta_deadline = False
        self.clock_context = threading.local()
        self.clock = self.database_clock
        self.lock = nullcontext()
        # libpq failures can contain server/user addresses. Our boundary emits only fixed errors.
        logging.getLogger('psycopg.pool').setLevel(logging.CRITICAL)
        self.pool = ConnectionPool('', kwargs={**connection_options(dsn, local_test),
            'autocommit': True, 'row_factory': row_factory}, min_size=1, max_size=pool_size,
            timeout=3, max_waiting=16, max_lifetime=300, max_idle=60, reconnect_timeout=5,
            check=ConnectionPool.check_connection, open=True)
        try:
            self.pool.wait(timeout=5)
            self.health()
        except BaseException:
            self.pool.close()
            raise RegistryUnavailable('registry unavailable') from None

    @contextmanager
    def transaction(self):
        previous = getattr(self.clock_context, 'anchor', None)
        try:
            with self.pool.connection() as connection, connection.transaction():
                epoch = float(connection.execute('SELECT extract(epoch FROM clock_timestamp())').fetchone()[0])
                self.clock_context.anchor = (epoch, time.monotonic())
                yield Database(connection)
        except (psycopg.Error, PoolTimeout, TooManyRequests):
            # No automatic mutation retry: an interrupted commit has an uncertain outcome.
            raise RegistryUnavailable('registry unavailable') from None
        finally:
            self.clock_context.anchor = previous

    def database_clock(self):
        anchor = getattr(self.clock_context, 'anchor', None)
        return anchor[0] + time.monotonic()-anchor[1] if anchor else time.time()

    def close(self):
        self.pool.close()

    def health(self):
        with self.transaction() as db:
            if not db.execute("SELECT to_regclass('openid.passport_issuance') IS NOT NULL AND "
                              "to_regclass('openid.passport_evidence') IS NOT NULL AND "
                              "to_regprocedure('openid.require_passport_policy_v10(text)') IS NOT NULL").fetchone()[0]:
                raise ValueError('passport policy migration required')
            if db.execute('SELECT version FROM schema_version').fetchone()[0] != 10:
                raise RegistryUnavailable('schema unavailable')
            if self.revocation is not None:
                pin = db.execute('SELECT authority FROM continuity_config WHERE id=1').fetchone()
                if pin is None or not pin[0] or pin[0] != getattr(self.revocation, 'reference', None):
                    raise RegistryUnavailable('continuity authority mismatch')
        self.vault.key()

    def state(self, row):
        # Enrollment/isolated recovery may open without a controller. Such a
        # connection must never authenticate a locally ACTIVE credential.
        if row['state'] == 'ACTIVE' and self.revocation is None:
            raise RegistryUnavailable('independent revocation required')
        return super().state(row)

    def _revoke(self, db, ident):
        if self.revocation is None:
            raise RegistryUnavailable('independent revocation required')
        return super()._revoke(db, ident)

    def biometric_attempt(self, document):
        if not isinstance(document, VerifiedDocument): raise ValueError('verified document required')
        document.require_current_revocation(self.clock())
        tag = self.vault.document_tag(document)
        # A separate commit makes model errors/process death unable to restore this reservation.
        # The database function serializes the tag across every enrollment replica.
        with self.transaction() as db:
            remaining = db.execute('SELECT reserve_biometric_attempt(?)', (tag,)).fetchone()[0]
        if remaining == -2: raise EnrollmentQuarantine('enrollment paused after restore')
        if remaining < 0: raise BiometricAttemptLimit('biometric attempt limit')
        return remaining

    def credential(self, db, ident):
        row = db.execute('SELECT * FROM credentials WHERE id=? FOR UPDATE', (identifier(ident),)).fetchone()
        if row is None: raise ValueError('credential unavailable')
        return row

    def contact_registration(self, db, ident):
        row = db.execute('SELECT * FROM credentials WHERE id=?', (identifier(ident),)).fetchone()
        if row is None: raise ValueError('credential unavailable')
        return row

    def stage_contact(self, db, ident, sealed, version, evidence):
        db.execute('SELECT stage_revocation_contact(?,?,?,?)', (ident, sealed, version, evidence))

    def bind_contact(self, db, ident, version, evidence):
        db.execute('SELECT bind_revocation_contact(?,?,?)', (ident, version, evidence))

    def activate(self, *args, **kwargs):
        raise ValueError('activation requires two separate operator accounts')

    def security_code_status(self, db, ident):
        return db.execute('SELECT * FROM security_code_status(?)', (ident,)).fetchone()

    def verify_security_code(self, db, ident, pin):
        candidate = None if pin is None else self.vault.reference('security-code-v1:'+ident, security_code(pin))
        result = db.execute('SELECT * FROM check_security_code(?,?)', (ident, candidate)).fetchone()
        return SecurityCodeError(result['code'], result['remaining']) if result['code'] else None

    def set_security_code(self, db, ident, current, new):
        self.active(db, ident)
        new = security_code(new)
        profile = self.verified_profile(db, ident)
        birth = self.vault.crypt('open', ident, profile['person'], json.loads(profile['sealed'])).get('birthDateMrz')
        if weak_security_code(new, birth): raise SecurityCodeError('PIN_WEAK')
        old = None if current is None else self.vault.reference('security-code-v1:'+ident, security_code(current))
        candidate = self.vault.reference('security-code-v1:'+ident, new)
        result = db.execute('SELECT * FROM set_security_code(?,?,?)', (ident, old, candidate)).fetchone()
        return SecurityCodeError(result['code'], result['remaining']) if result['code'] else None

    def store_challenge(self, db, challenge, raw, payload, expires, federation):
        ident = payload['credentialId']
        db.execute('DELETE FROM challenges WHERE credential=? AND expires<=?', (ident, self.clock()))
        if db.execute('SELECT count(*) FROM challenges WHERE credential=?', (ident,)).fetchone()[0] >= 16:
            raise ValueError('too many challenges')
        db.execute('INSERT INTO challenges VALUES(?,?,?,?,?)',
            (challenge, ident, raw.decode(), expires, federation))

    def take_challenge(self, challenge):
        # Committed independently so wrong signatures, process death and rollback cannot restore it.
        with self.transaction() as db:
            row = db.execute('DELETE FROM challenges WHERE id=? RETURNING *', (challenge,)).fetchone()
            if row is not None and row['expires'] <= self.clock(): row = None
        if row is None: return None
        return {'payload': row['payload'].encode(), 'data': json.loads(row['payload']),
            'expires': row['expires'], 'federation': row['federation']}

    def lock_federation_quota(self, db):
        db.execute('SELECT pg_advisory_xact_lock(73621)')

    def federation_subject(self, db, audience, person):
        if not isinstance(audience, str) or not 1 <= len(audience) <= 512: raise ValueError('audience')
        db.execute('INSERT INTO pairwise_subjects VALUES(?,?,?) ON CONFLICT(person,audience) DO NOTHING',
            (person, audience, secrets.token_hex(32)))
        return db.execute('SELECT subject FROM pairwise_subjects WHERE person=? AND audience=?', (person, audience)).fetchone()[0]
