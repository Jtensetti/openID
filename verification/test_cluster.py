"""Integration tests require a disposable PostgreSQL database and the pinned bao binary."""
import base64
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import hashlib
import importlib.util
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

from test_wallet import signed_wallet_command, crypt
from test_identity import document, TEST_PERSON_NUMBER

DSN = os.environ.get('OPENID_TEST_POSTGRES')

@unittest.skipUnless(importlib.util.find_spec('psycopg'), 'requires locked PostgreSQL client')
class ConnectionPolicyTests(unittest.TestCase):
    def test_caller_cannot_enable_gss_or_downgrade_scram(self):
        from postgres import connection_options
        for extra in ('', ' gssencmode=require require_auth=gss', ' gssencmode=prefer require_auth=none'):
            options=connection_options('host=db.example.invalid user=fixture dbname=fixture sslmode=verify-full'+extra)
            self.assertEqual(options['gssencmode'],'disable')
            self.assertEqual(options['require_auth'],'scram-sha-256')
            self.assertEqual(options['sslmode'],'verify-full')


@unittest.skipUnless(DSN, 'requires disposable PostgreSQL')
class ClusterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from psycopg.conninfo import conninfo_to_dict, make_conninfo
        cls.psycopg = psycopg
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.token = secrets.token_hex(32)
        cls.address = 'http://127.0.0.1:18200'
        cls.log = open(cls.root/'bao.log', 'wb')
        cls.bao = subprocess.Popen([os.environ['OPENID_TEST_BAO'], 'server', '-dev',
            '-dev-listen-address=127.0.0.1:18200', '-dev-root-token-id='+cls.token], stdout=cls.log, stderr=cls.log)
        cls.addClassCleanup(cls.stop_bao)
        for _ in range(100):
            try:
                cls.bao_request('sys/mounts/transit', {'type':'transit'}); break
            except OSError: time.sleep(.1)
        else: raise AssertionError('OpenBao did not start')
        cls.bao_request('transit/keys/openid-profile', {'type':'aes256-gcm96', 'derived':True, 'exportable':False})
        cls.bao_request('transit/keys/openid-profile/config', {'auto_rotate_period':'720h'})
        cls.bao_request('transit/keys/openid-index', {'type':'hmac', 'key_size':32, 'exportable':False})
        cls.token_files = {}
        for role in ('enroller','wallet','registry','contact','maintenance'):
            policy=(Path(__file__).parents[1]/'deployment/cluster'/(role+'.hcl')).read_text()
            cls.bao_request('sys/policies/acl/'+role, {'policy':policy})
            response=cls.bao_request('auth/token/create', {'policies':[role], 'no_default_policy':True, 'no_parent':True, 'period':'1h'})
            path=cls.root/(role+'.token'); path.write_text(response['auth']['client_token']); path.chmod(0o600)
            cls.token_files[role]=path
        cls.dsns={}
        with psycopg.connect(DSN, autocommit=True) as db:
            db.execute((Path(__file__).parents[1]/'deployment/cluster/schema.sql').read_text(), prepare=False)
            db.execute((Path(__file__).parents[1]/'deployment/cluster/archive-access.sql').read_text(), prepare=False)
            for user, roles in {'enroller':['enroller'], 'wallet':['wallet'], 'alice':['requester'],
                'bob':['approver'], 'registry':['registry'], 'carol':['requester','approver'], 'revoker':['revoker'],
                'maintenance':['maintenance'], 'auditor':['auditor'], 'backup':['backup'],
                'contact':['contact'], 'continuity':['continuity']}.items():
                password=secrets.token_urlsafe(32)
                from psycopg import sql
                db.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {}').format(sql.Identifier('test_'+user),sql.Literal(password)))
                for role in roles:
                    db.execute(sql.SQL('GRANT {} TO {}').format(sql.Identifier('openid_'+role),sql.Identifier('test_'+user)))
                cls.dsns[user]=make_conninfo(**(conninfo_to_dict(DSN)|{'user':'test_'+user,'password':password}))
        cls.keys=[json.loads(crypt(op='new')) for _ in range(20)]

    @classmethod
    def stop_bao(cls):
        cls.bao.terminate()
        try: cls.bao.wait(timeout=5)
        except subprocess.TimeoutExpired: cls.bao.kill(); cls.bao.wait()
        cls.log.close()

    @classmethod
    def bao_request(cls, path, data):
        req=urllib.request.Request(cls.address+'/v1/'+path, data=json.dumps(data).encode(),
            headers={'X-Vault-Token':cls.token, 'Content-Type':'application/json'})
        with urllib.request.urlopen(req, timeout=3) as r:
            body=r.read()
            return json.loads(body) if body else {}

    def setUp(self):
        with self.psycopg.connect(DSN, autocommit=True) as db:
            db.execute('TRUNCATE openid.external_revocations,openid.continuity_config,openid.erasure_runs,openid.credentials,openid.persons,openid.operator_events,openid.maintenance_runs,openid.biometric_attempts,openid.enrollment_quarantine,openid.enrollment_policies,openid.consent_retention_runs RESTART IDENTITY CASCADE')
            from identity import current_passport_policy
            db.execute('UPDATE openid.passport_issuance SET enabled=1,policy=%s WHERE id=1', (current_passport_policy(),))
            from test_continuity_support import REFERENCE, SyntheticContinuity
            db.execute('INSERT INTO openid.continuity_config VALUES(1,%s)', (REFERENCE,))
        from postgres_continuity import PostgresContinuity
        self.synthetic=SyntheticContinuity()
        self.controller=PostgresContinuity(self.dsns['continuity'],self.synthetic.authority,local_test=True)
        self.addCleanup(self.controller.close)
        self.enroller=self.store('enroller')
        self.a=self.store('wallet'); self.b=self.store('wallet')
        self.registry_store=self.store('registry')
        self.ident=self.enroller.enroll(self.keys[0]['publicKey'], document())['id']

    def store(self, role, origin='https://localhost:8765'):
        from postgres import PostgresWallet
        from transit import TransitVault
        store=PostgresWallet(self.dsns[role],origin,TransitVault(self.address,self.token_files[role],local_test=True),local_test=True,revocation=self.controller)
        self.addCleanup(store.close)
        return store

    def raw_sql(self, role, query, args=()):
        with self.psycopg.connect(self.dsns[role], options='-c search_path=openid,pg_catalog') as db:
            result=db.execute(query,args)
            return result.fetchall() if result.description else None

    def sql(self, role, query, args=()):
        # Existing behavioral fixtures use the full controller chain. Direct
        # capability-denial tests use raw_sql or their own operator connection.
        if role=='revoker' and query=='SELECT revoke_credential(%s)':
            self.controller.revoke(args[0])
        result=self.raw_sql(role,query,args)
        if query=='SELECT approve_activation(%s)':
            self.controller.complete(result[0][0])
        return result

    def contact(self, credential, wallet=None):
        from continuity_operator import prepare
        from postgres import PostgresWallet
        from psycopg.conninfo import conninfo_to_dict,make_conninfo
        wallet=wallet or self.registry_store
        with wallet.transaction() as db: database=db.execute('SELECT current_database()').fetchone()[0]
        dsn=make_conninfo(**(conninfo_to_dict(self.dsns['contact'])|{'dbname':database}))
        # The general fixture borrows the supplied cryptographic capability.
        # A dedicated test below also exercises the separate contact token.
        contact=PostgresWallet(dsn,wallet.origin,wallet.vault,local_test=True,revocation=self.controller)
        try:
            return prepare(contact,credential,'synthetic@example.invalid','SYNTHETIC_CONTACT_REVIEW',
                           self.synthetic,'ledger','contacts')
        finally:contact.close()

    def registry_binding(self, ident=None, *, wallet=None, transform=None):
        from registry_binding import RegistryBindings, RegistryResult
        wallet = wallet or self.registry_store
        self.contact(ident or self.ident,wallet)
        def lookup(query):
            now = int(wallet.clock())
            result = RegistryResult(query.nonce, query.credential, query.profile_version,
                query.document_reference, 'PROOF-'+query.nonce, now, now+3600,
                'MATCH', False, 'personnummer', TEST_PERSON_NUMBER)
            return transform(result) if transform else result
        binding = RegistryBindings(wallet, source='fixture-registry', lookup=lookup, allow_synthetic=True)
        binding.bind(ident or self.ident)
        return binding

    def activate(self, ident=None):
        self.registry_binding(ident)
        proposal=self.sql('alice','SELECT request_activation(%s,%s,%s)',(ident or self.ident,'REVIEW-test-001',24))[0][0]
        self.sql('bob','SELECT approve_activation(%s)',(proposal,))
        return proposal

    def legacy_backup(self, db):
        from cluster_recovery import LEGACY_SCHEMA, LEGACY_TABLES
        fixture=(Path(__file__).parent/'fixtures/schema-v7.sql').read_bytes()
        self.assertEqual(LEGACY_SCHEMA,hashlib.sha256(fixture).hexdigest())
        self.assertEqual([(7,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
        destination=self.root/('schema7-backup-'+secrets.token_hex(8));destination.mkdir(mode=0o700)
        manifest={'format':1,'schema':LEGACY_SCHEMA,'postgresMajor':18,'tables':{}}
        for table in LEGACY_TABLES:
            with db.cursor() as cursor:
                with cursor.copy('COPY openid.'+table+' TO STDOUT (FORMAT BINARY)') as copy:
                    raw=b''.join(copy)
                rows=cursor.rowcount
            path=destination/(table+'.copy');path.write_bytes(raw);path.chmod(0o600)
            manifest['tables'][table]={'rows':rows,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
        path=destination/'manifest.json';path.write_text(json.dumps(manifest));path.chmod(0o600)
        return destination

    def version8_backup(self, db):
        from cluster_recovery import SCHEMA8_HASH, SCHEMA8_TABLES
        fixture=(Path(__file__).parent/'fixtures/schema-v8.sql').read_bytes()
        self.assertEqual(SCHEMA8_HASH,hashlib.sha256(fixture).hexdigest())
        self.assertEqual([(8,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
        destination=self.root/('schema8-backup-'+secrets.token_hex(8));destination.mkdir(mode=0o700)
        manifest={'format':1,'schema':SCHEMA8_HASH,'postgresMajor':18,'tables':{}}
        for table in SCHEMA8_TABLES:
            with db.cursor() as cursor:
                with cursor.copy('COPY openid.'+table+' TO STDOUT (FORMAT BINARY)') as copy:
                    raw=b''.join(copy)
                rows=cursor.rowcount
            part=destination/(table+'.copy');part.write_bytes(raw);part.chmod(0o600)
            manifest['tables'][table]={'rows':rows,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
        part=destination/'manifest.json';part.write_text(json.dumps(manifest));part.chmod(0o600)
        return destination

    def version9_backup(self, db):
        from cluster_recovery import SCHEMA9_HASH, SCHEMA9_TABLES
        fixture=(Path(__file__).parent/'fixtures/schema-v9.sql').read_bytes()
        self.assertEqual(SCHEMA9_HASH,hashlib.sha256(fixture).hexdigest())
        self.assertEqual([(9,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
        destination=self.root/('schema9-backup-'+secrets.token_hex(8));destination.mkdir(mode=0o700)
        manifest={'format':1,'schema':SCHEMA9_HASH,'postgresMajor':18,'tables':{}}
        for table in SCHEMA9_TABLES:
            with db.cursor() as cursor:
                with cursor.copy('COPY openid.'+table+' TO STDOUT (FORMAT BINARY)') as copy:
                    raw=b''.join(copy)
                rows=cursor.rowcount
            part=destination/(table+'.copy');part.write_bytes(raw);part.chmod(0o600)
            manifest['tables'][table]={'rows':rows,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
        part=destination/'manifest.json';part.write_text(json.dumps(manifest));part.chmod(0o600)
        return destination

    def intent(self, credential=None):
        credential=credential or self.ident
        self.registry_binding(credential)
        proposal=self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                              (credential,'REVIEW-continuity-001',24))[0][0]
        return self.raw_sql('bob','SELECT approve_activation(%s)',(proposal,))[0][0]

    def test_approval_requires_controller_and_atomic_single_notice(self):
        intent=self.intent()
        self.assertEqual([('PENDING_REVIEW',)],self.raw_sql('backup','SELECT state FROM credentials'))
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM notice_outbox'))
        with ThreadPoolExecutor(6) as pool:
            results=list(pool.map(lambda _:self.controller.complete(intent),range(12)))
        self.assertEqual(1,sum(result['changed'] for result in results))
        expected=hashlib.sha256(('activation:v1:'+self.ident).encode()).hexdigest()
        self.assertEqual([(expected,'ACTIVATED_V1','PENDING')],
                         self.raw_sql('backup','SELECT event,kind,status FROM notice_outbox'))
        self.assertEqual([('test_bob',)],self.raw_sql('backup','SELECT approved_by FROM activation_proposals'))
        self.assertEqual([('test_continuity',)],self.raw_sql('backup','SELECT completed_by FROM approval_intents'))
        self.assertEqual({'completed':True,'changed':False},self.controller.complete(intent))

    def test_outage_unknown_and_revoked_authority_never_activate(self):
        from revocation import RevocationUnavailable
        intent=self.intent()
        original=self.synthetic.items.pop(('ledger',self.ident))
        with self.assertRaises(ValueError):self.controller.complete(intent)
        self.synthetic.items[('ledger',self.ident)]=original
        self.synthetic.outage=True
        with self.assertRaises(RevocationUnavailable):self.controller.complete(intent)
        self.synthetic.outage=False
        self.controller.revoke(self.ident)
        with self.assertRaises(ValueError):self.controller.complete(intent)
        self.assertEqual([('PENDING_REVIEW',)],self.raw_sql('backup','SELECT state FROM credentials'))
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM notice_outbox'))

    def test_notice_insert_failure_rolls_back_activation_and_decision(self):
        intent=self.intent()
        with self.psycopg.connect(DSN) as owner:
            owner.execute("ALTER TABLE openid.notice_outbox ADD CONSTRAINT synthetic_reject CHECK(false) NOT VALID")
        try:
            with self.assertRaises(self.psycopg.Error):self.controller.complete(intent)
            self.assertEqual([('PENDING_REVIEW',)],self.raw_sql('backup','SELECT state FROM credentials'))
            self.assertEqual([(None,None)],self.raw_sql('backup','SELECT approved_by,approved_at FROM activation_proposals'))
            self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM notice_outbox'))
        finally:
            with self.psycopg.connect(DSN) as owner:
                owner.execute('ALTER TABLE openid.notice_outbox DROP CONSTRAINT synthetic_reject')
        self.assertTrue(self.controller.complete(intent)['changed'])

    def test_external_replacement_revocation_survives_final_rollback(self):
        self.activate()
        other=self.enroller.enroll(self.keys[1]['publicKey'],document())['id']
        intent=self.intent(other)
        self.assertEqual({'completed':False,'changed':False},self.controller.advance(intent))
        self.assertEqual('REVOKED',self.synthetic.authority.request('status',self.ident))
        # Change the evidence AFTER the permanent remote step. The decision
        # cannot commit, and the old key must remain unusable despite local ACTIVE.
        self.registry_binding(other)
        with self.assertRaises(self.psycopg.Error):self.controller.complete(intent)
        self.assertEqual('REVOKED',self.b.execute(self.signed())['state'])
        self.assertEqual([('PENDING_REVIEW',)],self.raw_sql('backup','SELECT state FROM credentials WHERE id=%s',(other,)))
        self.assertEqual([(1,)],self.raw_sql('backup','SELECT count(*) FROM notice_outbox'))

    def test_holder_revocation_survives_local_rollback_without_nested_row_deadlock(self):
        self.activate()
        with self.assertRaisesRegex(RuntimeError,'synthetic rollback'):
            with self.a.transaction() as db:
                self.a._revoke(db,self.ident)
                raise RuntimeError('synthetic rollback')
        self.assertEqual([('ACTIVE',)],self.raw_sql('backup','SELECT state FROM credentials'))
        self.assertEqual('REVOKED',self.b.execute(self.signed())['state'])
        self.assertEqual([(self.ident,)],self.raw_sql('backup','SELECT credential FROM external_revocations'))

    def test_hold_between_snapshot_and_replacement_preserves_predecessor(self):
        from unittest.mock import patch
        self.activate()
        successor = self.enroller.enroll(self.keys[1]['publicKey'], document())['id']
        intent = self.intent(successor)
        revoke = self.controller.revoke
        def pause(credential, **arguments):
            with self.psycopg.connect(DSN) as owner:
                owner.execute('UPDATE openid.passport_issuance SET enabled=0 WHERE id=1')
            return revoke(credential, **arguments)
        with patch.object(self.controller, 'revoke', side_effect=pause), self.assertRaises(self.psycopg.Error):
            self.controller.advance(intent)
        self.assertEqual('ENABLED', self.controller.request('status', self.ident))
        self.assertEqual([], self.raw_sql('backup','SELECT credential FROM external_revocations'))

    def test_expiry_during_remote_revoke_preserves_the_committed_global_receipt(self):
        self.activate()
        other=self.enroller.enroll(self.keys[1]['publicKey'],document())['id']
        intent=self.intent(other)
        def expire(operation,credential):
            if operation=='revoke':
                with self.psycopg.connect(DSN) as owner:
                    owner.execute('UPDATE openid.approval_intents SET expires=0 WHERE id=%s',(intent,))
        self.synthetic.hook=expire
        try:
            with self.assertRaises(self.psycopg.Error):self.controller.advance(intent)
        finally:self.synthetic.hook=None
        self.assertEqual([(self.ident,)],self.raw_sql('backup','SELECT credential FROM external_revocations'))
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM intent_revocations'))
        self.assertEqual('REVOKED',self.b.execute(self.signed())['state'])

    def test_generic_retention_preserves_intent_history_without_foreign_key_failure(self):
        intent=self.intent()
        old=int(time.time())-1900*86400
        with self.psycopg.connect(DSN) as owner:
            owner.execute('UPDATE openid.activation_proposals SET created=%s,expires=%s',(old,old+60))
            owner.execute('SET LOCAL ROLE openid_owner')
            owner.execute('UPDATE openid.credentials SET created=%s',(old,))
        self.raw_sql('maintenance','SELECT purge_expired(7,1827,100)')
        self.assertEqual([(intent,)],self.raw_sql('backup','SELECT id FROM approval_intents'))
        self.assertEqual([(1,)],self.raw_sql('backup','SELECT count(*) FROM activation_proposals'))

    def test_restore_drill_cancels_intents_and_notices_without_external_side_effects(self):
        from cluster_recovery import backup
        from test_erasure_helpers import postgres_restore
        self.activate()
        other=self.enroller.enroll(self.keys[1]['publicKey'],document())['id']
        self.intent(other)
        from registry_binding import RegistryBindings
        with self.assertRaises(ValueError):
            RegistryBindings(self.registry_store,source='fixture-registry').bind(other)
        self.assertEqual([(1,)],self.raw_sql('backup','SELECT count(*) FROM registry_checks'))
        destination=self.root/('continuity-drill-'+secrets.token_hex(8))
        backup(self.dsns['backup'],destination,local_test=True)
        before=list(self.synthetic.calls)
        target=self.restore_target()
        postgres_restore(DSN,destination,target,self.a.vault,local_test=True)
        self.assertEqual(before,self.synthetic.calls)
        self.assertEqual('ENABLED',self.synthetic.authority.request('status',self.ident))
        with self.psycopg.connect(self.restored_database(target)) as restored:
            self.assertEqual([(0,)],restored.execute('SELECT count(*) FROM openid.registry_checks').fetchall())
            self.assertEqual([(0,)],restored.execute('SELECT count(*) FROM openid.registry_bindings').fetchall())
            self.assertEqual([('CANCELLED',)],restored.execute('SELECT status FROM openid.notice_outbox').fetchall())
            self.assertEqual([(0,)],restored.execute('SELECT expires FROM openid.approval_intents WHERE completed_at IS NULL').fetchall())
            self.assertEqual(0,restored.execute("SELECT count(*) FROM openid.credentials WHERE state!='REVOKED'").fetchone()[0])

    def test_cross_passport_grouping_is_an_explicit_remaining_dependency(self):
        self.activate()
        other=self.enroller.enroll(self.keys[1]['publicKey'],document(documentNumber='TEST00002'))['id']
        self.controller.complete(self.intent(other))
        # No cross-document person matching is claimed by these fixtures.
        self.assertEqual([(2,)],self.raw_sql('backup','SELECT count(*) FROM persons'))
        self.assertEqual(['ACTIVE','ACTIVE'],sorted(row[0] for row in self.raw_sql('backup','SELECT state FROM credentials')))

    def test_locally_active_key_never_falls_back_without_current_authority(self):
        from postgres import RegistryUnavailable
        from revocation import RevocationUnavailable
        self.activate()
        self.a.revocation=None
        with self.assertRaises(RegistryUnavailable):self.a.execute(self.signed())
        self.a.revocation=self.controller
        self.synthetic.outage=True
        try:
            with self.assertRaises(RevocationUnavailable):self.a.execute(self.signed())
        finally:self.synthetic.outage=False
        self.assertEqual('ACTIVE',self.b.execute(self.signed())['state'])

    def test_changed_contact_expired_intent_and_changed_key_set_fail_closed(self):
        intent=self.intent()
        with self.a.transaction() as db:
            original=dict(db.execute('SELECT * FROM notice_contacts').fetchone())
        with self.psycopg.connect(DSN) as owner:
            owner.execute("UPDATE openid.notice_contacts SET contact_version='SYNTHETIC_CHANGED_CONTACT'")
        with self.assertRaises(self.psycopg.Error):self.controller.complete(intent)
        with self.psycopg.connect(DSN) as owner:
            owner.execute('UPDATE openid.notice_contacts SET contact_version=%s',(original['contact_version'],))
        # A key added after the controller's snapshot cannot escape revocation.
        with self.psycopg.connect(self.dsns['continuity']) as controller:
            snapshot=controller.execute('SELECT openid.activation_snapshot(%s)',(intent,)).fetchone()[0]
        self.enroller.enroll(self.keys[1]['publicKey'],document())
        with self.assertRaisesRegex(self.psycopg.Error,'snapshot changed'):
            self.raw_sql('continuity','SELECT complete_activation(%s,%s,%s)',
                         (intent,self.controller.reference,snapshot['previous']))
        with self.psycopg.connect(DSN) as owner:
            owner.execute('UPDATE openid.approval_intents SET expires=0')
        with self.assertRaises(self.psycopg.Error):self.controller.complete(intent)
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM notice_outbox'))

    def test_direct_local_revocation_or_confirmation_cannot_bypass_controller(self):
        for role,query,args in (
            ('wallet',"UPDATE credentials SET state='REVOKED' WHERE id=%s",(self.ident,)),
            ('revoker','SELECT revoke_credential(%s)',(self.ident,)),
            ('revoker','SELECT revoke_all_after_restore()',()),
            ('wallet','SELECT confirm_external_revocation(%s,%s)',(self.ident,self.controller.reference))):
            with self.subTest(role=role,query=query),self.assertRaises(self.psycopg.Error):
                self.raw_sql(role,query,args)
        self.assertEqual([('PENDING_REVIEW',)],self.raw_sql('backup','SELECT state FROM credentials'))

    def test_controller_and_service_cannot_provision_contact_or_create_operator_decisions(self):
        for role in ('continuity','wallet','enroller','registry','contact','backup'):
            with self.subTest(role=role),self.assertRaises(self.psycopg.Error):
                self.raw_sql(role,'SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-forged-controller',24))
        for role in self.dsns:
            if role=='contact':continue
            with self.subTest(role=role),self.assertRaises(self.psycopg.Error):
                self.raw_sql(role,'SELECT bind_revocation_contact(%s,%s,%s)',
                             (self.ident,'SYNTHETIC_CONTACT_VERSION','SYNTHETIC_CONTACT_REVIEW'))

    def test_separate_contact_role_preparation_retries_and_cannot_redirect(self):
        from continuity_operator import prepare
        contact=self.store('contact')
        def run(email='synthetic@example.invalid'):
            return prepare(contact,self.ident,email,'SYNTHETIC_CONTACT_REVIEW',self.synthetic,'ledger','contacts')
        self.synthetic.fail=True
        with self.assertRaises(ValueError):run()
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM notice_contacts'))
        staged=self.raw_sql('backup','SELECT * FROM revocation_codes')
        self.synthetic.fail=False
        self.assertTrue(run()['activationRequired']);run()
        self.assertEqual(staged,self.raw_sql('backup','SELECT * FROM revocation_codes'))
        with self.assertRaises(ValueError):run('changed@example.invalid')
        self.controller.revoke(self.ident)
        with self.assertRaises(ValueError):run()

    def test_pinned_authority_mismatch_rejects_controller_and_wallet(self):
        from postgres import PostgresWallet,RegistryUnavailable
        from postgres_continuity import PostgresContinuity
        from revocation import RevocationAuthority
        wrong=RevocationAuthority(self.synthetic.invoke,reference=self.controller.reference+'-other')
        with self.assertRaises(ValueError):PostgresContinuity(self.dsns['continuity'],wrong,local_test=True)
        with self.assertRaises(RegistryUnavailable):
            PostgresWallet(self.dsns['wallet'],self.a.origin,self.a.vault,local_test=True,revocation=wrong)

    def signed(self, action='snapshot', req=None, key=0, store=None, **codes):
        ident=hashlib.sha256(base64.b64decode(self.keys[key]['publicKey'])).hexdigest()
        c=(store or self.a).challenge({'credentialId':ident,'action':action,'requestId':req})
        return signed_wallet_command(c, self.keys[key]['privateKey'], **codes)

    def test_two_roles_and_activation_replay(self):
        proposal=self.activate()
        self.assertEqual('ACTIVE',self.b.execute(self.signed())['state'])
        with self.assertRaises(self.psycopg.Error):self.sql('bob','SELECT approve_activation(%s)',(proposal,))
        self.assertEqual(5,len(self.sql('auditor','SELECT * FROM operator_events')))

    def test_registry_evidence_is_required_before_both_operator_decisions(self):
        with self.assertRaises(self.psycopg.Error):
            self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-no-registry',24))
        self.registry_binding()
        proposal=self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-registry',24))[0][0]
        with self.psycopg.connect(DSN) as db:
            db.execute('UPDATE openid.registry_bindings SET checked_at=0,valid_until=1')
        with self.assertRaises(self.psycopg.Error):self.sql('bob','SELECT approve_activation(%s)',(proposal,))
        with self.assertRaises(self.psycopg.Error):
            self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-stale-registry',24))
        self.assertEqual([('PENDING_REVIEW',)],self.sql('backup','SELECT state FROM credentials'))

    def test_registry_freshness_is_rechecked_after_waiting_for_credential_lock(self):
        self.registry_binding()
        with self.psycopg.connect(DSN) as owner,ThreadPoolExecutor(max_workers=1) as pool:
            owner.execute('SELECT id FROM openid.credentials WHERE id=%s FOR UPDATE',(self.ident,))
            owner.execute('UPDATE openid.registry_bindings SET valid_until=floor(extract(epoch FROM clock_timestamp()))::bigint+2')
            # Publish the short-lived proof before blocking the operator.
            owner.commit()
            owner.execute('SELECT id FROM openid.credentials WHERE id=%s FOR UPDATE',(self.ident,))
            future=pool.submit(self.sql,'alice','SELECT request_activation(%s,%s,%s)',
                               (self.ident,'REVIEW-expiry-during-lock',24))
            try:time.sleep(2.2)
            finally:owner.commit()
            with self.assertRaises(self.psycopg.Error):future.result(timeout=5)
        self.assertEqual([(0,)],self.sql('backup','SELECT count(*) FROM activation_proposals'))

    def test_transit_registry_indexes_are_stable_and_domain_separated(self):
        vault=self.registry_store.vault
        domain='registry-person-v1:fixture-registry:personnummer'
        person=vault.reference(domain,TEST_PERSON_NUMBER)
        self.assertEqual(person,self.a.vault.reference(domain,TEST_PERSON_NUMBER))
        self.assertNotEqual(person,vault.reference('registry-person-v1:other-registry:personnummer',TEST_PERSON_NUMBER))
        self.assertNotEqual(person,vault.reference('registry-person-v1:fixture-registry:samordningsnummer',TEST_PERSON_NUMBER))
        self.assertNotEqual(person,vault.reference('registry-evidence-v1:fixture-registry',TEST_PERSON_NUMBER))

    def test_registry_refresh_requires_a_new_operator_proposal(self):
        self.registry_binding()
        proposal=self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-first-proof',24))[0][0]
        old=self.sql('backup','SELECT evidence_reference FROM registry_bindings')[0][0]
        self.registry_binding()
        current=self.sql('backup','SELECT evidence_reference FROM registry_bindings')[0][0]
        self.assertNotEqual(old,current)
        with self.assertRaises(self.psycopg.Error):self.sql('bob','SELECT approve_activation(%s)',(proposal,))
        self.assertEqual([('PENDING_REVIEW',)],self.sql('backup','SELECT state FROM credentials'))
        fresh=self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-current-proof',24))[0][0]
        self.sql('bob','SELECT approve_activation(%s)',(fresh,))
        self.assertEqual('ACTIVE',self.b.execute(self.signed())['state'])

    def test_registry_rejects_mismatched_protected_stale_or_future_results(self):
        for change in ({'nonce':'wrong'}, {'credential':'f'*64}, {'profile_version':'wrong'},
                       {'document_reference':'wrong'}, {'outcome':'NO_MATCH'}, {'protected':True},
                       {'checked_at':0,'valid_until':1},
                       {'checked_at':int(time.time())+600,'valid_until':int(time.time())+1200}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.registry_binding(transform=lambda r:replace(r,**change))
            self.assertEqual([(0,)],self.sql('backup','SELECT count(*) FROM registry_evidence'))
            self.assertEqual([(0,)],self.sql('backup','SELECT count(*) FROM registry_bindings'))

    def test_synthetic_binding_cannot_authorize_real_activation(self):
        self.registry_binding(transform=lambda r:replace(r,kind='synthetic',value='TEST-ALPHA'))
        with self.assertRaises(self.psycopg.Error):
            self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-synthetic',24))

    def test_registry_proof_replay_and_identity_conflicts_roll_back(self):
        from postgres import RegistryUnavailable
        self.registry_binding(transform=lambda r:replace(r,evidence_reference='PROOF-UNIQUE-TEST'))
        before=self.sql('backup','SELECT * FROM registry_bindings')
        with self.assertRaises(RegistryUnavailable):
            self.registry_binding(transform=lambda r:replace(r,evidence_reference='PROOF-UNIQUE-TEST'))
        other=self.enroller.enroll(self.keys[1]['publicKey'],document())['id']
        with self.assertRaises(RegistryUnavailable):
            self.registry_binding(other,transform=lambda r:replace(r,evidence_reference='PROOF-UNIQUE-TEST'))
        from test_registry_binding import OTHER_TEST_PERSON_NUMBER
        with self.assertRaisesRegex(ValueError,'conflict'):
            self.registry_binding(transform=lambda r:replace(r,value=OTHER_TEST_PERSON_NUMBER))
        after=self.sql('backup','SELECT * FROM registry_bindings')
        self.assertEqual(before[0][:7]+(0,1)+before[0][9:],after[0])
        with self.assertRaises(self.psycopg.Error):
            self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                         (self.ident,'REVIEW-replayed-proof',24))
        self.assertEqual([(1,)],self.sql('backup','SELECT count(*) FROM registry_evidence'))

    def test_concurrent_reuse_of_one_registry_proof_has_one_winner(self):
        from postgres import RegistryUnavailable
        def attempt(_):
            try:
                self.registry_binding(transform=lambda r:replace(r,evidence_reference='PROOF-PARALLEL-TEST'))
                return True
            except RegistryUnavailable:return False
        with ThreadPoolExecutor(max_workers=8) as pool:self.assertEqual(1,sum(pool.map(attempt,range(16))))
        self.assertEqual([(1,)],self.sql('backup','SELECT count(*) FROM registry_evidence'))
        self.assertEqual([(1,)],self.sql('backup',"SELECT count(*) FROM events WHERE kind='REGISTRY_CHECKED'"))

    def test_registry_role_is_separate_and_sql_rechecks_profile_binding(self):
        self.registry_binding()
        row=self.sql('backup','SELECT credential,person_tag,sealed,source,identity_kind,profile_version,document_reference,checked_at,valid_until,evidence_reference FROM registry_bindings')[0]
        row=tuple(row)+('f'*64,)
        function='SELECT record_registry_binding('+','.join(['%s']*11)+')'
        for role in self.dsns:
            if role=='registry':continue
            with self.subTest(role=role),self.assertRaises(self.psycopg.Error):self.sql(role,function,row)
        for index in (0,5,6,7,8):
            args=list(row)
            args[index]=0 if index in (7,8) else 'f'*64
            expected='valid registry evidence required' if index in (7,8) else 'registry profile changed'
            with self.subTest(index=index),self.assertRaisesRegex(self.psycopg.Error,expected):self.sql('registry',function,args)
        for statement in ('DELETE FROM registry_checks','UPDATE registry_checks SET started_at=0',
                          'DELETE FROM registry_evidence','DELETE FROM registry_bindings',
                          "UPDATE registry_bindings SET valid_until=valid_until+1"):
            with self.assertRaises(self.psycopg.Error):self.sql('registry',statement)
        self.assertEqual([(1,)],self.sql('backup','SELECT count(*) FROM registry_evidence'))

    def test_spar_customer_observation_uses_real_registry_and_controller_chain(self):
        from registry_binding import RegistryBindings,RegistryResult
        from spar_provider import parse_response
        # Explicit synthetic passport: SPAR's digit-bearing fictitious surname
        # cannot pass the real authenticated passport parser. Never use this
        # test-only RegistryResult conversion outside this disposable database.
        doc=document()
        synthetic=replace(doc,identity=doc.identity | {
            'documentNumber':'SPAR00001','givenNames':'CHRISTINA BIRGITTA ULRIKA',
            'familyName':'THOMEAUS EFTERNAMN3542','birthDateMrz':'570413',
            'issuingState':'SWE','passportPersonalNumber':'195704133106'})
        credential=self.enroller.enroll(self.keys[1]['publicKey'],synthetic)['id']
        self.contact(credential)
        raw=(Path(__file__).parent/'fixtures/spar/response-3-1.xml').read_bytes()
        def lookup(query):
            now=int(self.registry_store.clock())
            observed=parse_response(raw,'195704133106',now)
            self.assertTrue(observed.matches_passport_fields(query.passport_fields))
            return RegistryResult(query.nonce,query.credential,query.profile_version,
                query.document_reference,'SPAR-'+observed.reference,now,now+300,
                'MATCH',False,observed.kind,observed.number)
        binding=RegistryBindings(self.registry_store,source='spar-kundtest',lookup=lookup)
        with self.assertRaises(self.psycopg.Error):
            self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                         (credential,'REVIEW-before-spar',24))
        self.assertEqual('BOUND',binding.bind(credential)['state'])
        proposal=self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                              (credential,'REVIEW-spar-fixture',24))[0][0]
        intent=self.raw_sql('bob','SELECT approve_activation(%s)',(proposal,))[0][0]
        self.assertTrue(self.controller.complete(intent)['changed'])
        challenge=self.b.challenge({'credentialId':credential,'action':'snapshot','requestId':None})
        signature=crypt(op='sign',key=self.keys[1]['privateKey'],payload=challenge['signingInput'])
        self.assertEqual('ACTIVE',self.b.execute({'challengeId':challenge['id'],'signature':signature})['state'])
        with self.assertRaisesRegex(ValueError,'synthetic national attributes'):
            binding.identity_attributes(credential)

    def test_spar_protected_observation_cannot_create_issuance_evidence(self):
        from registry_binding import RegistryBindings,RegistryResult
        from spar_provider import parse_response
        raw=(Path(__file__).parent/'fixtures/spar/response-3-16.xml').read_bytes()
        def lookup(query):
            now=int(self.registry_store.clock())
            observed=parse_response(raw,'198203249274',now)
            self.assertEqual('PROTECTED',observed.reason)
            return RegistryResult(query.nonce,query.credential,query.profile_version,
                query.document_reference,'SPAR-'+observed.reference,now,now+300,
                observed.outcome,True,observed.kind,observed.number)
        binding=RegistryBindings(self.registry_store,source='spar-kundtest',lookup=lookup)
        with self.assertRaisesRegex(ValueError,'registry review required'):
            binding.bind(self.ident)
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM registry_bindings'))
        with self.assertRaises(self.psycopg.Error):
            self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                         (self.ident,'REVIEW-protected-spar',24))

    def test_registry_recheck_start_blocks_both_operators_before_provider_returns(self):
        binding=self.registry_binding(); trusted=binding.lookup
        proposal=self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                              (self.ident,'REVIEW-before-recheck',24))[0][0]
        entered,release=Event(),Event()
        def waiting(query):
            entered.set()
            if not release.wait(10):raise TimeoutError('synthetic provider timeout')
            return trusted(query)
        binding.lookup=waiting
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(binding.bind,self.ident)
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual([(0,1)],self.raw_sql('backup','SELECT checked_at,valid_until FROM registry_bindings'))
                with self.assertRaises(self.psycopg.Error):
                    self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                                 (self.ident,'REVIEW-during-recheck',24))
                with self.assertRaises(self.psycopg.Error):
                    self.raw_sql('bob','SELECT approve_activation(%s)',(proposal,))
                with binding.wallet.transaction() as db:
                    with self.assertRaisesRegex(ValueError,'invalidated'):
                        binding._binding(db,self.ident)
            finally:release.set()
            self.assertEqual('BOUND',future.result(timeout=10)['state'])
        with self.assertRaises(self.psycopg.Error):
            self.raw_sql('bob','SELECT approve_activation(%s)',(proposal,))
        fresh=self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                          (self.ident,'REVIEW-after-recheck',24))[0][0]
        intent=self.raw_sql('bob','SELECT approve_activation(%s)',(fresh,))[0][0]
        self.assertTrue(self.controller.complete(intent)['changed'])
        self.assertEqual([('ACTIVE',)],self.raw_sql('backup','SELECT state FROM credentials'))

    def test_registry_failure_never_reuses_old_proof_or_operator_intent(self):
        from registry_binding import RegistryBindings
        intent=self.intent()
        binding=RegistryBindings(self.registry_store,source='fixture-registry')
        def unavailable(_):raise TimeoutError('synthetic transport failure')
        for lookup in (None,unavailable):
            binding.lookup=lookup
            with self.assertRaisesRegex(ValueError,'provider unavailable'):binding.bind(self.ident)
            with self.assertRaises(self.psycopg.Error):self.controller.complete(intent)
            with self.assertRaises(self.psycopg.Error):
                self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                             (self.ident,'REVIEW-after-outage',24))
        for change in ({'outcome':'NO_MATCH'},{'outcome':'UNKNOWN'},{'protected':True},
                       {'nonce':'wrong'},{'checked_at':0,'valid_until':1}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.registry_binding(transform=lambda r:replace(r,**change))
            with self.assertRaises(self.psycopg.Error):self.controller.complete(intent)
        self.assertEqual([(0,1)],self.raw_sql('backup','SELECT checked_at,valid_until FROM registry_bindings'))
        self.assertEqual([('PENDING_REVIEW',)],self.raw_sql('backup','SELECT state FROM credentials'))
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM notice_outbox'))
        self.registry_binding()
        with self.assertRaises(self.psycopg.Error):self.controller.complete(intent)
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM intent_revocations'))

    def test_late_positive_cannot_override_newer_negative_or_failed_lookup(self):
        from postgres import RegistryUnavailable
        for outage in (False,True):
            with self.subTest(outage=outage):
                binding=self.registry_binding(); trusted=binding.lookup
                old=self.raw_sql('backup','SELECT evidence_reference FROM registry_bindings')
                entered,release=Event(),Event()
                def waiting(query):
                    entered.set()
                    if not release.wait(10):raise TimeoutError('synthetic provider timeout')
                    return trusted(query)
                binding.lookup=waiting
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(binding.bind,self.ident)
                    try:
                        self.assertTrue(entered.wait(5))
                        if outage:
                            def unavailable(_):raise TimeoutError('synthetic transport failure')
                            from registry_binding import RegistryBindings
                            newer=RegistryBindings(self.registry_store,source='fixture-registry',lookup=unavailable)
                            with self.assertRaises(ValueError):newer.bind(self.ident)
                        else:
                            with self.assertRaises(ValueError):
                                self.registry_binding(transform=lambda r:replace(r,outcome='NO_MATCH'))
                    finally:release.set()
                    with self.assertRaises(RegistryUnavailable):future.result(timeout=10)
                self.assertEqual(old,self.raw_sql('backup','SELECT evidence_reference FROM registry_bindings'))
                self.assertEqual([(0,1)],self.raw_sql('backup','SELECT checked_at,valid_until FROM registry_bindings'))
                with self.assertRaises(self.psycopg.Error):
                    self.raw_sql('alice','SELECT request_activation(%s,%s,%s)',
                                 (self.ident,'REVIEW-after-late-positive',24))

    def test_controller_cannot_finish_while_a_registry_lookup_is_pending(self):
        from registry_binding import RegistryBindings,RegistryResult
        intent=self.intent(); seen=[]
        def lookup(query):
            with self.assertRaises(self.psycopg.Error):self.controller.complete(intent)
            seen.append(True)
            now=int(self.registry_store.clock())
            return RegistryResult(query.nonce,query.credential,query.profile_version,
                query.document_reference,'PROOF-'+query.nonce,now,now+3600,
                'MATCH',False,'personnummer',TEST_PERSON_NUMBER)
        binding=RegistryBindings(self.registry_store,source='fixture-registry',lookup=lookup)
        binding.bind(self.ident)
        self.assertEqual([True],seen)
        with self.assertRaises(self.psycopg.Error):self.controller.complete(intent)
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM notice_outbox'))

    def test_registry_generation_is_bounded_and_cannot_change_active_ids(self):
        from postgres import RegistryUnavailable
        binding=self.registry_binding(); trusted=binding.lookup
        def expired(query):
            with self.psycopg.connect(DSN) as owner:
                owner.execute('UPDATE openid.registry_checks SET started_at=0')
            return trusted(query)
        binding.lookup=expired
        with self.assertRaises(RegistryUnavailable):binding.bind(self.ident)
        self.assertEqual([(0,1)],self.raw_sql('backup','SELECT checked_at,valid_until FROM registry_bindings'))
        self.activate()
        before=self.raw_sql('backup','SELECT * FROM registry_bindings')
        called=[]
        binding.lookup=lambda q:called.append(q)
        with self.assertRaises(RegistryUnavailable):binding.bind(self.ident)
        self.assertFalse(called)
        self.assertEqual(before,self.raw_sql('backup','SELECT * FROM registry_bindings'))
        self.assertEqual('ACTIVE',self.b.execute(self.signed())['state'])

    def test_invalidation_requires_registry_role_and_expected_profile_document_evidence(self):
        self.registry_binding()
        before=self.raw_sql('backup','SELECT * FROM registry_bindings')
        row=before[0]; args=(row[0],row[5],row[6],row[9])
        statement='SELECT invalidate_registry_binding(%s,%s,%s,%s)'
        for role in self.dsns:
            if role=='registry':continue
            with self.subTest(role=role),self.assertRaises(self.psycopg.Error):
                self.raw_sql(role,statement,args)
        for index in (1,2,3):
            changed=list(args);changed[index]='f'*64
            with self.subTest(index=index),self.assertRaisesRegex(self.psycopg.Error,'changed'):
                self.raw_sql('registry',statement,changed)
        self.assertEqual(before,self.raw_sql('backup','SELECT * FROM registry_bindings'))
        self.assertEqual([(0,)],self.raw_sql('backup','SELECT count(*) FROM registry_checks'))
        old_function='openid.record_registry_binding(text,text,text,text,text,text,text,bigint,bigint,text)'
        self.assertEqual([(None,)],self.raw_sql('backup','SELECT to_regprocedure(%s)',(old_function,)))
        record='SELECT record_registry_binding('+','.join(['%s']*11)+')'
        with self.assertRaisesRegex(self.psycopg.Error,'current registry check'):
            self.raw_sql('registry',record,tuple(row)+('f'*64,))

    def test_registry_case_disclosure_and_approved_erasure_cover_new_records(self):
        from test_subject_erasure import fixture_decision,fixture_ledger
        self.registry_binding()
        from registry_binding import RegistryBindings
        with self.assertRaises(ValueError):
            RegistryBindings(self.registry_store,source='fixture-registry').bind(self.ident)
        case={'version':1,'reference':'TEST_REGISTRY_RIGHTS','identityCheck':'TEST_CHECK_001','credentials':[self.ident]}
        _,_,value=self.rights_export(case)
        binding=value['records']['registry_bindings'][0]
        self.assertEqual(TEST_PERSON_NUMBER,binding['data']['value'])
        self.assertNotIn('sealed',binding)
        self.assertEqual(1,len(value['records']['registry_evidence']))
        self.assertEqual(1,len(value['records']['registry_checks']))
        self.assertNotIn('nonce',value['records']['registry_checks'][0])
        self.sql('revoker','SELECT revoke_credential(%s)',(self.ident,))
        config=fixture_decision([self.ident],at=int(time.time())-1)
        ledger=fixture_ledger(config,reviewed_at=int(time.time()))
        plan=self.erasure_plan(config)
        self.assertEqual(1,plan['delete']['registry_checks'])
        self.assertEqual(1,plan['delete']['registry_bindings'])
        self.assertEqual(1,plan['delete']['registry_evidence'])
        self.erasure_apply(config,ledger,plan['planSHA256'])
        self.assertEqual([(0,)],self.sql('backup','SELECT count(*) FROM registry_checks'))
        self.assertEqual([(0,)],self.sql('backup','SELECT count(*) FROM registry_bindings'))
        self.assertEqual([(0,)],self.sql('backup','SELECT count(*) FROM registry_evidence'))

    def test_registry_lifecycle_erasure_can_preserve_an_explicitly_retained_profile(self):
        from test_subject_erasure import fixture_decision,fixture_ledger
        self.registry_binding()
        self.sql('revoker','SELECT revoke_credential(%s)',(self.ident,))
        now=int(time.time())
        config=fixture_decision([self.ident],at=now-1)
        config['categories']['profiles']={'action':'retain','reasonReference':'TEST_RETENTION_001','reviewBy':now+86400}
        ledger=fixture_ledger(config,reviewed_at=now)
        plan=self.erasure_plan(config)
        self.assertEqual(0,plan['delete']['registry_bindings'])
        self.assertEqual(1,plan['delete']['registry_evidence'])
        self.erasure_apply(config,ledger,plan['planSHA256'])
        self.assertEqual([(1,)],self.sql('backup','SELECT count(*) FROM registry_bindings'))
        self.assertEqual([(0,)],self.sql('backup','SELECT count(*) FROM registry_evidence'))
        with self.assertRaises(self.psycopg.Error):
            self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-erased-history',24))

    def test_unchecked_or_expired_passport_does_not_enter_shared_registry(self):
        for doc in (replace(document(),revocation='NOT_CHECKED',revocation_valid_until=0),
                    replace(document(),revocation_valid_until=int(time.time())-1)):
            with self.subTest(status=doc.revocation):
                with self.assertRaises(ValueError):self.enroller.enroll(self.keys[1]['publicKey'],doc)
                with self.assertRaises(ValueError):self.enroller.biometric_attempt(doc)
        with self.psycopg.connect(DSN) as db:
            self.assertEqual(1,db.execute('SELECT count(*) FROM openid.credentials').fetchone()[0])
            self.assertEqual(0,db.execute('SELECT count(*) FROM openid.biometric_attempts').fetchone()[0])

    def test_biometric_budget_is_atomic_across_replicas_and_cannot_be_reset_by_services(self):
        from wallet import BiometricAttemptLimit
        second=self.store('enroller')
        def attempt(i):
            try:return (self.enroller if i%2 else second).biometric_attempt(document())
            except BiometricAttemptLimit:return None
        with ThreadPoolExecutor(max_workers=12) as pool:
            results=list(pool.map(attempt,range(24)))
        self.assertEqual(list(range(5)),sorted(r for r in results if r is not None))
        self.enroller.close();self.enroller=self.store('enroller')
        with self.assertRaises(BiometricAttemptLimit):self.enroller.biometric_attempt(document())
        self.assertEqual(4,self.enroller.biometric_attempt(document(documentNumber='TEST00009')))
        for role in self.dsns:
            with self.subTest(role=role),self.assertRaises(self.psycopg.Error):
                self.sql(role,'DELETE FROM biometric_attempts')
        with self.psycopg.connect(DSN) as db:
            db.execute('UPDATE openid.biometric_attempts SET times=ARRAY[%s::bigint]',(int(time.time())-86401,))
        self.assertEqual(4,self.enroller.biometric_attempt(document()))

    def test_short_audit_retention_is_refused_even_when_bypassing_the_cli(self):
        from maintenance import maintain
        maintenance=self.store('maintenance')
        for days in (0,1,30,1826):
            with self.subTest(days=days),self.assertRaises(ValueError):
                maintain(maintenance,profile_days=7,event_days=days)
            with self.assertRaises(self.psycopg.Error):
                self.sql('maintenance','SELECT purge_expired(7,%s,100)',(days,))
        self.activate()
        self.sql('maintenance','SELECT purge_expired(7,1827,100)')
        self.assertEqual(1,len(self.sql('auditor','SELECT * FROM activation_proposals')))

    def federation_retention_fixture(self, dsn):
        now=int(time.time());signed=[]
        with self.psycopg.connect(dsn) as db:
            for state in ('PENDING','APPROVED','REJECTED','CANCELLED','CONSUMED'):
                for message in (None,'SYNTHETIC SIGNATURE TEXT'):
                    row=(('signature-' if message else 'login-')+state,self.ident,'synthetic-secret',
                         state,now-10800,now-7200,'123456','synthetic-binding','https://test.invalid',message,'pin')
                    db.execute('INSERT INTO openid.federation_requests VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',row)
                    if message:signed.append(row)
        return sorted(signed)

    def test_generic_retention_preserves_signature_text_and_bounds_login_cleanup(self):
        signed=self.federation_retention_fixture(DSN)
        for expected in (2,2,1,0):
            self.assertEqual(expected,self.sql('maintenance','SELECT purge_expired(7,1827,2)')[0][0])
            self.assertEqual(signed,self.sql('backup','SELECT * FROM federation_requests WHERE sign_message IS NOT NULL ORDER BY id'))
        self.assertEqual(signed,self.sql('backup','SELECT * FROM federation_requests ORDER BY id'))
        with self.assertRaises(self.psycopg.Error):
            self.sql('maintenance','DELETE FROM federation_requests')

    def test_schema_one_migration_preserves_enrollment_and_enforces_new_boundaries(self):
        from postgres import PostgresWallet,RegistryUnavailable
        from psycopg.conninfo import conninfo_to_dict,make_conninfo
        target=self.restore_target()
        from psycopg import sql
        with self.psycopg.connect(DSN,autocommit=True) as admin:
            admin.execute(sql.SQL('CREATE DATABASE {} TEMPLATE template0').format(sql.Identifier(target)))
        admin_dsn=make_conninfo(**(conninfo_to_dict(DSN)|{'dbname':target}))
        def dsn(role):return make_conninfo(**(conninfo_to_dict(self.dsns[role])|{'dbname':target}))
        lost=self.enroller.enroll(self.keys[1]['publicKey'],document())['id']
        with self.psycopg.connect(admin_dsn,autocommit=True) as db:
            # This fixture is the exact version-1 schema from c91102b, not generated from version 2.
            db.execute((Path(__file__).parent/'fixtures/schema-v1.sql').read_text(),prepare=False)
            with self.psycopg.connect(DSN) as source:
                for table in ('credentials','persons','profiles'):
                    rows=source.execute('SELECT * FROM openid.'+table).fetchall()
                    for row in rows:
                        db.execute('INSERT INTO openid.'+table+' VALUES('+','.join(['%s']*len(row))+')',row)
            # Model a historical profile purge before retained links existed.
            db.execute('DELETE FROM openid.profiles WHERE credential=%s',(lost,))
            with self.assertRaises(RegistryUnavailable):
                PostgresWallet(dsn('enroller'),self.a.origin,self.enroller.vault,local_test=True)
            migration=(Path(__file__).parents[1]/'deployment/cluster/migrate-1-to-2.sql').read_text()
            db.execute(migration,prepare=False)
            self.assertEqual([(2,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            with self.assertRaises(self.psycopg.Error):db.execute(migration,prepare=False)
            db.execute('ROLLBACK')
            self.assertEqual([(2,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
        with self.psycopg.connect(admin_dsn,autocommit=True) as db:
            migration3=(Path(__file__).parents[1]/'deployment/cluster/migrate-2-to-3.sql').read_text()
            db.execute(migration3,prepare=False)
            self.assertEqual([(3,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            with self.assertRaises(self.psycopg.Error):db.execute(migration3,prepare=False)
            db.execute('ROLLBACK')
        with self.psycopg.connect(admin_dsn,autocommit=True) as db:
            migration4=(Path(__file__).parents[1]/'deployment/cluster/migrate-3-to-4.sql').read_text()
            db.execute(migration4,prepare=False)
            self.assertEqual([(4,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            with self.assertRaises(self.psycopg.Error):db.execute(migration4,prepare=False)
            db.execute('ROLLBACK')
        with self.assertRaises(RegistryUnavailable):
            PostgresWallet(dsn('enroller'),self.a.origin,self.enroller.vault,local_test=True)
        signed=self.federation_retention_fixture(admin_dsn)
        # Reproduce the old behavior only in this disposable schema-4 database,
        # then roll it back so the migration must preserve the original rows.
        with self.psycopg.connect(dsn('maintenance')) as old:
            self.assertEqual(10,old.execute('SELECT openid.purge_expired(7,1827,100)').fetchone()[0])
            old.rollback()
        with self.psycopg.connect(admin_dsn,autocommit=True) as db:
            migration5=(Path(__file__).parents[1]/'deployment/cluster/migrate-4-to-5.sql').read_text()
            db.execute(migration5,prepare=False)
            self.assertEqual([(5,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            self.assertEqual(10,db.execute('SELECT count(*) FROM openid.federation_requests').fetchone()[0])
            with self.assertRaises(self.psycopg.Error):db.execute(migration5,prepare=False)
            db.execute('ROLLBACK')
            # Schema-9 retention is compared only after the entire migration chain.
            self.assertTrue(db.execute("SELECT has_function_privilege('test_maintenance','openid.purge_expired(integer,integer,integer)','EXECUTE')").fetchone()[0])
            self.assertFalse(db.execute("SELECT has_function_privilege('test_wallet','openid.purge_expired(integer,integer,integer)','EXECUTE')").fetchone()[0])
        with self.psycopg.connect(dsn('maintenance')) as maintenance:
            self.assertEqual(5,maintenance.execute('SELECT openid.purge_expired(7,1827,100)').fetchone()[0])
            self.assertEqual(signed,maintenance.execute('SELECT * FROM openid.federation_requests ORDER BY id').fetchall())
        with self.assertRaises(RegistryUnavailable):
            PostgresWallet(dsn('enroller'),self.a.origin,self.enroller.vault,local_test=True)
        with self.psycopg.connect(admin_dsn,autocommit=True) as db:
            before=db.execute('SELECT * FROM openid.profiles ORDER BY credential').fetchall()
            migration6=(Path(__file__).parents[1]/'deployment/cluster/migrate-5-to-6.sql').read_text()
            db.execute(migration6,prepare=False)
            self.assertEqual([(6,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            self.assertEqual(before,db.execute('SELECT * FROM openid.profiles ORDER BY credential').fetchall())
            links=db.execute('SELECT credential,person FROM openid.credential_persons ORDER BY credential').fetchall()
            self.assertEqual([(r[0],r[1]) for r in before],links)
            self.assertNotIn(lost,[r[0] for r in links])
            with self.assertRaises(self.psycopg.Error):db.execute(migration6,prepare=False)
            db.execute('ROLLBACK')
            definition="SELECT pg_get_functiondef('openid.record_profile_person()'::regprocedure)"
            with self.psycopg.connect(DSN) as fresh:
                self.assertEqual(fresh.execute(definition).fetchone(),db.execute(definition).fetchone())
            self.assertTrue(db.execute("SELECT has_table_privilege('test_backup','openid.credential_persons','SELECT')").fetchone()[0])
            self.assertFalse(db.execute("SELECT has_table_privilege('test_enroller','openid.credential_persons','INSERT,UPDATE,DELETE')").fetchone()[0])
            migration7=(Path(__file__).parents[1]/'deployment/cluster/migrate-6-to-7.sql').read_text()
            db.execute(migration7,prepare=False)
            self.assertEqual([(7,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            self.assertEqual(before,db.execute('SELECT * FROM openid.profiles ORDER BY credential').fetchall())
            self.assertEqual(links,db.execute('SELECT credential,person FROM openid.credential_persons ORDER BY credential').fetchall())
            self.assertEqual(0,db.execute('SELECT count(*) FROM openid.erasure_runs').fetchone()[0])
            with self.psycopg.connect(DSN) as fresh:
                for function in ('guard_consent',):
                    definition="SELECT pg_get_functiondef('openid."+function+"()'::regprocedure)"
                    self.assertEqual(fresh.execute(definition).fetchone(),db.execute(definition).fetchone())
            with self.assertRaises(self.psycopg.Error):db.execute(migration7,prepare=False)
            db.execute('ROLLBACK')
            old_proposal=db.execute('SELECT openid.request_activation(%s,%s,%s)',(self.ident,'REVIEW-legacy-001',24)).fetchone()[0]
            legacy_backup=self.legacy_backup(db)
            migration8=(Path(__file__).parents[1]/'deployment/cluster/migrate-7-to-8.sql').read_text()
            db.execute(migration8,prepare=False)
            self.assertEqual([(8,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            self.assertEqual(0,db.execute('SELECT count(*) FROM openid.registry_bindings').fetchone()[0])
            self.assertEqual((0,None),db.execute('SELECT expires,registry_reference FROM openid.activation_proposals WHERE id=%s',(old_proposal,)).fetchone())
            schema8_backup=self.version8_backup(db)
            migration9=(Path(__file__).parents[1]/'deployment/cluster/migrate-8-to-9.sql').read_text()
            db.execute(migration9,prepare=False)
            self.assertEqual([(9,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            # Old pending evidence is synthetic; this never represents a real identity.
            reference='vault:v1:'+base64.b64encode(b'R'*32).decode()
            now=int(time.time())
            db.execute('''INSERT INTO openid.registry_bindings
                SELECT p.credential,%s,'{}','fixture-registry','synthetic',p.version,n.document_tag,%s,%s,%s
                FROM openid.profiles p JOIN openid.persons n ON n.id=p.person''',
                (reference,now,now+60,reference))
            db.execute('INSERT INTO openid.registry_evidence VALUES(%s,%s)',(reference,self.ident))
            schema9_backup=self.version9_backup(db)
            migration10=(Path(__file__).parents[1]/'deployment/cluster/migrate-9-to-10.sql').read_text()
            db.execute(migration10,prepare=False)
            db.execute((Path(__file__).parents[1]/'deployment/cluster/passport-policy-upgrade.sql').read_text(),prepare=False)
            self.assertEqual([(10,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            self.assertEqual([(0,1)],db.execute('SELECT checked_at,valid_until FROM openid.registry_bindings').fetchall())
            self.assertEqual([(0,)],db.execute('SELECT count(*) FROM openid.registry_checks').fetchall())
            with self.assertRaises(self.psycopg.Error):db.execute(migration10,prepare=False)
            db.execute('ROLLBACK')
            with self.psycopg.connect(DSN) as fresh:
                for function in ('guard_credential()', 'invalidate_registry_binding(text,text,text,text)',
                                 'record_registry_binding(text,text,text,text,text,text,text,bigint,bigint,text,text)',
                                 'request_activation(text,text,integer)', 'approve_activation(text)',
                                 'purge_expired(integer,integer,integer)', 'revoke_all_after_restore()'):
                    definition="SELECT pg_get_functiondef('openid."+function+"'::regprocedure)"
                    self.assertEqual(fresh.execute(definition).fetchone(),db.execute(definition).fetchone())
            with self.assertRaises(self.psycopg.Error):db.execute(migration8,prepare=False)
            db.execute('ROLLBACK')
            # Optional audit grants must work after migration, even when the
            # caller has no openid schema in its default search path.
            db.execute('SET search_path=public,pg_catalog')
            archive_access=(Path(__file__).parents[1]/'deployment/cluster/archive-access.sql').read_text()
            db.execute(archive_access,prepare=False);db.execute(archive_access,prepare=False)
            self.assertTrue(db.execute("SELECT has_column_privilege('test_auditor','openid.erasure_runs','decision','SELECT')").fetchone()[0])
            self.assertTrue(db.execute("SELECT has_column_privilege('test_auditor','openid.erasure_subjects','credential','SELECT')").fetchone()[0])
            self.assertFalse(db.execute("SELECT has_table_privilege('test_auditor','openid.erasure_runs','INSERT,UPDATE,DELETE')").fetchone()[0])
            # No history is invented for the profile removed before migration.
            from postgres_subject_access import export_case
            db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO test_backup').format(sql.Identifier(target)))
            destination=self.root/('legacy-rights-'+secrets.token_hex(8))
            export_case(dsn('backup'),destination,{'version':1,'reference':'TEST_LEGACY_001',
                'identityCheck':'TEST_CHECK_001','credentials':[lost]},'f'*40,vault=None,local_test=True)
            self.assertEqual([lost],json.loads((destination/'case.json').read_bytes())['credentialsWithoutRetainedPersonLink'])
        # Genuine schema-7 binary COPY data remains readable, but gains no
        # fabricated register evidence and cannot carry an approval forward.
        from test_erasure_helpers import postgres_restore
        restored_name=self.restore_target()
        restored_result=postgres_restore(DSN,legacy_backup,restored_name,self.a.vault,local_test=True)
        self.assertEqual('QUARANTINED',restored_result['state'])
        restored_dsn=self.restored_database(restored_name)
        with self.psycopg.connect(restored_dsn) as db:
            self.assertEqual([(10,)],db.execute('SELECT version FROM openid.schema_version').fetchall())
            self.assertEqual([(0,)],db.execute('SELECT count(*) FROM openid.registry_bindings').fetchall())
            self.assertEqual((0,None),db.execute('SELECT expires,registry_reference FROM openid.activation_proposals WHERE id=%s',(old_proposal,)).fetchone())
            self.assertEqual(0,db.execute("SELECT count(*) FROM openid.credentials WHERE state!='REVOKED'").fetchone()[0])
        schema8_target=self.restore_target()
        self.assertEqual('QUARANTINED',postgres_restore(DSN,schema8_backup,schema8_target,self.a.vault,local_test=True)['state'])
        with self.psycopg.connect(self.restored_database(schema8_target)) as restored8:
            self.assertEqual([(10,)],restored8.execute('SELECT version FROM openid.schema_version').fetchall())
            self.assertEqual([(0,)],restored8.execute('SELECT count(*) FROM openid.approval_intents').fetchall())
        schema9_target=self.restore_target()
        self.assertEqual('QUARANTINED',postgres_restore(DSN,schema9_backup,schema9_target,self.a.vault,local_test=True)['state'])
        with self.psycopg.connect(self.restored_database(schema9_target)) as restored9:
            self.assertEqual([(10,)],restored9.execute('SELECT version FROM openid.schema_version').fetchall())
            self.assertEqual([(0,)],restored9.execute('SELECT count(*) FROM openid.registry_bindings').fetchall())
            self.assertEqual([(0,)],restored9.execute('SELECT count(*) FROM openid.registry_checks').fetchall())
        migrated=PostgresWallet(dsn('enroller'),self.a.origin,self.enroller.vault,local_test=True)
        self.addCleanup(migrated.close)
        self.assertEqual(4,migrated.biometric_attempt(document()))
        with migrated.transaction() as db:
            self.assertEqual(self.ident,db.execute('SELECT credential FROM profiles').fetchone()[0])
            self.assertEqual('PENDING_REVIEW',db.execute('SELECT state FROM credentials').fetchone()[0])
        with self.psycopg.connect(admin_dsn) as owner:owner.execute('SELECT openid.revoke_all_after_restore()')
        from wallet import EnrollmentQuarantine
        for operation in (migrated.enrollment_available,lambda:migrated.biometric_attempt(document()),
                          lambda:migrated.enroll(self.keys[2]['publicKey'],document())):
            with self.assertRaises(EnrollmentQuarantine):operation()

    def test_private_audit_archive_uses_read_only_role_and_a_single_snapshot(self):
        from audit_archive import export_snapshot,postgres_snapshot,verify,write_table
        from unittest.mock import patch
        import audit_archive
        self.activate()
        target=self.root/('audit-'+secrets.token_hex(8))
        with self.psycopg.connect(DSN) as admin:
            admin.execute("ALTER ROLE test_auditor SET timezone='Europe/Stockholm'")
        def reset_timezone():
            with self.psycopg.connect(DSN) as admin:admin.execute('ALTER ROLE test_auditor RESET timezone')
        self.addCleanup(reset_timezone)
        def revoke_after_credentials(*args):
            result=write_table(*args)
            if args[2]=='credentials':self.sql('revoker','SELECT revoke_credential(%s)',(self.ident,))
            return result
        with patch.object(audit_archive,'write_table',side_effect=revoke_after_credentials):
            receipt=export_snapshot(postgres_snapshot(self.dsns['auditor'],local_test=True),target,'postgresql','a'*40)
        self.assertEqual('VERIFIED',verify(target,receipt['manifestSha256'])['state'])
        self.assertIn('ACTIVE',(target/'credentials.jsonl').read_text())
        self.assertNotIn('REVOKED',(target/'events.jsonl').read_text())
        self.assertNotIn('REVOKED',(target/'operator_events.jsonl').read_text())
        self.assertEqual('REVOKED',self.b.execute(self.signed())['state'])
        self.assertEqual(1,len((target/'activation_proposals.jsonl').read_text().splitlines()))
        for query in ('SELECT sealed FROM profiles','SELECT person FROM profiles','SELECT subject FROM credentials',
                      'SELECT hash FROM security_codes','SELECT secret_hash FROM federation_requests',
                      'DELETE FROM events','UPDATE credentials SET state=state','SELECT reserve_biometric_attempt(\'forged\')'):
            with self.subTest(query=query),self.assertRaises(self.psycopg.Error):self.sql('auditor',query)

    def enrollment_policy(self):
        from enrollment_policy import EnrollmentPolicy
        from test_enrollment_policy import fixture_policy
        data=fixture_policy();now=int(time.time())
        data['notice'].update(notBefore=now-60,notAfter=now+600)
        return EnrollmentPolicy(data)

    def enrollment_receipt(self, key=2, *, policy=None):
        policy=policy or self.enrollment_policy();receipt=secrets.token_hex(32)
        payload={'id':'a'*43,'nonce':'b'*43,'receipt':receipt,'devicePublicKey':self.keys[key]['publicKey'],
            'acceptance':{'policyDigest':policy.digest,'termsAccepted':True,'biometricsAccepted':True}}
        proof={'payload':base64.b64encode(json.dumps(payload).encode()).decode(),
            'assertion':'synthetic-assertion-already-checked-by-native','appPublicKey':'synthetic-app-key'}
        self.enroller.record_acceptance(self.keys[key]['publicKey'],policy,proof,receipt)
        data={'action':'withdraw-enrollment-consent','origin':self.enroller.origin,'receipt':receipt}
        raw=base64.b64encode(json.dumps(data).encode()).decode()
        request={'publicKey':self.keys[key]['publicKey'],'payload':raw,
            'signature':crypt(op='sign',key=self.keys[key]['privateKey'],payload=raw)}
        return receipt,request

    def rights_fixture(self):
        from enrollment_policy import canonical
        # Reuse the exact notice, including its validity interval. Constructing
        # it twice can produce different digests across a second boundary.
        policy=self.enrollment_policy()
        receipt,_=self.enrollment_receipt(key=2,policy=policy)
        second=self.enroller.enroll(self.keys[2]['publicKey'],document(),acceptance_receipt=receipt)['id']
        other_receipt,_=self.enrollment_receipt(key=1,policy=policy)
        other=self.enroller.enroll(self.keys[1]['publicKey'],
            document(givenNames='BOB PRIVATE',documentNumber='TEST00002'),acceptance_receipt=other_receipt)['id']
        self.activate();self.a.start_request(self.ident);self.signed()
        self.enroller.biometric_attempt(document())
        now=int(time.time())
        with self.psycopg.connect(DSN) as db:
            person=db.execute('SELECT person FROM openid.profiles WHERE credential=%s',(self.ident,)).fetchone()[0]
            db.execute('INSERT INTO openid.pairwise_subjects VALUES(%s,%s,%s)',(person,'https://test.invalid','synthetic-pairwise'))
            db.execute('INSERT INTO openid.security_codes VALUES(%s,%s,0,0,%s)',(self.ident,'SECRET_PIN_VERIFIER',now))
            db.execute('INSERT INTO openid.federation_requests VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                ('synthetic-federation',self.ident,'SECRET_REQUEST','APPROVED',now,now+60,'123456',
                 'synthetic-binding','https://test.invalid','SYNTHETIC AGREEMENT','pin'))
            policy=canonical({'version':1,'reference':'TEST_RETENTION_001','regime':'private-beta',
                'unboundDays':1,'boundDays':1,'protectedReceipts':sorted([receipt,other_receipt])}).decode()
            db.execute('INSERT INTO openid.consent_retention_runs(time,policy,policy_sha256,counts) VALUES(%s,%s,%s,%s)',
                (now,policy,hashlib.sha256(policy.encode()).hexdigest(),
                 json.dumps({'credential_consents':0,'enrollment_consents':0,'enrollment_policies':0})))
        case={'version':1,'reference':'TEST_RIGHTS_001','identityCheck':'TEST_CHECK_001',
              'credentials':sorted([self.ident,second])}
        return case,receipt,other,other_receipt

    def rights_export(self,case,**changes):
        from postgres_subject_access import export_case
        target=self.root/('rights-'+secrets.token_hex(8))
        result=export_case(self.dsns['backup'],target,case,'f'*40,
            **({'vault':self.a.vault,'local_test':True}|changes))
        return target,result,json.loads((target/'case.json').read_bytes())

    def erasure_fixture(self):
        from test_subject_erasure import fixture_decision,fixture_ledger
        case,receipt,other,other_receipt=self.rights_fixture()
        for ident in case['credentials']:
            self.sql('revoker','SELECT revoke_credential(%s)',(ident,))
        config=fixture_decision(case['credentials'],at=int(time.time())-1)
        ledger=fixture_ledger(config,reviewed_at=int(time.time()))
        return config,ledger,other

    def erasure_plan(self,config):
        from subject_erasure import postgres_case
        return postgres_case(self.dsns['backup'],config,local_test=True)

    def erasure_apply(self,config,ledger,expected=None):
        from subject_erasure import postgres_case
        expected=expected or self.erasure_plan(config)['planSHA256']
        return postgres_case(DSN,config,apply=True,expected=expected,ledger_value=ledger,local_test=True)

    def test_erasure_reader_plan_owner_transaction_and_other_person_isolation(self):
        from postgres_subject_access import COLUMNS
        from erasure_policy import validate_journal
        config,ledger,other=self.erasure_fixture();ids=config['case']['credentials']
        before={t:self.sql('backup','SELECT * FROM '+t+' ORDER BY 1') for t in COLUMNS}
        plan=self.erasure_plan(config)
        self.assertEqual(before,{t:self.sql('backup','SELECT * FROM '+t+' ORDER BY 1') for t in COLUMNS})
        self.assertEqual(2,plan['delete']['profiles'])
        self.assertEqual(0,plan['delete']['enrollment_policies']) # Shared with the other person.
        self.assertNotIn('SECRET_',json.dumps(plan));self.assertNotIn(other,json.dumps(plan))
        result=self.erasure_apply(config,ledger,plan['planSHA256'])
        self.assertEqual('LOCAL_DECISION_APPLIED',result['status'])
        for table in ('credentials','persons','credential_persons','pairwise_subjects','biometric_attempts','consent_retention_runs'):
            self.assertEqual(before[table],self.sql('backup','SELECT * FROM '+table+' ORDER BY 1'),table)
        for table in ('profiles','requests','federation_requests','events','security_codes',
                      'challenges','activation_proposals','operator_events','credential_consents'):
            self.assertEqual([(0,)],self.sql('backup','SELECT count(*) FROM '+table+' WHERE credential=ANY(%s)',(ids,)),table)
        self.assertEqual([r for r in before['profiles'] if r[0]==other],self.sql('backup','SELECT * FROM profiles'))
        self.assertEqual(2,len(self.sql('backup','SELECT * FROM erasure_subjects')))
        validate_journal(self.sql('backup','SELECT * FROM erasure_runs')[0])
        self.assertEqual('ALREADY_APPLIED',self.erasure_apply(config,ledger)['status'])
        self.assertEqual([(1,)],self.sql('backup','SELECT count(*) FROM erasure_runs'))
        _,_,value=self.rights_export(config['case'],vault=None)
        self.assertEqual([],value['records']['profiles'])
        self.assertEqual(1,len(value['records']['erasure_runs']))
        self.assertNotIn(other,json.dumps(value))
        from audit_archive import export_snapshot,postgres_snapshot,verify
        archive=self.root/('erasure-archive-'+secrets.token_hex(8))
        exported=export_snapshot(postgres_snapshot(self.dsns['auditor'],local_test=True),archive,'postgresql','a'*40)
        self.assertEqual('VERIFIED',verify(archive,exported['manifestSha256'])['state'])
        self.assertEqual(5,json.loads((archive/'manifest.json').read_bytes())['format'])
        records=[json.loads(line) for line in (archive/'erasure_runs.jsonl').read_text().splitlines()]
        self.assertEqual(1,len(records));validate_journal(records[0])
        self.assertEqual(result['journalId'],records[0][0])
        self.assertCountEqual(ids,[json.loads(line)[0] for line in (archive/'erasure_subjects.jsonl').read_text().splitlines()])

    def test_erasure_scope_stale_plan_roles_and_journal_failure_leave_data_unchanged(self):
        from postgres_subject_access import COLUMNS
        from subject_erasure import postgres_case
        from test_subject_erasure import fixture_ledger
        config,ledger,other=self.erasure_fixture()
        before={t:self.sql('backup','SELECT * FROM '+t+' ORDER BY 1') for t in COLUMNS}
        for ids in ([self.ident],config['case']['credentials']+[other],['f'*64]):
            changed=config|{'case':config['case']|{'credentials':ids}}
            with self.assertRaises(ValueError):self.erasure_plan(changed)
        for role in self.dsns:
            with self.subTest(role=role),self.assertRaises(ValueError):
                postgres_case(self.dsns[role],config,apply=True,expected='0'*64,ledger_value=ledger,local_test=True)
            for table in ('erasure_runs','erasure_subjects'):
                with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):self.sql(role,'DELETE FROM '+table)
        plan=self.erasure_plan(config)
        with self.psycopg.connect(DSN) as db:
            db.execute("UPDATE openid.profiles SET sealed=sealed||' ' WHERE credential=%s",(self.ident,))
        with self.assertRaisesRegex(ValueError,'plan changed'):self.erasure_apply(config,ledger,plan['planSHA256'])
        with self.psycopg.connect(DSN) as db:
            db.execute('UPDATE openid.profiles SET sealed=%s WHERE credential=%s',
                (next(row[3] for row in before['profiles'] if row[0]==self.ident),self.ident))
        with self.assertRaisesRegex(ValueError,'omits'):
            self.erasure_apply(config,fixture_ledger(reviewed_at=int(time.time())))
        with self.psycopg.connect(DSN) as db:
            db.execute("""CREATE FUNCTION openid.synthetic_erasure_failure() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'synthetic journal failure'; END $$""")
            db.execute('CREATE TRIGGER synthetic_erasure_failure BEFORE INSERT ON openid.erasure_runs FOR EACH ROW EXECUTE FUNCTION openid.synthetic_erasure_failure()')
        try:
            with self.assertRaises(self.psycopg.Error):self.erasure_apply(config,ledger)
            self.assertEqual(before,{t:self.sql('backup','SELECT * FROM '+t+' ORDER BY 1') for t in COLUMNS})
        finally:
            with self.psycopg.connect(DSN) as db:
                db.execute('DROP TRIGGER synthetic_erasure_failure ON openid.erasure_runs')
                db.execute('DROP FUNCTION openid.synthetic_erasure_failure()')

    def test_erasure_replays_old_copy_and_rejects_ledger_missing_recorded_decision(self):
        from cluster_recovery import backup,restore
        from erasure_policy import write_ledger
        from test_erasure_helpers import empty_ledger
        config,ledger,other=self.erasure_fixture()
        old=self.root/('before-erasure-'+secrets.token_hex(8))
        backup(self.dsns['backup'],old,local_test=True)
        path=self.root/('erasure-ledger-'+secrets.token_hex(8)+'.json');anchor=write_ledger(path,ledger)
        self.erasure_apply(config,ledger)
        after=self.root/('after-erasure-'+secrets.token_hex(8))
        backup(self.dsns['backup'],after,local_test=True)
        for source in (old,after):
            target=self.restore_target()
            result=restore(DSN,source,target,self.a.vault,local_test=True,
                erasure_ledger=path,erasure_ledger_sha256=anchor)
            self.assertEqual(1,result['erasureDecisionsChecked']);self.assertEqual(anchor,result['erasureLedgerSHA256'])
            with self.psycopg.connect(DSN) as admin:
                self.assertFalse(admin.execute('SELECT datallowconn FROM pg_database WHERE datname=%s',(target,)).fetchone()[0])
            with self.psycopg.connect(self.restored_database(target)) as db:
                self.assertEqual([(other,)],db.execute('SELECT credential FROM openid.profiles').fetchall())
                self.assertEqual([('REVOKED',)],db.execute('SELECT DISTINCT state FROM openid.credentials').fetchall())
                self.assertEqual(2,db.execute('SELECT count(*) FROM openid.erasure_subjects').fetchone()[0])
                self.assertEqual(1,db.execute('SELECT count(*) FROM openid.erasure_runs').fetchone()[0])
        empty=self.root/('forgotten-ledger-'+secrets.token_hex(8)+'.json');stale=empty_ledger(empty)
        target=self.restore_target()
        with self.assertRaisesRegex(ValueError,'omits'):
            restore(DSN,after,target,self.a.vault,local_test=True,erasure_ledger=empty,erasure_ledger_sha256=stale)
        with self.psycopg.connect(DSN) as admin:
            self.assertFalse(admin.execute('SELECT datallowconn FROM pg_database WHERE datname=%s',(target,)).fetchone()[0])
        with self.psycopg.connect(self.restored_database(target)) as db:
            self.assertEqual(0,db.execute('SELECT count(*) FROM openid.credentials').fetchone()[0])
            self.assertEqual(0,db.execute('SELECT count(*) FROM openid.erasure_runs').fetchone()[0])

    def test_erased_receipt_only_key_cannot_register_even_from_copy_predating_its_receipt(self):
        from cluster_recovery import backup,restore
        from erasure_policy import write_ledger
        from test_subject_erasure import fixture_decision,fixture_ledger
        from psycopg.conninfo import conninfo_to_dict,make_conninfo
        old=self.root/('before-receipt-'+secrets.token_hex(8));backup(self.dsns['backup'],old,local_test=True)
        receipt,_=self.enrollment_receipt(key=3)
        ident=hashlib.sha256(base64.b64decode(self.keys[3]['publicKey'])).hexdigest()
        row=self.sql('backup','SELECT * FROM enrollment_consents WHERE id=%s',(receipt,))[0]
        config=fixture_decision([ident],at=int(time.time())-1);ledger=fixture_ledger(config,reviewed_at=int(time.time()))
        self.erasure_apply(config,ledger)
        with self.assertRaisesRegex(ValueError,'retired'):self.enrollment_receipt(key=3)
        with self.assertRaisesRegex(ValueError,'retired'):self.enroller.enroll(self.keys[3]['publicKey'],document())
        path=self.root/('receipt-ledger-'+secrets.token_hex(8)+'.json');anchor=write_ledger(path,ledger)
        target=self.restore_target()
        restore(DSN,old,target,self.a.vault,local_test=True,erasure_ledger=path,erasure_ledger_sha256=anchor)
        admin_dsn=self.restored_database(target,grant=True)
        with self.psycopg.connect(admin_dsn) as db:
            # Remove the independent quarantine only in this synthetic database;
            # the persistent rights block must still reject both entry paths.
            db.execute('DELETE FROM openid.enrollment_quarantine')
            self.assertEqual([(ident,)],db.execute('SELECT credential FROM openid.erasure_subjects').fetchall())
        enroller=make_conninfo(**(conninfo_to_dict(self.dsns['enroller'])|{'dbname':target}))
        with self.assertRaisesRegex(self.psycopg.Error,'key retired'):
            with self.psycopg.connect(enroller) as db:
                db.execute('INSERT INTO openid.credentials VALUES(%s,%s,%s,%s,NULL,NULL,%s)',
                    (ident,self.keys[3]['publicKey'],'PENDING_REVIEW',int(time.time()),secrets.token_hex(32)))
        with self.assertRaisesRegex(self.psycopg.Error,'key retired'):
            with self.psycopg.connect(enroller) as db:
                db.execute('INSERT INTO openid.enrollment_consents VALUES(%s,%s,%s,%s,%s,%s)',row)
        self.assertEqual([(0,)],self.sql('backup','SELECT count(*) FROM enrollment_consents WHERE subject=%s',(ident,)))

    def test_rights_case_read_only_role_real_transit_own_history_and_choices(self):
        from postgres_subject_access import COLUMNS
        case,receipt,other,other_receipt=self.rights_fixture()
        before={t:self.sql('backup','SELECT * FROM '+t+' ORDER BY 1') for t in COLUMNS}
        target,result,value=self.rights_export(case)
        self.assertEqual(before,{t:self.sql('backup','SELECT * FROM '+t+' ORDER BY 1') for t in COLUMNS})
        raw=(target/'case.json').read_bytes();data=value['records']
        self.assertEqual(hashlib.sha256(raw).hexdigest(),result['sha256'])
        self.assertEqual(0o600,(target/'case.json').stat().st_mode&0o777)
        self.assertEqual(0o700,target.stat().st_mode&0o777)
        self.assertEqual([],value['credentialsWithoutRetainedPersonLink'])
        self.assertEqual({'ALICE SYNTHETIC'},{r['data']['displayName'] for r in data['profiles']})
        self.assertTrue(all(r['data']['portraitJpeg'] for r in data['profiles']))
        self.assertEqual('synthetic-pairwise',data['pairwise_subjects'][0]['subject'])
        self.assertEqual('SYNTHETIC AGREEMENT',data['federation_requests'][0]['sign_message'])
        self.assertEqual(1,len(data['biometric_attempts']))
        second=next(ident for ident in case['credentials'] if ident!=self.ident)
        self.assertCountEqual([(self.ident,'REGISTRY_CHECK_STARTED'),(self.ident,'REGISTRY_CHECKED'),(self.ident,'ACTIVATION_REQUESTED'),
                               (self.ident,'ACTIVATION_APPROVED'),(second,'REVOKED'),(self.ident,'ACTIVATED')],
            [(r['credential'],r['kind']) for r in data['operator_events']])
        self.assertTrue(all(r['time'].endswith('+00:00') for r in data['operator_events']))
        self.assertTrue(data['enrollment_consents'][0]['recordedAcceptance']['biometricsAccepted'])
        self.assertEqual([receipt],data['consent_retention_runs'][0]['protectedReceipts'])
        self.assertEqual('HANDLER_REVIEW_REQUIRED',value['status'])
        self.assertEqual(10,value['databaseSchema'])
        self.assertEqual('test_bob',data['approval_intents'][0]['approver'])
        self.assertEqual('test_continuity',data['approval_intents'][0]['completed_by'])
        self.assertEqual(1,len(data['notice_outbox']))
        self.assertEqual(1,len(data['intent_revocations']))
        self.assertEqual(1,len(data['external_revocations']))
        self.assertNotIn('sealed',data['revocation_codes'][0])
        for forbidden in ('BOB PRIVATE',other,other_receipt,'SECRET_', 'synthetic-assertion-already-checked-by-native'):
            self.assertNotIn(forbidden,raw.decode())
        self.assertNotIn('payload',data['challenges'][0])
        for query in ('DELETE FROM credentials','SELECT revoke_all_after_restore()'):
            with self.assertRaises(self.psycopg.Error):self.sql('backup',query)

    def test_rights_case_rejects_other_person_missing_related_or_unknown_key(self):
        from postgres_subject_access import export_case
        case,_,other,_=self.rights_fixture()
        for ids in ([self.ident],case['credentials']+[other],['f'*64]):
            target=self.root/('rejected-rights-'+secrets.token_hex(8))
            with self.subTest(ids=ids),self.assertRaises(ValueError):
                export_case(self.dsns['backup'],target,case|{'credentials':ids},'f'*40,vault=self.a.vault,local_test=True)
            self.assertFalse(target.exists())

    def test_rights_case_retains_purged_person_links_and_flags_receipt_only_key(self):
        from postgres_subject_access import export_case
        case,_,other,_=self.rights_fixture()
        with self.psycopg.connect(DSN) as db:
            db.execute('DELETE FROM openid.profiles WHERE credential=ANY(%s)',(case['credentials'],))
        _,_,value=self.rights_export(case)
        self.assertEqual([],value['credentialsWithoutRetainedPersonLink'])
        self.assertEqual([],value['records']['profiles'])
        self.assertEqual(set(case['credentials']),{r['credential'] for r in value['records']['credential_persons']})
        for ids in ([self.ident],case['credentials']+[other]):
            destination=self.root/('purged-rejected-'+secrets.token_hex(8))
            with self.assertRaises(ValueError):
                export_case(self.dsns['backup'],destination,case|{'credentials':ids},'f'*40,vault=None,local_test=True)
            self.assertFalse(destination.exists())
        receipt,_=self.enrollment_receipt(key=3)
        ident=hashlib.sha256(base64.b64decode(self.keys[3]['publicKey'])).hexdigest()
        _,_,value=self.rights_export(case|{'credentials':[ident]},vault=None)
        self.assertEqual([],value['records']['profiles'])
        self.assertEqual([ident],value['credentialsWithoutRetainedPersonLink'])
        self.assertEqual(receipt,value['records']['enrollment_consents'][0]['id'])

    def test_retained_person_binding_rejects_service_writes_and_rolls_back_failed_profile(self):
        links=self.sql('backup','SELECT * FROM credential_persons ORDER BY credential')
        for role in self.dsns:
            self.assertEqual(role=='backup',self.sql(role,
                "SELECT has_table_privilege(current_user,'openid.credential_persons','SELECT')")[0][0])
            for statement in ('DELETE FROM credential_persons','UPDATE credential_persons SET person=person',
                              'INSERT INTO credential_persons VALUES(%s,%s)'):
                args=(self.ident,links[0][1]) if '%s' in statement else ()
                with self.subTest(role=role,statement=statement),self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                    self.sql(role,statement,args)
        ident=hashlib.sha256(base64.b64decode(self.keys[4]['publicKey'])).hexdigest()
        self.sql('enroller','INSERT INTO credentials VALUES(%s,%s,%s,%s,NULL,NULL,%s)',
            (ident,self.keys[4]['publicKey'],'PENDING_REVIEW',int(time.time()),secrets.token_hex(32)))
        profile=self.sql('backup','SELECT * FROM profiles WHERE credential=%s',(self.ident,))[0]
        # The BEFORE trigger runs, then duplicate profile-version validation fails.
        with self.assertRaises(self.psycopg.errors.UniqueViolation):
            self.sql('enroller','INSERT INTO profiles VALUES(%s,%s,%s,%s,%s,%s)',(ident,*profile[1:]))
        self.assertEqual(links,self.sql('backup','SELECT * FROM credential_persons ORDER BY credential'))
        with self.assertRaises(self.psycopg.Error):
            with self.psycopg.connect(DSN) as db:
                db.execute('UPDATE openid.profiles SET credential=%s WHERE credential=%s',(ident,self.ident))
        with self.assertRaises(self.psycopg.errors.ForeignKeyViolation):
            with self.psycopg.connect(DSN) as db:
                db.execute('DELETE FROM openid.credential_persons WHERE credential=%s',(self.ident,))
        other=self.enroller.enroll(self.keys[1]['publicKey'],document(documentNumber='TEST00002'))['id']
        other_person=self.sql('backup','SELECT person FROM credential_persons WHERE credential=%s',(other,))[0][0]
        with self.assertRaises(self.psycopg.Error):
            with self.psycopg.connect(DSN) as db:
                db.execute('UPDATE openid.profiles SET person=%s WHERE credential=%s',(other_person,self.ident))
        self.assertEqual(profile[1],self.sql('backup','SELECT person FROM profiles WHERE credential=%s',(self.ident,))[0][0])

    def test_rights_case_snapshot_does_not_mix_concurrent_revocation(self):
        import postgres_subject_access as access
        from unittest.mock import patch
        case,_,_,_=self.rights_fixture();select=access.select
        before={table:self.sql('backup','SELECT id,credential,kind FROM '+table+
            ' WHERE credential=ANY(%s) ORDER BY id',(case['credentials'],))
            for table in ('events','operator_events')}
        # Activating this key already revoked the other registration. Preserve
        # that earlier history while excluding the new concurrent revocation.
        self.assertTrue(any(kind=='REVOKED' and ident!=self.ident for _,ident,kind in before['events']))
        def revoke_after_credentials(db,table,*args):
            self.assertEqual('on',db.execute('SHOW transaction_read_only').fetchone()[0])
            self.assertEqual('openid-subject-access',db.execute('SHOW application_name').fetchone()[0])
            result=select(db,table,*args)
            if table=='credentials':self.sql('revoker','SELECT revoke_credential(%s)',(self.ident,))
            return result
        with patch.object(access,'select',side_effect=revoke_after_credentials):
            _,_,value=self.rights_export(case)
        self.assertEqual('ACTIVE',next(r['state'] for r in value['records']['credentials'] if r['id']==self.ident))
        for table,rows in before.items():
            self.assertEqual(rows,[(r['id'],r['credential'],r['kind']) for r in value['records'][table]])
        self.assertEqual('REVOKED',self.sql('backup','SELECT state FROM credentials WHERE id=%s',(self.ident,))[0][0])

    def test_rights_case_unknown_schema_row_filters_or_write_roles_fail_closed(self):
        import postgres_subject_access as access
        case,_,_,_=self.rights_fixture()
        changes=[('CREATE TABLE openid.unmapped_rights(data text)','DROP TABLE openid.unmapped_rights'),
            ('ALTER TABLE openid.credentials ADD COLUMN unmapped text','ALTER TABLE openid.credentials DROP COLUMN unmapped'),
            ('CREATE VIEW openid.unmapped_rights AS SELECT id FROM openid.credentials','DROP VIEW openid.unmapped_rights'),
            ('ALTER TABLE openid.credentials ENABLE ROW LEVEL SECURITY','ALTER TABLE openid.credentials DISABLE ROW LEVEL SECURITY'),
            ('GRANT UPDATE(state) ON openid.credentials TO test_backup','REVOKE UPDATE(state) ON openid.credentials FROM test_backup')]
        for change,undo in changes:
            with self.psycopg.connect(DSN) as db:db.execute(change)
            try:
                with self.subTest(change=change),self.assertRaises(ValueError):self.rights_export(case)
            finally:
                with self.psycopg.connect(DSN) as db:db.execute(undo)
        for role in ('enroller','wallet','maintenance','auditor'):
            target=self.root/('wrong-reader-'+secrets.token_hex(8))
            with self.subTest(role=role),self.assertRaises((ValueError,self.psycopg.Error)):
                access.export_case(self.dsns[role],target,case,'f'*40,vault=self.a.vault,local_test=True)
            self.assertFalse(target.exists())

    def test_rights_case_limits_decryption_failure_and_cli_leave_no_output(self):
        import postgres_subject_access as access
        from transit import TransitVault,VaultUnavailable
        from unittest.mock import patch
        case,_,_,_=self.rights_fixture()
        for field,value in (('MAX_ROWS',1),('MAX_BYTES',1),('DEADLINE',0)):
            target=self.root/('bounded-rights-'+secrets.token_hex(8))
            with patch.object(access,field,value),self.assertRaises((ValueError,TimeoutError)):
                access.export_case(self.dsns['backup'],target,case,'f'*40,vault=self.a.vault,local_test=True)
            self.assertFalse(target.exists())
        with self.assertRaises(ValueError):self.rights_export(case,max_bytes=1)
        with self.assertRaises(VaultUnavailable):
            self.rights_export(case,vault=TransitVault(self.address,self.token_files['enroller'],local_test=True))
        with self.psycopg.connect(DSN) as db:
            # A malformed audit row exercises the read bound without bypassing
            # the credential trigger or rewriting an approved activation decision.
            db.execute('INSERT INTO openid.events(credential,kind,time) VALUES(%s,%s,%s)',
                (self.ident,'X'*(access.MAX_BYTES+1),int(time.time())))
        target=self.root/('large-rights-'+secrets.token_hex(8))
        with self.assertRaisesRegex(ValueError,'oversized register row'):
            access.export_case(self.dsns['backup'],target,case,'f'*40,vault=self.a.vault,local_test=True)
        self.assertFalse(target.exists())
        # Deliberately invalid config must not echo even a synthetic secret.
        config=self.root/'rights-cli.json';config.write_text('{"PRIVATE_SECRET":"SYNTHETIC"}');config.chmod(0o600)
        selection=self.root/'rights-case.json';selection.write_text(json.dumps(case));selection.chmod(0o600)
        result=subprocess.run([sys.executable,str(Path(access.__file__)),'--config',str(config),'--case',str(selection),
            '--destination',str(target),'--revision','f'*40],capture_output=True,timeout=10)
        self.assertEqual(2,result.returncode);self.assertEqual(b'',result.stdout)
        self.assertEqual(b'Private case extraction failed; no sensitive details logged.\n',result.stderr)
        self.assertFalse(target.exists())

    def test_consent_is_key_bound_withdrawal_is_permanent_and_roles_cannot_rewrite_evidence(self):
        receipt,request=self.enrollment_receipt()
        self.enroller.require_acceptance(receipt,self.keys[2]['publicKey'])
        for role in ('enroller','wallet','registry','auditor','maintenance'):
            for query in ("UPDATE enrollment_consents SET proof='forged'",'DELETE FROM enrollment_consents',
                          "UPDATE enrollment_policies SET record='{}'",'DELETE FROM credential_consents'):
                with self.subTest(role=role,query=query),self.assertRaises(self.psycopg.Error):self.sql(role,query)
        self.enroller.withdraw_acceptance(request);self.enroller.withdraw_acceptance(request)
        with self.assertRaises(ValueError):self.enroller.enroll(self.keys[2]['publicKey'],document(),acceptance_receipt=receipt)
        with self.assertRaises(self.psycopg.Error):self.sql('enroller','UPDATE enrollment_consents SET withdrawn=NULL')
        self.assertEqual([],self.sql('enroller','SELECT * FROM credential_consents'))

    def test_concurrent_consent_binding_and_backup_restore_preserve_evidence(self):
        from cluster_recovery import backup
        from test_erasure_helpers import postgres_restore as restore
        from postgres import PostgresWallet
        from psycopg.conninfo import conninfo_to_dict,make_conninfo
        from wallet import EnrollmentQuarantine
        receipt,request=self.enrollment_receipt()
        other=self.store('enroller')
        def enroll(store):
            try:return store.enroll(self.keys[2]['publicKey'],document(),acceptance_receipt=receipt)['id']
            except Exception as error:
                from postgres import RegistryUnavailable
                if not isinstance(error,(ValueError,RegistryUnavailable)):raise
                return None
        with ThreadPoolExecutor(2) as pool:results=list(pool.map(enroll,(self.enroller,other)))
        self.assertEqual(1,sum(result is not None for result in results))
        pending,pending_request=self.enrollment_receipt(key=3)
        self.enroller.withdraw_acceptance(request)
        from consent_retention import postgres_maintain,validate_journal
        from test_consent_retention import POLICY
        postgres_maintain(self.dsns['maintenance'],POLICY,apply=True,local_test=True)
        destination=self.root/('consent-backup-'+secrets.token_hex(8))
        backup(self.dsns['backup'],destination,local_test=True)
        metadata=json.loads((destination/'manifest.json').read_text())
        self.assertEqual(2,metadata['tables']['enrollment_consents']['rows'])
        self.assertEqual(1,metadata['tables']['credential_consents']['rows'])
        self.assertEqual(1,metadata['tables']['consent_retention_runs']['rows'])
        target=self.restore_target();restore(DSN,destination,target,self.a.vault,local_test=True)
        with self.psycopg.connect(DSN) as admin:
            self.assertFalse(admin.execute('SELECT datallowconn FROM pg_database WHERE datname=%s',(target,)).fetchone()[0])
        admin_dsn=self.restored_database(target,grant=True)
        with self.psycopg.connect(admin_dsn) as admin:
            rows=admin.execute('SELECT * FROM openid.consent_retention_runs').fetchall()
            self.assertEqual(1,len(rows));validate_journal(rows[0])
        restored=PostgresWallet(make_conninfo(**(conninfo_to_dict(self.dsns['enroller'])|{'dbname':target})),
            self.enroller.origin,self.enroller.vault,local_test=True);self.addCleanup(restored.close)
        with restored.transaction() as db:
            self.assertIsNotNone(db.execute('SELECT withdrawn FROM enrollment_consents WHERE id=?',(receipt,)).fetchone()[0])
        with self.assertRaises(EnrollmentQuarantine):restored.require_acceptance(pending,self.keys[3]['publicKey'])

    def test_same_login_cannot_approve_even_with_both_roles(self):
        self.registry_binding()
        proposal=self.sql('carol','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-test-002',24))[0][0]
        with self.assertRaises(self.psycopg.Error):self.sql('carol','SELECT approve_activation(%s)',(proposal,))

    def consent_retention_fixture(self):
        from enrollment_policy import canonical
        from test_enrollment_policy import fixture_policy
        from test_consent_retention import POLICY,ident,DAY
        now=int(time.time());notice=fixture_policy()
        notice['notice'].update(notBefore=now-90*DAY,notAfter=now-DAY)
        digest=hashlib.sha256(canonical(notice['notice'])).hexdigest()
        with self.psycopg.connect(DSN) as db:
            # Only the disposable fixture's owner may simulate elapsed history.
            # The INSERT guard still requires a freshly pending credential.
            db.execute('SET LOCAL ROLE openid_owner')
            db.execute('INSERT INTO openid.enrollment_policies VALUES(%s,%s)',(digest,canonical(notice).decode()))
            for number,accepted,withdrawn in ((1,now-9*DAY,None),(2,now-6*DAY,None),
                    (3,now-9*DAY,now-DAY),(4,now-9*DAY,None),(5,now-60,None)):
                db.execute('INSERT INTO openid.enrollment_consents VALUES(%s,%s,%s,%s,%s,%s)',
                    (ident(number),'a'*64,digest,accepted,'SYNTHETIC_PROOF',withdrawn))
            person, verified, doc_expiry = db.execute(
                'SELECT person,verified,document_expires FROM openid.profiles WHERE credential=%s',
                (self.ident,)).fetchone()
            profile = document().profile()
            for number,state,expiry,event in ((10,'REVOKED',now-10*DAY,now-40*DAY),
                    (11,'ACTIVE',now+DAY,now-40*DAY),(12,'ACTIVE',now-6*DAY,now-40*DAY),
                    (13,'PENDING_REVIEW',None,now-40*DAY),(14,'REVOKED',now-10*DAY,now-DAY)):
                who=ident(number)
                db.execute('INSERT INTO openid.credentials VALUES(%s,%s,%s,%s,%s,%s,%s)',
                    (who,'SYNTHETIC_KEY_'+who,'PENDING_REVIEW',now,None,None,who))
                if state == 'ACTIVE':
                    sealed = self.enroller.vault.crypt('seal', who, person, profile)
                    db.execute('INSERT INTO openid.profiles VALUES(%s,%s,%s,%s,%s,%s)',
                               (who,person,who,json.dumps(sealed),verified,doc_expiry))
                    db.execute('''INSERT INTO openid.passport_evidence
                        SELECT %s,policy,signer_key,anchor_key,cms_digest,cms_signature,signer_signature,anchor_signature
                        FROM openid.passport_evidence WHERE credential=%s''', (who,self.ident))
                db.execute('UPDATE openid.credentials SET state=%s,created=%s,expires=%s,decision=%s WHERE id=%s',
                    (state,now-40*DAY,expiry,'SYNTHETIC_REVIEW',who))
                db.execute('INSERT INTO openid.enrollment_consents VALUES(%s,%s,%s,%s,%s,NULL)',
                    (who,who,digest,now-40*DAY,'SYNTHETIC_PROOF'))
                db.execute('INSERT INTO openid.credential_consents VALUES(%s,%s)',(who,who))
                db.execute('INSERT INTO openid.events(credential,kind,time) VALUES(%s,%s,%s)',(who,'SYNTHETIC_EVENT',event))
            for expiry in (now-DAY,now+DAY):
                orphan=fixture_policy();orphan['notice']['notAfter']=expiry
                orphan_digest=hashlib.sha256(canonical(orphan['notice'])).hexdigest()
                db.execute('INSERT INTO openid.enrollment_policies VALUES(%s,%s)',(orphan_digest,canonical(orphan).decode()))
        return POLICY|{'protectedReceipts':[ident(4)]}

    def test_consent_retention_plan_apply_roles_and_exact_journal(self):
        from consent_retention import postgres_maintain,validate_journal
        from enrollment_policy import canonical
        from test_consent_retention import ident
        config=self.consent_retention_fixture()
        def run(**kw):return postgres_maintain(self.dsns['maintenance'],config,local_test=True,**kw)
        protected={t:self.sql('backup','SELECT * FROM '+t+' ORDER BY 1') for t in ('credentials','events','profiles')}
        expected={'credential_consents':2,'enrollment_consents':3,'enrollment_policies':1}
        self.assertEqual(expected,run()['selected'])
        self.assertEqual([],self.sql('maintenance','SELECT * FROM consent_retention_runs'))
        self.assertEqual(10,len(self.sql('backup','SELECT id FROM enrollment_consents')))
        for query in ('SELECT proof FROM enrollment_consents','DELETE FROM credential_consents',
                      'DELETE FROM consent_retention_runs',"UPDATE consent_retention_runs SET policy='{}'"):
            with self.subTest(query=query),self.assertRaises(self.psycopg.Error):self.sql('maintenance',query)
        first=run(apply=True,batch=1);self.assertTrue(first['moreEligible'])
        self.assertEqual(1,first['selected']['enrollment_consents'])
        second=run(apply=True);self.assertEqual(2,second['selected']['enrollment_consents'])
        self.assertEqual({ident(n) for n in (2,3,4,5,11,12,14)},
            {r[0] for r in self.sql('backup','SELECT id FROM enrollment_consents')})
        self.assertEqual(protected,{t:self.sql('backup','SELECT * FROM '+t+' ORDER BY 1') for t in protected})
        for row in self.sql('maintenance','SELECT * FROM consent_retention_runs ORDER BY id'):
            validate_journal(row);self.assertEqual(canonical(config).decode(),row[2])
        self.assertEqual(0,run(apply=True)['selected']['enrollment_consents'])
        self.assertEqual(2,len(self.sql('backup','SELECT * FROM enrollment_policies')))

    def test_consent_retention_database_rejects_invalid_policy_and_rolls_back_journal_failure(self):
        from consent_retention import postgres_maintain
        from enrollment_policy import canonical
        config=self.consent_retention_fixture()
        invalid=[config|{'regime':'digg'},config|{'regime':None},config|{'boundDays':True},
            config|{'protectedReceipts':[None]},config|{'protectedReceipts':config['protectedReceipts']*2},
            config|{'extra':1}]
        for value in invalid:
            with self.subTest(value=value),self.assertRaises(self.psycopg.Error):
                self.sql('maintenance','SELECT retain_consent_evidence(%s,true,100)',(canonical(value).decode(),))
        for raw in (json.dumps(config),canonical(config).decode().replace('"version":1','"version":1,"version":1')):
            with self.assertRaises(self.psycopg.Error):
                self.sql('maintenance','SELECT retain_consent_evidence(%s,true,100)',(raw,))
        before=self.sql('backup','SELECT * FROM enrollment_consents ORDER BY id')
        with self.psycopg.connect(DSN) as db:
            db.execute('ALTER TABLE openid.consent_retention_runs ADD CONSTRAINT synthetic_journal_failure CHECK(id<0)')
        try:
            with self.assertRaises(self.psycopg.Error):
                postgres_maintain(self.dsns['maintenance'],config,apply=True,local_test=True)
        finally:
            with self.psycopg.connect(DSN) as db:
                db.execute('ALTER TABLE openid.consent_retention_runs DROP CONSTRAINT synthetic_journal_failure')
        self.assertEqual(before,self.sql('backup','SELECT * FROM enrollment_consents ORDER BY id'))
        self.assertEqual([],self.sql('maintenance','SELECT * FROM consent_retention_runs'))

    def test_consent_retention_concurrent_batches_do_not_double_delete(self):
        from consent_retention import postgres_maintain
        config=self.consent_retention_fixture()
        with ThreadPoolExecutor(2) as pool:
            results=list(pool.map(lambda _:postgres_maintain(self.dsns['maintenance'],config,apply=True,local_test=True),range(2)))
        self.assertEqual(3,sum(r['selected']['enrollment_consents'] for r in results))
        self.assertEqual(2,len(self.sql('maintenance','SELECT * FROM consent_retention_runs')))

    def test_consent_retention_rechecks_a_revocation_committed_while_waiting(self):
        from consent_retention import postgres_maintain
        from test_consent_retention import ident
        config=self.consent_retention_fixture()
        with self.psycopg.connect(DSN) as revocation,ThreadPoolExecutor(1) as pool:
            revocation.execute('SELECT id FROM openid.credentials WHERE id=%s FOR UPDATE',(ident(10),))
            blocker=revocation.info.backend_pid
            future=pool.submit(postgres_maintain,self.dsns['maintenance'],config,apply=True,local_test=True)
            try:
                end=time.monotonic()+2
                with self.psycopg.connect(DSN,autocommit=True) as observer:
                    while time.monotonic()<end:
                        if observer.execute('SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE %s=ANY(pg_blocking_pids(pid)))',(blocker,)).fetchone()[0]:break
                        time.sleep(.02)
                    else:self.fail('retention did not lock the credential against concurrent revocation')
                revocation.execute('INSERT INTO openid.events(credential,kind,time) VALUES(%s,%s,%s)',
                    (ident(10),'REVOKED',int(time.time())))
            finally:revocation.commit()
            self.assertEqual(2,future.result(timeout=5)['selected']['enrollment_consents'])
        self.assertEqual([(ident(10),)],self.sql('backup','SELECT id FROM enrollment_consents WHERE id=%s',(ident(10),)))

    def test_service_and_auditor_cannot_activate_or_modify_profile(self):
        queries=[("UPDATE credentials SET state='ACTIVE' WHERE id=%s",(self.ident,)),
            ('SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-forged-01',24)),
            ("UPDATE profiles SET sealed='{}' WHERE credential=%s",(self.ident,)),
            ('DELETE FROM operator_events',())]
        for role in ('enroller','wallet','registry','auditor','maintenance'):
            for query,args in queries:
                if role=='maintenance' and query.startswith('UPDATE profiles'):continue
                with self.subTest(role=role,query=query),self.assertRaises(self.psycopg.Error):self.sql(role,query,args)
        with self.assertRaises(ValueError):self.a.activate(self.ident,'REVIEW-forged-02')

    def test_function_privileges_match_actual_roles(self):
        allowed={'request_activation(text,text,integer)':{'alice','carol'},'approve_activation(text)':{'bob','carol'},
            'record_profile_person()':set(),
            'invalidate_registry_binding(text,text,text,text)':{'registry'},
            'record_registry_binding(text,text,text,text,text,text,text,bigint,bigint,text,text)':{'registry'},
            'revoke_credential(text)':{'revoker','continuity'},'revoke_all_after_restore()':set(),
            'activation_context(text)':set(),'activation_snapshot(text)':{'continuity'},
            'complete_activation(text,text,text[])':{'continuity'},
            'confirm_external_revocation(text,text)':{'continuity'},
            'confirm_intent_revocation(text,text,text)':{'continuity'},
            'stage_revocation_contact(text,text,text,text)':{'contact'},
            'bind_revocation_contact(text,text,text)':{'contact'},
            'purge_expired(integer,integer,integer)':{'maintenance'},
            'retain_consent_evidence(text,boolean,integer)':{'maintenance'},
            'reserve_biometric_attempt(text)':{'enroller'},'security_code_status(text)':{'wallet'},
            'check_security_code(text,text)':{'wallet'},'set_security_code(text,text,text)':{'wallet'}}
        for function,users in allowed.items():
            for role in self.dsns:
                with self.subTest(function=function,role=role):
                    self.assertEqual(role in users,self.sql(role,'SELECT has_function_privilege(current_user,%s,%s)',
                        ('openid.'+function,'EXECUTE'))[0][0])

    def test_signed_text_code_level_and_federation_binding_are_shared_and_immutable(self):
        from wallet import SecurityCodeError
        self.activate()
        with self.assertRaises(SecurityCodeError) as weak:
            self.a.execute(self.signed('set-pin',newPin='123456'))
        self.assertEqual('PIN_WEAK',weak.exception.code)
        self.a.execute(self.signed('set-pin',newPin='482917'))
        r=self.a.federation_start('_shared_signing','https://rp.example.test','SYNTHETIC document 42','pin')
        inspected=self.b.execute(self.signed('inspect',r['id'],store=self.b))['requests'][0]
        self.assertEqual(('SYNTHETIC document 42','pin'),(inspected['signMessage'],inspected['verification']))
        with self.assertRaises(ValueError):self.a.challenge({'credentialId':self.ident,'action':'approve','requestId':r['id']})
        for field,value in (('sign_message','different text'),('level',None),('binding','other'),('audience','https://other.invalid')):
            with self.subTest(field=field),self.assertRaises(self.psycopg.Error):
                self.sql('wallet','UPDATE federation_requests SET '+field+'=%s WHERE id=%s',(value,r['id']))
        with self.assertRaises(SecurityCodeError) as wrong:
            self.b.execute(self.signed('sign',r['id'],store=self.b,pin='482918'))
        self.assertEqual(('PIN_INCORRECT',4),(wrong.exception.code,wrong.exception.remaining))
        self.a.execute(self.signed('sign',r['id'],pin='482917'))
        result=self.b.federation_result('consume',r['id'],r['secret'],'_shared_signing','https://rp.example.test')
        self.assertEqual('pin',result['verification'])
        self.assertEqual(hashlib.sha256(b'SYNTHETIC document 42').hexdigest(),result['signMessageSha256'])
        with self.assertRaises(ValueError):self.a.federation_result('consume',r['id'],r['secret'],'_shared_signing','https://rp.example.test')

    def test_parallel_wrong_codes_lock_once_and_service_role_cannot_read_or_reset_verifiers(self):
        from wallet import SecurityCodeError
        self.activate();self.a.execute(self.signed('set-pin',newPin='482917'))
        r=self.a.federation_start('_pin_lock','https://rp.example.test',level='pin')
        attempts=[self.signed('approve',r['id'],pin='482918') for _ in range(10)]
        def wrong(attempt):
            try:self.b.execute(attempt);return 'unexpected approval'
            except SecurityCodeError as e:return e.code
        with ThreadPoolExecutor(max_workers=6) as pool:results=list(pool.map(wrong,attempts))
        self.assertEqual(4,results.count('PIN_INCORRECT'));self.assertEqual(6,results.count('PIN_LOCKED'))
        self.a.close();self.a=self.store('wallet')
        with self.assertRaises(SecurityCodeError) as locked:
            self.a.execute(self.signed('set-pin',pin='482917',newPin='739154'))
        self.assertEqual('PIN_LOCKED',locked.exception.code)
        for role in ('wallet','enroller','maintenance','auditor'):
            for statement in ('SELECT hash FROM security_codes','UPDATE security_codes SET failures=0,locked=0','DELETE FROM security_codes'):
                with self.subTest(role=role,statement=statement),self.assertRaises(self.psycopg.Error):self.sql(role,statement)
        self.assertEqual(0,self.a.execute(self.signed())['securityCode']['attemptsRemaining'])

    def test_database_tls_rejects_wrong_ca_and_hostname(self):
        import socket
        from psycopg.conninfo import conninfo_to_dict,make_conninfo
        from postgres import PostgresWallet,RegistryUnavailable
        configured=conninfo_to_dict(self.dsns['wallet'])
        if configured.get('sslmode')!='verify-full':self.skipTest('requires TLS-enabled database')
        with self.a.transaction() as db:
            self.assertTrue(db.execute('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone()[0])
        for change in ({'sslrootcert':str(self.root/'missing-ca')},
                       {'host':'wrong-name.invalid','hostaddr':socket.gethostbyname(configured['host'])}):
            with self.assertRaises(RegistryUnavailable):
                PostgresWallet(make_conninfo(**(configured|change)),self.a.origin,self.a.vault)

    def test_service_and_operator_logins_cannot_assume_or_grant_owner(self):
        for role in self.dsns:
            with self.subTest(role=role):
                for statement in ('SET ROLE openid_owner',
                                  'GRANT openid_owner TO CURRENT_USER WITH INHERIT TRUE, SET TRUE'):
                    with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                        self.sql(role,statement)

    def test_operator_temp_tables_cannot_shadow_privileged_registry_access(self):
        self.registry_binding()
        with self.psycopg.connect(self.dsns['alice'],options='-c search_path=openid,pg_catalog') as db:
            for name in ('credentials','profiles','activation_proposals','operator_events'):
                db.execute('CREATE TEMP TABLE '+name+'(id text)')
                db.execute('GRANT ALL ON pg_temp.'+name+' TO openid_owner')
            proposal=db.execute('SELECT openid.request_activation(%s,%s,%s)',(self.ident,'REVIEW-temp-shadow',24)).fetchone()[0]
        with self.psycopg.connect(self.dsns['bob'],options='-c search_path=openid,pg_catalog') as db:
            for name in ('credentials','profiles','persons','activation_proposals','operator_events','events'):
                db.execute('CREATE TEMP TABLE '+name+'(id text)')
                db.execute('GRANT ALL ON pg_temp.'+name+' TO openid_owner')
            intent=db.execute('SELECT openid.approve_activation(%s)',(proposal,)).fetchone()[0]
        self.controller.complete(intent)
        self.assertEqual('ACTIVE',self.b.execute(self.signed())['state'])

    def test_no_unverified_profile_or_expired_proposal(self):
        self.registry_binding()
        ident=self.enroller.enroll(self.keys[1]['publicKey'])['id']
        with self.assertRaises(self.psycopg.Error):self.sql('alice','SELECT request_activation(%s,%s,%s)',(ident,'REVIEW-no-pass',24))
        proposal=self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-expired',24))[0][0]
        with self.psycopg.connect(DSN) as db:db.execute('UPDATE openid.activation_proposals SET expires=0')
        with self.assertRaises(self.psycopg.Error):self.sql('bob','SELECT approve_activation(%s)',(proposal,))

    def test_cross_instance_challenge_and_one_winner(self):
        self.activate(); signed=self.signed()
        def attempt(_):
            try:return self.b.execute(signed)['state']=='ACTIVE'
            except ValueError:return False
        with ThreadPoolExecutor(max_workers=12) as pool:self.assertEqual(1,sum(pool.map(attempt,range(24))))

    def test_wrong_signature_consumes_challenge_across_instances(self):
        signed=self.signed(); wrong=dict(signed,signature=base64.b64encode(b'wrong').decode())
        with self.assertRaises(ValueError):self.b.execute(wrong)
        with self.assertRaises(ValueError):self.a.execute(signed)

    def test_challenge_survives_restart_and_rejects_other_origin(self):
        signed=self.signed(); self.a.close(); self.a=self.store('wallet')
        self.assertEqual('PENDING_REVIEW',self.a.execute(signed)['state'])
        other=self.store('wallet','https://other.invalid:8765'); signed=self.signed()
        with self.assertRaises(ValueError):other.execute(signed)
        with self.assertRaises(ValueError):self.a.execute(signed)

    def test_single_consumption_and_revocation_after_approval(self):
        self.activate(); r=self.a.start_request(self.ident); self.b.execute(self.signed('approve',r['id']))
        def attempt(_):
            try:return self.b.consume_result(r['id'],r['secret'])['state']=='AUTHENTICATED'
            except ValueError:return False
        with ThreadPoolExecutor(max_workers=12) as pool:self.assertEqual(1,sum(pool.map(attempt,range(24))))
        r=self.a.start_request(self.ident); self.b.execute(self.signed('approve',r['id']))
        self.sql('revoker','SELECT revoke_credential(%s)',(self.ident,))
        with self.assertRaises(ValueError):self.a.consume_result(r['id'],r['secret'])
        with self.assertRaises(self.psycopg.Error):self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-revive',24))

    def test_replacement_stable_subject_and_revocation(self):
        self.activate()
        with self.a.transaction() as db:
            person=db.execute('SELECT person FROM profiles WHERE credential=?',(self.ident,)).fetchone()[0]
            subject=self.a.federation_subject(db,'https://sp.invalid',person)
        ident=self.enroller.enroll(self.keys[1]['publicKey'],document())['id']; self.activate(ident)
        self.assertEqual('REVOKED',self.b.execute(self.signed())['state'])
        with self.b.transaction() as db:self.assertEqual(subject,self.b.federation_subject(db,'https://sp.invalid',person))

    def test_federation_ipc_shared_registry_binding_replay_and_revocation(self):
        from federation import FederationServer
        import socket
        self.activate();audience='https://localhost:8444/sp'
        path=Path(tempfile.mkdtemp(dir=self.root))/'federation.sock'
        bridge=FederationServer(path,self.a,audience);self.addCleanup(bridge.close)
        def call(operation,**data):
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                client.settimeout(5);client.connect(str(path));client.sendall(json.dumps({'operation':operation,'audience':audience,**data}).encode()+b'\n')
                with client.makefile('rb') as stream:return json.loads(stream.readline(100000))
        self.assertTrue(call('health')['ok'])
        request=call('start',binding='_signed_flow')['result']
        args={'id':request['id'],'secret':request['secret'],'binding':'_signed_flow'}
        self.assertIn('<svg',call('qr',**args)['result']['svg'])
        self.b.execute(self.signed('approve',request['id']))
        for change in ({'audience':'https://wrong.invalid'},{'binding':'wrong'},{'secret':'x'*43}):
            self.assertFalse(call('consume',**(args|change))['ok'])
        result=call('consume',**args)['result'];self.assertEqual('ALICE SYNTHETIC',result['identity']['displayName'])
        self.assertFalse(call('consume',**args)['ok'])
        check={'credentialId':self.ident,'subject':result['subject'],'version':result['version']}
        self.assertTrue(call('check',**check)['ok'])
        self.sql('revoker','SELECT revoke_credential(%s)',(self.ident,))
        self.assertFalse(call('check',**check)['ok'])

    def bridge_runtime(self, profile='private', *, container=False, start=True):
        """Real command, PG/SCRAM/TLS and Transit; independent authority is synthetic."""
        from raft_test_support import RaftCluster
        from transit import TransitVault
        from ipc_support import LocalService, request
        from postgres_continuity import dispatch
        from psycopg.conninfo import conninfo_to_dict,make_conninfo
        import threading
        cls=type(self)
        if not hasattr(cls,'bridge_raft'):
            cls.bridge_raft=RaftCluster(cls.root/'bridge-raft')
            cls.addClassCleanup(cls.bridge_raft.close)
            cls.bridge_node=cls.bridge_raft.start()
            token,_=cls.bridge_raft.initialize(cls.bridge_node)
            cls.bridge_tokens=cls.bridge_raft.provision(cls.bridge_node,token)
        for wallet,role in ((self.enroller,'enroller'),(self.a,'wallet'),(self.b,'wallet'),(self.registry_store,'registry')):
            wallet.vault=TransitVault(cls.bridge_node['address'],cls.bridge_tokens[role],str(cls.bridge_raft.cert))
        # This disposable test gets profiles bound to the TLS Transit service.
        with self.psycopg.connect(DSN) as owner:
            owner.execute('TRUNCATE openid.credentials,openid.persons RESTART IDENTITY CASCADE')
        self.ident=self.enroller.enroll(self.keys[0]['publicKey'],document())['id']
        directory=Path(tempfile.mkdtemp(prefix='bridge-',dir=self.root))
        for name in ('federation','notice','controller'):
            (directory/name).mkdir(mode=0o2710);(directory/name).chmod(0o2710)
        controller_socket=directory/'controller'/'authority.sock'
        endpoint=LocalService(controller_socket,os.getgid(),lambda data:dispatch(self.controller,data))
        thread=threading.Thread(target=endpoint.serve_forever,daemon=True);thread.start()
        self.addCleanup(endpoint.close)
        options=conninfo_to_dict(self.dsns['wallet'])
        self.assertEqual('verify-full',options.get('sslmode'))
        ca=directory/'postgres-ca.pem';ca.write_bytes(Path(options['sslrootcert']).read_bytes())
        options['sslrootcert']=str(ca)
        secrets_files={'database':make_conninfo(**options),'token':cls.bridge_tokens['wallet'].read_text(),
            'continuity.json':json.dumps({'version':1,'socket':str(controller_socket),'authority':self.controller.reference})}
        for name,value in secrets_files.items():
            path=directory/name;path.write_text(value);path.chmod(0o600)
        (directory/'bao-ca.pem').write_bytes(cls.bridge_raft.cert.read_bytes())
        (directory/'profile.json').write_text(json.dumps({'version':1,'profile':profile}))
        (directory/'origins.json').write_text(json.dumps({'idp':'https://idp.example.test','sp':'https://sp.example.test'}))
        config={'databaseFile':str(directory/'database'),'baoAddress':cls.bridge_node['address'],
            'baoTokenFile':str(directory/'token'),'baoCA':str(directory/'bao-ca.pem'),'origin':self.a.origin,
            'socket':str(directory/'federation'/'federation.sock'),'federationGroup':os.getgid(),
            'noticeSocket':str(directory/'notice'/'notice.sock'),'noticeGroup':os.getgid(),
            'continuityFile':str(directory/'continuity.json'),'federationFile':str(directory/'profile.json'),
            'originsFile':str(directory/'origins.json')}
        path=directory/'bridge.json';path.write_text(json.dumps(config));path.chmod(0o600)
        image=os.environ.get('OPENID_TEST_CONTAINER') if container else None
        def call(operation,audience='https://sp.example.test/sp',**data):
            return request(config['socket'],{'operation':operation,'audience':audience,**data})
        logs=[]
        def spawn(*, expect_ready=True):
            log=open(directory/('process-'+str(len(logs))+'.log'),'w+');logs.append(log);self.addCleanup(log.close)
            command=[sys.executable,str(Path(__file__).with_name('cluster_bridge.py')),'--config',str(path)]
            name=None
            if image:
                name='openid-bridge-'+secrets.token_hex(8)
                command=['docker','run','--name',name,'--network','host','--read-only','--cap-drop','ALL',
                    '--security-opt','no-new-privileges','--pids-limit','128','--memory','256m','--cpus','1',
                    '--user',str(os.getuid())+':'+str(os.getgid()),'--tmpfs','/tmp:size=32m,mode=1777',
                    '-v',str(directory)+':'+str(directory)+':ro',
                    '-v',str(directory/'federation')+':'+str(directory/'federation'),
                    '-v',str(directory/'notice')+':'+str(directory/'notice'),
                    '--entrypoint','python',image,'cluster_bridge.py','--config',str(path)]
                self.addCleanup(lambda n=name:subprocess.run(['docker','rm','--force',n],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
            process=subprocess.Popen(command,stdout=log,stderr=log)
            def stop():
                if process.poll() is None:
                    if name:subprocess.run(['docker','stop','--time','20',name],check=True,stdout=subprocess.DEVNULL)
                    else:process.terminate()
                    self.assertEqual(0,process.wait(timeout=25))
            self.addCleanup(stop)
            if expect_ready:
                for _ in range(150):
                    if process.poll() is not None:
                        log.seek(0);self.fail('Bridge startup failed: '+log.read())
                    try:
                        if call('health')=={'state':'READY'}:break
                    except (OSError,ValueError):pass
                    time.sleep(.1)
                else:self.fail('Bridge did not become ready')
            return process,stop
        result={'config':config,'call':call,'spawn':spawn,'directory':directory,'logs':logs}
        if start:result['process'],result['stop']=spawn()
        return result

    def test_bridge_command_private_profile_signing_notices_and_external_revocation(self):
        from ipc_support import request
        from notice_exporter import deliver_once
        from unittest.mock import Mock
        runtime=self.bridge_runtime(container=True);call=runtime['call'];self.activate()
        notice=runtime['config']['noticeSocket']
        message=request(notice,{'operation':'next'})
        self.assertEqual({'event','contactVersion','kind','created'},set(message))
        queue=Mock();queue.send_message.side_effect=OSError('synthetic queue outage')
        with self.assertRaises(OSError):deliver_once(notice,queue,'https://queue.example.invalid')
        first=queue.send_message.call_args.kwargs['MessageBody']
        queue.send_message.side_effect=None;queue.send_message.return_value={'MessageId':'SYNTHETIC_QUEUE_RECEIPT'}
        self.assertTrue(deliver_once(notice,queue,'https://queue.example.invalid'))
        self.assertEqual(first,queue.send_message.call_args.kwargs['MessageBody'])
        self.assertFalse(deliver_once(notice,queue,'https://queue.example.invalid'))
        with self.assertRaises(ValueError):request(notice,{'operation':'get-profile','credential':self.ident})
        for wrong in ('https://testclient.sandbox.swedenconnect.se/testsp1','https://unknown.example.test/sp'):
            with self.assertRaises(ValueError):call('start',audience=wrong,binding='_unknown_recipient')
        pending=call('start',binding='_bridge_login')
        args={'id':pending['id'],'secret':pending['secret'],'binding':'_bridge_login'}
        self.a.execute(self.signed('approve',pending['id']))
        result=call('consume',**args);self.assertEqual('ALICE SYNTHETIC',result['identity']['displayName'])
        with self.assertRaises(ValueError):call('consume',**args)
        self.a.execute(self.signed('set-pin',newPin='482917'))
        pending=call('start',binding='_bridge_signing',signMessage='SYNTHETIC exact signing text',verification='pin')
        with self.assertRaises(ValueError):self.a.challenge({'credentialId':self.ident,'action':'approve','requestId':pending['id']})
        self.a.execute(self.signed('sign',pending['id'],pin='482917'))
        signed=call('consume',id=pending['id'],secret=pending['secret'],binding='_bridge_signing')
        self.assertEqual(hashlib.sha256(b'SYNTHETIC exact signing text').hexdigest(),signed['signMessageSha256'])
        self.assertEqual('pin',signed['verification'])
        pending=call('start',binding='_before_external_revoke');self.a.execute(self.signed('approve',pending['id']))
        args={'id':pending['id'],'secret':pending['secret'],'binding':'_before_external_revoke'}
        self.synthetic.outage=True
        try:
            with self.assertRaises(ValueError):call('consume',**args)
        finally:self.synthetic.outage=False
        # Only the independent authority changes; the local row is still ACTIVE.
        self.synthetic.authority.revoke(self.ident)
        self.assertEqual([('ACTIVE',)],self.raw_sql('backup','SELECT state FROM credentials'))
        with self.assertRaises(ValueError):call('consume',**args)
        with self.assertRaises(ValueError):call('check',credentialId=self.ident,subject=result['subject'],version=result['version'])
        runtime['stop']()
        for log in runtime['logs']:
            log.seek(0);text=log.read()
            for private in (self.ident,'ALICE','482917',self.bridge_tokens['wallet'].read_text()):self.assertNotIn(private,text)

    def test_bridge_command_sandbox_profile_binds_audiences_and_restarts(self):
        from federation_parties import SANDBOX_PARTIES
        from ipc_support import request
        runtime=self.bridge_runtime('sweden-connect-sandbox');call=runtime['call'];self.activate()
        sp,signer=list(SANDBOX_PARTIES)[0],list(SANDBOX_PARTIES)[-1]
        pending=call('start',audience=sp,binding='_sandbox_login');self.a.execute(self.signed('approve',pending['id']))
        args={'id':pending['id'],'secret':pending['secret'],'binding':'_sandbox_login'}
        with self.assertRaises(ValueError):call('consume',audience=signer,**args)
        result=call('consume',audience=sp,**args)
        self.assertEqual({'givenName':'ALICE','surname':'SYNTHETIC'},result['sandboxIdentity'])
        pending=call('start',audience=signer,binding='_sandbox_sign',signMessage='SYNTHETIC sandbox text')
        self.a.execute(self.signed('sign',pending['id']))
        self.assertIn('signMessageSha256',call('consume',audience=signer,id=pending['id'],secret=pending['secret'],binding='_sandbox_sign'))
        with self.assertRaises(ValueError):call('start',audience='https://unknown.example.test/sp',binding='_unknown')
        notice=runtime['config']['noticeSocket'];before=request(notice,{'operation':'next'})
        runtime['stop']();process,stop=runtime['spawn']()
        self.assertEqual(before,request(notice,{'operation':'next'}))
        self.assertEqual({'state':'READY'},call('health',audience=sp));stop()

    def test_bridge_command_partial_start_failure_releases_federation_socket(self):
        runtime=self.bridge_runtime(start=False)
        notice=Path(runtime['config']['noticeSocket']);notice.write_text('existing owner file')
        process,_=runtime['spawn'](expect_ready=False)
        self.assertEqual(2,process.wait(timeout=15))
        self.assertEqual('existing owner file',notice.read_text())
        self.assertFalse(Path(runtime['config']['socket']).exists())

    def test_parallel_proposals_have_single_winner(self):
        self.registry_binding()
        def attempt(_):
            try:self.sql('alice','SELECT request_activation(%s,%s,%s)',(self.ident,'REVIEW-concurrent',24));return True
            except self.psycopg.Error:return False
        with ThreadPoolExecutor(max_workers=8) as pool:self.assertEqual(1,sum(pool.map(attempt,range(16))))

    def test_challenge_quota_shared_by_replicas(self):
        for _ in range(16):self.a.challenge({'credentialId':self.ident,'action':'snapshot','requestId':None})
        with self.assertRaises(ValueError):self.b.challenge({'credentialId':self.ident,'action':'snapshot','requestId':None})

    def test_central_keys_bind_context_and_roles(self):
        from transit import VaultUnavailable
        with self.a.transaction() as db:p=db.execute('SELECT * FROM profiles WHERE credential=?',(self.ident,)).fetchone()
        sealed=json.loads(p['sealed'])
        self.assertNotIn('ALICE',p['sealed'])
        with self.assertRaises(VaultUnavailable):self.a.vault.crypt('open',self.ident,'wrong-person',sealed)
        with self.assertRaises(VaultUnavailable):self.enroller.vault.crypt('open',self.ident,p['person'],sealed)
        with self.assertRaises(VaultUnavailable):self.a.vault.crypt('seal',self.ident,p['person'],{})
        with self.assertRaises(VaultUnavailable):self.a.vault.request('transit/export/encryption-key/openid-profile')

    def test_rotation_rewrap_without_decrypt_permission(self):
        from transit import TransitVault,VaultUnavailable
        vault=TransitVault(self.address,self.token_files['maintenance'],local_test=True)
        with self.a.transaction() as db:p=db.execute('SELECT * FROM profiles WHERE credential=?',(self.ident,)).fetchone()
        old=json.loads(p['sealed']); self.bao_request('transit/keys/openid-profile/rotate',{})
        new=vault.rewrap(self.ident,p['person'],old)
        self.assertNotEqual(old,new)
        self.assertEqual(self.a.vault.crypt('open',self.ident,p['person'],old),self.b.vault.crypt('open',self.ident,p['person'],new))
        with self.assertRaises(VaultUnavailable):vault.crypt('open',self.ident,p['person'],new)

    def test_key_service_outage_never_returns_profile(self):
        from transit import TransitVault,VaultUnavailable
        original=self.a.vault; self.a.vault=TransitVault('http://127.0.0.1:18201',self.token_files['wallet'],local_test=True)
        signed=self.signed()
        with self.assertRaises(VaultUnavailable):self.a.execute(signed)
        self.a.vault=original
        with self.assertRaises(ValueError):self.b.execute(signed)
        self.assertEqual('PENDING_REVIEW',self.b.execute(self.signed())['state'])

    def test_restore_revokes_every_key_and_invalidates_pending_approvals(self):
        self.activate(); signed=self.signed()
        with self.psycopg.connect(DSN) as owner:owner.execute('SELECT openid.revoke_all_after_restore()')
        with self.assertRaises(ValueError):self.b.execute(signed)
        self.assertEqual('REVOKED',self.b.execute(self.signed())['state'])

    def restored_database(self, name, *, grant=False):
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict, make_conninfo
        with self.psycopg.connect(DSN,autocommit=True) as admin:
            admin.execute(sql.SQL('ALTER DATABASE {} ALLOW_CONNECTIONS true').format(sql.Identifier(name)))
            if grant:
                admin.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO test_wallet,test_enroller,test_registry,test_alice,test_bob,test_contact,test_continuity').format(sql.Identifier(name)))
        return make_conninfo(**(conninfo_to_dict(DSN)|{'dbname':name}))

    def restore_target(self):
        from psycopg import sql
        name='openid_restore_'+secrets.token_hex(8)
        def cleanup():
            with self.psycopg.connect(DSN,autocommit=True) as admin:
                admin.execute(sql.SQL('DROP DATABASE IF EXISTS {} WITH (FORCE)').format(sql.Identifier(name)))
        self.addCleanup(cleanup)
        return name

    def test_actual_backup_restore_revokes_old_state_and_allows_new_enrollment(self):
        from cluster_recovery import backup
        from test_erasure_helpers import postgres_restore as restore
        from psycopg.conninfo import conninfo_to_dict,make_conninfo
        from postgres import PostgresWallet
        self.activate()
        self.enroller.biometric_attempt(document())
        self.enroller.biometric_attempt(document())
        request=self.a.start_request(self.ident)
        self.a.execute(self.signed('approve',request['id']))
        signed=self.signed()
        other=self.enroller.enroll(self.keys[1]['publicKey'],document())['id']
        self.registry_binding(other)
        proposal=self.sql('alice','SELECT request_activation(%s,%s,%s)',(other,'REVIEW-before-backup',24))[0][0]
        destination=self.root/('backup-'+secrets.token_hex(8))
        saved=backup(self.dsns['backup'],destination,local_test=True)
        self.assertGreater(saved['bytes'],0)
        self.sql('revoker','SELECT revoke_credential(%s)',(self.ident,))
        target=self.restore_target()
        result=restore(DSN,destination,target,self.a.vault,local_test=True)
        self.assertEqual('QUARANTINED',result['state'])
        self.assertEqual(2,result['profilesChecked'])
        self.assertEqual(0,result['erasureDecisionsChecked'])
        self.assertEqual(0,result['retentionReviewsRequired'])
        self.assertRegex(result['erasureLedgerSHA256'],'^[a-f0-9]{64}$')
        with self.psycopg.connect(DSN) as admin:
            self.assertFalse(admin.execute('SELECT datallowconn FROM pg_database WHERE datname=%s',(target,)).fetchone()[0])
        admin_dsn=self.restored_database(target)
        def dsn(role):return make_conninfo(**(conninfo_to_dict(self.dsns[role])|{'dbname':target}))
        # Even reopening the listener does not grant application access.
        with self.assertRaises(self.psycopg.Error):self.psycopg.connect(dsn('wallet'))
        self.restored_database(target,grant=True)
        from postgres_continuity import PostgresContinuity
        restored_controller=PostgresContinuity(dsn('continuity'),self.synthetic.authority,local_test=True)
        self.addCleanup(restored_controller.close)
        restored=PostgresWallet(dsn('wallet'),self.a.origin,self.a.vault,local_test=True,revocation=restored_controller)
        self.addCleanup(restored.close)
        with self.assertRaises(ValueError):restored.execute(signed)
        with self.assertRaises(ValueError):restored.consume_result(request['id'],request['secret'])
        with self.psycopg.connect(dsn('bob')) as operator:
            with self.assertRaises(self.psycopg.Error):operator.execute('SELECT openid.approve_activation(%s)',(proposal,))
        self.assertEqual('REVOKED',restored.execute(self.signed(store=restored))['state'])
        enroller=PostgresWallet(dsn('enroller'),self.a.origin,self.enroller.vault,local_test=True)
        self.addCleanup(enroller.close)
        from wallet import EnrollmentQuarantine
        for operation in (enroller.enrollment_available,lambda:enroller.biometric_attempt(document()),
                          lambda:enroller.enroll(self.keys[2]['publicKey'],document())):
            with self.assertRaises(EnrollmentQuarantine):operation()
        with self.psycopg.connect(admin_dsn) as admin:
            self.assertEqual(0,admin.execute('SELECT count(*) FROM openid.registry_bindings').fetchone()[0])
            self.assertEqual(2,admin.execute('SELECT count(*) FROM openid.registry_evidence').fetchone()[0])
            self.assertEqual(2,admin.execute('SELECT cardinality(times) FROM openid.biometric_attempts').fetchone()[0])
            self.assertGreaterEqual(admin.execute('SELECT until_epoch-extract(epoch FROM clock_timestamp()) FROM openid.enrollment_quarantine').fetchone()[0],86390)
            # Test-only boundary simulation. No service role has this update permission.
            admin.execute('UPDATE openid.enrollment_quarantine SET until_epoch=0')
            self.assertEqual(0,admin.execute('SELECT enabled FROM openid.passport_issuance').fetchone()[0])
            admin.execute('UPDATE openid.passport_issuance SET enabled=1')
        self.assertEqual(2,enroller.biometric_attempt(document()))  # spent attempts survive COPY/restore
        with self.assertRaises(ValueError):enroller.enroll(self.keys[0]['publicKey'],document())
        ident=enroller.enroll(self.keys[2]['publicKey'],document())['id']
        registry=PostgresWallet(dsn('registry'),self.a.origin,self.registry_store.vault,local_test=True)
        self.addCleanup(registry.close)
        self.registry_binding(ident,wallet=registry)
        with self.psycopg.connect(dsn('alice')) as operator:
            fresh=operator.execute('SELECT openid.request_activation(%s,%s,%s)',(ident,'REVIEW-after-restore',24)).fetchone()[0]
        with self.psycopg.connect(dsn('bob')) as operator:
            intent=operator.execute('SELECT openid.approve_activation(%s)',(fresh,)).fetchone()[0]
        restored_controller.complete(intent)
        self.assertEqual('ACTIVE',restored.execute(self.signed(key=2,store=restored))['state'])

        with self.psycopg.connect(admin_dsn) as admin:
            self.assertEqual(1,admin.execute("SELECT count(*) FROM openid.operator_events WHERE kind='RESTORE_REVOKED_ALL'").fetchone()[0])
        with self.assertRaises(self.psycopg.Error):restore(DSN,destination,target,self.a.vault,local_test=True)
        self.assertEqual('ACTIVE',restored.execute(self.signed(key=2,store=restored))['state'])

    def test_restore_hold_cannot_be_reset_or_shadowed_by_a_service(self):
        from wallet import EnrollmentQuarantine
        with self.psycopg.connect(DSN) as owner:owner.execute('SELECT openid.revoke_all_after_restore()')
        with self.assertRaises(EnrollmentQuarantine):self.enroller.enrollment_available()
        with self.assertRaises(EnrollmentQuarantine):self.enroller.biometric_attempt(document())
        for role in self.dsns:
            for statement in ('UPDATE enrollment_quarantine SET until_epoch=0','DELETE FROM enrollment_quarantine'):
                with self.subTest(role=role,statement=statement),self.assertRaises(self.psycopg.Error):self.sql(role,statement)
        with self.psycopg.connect(self.dsns['enroller']) as attacker:
            attacker.execute('CREATE TEMP TABLE enrollment_quarantine(id integer,until_epoch bigint)')
            attacker.execute('SET LOCAL search_path=pg_temp,openid,pg_catalog')
            key=self.keys[2]['publicKey'];ident=hashlib.sha256(base64.b64decode(key)).hexdigest()
            with self.assertRaises(self.psycopg.Error):
                attacker.execute('INSERT INTO openid.credentials VALUES(%s,%s,%s,%s,NULL,NULL,%s)',
                    (ident,key,'PENDING_REVIEW',int(time.time()),secrets.token_hex(32)))

    def test_retained_person_links_survive_backup_restore_after_profiles_are_removed(self):
        from cluster_recovery import backup
        from test_erasure_helpers import postgres_restore as restore
        self.enroller.enroll(self.keys[1]['publicKey'],document())
        expected=self.sql('backup','SELECT * FROM credential_persons ORDER BY credential')
        self.assertEqual(2,len(expected))
        with self.psycopg.connect(DSN) as db:db.execute('DELETE FROM openid.profiles')
        destination=self.root/('retained-links-'+secrets.token_hex(8));target=self.restore_target()
        backup(self.dsns['backup'],destination,local_test=True)
        result=restore(DSN,destination,target,self.a.vault,local_test=True)
        self.assertEqual(0,result['profilesChecked'])
        with self.psycopg.connect(self.restored_database(target)) as db:
            self.assertEqual(expected,db.execute('SELECT * FROM openid.credential_persons ORDER BY credential').fetchall())
            self.assertEqual(0,db.execute('SELECT count(*) FROM openid.profiles').fetchone()[0])
            self.assertEqual([('REVOKED',)],db.execute('SELECT DISTINCT state FROM openid.credentials').fetchall())

    def test_backup_missing_person_links_is_rejected_without_silent_reconstruction(self):
        from cluster_recovery import backup
        from test_erasure_helpers import postgres_restore as restore
        destination=self.root/('missing-links-'+secrets.token_hex(8))
        backup(self.dsns['backup'],destination,local_test=True)
        with self.psycopg.connect(DSN) as db,db.cursor() as cursor:
            with cursor.copy('COPY (SELECT * FROM openid.credential_persons WHERE false) TO STDOUT (FORMAT BINARY)') as copy:
                empty=b''.join(bytes(chunk) for chunk in copy)
        (destination/'credential_persons.copy').write_bytes(empty)
        path=destination/'manifest.json';manifest=json.loads(path.read_bytes())
        manifest['tables']['credential_persons']={'rows':0,'bytes':len(empty),'sha256':hashlib.sha256(empty).hexdigest()}
        path.write_text(json.dumps(manifest))
        target=self.restore_target()
        with self.assertRaisesRegex(ValueError,'registration links incomplete'):
            restore(DSN,destination,target,self.a.vault,local_test=True)
        with self.psycopg.connect(DSN) as db:
            self.assertFalse(db.execute('SELECT datallowconn FROM pg_database WHERE datname=%s',(target,)).fetchone()[0])
        with self.psycopg.connect(self.restored_database(target)) as db:
            for table in ('credentials','profiles','credential_persons'):
                self.assertEqual(0,db.execute('SELECT count(*) FROM openid.'+table).fetchone()[0])

    def test_corrupt_unbounded_or_foreign_backup_is_rejected_before_creation(self):
        from cluster_recovery import backup
        from test_erasure_helpers import postgres_restore as restore
        destination=self.root/('corrupt-'+secrets.token_hex(8))
        backup(self.dsns['backup'],destination,local_test=True)
        manifest=destination/'manifest.json';original=manifest.read_bytes()
        metadata=json.loads(original)
        for change in ({'schema':'0'*64},{'format':True},{'tables':{'../../outside':{}}}):
            manifest.write_text(json.dumps(metadata|change))
            with self.assertRaises(ValueError):restore(DSN,destination,self.restore_target(),self.a.vault,local_test=True)
        manifest.write_bytes(original)
        with self.assertRaises(ValueError):restore(DSN,destination,self.restore_target(),self.a.vault,local_test=True,max_bytes=1)
        part=destination/'profiles.copy';saved=part.read_bytes()
        part.write_bytes(saved[:-1])
        with self.assertRaises(ValueError):restore(DSN,destination,self.restore_target(),self.a.vault,local_test=True)
        part.write_bytes(saved);part.chmod(0o644)
        with self.assertRaises(ValueError):restore(DSN,destination,self.restore_target(),self.a.vault,local_test=True)
        part.unlink();part.symlink_to(destination/'persons.copy')
        with self.assertRaises(OSError):restore(DSN,destination,self.restore_target(),self.a.vault,local_test=True)
        with self.assertRaises(FileExistsError):backup(self.dsns['backup'],destination,local_test=True)

    def test_backup_manifest_and_table_reject_fifo_without_waiting_for_a_writer(self):
        from cluster_recovery import backup
        destination = self.root / ('fifo-' + secrets.token_hex(8))
        backup(self.dsns['backup'], destination, local_test=True)
        for name in ('manifest.json', 'profiles.copy'):
            with self.subTest(name=name):
                path = destination / name
                saved = path.read_bytes()
                path.unlink()
                os.mkfifo(path, 0o600)
                try:
                    result = subprocess.run([sys.executable, '-c', '''
import sys
import time
from contextlib import ExitStack
from cluster_recovery import read_backup, MAX_BYTES
with ExitStack() as stack:
    try:
        read_backup(sys.argv[1], stack, time.monotonic() + 1, MAX_BYTES)
    except ValueError as error:
        assert str(error) == 'private regular backup file required'
    else:
        raise AssertionError('FIFO accepted as backup input')
''', str(destination)], cwd=Path(__file__).parent, capture_output=True, timeout=5)
                    self.assertEqual(0, result.returncode, result.stderr.decode())
                finally:
                    path.unlink()
                    with path.open('xb') as stream:
                        stream.write(saved)
                    path.chmod(0o600)

    def test_wrong_key_or_key_outage_keeps_restore_empty_and_closed(self):
        from cluster_recovery import backup
        from test_erasure_helpers import postgres_restore as restore
        from transit import TransitVault,VaultUnavailable
        destination=self.root/('key-failure-'+secrets.token_hex(8))
        backup(self.dsns['backup'],destination,local_test=True)
        vault=TransitVault('http://127.0.0.1:18201',self.token_files['wallet'],local_test=True)
        target=self.restore_target()
        with self.assertRaises(VaultUnavailable):restore(DSN,destination,target,vault,local_test=True)
        with self.psycopg.connect(DSN) as admin:
            self.assertFalse(admin.execute('SELECT datallowconn FROM pg_database WHERE datname=%s',(target,)).fetchone()[0])
        with self.psycopg.connect(self.restored_database(target)) as admin:
            self.assertEqual(0,admin.execute('SELECT count(*) FROM openid.credentials').fetchone()[0])
        # Backup login has read access only, including no activation or destructive operations.
        with self.assertRaises(self.psycopg.Error):self.sql('backup','DELETE FROM credentials')

    def test_database_restore_with_recovered_raft_keys_and_stale_key_snapshot(self):
        from cluster_recovery import backup
        from test_erasure_helpers import postgres_restore as restore
        from raft_test_support import RaftCluster
        from transit import TransitVault,VaultUnavailable
        cluster=RaftCluster(self.root/('raft-'+secrets.token_hex(8)))
        self.addCleanup(cluster.close)
        source=cluster.start();token,seal=cluster.initialize(source)
        tokens=cluster.provision(source,token)
        obsolete_snapshot=cluster.call(source,'sys/storage/raft/snapshot',token=token,raw=True)
        cluster.call(source,'transit/keys/openid-profile/rotate',{},token)
        with self.psycopg.connect(DSN,autocommit=True) as admin:
            admin.execute('TRUNCATE openid.erasure_runs,openid.credentials,openid.persons,openid.operator_events,openid.maintenance_runs,openid.biometric_attempts RESTART IDENTITY CASCADE')
        self.enroller.vault=TransitVault(source['address'],tokens['enroller'],str(cluster.cert))
        self.registry_store.vault=TransitVault(source['address'],tokens['registry'],str(cluster.cert))
        self.ident=self.enroller.enroll(self.keys[0]['publicKey'],document())['id'];self.activate()
        destination=self.root/('paired-'+secrets.token_hex(8))
        backup(self.dsns['backup'],destination,local_test=True)
        snapshot=cluster.call(source,'sys/storage/raft/snapshot',token=token,raw=True)
        cluster.stop(source)
        recovered=cluster.restore_snapshot(snapshot,seal)
        vault=TransitVault(recovered['address'],tokens['recovery'],str(cluster.cert))
        target=self.restore_target()
        result=restore(DSN,destination,target,vault,local_test=True)
        self.assertEqual('QUARANTINED',result['state'])
        self.assertEqual(1,result['profilesChecked'])
        self.assertEqual(0,result['erasureDecisionsChecked'])
        with self.psycopg.connect(self.restored_database(target)) as admin:
            self.assertEqual([('REVOKED',)],admin.execute('SELECT state FROM openid.credentials').fetchall())
        obsolete=cluster.restore_snapshot(obsolete_snapshot,seal)
        old_vault=TransitVault(obsolete['address'],tokens['recovery'],str(cluster.cert))
        rejected=self.restore_target()
        with self.assertRaises(VaultUnavailable):restore(DSN,destination,rejected,old_vault,local_test=True)
        with self.psycopg.connect(DSN) as admin:
            self.assertFalse(admin.execute('SELECT datallowconn FROM pg_database WHERE datname=%s',(rejected,)).fetchone()[0])
        with self.psycopg.connect(self.restored_database(rejected)) as admin:
            self.assertEqual(0,admin.execute('SELECT count(*) FROM openid.credentials').fetchone()[0])

    def test_retention_and_rotation_maintenance_is_bounded_and_repeatable(self):
        from maintenance import maintain
        maintenance=self.store('maintenance')
        self.bao_request('transit/keys/openid-profile/rotate',{})
        result=maintain(maintenance,profile_days=7,event_days=1827,batch=1)
        self.assertEqual(1,result['rewrapped'])
        self.assertEqual(0,maintain(maintenance,profile_days=7,event_days=1827)['rewrapped'])
        self.activate()
        with self.psycopg.connect(DSN) as db:
            db.execute('SET LOCAL ROLE openid_owner')
            db.execute('UPDATE openid.credentials SET expires=%s',(int(time.time())-8*86400,))
        maintain(maintenance,profile_days=7,event_days=1827)
        with self.a.transaction() as db:
            self.assertEqual(0,db.execute('SELECT count(*) FROM profiles').fetchone()[0])
            self.assertEqual(1,db.execute('SELECT count(*) FROM credentials').fetchone()[0])
        with self.assertRaises(ValueError):self.enroller.enroll(self.keys[0]['publicKey'],document())

    def test_four_tls_workers_share_state_and_survive_instance_loss(self):
        import socket,ssl,sys
        self.activate()
        directory=Path(tempfile.mkdtemp(dir=self.root))
        cert,key=directory/'cert.pem',directory/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost',
            '-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        from ipc_support import LocalService
        from postgres_continuity import dispatch
        import threading
        directory.chmod(0o2710)
        socket_path=directory/'continuity.sock'
        endpoint=LocalService(socket_path,os.getgid(),lambda request:dispatch(self.controller,request))
        thread=threading.Thread(target=endpoint.serve_forever,daemon=True);thread.start()
        self.addCleanup(endpoint.close)
        continuity_file=directory/'continuity.json'
        continuity_file.write_text(json.dumps({'version':1,'socket':str(socket_path),'authority':self.controller.reference}))
        continuity_file.chmod(0o600)
        context=ssl.create_default_context(cafile=str(cert));processes=[];ports=[];logs=[];container_names={}
        def stop(process):
            if process.pid in container_names:
                name=container_names[process.pid]
                subprocess.run(['docker','stop','--time','65',name],check=True,stdout=subprocess.DEVNULL)
                code=subprocess.check_output(['docker','inspect','--format','{{.State.ExitCode}}',name],text=True).strip()
                if code!='0':
                    output=subprocess.check_output(['docker','logs',name],stderr=subprocess.STDOUT,text=True)
                    self.fail('Container exit '+code+': '+output)
                process.wait(timeout=70)
            else:
                process.terminate();self.assertEqual(0,process.wait(timeout=70))
        def cleanup():
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                    try:process.wait(timeout=5)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
        self.addCleanup(cleanup)
        for index in range(2):
            with socket.socket() as sock:sock.bind(('127.0.0.1',0));ports.append(sock.getsockname()[1])
            from psycopg.conninfo import conninfo_to_dict,make_conninfo
            database_options=conninfo_to_dict(self.dsns['wallet'])
            if database_options.get('sslrootcert'):
                ca=directory/'postgres.crt';ca.write_bytes(Path(database_options['sslrootcert']).read_bytes())
                database_options['sslrootcert']=str(ca)
            for name,value in [('dsn',make_conninfo(**database_options)),('pairing','x'*43),('metrics','y'*43),('wallet-token',self.token_files['wallet'].read_text())]:
                path=directory/name;path.write_text(value);path.chmod(0o600)
            config={'bind':'127.0.0.1','port':ports[-1],'origin':self.a.origin,'workers':2,'role':'wallet',
                'databaseFile':str(directory/'dsn'),'baoAddress':self.address,'baoTokenFile':str(directory/'wallet-token'),
                'continuityFile':str(continuity_file),'baoCA':str(cert),'tlsCert':str(cert),'tlsKey':str(key),'pairingFile':str(directory/'pairing'),'metricsFile':str(directory/'metrics')}
            if index==0:config['trustedProxy']='127.0.0.1'
            path=directory/(str(index)+'.json');path.write_text(json.dumps(config))
            log=open(directory/(str(index)+'.log'),'w+');logs.append(log);self.addCleanup(log.close)
            command=[sys.executable,'-c','import json,sys;from cluster_serve import run;run(json.load(open(sys.argv[1])),local_test=True)',str(path)]
            image=os.environ.get('OPENID_TEST_CONTAINER') if index==0 else None
            if image:
                name='openid-cluster-'+secrets.token_hex(8)
                command=['docker','run','--name',name,'--network','host','--read-only','--cap-drop','ALL',
                    '--security-opt','no-new-privileges','--pids-limit','128','--memory','512m','--cpus','2',
                    '--user',str(os.getuid())+':'+str(os.getgid()),'--tmpfs','/tmp:size=32m,mode=1777',
                    '-v',str(directory)+':'+str(directory)+':ro','--entrypoint','python',image,*command[1:]]
                self.addCleanup(lambda name=name:subprocess.run(['docker','rm','--force',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
            process=subprocess.Popen(command,stdout=log,stderr=log)
            if image:container_names[process.pid]=name
            processes.append(process)
        headers={'Host':'localhost:8765','Origin':self.a.origin,'X-CSRF-Token':'x'*43,'Content-Type':'application/json'}
        def request(index,path,body=None,extra=None):
            c=http.client.HTTPSConnection('localhost',ports[index],context=context,timeout=10)
            try:
                proxy={'X-OpenID-Client-IP':'192.0.2.10'} if index==0 else {}
                c.request('POST' if body is not None else 'GET',path,json.dumps(body) if body is not None else None,headers|proxy|(extra or {}))
                r=c.getresponse();return r.status,json.loads(r.read())
            finally:c.close()
        for index in range(2):
            for _ in range(100):
                if processes[index].poll() is not None:
                    logs[index].seek(0);raise AssertionError(logs[index].read())
                try:
                    if request(index,'/health/ready')[0]==200:break
                except OSError:pass
                time.sleep(.1)
            else:raise AssertionError('TLS service did not become ready')
        self.assertEqual(404,request(0,'/native/start',{})[0])
        self.assertEqual(403,request(0,'/metrics')[0])
        self.assertEqual(200,request(0,'/metrics',extra={'Authorization':'Bearer '+'y'*43})[0])
        challenge={'credentialId':self.ident,'action':'snapshot','requestId':None}
        self.assertEqual(403,request(0,'/wallet/challenge',challenge,{'X-OpenID-Client-IP':''})[0])
        self.assertEqual(403,request(1,'/wallet/challenge',challenge,{'X-OpenID-Client-IP':'192.0.2.10'})[0])
        code,c=request(0,'/wallet/challenge',challenge);self.assertEqual(200,code)
        signed={'challengeId':c['id'],'signature':crypt(op='sign',key=self.keys[0]['privateKey'],payload=c['signingInput'])}
        stop(processes[0])
        self.assertEqual(200,request(1,'/wallet/execute',signed)[0])
        self.assertEqual(400,request(1,'/wallet/execute',signed)[0])
        def operation(_):
            start=time.monotonic()
            code,c=request(1,'/wallet/challenge',{'credentialId':self.ident,'action':'snapshot','requestId':None})
            if code!=200:return code,time.monotonic()-start
            signed={'challengeId':c['id'],'signature':crypt(op='sign',key=self.keys[0]['privateKey'],payload=c['signingInput'])}
            code,result=request(1,'/wallet/execute',signed)
            if code==200:self.assertEqual('ALICE SYNTHETIC',result['identity']['displayName'])
            return code,time.monotonic()-start
        started=time.monotonic()
        with ThreadPoolExecutor(max_workers=8) as pool:results=list(pool.map(operation,range(80)))
        self.assertEqual({200},{code for code,_ in results})
        duration=time.monotonic()-started
        report={'operations':80,'concurrency':8,'workers':2,'instancesRemaining':1,'errors':0,
            'operationsPerSecond':round(80/duration,2),'p95Seconds':round(sorted(t for _,t in results)[75],3)}
        soak_seconds=int(os.environ.get('OPENID_TEST_SOAK_SECONDS','0'))
        if soak_seconds:
            self.assertTrue(30<=soak_seconds<=600)
            # Each operation makes two requests. Stay below one worker's 10 requests/s
            # even when the shared listener distributes connections unevenly.
            target_rate=4
            master=processes[1].pid
            def resources():
                children=Path(f'/proc/{master}/task/{master}/children').read_text().split()
                result={}
                for pid in children:
                    values=dict(line.split(':',1) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line)
                    result[pid]={'rssKiB':int(values['VmRSS'].split()[0]),'fds':len(list(Path(f'/proc/{pid}/fd').iterdir()))}
                self.assertEqual(2,len(result))
                return result
            before=resources();samples=[];begin=time.monotonic();end=begin+soak_seconds
            def paced(client):
                values=[];scheduled=begin+client/target_rate
                while scheduled<end:
                    time.sleep(max(0,scheduled-time.monotonic()))
                    values.append(operation(client))
                    scheduled+=8/target_rate
                return values
            with ThreadPoolExecutor(max_workers=8) as pool:
                futures=[pool.submit(paced,client) for client in range(8)]
                while not all(future.done() for future in futures):
                    samples.append(resources());time.sleep(1)
                sustained=[item for future in futures for item in future.result()]
            elapsed=time.monotonic()-begin;after=resources()
            self.assertEqual(soak_seconds*target_rate,len(sustained))
            self.assertEqual({200},{code for code,_ in sustained})
            self.assertEqual(set(before),set(after))
            for pid in before:
                self.assertLessEqual(after[pid]['fds'],before[pid]['fds']+8)
                self.assertLessEqual(after[pid]['rssKiB'],before[pid]['rssKiB']+32768)
            latencies=sorted(t for _,t in sustained)
            report['sustained']={'seconds':round(elapsed,2),'operations':len(sustained),'concurrency':8,
                'targetOperationsPerSecond':target_rate,'operationsPerSecond':round(len(sustained)/elapsed,2),'errors':0,
                'p95Seconds':round(latencies[int(.95*(len(latencies)-1))],3),
                'p99Seconds':round(latencies[int(.99*(len(latencies)-1))],3),
                'maxWorkerRSSMiB':round(max(value['rssKiB'] for sample in samples for value in sample.values())/1024,2),
                'maxWorkerFileDescriptors':max(value['fds'] for sample in samples for value in sample.values())}
            with self.a.transaction() as db:self.assertEqual(0,db.execute('SELECT count(*) FROM challenges').fetchone()[0])
        print(json.dumps(report))
        if os.environ.get('OPENID_TEST_REPORT'):Path(os.environ['OPENID_TEST_REPORT']).write_text(json.dumps(report,indent=2)+'\n')
        self.sql('revoker','SELECT revoke_credential(%s)',(self.ident,))
        self.assertEqual('REVOKED',self.b.execute(self.signed())['state'])
        stop(processes[1])
        for log in logs:
            log.seek(0);output=log.read()
            for secret in (self.ident,'ALICE','x'*43,'y'*43,self.token):self.assertNotIn(secret,output)

    def test_disconnected_database_fails_closed_and_recovers(self):
        from postgres import RegistryUnavailable
        # A login may terminate its own sessions; no server-wide signalling privilege is needed.
        with self.psycopg.connect(self.dsns['wallet'],autocommit=True) as client:
            try:
                with self.psycopg.connect(DSN,autocommit=True) as db:db.execute('ALTER ROLE test_wallet NOLOGIN')
                client.execute('SELECT pg_terminate_backend(pid) FROM pg_stat_activity '
                               'WHERE usename=current_user AND pid<>pg_backend_pid()')
                with self.assertRaises(RegistryUnavailable):self.a.health()
            finally:
                with self.psycopg.connect(DSN,autocommit=True) as db:db.execute('ALTER ROLE test_wallet LOGIN')
        self.a=self.store('wallet'); self.a.health()


if __name__=='__main__':
    if not DSN:raise SystemExit('Set OPENID_TEST_POSTGRES to a disposable database')
    unittest.main()
