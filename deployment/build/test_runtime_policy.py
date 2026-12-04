from datetime import datetime,timezone
from pathlib import Path
import io
import json
import platform
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import runtime_policy as policy
import runtime_evidence as evidence
import runtime_hardening as hardening
import component_advisories as advisory

NOW=datetime(2026,10,30,tzinfo=timezone.utc)


class ApplicabilityTests(unittest.TestCase):
    def test_vendor_snapshot_retry_rechecks_both_files_and_blocks_a_second_mismatch(self):
        record={'id':'CGA-example','modified':'2026-10-30T00:00:00Z','schema_version':'1.7.5','affected':[]}
        index=[{'id':record['id'],'modified':record['modified']}]
        previous=[dict(index[0],modified='2026-10-29T00:00:00Z')]
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode='w:gz') as archive:
            for name,value in [('all.json',index),('CGA-example.json',record)]:
                body=json.dumps(value).encode()
                member=tarfile.TarInfo(name);member.size=len(body)
                archive.addfile(member,io.BytesIO(body))
        for consistent in (True,False):
            requests=[]
            def fetch(name,limit,now):
                requests.append(name)
                if name.startswith('all.json'):
                    value=index if '?' in name and consistent else previous
                    return json.dumps(value).encode(),{'url':advisory.BASE+name}
                return buf.getvalue(),{'url':advisory.BASE+name}
            with self.subTest(consistent=consistent), patch.object(advisory,'fetch',side_effect=fetch):
                if consistent:
                    self.assertEqual(advisory.collect(set(),NOW)['recordCount'],1)
                else:
                    with self.assertRaises(advisory.FeedVersionMismatch):
                        advisory.collect(set(),NOW)
                suffix=f'?snapshot={int(NOW.timestamp())}'
                self.assertEqual(requests,['all.json','chainguard-osv.tar.gz',
                                           'all.json'+suffix,'chainguard-osv.tar.gz'+suffix])

    @unittest.skipUnless(platform.system()=='Linux' and platform.machine()=='x86_64' and shutil.which('cc'),
                         'ELF fixtures require a Linux/amd64 compiler')
    def test_inventory_rejects_seccomp_abi_and_dependency(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            provider=root/'libexample.so'
            consumer=root/'consumer.so'
            def library(target, source, *args):
                subprocess.run(['cc','-shared','-fPIC','-o',str(target),'-x','c','-',*args],
                               input=source,text=True,check=True)
            library(provider,'int ordinary(void) { return 1; }')
            self.assertIsNotNone(evidence.elf_imports(provider))
            library(provider,'int seccomp_init(void) { return 1; }')
            with self.assertRaisesRegex(ValueError,'libseccomp dependency or ABI'):
                evidence.elf_imports(provider)
            library(provider,'int ordinary(void) { return 1; }','-Wl,-soname,libseccomp.so.2')
            library(consumer,'extern int ordinary(void); int use(void) { return ordinary(); }',
                    '-L'+directory,'-lexample')
            with self.assertRaisesRegex(ValueError,'libseccomp dependency or ABI'):
                evidence.elf_imports(consumer)

    def setUp(self):
        self.policy={'format':1,'reviewed':'2026-10-30','reviewBefore':'2026-11-30','sourceSHA256':'a'*64,
            'removedPackages':['unused'],'advisories':[{'id':'CVE-TEST','package':'pkg','version':'1',
             'status':'not_affected','checks':['removed_payload'],'reason':'code absent','references':['https://example.invalid']} ]}
        self.evidence={'format':1,'python':'3.12.16','architecture':'x86_64','elfFiles':1,'strictDecoderCalls':1,
            'removedPackages':['unused'],'removedPathCount':1,'checks':['removed_payload'],'sensitiveImports':{}}
        self.finding={'id':'CVE-TEST','package':'pkg','version':'1'}
    def evaluate(self,**kwargs):
        return policy.decisions(kwargs.get('policy',self.policy),kwargs.get('evidence',self.evidence),
            kwargs.get('findings',[self.finding]),kwargs.get('now',NOW),source_sha=kwargs.get('source_sha','a'*64))
    def test_known_version_needs_all_evidence(self):
        self.assertEqual(self.evaluate()[0]['status'],'not_affected')
        self.evidence['checks']=[]
        self.assertEqual(self.evaluate()[0]['status'],'under_investigation')
    def test_new_advisory_package_or_version_never_inherits_exception(self):
        for change in ({'id':'CVE-NEW'},{'package':'other'},{'version':'2'}):
            with self.subTest(change=change):
                self.assertEqual(self.evaluate(findings=[dict(self.finding,**change)])[0]['status'],'under_investigation')
    def test_review_expiry_and_source_change_fail_closed(self):
        for change in ({'now':datetime(2026,11,30,tzinfo=timezone.utc)},
                       {'now':datetime(2026,10,29,tzinfo=timezone.utc)},{'source_sha':'b'*64}):
            with self.subTest(change=change),self.assertRaises(ValueError):self.evaluate(**change)
    def test_duplicate_or_unreviewed_disposition_rejected(self):
        self.policy['advisories']*=2
        with self.assertRaises(ValueError):self.evaluate()
        self.policy['advisories']=self.policy['advisories'][:1];self.policy['advisories'][0]['status']='accepted_risk'
        with self.assertRaises(ValueError):self.evaluate()
    def test_missing_probe_coverage_rejected(self):
        for change in ({'elfFiles':0},{'strictDecoderCalls':0},{'removedPackages':[]},{'architecture':'aarch64'}):
            with self.subTest(change=change),self.assertRaises(ValueError):self.evaluate(evidence=dict(self.evidence,**change))
    def test_native_caller_invalidates_absence_decision(self):
        self.policy['advisories'][0]['checks']=['no_wordexp']
        self.assertEqual(self.evaluate()[0]['status'],'not_affected')
        self.evidence['sensitiveImports']={'/app/lib.so':['wordexp']}
        self.assertEqual(self.evaluate()[0]['status'],'under_investigation')

    def test_expanded_native_decisions_need_new_probe_and_reject_new_callers(self):
        for check,symbol in [('no_wide_scanf','__isoc23_vswscanf'),
                             ('no_native_from_chars','_ZSt10from_charsPKcS0_RdSt12chars_format'),
                             ('no_untrusted_cms_encrypt','CMS_encrypt_ex'),
                             ('no_quic_transport','OSSL_QUIC_client_method'),
                             ('no_gcm_siv','EVP_CIPHER_fetch')]:
            with self.subTest(check=check):
                self.policy['advisories'][0]['checks']=[check]
                self.evidence['sensitiveImports']={};self.evidence.pop('nativeProbeVersion',None)
                self.assertEqual(self.evaluate()[0]['status'],'under_investigation')
                self.evidence['nativeProbeVersion']=2
                self.assertEqual(self.evaluate()[0]['status'],'not_affected')
                self.evidence['sensitiveImports']={'/app/new.so':[symbol]}
                self.assertEqual(self.evaluate()[0]['status'],'under_investigation')

    def test_service_crypto_change_and_development_middleware_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'service.py';p.write_text('pass\n')
            self.assertIn('service_crypto_profile',evidence.check_crypto_routes(root))
            for change in ['run(["openssl"])','mode="AES-256-GCM-SIV"','call=CMS_encrypt_ex']:
                p.write_text(change)
                with self.subTest(change=change),self.assertRaises(ValueError):evidence.check_crypto_routes(root)
            p.write_text('pass\n'); module=root/'node_modules'/'dev';module.mkdir(parents=True)
            (module/'package.json').write_text('{"name":"webpack-dev-middleware"}')
            with self.assertRaises(ValueError):evidence.check_crypto_routes(root)
    def test_runtime_only_compiler_decision_needs_observed_evidence(self):
        self.policy['advisories'][0]['checks']=['gcc_runtime_only']
        self.assertEqual(self.evaluate()[0]['status'],'under_investigation')
        self.evidence['checks'].append('gcc_runtime_only')
        self.assertEqual(self.evaluate()[0]['status'],'not_affected')
    def test_native_boundary_requires_exact_path_hash_and_live_guard(self):
        self.policy['advisories'][0]['checks']=['no_untrusted_native_glob']
        path='/app/locked.so'
        self.policy['nativeCallBoundaries']={path:{'sha256':'b'*64,'symbols':['glob64'],'check':'disabled'}}
        self.evidence['sensitiveImports']={path:['glob64']}
        self.evidence['nativeFileSHA256']={path:'b'*64}
        self.evidence['checks'].append('disabled')
        self.assertEqual(self.evaluate()[0]['status'],'not_affected')
        for change in ({'nativeFileSHA256':{path:'c'*64}}, {'checks':[]},
                       {'sensitiveImports':{'/app/other.so':['glob64']}},
                       {'sensitiveImports':{path:['glob','glob64']}}):
            with self.subTest(change=change):
                self.assertEqual(self.evaluate(evidence=dict(self.evidence,**change))[0]['status'],'under_investigation')

    def test_parser_alias_weak_decoder_or_new_sink_invalidates_source_review(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'app.py'
            good='import base64\nx=base64.b64decode(value,validate=True)\n';p.write_text(good)
            self.assertEqual(evidence.check_sources(root),1)
            for unsafe in ('import xml.etree.ElementTree\n','from base64 import b64decode\n',
                           'import base64 as b\n','x=base64.b64decode(value)\n',
                           'x=base64.b64decode(value,altchars=b"-_")\n','cookie.js_output()\n','db.enable_load_extension(True)\n','cv2.VideoCapture(value)\n'):
                p.write_text(good+unsafe)
                with self.subTest(unsafe=unsafe),self.assertRaises(ValueError):evidence.check_sources(root)
    def test_removal_keeps_package_metadata_and_licenses(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);info=root/'var/lib/dpkg/info';info.mkdir(parents=True)
            code=root/'usr/bin/tool';code.parent.mkdir(parents=True);code.write_text('code')
            license=root/'usr/share/doc/unused/copyright';license.parent.mkdir(parents=True);license.write_text('license')
            (info/'unused.list').write_text('/usr/bin/tool\n/usr/share/doc/unused/copyright\n')
            paths=hardening.payload_paths('unused',root)
            self.assertEqual(paths,{code});hardening.remove(paths)
            self.assertTrue(license.exists());self.assertTrue((info/'unused.list').exists());self.assertFalse(code.exists())
    def test_nested_shipped_python_is_checked(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'app.py').write_text('import base64\nx=base64.b64decode(value,validate=True)')
            nested=root/'vendor'/'parser.py';nested.parent.mkdir();nested.write_text('import xml.etree.ElementTree')
            with self.assertRaises(ValueError):evidence.check_sources(root)

    def test_collected_component_advisory_cannot_disappear_when_rule_omitted(self):
        record={'schema_version':'1.7.5','id':'vendor-new','upstream':['CVE-NEW'],
            'affected':[{'package':{'name':'python-3.12','ecosystem':'Wolfi','purl':'pkg:apk/wolfi/python-3.12?arch=x86_64'},
            'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'}]}],
            'ecosystem_specific':{'components':[{'latest_event_status':'detection'}]}}]}
        findings=advisory.runtime_findings({'records':[record]})
        new=next(f for f in findings if f['id']=='CVE-NEW')
        self.assertEqual(new,{'id':'CVE-NEW','package':'cpython','version':'3.12.16'})
        self.assertEqual(self.evaluate(findings=[new])[0]['status'],'under_investigation')

    def test_unknown_vendor_status_rejected(self):
        record={'schema_version':'1.7.5','id':'fixture','affected':[{'package':{'name':'python-3.12','ecosystem':'Wolfi','purl':'pkg:apk/wolfi/python-3.12?arch=x86_64'},
            'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'}]}],
            'ecosystem_specific':{'components':[{'latest_event_status':'unrecognized'}]}}]}
        with self.assertRaises(ValueError):advisory.unresolved([record],advisory.COMPONENTS)

    def test_vendor_backport_cannot_remove_upstream_runtime_checks(self):
        record={'schema_version':'1.7.5','id':'vendor-fixed','upstream':['CVE-UPSTREAM'],
            'affected':[{'package':{'name':'python-3.12','ecosystem':'Wolfi','purl':'pkg:apk/wolfi/python-3.12?arch=x86_64'},
            'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'3.12.16-r2'}]}],
            'ecosystem_specific':{'components':[{'latest_event_status':'fixed'}]}}]}
        self.assertEqual(advisory.unresolved([record],advisory.COMPONENTS),[])
        report={'records':[record],'cna':{'CVE-UPSTREAM':{'cna':{'affected':[{'product':'CPython'}]}}}}
        finding={'id':'CVE-UPSTREAM','package':'cpython','version':'3.12.16'}
        self.assertIn(finding,advisory.runtime_findings(report))
        self.assertEqual(self.evaluate(findings=[finding])[0]['status'],'under_investigation')


class STSApplicabilityTests(unittest.TestCase):
    def test_each_expat_decision_requires_all_live_consumer_guards(self):
        import json
        value=json.loads(policy.POLICY.read_text())
        guards={'python_xml_single_document','reviewed_source_apis','aws_sts_query_transport',
                'aws_sts_before_parse_guard','aws_sts_api_errors'}
        observed={'format':1,'python':'3.12.16','architecture':'x86_64','elfFiles':1,
            'strictDecoderCalls':1,'removedPackages':value['removedPackages'],'removedPathCount':1,
            'sensitiveImports':{},'checks':sorted(guards)}
        for ident in ('CVE-2026-113351','CVE-2026-115506','CVE-2026-118370'):
            finding={'id':ident,'package':'expat','version':'2.9.0'}
            def evaluate(evidence):
                return policy.decisions(value,evidence,[finding],datetime(2026,11,13,tzinfo=timezone.utc),
                                        source_sha=value['sourceSHA256'])[0]['status']
            self.assertEqual(evaluate(observed),'not_affected')
            for guard in guards:
                with self.subTest(advisory=ident,missing=guard):
                    self.assertEqual(evaluate(dict(observed,checks=sorted(guards-{guard}))),'under_investigation')


if __name__=='__main__':unittest.main()
