import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from production import transport_check


class TransportCheckTests(unittest.TestCase):
    def test_strict_files_only_check_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'requires a live handshake'):
            transport_check.check(Path('unused'), Path('unused'), False, True)

    def test_postgres_requires_verified_host_and_explicit_group(self):
        cert = b'-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----'
        with patch.object(transport_check, 'openssl', return_value=cert) as command:
            with self.assertRaisesRegex(ValueError, 'did not report'):
                transport_check.handshake('postgres', 15432, Path('holder-ca.pem'), True)
            self.assertEqual(command.call_args.args, (
                's_client','-starttls','postgres','-tls1_3','-groups','X25519MLKEM768','-no_ticket',
                '-connect','127.0.0.1:15432','-servername','localhost','-verify_return_error',
                '-verify_hostname','localhost','-CAfile','holder-ca.pem','-no-CApath','-no-CAstore','-showcerts'))

    @unittest.skipUnless(shutil.which('openssl'), 'requires an OpenSSL client')
    def test_local_tls_negotiation_and_classical_fallback(self):
        groups = subprocess.run(['openssl','list','-tls-groups'], capture_output=True)
        if groups.returncode or b'X25519MLKEM768' not in groups.stdout:
            self.skipTest('the installed OpenSSL client lacks the hybrid group')
        with tempfile.TemporaryDirectory() as directory:
            cert, key = (Path(directory) / file for file in ('synthetic.pem','synthetic-key.pem'))
            subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
                            '-noenc','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
                            '-addext','extendedKeyUsage=serverAuth','-keyout',str(key),'-out',str(cert)],
                           capture_output=True, check=True, timeout=10)
            for server_group, required, ok in [('X25519MLKEM768',True,True),('X25519',True,False),('X25519',False,True)]:
                with self.subTest(server_group=server_group,required=required):
                    with subprocess.Popen(['openssl','s_server','-accept','127.0.0.1:0','-cert',str(cert),
                                           '-key',str(key),'-tls1_3','-groups',server_group,'-naccept','1','-www'],
                                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as server:
                        try:
                            output = b''
                            limit = time.monotonic() + 6
                            while b'ACCEPT 127.0.0.1:' not in output and time.monotonic() < limit:
                                if select.select([server.stdout], [], [], max(0,limit-time.monotonic()))[0]:
                                    chunk = os.read(server.stdout.fileno(), 4096)
                                    if not chunk: break
                                    output += chunk
                            address = re.search(rb'^ACCEPT 127\.0\.0\.1:(\d+)\r?$',output,re.M)
                            self.assertIsNotNone(address, output)
                            port = int(address.group(1))
                            if ok:
                                peer = transport_check.handshake('wallet',port,cert,required)
                                self.assertEqual(peer[0].strip(),cert.read_bytes().strip())
                            else:
                                with self.assertRaises(ValueError):
                                    transport_check.handshake('wallet',port,cert,required)
                        finally:
                            server.terminate()
